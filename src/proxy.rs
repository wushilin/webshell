//! Safe, opt-in PROXY protocol handling.
//!
//! PROXY metadata is trusted only from configured immediate TCP peers. Bytes
//! consumed while deciding whether a trusted peer sent a preamble are put back
//! in front of the stream when it did not, preserving HTTP and TLS unchanged.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, HeaderName, HeaderValue, Request};
use axum_server::accept::Accept;
use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tower::Service;

const PROXY_IP: HeaderName = HeaderName::from_static("x-webshell-proxy-ip");
const REMOTE_IP: HeaderName = HeaderName::from_static("x-webshell-remote-ip");
const FORWARDED_TRUSTED: HeaderName = HeaderName::from_static("x-webshell-forwarded-trusted");
const V1: &[u8] = b"PROXY ";
const V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const MAX_V1: usize = 108;

/// Headers proxies and CDNs use to carry the client address, in the order
/// they are consulted. The de facto standards come first so that a client
/// cannot override them by adding a vendor header its proxy does not strip.
const FORWARDED_HEADERS: [&str; 9] = [
    "x-forwarded-for",
    "x-real-ip",
    "forwarded", // RFC 7239
    "x-client-ip",
    "x-cluster-client-ip",
    "true-client-ip",   // Akamai, Cloudflare Enterprise
    "cf-connecting-ip", // Cloudflare
    "fastly-client-ip", // Fastly
    "x-original-forwarded-for",
];

/// The client address claimed by forwarding headers. Callers must first check
/// that the immediate peer is trusted. Values that are not IPs are skipped.
pub fn forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    FORWARDED_HEADERS.iter().find_map(|name| {
        let first = headers.get(*name)?.to_str().ok()?.split(',').next()?;
        if *name == "forwarded" {
            first.split(';').find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                key.trim().eq_ignore_ascii_case("for").then(|| parse_node(value))?
            })
        } else {
            parse_node(first)
        }
    })
}

/// Parse an address that may be quoted, bracketed, or followed by a port.
fn parse_node(value: &str) -> Option<IpAddr> {
    let value = value.trim().trim_matches('"');
    value
        .parse::<IpAddr>()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
        .or_else(|| value.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

const WARN_INTERVAL: Duration = Duration::from_secs(600);
const WARN_MAX_PEERS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Ignored {
    ProxyProtocol,
    ForwardedHeader,
}

/// Limits warnings to one per peer and kind per interval. The table is
/// bounded, so untrusted peers can exhaust neither memory nor the log.
#[derive(Default)]
struct WarnLimiter(HashMap<(IpAddr, Ignored), Instant>);

impl WarnLimiter {
    fn allow(&mut self, peer: IpAddr, kind: Ignored, now: Instant) -> bool {
        let fresh = |at: &Instant| now.duration_since(*at) < WARN_INTERVAL;
        if self.0.get(&(peer, kind)).is_some_and(fresh) {
            return false;
        }
        if self.0.len() >= WARN_MAX_PEERS {
            self.0.retain(|_, at| fresh(at));
            if self.0.len() >= WARN_MAX_PEERS {
                return false;
            }
        }
        self.0.insert((peer, kind), now);
        true
    }
}

fn should_warn(peer: IpAddr, kind: Ignored) -> bool {
    static LIMITER: LazyLock<Mutex<WarnLimiter>> = LazyLock::new(Mutex::default);
    LIMITER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allow(peer, kind, Instant::now())
}

pub struct PrefixedStream<I = TcpStream> {
    prefix: Vec<u8>,
    offset: usize,
    inner: I,
}

impl<I: AsyncRead + Unpin> AsyncRead for PrefixedStream<I> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let take = (self.prefix.len() - self.offset).min(buf.remaining());
            buf.put_slice(&self.prefix[self.offset..self.offset + take]);
            self.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<I> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> { Pin::new(&mut self.inner).poll_write(cx, data) }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.inner).poll_flush(cx) }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.inner).poll_shutdown(cx) }
}

#[derive(Clone)]
pub struct ProxyService<S> { inner: S, remote: IpAddr, proxy: Option<IpAddr>, forwarded_trusted: bool }

impl<S, B> Service<Request<B>> for ProxyService<S>
where S: Service<Request<B>> {
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> { self.inner.poll_ready(cx) }
    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        let headers = request.headers_mut();
        // Never let a client fabricate these connection-derived headers.
        headers.remove(&PROXY_IP);
        headers.remove(&REMOTE_IP);
        headers.remove(&FORWARDED_TRUSTED);
        headers.insert(REMOTE_IP.clone(), HeaderValue::from_str(&self.remote.to_string()).expect("IP is a header value"));
        if !self.forwarded_trusted {
            // Names only: the values are attacker-controlled.
            let ignored = FORWARDED_HEADERS.iter().filter(|name| headers.contains_key(**name)).copied().collect::<Vec<_>>();
            if !ignored.is_empty() && should_warn(self.remote, Ignored::ForwardedHeader) {
                tracing::warn!(
                    "ignoring {} from {}: peer is not in network.trusted_proxies (repeats suppressed for {}s)",
                    ignored.join(", "), self.remote, WARN_INTERVAL.as_secs()
                );
            }
        }
        if self.forwarded_trusted {
            headers.insert(FORWARDED_TRUSTED.clone(), HeaderValue::from_static("1"));
        }
        if let Some(ip) = self.proxy {
            headers.insert(PROXY_IP.clone(), HeaderValue::from_str(&ip.to_string()).expect("IP is a header value"));
        }
        self.inner.call(request)
    }
}

#[derive(Clone)]
pub struct ProxyAcceptor { trusted: Vec<IpNet> }

impl ProxyAcceptor {
    pub fn new(trusted: Vec<IpNet>) -> Self { Self { trusted } }
    async fn parse(&self, stream: TcpStream) -> io::Result<(PrefixedStream, IpAddr, Option<IpAddr>, bool)> {
        // On a dual-stack listener IPv4 peers appear as ::ffff:a.b.c.d;
        // unmap them so they match IPv4 allowlist entries.
        let remote = stream.peer_addr()?.ip().to_canonical();
        let trusted = self.trusted.iter().any(|net| net.contains(&remote));
        if !trusted {
            // The bytes are replayed, so a PROXY header is still rejected by
            // the HTTP or TLS parser; this only explains why in the log.
            let (stream, is_proxy) = detect_proxy(stream).await?;
            if is_proxy && should_warn(remote, Ignored::ProxyProtocol) {
                tracing::warn!(
                    "PROXY protocol header from {remote} not accepted: peer is not in network.trusted_proxies (repeats suppressed for {}s)",
                    WARN_INTERVAL.as_secs()
                );
            }
            return Ok((stream, remote, None, false));
        }
        let (stream, proxy) = read_proxy(stream).await?;
        Ok((stream, remote, proxy, true))
    }
}

impl<S: Send + 'static> Accept<TcpStream, S> for ProxyAcceptor {
    type Stream = PrefixedStream;
    type Service = ProxyService<S>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;
    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let (stream, remote, proxy, forwarded_trusted) = this.parse(stream).await?;
            Ok((stream, ProxyService { inner: service, remote, proxy, forwarded_trusted }))
        })
    }
}

/// Compose PROXY parsing before another acceptor, notably rustls-acme's TLS
/// acceptor. The TLS handshake sees the exact first TLS byte, never the PROXY
/// preamble.
#[derive(Clone)]
pub struct ProxyTlsAcceptor<T> { proxy: ProxyAcceptor, tls: T }

impl<T> ProxyTlsAcceptor<T> {
    pub fn new(trusted: Vec<IpNet>, tls: T) -> Self { Self { proxy: ProxyAcceptor::new(trusted), tls } }
}

impl<T, S> Accept<TcpStream, S> for ProxyTlsAcceptor<T>
where
    T: Accept<PrefixedStream, ProxyService<S>> + Clone + Send + Sync + 'static,
    S: Send + 'static,
    T::Future: Send + 'static,
    T::Stream: Send + 'static,
    T::Service: Send + 'static,
{
    type Stream = T::Stream;
    type Service = T::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;
    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let proxy = self.proxy.clone();
        let tls = self.tls.clone();
        Box::pin(async move {
            let (stream, remote, source, forwarded_trusted) = proxy.parse(stream).await?;
            tls.accept(stream, ProxyService { inner: service, remote, proxy: source, forwarded_trusted }).await
        })
    }
}

async fn fill<I: AsyncRead + Unpin>(stream: &mut I, bytes: &mut Vec<u8>, want: usize) -> io::Result<()> {
    while bytes.len() < want {
        let mut chunk = [0; 1024];
        let take = (want - bytes.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..take]).await?;
        if n == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "partial PROXY protocol header")); }
        bytes.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

/// Report whether the stream starts with a PROXY signature, without consuming it.
async fn detect_proxy<I: AsyncRead + Unpin>(mut stream: I) -> io::Result<(PrefixedStream<I>, bool)> {
    let mut bytes = Vec::with_capacity(V2.len());
    fill(&mut stream, &mut bytes, 1).await?;
    let mut found = false;
    for signature in [V1, V2] {
        // Read on only while the bytes still match, so that a short
        // non-PROXY opening is never held back.
        while signature.starts_with(&bytes) && !found {
            if bytes.len() == signature.len() {
                found = true;
            } else {
                let want = bytes.len() + 1;
                fill(&mut stream, &mut bytes, want).await?;
            }
        }
    }
    Ok((PrefixedStream { prefix: bytes, offset: 0, inner: stream }, found))
}

async fn read_proxy<I: AsyncRead + AsyncWrite + Unpin>(
    mut stream: I,
) -> io::Result<(PrefixedStream<I>, Option<IpAddr>)> {
    let mut bytes = Vec::with_capacity(16);
    fill(&mut stream, &mut bytes, 1).await?;
    if V1.starts_with(&bytes) {
        fill(&mut stream, &mut bytes, V1.len()).await?;
        if bytes == V1 {
            while !bytes.ends_with(b"\r\n") {
                if bytes.len() >= MAX_V1 { return Err(invalid("PROXY v1 header exceeds 108 bytes")); }
                let want = bytes.len() + 1;
                fill(&mut stream, &mut bytes, want).await?;
            }
            let ip = parse_v1(&bytes)?;
            return Ok((PrefixedStream { prefix: Vec::new(), offset: 0, inner: stream }, ip));
        }
    } else if V2.starts_with(&bytes) {
        fill(&mut stream, &mut bytes, V2.len()).await?;
        if bytes == V2 {
            fill(&mut stream, &mut bytes, 16).await?;
            let payload_len = u16::from_be_bytes([bytes[14], bytes[15]]) as usize;
            fill(&mut stream, &mut bytes, 16 + payload_len).await?;
            let ip = parse_v2(&bytes)?;
            return Ok((PrefixedStream { prefix: Vec::new(), offset: 0, inner: stream }, ip));
        }
    }
    Ok((PrefixedStream { prefix: bytes, offset: 0, inner: stream }, None))
}

fn parse_v1(bytes: &[u8]) -> io::Result<Option<IpAddr>> {
    let line = std::str::from_utf8(bytes).map_err(|_| invalid("non-UTF-8 PROXY v1 header"))?;
    let fields: Vec<_> = line.trim_end_matches("\r\n").split(' ').collect();
    match fields.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(None),
        ["PROXY", "TCP4", source, destination, sport, dport] => {
            ports(sport, dport)?;
            let source = source.parse::<Ipv4Addr>().map_err(|_| invalid("invalid PROXY v1 IPv4 source"))?;
            let _ = destination.parse::<Ipv4Addr>().map_err(|_| invalid("invalid PROXY v1 IPv4 destination"))?;
            Ok(Some(source.into()))
        }
        ["PROXY", "TCP6", source, destination, sport, dport] => {
            ports(sport, dport)?;
            let source = source.parse::<Ipv6Addr>().map_err(|_| invalid("invalid PROXY v1 IPv6 source"))?;
            let _ = destination.parse::<Ipv6Addr>().map_err(|_| invalid("invalid PROXY v1 IPv6 destination"))?;
            Ok(Some(source.into()))
        }
        _ => Err(invalid("invalid PROXY v1 header")),
    }
}

fn ports(source: &str, destination: &str) -> io::Result<()> {
    source.parse::<u16>().map_err(|_| invalid("invalid PROXY v1 source port"))?;
    destination.parse::<u16>().map_err(|_| invalid("invalid PROXY v1 destination port"))?;
    Ok(())
}

fn parse_v2(bytes: &[u8]) -> io::Result<Option<IpAddr>> {
    if bytes.len() < 16 || &bytes[..12] != V2 || bytes[12] >> 4 != 2 { return Err(invalid("invalid PROXY v2 header")); }
    match bytes[12] & 0x0f {
        0 => Ok(None),
        1 => match (bytes[13], &bytes[16..]) {
            (0x11 | 0x12, payload) if payload.len() >= 12 => Ok(Some(Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]).into())),
            (0x21 | 0x22, payload) if payload.len() >= 36 => {
                let mut octets = [0; 16]; octets.copy_from_slice(&payload[..16]); Ok(Some(Ipv6Addr::from(octets).into()))
            }
            (0x00, _) => Ok(None),
            _ => Err(invalid("unsupported or truncated PROXY v2 address family")),
        },
        _ => Err(invalid("unsupported PROXY v2 command")),
    }
}

fn invalid(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parses_v1_and_v2_sources() {
        assert_eq!(parse_v1(b"PROXY TCP4 198.51.100.4 192.0.2.1 123 443\r\n").unwrap(), Some("198.51.100.4".parse().unwrap()));
        let mut v2 = V2.to_vec();
        v2.extend_from_slice(&[0x21, 0x11, 0, 12, 203, 0, 113, 9, 192, 0, 2, 1, 0, 80, 1, 187]);
        assert_eq!(parse_v2(&v2).unwrap(), Some("203.0.113.9".parse().unwrap()));
    }

    #[tokio::test]
    async fn preserves_non_proxy_and_tls_bytes() {
        let (mut client, stream) = tokio::io::duplex(64);
        client.write_all(&[0x16, 0x03, 0x01, 0x00, 0x2a]).await.unwrap();
        let (mut stream, source) = read_proxy(stream).await.unwrap();
        assert_eq!(source, None);
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [0x16, 0x03, 0x01, 0x00, 0x2a]);
    }

    #[tokio::test]
    async fn consumes_proxy_before_tls_bytes() {
        let (mut client, stream) = tokio::io::duplex(128);
        client.write_all(b"PROXY TCP4 198.51.100.4 192.0.2.1 123 443\r\n\x16\x03\x01").await.unwrap();
        let (mut stream, source) = read_proxy(stream).await.unwrap();
        assert_eq!(source, Some("198.51.100.4".parse().unwrap()));
        let mut bytes = [0; 3];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [0x16, 0x03, 0x01]);
    }

    #[tokio::test]
    async fn detects_untrusted_proxy_headers_without_consuming_them() {
        let v2 = [V2, &[0x21, 0x11]].concat();
        for (input, expected) in [
            (&b"PROXY TCP4 198.51.100.4 192.0.2.1 1 2\r\n"[..], true),
            (&v2[..], true),
            (&b"POST / HTTP/1.1\r\n"[..], false),
            (&b"\r\nGET / HTTP/1.1\r\n"[..], false),
            (&[0x16, 0x03, 0x01][..], false),
        ] {
            let (mut client, stream) = tokio::io::duplex(128);
            client.write_all(input).await.unwrap();
            drop(client);
            let (mut stream, found) = detect_proxy(stream).await.unwrap();
            assert_eq!(found, expected);
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, input);
        }
    }

    #[test]
    fn reads_forwarded_header_variants() {
        for (name, value, expected) in [
            ("x-forwarded-for", "198.51.100.4, 10.0.0.1", Some("198.51.100.4")),
            ("x-forwarded-for", "198.51.100.4:1234", Some("198.51.100.4")),
            ("x-real-ip", "2001:db8::1", Some("2001:db8::1")),
            ("forwarded", "proto=https;For=\"[2001:db8::1]:4711\", for=10.0.0.1", Some("2001:db8::1")),
            ("forwarded", "for=\"[2001:db8::1]\"", Some("2001:db8::1")),
            ("forwarded", "for=unknown", None),
            ("cf-connecting-ip", "198.51.100.4", Some("198.51.100.4")),
            ("true-client-ip", "not an ip", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(name, HeaderValue::from_static(value));
            assert_eq!(forwarded_ip(&headers), expected.map(|ip| ip.parse().unwrap()), "{name}: {value}");
        }
        // A vendor header must not override the standard one.
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.9"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.4"));
        assert_eq!(forwarded_ip(&headers), Some("198.51.100.4".parse().unwrap()));
    }

    #[test]
    fn warnings_are_limited_per_peer_and_bounded() {
        let mut limiter = WarnLimiter::default();
        let now = Instant::now();
        let peer = IpAddr::from([10, 0, 0, 1]);
        assert!(limiter.allow(peer, Ignored::ProxyProtocol, now));
        assert!(!limiter.allow(peer, Ignored::ProxyProtocol, now));
        assert!(limiter.allow(peer, Ignored::ForwardedHeader, now));
        assert!(limiter.allow(peer, Ignored::ProxyProtocol, now + WARN_INTERVAL));
        for i in 0..2000u32 {
            limiter.allow(Ipv4Addr::from(i).into(), Ignored::ProxyProtocol, now + WARN_INTERVAL);
        }
        assert!(limiter.0.len() <= WARN_MAX_PEERS);
    }

    #[test]
    fn v1_accepts_ipv6_and_unknown() {
        let v6 = b"PROXY TCP6 2001:db8::1 2001:db8::2 123 443\r\n";
        assert_eq!(parse_v1(v6).unwrap(), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(parse_v1(b"PROXY UNKNOWN\r\n").unwrap(), None);
        assert_eq!(parse_v1(b"PROXY UNKNOWN a b c d\r\n").unwrap(), None);
    }

    #[test]
    fn v1_rejects_malformed_headers() {
        for line in [
            "PROXY \r\n",
            "PROXY TCP4 198.51.100.4 192.0.2.1 123\r\n",
            "PROXY TCP4 198.51.100.4 192.0.2.1 123 443 extra\r\n",
            "PROXY TCP4 198.51.100.4 192.0.2.1 123 65536\r\n",
            "PROXY TCP4 198.51.100.4 192.0.2.1 x 443\r\n",
            "PROXY TCP4 nonsense 192.0.2.1 123 443\r\n",
            "PROXY TCP4 198.51.100.4 nonsense 123 443\r\n",
            "PROXY TCP4 2001:db8::1 2001:db8::2 123 443\r\n",
            "PROXY TCP6 198.51.100.4 192.0.2.1 123 443\r\n",
            "PROXY UDP4 198.51.100.4 192.0.2.1 123 443\r\n",
        ] {
            assert!(parse_v1(line.as_bytes()).is_err(), "{line:?}");
        }
        assert!(parse_v1(b"PROXY \xff\r\n").is_err());
    }

    fn v2(version_command: u8, family: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = V2.to_vec();
        bytes.extend([version_command, family]);
        bytes.extend((payload.len() as u16).to_be_bytes());
        bytes.extend(payload);
        bytes
    }

    #[test]
    fn v2_accepts_ipv6_tlvs_local_and_unspec() {
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut payload = source.octets().to_vec();
        payload.extend([0; 20]);
        assert_eq!(parse_v2(&v2(0x21, 0x21, &payload)).unwrap(), Some(source.into()));
        // Trailing TLVs are permitted and ignored.
        let mut payload = vec![203, 0, 113, 9, 192, 0, 2, 1, 0, 80, 1, 187];
        payload.extend([0x04, 0, 1, 0]);
        assert_eq!(parse_v2(&v2(0x21, 0x11, &payload)).unwrap(), Some("203.0.113.9".parse().unwrap()));
        // LOCAL (a proxy's own health check) and UNSPEC carry no client.
        assert_eq!(parse_v2(&v2(0x20, 0x00, &[])).unwrap(), None);
        assert_eq!(parse_v2(&v2(0x21, 0x00, &[])).unwrap(), None);
    }

    #[test]
    fn v2_rejects_malformed_headers() {
        assert!(parse_v2(&v2(0x11, 0x11, &[0; 12])).is_err(), "wrong version");
        assert!(parse_v2(&v2(0x22, 0x11, &[0; 12])).is_err(), "unknown command");
        assert!(parse_v2(&v2(0x21, 0x31, &[0; 216])).is_err(), "unix socket family");
        assert!(parse_v2(&v2(0x21, 0x11, &[0; 11])).is_err(), "short IPv4");
        assert!(parse_v2(&v2(0x21, 0x21, &[0; 35])).is_err(), "short IPv6");
        assert!(parse_v2(V2).is_err(), "signature only");
    }

    #[tokio::test]
    async fn read_proxy_rejects_overlong_and_partial_headers() {
        let overlong = [b"PROXY UNKNOWN ".to_vec(), vec![b'x'; 200]].concat();
        let mut partial_v2 = v2(0x21, 0x11, &[0; 12]);
        partial_v2.pop();
        for input in [overlong, b"PROXY TCP4 198.51".to_vec(), partial_v2, Vec::new()] {
            let (mut client, stream) = tokio::io::duplex(512);
            client.write_all(&input).await.unwrap();
            drop(client);
            assert!(read_proxy(stream).await.is_err(), "{input:?}");
        }
    }

    /// Accept one loopback connection carrying `input`, then report the
    /// headers the application would see for `request`, and the stream's bytes.
    async fn accept_with(listen: &str, trusted: &[&str], input: &[u8], request: Request<()>) -> io::Result<(HeaderMap, Vec<u8>)> {
        let listener = tokio::net::TcpListener::bind((listen, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();

        let trusted = trusted.iter().map(|net| net.parse().unwrap()).collect();
        let app = tower::service_fn(|r: Request<()>| async move { Ok::<_, io::Error>(r.headers().clone()) });
        let (mut stream, mut service) = ProxyAcceptor::new(trusted).accept(stream, app).await?;
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await?;
        Ok((service.call(request).await?, bytes))
    }

    fn spoofed_request() -> Request<()> {
        Request::builder()
            .header(PROXY_IP, "6.6.6.6")
            .header(REMOTE_IP, "6.6.6.6")
            .header(FORWARDED_TRUSTED, "1")
            .header("x-forwarded-for", "6.6.6.6")
            .body(())
            .unwrap()
    }

    const PREAMBLE: &[u8] = b"PROXY TCP4 198.51.100.4 192.0.2.1 123 443\r\n";

    #[tokio::test]
    async fn untrusted_peer_cannot_spoof_its_address() {
        for trusted in [&[][..], &["10.0.0.0/8"][..]] {
            let input = [PREAMBLE, b"rest"].concat();
            let (headers, bytes) = accept_with("127.0.0.1", trusted, &input, spoofed_request()).await.unwrap();
            assert!(!headers.contains_key(PROXY_IP));
            assert!(!headers.contains_key(FORWARDED_TRUSTED));
            assert_eq!(headers[REMOTE_IP], "127.0.0.1");
            assert_eq!(bytes, input, "the preamble is left for the HTTP parser to reject");
        }
    }

    #[tokio::test]
    async fn trusted_peer_supplies_the_address_but_not_internal_headers() {
        let input = [PREAMBLE, b"rest"].concat();
        let (headers, bytes) = accept_with("127.0.0.1", &["127.0.0.0/8"], &input, spoofed_request()).await.unwrap();
        assert_eq!(headers[PROXY_IP], "198.51.100.4");
        assert_eq!(headers[REMOTE_IP], "127.0.0.1");
        assert_eq!(headers[FORWARDED_TRUSTED], "1");
        assert_eq!(bytes, b"rest");

        // Without a preamble, a client-made internal header must still go.
        let (headers, bytes) = accept_with("127.0.0.1", &["127.0.0.1/32"], b"GET /", spoofed_request()).await.unwrap();
        assert!(!headers.contains_key(PROXY_IP));
        assert_eq!(bytes, b"GET /");
    }

    #[tokio::test]
    async fn malformed_preamble_from_a_trusted_peer_drops_the_connection() {
        let result = accept_with("127.0.0.1", &["127.0.0.1/32"], b"PROXY nonsense\r\n", Request::new(())).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn ipv4_mapped_peers_match_ipv4_entries() {
        // Connects over IPv4 to an IPv6 socket, so the peer is ::ffff:127.0.0.1.
        let listener = match std::net::TcpListener::bind("[::]:0") {
            Ok(listener) => listener,
            Err(_) => return, // no IPv6 on this host
        };
        let port = listener.local_addr().unwrap().port();
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            return; // IPv6 sockets are v6-only here (the FreeBSD default)
        }
        let (headers, _) = accept_with("::", &["127.0.0.1/32"], PREAMBLE, Request::new(())).await.unwrap();
        assert_eq!(headers[REMOTE_IP], "127.0.0.1");
        assert_eq!(headers[PROXY_IP], "198.51.100.4");
    }

    /// Stands in for TLS: records the bytes the handshake would start with.
    #[derive(Clone)]
    struct FirstBytes(std::sync::Arc<Mutex<Vec<u8>>>);

    impl<S: Send + 'static> Accept<PrefixedStream, S> for FirstBytes {
        type Stream = PrefixedStream;
        type Service = S;
        type Future = Pin<Box<dyn Future<Output = io::Result<(PrefixedStream, S)>> + Send>>;
        fn accept(&self, mut stream: PrefixedStream, service: S) -> Self::Future {
            let seen = self.0.clone();
            Box::pin(async move {
                let mut bytes = [0; 3];
                stream.read_exact(&mut bytes).await?;
                seen.lock().unwrap().extend(bytes);
                Ok((stream, service))
            })
        }
    }

    #[tokio::test]
    async fn tls_handshake_starts_after_a_trusted_preamble_only() {
        for (trusted, expected) in [(vec!["127.0.0.1/32".parse().unwrap()], &b"\x16\x03\x01"[..]), (vec![], &b"PRO"[..])] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            client.write_all(&[PREAMBLE, b"\x16\x03\x01"].concat()).await.unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let tls = FirstBytes(Default::default());
            ProxyTlsAcceptor::new(trusted, tls.clone()).accept(stream, ()).await.unwrap();
            assert_eq!(*tls.0.lock().unwrap(), expected);
        }
    }
}
