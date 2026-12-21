//! End-to-end checks for `network.trusted_proxies`, against a real server.
//!
//! The request log is the observable: it prints the client address webshell
//! settled on, and the warnings that explain an ignored one.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout, Instant};

const PREAMBLE: &str = "PROXY TCP4 198.51.100.4 192.0.2.1 123 443\r\n";

struct TestServer {
    child: Child,
    port: u16,
    dir: std::path::PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl TestServer {
    async fn start(name: &str, trusted_proxies: &str) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let dir = std::env::temp_dir().join(format!("webshell-tp-{name}-{port}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("config.toml"),
            format!(
                "[network]\nbind = \"127.0.0.1:{port}\"\ntrusted_proxies = [{trusted_proxies}]\n\
                 [auth]\nusers = [\"local:integration\"]\n"
            ),
        )
        .unwrap();
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_webshell"))
            .args(["run", "-c"])
            .arg(dir.join("config.toml"))
            .env("NO_COLOR", "1")
            .env("RUST_LOG", "webshell=info")
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("start test server");
        let server = TestServer { child, port, dir };
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            assert!(Instant::now() < deadline, "server did not start:\n{}", server.log());
            sleep(Duration::from_millis(50)).await;
        }
        server
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap()
    }

    /// Send a login-page request and return the response's status line.
    async fn get(&self, preamble: &str, headers: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let request = format!(
            "{preamble}GET /webshell/login HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{headers}\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        // A dropped connection may surface as a reset; either way no response.
        let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .expect("server neither answered nor closed");
        String::from_utf8_lossy(&response).lines().next().unwrap_or("").to_string()
    }

    async fn wait_for_log(&self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.log().contains(text) {
            assert!(Instant::now() < deadline, "no {text:?} in log:\n{}", self.log());
            sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test]
async fn untrusted_peer_is_ignored_and_the_log_says_why() {
    let server = TestServer::start("untrusted", "").await;

    for _ in 0..2 {
        assert!(server.get(PREAMBLE, "").await.contains("400"));
        let spoofed = "X-Forwarded-For: 203.0.113.9\r\nX-Webshell-Proxy-Ip: 203.0.113.9\r\n\
                       X-Webshell-Forwarded-Trusted: 1\r\n";
        assert!(server.get("", spoofed).await.contains("200"));
    }

    server.wait_for_log("client_ip=127.0.0.1").await;
    let log = server.log();
    assert_eq!(log.matches("PROXY protocol header from 127.0.0.1 not accepted").count(), 1, "{log}");
    assert_eq!(log.matches("ignoring x-forwarded-for from 127.0.0.1").count(), 1, "{log}");
    assert!(!log.contains("client_ip=203.0.113.9"), "{log}");
    assert!(!log.contains("client_ip=198.51.100.4"), "{log}");
}

#[tokio::test]
async fn trusted_peer_sets_the_client_address() {
    let server = TestServer::start("trusted", "\"127.0.0.1\"").await;

    // The PROXY header outranks a forwarding header.
    assert!(server.get(PREAMBLE, "X-Forwarded-For: 203.0.113.1\r\n").await.contains("200"));
    server.wait_for_log("client_ip=198.51.100.4").await;
    assert!(server.get("", "X-Forwarded-For: 203.0.113.2, 10.0.0.1\r\n").await.contains("200"));
    server.wait_for_log("client_ip=203.0.113.2").await;
    assert!(server.get("", "Forwarded: for=\"[2001:db8::7]:99\"\r\n").await.contains("200"));
    server.wait_for_log("client_ip=2001:db8::7").await;
    // Nothing usable falls back to the peer.
    assert!(server.get("", "X-Forwarded-For: nonsense\r\n").await.contains("200"));
    server.wait_for_log("client_ip=127.0.0.1").await;

    assert_eq!(server.get("PROXY nonsense\r\n", "").await, "");
    let log = server.log();
    assert!(!log.contains("client_ip=203.0.113.1 "), "{log}");
    assert!(!log.contains("not in network.trusted_proxies"), "{log}");
}
