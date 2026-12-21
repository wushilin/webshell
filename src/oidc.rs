//! Sign-in at an OpenID Connect issuer: Google, or a rust-oidc server.
//! Authorization code flow with PKCE.
//!
//! Only the identity is wanted. For Google that is `openid email profile`,
//! which are non-sensitive scopes, so the client needs no Google review or
//! approval — just an OAuth client ID from the Cloud Console.
//!
//! The ID token's signature is deliberately not verified here, and that is
//! sound rather than lazy: we receive it as the response to our own HTTPS POST
//! to the issuer's token endpoint, authenticated with our client secret. OIDC
//! Core §3.1.3.7 says a token obtained by direct communication with the token
//! endpoint may be validated by TLS instead of its signature. That removes a
//! JWT/JWKS dependency and a key-rotation cache from the login path. It would
//! NOT be safe for the implicit flow, where the token arrives via the browser,
//! nor over plain http, which is why an issuer must be https (or loopback).

use base64::Engine;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;

use crate::identity::{Identity, Provider};

const GOOGLE_AUTHORIZE: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN: &str = "https://oauth2.googleapis.com/token";
/// Google mints tokens under both spellings; either is legitimate.
const GOOGLE_ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The per-login secrets that tie a callback to the browser that started it.
/// Held in the caller's pre-auth session, never in a shared map: the cookie is
/// what proves the callback belongs to this browser.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Flow {
    /// Who the browser was sent to; only that issuer's callback may finish it.
    /// Flows saved before there was a second issuer were all Google's.
    #[serde(default = "google")]
    pub provider: Provider,
    /// CSRF for the redirect: echoed by the issuer, compared on return.
    pub state: String,
    /// Replay defence: embedded in the ID token, compared on return.
    pub nonce: String,
    /// PKCE verifier; its S256 hash went out with the authorization request.
    pub verifier: String,
}

fn google() -> Provider {
    Provider::Google
}

impl Flow {
    pub fn new(provider: Provider) -> Flow {
        Flow {
            provider,
            state: crate::config::random_token(24),
            nonce: crate::config::random_token(24),
            // PKCE verifiers are 43–128 chars of unreserved ASCII; 32 random
            // bytes base64url-encoded lands at 43.
            verifier: crate::config::random_token(32),
        }
    }
}

fn s256(verifier: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    B64.encode(hasher.finalize())
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .flat_map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                vec![b as char]
            } else {
                format!("%{b:02X}").chars().collect()
            }
        })
        .collect()
}

/// webshell as one issuer knows it.
pub struct Client {
    pub provider: Provider,
    pub redirect_uri: String,
    client_id: String,
    client_secret: String,
    issuer: Issuer,
}

#[allow(clippy::large_enum_variant)] // two exist, for the life of the process
enum Issuer {
    Google,
    RustOidc {
        url: Url,
        /// As configured, which is how it must appear in tokens.
        name: String,
        /// Any of these in a token's `acr` proves a second factor.
        acr_values: Vec<String>,
        /// Fetched at the first sign-in, not at startup: an issuer that is
        /// down must not take the other ways in down with it.
        endpoints: OnceCell<Endpoints>,
    },
}

#[derive(Clone, Deserialize)]
struct Endpoints {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
}

impl Client {
    /// `base` is the public base URL. The redirect URI is derived from it
    /// rather than configured: it must match what is registered at the issuer,
    /// and two sources of truth for one URL is a support burden.
    pub fn google(client_id: String, client_secret: String, base: &str) -> Client {
        Client {
            provider: Provider::Google,
            redirect_uri: format!("{base}/webshell/oauth/callback"),
            client_id,
            client_secret,
            issuer: Issuer::Google,
        }
    }

    /// Its callback is its own path, so one issuer's response can never be
    /// taken for the other's.
    pub fn rust_oidc(
        issuer: &str,
        client_id: String,
        client_secret: String,
        acr_values: Vec<String>,
        base: &str,
    ) -> anyhow::Result<Client> {
        let name = issuer.trim_end_matches('/').to_string();
        let url = Url::parse(&name).map_err(|e| anyhow::anyhow!("issuer {name:?}: {e}"))?;
        if !trustworthy(&url) {
            anyhow::bail!("issuer {name:?} must be https (plain http only on localhost)");
        }
        // An acr value goes out space-separated, so one holding a space would
        // ask for something other than what is checked.
        if acr_values.is_empty()
            || acr_values
                .iter()
                .any(|v| v.is_empty() || v.contains(char::is_whitespace))
        {
            anyhow::bail!("mfa_acr_values needs at least one value, none of them blank");
        }
        Ok(Client {
            provider: Provider::RustOidc,
            redirect_uri: format!("{base}/webshell/oauth/callback/rust-oidc"),
            client_id,
            client_secret,
            issuer: Issuer::RustOidc {
                url,
                name,
                acr_values,
                endpoints: OnceCell::new(),
            },
        })
    }

    /// The origin the browser is sent to.
    pub fn origin(&self) -> String {
        match &self.issuer {
            Issuer::Google => "https://accounts.google.com".into(),
            Issuer::RustOidc { url, .. } => url.origin().ascii_serialization(),
        }
    }

    async fn endpoints(&self, http: &reqwest::Client) -> anyhow::Result<Endpoints> {
        match &self.issuer {
            Issuer::Google => Ok(Endpoints {
                issuer: GOOGLE_ISSUERS[0].into(),
                authorization_endpoint: GOOGLE_AUTHORIZE.into(),
                token_endpoint: GOOGLE_TOKEN.into(),
            }),
            Issuer::RustOidc {
                url,
                name,
                endpoints,
                ..
            } => endpoints
                .get_or_try_init(|| discover(http, url, name))
                .await
                .cloned(),
        }
    }

    /// Where to send the browser to sign in.
    pub async fn authorize_url(
        &self,
        http: &reqwest::Client,
        flow: &Flow,
    ) -> anyhow::Result<String> {
        let endpoint = self.endpoints(http).await?.authorization_endpoint;
        let (scope, extra) = match &self.issuer {
            Issuer::Google => (
                "openid email profile",
                "&access_type=online&prompt=select_account".to_string(),
            ),
            // No `prompt`: a session the issuer still holds is good enough.
            Issuer::RustOidc { acr_values, .. } => (
                "openid profile",
                format!("&acr_values={}", urlencode(&acr_values.join(" "))),
            ),
        };
        Ok(format!(
            "{endpoint}?client_id={}&redirect_uri={}&response_type=code\
             &scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256{extra}",
            urlencode(&self.client_id),
            urlencode(&self.redirect_uri),
            urlencode(scope),
            urlencode(&flow.state),
            urlencode(&flow.nonce),
            urlencode(&s256(&flow.verifier)),
        ))
    }

    /// Exchange the callback code for an ID token and validate it.
    pub async fn exchange(
        &self,
        http: &reqwest::Client,
        code: &str,
        flow: &Flow,
    ) -> anyhow::Result<Verified> {
        let response = http
            .post(self.endpoints(http).await?.token_endpoint)
            .form(&[
                ("code", code),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("grant_type", "authorization_code"),
                ("code_verifier", flow.verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("reaching the token endpoint: {e}"))?;

        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| anyhow::anyhow!("reading token response: {e}"))?;
        if !status.is_success() {
            // The issuer puts a machine-readable reason in the body; it is the
            // only useful thing to log when a login mysteriously fails.
            anyhow::bail!("token endpoint returned {status}: {body}");
        }
        let token: TokenResponse =
            serde_json::from_str(&body).map_err(|e| anyhow::anyhow!("token response: {e}"))?;
        self.verify(decode_claims(&token.id_token)?, flow)
    }

    /// Check the claims, and say who they name.
    fn verify(&self, claims: Claims, flow: &Flow) -> anyhow::Result<Verified> {
        let issuer_matches = match &self.issuer {
            Issuer::Google => GOOGLE_ISSUERS.contains(&claims.iss.as_str()),
            Issuer::RustOidc { name, .. } => claims.iss == *name,
        };
        if !issuer_matches {
            anyhow::bail!("ID token issuer {:?} is not the one configured", claims.iss);
        }
        // Without this an ID token minted for a DIFFERENT application would be
        // accepted — the classic OIDC audience confusion.
        if claims.aud != self.client_id {
            anyhow::bail!("ID token audience is not this client");
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if claims.exp <= now {
            anyhow::bail!("ID token has expired");
        }
        if claims.nonce.as_deref() != Some(flow.nonce.as_str()) {
            anyhow::bail!("ID token nonce does not match this login attempt");
        }
        match &self.issuer {
            Issuer::Google => {
                // An unverified address proves nothing: without this, anyone
                // could put any address on an account and match the allowlist.
                if !claims.email_verified {
                    anyhow::bail!("Google has not verified this account's email address");
                }
                let email = claims
                    .email
                    .ok_or_else(|| anyhow::anyhow!("ID token carries no email claim"))?;
                Ok(Verified {
                    identity: Identity::new(self.provider, &email),
                    sub: claims.sub,
                })
            }
            Issuer::RustOidc { acr_values, .. } => {
                // `acr_values` in the request is only a request. This is what
                // makes the issuer's second factor a requirement.
                if !claims.acr.as_ref().is_some_and(|a| acr_values.contains(a)) {
                    anyhow::bail!(
                        "ID token acr {:?} is not one of {acr_values:?}: no second factor",
                        claims.acr
                    );
                }
                let name = claims
                    .preferred_username
                    .ok_or_else(|| anyhow::anyhow!("ID token carries no preferred_username"))?;
                Ok(Verified {
                    identity: Identity::new(self.provider, &name),
                    // `sub` differs per application there, so registering
                    // webshell again would look like a different person.
                    sub: claims.oid.unwrap_or(claims.sub),
                })
            }
        }
    }
}

/// May this URL carry a token we do not check the signature of?
fn trustworthy(url: &Url) -> bool {
    match (url.scheme(), url.host_str()) {
        ("https", Some(_)) => true,
        ("http", Some(host)) => {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
        _ => false,
    }
}

async fn discover(http: &reqwest::Client, url: &Url, name: &str) -> anyhow::Result<Endpoints> {
    let found: Endpoints = http
        .get(format!("{name}/.well-known/openid-configuration"))
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| anyhow::anyhow!("fetching the configuration of {name}: {e}"))?
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("configuration of {name}: {e}"))?;
    check_discovered(&found, url, name)?;
    Ok(found)
}

fn check_discovered(found: &Endpoints, url: &Url, name: &str) -> anyhow::Result<()> {
    // rust-oidc answers on a tenant's domain too, but always names itself by
    // tenant id, and tokens carry that.
    if found.issuer != name {
        anyhow::bail!(
            "[rust-oidc] issuer is {name:?} but the server calls itself {:?}; configure that",
            found.issuer
        );
    }
    for endpoint in [&found.authorization_endpoint, &found.token_endpoint] {
        // The client secret goes to one of these, and the page's CSP was
        // built for this origin alone.
        if !Url::parse(endpoint).is_ok_and(|e| e.origin() == url.origin()) {
            anyhow::bail!("endpoint {endpoint:?} is not on the issuer's own origin");
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

/// The claims we care about out of the ID token.
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    exp: u64,
    sub: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    /// The rest are rust-oidc's: the level of authentication, the account's
    /// name, and its id.
    #[serde(default)]
    acr: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    oid: Option<String>,
}

/// A verified login.
pub struct Verified {
    pub identity: Identity,
    /// The issuer's stable id for this account.
    pub sub: String,
}

/// Pull the payload out of a JWT. Signature intentionally unchecked — see the
/// module docs for why that is safe on this path.
fn decode_claims(id_token: &str) -> anyhow::Result<Claims> {
    let mut parts = id_token.split('.');
    let (_header, payload) = (
        parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("malformed ID token"))?,
        parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("malformed ID token"))?,
    );
    let raw = B64
        .decode(payload)
        .map_err(|e| anyhow::anyhow!("ID token payload is not base64url: {e}"))?;
    serde_json::from_slice(&raw).map_err(|e| anyhow::anyhow!("ID token claims: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://id.example.com/rust-oidc/tid/v2.0";

    fn google_client() -> Client {
        Client::google("client-abc".into(), "secret".into(), "https://h.example")
    }

    fn rust_oidc_client() -> Client {
        Client::rust_oidc(
            ISSUER,
            "client-abc".into(),
            "secret".into(),
            vec!["2".into()],
            "https://h.example",
        )
        .unwrap()
    }

    fn claims(f: &Flow) -> Claims {
        let google = f.provider == Provider::Google;
        Claims {
            iss: if google { GOOGLE_ISSUERS[0] } else { ISSUER }.into(),
            aud: "client-abc".into(),
            exp: u64::MAX,
            sub: "sub-1".into(),
            nonce: Some(f.nonce.clone()),
            email: google.then(|| "a@gmail.com".into()),
            email_verified: google,
            acr: (!google).then(|| "2".into()),
            preferred_username: (!google).then(|| "Alice@example.com".into()),
            oid: (!google).then(|| "oid-1".into()),
        }
    }

    #[test]
    fn pkce_challenge_matches_the_rfc_example() {
        // RFC 7636 Appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_valid_token_names_the_account() {
        let f = Flow::new(Provider::Google);
        let v = google_client().verify(claims(&f), &f).unwrap();
        assert_eq!(v.identity.to_string(), "google:a@gmail.com");
        assert_eq!(v.sub, "sub-1");

        let f = Flow::new(Provider::RustOidc);
        let v = rust_oidc_client().verify(claims(&f), &f).unwrap();
        assert_eq!(v.identity.to_string(), "rust-oidc:alice@example.com");
        assert_eq!(v.sub, "oid-1", "oid outlives re-registering the app");
    }

    #[test]
    fn both_issuers_refuse_a_token_meant_for_something_else() {
        let cases: [fn(&mut Claims); 5] = [
            |c| c.aud = "someone-elses-client".into(),
            |c| c.nonce = Some("a different login".into()),
            |c| c.nonce = None,
            |c| c.exp = 0,
            |c| c.iss = "https://evil.example".into(),
        ];
        for client in [google_client(), rust_oidc_client()] {
            let f = Flow::new(client.provider);
            for (i, spoil) in cases.iter().enumerate() {
                let mut c = claims(&f);
                spoil(&mut c);
                assert!(client.verify(c, &f).is_err(), "case {i}");
            }
        }
    }

    #[test]
    fn google_must_have_verified_the_address() {
        let f = Flow::new(Provider::Google);
        let mut c = claims(&f);
        c.email_verified = false;
        assert!(google_client().verify(c, &f).is_err());
    }

    #[test]
    fn rust_oidc_must_have_seen_a_second_factor() {
        let f = Flow::new(Provider::RustOidc);
        for acr in [None, Some("1".to_string())] {
            let mut c = claims(&f);
            c.acr = acr;
            assert!(rust_oidc_client().verify(c, &f).is_err());
        }
    }

    #[test]
    fn only_the_issuers_own_endpoints_are_used() {
        let url = Url::parse(ISSUER).unwrap();
        let good = Endpoints {
            issuer: ISSUER.into(),
            authorization_endpoint: "https://id.example.com/authorize".into(),
            token_endpoint: "https://id.example.com/token".into(),
        };
        assert!(check_discovered(&good, &url, ISSUER).is_ok());
        let mut bad = good.clone();
        bad.token_endpoint = "http://id.example.com/token".into();
        assert!(check_discovered(&bad, &url, ISSUER).is_err());
        let mut bad = good;
        bad.issuer = "https://id.example.com/rust-oidc/other/v2.0".into();
        assert!(check_discovered(&bad, &url, ISSUER).is_err());
    }

    #[test]
    fn plain_http_is_only_for_loopback() {
        let ok = |u: &str| trustworthy(&Url::parse(u).unwrap());
        assert!(ok("https://id.example.com/x"));
        assert!(ok("http://localhost:8080/x"));
        assert!(ok("http://127.0.0.1:8080/x"));
        assert!(ok("http://[::1]:8080/x"));
        assert!(!ok("http://id.example.com/x"));
        assert!(!ok("http://localhost.evil.example/x"));
    }

    #[test]
    fn a_flow_saved_before_rust_oidc_is_googles() {
        let f: Flow = toml::from_str("state = 's'\nnonce = 'n'\nverifier = 'v'").unwrap();
        assert_eq!(f.provider, Provider::Google);
    }

    #[tokio::test]
    async fn authorize_url_carries_the_flow_and_escapes_the_redirect() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let f = Flow::new(Provider::Google);
        let url = google_client()
            .authorize_url(&reqwest::Client::new(), &f)
            .await
            .unwrap();
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains(&format!("state={}", f.state)));
        assert!(url.contains("redirect_uri=https%3A%2F%2Fh.example%2Fwebshell%2Foauth%2Fcallback"));
        assert!(url.contains("scope=openid%20email%20profile"));
    }
}
