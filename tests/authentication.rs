//! End-to-end checks for `authentication.toml`: a real server, and a fake
//! rust-oidc issuer whose answers each test chooses.

use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use reqwest::header::{CONTENT_SECURITY_POLICY, COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Client, Url};
use serde_json::{json, Value};
use tokio::time::{sleep, Instant};

const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const LOCAL: &str = "[[local]]\nuser = 'alice'\npassword = 'pw'\n";
const NO_MFA: &str = "require_mfa = false\n";

struct TestServer {
    child: Child,
    http: String,
    dir: std::path::PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn scratch() -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("webshell-authn-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

impl TestServer {
    async fn start(authentication: &str) -> Self {
        let port = free_port();
        let dir = scratch();
        let http = format!("http://127.0.0.1:{port}");
        std::fs::write(
            dir.join("config.toml"),
            format!(
                "[network]\nbind = '127.0.0.1:{port}'\npublic_base_url = '{http}'\n\
                 [auth]\nsession_path = 'sessions.toml'\n[mfa]\nremember_device = true\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("authentication.toml"), authentication).unwrap();
        let mut server = TestServer {
            child: spawn(&dir),
            http,
            dir,
        };
        server.ready().await;
        server
    }

    async fn ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while client().get(&self.http).send().await.is_err() {
            assert!(Instant::now() < deadline, "test server did not start");
            sleep(Duration::from_millis(25)).await;
        }
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    async fn restart_with(&mut self, authentication: &str) {
        self.stop();
        std::fs::write(self.dir.join("authentication.toml"), authentication).unwrap();
        self.child = spawn(&self.dir);
        self.ready().await;
    }

    async fn get(&self, path: &str, cookie: &str) -> Reply {
        reply(client().get(self.url(path)).header(COOKIE, cookie), cookie).await
    }

    async fn post(&self, path: &str, cookie: &str, form: &[(&str, &str)]) -> Reply {
        let request = client().post(self.url(path)).header(COOKIE, cookie);
        reply(request.form(form), cookie).await
    }

    fn url(&self, path: &str) -> String {
        format!("{}/webshell{path}", self.http)
    }

    async fn password(&self, user: &str, password: &str) -> Reply {
        let page = self.get("/login", "").await;
        let form = [
            ("csrf", page.csrf().as_str()),
            ("username", user),
            ("password", password),
        ]
        .map(|(k, v)| (k, v.to_string()));
        let form: Vec<_> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        self.post("/login/local", &page.cookie, &form).await
    }

    /// Begin at rust-oidc. Returns the session and the authorize URL.
    async fn begin(&self) -> (String, Reply) {
        let page = self.get("/login", "").await;
        let csrf = page.csrf();
        let started = self
            .post("/oauth/start/rust-oidc", &page.cookie, &[("csrf", &csrf)])
            .await;
        (page.cookie, started)
    }

    /// Sign in at the fake issuer, which puts `claims` in the ID token.
    async fn rust_oidc(&self, issuer: &Issuer, claims: Value) -> Reply {
        let (cookie, started) = self.begin().await;
        let query = query(&started.location);
        assert_eq!(query["acr_values"], "2");
        assert!(!query.contains_key("prompt"), "the issuer's session counts");
        issuer.answer(&query["nonce"], claims);
        let back = format!("/oauth/callback/rust-oidc?code=c&state={}", query["state"]);
        self.get(&back, &cookie).await
    }
}

fn spawn(dir: &std::path::Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_webshell"))
        .args(["run", "-c"])
        .arg(dir.join("config.toml"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start test server")
}

struct Reply {
    location: String,
    cookie: String,
    csp: String,
    /// The whole `Set-Cookie` that remembers the login method, if sent.
    method: String,
    body: String,
}

impl Reply {
    fn csrf(&self) -> String {
        let needle = "name=\"csrf\" value=\"";
        let start = self.body.find(needle).expect("csrf") + needle.len();
        self.body[start..].split('"').next().unwrap().to_string()
    }
    fn seed(&self) -> String {
        let needle = "name=\"seed\" value=\"";
        let start = self.body.find(needle).expect("seed") + needle.len();
        self.body[start..].split('"').next().unwrap().to_string()
    }
    fn logged_in(&self) -> bool {
        self.location == "/webshell/private/"
    }
}

async fn reply(request: reqwest::RequestBuilder, cookie: &str) -> Reply {
    let r = request.send().await.unwrap();
    let header = |name| {
        r.headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default()
    };
    let cookie = r
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap())
        .find(|v| v.starts_with("webshell_sid="))
        .unwrap_or(cookie)
        .to_string();
    let method = r
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("webshell_method="))
        .unwrap_or_default()
        .to_string();
    Reply {
        method,
        location: header(LOCATION),
        cookie,
        csp: header(CONTENT_SECURITY_POLICY),
        body: r.text().await.unwrap(),
    }
}

fn client() -> Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn query(url: &str) -> std::collections::HashMap<String, String> {
    Url::parse(url)
        .unwrap_or_else(|e| panic!("{url:?}: {e}"))
        .query_pairs()
        .into_owned()
        .collect()
}

#[derive(Clone)]
struct Issuer {
    origin: String,
    claims: Arc<Mutex<Value>>,
}

impl Issuer {
    async fn start() -> Issuer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = Issuer {
            origin: format!("http://{}", listener.local_addr().unwrap()),
            claims: Arc::default(),
        };
        let app = Router::new()
            .route(
                "/tid/v2.0/.well-known/openid-configuration",
                get(|State(i): State<Issuer>| async move {
                    Json(json!({
                        "issuer": format!("{}/tid/v2.0", i.origin),
                        "authorization_endpoint": format!("{}/authorize", i.origin),
                        "token_endpoint": format!("{}/token", i.origin),
                    }))
                }),
            )
            .route(
                "/token",
                post(
                    |State(i): State<Issuer>, Form(f): Form<Vec<(String, String)>>| async move {
                        let has = |k: &str, v: &str| f.iter().any(|(a, b)| a == k && b == v);
                        assert!(has("client_secret", "secret") && has("code", "c"));
                        let claims = i.claims.lock().unwrap().to_string();
                        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                        Json(json!({ "id_token": format!("h.{}.s", b64.encode(claims)) }))
                    },
                ),
            )
            .with_state(issuer.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        issuer
    }

    fn answer(&self, nonce: &str, extra: Value) {
        let mut claims = json!({
            "iss": format!("{}/tid/v2.0", self.origin),
            "aud": "app",
            "exp": 4102444800u64,
            "nonce": nonce,
            "sub": "pairwise",
            "oid": "oid-1",
            "acr": "2",
            "preferred_username": "Alice@example.com",
        });
        let extra = extra.as_object().unwrap().clone();
        claims.as_object_mut().unwrap().extend(extra);
        *self.claims.lock().unwrap() = claims;
    }

    fn config(&self) -> String {
        rust_oidc_config(&self.origin)
    }
}

fn rust_oidc_config(origin: &str) -> String {
    format!(
        "[rust-oidc]\nissuer = '{origin}/tid/v2.0'\nclient_id = 'app'\n\
         client_secret = 'secret'\nuser = 'alice@example.com'\n"
    )
}

#[tokio::test]
async fn rust_oidc_lets_in_its_one_user_with_a_second_factor() {
    let issuer = Issuer::start().await;
    let server = TestServer::start(&issuer.config()).await;

    let ok = server.rust_oidc(&issuer, json!({})).await;
    assert!(ok.logged_in(), "no code asked for: {}", ok.body);
    let page = server.get("/private/", &ok.cookie).await;
    assert!(page.body.contains("rust-oidc:alice@example.com"));

    for (why, claims) in [
        ("password only", json!({"acr": "1"})),
        ("no level at all", json!({"acr": null})),
        (
            "someone else",
            json!({"preferred_username": "bob@example.com"}),
        ),
        ("another app's token", json!({"aud": "other"})),
        ("another login's token", json!({"nonce": "other"})),
        ("the name moved to a new account", json!({"oid": "oid-2"})),
    ] {
        let refused = server.rust_oidc(&issuer, claims).await;
        assert!(!refused.logged_in(), "{why}");
        assert!(refused.body.contains("class=\"error\""), "{why}");
        let page = server.get("/private/", &refused.cookie).await;
        assert!(
            page.body.is_empty() || !page.body.contains("xterm"),
            "{why}"
        );
    }
}

#[tokio::test]
async fn one_issuers_callback_cannot_finish_the_others_login() {
    let issuer = Issuer::start().await;
    let server = TestServer::start(&format!(
        "{}[google]\nclient_id = 'g'\nclient_secret = 's'\n[[google.user]]\nuser = 'a@x.y'\n",
        issuer.config()
    ))
    .await;
    let (cookie, started) = server.begin().await;
    let state = &query(&started.location)["state"];
    let crossed = server
        .get(&format!("/oauth/callback?code=c&state={state}"), &cookie)
        .await;
    assert!(crossed.body.contains("did not complete"));
}

#[tokio::test]
async fn an_issuer_that_is_down_does_not_take_local_login_with_it() {
    let dead = format!("http://127.0.0.1:{}", free_port());
    let server = TestServer::start(&format!(
        "default_provider = 'rust-oidc'\n{LOCAL}{NO_MFA}{}",
        rust_oidc_config(&dead)
    ))
    .await;

    let page = server.get("/login", "").await;
    assert!(page
        .body
        .contains("action=\"/webshell/oauth/start/rust-oidc\""));
    assert!(!page.body.contains("login/local"), "one method at a time");
    assert!(!page.body.contains("oauth/start\""), "google is absent");
    assert!(page.csp.contains(&format!("form-action 'self' {dead};")));

    let (_, started) = server.begin().await;
    assert!(started.body.contains("not available"));
    assert!(started
        .body
        .contains("href=\"/webshell/login?method=local\""));
    assert!(server.password("alice", "pw").await.logged_in());
}

#[tokio::test]
async fn a_configured_seed_cannot_be_enrolled_over() {
    let server = TestServer::start(&format!("{LOCAL}mfa_seed = '{SEED}'\n")).await;
    let half = server.password("alice", "pw").await;
    assert_eq!(half.location, "/webshell/mfa");

    let page = server.get("/mfa", &half.cookie).await;
    assert!(!page.body.contains("name=\"seed\""), "no QR enrollment");
    assert!(page.body.contains("name=\"remember\""));

    // An attacker with the password offers a seed of their own, and the right
    // code for it.
    let theirs = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let forged = server
        .post(
            "/mfa",
            &half.cookie,
            &[
                ("csrf", &page.csrf()),
                ("seed", theirs),
                ("otp", &code(theirs)),
            ],
        )
        .await;
    assert!(!forged.logged_in());
    assert!(!server.dir.join("enrollment.toml").exists());

    let right = server
        .post(
            "/mfa",
            &half.cookie,
            &[
                ("csrf", &page.csrf()),
                ("otp", &code(SEED)),
                ("remember", "1"),
            ],
        )
        .await;
    assert!(right.logged_in(), "{}", right.body);
    // The device was recorded, and is listed against the configured seed.
    let devices = server.get("/private/api/devices", &right.cookie).await;
    assert!(devices.body.contains("\"window_days\":30"));
    assert!(devices.body.contains("\"id\""), "{}", devices.body);
}

#[tokio::test]
async fn every_login_sees_the_same_share_links() {
    let issuer = Issuer::start().await;
    let server = TestServer::start(&format!("{LOCAL}{NO_MFA}{}", issuer.config())).await;
    let local = server.password("alice", "pw").await;
    let csrf = {
        let page = server.get("/private/", &local.cookie).await;
        page.csrf()
    };
    server
        .post(
            "/private/api/share",
            &local.cookie,
            &[
                ("csrf", &csrf),
                ("index", "3"),
                ("ttl_secs", "600"),
                ("note", "from-local"),
            ],
        )
        .await;
    let oidc = server.rust_oidc(&issuer, json!({})).await;
    let shares = server.get("/private/api/shares", &oidc.cookie).await;
    assert!(shares.body.contains("from-local"), "{}", shares.body);
}

#[tokio::test]
async fn disabling_an_account_ends_its_saved_session() {
    let bob = "[[local]]\nuser = 'bob'\npassword = 'pw'\n";
    let both = format!("{LOCAL}{NO_MFA}{bob}{NO_MFA}");
    let mut server = TestServer::start(&both).await;
    let alice = server.password("alice", "pw").await.cookie;
    let bob_session = server.password("bob", "pw").await.cookie;

    server
        .restart_with(&format!("{LOCAL}{NO_MFA}{bob}{NO_MFA}enabled = false\n"))
        .await;
    assert!(server.get("/private/", &alice).await.body.contains("xterm"));
    let refused = server.get("/private/", &bob_session).await;
    assert!(!refused.body.contains("xterm"));
    assert!(!server.password("bob", "pw").await.logged_in());
    let saved = std::fs::read_to_string(server.dir.join("sessions.toml")).unwrap();
    assert!(!saved.contains("local:bob"), "{saved}");
}

fn webshell(args: &[&str], dir: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_webshell"))
        .args(args)
        .current_dir(dir)
        .env_remove("WEBSHELL_CONFIG")
        .output()
        .unwrap()
}

#[test]
fn genconfig_and_validate_cover_the_logins() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch();
    assert!(webshell(&["genconfig"], &dir).status.success());
    let path = dir.join("authentication.toml");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(
        !webshell(&["genconfig"], &dir).status.success(),
        "no clobber"
    );

    let empty = webshell(&["validate"], &dir);
    assert!(!empty.status.success());
    let said = String::from_utf8_lossy(&empty.stderr).into_owned();
    assert!(said.contains("nobody could log in"), "{said}");

    std::fs::write(&path, LOCAL).unwrap();
    assert!(webshell(&["validate"], &dir).status.success());
    std::fs::write(&path, format!("{LOCAL}password_hash = 'x'\n")).unwrap();
    assert!(!webshell(&["validate"], &dir).status.success());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What an authenticator holding `seed` shows now. Not the server's own code,
/// which a test should not share.
fn code(seed: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut key = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in seed.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            _ => c - b'2' + 26,
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((acc >> bits) as u8);
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&key).unwrap();
    mac.update(&(now / 30).to_be_bytes());
    let d = mac.finalize().into_bytes();
    let o = (d[19] & 15) as usize;
    let n = u32::from_be_bytes(d[o..o + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", n % 1_000_000)
}

#[tokio::test]
async fn the_login_page_shows_one_method_and_switches_to_the_others() {
    let google =
        "[google]\nclient_id = 'c'\nclient_secret = 's'\n[[google.user]]\nuser = 'a@x.y'\n";
    let (local, start) = (
        "action=\"/webshell/login/local\"",
        "action=\"/webshell/oauth/start\"",
    );
    let server = TestServer::start(&format!("default_provider = 'google'\n{LOCAL}{google}")).await;

    for path in [
        "/login",
        "/login?method=google",
        "/login?method=rust-oidc",
        "/login?method=%3Cb%3E",
    ] {
        let page = server.get(path, "").await.body;
        assert!(
            page.contains(start) && !page.contains(local),
            "{path}: {page}"
        );
        assert!(
            page.contains("href=\"/webshell/login?method=local\""),
            "{path}: {page}"
        );
        assert!(
            !page.contains("method=rust-oidc"),
            "not configured, so not offered"
        );
    }
    let page = server.get("/login?method=local", "").await.body;
    assert!(page.contains(local) && !page.contains(start), "{page}");
    assert!(
        page.contains("href=\"/webshell/login?method=google\""),
        "{page}"
    );

    // A failed login stays on the method that was used.
    let page = server.password("alice", "wrong").await.body;
    assert!(
        page.contains("Wrong username or password") && page.contains(local),
        "{page}"
    );

    // Nothing to switch to.
    let server = TestServer::start(LOCAL).await;
    assert!(!server.get("/login", "").await.body.contains("popover="));
    assert!(!server
        .get("/login", "")
        .await
        .body
        .contains("Switch login method"));
}

#[tokio::test]
async fn setup_keeps_the_key_already_scanned() {
    let server = TestServer::start(LOCAL).await;
    let half = server.password("alice", "pw").await;
    let page = server.get("/mfa", &half.cookie).await;
    let (csrf, seed) = (page.csrf(), page.seed());
    // The QR, the key as text and the code box share one screen.
    assert!(page.body.contains("<svg") && page.body.contains("name=\"otp\""));
    assert!(page.body.contains(&format!("id=\"seed\">{seed}</code>")));
    assert_eq!(server.get("/mfa", &half.cookie).await.seed(), seed);

    // As the page's script does it: JSON, so nothing is drawn again.
    let ask = |otp: String| {
        let form = [("csrf", csrf.clone()), ("seed", seed.clone()), ("otp", otp)];
        let request = client()
            .post(server.url("/mfa"))
            .header(COOKIE, &half.cookie)
            .header("accept", "application/json")
            .form(&form);
        reply(request, &half.cookie)
    };
    let wrong: Value = serde_json::from_str(&ask("000000".into()).await.body).unwrap();
    assert!(wrong["error"].as_str().unwrap().contains("not right"));

    // Without a script: the same page again, with the same key.
    let form = [("csrf", csrf.as_str()), ("seed", &seed), ("otp", "000000")];
    let wrong = server.post("/mfa", &half.cookie, &form).await;
    assert!(wrong.body.contains("not right"));
    assert_eq!(wrong.seed(), seed);
    let saved = std::fs::read_to_string(server.dir.join("sessions.toml")).unwrap();
    assert!(
        !saved.contains(&seed),
        "an unfinished key stays off the disk"
    );

    let right = ask(code(&seed)).await;
    let body: Value = serde_json::from_str(&right.body).unwrap();
    assert_eq!(body["next"], "/webshell/private/");
    let inside = server.get("/private/", &right.cookie).await;
    assert!(inside.location.is_empty() && inside.body.contains("xterm"));

    // Each new login that has not finished setting up gets its own key.
    let server = TestServer::start(LOCAL).await;
    let half = server.password("alice", "pw").await;
    assert_ne!(server.get("/mfa", &half.cookie).await.seed(), seed);
}

#[tokio::test]
async fn too_many_wrong_codes_end_the_login_over_json_too() {
    let server = TestServer::start(&format!("{LOCAL}mfa_seed = '{SEED}'\n")).await;
    let half = server.password("alice", "pw").await;
    let csrf = server.get("/mfa", &half.cookie).await.csrf();
    for _ in 0..20 {
        let request = client()
            .post(server.url("/mfa"))
            .header(COOKIE, &half.cookie)
            .header("accept", "application/json")
            .form(&[("csrf", csrf.as_str()), ("otp", "000000")]);
        let r = reply(request, &half.cookie).await;
        let body: Value = serde_json::from_str(&r.body).unwrap();
        if body["ended"] == true {
            assert!(body["error"].as_str().unwrap().contains("Too many"));
            let after = server.get("/mfa", &half.cookie).await;
            assert_eq!(after.location, "/webshell/login");
            return;
        }
    }
    panic!("never locked out");
}

#[tokio::test]
async fn a_completed_login_is_what_the_login_page_opens_on_next_time() {
    let issuer = Issuer::start().await;
    let both = format!(
        "default_provider = 'rust-oidc'\n{LOCAL}mfa_seed = '{SEED}'\n{}",
        issuer.config()
    );
    let mut server = TestServer::start(&both).await;
    let local = "action=\"/webshell/login/local\"";

    // Neither looking, nor failing, nor getting half way counts.
    let looked = server.get("/login?method=local", "").await;
    let failed = server.password("alice", "wrong").await;
    let half = server.password("alice", "pw").await;
    for r in [&looked, &failed, &half] {
        assert_eq!(r.method, "");
    }

    let csrf = server.get("/mfa", &half.cookie).await.csrf();
    let otp = code(SEED);
    let form = [("csrf", csrf.as_str()), ("otp", &otp)];
    let done = server.post("/mfa", &half.cookie, &form).await;
    assert!(done.logged_in());
    assert!(done.method.contains("Max-Age=34560000"), "{}", done.method);

    // A fresh session, as after logging out, with just that cookie.
    let remembered = done.method.split(';').next().unwrap();
    assert!(server.get("/login", remembered).await.body.contains(local));
    let switched = server.get("/login?method=rust-oidc", remembered).await;
    assert!(!switched.body.contains(local), "a choice comes first");
    // Not signed by this server: ignored.
    let forged = server.get("/login", "webshell_method=local").await;
    assert!(!forged.body.contains(local));

    // No longer offered: back to the default.
    server.restart_with(&issuer.config()).await;
    let gone = server.get("/login", remembered).await.body;
    assert!(gone.contains("start/rust-oidc") && !gone.contains(local));
}

#[tokio::test]
async fn an_expired_login_page_fails_once_then_works() {
    let server = TestServer::start(&format!("{LOCAL}{NO_MFA}")).await;
    let page = server.get("/login", "").await;
    let form = [("csrf", "stale"), ("username", "alice"), ("password", "pw")];

    // As if the page sat open past its session's life: the server no longer
    // knows the browser's session.
    let expired = server
        .post("/login/local", "webshell_sid=gone", &form)
        .await;
    assert!(expired.body.contains("expired"), "{}", expired.body);
    assert_ne!(expired.cookie, "webshell_sid=gone", "a new session");
    assert_ne!(expired.csrf(), page.csrf());
    // After a failed login, a refresh goes to the page, not back to the POST.
    assert!(expired
        .body
        .contains("data-fresh=\"/webshell/login?method=local\""));
    assert!(
        page.body.contains("data-refresh-after=\"1500000\""),
        "25 minutes"
    );

    let form = [
        ("csrf", expired.csrf()),
        ("username", "alice".into()),
        ("password", "pw".into()),
    ];
    let form: Vec<_> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    assert!(server
        .post("/login/local", &expired.cookie, &form)
        .await
        .logged_in());
}

#[tokio::test]
async fn a_login_page_close_to_expiry_is_replaced_by_a_fresh_one() {
    let issuer = Issuer::start().await;
    let config = format!("{LOCAL}{NO_MFA}{}", issuer.config());
    let mut server = TestServer::start(&config).await;
    // A sign-in begun at the issuer is saved to disk, which lets it be aged.
    let (cookie, _) = server.begin().await;
    assert_eq!(
        server.get("/login", &cookie).await.cookie,
        cookie,
        "still young"
    );

    server.stop();
    let path = server.dir.join("sessions.toml");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let aged: String = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|l| match l.starts_with("created_unix = ") {
            true => format!("created_unix = {}\n", now - 25 * 60),
            false => format!("{l}\n"),
        })
        .collect();
    std::fs::write(&path, aged).unwrap();
    server.restart_with(&config).await;

    let fresh = server.get("/login?method=local", &cookie).await;
    assert_ne!(fresh.cookie, cookie, "25 of 30 minutes gone: a new session");
    let form = [
        ("csrf", fresh.csrf()),
        ("username", "alice".into()),
        ("password", "pw".into()),
    ];
    let form: Vec<_> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    assert!(server
        .post("/login/local", &fresh.cookie, &form)
        .await
        .logged_in());
}
