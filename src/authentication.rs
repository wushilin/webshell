//! Who may log in, and how: `authentication.toml`, or the older
//! `[auth]`/`[google]`/`[local_passwords]` tables of `config.toml`.
//!
//! Both are translated into one [`Logins`] when the server starts, so nothing
//! past this module knows which file an account came from. Everything that can
//! be wrong is refused here, by name, rather than discovered by the first
//! person who tries to sign in.
//!
//! The file is separate from `config.toml` because it is edited by hand and
//! holds credentials, while `config.toml` may be rewritten by webshell itself
//! (which would drop the comments).

use std::path::Path;

use serde::Deserialize;

use crate::config::{Settings, DEFAULT_AUTHENTICATION};
use crate::identity::{Identity, Provider};
use crate::{localauth, oidc, totp};

/// A commented starter file, written by `webshell genconfig`.
pub const SAMPLE: &str = r#"# Who may log in to webshell, and how. Everything here is a credential: keep
# this file mode 0600.
#
# Every login opens the same terminals. `enabled` is optional in every block
# and defaults to true.

# Shown first on the login page: "local", "google" or "rust-oidc".
# Default: the first one enabled, in that order.
# default_provider = "local"

# --- a password webshell checks itself, one block per user ------------------
# [[local]]
# user = "alice"
# password_hash = "$argon2id$..."   # from: webshell passwd alice
# # password = "..."                # or in the clear; exactly one of the two
# # mfa_seed = "BASE32..."          # omit to set up by QR code at first login
# # require_mfa = true

# --- Google -----------------------------------------------------------------
# Redirect URI: <public_base_url>/webshell/oauth/callback
# [google]
# client_id = "....apps.googleusercontent.com"
# client_secret = "GOCSPX-..."
#
# [[google.user]]
# user = "alice@gmail.com"
# # mfa_seed = "BASE32..."
# # require_mfa = true              # false: rely on Google's own 2-Step
#                                   # Verification, which webshell cannot check

# --- rust-oidc, which does its own MFA --------------------------------------
# Redirect URI (platform "web"):
#   <public_base_url>/webshell/oauth/callback/rust-oidc
# [rust-oidc]
# issuer = "https://id.example.com/rust-oidc/<tenant id>/v2.0"
# client_id = "..."
# client_secret = "..."
# user = "alice@example.com"        # the one account let in
# # mfa_acr_values = ["2"]          # "2" is a password and a second factor
"#;

fn yes() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct File {
    default_provider: Option<Provider>,
    local: Vec<LocalUser>,
    google: Option<Google>,
    #[serde(rename = "rust-oidc")]
    rust_oidc: Option<RustOidc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalUser {
    user: String,
    password: Option<String>,
    password_hash: Option<String>,
    mfa_seed: Option<String>,
    #[serde(default = "yes")]
    require_mfa: bool,
    #[serde(default = "yes")]
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Google {
    client_id: Option<String>,
    client_secret: Option<String>,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    user: Vec<GoogleUser>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoogleUser {
    user: String,
    mfa_seed: Option<String>,
    #[serde(default = "yes")]
    require_mfa: bool,
    #[serde(default = "yes")]
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RustOidc {
    issuer: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    user: Option<String>,
    #[serde(default = "default_acr_values")]
    mfa_acr_values: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

fn default_acr_values() -> Vec<String> {
    vec!["2".into()]
}

/// The second factor webshell asks an account for, after the first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mfa {
    /// None: the operator waived it, or the issuer has already proved it.
    Off,
    /// A code, against the secret enrolled by QR at first login.
    Enrolled,
    /// A code, against this seed from the configuration.
    Seed(String),
}

#[derive(Clone, Debug)]
pub struct Account {
    pub identity: Identity,
    /// Local accounts only: a hash, or a literal password.
    pub password: Option<String>,
    pub mfa: Mfa,
}

/// Every way in, fully checked.
#[derive(Default)]
pub struct Logins {
    /// Only accounts that may log in; a disabled one is not here.
    accounts: Vec<Account>,
    /// What the login page offers, the default first.
    pub methods: Vec<Provider>,
    google: Option<oidc::Client>,
    rust_oidc: Option<oidc::Client>,
}

impl Logins {
    /// Load from `authentication.toml` when there is one, else from the older
    /// tables in `config.toml`.
    pub fn load(s: &Settings, config_dir: &Path) -> anyhow::Result<Logins> {
        let path = config_dir.join(&s.auth.authentication_path);
        if !path.exists() {
            if s.auth.authentication_path != DEFAULT_AUTHENTICATION {
                anyhow::bail!("auth.authentication_path: {} not found", path.display());
            }
            return Logins::from_settings(s).map_err(|e| {
                anyhow::anyhow!(
                    "{e}\n(there is no {}, so config.toml was used)",
                    path.display()
                )
            });
        }
        if !s.auth.users.is_empty() || !s.local_passwords.is_empty() || !s.google.is_empty() {
            anyhow::bail!(
                "logins are defined both in {} and in the config file; remove auth.users, \
                 [google] and [local_passwords] from the config file",
                path.display()
            );
        }
        if !s.mfa.required {
            anyhow::bail!(
                "mfa.required = false has no effect with {}; set require_mfa = false on each \
                 user there instead",
                path.display()
            );
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        warn_if_readable(&path);
        Logins::parse(&text, s.public_base())
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
    }

    fn parse(text: &str, base: Option<&str>) -> anyhow::Result<Logins> {
        let file: File = toml::from_str(text)?;
        let mut logins = Logins::default();

        for u in file.local.iter().filter(|u| u.enabled) {
            let identity = identity(Provider::Local, &u.user, "[[local]]")?;
            let password = local_password(u).map_err(|e| anyhow::anyhow!("{identity}: {e}"))?;
            let mfa = mfa(&identity, u.require_mfa, u.mfa_seed.as_deref())?;
            if mfa == Mfa::Off {
                tracing::warn!("{identity} has no second factor: its password alone opens a shell");
            }
            logins.add(identity, Some(password), mfa)?;
        }

        if let Some(g) = file.google.filter(|g| g.enabled) {
            for u in g.user.iter().filter(|u| u.enabled) {
                let identity = identity(Provider::Google, &u.user, "[[google.user]]")?;
                let mfa = mfa(&identity, u.require_mfa, u.mfa_seed.as_deref())?;
                if mfa == Mfa::Off {
                    tracing::warn!(
                        "{identity} relies on Google for its second factor, which webshell \
                         cannot check; keep 2-Step Verification on for that account"
                    );
                }
                logins.add(identity, None, mfa)?;
            }
            if !logins.has_account(Provider::Google) {
                anyhow::bail!("[google] has no enabled user; add a [[google.user]] block");
            }
            logins.google = Some(oidc::Client::google(
                required(g.client_id, "[google] client_id")?,
                required(g.client_secret, "[google] client_secret")?,
                base_url(base, Provider::Google)?,
            ));
        }

        if let Some(r) = file.rust_oidc.filter(|r| r.enabled) {
            let user = required(r.user, "[rust-oidc] user")?;
            let identity = identity(Provider::RustOidc, &user, "[rust-oidc]")?;
            logins.add(identity, None, Mfa::Off)?;
            logins.rust_oidc = Some(oidc::Client::rust_oidc(
                &required(r.issuer, "[rust-oidc] issuer")?,
                required(r.client_id, "[rust-oidc] client_id")?,
                required(r.client_secret, "[rust-oidc] client_secret")?,
                r.mfa_acr_values,
                base_url(base, Provider::RustOidc)?,
            )?);
        }

        logins.methods = [Provider::Local, Provider::Google, Provider::RustOidc]
            .into_iter()
            .filter(|p| logins.has_account(*p))
            .collect();
        if logins.methods.is_empty() {
            anyhow::bail!("no login is enabled, so nobody could log in");
        }
        if let Some(default) = file.default_provider {
            if !logins.methods.contains(&default) {
                anyhow::bail!("default_provider {:?} is not enabled", default.as_str());
            }
            // Stable, so the others keep their order.
            logins.methods.sort_by_key(|m| *m != default);
        }
        Ok(logins)
    }

    /// The older tables, with their old meaning.
    fn from_settings(s: &Settings) -> anyhow::Result<Logins> {
        crate::identity::validate(&s.auth.users)?;
        let mut methods = Vec::new();
        for name in &s.auth.login_methods {
            match name.trim().to_lowercase().as_str() {
                "local" => methods.push(Provider::Local),
                "google" => methods.push(Provider::Google),
                other => tracing::error!("unknown login method {other:?}; ignoring it"),
            }
        }

        let mut logins = Logins::default();
        for identity in &s.auth.users {
            if !methods.contains(&identity.provider()) {
                continue;
            }
            let wanted = identity.to_string();
            logins.accounts.push(Account {
                identity: identity.clone(),
                password: s
                    .local_passwords
                    .iter()
                    .find(|(k, _)| k.trim().to_lowercase() == wanted)
                    .map(|(_, v)| v.clone()),
                mfa: if s.mfa.required {
                    Mfa::Enrolled
                } else {
                    Mfa::Off
                },
            });
        }
        if logins.has_account(Provider::Local) {
            logins.methods.push(Provider::Local);
        }
        if methods.contains(&Provider::Google) {
            logins.google = Some(oidc::Client::google(
                required(s.google.client_id.clone(), "google.client_id")?,
                required(s.google.client_secret.clone(), "google.client_secret")?,
                base_url(s.public_base(), Provider::Google)?,
            ));
            logins.methods.push(Provider::Google);
        }
        if logins.methods.is_empty() {
            anyhow::bail!(
                "invalid config: No login methods possible.\n  \
                 local:  needs \"local\" in login_methods and at least one local: user\n  \
                 google: needs \"google\" in login_methods, google.client_id, \
                 google.client_secret and public_base_url"
            );
        }
        Ok(logins)
    }

    /// One local user, no second factor: `webshell simple`.
    pub fn simple(user: &str, password: &str) -> Logins {
        Logins {
            accounts: vec![Account {
                identity: Identity::new(Provider::Local, user),
                password: Some(password.to_string()),
                mfa: Mfa::Off,
            }],
            methods: vec![Provider::Local],
            ..Logins::default()
        }
    }

    fn add(
        &mut self,
        identity: Identity,
        password: Option<String>,
        mfa: Mfa,
    ) -> anyhow::Result<()> {
        if self.account(&identity).is_some() {
            anyhow::bail!("{identity} is listed more than once");
        }
        self.accounts.push(Account {
            identity,
            password,
            mfa,
        });
        Ok(())
    }

    fn has_account(&self, provider: Provider) -> bool {
        self.accounts
            .iter()
            .any(|a| a.identity.provider() == provider)
    }

    /// The account for an identity, if it may log in. Comparison is on the
    /// normalized form, so capitalisation cannot cause a mysterious denial.
    pub fn account(&self, id: &Identity) -> Option<&Account> {
        self.accounts.iter().find(|a| &a.identity == id)
    }

    pub fn offers(&self, provider: Provider) -> bool {
        self.methods.contains(&provider)
    }

    pub fn client(&self, provider: Provider) -> Option<&oidc::Client> {
        match provider {
            Provider::Google => self.google.as_ref(),
            Provider::RustOidc => self.rust_oidc.as_ref(),
            _ => None,
        }
    }

    /// Where our sign-in forms may end up, for the CSP's `form-action`.
    pub fn form_targets(&self) -> String {
        [&self.google, &self.rust_oidc]
            .into_iter()
            .flatten()
            .map(|c| format!(" {}", c.origin()))
            .collect()
    }

    /// Say at startup who can get in and how.
    pub fn log(&self) {
        let names: Vec<_> = self.methods.iter().map(|m| m.as_str()).collect();
        tracing::info!("login methods, default first: {}", names.join(", "));
        for account in &self.accounts {
            tracing::info!("permitted user: {}", account.identity);
        }
        for client in [&self.google, &self.rust_oidc].into_iter().flatten() {
            tracing::info!(
                "{} sign-in redirect URI: {}",
                client.provider.as_str(),
                client.redirect_uri
            );
        }
    }
}

fn identity(provider: Provider, user: &str, place: &str) -> anyhow::Result<Identity> {
    if user.trim().is_empty() {
        anyhow::bail!("{place}: user is empty");
    }
    Ok(Identity::new(provider, user))
}

fn required(value: Option<String>, name: &str) -> anyhow::Result<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow::anyhow!("{name} is required"))
}

fn base_url(base: Option<&str>, provider: Provider) -> anyhow::Result<&str> {
    base.ok_or_else(|| {
        anyhow::anyhow!(
            "network.public_base_url is required for {} sign-in: the redirect URI is derived \
             from it",
            provider.as_str()
        )
    })
}

/// The one password an account has. The two keys say which kind it is, and a
/// value of the other kind is refused: a hash taken for a literal password
/// would let anyone who has read this file log in by typing it.
fn local_password(u: &LocalUser) -> anyhow::Result<String> {
    match (&u.password, &u.password_hash) {
        (Some(p), None) if p.trim().is_empty() => anyhow::bail!("password is empty"),
        (Some(p), None) if localauth::looks_hashed(p) => {
            anyhow::bail!("password looks like a hash; use password_hash for it")
        }
        (Some(p), None) => Ok(p.clone()),
        (None, Some(h)) if !localauth::looks_hashed(h) => anyhow::bail!(
            "password_hash is not a hash; make one with: webshell passwd {}",
            u.user
        ),
        (None, Some(h)) => {
            // An unusable hash is an error here, not a failed login later.
            localauth::verify(h, "")
                .map_err(|e| anyhow::anyhow!("password_hash cannot be used: {e}"))?;
            Ok(h.clone())
        }
        (Some(_), Some(_)) => anyhow::bail!("set password or password_hash, not both"),
        (None, None) => anyhow::bail!("needs a password or a password_hash"),
    }
}

fn mfa(identity: &Identity, require: bool, seed: Option<&str>) -> anyhow::Result<Mfa> {
    match (require, seed) {
        (true, None) => Ok(Mfa::Enrolled),
        (false, None) => Ok(Mfa::Off),
        (false, Some(_)) => {
            anyhow::bail!("{identity}: require_mfa = false contradicts its mfa_seed; remove one")
        }
        (true, Some(seed)) if totp::valid_seed(seed) => Ok(Mfa::Seed(seed.to_string())),
        (true, Some(_)) => anyhow::bail!(
            "{identity}: mfa_seed must be base32 (A-Z, 2-7) and at least 26 characters"
        ),
    }
}

/// The file holds passwords, seeds and client secrets, and is written by hand,
/// so nothing else would notice that it is open to other accounts.
fn warn_if_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                "{} is open to other accounts (mode {mode:04o}) and holds credentials; \
                 run: chmod 600 {0}",
                path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: Option<&str> = Some("https://shell.example.com");
    const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const GOOGLE: &str = "[google]\nclient_id = 'id'\nclient_secret = 's'\n";
    const OIDC: &str = "[rust-oidc]\nissuer = 'https://id.example.com/t/v2.0'\n\
                        client_id = 'id'\nclient_secret = 's'\nuser = 'A@example.com'\n";

    fn parse(text: &str) -> anyhow::Result<Logins> {
        Logins::parse(text, BASE)
    }

    fn error(text: &str) -> String {
        match parse(text) {
            Ok(_) => panic!("accepted: {text}"),
            Err(e) => e.to_string(),
        }
    }

    fn id(s: &str) -> Identity {
        s.parse().unwrap()
    }

    #[test]
    fn the_default_provider_comes_first() {
        let text = format!(
            "default_provider = 'google'\n[[local]]\nuser = 'a'\npassword = 'p'\n\
             {GOOGLE}[[google.user]]\nuser = 'a@x.y'\n{OIDC}"
        );
        assert_eq!(
            parse(&text).unwrap().methods,
            [Provider::Google, Provider::Local, Provider::RustOidc]
        );
        let unset = text.replace("default_provider = 'google'", "");
        assert_eq!(parse(&unset).unwrap().methods[0], Provider::Local);
        let off = text.replace("[google]\n", "[google]\nenabled = false\n");
        assert!(error(&off).contains("default_provider"));
    }

    #[test]
    fn each_account_says_what_second_factor_it_needs() {
        let l = parse(&format!(
            "[[local]]\nuser = 'seeded'\npassword = 'p'\nmfa_seed = '{SEED}'\n\
             [[local]]\nuser = 'enrolls'\npassword = 'p'\n\
             {GOOGLE}[[google.user]]\nuser = 'g@x.y'\nrequire_mfa = false\n{OIDC}"
        ))
        .unwrap();
        let mfa = |who: &str| l.account(&id(who)).unwrap().mfa.clone();
        assert_eq!(mfa("local:seeded"), Mfa::Seed(SEED.into()));
        assert_eq!(mfa("local:enrolls"), Mfa::Enrolled);
        assert_eq!(mfa("google:g@x.y"), Mfa::Off);
        assert_eq!(mfa("rust-oidc:a@example.com"), Mfa::Off);
    }

    #[test]
    fn a_disabled_account_is_not_an_account() {
        let l = parse(
            "[[local]]\nuser = 'a'\npassword = 'p'\n\
             [[local]]\nuser = 'b'\npassword = 'p'\nenabled = false\n",
        )
        .unwrap();
        assert!(l.account(&id("local:A")).is_some());
        assert!(l.account(&id("local:b")).is_none());
    }

    #[test]
    fn contradictions_and_gaps_are_refused() {
        let local = |rest: &str| error(&format!("[[local]]\nuser = 'a'\n{rest}"));
        assert!(local("").contains("needs a password"));
        assert!(local("password = ''").contains("empty"));
        assert!(local("password = 'p'\npassword_hash = '$2b$x'").contains("not both"));
        assert!(local("password = '$argon2id$v=19$x'").contains("looks like a hash"));
        assert!(local("password_hash = 'plain'").contains("not a hash"));
        assert!(local("password_hash = '$6$salt$hash'").contains("cannot be used"));
        assert!(local("password = 'p'\nmfa_seed = 'afafawfawef'").contains("base32"));
        assert!(local(&format!(
            "password = 'p'\nrequire_mfa = false\nmfa_seed = '{SEED}'"
        ))
        .contains("contradicts"));
        assert!(local("password = 'p'\nusername = 'b'").contains("unknown field"));
        let twice = "[[local]]\nuser = 'a'\npassword = 'p'\n";
        assert!(
            error(&format!("{twice}{}", twice.replace("'a'", "'A'"))).contains("more than once")
        );
        assert!(error("").contains("nobody could log in"));
        assert!(error(SAMPLE).contains("nobody could log in"));
        assert!(error(GOOGLE).contains("no enabled user"));
        assert!(error("[google]\n[[google.user]]\nuser = 'a@x.y'").contains("client_id"));
    }

    #[test]
    fn rust_oidc_needs_one_user_and_a_trustworthy_issuer() {
        assert!(parse(OIDC).is_ok());
        assert!(error(&OIDC.replace("user = 'A@example.com'", "")).contains("user"));
        assert!(error(&OIDC.replace("https:", "http:")).contains("https"));
        assert!(parse(&OIDC.replace("https://id.example.com", "http://127.0.0.1:80")).is_ok());
        assert!(error(&format!("{OIDC}mfa_acr_values = []")).contains("mfa_acr_values"));
        assert!(Logins::parse(OIDC, None).is_err(), "no redirect URI");
    }

    #[test]
    fn the_sample_is_valid_once_uncommented() {
        // Only the `# key = ` / `# [table]` lines, not the prose.
        let text: String = SAMPLE
            .lines()
            .filter_map(|l| l.strip_prefix("# "))
            .filter(|l| l.starts_with('[') || l.split(' ').nth(1) == Some("="))
            .map(|l| format!("{l}\n"))
            .collect::<String>()
            .replace("$argon2id$...", &localauth::hash("p").unwrap());
        let l = parse(&text).unwrap();
        assert_eq!(l.methods.len(), 3, "{text}");
    }

    #[test]
    fn the_older_tables_keep_their_meaning() {
        let s: Settings = toml::from_str(
            "[auth]\nusers = ['local:a', 'google:a@x.y']\n[local_passwords]\n'local:A' = 'p'\n",
        )
        .unwrap();
        let l = Logins::from_settings(&s).unwrap();
        assert_eq!(l.methods, [Provider::Local]);
        let a = l.account(&id("local:a")).unwrap();
        assert_eq!(a.password.as_deref(), Some("p"));
        assert_eq!(a.mfa, Mfa::Enrolled);
        assert!(l.account(&id("google:a@x.y")).is_none(), "method not on");
        assert!(Logins::from_settings(&Settings::default()).is_err());
    }

    #[test]
    fn two_sources_of_logins_are_refused() {
        let dir =
            std::env::temp_dir().join(format!("webshell-auth-{}", crate::config::random_token(6)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(DEFAULT_AUTHENTICATION),
            "[[local]]\nuser = 'a'\npassword = 'p'\n",
        )
        .unwrap();
        let load = |text: &str| Logins::load(&toml::from_str(text).unwrap(), &dir);
        assert!(load("").is_ok());
        assert!(load("[auth]\nusers = ['local:b']").is_err());
        assert!(load("[local_passwords]\n'local:b' = 'p'").is_err());
        assert!(load("[google]\nclient_id = 'x'").is_err());
        assert!(load("[mfa]\nrequired = false").is_err());
        assert!(load("[auth]\nauthentication_path = 'nope.toml'").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
