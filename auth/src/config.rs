//! Configuration builders for [`crate::VaelspireAuthServiceProvider`].

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use neotales_laravel_auth_core::{AuthStore, Id};
use neotales_laravel_auth_engine::{Policy, Secret};
use zeroize::Zeroizing;

/// Default Vaelspire session cookie name.
pub const DEFAULT_SESSION_COOKIE: &str = "neotales.session";
/// Default Vaelspire double-submit CSRF cookie name.
pub const DEFAULT_CSRF_COOKIE: &str = "neotales.csrf";

/// Where `neotales-laravel-auth` obtains its persisted [`AuthStore`].
#[derive(Clone)]
pub enum StoreSource {
    /// Open/migrate a file-backed SQLite database using [`neotales_laravel_auth_store_sqlite`].
    #[cfg(feature = "sqlite")]
    SqlitePath(PathBuf),
    /// Open/migrate an isolated `:memory:` SQLite database.
    #[cfg(feature = "sqlite")]
    SqliteMemory,
    /// Reuse a SQLite pool managed by [`neotales_laravel_dbapi::DbapiManager`].
    #[cfg(feature = "sqlite")]
    FromDbapi {
        /// Connection name in `DbapiConfig`, or `None` for the default connection.
        connection: Option<String>,
    },
    /// Reuse a [`neotales_dbapi_postgres::PostgresPool`] and run auth migrations against it.
    #[cfg(feature = "postgres")]
    Postgres(neotales_dbapi_postgres::PostgresPool),
    /// Use a caller-supplied [`AuthStore`] directly.
    Custom(Arc<dyn AuthStore>),
}

impl fmt::Debug for StoreSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "sqlite")]
            Self::SqlitePath(path) => f.debug_tuple("SqlitePath").field(path).finish(),
            #[cfg(feature = "sqlite")]
            Self::SqliteMemory => f.write_str("SqliteMemory"),
            #[cfg(feature = "sqlite")]
            Self::FromDbapi { connection } => f
                .debug_struct("FromDbapi")
                .field("connection", connection)
                .finish(),
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => f.debug_tuple("Postgres").finish_non_exhaustive(),
            Self::Custom(_) => f.debug_tuple("Custom").finish_non_exhaustive(),
        }
    }
}

/// CSRF verification policy applied to state-changing Vaelspire auth endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CsrfPolicy {
    /// Require the `neotales.csrf` cookie value to match the `X-CSRF-Token` header.
    #[default]
    DoubleSubmit,
    /// Disable double-submit CSRF verification (still checks the `Origin` allow-list).
    Disabled,
}

/// Purpose of an out-of-band token handed to [`VaelspireAuthConfig::on_proof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Confirm ownership of an email address.
    EmailVerification,
    /// Replace the account password.
    PasswordReset,
    /// Sign in with a one-time email proof.
    EmailSignIn,
    /// Accept a tenant membership invitation.
    Invitation,
}

/// Callback invoked whenever a token-minting endpoint produces a one-time proof.
pub type ProofCallback = Arc<dyn Fn(&str, TokenKind, &Secret) + Send + Sync>;

/// Top-level configuration for [`crate::VaelspireAuthServiceProvider`].
///
/// Debug output redacts the `digest_key` and callbacks.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct VaelspireAuthConfig {
    pub(crate) store: StoreSource,
    pub(crate) tenant_slug: String,
    pub(crate) tenant_id: Option<Id>,
    pub(crate) digest_key: Option<Zeroizing<[u8; 32]>>,
    pub(crate) key_error: Option<String>,
    pub(crate) prefix: String,
    pub(crate) mount_routes: bool,
    pub(crate) session_cookie: String,
    pub(crate) csrf_cookie: String,
    pub(crate) csrf_header: String,
    pub(crate) cookie_secure: bool,
    pub(crate) origins: Option<Vec<String>>,
    pub(crate) csrf: CsrfPolicy,
    pub(crate) auditing: bool,
    pub(crate) roles: bool,
    pub(crate) api_key_prefix: Option<String>,
    pub(crate) policy: Policy,
    pub(crate) session_cache_ttl: Duration,
    pub(crate) on_proof: Option<ProofCallback>,
    pub(crate) trust_proxy: bool,
    pub(crate) register_laravel_session_guard: bool,
}

impl fmt::Debug for VaelspireAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelspireAuthConfig")
            .field("store", &self.store)
            .field("tenant_slug", &self.tenant_slug)
            .field("tenant_id", &self.tenant_id)
            .field(
                "digest_key",
                &self.digest_key.as_ref().map(|_| "[redacted]"),
            )
            .field("prefix", &self.prefix)
            .field("mount_routes", &self.mount_routes)
            .field("session_cookie", &self.session_cookie)
            .field("csrf_cookie", &self.csrf_cookie)
            .field("cookie_secure", &self.cookie_secure)
            .field("origins", &self.origins)
            .field("csrf", &self.csrf)
            .field("auditing", &self.auditing)
            .field("roles", &self.roles)
            .field("api_key_prefix", &self.api_key_prefix)
            .field("session_cache_ttl", &self.session_cache_ttl)
            .field("on_proof", &self.on_proof.is_some())
            .field("trust_proxy", &self.trust_proxy)
            .field(
                "register_laravel_session_guard",
                &self.register_laravel_session_guard,
            )
            .finish_non_exhaustive()
    }
}

impl VaelspireAuthConfig {
    fn base(store: StoreSource, tenant_slug: impl Into<String>, key: Option<[u8; 32]>) -> Self {
        Self {
            store,
            tenant_slug: tenant_slug.into(),
            tenant_id: None,
            digest_key: key.map(Zeroizing::new),
            key_error: None,
            prefix: "/auth".to_owned(),
            mount_routes: true,
            session_cookie: DEFAULT_SESSION_COOKIE.to_owned(),
            csrf_cookie: DEFAULT_CSRF_COOKIE.to_owned(),
            csrf_header: "x-csrf-token".to_owned(),
            cookie_secure: true,
            origins: None,
            csrf: CsrfPolicy::DoubleSubmit,
            auditing: false,
            roles: false,
            api_key_prefix: None,
            policy: Policy::default(),
            session_cache_ttl: Duration::from_secs(5),
            on_proof: None,
            trust_proxy: false,
            register_laravel_session_guard: false,
        }
    }

    /// Configures a file-backed SQLite auth database.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn sqlite(path: impl Into<PathBuf>, tenant_slug: impl Into<String>, key: [u8; 32]) -> Self {
        Self::base(StoreSource::SqlitePath(path.into()), tenant_slug, Some(key))
    }

    /// Configures an isolated single-connection `:memory:` SQLite auth database.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn sqlite_memory(tenant_slug: impl Into<String>, key: [u8; 32]) -> Self {
        Self::base(StoreSource::SqliteMemory, tenant_slug, Some(key))
    }

    /// Reuses a SQLite pool already managed by `neotales-laravel-dbapi` (`DbapiManager`).
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn from_dbapi(tenant_slug: impl Into<String>, key: [u8; 32]) -> Self {
        Self::base(
            StoreSource::FromDbapi { connection: None },
            tenant_slug,
            Some(key),
        )
    }

    /// Uses a PostgreSQL pool via `neotales-dbapi-postgres`.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn postgres(
        pool: neotales_dbapi_postgres::PostgresPool,
        tenant_slug: impl Into<String>,
        key: [u8; 32],
    ) -> Self {
        Self::base(StoreSource::Postgres(pool), tenant_slug, Some(key))
    }

    /// Uses a caller-supplied [`AuthStore`] and pre-existing `tenant_id`.
    #[must_use]
    pub fn with_store(store: Arc<dyn AuthStore>, tenant_id: Id, key: [u8; 32]) -> Self {
        let mut cfg = Self::base(StoreSource::Custom(store), "default", Some(key));
        cfg.tenant_id = Some(tenant_id);
        cfg
    }

    /// Reads configuration from Laravel's [`Env`](laravel::config::Env).
    ///
    /// Reads `VAELSPIRE_AUTH_KEY` (64 hex chars), `VAELSPIRE_TENANT_SLUG` (default `"default"`),
    /// `VAELSPIRE_PREFIX` (default `"/auth"`), `VAELSPIRE_COOKIE_SECURE` (defaults to `true` unless
    /// `APP_ENV=local` or `APP_ENV=testing`), `VAELSPIRE_ALLOWED_ORIGINS` (comma-separated),
    /// `VAELSPIRE_AUDITING`, `VAELSPIRE_ROLES`, and `VAELSPIRE_API_KEY_PREFIX`.
    ///
    /// Fails closed during boot if `VAELSPIRE_AUTH_KEY` is missing or invalid.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn from_env(env: &laravel::config::Env) -> Self {
        let tenant_slug = env
            .get::<String>("VAELSPIRE_TENANT_SLUG")
            .unwrap_or_else(|| "default".to_owned());
        let db_path = env.get::<String>("VAELSPIRE_SQLITE_PATH");
        let source = match db_path.as_deref() {
            Some(":memory:") => StoreSource::SqliteMemory,
            Some(path) => StoreSource::SqlitePath(PathBuf::from(path)),
            None => StoreSource::FromDbapi { connection: None },
        };

        let mut cfg = Self::base(source, tenant_slug, None);
        match env.get::<String>("VAELSPIRE_AUTH_KEY") {
            Some(hex) => match parse_hex_key(&hex) {
                Ok(key) => cfg.digest_key = Some(Zeroizing::new(key)),
                Err(reason) => cfg.key_error = Some(reason),
            },
            None => {
                cfg.key_error = Some(
                    "VAELSPIRE_AUTH_KEY is required (expected 64 hexadecimal characters)"
                        .to_owned(),
                );
            }
        }

        if let Some(prefix) = env.get::<String>("VAELSPIRE_PREFIX") {
            cfg.prefix = prefix;
        }
        let default_secure = !matches!(
            env.get::<String>("APP_ENV").as_deref(),
            Some("local" | "testing")
        );
        cfg.cookie_secure = env
            .get::<bool>("VAELSPIRE_COOKIE_SECURE")
            .unwrap_or(default_secure);
        if let Some(origins) = env.get::<String>("VAELSPIRE_ALLOWED_ORIGINS") {
            cfg.origins = Some(
                origins
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
            );
        }
        if let Some(auditing) = env.get::<bool>("VAELSPIRE_AUDITING") {
            cfg.auditing = auditing;
        }
        if let Some(roles) = env.get::<bool>("VAELSPIRE_ROLES") {
            cfg.roles = roles;
        }
        if let Some(prefix) = env.get::<String>("VAELSPIRE_API_KEY_PREFIX") {
            cfg.api_key_prefix = Some(prefix);
        }

        cfg
    }

    /// Overrides the named [`neotales_laravel_dbapi::DbapiManager`] connection used when
    /// `StoreSource::FromDbapi` is selected.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn dbapi_connection(mut self, name: impl Into<String>) -> Self {
        self.store = StoreSource::FromDbapi {
            connection: Some(name.into()),
        };
        self
    }

    /// Sets an explicit tenant ID instead of deriving a deterministic ID from `tenant_slug`.
    #[must_use]
    pub const fn tenant_id(mut self, id: Id) -> Self {
        self.tenant_id = Some(id);
        self
    }

    /// Sets the URL prefix where Vaelspire routes are mounted (default `"/auth"`).
    #[must_use]
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Enables or disables mounting Vaelspire HTTP routes automatically (default `true`).
    #[must_use]
    pub const fn mount_routes(mut self, mount: bool) -> Self {
        self.mount_routes = mount;
        self
    }

    /// Sets the session cookie name (default `"neotales.session"`).
    #[must_use]
    pub fn session_cookie(mut self, name: impl Into<String>) -> Self {
        self.session_cookie = name.into();
        self
    }

    /// Sets the double-submit CSRF cookie name (default `"neotales.csrf"`).
    #[must_use]
    pub fn csrf_cookie(mut self, name: impl Into<String>) -> Self {
        self.csrf_cookie = name.into();
        self
    }

    /// Sets whether auth cookies include the `Secure` attribute (default `true`).
    #[must_use]
    pub const fn cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }

    /// Sets the exact `Origin` values accepted on state-changing requests.
    #[must_use]
    pub fn allowed_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.origins = Some(origins.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the CSRF mode applied to state-changing endpoints.
    #[must_use]
    pub const fn csrf(mut self, mode: CsrfPolicy) -> Self {
        self.csrf = mode;
        self
    }

    /// Enables or disables transactional auth audit logging (default `false`).
    #[must_use]
    pub const fn auditing(mut self, enabled: bool) -> Self {
        self.auditing = enabled;
        self
    }

    /// Enables or disables RBAC role, permission, and group write routes (default `false`).
    #[must_use]
    pub const fn roles(mut self, enabled: bool) -> Self {
        self.roles = enabled;
        self
    }

    /// Enables API key issuance and verification with `prefix` (e.g., `"vsp"`).
    #[must_use]
    pub fn api_keys(mut self, prefix: impl Into<String>) -> Self {
        self.api_key_prefix = Some(prefix.into());
        self
    }

    /// Replaces the Vaelspire security [`Policy`].
    #[must_use]
    pub fn policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Sets the in-memory session validation cache lifetime (default 5 seconds).
    #[must_use]
    pub const fn session_cache_ttl(mut self, ttl: Duration) -> Self {
        self.session_cache_ttl = ttl;
        self
    }

    /// Registers the proof delivery callback; without it, proof-minting endpoints return 404.
    #[must_use]
    pub fn on_proof<F>(mut self, callback: F) -> Self
    where
        F: Fn(&str, TokenKind, &Secret) + Send + Sync + 'static,
    {
        self.on_proof = Some(Arc::new(callback));
        self
    }

    /// Trusts the first entry of `X-Forwarded-For` for audit IP capture (default `false`).
    #[must_use]
    pub const fn trust_proxy(mut self, trust: bool) -> Self {
        self.trust_proxy = trust;
        self
    }

    /// Also registers [`crate::VaelspireUserProvider`] as Laravel's built-in session guard when
    /// calling [`crate::VaelspireAuthExt::with_vaelspire_auth`] (default `false`).
    ///
    /// Leave `false` if you already register a custom session guard via `with_auth(...)`, since
    /// Laravel panics if `AuthConfig::session` is registered twice.
    #[must_use]
    pub const fn register_laravel_session_guard(mut self, register: bool) -> Self {
        self.register_laravel_session_guard = register;
        self
    }
}

fn parse_hex_key(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "VAELSPIRE_AUTH_KEY must be 64 hexadecimal characters, found {}",
            trimmed.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| "VAELSPIRE_AUTH_KEY contains invalid UTF-8".to_owned())?;
        out[idx] = u8::from_str_radix(pair, 16)
            .map_err(|_| "VAELSPIRE_AUTH_KEY contains non-hexadecimal characters".to_owned())?;
    }
    Ok(out)
}
