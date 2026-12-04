//! Vaelspire auth service registered as a singleton in Laravel's container.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use laravel::auth::AuthenticateVia;
use neotales_laravel_auth_core::{
    ApiKey, AuditEvent, AuthError, AuthStore, Id, Invitation, Membership, MembershipStatus,
    MfaFactor, OneTime, PasskeyRecord, PasswordCredential, Purpose, Session, Timestamp, User,
};
#[cfg(feature = "apikeys")]
use neotales_laravel_auth_engine::ApiKeys;
#[cfg(feature = "session")]
use neotales_laravel_auth_engine::SessionCache;
use neotales_laravel_auth_engine::{Auth, Policy};
#[cfg(feature = "password")]
use neotales_laravel_auth_engine::{hash_password, verify_password};
use zeroize::Zeroizing;

use crate::config::{ProofCallback, StoreSource, VaelspireAuthConfig};
use crate::guards::VaelspireGuard;
use crate::user::{AuthMethod, VaelspireUser};

const TENANT_NAMESPACE: Id = Id::from_bytes([
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

/// Cloneable `AuthStore` adapter wrapping `Arc<dyn AuthStore>` so [`Auth`] works without type
/// parameters on the store backend.
#[derive(Clone)]
pub struct SharedAuthStore(pub Arc<dyn AuthStore>);

impl fmt::Debug for SharedAuthStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SharedAuthStore").finish_non_exhaustive()
    }
}

#[async_trait]
impl AuthStore for SharedAuthStore {
    async fn save_mfa(&self, user: Id, secret_crypt: &[u8], key_id: &str) -> Result<(), AuthError> {
        self.0.save_mfa(user, secret_crypt, key_id).await
    }

    async fn load_mfa(&self, user: Id) -> Result<MfaFactor, AuthError> {
        self.0.load_mfa(user).await
    }

    async fn enable_mfa(
        &self,
        user: Id,
        secret_crypt: &[u8],
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.enable_mfa(user, secret_crypt, now).await
    }

    async fn insert_recovery_code(&self, id: Id, user: Id, digest: &[u8]) -> Result<(), AuthError> {
        self.0.insert_recovery_code(id, user, digest).await
    }

    async fn consume_recovery_code(
        &self,
        user: Id,
        digest: &[u8],
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.consume_recovery_code(user, digest, now).await
    }

    async fn create_mfa_pending(
        &self,
        digest: &[u8],
        user: Id,
        tenant: Id,
        expected_hash: &str,
        expires: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .create_mfa_pending(digest, user, tenant, expected_hash, expires)
            .await
    }

    async fn complete_mfa_login(
        &self,
        digest: &[u8],
        session: &Session,
        recovery_digest: Option<&[u8]>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .complete_mfa_login(digest, session, recovery_digest, now)
            .await
    }

    async fn mfa_pending_user(&self, digest: &[u8], now: Timestamp) -> Result<Id, AuthError> {
        self.0.mfa_pending_user(digest, now).await
    }

    async fn save_passkey_ceremony(
        &self,
        user: Id,
        kind: &str,
        challenge: &[u8],
        ceremony: &str,
        expires: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .save_passkey_ceremony(user, kind, challenge, ceremony, expires)
            .await
    }

    async fn load_passkey_ceremony(
        &self,
        kind: &str,
        challenge: &[u8],
        now: Timestamp,
    ) -> Result<(Id, String), AuthError> {
        self.0.load_passkey_ceremony(kind, challenge, now).await
    }

    async fn complete_passkey_registration(
        &self,
        user: Id,
        kind: &str,
        challenge: &[u8],
        passkey: &PasskeyRecord,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .complete_passkey_registration(user, kind, challenge, passkey, audit, now)
            .await
    }

    async fn list_passkeys(&self, user: Id) -> Result<Vec<PasskeyRecord>, AuthError> {
        self.0.list_passkeys(user).await
    }

    async fn complete_passkey_login(
        &self,
        kind: &str,
        challenge: &[u8],
        session: &Session,
        passkey: &PasskeyRecord,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .complete_passkey_login(kind, challenge, session, passkey, audit, now)
            .await
    }

    async fn user_tenant(&self, user: Id) -> Result<Id, AuthError> {
        self.0.user_tenant(user).await
    }

    async fn create_tenant(&self, id: Id, name: &str, now: Timestamp) -> Result<(), AuthError> {
        self.0.create_tenant(id, name, now).await
    }

    async fn create_user(
        &self,
        user: &User,
        hash: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_user(user, hash, audit, now).await
    }

    async fn find_user(&self, tenant: Id, email: &str) -> Result<User, AuthError> {
        self.0.find_user(tenant, email).await
    }

    async fn password(&self, user: Id) -> Result<PasswordCredential, AuthError> {
        self.0.password(user).await
    }

    async fn record_failure(
        &self,
        user: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
        until: Timestamp,
        limit: i32,
    ) -> Result<(), AuthError> {
        self.0.record_failure(user, audit, now, until, limit).await
    }

    async fn complete_login(
        &self,
        session: &Session,
        expected_hash: &str,
        replacement: Option<&str>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .complete_login(session, expected_hash, replacement, audit, now)
            .await
    }

    async fn find_session(&self, digest: &[u8], now: Timestamp) -> Result<Session, AuthError> {
        self.0.find_session(digest, now).await
    }

    async fn extend_session(
        &self,
        digest: &[u8],
        expires_at: Timestamp,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.extend_session(digest, expires_at, audit, now).await
    }

    async fn revoke_session(
        &self,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_session(digest, audit, now).await
    }

    async fn list_sessions(&self, user: Id, now: Timestamp) -> Result<Vec<Session>, AuthError> {
        self.0.list_sessions(user, now).await
    }

    async fn revoke_session_by_id(
        &self,
        user: Id,
        session: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_session_by_id(user, session, audit, now).await
    }

    async fn revoke_sessions(
        &self,
        user: Id,
        keep: Option<Id>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_sessions(user, keep, audit, now).await
    }

    async fn change_password(
        &self,
        user: Id,
        keep: Id,
        expected_hash: &str,
        hash: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .change_password(user, keep, expected_hash, hash, audit, now)
            .await
    }

    async fn change_email(
        &self,
        user: Id,
        tenant: Id,
        email: &str,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.change_email(user, tenant, email, audit, now).await
    }

    async fn delete_user(
        &self,
        user: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.delete_user(user, audit, now).await
    }

    async fn create_one_time(
        &self,
        proof: &OneTime,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_one_time(proof, audit, now).await
    }

    async fn consume_one_time(
        &self,
        purpose: Purpose,
        digest: &[u8],
        hash: Option<&str>,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Id, AuthError> {
        self.0
            .consume_one_time(purpose, digest, hash, audit, now)
            .await
    }

    async fn complete_email_sign_in(
        &self,
        digest: &[u8],
        session_id: Id,
        session_digest: &[u8],
        expires_at: Timestamp,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Session, AuthError> {
        self.0
            .complete_email_sign_in(digest, session_id, session_digest, expires_at, audit, now)
            .await
    }

    #[cfg(feature = "social")]
    async fn create_social_state(
        &self,
        digest: &[u8],
        tenant: Id,
        provider: &str,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .create_social_state(digest, tenant, provider, expires_at, now)
            .await
    }

    #[cfg(feature = "social")]
    async fn check_social_state(
        &self,
        digest: &[u8],
        tenant: Id,
        provider: &str,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0
            .check_social_state(digest, tenant, provider, now)
            .await
    }

    #[cfg(feature = "social")]
    async fn complete_social_sign_in(
        &self,
        state_digest: &[u8],
        tenant: Id,
        provider: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
        session_id: Id,
        session_digest: &[u8],
        expires_at: Timestamp,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Session, AuthError> {
        self.0
            .complete_social_sign_in(
                state_digest,
                tenant,
                provider,
                subject,
                email,
                email_verified,
                session_id,
                session_digest,
                expires_at,
                audit,
                now,
            )
            .await
    }

    async fn create_api_key(&self, key: &ApiKey, now: Timestamp) -> Result<(), AuthError> {
        self.0.create_api_key(key, now).await
    }

    async fn find_api_key(
        &self,
        digest: &[u8],
        prefix: &str,
        now: Timestamp,
    ) -> Result<ApiKey, AuthError> {
        self.0.find_api_key(digest, prefix, now).await
    }

    async fn revoke_api_key(
        &self,
        user: Id,
        key: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.revoke_api_key(user, key, audit, now).await
    }

    async fn record_api_key_use(&self, key: Id, now: Timestamp) -> Result<(), AuthError> {
        self.0.record_api_key_use(key, now).await
    }

    async fn insert_audit(&self, event: &AuditEvent, now: Timestamp) -> Result<(), AuthError> {
        self.0.insert_audit(event, now).await
    }

    async fn suspend_tenant(&self, tenant: Id, now: Timestamp) -> Result<(), AuthError> {
        self.0.suspend_tenant(tenant, now).await
    }

    async fn create_membership(
        &self,
        membership: &Membership,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_membership(membership, audit, now).await
    }

    async fn find_membership(&self, tenant: Id, user: Id) -> Result<Membership, AuthError> {
        self.0.find_membership(tenant, user).await
    }

    async fn set_membership_status(
        &self,
        membership: Id,
        status: MembershipStatus,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        self.0
            .set_membership_status(membership, status, audit, now)
            .await
    }

    async fn create_permission(&self, id: Id, tenant: Id, name: &str) -> Result<(), AuthError> {
        self.0.create_permission(id, tenant, name).await
    }

    async fn create_role(&self, id: Id, tenant: Id, name: &str) -> Result<(), AuthError> {
        self.0.create_role(id, tenant, name).await
    }

    async fn create_group(
        &self,
        id: Id,
        tenant: Id,
        name: &str,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_group(id, tenant, name, now).await
    }

    async fn add_group_member(
        &self,
        tenant: Id,
        group: Id,
        membership: Id,
    ) -> Result<(), AuthError> {
        self.0.add_group_member(tenant, group, membership).await
    }

    async fn remove_group_member(
        &self,
        tenant: Id,
        group: Id,
        membership: Id,
    ) -> Result<(), AuthError> {
        self.0.remove_group_member(tenant, group, membership).await
    }

    async fn assign_role(
        &self,
        membership: Id,
        role: Id,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        self.0.assign_role(membership, role, audit, now).await
    }

    async fn create_invitation(
        &self,
        invitation: &Invitation,
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        self.0.create_invitation(invitation, audit, now).await
    }

    async fn accept_invitation(
        &self,
        id: Id,
        digest: &[u8],
        audit: Option<AuditEvent>,
        now: Timestamp,
    ) -> Result<Membership, AuthError> {
        self.0.accept_invitation(id, digest, audit, now).await
    }

    async fn has_role(&self, tenant: Id, user: Id, role: &str) -> Result<bool, AuthError> {
        self.0.has_role(tenant, user, role).await
    }

    async fn has_permission(
        &self,
        tenant: Id,
        user: Id,
        permission: &str,
    ) -> Result<bool, AuthError> {
        self.0.has_permission(tenant, user, permission).await
    }
}

/// Laravel container singleton exposing Vaelspire authentication, session validation, API keys,
/// password helpers, and RBAC checks.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct VaelspireAuth {
    store: SharedAuthStore,
    tenant_id: Id,
    digest_key: Arc<Zeroizing<[u8; 32]>>,
    policy: Policy,
    #[cfg(feature = "session")]
    session_cache: Arc<SessionCache>,
    pub(crate) session_cookie: String,
    pub(crate) csrf_cookie: String,
    pub(crate) csrf_header: String,
    pub(crate) cookie_secure: bool,
    pub(crate) origins: Option<Vec<String>>,
    pub(crate) csrf: crate::config::CsrfPolicy,
    pub(crate) auditing: bool,
    pub(crate) roles: bool,
    pub(crate) api_key_prefix: Option<String>,
    pub(crate) on_proof: Option<ProofCallback>,
    pub(crate) trust_proxy: bool,
}

impl fmt::Debug for VaelspireAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelspireAuth")
            .field("tenant_id", &self.tenant_id)
            .field("session_cookie", &self.session_cookie)
            .field("csrf_cookie", &self.csrf_cookie)
            .field("auditing", &self.auditing)
            .field("roles", &self.roles)
            .field("api_key_prefix", &self.api_key_prefix)
            .finish_non_exhaustive()
    }
}

impl VaelspireAuth {
    /// Builds [`VaelspireAuth`] from a resolved Laravel container and [`VaelspireAuthConfig`].
    ///
    /// # Errors
    /// Fails if the digest key is missing/invalid, the store cannot be opened/migrated, or tenant
    /// creation fails with a non-conflict error.
    pub async fn from_container(
        container: &laravel::container::Container,
        config: &VaelspireAuthConfig,
    ) -> laravel::Result<Self> {
        if let Some(reason) = &config.key_error {
            return Err(laravel::Error::msg(reason.clone()));
        }
        let digest_key = config.digest_key.as_ref().ok_or_else(|| {
            laravel::Error::msg("VaelspireAuthConfig requires a 32-byte digest_key")
        })?;

        let (store, should_create_tenant): (Arc<dyn AuthStore>, bool) = match &config.store {
            #[cfg(feature = "sqlite")]
            StoreSource::SqlitePath(path) => {
                let opened = neotales_laravel_auth_store_sqlite::open(path)
                    .await
                    .map_err(|err| laravel::Error::msg(format!("vaelspire sqlite open: {err}")))?;
                (Arc::new(opened), true)
            }
            #[cfg(feature = "sqlite")]
            StoreSource::SqliteMemory => {
                let opened = neotales_laravel_auth_store_sqlite::open_memory()
                    .await
                    .map_err(|err| {
                        laravel::Error::msg(format!("vaelspire memory sqlite open: {err}"))
                    })?;
                (Arc::new(opened), true)
            }
            #[cfg(feature = "sqlite")]
            StoreSource::FromDbapi { connection } => {
                let manager = container
                    .resolve::<neotales_laravel_dbapi::DbapiManager>()
                    .await?;
                let sqlite_pool = manager.sqlite_pool(connection.as_deref()).ok_or_else(|| {
                    laravel::Error::msg(
                        "vaelspire FromDbapi store requires a SQLite connection in DbapiManager",
                    )
                })?;
                let shared = neotales_laravel_auth_store_sqlite::SharedSqlitePool(sqlite_pool);
                neotales_laravel_auth_store_sqlite::migrate_with_pool(&shared)
                    .await
                    .map_err(|err| {
                        laravel::Error::msg(format!("vaelspire dbapi migrate: {err}"))
                    })?;
                (
                    Arc::new(neotales_laravel_auth_store_sqlite::SqliteStore::new(shared)),
                    true,
                )
            }
            #[cfg(feature = "postgres")]
            StoreSource::Postgres(pool) => {
                let opened = neotales_laravel_auth_store_postgres::open(pool.clone())
                    .await
                    .map_err(|err| {
                        laravel::Error::msg(format!("vaelspire postgres open: {err}"))
                    })?;
                (Arc::new(opened), true)
            }
            StoreSource::Custom(store) => (Arc::clone(store), config.tenant_id.is_none()),
        };

        let tenant_id = config
            .tenant_id
            .unwrap_or_else(|| Id::new_v5(&TENANT_NAMESPACE, config.tenant_slug.as_bytes()));

        if should_create_tenant {
            match store
                .create_tenant(tenant_id, &config.tenant_slug, Timestamp::now_utc())
                .await
            {
                Ok(()) | Err(AuthError::Conflict) => {}
                Err(err) => {
                    return Err(laravel::Error::msg(format!(
                        "vaelspire tenant initialization failed: {err:?}"
                    )));
                }
            }
        }

        #[cfg(feature = "session")]
        let session_cache = Arc::new(SessionCache::new(config.session_cache_ttl));

        Ok(Self {
            store: SharedAuthStore(store),
            tenant_id,
            digest_key: Arc::new(Zeroizing::new(**digest_key)),
            policy: config.policy,
            #[cfg(feature = "session")]
            session_cache,
            session_cookie: config.session_cookie.clone(),
            csrf_cookie: config.csrf_cookie.clone(),
            csrf_header: config.csrf_header.clone(),
            cookie_secure: config.cookie_secure,
            origins: config.origins.clone(),
            csrf: config.csrf,
            auditing: config.auditing,
            roles: config.roles,
            api_key_prefix: config.api_key_prefix.clone(),
            on_proof: config.on_proof.clone(),
            trust_proxy: config.trust_proxy,
        })
    }

    /// Returns Laravel route middleware [`AuthenticateVia<VaelspireGuard>`].
    #[must_use]
    pub fn middleware() -> AuthenticateVia<VaelspireGuard> {
        laravel::auth::Authenticate::via::<VaelspireGuard>()
    }

    /// Returns the shared auth store adapter.
    #[must_use]
    pub const fn store(&self) -> &SharedAuthStore {
        &self.store
    }

    /// Returns the active tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> Id {
        self.tenant_id
    }

    /// Returns the configured [`Auth`] workflow handle with session caching and auditing wired.
    #[must_use]
    pub fn engine(&self) -> Auth<'_, SharedAuthStore> {
        let engine = Auth::new(&self.store, **self.digest_key, self.policy).auditing(self.auditing);
        #[cfg(feature = "session")]
        let engine = engine.session_cache(Arc::clone(&self.session_cache));
        engine
    }

    /// Returns an [`ApiKeys`] issuer/verifier when API keys are configured.
    #[cfg(feature = "apikeys")]
    #[must_use]
    pub fn api_keys(&self) -> Option<ApiKeys<'_, SharedAuthStore>> {
        let prefix = self.api_key_prefix.as_deref()?;
        ApiKeys::new(&self.store, **self.digest_key, Some(prefix))
            .ok()
            .map(|keys| keys.auditing(self.auditing))
    }

    #[cfg(feature = "apikeys")]
    pub(crate) fn api_keys_with_default(&self) -> Option<ApiKeys<'_, SharedAuthStore>> {
        let prefix = self.api_key_prefix.as_deref()?;
        ApiKeys::new(&self.store, **self.digest_key, Some(prefix))
            .ok()
            .map(|keys| keys.auditing(self.auditing))
    }

    /// Validates a raw Vaelspire session bearer token and returns the authenticated user.
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] if the token is missing, revoked, or expired.
    #[cfg(feature = "session")]
    pub async fn authenticate_session_cookie(
        &self,
        raw_cookie: &str,
    ) -> Result<Option<VaelspireUser>, AuthError> {
        if raw_cookie.is_empty() {
            return Ok(None);
        }
        match self
            .engine()
            .resolve_session(raw_cookie, Timestamp::now_utc())
            .await
        {
            Ok(session) if session.tenant_id == self.tenant_id => Ok(Some(VaelspireUser {
                id: session.user_id,
                tenant_id: session.tenant_id,
                email: None,
                scopes: Vec::new(),
                auth_method: AuthMethod::Session {
                    session_id: session.id,
                },
            })),
            Ok(_) | Err(AuthError::Unauthorized | AuthError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Validates a raw Bearer / `X-Api-Key` secret and returns the authenticated user.
    ///
    /// # Errors
    /// Returns [`AuthError::Store`] if the underlying storage lookup fails.
    #[cfg(feature = "apikeys")]
    pub async fn authenticate_api_key(
        &self,
        raw_key: &str,
    ) -> Result<Option<VaelspireUser>, AuthError> {
        let Some(keys) = self.api_keys_with_default() else {
            return Ok(None);
        };
        if raw_key.is_empty() {
            return Ok(None);
        }
        match keys.lookup(raw_key, Timestamp::now_utc()).await {
            Ok(key) if key.tenant_id == self.tenant_id => Ok(Some(VaelspireUser {
                id: key.user_id,
                tenant_id: key.tenant_id,
                email: None,
                scopes: key.scopes,
                auth_method: AuthMethod::ApiKey { key_id: key.id },
            })),
            Ok(_) | Err(AuthError::Unauthorized | AuthError::NotFound | AuthError::Invalid) => {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Checks whether `user_id` holds an active membership with `role` in this tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store fails or does not support role lookup.
    pub async fn has_role(&self, user_id: Id, role: &str) -> Result<bool, AuthError> {
        self.store.has_role(self.tenant_id, user_id, role).await
    }

    /// Checks whether `user_id` holds an active membership granted `permission` in this tenant.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the store fails or does not support permission lookup.
    pub async fn has_permission(&self, user_id: Id, permission: &str) -> Result<bool, AuthError> {
        self.store
            .has_permission(self.tenant_id, user_id, permission)
            .await
    }

    /// Hashes `password` using Argon2id on Tokio's blocking thread pool.
    ///
    /// # Errors
    /// Returns [`AuthError::Invalid`] when the password fails policy validation or [`AuthError::Store`]
    /// if the blocking worker fails.
    #[cfg(feature = "password")]
    pub async fn hash_password(&self, password: Zeroizing<String>) -> Result<String, AuthError> {
        tokio::task::spawn_blocking(move || hash_password(password.as_bytes()))
            .await
            .map_err(|_| AuthError::Store)?
    }

    /// Verifies `password` against an Argon2id or legacy bcrypt `hash` on Tokio's blocking pool.
    ///
    /// # Errors
    /// Returns [`AuthError::Store`] if the blocking worker panics or cancels.
    #[cfg(feature = "password")]
    pub async fn verify_password(
        &self,
        password: Zeroizing<String>,
        hash: String,
    ) -> Result<bool, AuthError> {
        tokio::task::spawn_blocking(move || {
            Ok(verify_password(password.as_bytes(), &hash).unwrap_or(false))
        })
        .await
        .map_err(|_| AuthError::Store)?
    }
}
