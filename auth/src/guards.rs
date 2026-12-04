//! Laravel `RequestGuard` and `UserProvider` implementations backed by [`VaelspireAuth`].

use laravel::auth::{RequestGuard, UserProvider};
use laravel::container::Inject;
use laravel::http::Request;
use neotales_laravel_auth_core::{AuthError, AuthStore, Id};

use crate::service::VaelspireAuth;
use crate::user::{AuthMethod, VaelspireUser};

fn map_auth_error(err: AuthError) -> laravel::Error {
    match err {
        AuthError::Unauthorized => laravel::abort_with(401, "Unauthenticated."),
        AuthError::Invalid => laravel::abort_with(400, "Invalid authentication request."),
        AuthError::NotFound => laravel::abort_with(404, "Authentication record not found."),
        AuthError::Conflict => laravel::abort_with(409, "Authentication conflict."),
        AuthError::Store => laravel::Error::msg("authentication store error"),
        AuthError::Unsupported => laravel::Error::msg("unsupported authentication operation"),
    }
}

fn extract_api_key(request: &Request) -> Option<&str> {
    request
        .header("x-api-key")
        .or_else(|| request.bearer_token())
}

/// Laravel [`RequestGuard`] authenticating requests via Vaelspire session cookies or API keys.
///
/// Checks the configured Vaelspire session cookie first (when `session` is enabled), then falls
/// back to `X-Api-Key` or `Authorization: Bearer <key>` (when `apikeys` is enabled).
#[derive(Debug, Clone)]
pub struct VaelspireGuard {
    auth: Inject<VaelspireAuth>,
}

impl VaelspireGuard {
    /// Creates a guard backed by `auth`.
    #[must_use]
    pub const fn new(auth: Inject<VaelspireAuth>) -> Self {
        Self { auth }
    }
}

impl RequestGuard for VaelspireGuard {
    type User = VaelspireUser;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Self::User>> {
        #[cfg(feature = "session")]
        if let Some(cookie) = request.cookie(&self.auth.session_cookie)
            && !cookie.is_empty()
            && let Some(user) = self
                .auth
                .authenticate_session_cookie(&cookie)
                .await
                .map_err(map_auth_error)?
        {
            return Ok(Some(user));
        }

        #[cfg(feature = "apikeys")]
        if let Some(token) = extract_api_key(request)
            && let Some(user) = self
                .auth
                .authenticate_api_key(token)
                .await
                .map_err(map_auth_error)?
        {
            return Ok(Some(user));
        }

        let _ = request;
        Ok(None)
    }
}

/// Laravel [`RequestGuard`] accepting only Vaelspire session cookies.
#[derive(Debug, Clone)]
pub struct VaelspireSessionGuard {
    auth: Inject<VaelspireAuth>,
}

impl VaelspireSessionGuard {
    /// Creates a session-only guard backed by `auth`.
    #[must_use]
    pub const fn new(auth: Inject<VaelspireAuth>) -> Self {
        Self { auth }
    }
}

impl RequestGuard for VaelspireSessionGuard {
    type User = VaelspireUser;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Self::User>> {
        #[cfg(feature = "session")]
        if let Some(cookie) = request.cookie(&self.auth.session_cookie)
            && !cookie.is_empty()
        {
            return self
                .auth
                .authenticate_session_cookie(&cookie)
                .await
                .map_err(map_auth_error);
        }
        let _ = request;
        Ok(None)
    }
}

/// Laravel [`RequestGuard`] accepting only Vaelspire API keys (`X-Api-Key` or `Authorization: Bearer`).
#[derive(Debug, Clone)]
pub struct VaelspireApiKeyGuard {
    auth: Inject<VaelspireAuth>,
}

impl VaelspireApiKeyGuard {
    /// Creates an API-key-only guard backed by `auth`.
    #[must_use]
    pub const fn new(auth: Inject<VaelspireAuth>) -> Self {
        Self { auth }
    }
}

impl RequestGuard for VaelspireApiKeyGuard {
    type User = VaelspireUser;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Self::User>> {
        #[cfg(feature = "apikeys")]
        if let Some(token) = extract_api_key(request) {
            return self
                .auth
                .authenticate_api_key(token)
                .await
                .map_err(map_auth_error);
        }
        let _ = request;
        Ok(None)
    }
}

/// Optional [`UserProvider`] adapter exposing Vaelspire users to Laravel's built-in session guard.
///
/// Enable via [`crate::VaelspireAuthConfig::register_laravel_session_guard`] only when you do not
/// configure another session guard on [`laravel::auth::AuthConfig`].
#[derive(Debug, Clone)]
pub struct VaelspireUserProvider {
    auth: Inject<VaelspireAuth>,
}

impl VaelspireUserProvider {
    /// Creates a provider backed by `auth`.
    #[must_use]
    pub const fn new(auth: Inject<VaelspireAuth>) -> Self {
        Self { auth }
    }
}

impl UserProvider for VaelspireUserProvider {
    type User = VaelspireUser;

    async fn find(&self, id: &Id) -> laravel::Result<Option<Self::User>> {
        match self.auth.store().user_tenant(*id).await {
            Ok(tenant_id) if tenant_id == self.auth.tenant_id() => Ok(Some(VaelspireUser {
                id: *id,
                tenant_id,
                email: None,
                scopes: Vec::new(),
                auth_method: AuthMethod::LaravelSession,
            })),
            Ok(_) | Err(AuthError::NotFound) => Ok(None),
            Err(err) => Err(map_auth_error(err)),
        }
    }

    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<Self::User>> {
        match self
            .auth
            .store()
            .find_user(self.auth.tenant_id(), login)
            .await
        {
            Ok(user) => Ok(Some(VaelspireUser {
                id: user.id,
                tenant_id: user.tenant_id,
                email: Some(user.email),
                scopes: Vec::new(),
                auth_method: AuthMethod::LaravelSession,
            })),
            Err(AuthError::NotFound | AuthError::Unauthorized) => Ok(None),
            Err(err) => Err(map_auth_error(err)),
        }
    }

    fn update_password(
        &self,
        _user: &Self::User,
        _password: &laravel::hash::PasswordHash,
    ) -> impl std::future::Future<Output = laravel::Result<()>> + Send {
        std::future::ready(Err(laravel::Error::msg(
            "VaelspireUserProvider delegates password updates to VaelspireAuth endpoints",
        )))
    }

    fn update_remember_token(
        &self,
        _user: &Self::User,
        _token: &str,
    ) -> impl std::future::Future<Output = laravel::Result<()>> + Send {
        std::future::ready(Err(laravel::Error::msg(
            "VaelspireUserProvider uses Vaelspire sessions instead of Laravel remember tokens",
        )))
    }
}
