//! Vaelspire-backed authentication for `laravel-rust` over `neotales-dbapi`.
//!
//! This crate replaces Laravel Rust's built-in bcrypt/`SQLx` auth stack with
//! [`neotales_laravel_auth_engine`] (Argon2id + legacy bcrypt auto-upgrade, keyed BLAKE3 session
//! and token digests, API keys, RBAC, and transactional audit trails) backed by
//! `neotales-dbapi`.
//!
//! # Quick start
//!
//! ```no_run
//! use laravel::Application;
//! use laravel::auth::{Authenticate, Authenticated};
//! use neotales_laravel_dbapi::{DbapiConfig, DbapiExt};
//! use neotales_laravel_auth::{VaelspireAuthConfig, VaelspireAuthExt, VaelspireGuard, VaelspireUser};
//!
//! async fn me(user: Authenticated<VaelspireUser>) -> String {
//!     format!("user {}", user.id)
//! }
//!
//! let key = [0x42_u8; 32];
//! let app = Application::configure()
//!     .with_dbapi(DbapiConfig::sqlite_memory())
//!     .with_vaelspire_auth(
//!         VaelspireAuthConfig::from_dbapi("acme", key)
//!             .cookie_secure(false)
//!             .api_keys("vsp")
//!             .roles(true)
//!             .auditing(true),
//!     )
//!     .with_routing(|routing, _| {
//!         routing.web(|route| {
//!             route.get("/me", me).middleware(Authenticate::via::<VaelspireGuard>());
//!         });
//!     })
//!     .create();
//! ```

mod config;
mod guards;
mod provider;
mod routes;
mod service;
mod user;

pub use config::{CsrfPolicy, ProofCallback, StoreSource, TokenKind, VaelspireAuthConfig};
pub use guards::{
    VaelspireApiKeyGuard, VaelspireGuard, VaelspireSessionGuard, VaelspireUserProvider,
};
pub use neotales_laravel_auth_core::{
    AuthError, AuthStore, Id, Membership, MembershipStatus, Purpose, SEEDED_ROLES, Timestamp,
};
pub use neotales_laravel_auth_engine::{Policy, Secret};
pub use provider::{VaelspireAuthExt, VaelspireAuthServiceProvider};
pub use service::{SharedAuthStore, VaelspireAuth};
pub use user::{AuthMethod, VaelspireUser};
