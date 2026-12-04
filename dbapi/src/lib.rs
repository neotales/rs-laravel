//! `neotales-dbapi` integration for `laravel-rust`.
//!
//! This crate replaces Laravel Rust's `database` session and cache drivers with
//! [`neotales_dbapi`]-backed stores and registers a [`DbapiManager`] singleton in Laravel's
//! container, without compiling `sqlx`.
//!
//! # Quick start
//!
//! ```no_run
//! use laravel::Application;
//! use neotales_laravel_dbapi::{DbapiConfig, DbapiExt};
//!
//! let app = Application::configure()
//!     .with_dbapi(DbapiConfig::sqlite("storage/app.sqlite"))
//!     .create();
//! ```

mod cache;
mod config;
mod manager;
mod provider;
mod session;
mod sql;

pub use cache::DbapiCacheStore;
pub use config::{DbapiConfig, DbapiConnectionConfig};
pub use manager::{DbapiManager, DbapiManagerError, ManagedPool};
pub use provider::{DbapiExt, DbapiServiceProvider};
pub use session::DbapiSessionStore;
