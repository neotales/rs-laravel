//! Laravel service provider and `ApplicationBuilder` extension for `neotales-dbapi`.

use laravel::config::cache::StoreConfig;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::{ApplicationBuilder, ServiceProvider};

use crate::cache::DbapiCacheStore;
use crate::config::DbapiConfig;
use crate::manager::DbapiManager;
use crate::session::DbapiSessionStore;

/// Registers [`DbapiManager`] and replaces Laravel's `database` session and cache drivers with
/// [`neotales_dbapi`]-backed stores.
#[derive(Debug, Clone)]
pub struct DbapiServiceProvider {
    config: Option<DbapiConfig>,
}

impl DbapiServiceProvider {
    /// Creates a provider configured with an explicit [`DbapiConfig`].
    #[must_use]
    pub const fn new(config: DbapiConfig) -> Self {
        Self {
            config: Some(config),
        }
    }

    /// Creates a provider that builds [`DbapiConfig::from_env`] from Laravel's [`Env`].
    #[must_use]
    pub const fn from_env() -> Self {
        Self { config: None }
    }
}

impl Default for DbapiServiceProvider {
    fn default() -> Self {
        Self::from_env()
    }
}

impl ServiceProvider for DbapiServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let section = match &self.config {
            Some(explicit) => explicit.clone(),
            None => DbapiConfig::from_env(env),
        };
        config.set(section);
    }

    fn register(&self, app: &mut Registrar) {
        let dbapi_cfg = app.config().section::<DbapiConfig>().clone();
        let fallback_session_table = dbapi_cfg.session_table.clone();
        let fallback_cache_table = dbapi_cfg.cache_table.clone();

        app.singleton(move |container| {
            let cfg = container.config().section::<DbapiConfig>().clone();
            async move {
                DbapiManager::connect(&cfg)
                    .await
                    .map_err(laravel::Error::from)
            }
        });

        let register_session = move |registrar: &mut Registrar, driver_name: &str| {
            let fallback_table = fallback_session_table.clone();
            registrar.sessions().extend(driver_name, move |container| {
                let fallback = fallback_table.clone();
                async move {
                    let manager = container.resolve::<DbapiManager>().await?;
                    let session_cfg = &container.config().session;
                    let table = if session_cfg.table.is_empty() {
                        fallback
                    } else {
                        session_cfg.table.clone()
                    };
                    let pool = manager
                        .pool(session_cfg.connection.as_deref())
                        .map_err(laravel::Error::from)?;
                    DbapiSessionStore::new(pool, table)
                }
            });
        };

        register_session(app, "dbapi");
        if dbapi_cfg.replace_session_driver {
            register_session(app, "database");
        }

        let register_cache = move |registrar: &mut Registrar, driver_name: &str| {
            let fallback_table = fallback_cache_table.clone();
            registrar
                .cache()
                .extend(driver_name, move |container, definition| {
                    let fallback = fallback_table.clone();
                    async move {
                        let manager = container.resolve::<DbapiManager>().await?;
                        let (conn, table) = match definition.config() {
                            StoreConfig::Database(db) => (db.connection.clone(), db.table.clone()),
                            _ => (None, fallback),
                        };
                        let pool = manager
                            .pool(conn.as_deref())
                            .map_err(laravel::Error::from)?;
                        DbapiCacheStore::new(pool, table)
                    }
                });
        };

        register_cache(app, "dbapi");
        if dbapi_cfg.replace_cache_driver {
            register_cache(app, "database");
        }
    }
}

/// Extension trait adding ergonomic `.with_dbapi(...)` configuration to [`ApplicationBuilder`].
pub trait DbapiExt {
    /// Registers [`DbapiServiceProvider`] with an explicit [`DbapiConfig`].
    #[must_use]
    fn with_dbapi(self, config: DbapiConfig) -> Self;

    /// Registers [`DbapiServiceProvider`] configured from environment variables.
    #[must_use]
    fn with_dbapi_from_env(self) -> Self;
}

impl DbapiExt for ApplicationBuilder {
    fn with_dbapi(self, config: DbapiConfig) -> Self {
        self.with_providers(move |providers| {
            providers.add(DbapiServiceProvider::new(config));
        })
    }

    fn with_dbapi_from_env(self) -> Self {
        self.with_providers(|providers| {
            providers.add(DbapiServiceProvider::from_env());
        })
    }
}
