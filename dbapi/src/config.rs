//! Configuration types for [`crate::DbapiServiceProvider`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(
    feature = "postgres",
    feature = "mysql",
    feature = "mariadb",
    feature = "mssql"
))]
use std::sync::Mutex;
use std::time::Duration;

use neotales_dbapi::{Pool, SqlitePool};

#[cfg(feature = "postgres")]
use neotales_dbapi_postgres::{
    Config as PgConfig, PoolOptions as PgPoolOptions, PostgresPool, VerifiedTls,
};

/// Settings for a single named database connection managed by [`crate::DbapiManager`].
#[derive(Clone)]
pub enum DbapiConnectionConfig {
    /// File-backed SQLite database via [`neotales_dbapi_sqlite`].
    #[cfg(feature = "sqlite")]
    Sqlite {
        /// Filesystem path to the SQLite database file.
        path: PathBuf,
        /// Maximum number of concurrent physical connections in the pool.
        max_connections: u32,
        /// Busy-handler lock wait timeout.
        busy_timeout: Duration,
    },
    /// Isolated single-connection in-memory SQLite database.
    #[cfg(feature = "sqlite")]
    SqliteMemory {
        /// Busy-handler lock wait timeout.
        busy_timeout: Duration,
    },
    /// PostgreSQL connection pool via [`neotales_dbapi_postgres`].
    #[cfg(feature = "postgres")]
    Postgres(PostgresPool),
    /// PostgreSQL deferred configuration built with `VerifiedTls` at manager startup.
    #[cfg(feature = "postgres")]
    PostgresConfig {
        /// Underlying connection parameters.
        config: Arc<Mutex<Option<PgConfig>>>,
        /// Explicit verified TLS root configuration.
        tls: Arc<Mutex<Option<VerifiedTls>>>,
        /// Finite pool and timeout policy.
        options: PgPoolOptions,
    },
    /// MySQL connection configuration via [`neotales_dbapi_mysql`].
    #[cfg(feature = "mysql")]
    Mysql(Arc<Mutex<Option<neotales_dbapi_mysql::MySqlConfig>>>),
    /// MariaDB connection configuration via [`neotales_dbapi_mariadb`].
    #[cfg(feature = "mariadb")]
    MariaDb(Arc<Mutex<Option<neotales_dbapi_mariadb::MariaDbConfig>>>),
    /// Microsoft SQL Server connection configuration via [`neotales_dbapi_mssql`].
    #[cfg(feature = "mssql")]
    Mssql(Arc<Mutex<Option<neotales_dbapi_mssql::MssqlConfig>>>),
    /// Caller-supplied `neotales_dbapi::Pool`.
    Custom(Arc<dyn Pool>),
    /// Caller-supplied typed `neotales_dbapi::SqlitePool`.
    CustomSqlite(Arc<dyn SqlitePool>),
}

impl fmt::Debug for DbapiConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "sqlite")]
            Self::Sqlite {
                path,
                max_connections,
                busy_timeout,
            } => f
                .debug_struct("Sqlite")
                .field("path", path)
                .field("max_connections", max_connections)
                .field("busy_timeout", busy_timeout)
                .finish(),
            #[cfg(feature = "sqlite")]
            Self::SqliteMemory { busy_timeout } => f
                .debug_struct("SqliteMemory")
                .field("busy_timeout", busy_timeout)
                .finish(),
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => f.debug_tuple("Postgres").finish_non_exhaustive(),
            #[cfg(feature = "postgres")]
            Self::PostgresConfig { options, .. } => f
                .debug_struct("PostgresConfig")
                .field("options", options)
                .finish_non_exhaustive(),
            #[cfg(feature = "mysql")]
            Self::Mysql(_) => f.debug_tuple("Mysql").finish_non_exhaustive(),
            #[cfg(feature = "mariadb")]
            Self::MariaDb(_) => f.debug_tuple("MariaDb").finish_non_exhaustive(),
            #[cfg(feature = "mssql")]
            Self::Mssql(_) => f.debug_tuple("Mssql").finish_non_exhaustive(),
            Self::Custom(_) => f.debug_tuple("Custom").finish_non_exhaustive(),
            Self::CustomSqlite(_) => f.debug_tuple("CustomSqlite").finish_non_exhaustive(),
        }
    }
}

impl DbapiConnectionConfig {
    /// Creates a file-backed SQLite connection configuration.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn sqlite(path: impl Into<PathBuf>) -> Self {
        Self::Sqlite {
            path: path.into(),
            max_connections: 5,
            busy_timeout: Duration::from_secs(5),
        }
    }

    /// Creates an isolated single-connection `:memory:` SQLite connection configuration.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub const fn sqlite_memory() -> Self {
        Self::SqliteMemory {
            busy_timeout: Duration::from_secs(5),
        }
    }

    /// Wraps an already-constructed [`PostgresPool`].
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn postgres_pool(pool: PostgresPool) -> Self {
        Self::Postgres(pool)
    }

    /// Creates a PostgreSQL connection configuration from `Config`, `VerifiedTls`, and `PoolOptions`.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn postgres(config: PgConfig, tls: VerifiedTls, options: PgPoolOptions) -> Self {
        Self::PostgresConfig {
            config: Arc::new(Mutex::new(Some(config))),
            tls: Arc::new(Mutex::new(Some(tls))),
            options,
        }
    }

    /// Wraps a [`neotales_dbapi_mysql::MySqlConfig`].
    #[cfg(feature = "mysql")]
    #[must_use]
    pub fn mysql(config: neotales_dbapi_mysql::MySqlConfig) -> Self {
        Self::Mysql(Arc::new(Mutex::new(Some(config))))
    }

    /// Wraps a [`neotales_dbapi_mariadb::MariaDbConfig`].
    #[cfg(feature = "mariadb")]
    #[must_use]
    pub fn mariadb(config: neotales_dbapi_mariadb::MariaDbConfig) -> Self {
        Self::MariaDb(Arc::new(Mutex::new(Some(config))))
    }

    /// Wraps a [`neotales_dbapi_mssql::MssqlConfig`].
    #[cfg(feature = "mssql")]
    #[must_use]
    pub fn mssql(config: neotales_dbapi_mssql::MssqlConfig) -> Self {
        Self::Mssql(Arc::new(Mutex::new(Some(config))))
    }

    /// Wraps a caller-supplied [`Pool`].
    #[must_use]
    pub fn custom(pool: Arc<dyn Pool>) -> Self {
        Self::Custom(pool)
    }

    /// Wraps a caller-supplied typed [`SqlitePool`].
    #[must_use]
    pub fn custom_sqlite(pool: Arc<dyn SqlitePool>) -> Self {
        Self::CustomSqlite(pool)
    }
}

/// Top-level `neotales-dbapi` configuration stored as a Laravel config section.
#[derive(Debug, Clone)]
pub struct DbapiConfig {
    /// Default connection name resolved when no explicit connection is named.
    pub default_connection: String,
    /// Named connection definitions.
    pub connections: BTreeMap<String, DbapiConnectionConfig>,
    /// When `true` (the default), replaces Laravel's built-in `"database"` session driver.
    pub replace_session_driver: bool,
    /// When `true` (the default), replaces Laravel's built-in `"database"` cache driver.
    pub replace_cache_driver: bool,
    /// Default table used by [`crate::DbapiSessionStore`] if Laravel's session config is overridden.
    pub session_table: String,
    /// Default table used by [`crate::DbapiCacheStore`] if no table is supplied by the cache config.
    pub cache_table: String,
}

impl Default for DbapiConfig {
    fn default() -> Self {
        let connections = BTreeMap::new();
        #[cfg(feature = "sqlite")]
        let connections = {
            let mut map = connections;
            map.insert(
                "sqlite".to_owned(),
                DbapiConnectionConfig::sqlite("database/database.sqlite"),
            );
            map
        };

        Self {
            default_connection: "sqlite".to_owned(),
            connections,
            replace_session_driver: true,
            replace_cache_driver: true,
            session_table: "sessions".to_owned(),
            cache_table: "cache".to_owned(),
        }
    }
}

impl DbapiConfig {
    /// Creates a configuration with a single file-backed SQLite connection as the default.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn sqlite(path: impl Into<PathBuf>) -> Self {
        Self::with_default("sqlite", DbapiConnectionConfig::sqlite(path))
    }

    /// Creates a configuration with a single `:memory:` SQLite connection as the default.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn sqlite_memory() -> Self {
        Self::with_default("sqlite", DbapiConnectionConfig::sqlite_memory())
    }

    /// Creates a configuration with `name` registered and selected as the default connection.
    #[must_use]
    pub fn with_default(name: impl Into<String>, config: DbapiConnectionConfig) -> Self {
        let name = name.into();
        let mut connections = BTreeMap::new();
        connections.insert(name.clone(), config);
        Self {
            default_connection: name,
            connections,
            replace_session_driver: true,
            replace_cache_driver: true,
            session_table: "sessions".to_owned(),
            cache_table: "cache".to_owned(),
        }
    }

    /// Builds a configuration from Laravel's environment (`DB_CONNECTION`, `DB_DATABASE`,
    /// `DB_MAX_CONNECTIONS`, `DB_BUSY_TIMEOUT_MS`, `SESSION_TABLE`, `DB_CACHE_TABLE`).
    ///
    /// Defaults to a `sqlite` connection pointing at `database/database.sqlite`, or `:memory:`
    /// when `DB_DATABASE=:memory:`.
    #[must_use]
    pub fn from_env(env: &laravel::config::Env) -> Self {
        let mut cfg = Self::default();
        if let Some(table) = env.get::<String>("SESSION_TABLE") {
            cfg.session_table = table;
        }
        if let Some(table) = env.get::<String>("DB_CACHE_TABLE") {
            cfg.cache_table = table;
        }

        let conn_name = env
            .get::<String>("DB_CONNECTION")
            .unwrap_or_else(|| "sqlite".to_owned());
        cfg.default_connection.clone_from(&conn_name);

        #[cfg(feature = "sqlite")]
        if conn_name == "sqlite" {
            let db = env
                .get::<String>("DB_DATABASE")
                .unwrap_or_else(|| "database/database.sqlite".to_owned());
            let busy_ms = env.get::<u64>("DB_BUSY_TIMEOUT_MS").unwrap_or(5_000);
            let conn = if db == ":memory:" {
                DbapiConnectionConfig::SqliteMemory {
                    busy_timeout: Duration::from_millis(busy_ms),
                }
            } else {
                let max_connections = env.get::<u32>("DB_MAX_CONNECTIONS").unwrap_or(5);
                DbapiConnectionConfig::Sqlite {
                    path: PathBuf::from(db),
                    max_connections,
                    busy_timeout: Duration::from_millis(busy_ms),
                }
            };
            cfg.connections.insert(conn_name, conn);
        }

        cfg
    }

    /// Adds or replaces a named connection.
    #[must_use]
    pub fn connection(mut self, name: impl Into<String>, config: DbapiConnectionConfig) -> Self {
        self.connections.insert(name.into(), config);
        self
    }

    /// Sets the default connection name.
    #[must_use]
    pub fn default_connection(mut self, name: impl Into<String>) -> Self {
        self.default_connection = name.into();
        self
    }

    /// Controls whether the provider replaces Laravel's built-in `"database"` session driver.
    #[must_use]
    pub const fn replace_session_driver(mut self, replace: bool) -> Self {
        self.replace_session_driver = replace;
        self
    }

    /// Controls whether the provider replaces Laravel's built-in `"database"` cache driver.
    #[must_use]
    pub const fn replace_cache_driver(mut self, replace: bool) -> Self {
        self.replace_cache_driver = replace;
        self
    }

    /// Sets the fallback session table name.
    #[must_use]
    pub fn session_table(mut self, table: impl Into<String>) -> Self {
        self.session_table = table.into();
        self
    }

    /// Sets the fallback cache table name.
    #[must_use]
    pub fn cache_table(mut self, table: impl Into<String>) -> Self {
        self.cache_table = table.into();
        self
    }
}
