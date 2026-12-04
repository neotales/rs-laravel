//! Laravel service provider and `ApplicationBuilder` extension for `neotales-laravel-auth`.

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::cookie::EncryptCookies;
use laravel::foundation::{ApplicationBuilder, ServiceProvider};

use crate::config::VaelspireAuthConfig;
use crate::guards::{
    VaelspireApiKeyGuard, VaelspireGuard, VaelspireSessionGuard, VaelspireUserProvider,
};
use crate::routes::mount_auth_routes;
use crate::service::VaelspireAuth;

/// Registers [`VaelspireAuth`], request guards ([`VaelspireGuard`], [`VaelspireSessionGuard`],
/// [`VaelspireApiKeyGuard`]), optional [`VaelspireUserProvider`], cookie exemptions, and HTTP
/// auth routes inside a Laravel application.
#[derive(Debug, Clone)]
pub struct VaelspireAuthServiceProvider {
    config: Option<VaelspireAuthConfig>,
}

impl VaelspireAuthServiceProvider {
    /// Creates a provider configured with an explicit [`VaelspireAuthConfig`].
    #[must_use]
    pub const fn new(config: VaelspireAuthConfig) -> Self {
        Self {
            config: Some(config),
        }
    }

    /// Creates a provider that loads [`VaelspireAuthConfig::from_env`] during application config.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub const fn from_env() -> Self {
        Self { config: None }
    }
}

impl ServiceProvider for VaelspireAuthServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        match &self.config {
            Some(explicit) => {
                config.set(explicit.clone());
            }
            #[cfg(feature = "sqlite")]
            None => {
                config.set(VaelspireAuthConfig::from_env(env));
            }
            #[cfg(not(feature = "sqlite"))]
            None => {
                let _ = env;
            }
        }
    }

    fn register(&self, app: &mut Registrar) {
        let cfg = app.config().section::<VaelspireAuthConfig>().clone();

        app.singleton(move |container| {
            let cfg = container.config().section::<VaelspireAuthConfig>().clone();
            async move { VaelspireAuth::from_container(&container, &cfg).await }
        });

        app.singleton(|container| async move {
            let auth = container.resolve::<VaelspireAuth>().await?;
            Ok(VaelspireGuard::new(laravel::container::Inject::from(auth)))
        });

        app.singleton(|container| async move {
            let auth = container.resolve::<VaelspireAuth>().await?;
            Ok(VaelspireSessionGuard::new(
                laravel::container::Inject::from(auth),
            ))
        });

        app.singleton(|container| async move {
            let auth = container.resolve::<VaelspireAuth>().await?;
            Ok(VaelspireApiKeyGuard::new(laravel::container::Inject::from(
                auth,
            )))
        });

        app.singleton(|container| async move {
            let auth = container.resolve::<VaelspireAuth>().await?;
            Ok(VaelspireUserProvider::new(
                laravel::container::Inject::from(auth),
            ))
        });

        // Prevent Laravel's `web` EncryptCookies middleware from stripping Vaelspire cookies.
        app.middleware().replace(EncryptCookies::except([
            cfg.session_cookie.clone(),
            cfg.csrf_cookie.clone(),
        ]));

        if cfg.mount_routes {
            app.routing().routes(move |route| {
                mount_auth_routes(route, &cfg);
            });
        }
    }

    async fn boot(&self, app: &laravel::container::Container) -> laravel::Result<()> {
        let _ = app.resolve::<VaelspireAuth>().await?;
        Ok(())
    }
}

/// Extension trait adding `.with_vaelspire_auth(...)` configuration to [`ApplicationBuilder`].
pub trait VaelspireAuthExt {
    /// Registers [`VaelspireAuthServiceProvider`] with an explicit [`VaelspireAuthConfig`].
    ///
    /// When [`VaelspireAuthConfig::register_laravel_session_guard`] is `true`, also binds
    /// [`VaelspireUserProvider`] as Laravel's session guard provider.
    #[must_use]
    fn with_vaelspire_auth(self, config: VaelspireAuthConfig) -> Self;

    /// Registers [`VaelspireAuthServiceProvider`] loaded from environment variables.
    #[cfg(feature = "sqlite")]
    #[must_use]
    fn with_vaelspire_auth_from_env(self) -> Self;
}

impl VaelspireAuthExt for ApplicationBuilder {
    fn with_vaelspire_auth(self, config: VaelspireAuthConfig) -> Self {
        let register_session_guard = config.register_laravel_session_guard;
        let builder = self.with_providers(move |providers| {
            providers.add(VaelspireAuthServiceProvider::new(config));
        });
        if register_session_guard {
            builder.with_auth(|auth, _| {
                auth.session::<VaelspireUserProvider>();
            })
        } else {
            builder
        }
    }

    #[cfg(feature = "sqlite")]
    fn with_vaelspire_auth_from_env(self) -> Self {
        self.with_providers(|providers| {
            providers.add(VaelspireAuthServiceProvider::from_env());
        })
    }
}
