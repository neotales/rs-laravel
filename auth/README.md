# neotales-laravel-auth

Vaelspire-backed authentication for `laravel-rust` over `neotales-dbapi`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-laravel)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add neotales-laravel-auth neotales-laravel-dbapi
cargo add laravel-rust --no-default-features
```

Default features are `sqlite`, `password`, `session`, and `apikeys`. Optional features are
`postgres`, `mfa`, `email-signin`, `passkey`, and `social`.

## What you can do 🔐

**Protect routes with Vaelspire guards.** `with_vaelspire_auth` registers `VaelspireAuth`,
`VaelspireUserProvider`, `VaelspireGuard` (cookie session or API key), `VaelspireSessionGuard`,
and `VaelspireApiKeyGuard`. `EncryptCookies::except` keeps `neotales.session` and `neotales.csrf`
unmangled when you enable Laravel's `web` middleware.

```rust,no_run
use laravel::Application;
use laravel::auth::{Authenticate, Authenticated};
use neotales_laravel_auth::{
    VaelspireAuthConfig, VaelspireAuthExt, VaelspireGuard, VaelspireUser,
};
use neotales_laravel_dbapi::{DbapiConfig, DbapiExt};

async fn me(user: Authenticated<VaelspireUser>) -> String {
    format!("user {}", user.id)
}

let key = [0x42_u8; 32];
let app = Application::configure()
    .with_dbapi(DbapiConfig::sqlite_memory())
    .with_vaelspire_auth(
        VaelspireAuthConfig::from_dbapi("acme", key)
            .cookie_secure(false)
            .api_keys("vsp")
            .roles(true)
            .auditing(true),
    )
    .with_routing(|routing, _| {
        routing.web(|route| {
            route
                .get("/me", me)
                .middleware(Authenticate::via::<VaelspireGuard>());
        });
    })
    .create();
```

**Serve HTTP auth endpoints on Laravel's `Router`.** Under `/auth` (or a custom `.prefix(...)`),
`VaelspireAuthServiceProvider` mounts sign-up, sign-in, sign-out, session listing and revocation,
password change, email change, user deletion, memberships, invitations, and API key issuance and
verification. Proof-minting routes (`/email/verify/request`, `/email/sign-in/request`,
`/password/reset/request`, `/invitations`) return `404` fail-closed unless `.on_proof(...)` is
configured.

**Enforce fail-closed authorization.** `VaelspireUser` implements Laravel's `Authenticatable` and
`Authorizable`. API-key principals check explicit scopes (`has_scope`), and interactive session
principals authorize permissions and roles against the backing tenant store.

## Licence 📜

[MIT](../LICENSE.md). See [LICENSE.md](../LICENSE.md).
