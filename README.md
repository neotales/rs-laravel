# rs-laravel

`neotales-dbapi` database integration and Vaelspire authentication crates for `laravel-rust`, without `sqlx`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-laravel)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

This repository is a proof-of-concept virtual Cargo workspace. Every shippable crate sits
in its own top-level directory and shares version `0.0.0-alpha.0`. See
[docs/architecture.md](docs/architecture.md) for the plan to extract the framework-agnostic
auth crates into `rs-vael-auth` and keep `rs-laravel` focused on `laravel-rust` adapters, and
[docs/poc-findings.md](docs/poc-findings.md) for technical boundaries discovered in the POC.

## Crates

| Crate | Path | Purpose |
| --- | --- | --- |
| [`neotales-laravel-dbapi`](dbapi/README.md) | `dbapi/` | Named `neotales-dbapi` connection pools plus `"database"` and `"dbapi"` session and cache stores for `laravel-rust` |
| [`neotales-laravel-auth`](auth/README.md) | `auth/` | Laravel `ServiceProvider`, `RequestGuard`s, `UserProvider`, CSRF checks, and `/auth` routes backed by Vaelspire and `neotales-dbapi` |
| [`neotales-laravel-auth-core`](auth-core/README.md) | `auth-core/` | Storage-independent auth entities, error variants, and the `AuthStore` trait |
| [`neotales-laravel-auth-engine`](auth-engine/README.md) | `auth-engine/` | Argon2id password hashing with bcrypt upgrade, BLAKE3 session digests, API keys, MFA, passkeys, RBAC, and audit trails |
| [`neotales-laravel-auth-store-sqlite`](auth-store-sqlite/README.md) | `auth-store-sqlite/` | Net-new SQLite `AuthStore` using `neotales-dbapi-sqlite` and `neotales-migration-sqlite` |
| [`neotales-laravel-auth-store-postgres`](auth-store-postgres/README.md) | `auth-store-postgres/` | Net-new PostgreSQL `AuthStore` using `neotales-dbapi-postgres` and `neotales-migration-postgres` |

## What you can do 🚀

**Use `laravel-rust` without `sqlx`.** Enable `laravel-rust` with `default-features = false`
and wire `neotales-laravel-dbapi` to back sessions and cache with `neotales-dbapi`.

```sh
cargo add neotales-laravel-dbapi neotales-laravel-auth
cargo add laravel-rust --no-default-features
```

**Boot Laravel with `neotales-dbapi` and Vaelspire auth.** `with_dbapi` registers
`DbapiManager` and replaces the `"database"` session and cache drivers. `with_vaelspire_auth`
runs auth migrations, registers `VaelspireGuard` and `VaelspireUserProvider`, exempts
Vaelspire cookies from Laravel cookie encryption, and mounts `/auth` endpoints.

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

## Build and test

Run format, lint, unit, integration, documentation, and dependency checks across the workspace:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --exclude neotales-laravel-auth-store-postgres
cargo test -p neotales-laravel-dbapi --all-features
cargo test -p neotales-laravel-auth-core --all-features
cargo test -p neotales-laravel-auth-engine --features password,session,mfa,apikeys,email-signin,social,oidc
cargo test -p neotales-laravel-auth-store-sqlite --features bundled,password,session,mfa,social,oidc
cargo test -p neotales-laravel-auth-store-postgres --lib
cargo test --workspace --doc --exclude neotales-laravel-auth-store-postgres
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

`neotales-laravel-auth-store-postgres` integration tests require Docker and a PostgreSQL container,
and the optional `passkey` feature requires OpenSSL headers (`webauthn-rs`). Verify that `sqlx` is
absent from the dependency graph with:

```sh
cargo tree --workspace | grep -i sqlx || true
```

## Publish order

Publish workspace crates in topological dependency order:

1. `neotales-laravel-auth-core` (`auth-core/`)
2. `neotales-laravel-dbapi` (`dbapi/`)
3. `neotales-laravel-auth-engine` (`auth-engine/`)
4. `neotales-laravel-auth-store-sqlite` (`auth-store-sqlite/`)
5. `neotales-laravel-auth-store-postgres` (`auth-store-postgres/`)
6. `neotales-laravel-auth` (`auth/`)

## Licence 📜

[MIT](LICENSE.md). See [LICENSE.md](LICENSE.md).
