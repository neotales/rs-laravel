# Proof of concept findings

`rs-laravel` is currently a proof of concept (POC) validating two questions:

1. Can `laravel-rust` run without compiling or linking `sqlx`?
2. Can `neotales-dbapi` and Vaelspire replace Laravel Rust's default database and auth internals?

Both answers are yes. The workspace builds and passes tests with zero `sqlx` crates in the dependency tree.

## Verified technical boundaries

### Zero `sqlx` graph

`laravel-rust` `0.2.0` enables `sqlx` only behind default features (`inertia` and `minijinja` do not pull it either, so configuring `laravel-rust = { version = "0.2.0", default-features = false }` keeps `sqlx` out of `Cargo.lock` and `cargo tree --workspace`).

### Upstream `laravel::db::Backend` is sealed

In `laravel-rust` `0.2.0`, `laravel::db::Backend` implements `private::Sealed` only for `sqlx::Database` types. External crates cannot implement `laravel::db::Backend` for `neotales-dbapi` without forking `laravel-rust`.

`neotales-laravel-dbapi` works cleanly at Laravel's public extension points instead:

- Registers `DbapiManager` (`ManagedPool`, exposing both `neotales_dbapi::Pool` and `neotales_dbapi::SqlitePool`) as a container singleton.
- Replaces Laravel's built-in `"database"` session and cache drivers and adds `"dbapi"` drivers via `app.sessions().extend(...)` and `app.cache().extend(...)`.
- Leaves `neotales-dbapi` and `neotales-migration` queries to application code that resolves `DbapiManager` from the container.

### Replacing Laravel's built-in auth

`laravel::hash` is bcrypt-only, while Vaelspire uses Argon2id with legacy bcrypt verification and rehash signals, keyed BLAKE3 session/token digests, API keys, RBAC, and transactional audit trails.

`neotales-laravel-auth` integrates with Laravel through public hooks:

- `VaelspireAuthServiceProvider` and `VaelspireAuthExt::with_vaelspire_auth` run migrations, resolve the tenant, and bind `VaelspireAuth`.
- `VaelspireGuard`, `VaelspireSessionGuard`, and `VaelspireApiKeyGuard` implement `RequestGuard`.
- `VaelspireUserProvider` implements `UserProvider` when opted into Laravel session guards, and `VaelspireUser` implements `Authenticatable` and `Authorizable`.
- `EncryptCookies::except` exempts `neotales.session` and `neotales.csrf` so Laravel `web` middleware leaves auth cookies unmangled.
- Native `Router` handlers under `/auth` (or a custom prefix) enforce `Origin` allow-lists, double-submit CSRF checks, `spawn_blocking` around Argon2id, and fail-closed `404` responses on proof-minting routes unless `.on_proof(...)` is configured.

### Cargo feature unification on `mfa`

In the imported Vaelspire `auth-engine` crate, `Auth::finish_sign_in` returned `IssuedSession` without `mfa` and `SignInResult` with `mfa`. When any workspace member or dev-dependency enabled `mfa`, Cargo unified `mfa` on `auth-engine` while downstream crates still had their own `mfa` features disabled.

The POC resolved this additively in `auth-engine` by adding `FinishedSignIn` and the `IntoFinishedSignIn` trait, implemented for both `IssuedSession` and `SignInResult`. Downstream callers normalize results cleanly regardless of feature unification.

### Optional dependencies and supply-chain findings

- **Passkeys (`passkey` feature)**: Enabling `passkey` pulls `webauthn-rs 0.5.5` (`MPL-2.0`), which depends on `openssl-sys` and fails to build on hosts without OpenSSL development headers. Cross-platform CI jobs keep `passkey` opt-in rather than passing `--workspace --all-features`.
- **PostgreSQL integration fixtures**: `auth-store-postgres` uses `testcontainers 0.28.0` in `[dev-dependencies]`, which pulls `astral-tokio-tar` (`RUSTSEC-2026-0440`) and `chrono` via `serde_with` (`RUSTSEC-2026-0543`). Both are dev-only and documented in [deny.toml](../deny.toml) and [audit.yml](../.github/workflows/audit.yml).
