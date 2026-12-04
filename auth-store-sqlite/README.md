# neotales-laravel-auth-store-sqlite

SQLite `AuthStore` implementation over `neotales-dbapi` for `neotales-laravel-auth`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-laravel)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add neotales-laravel-auth-store-sqlite --features password,session
```

`bundled` is enabled by default. Optional features are `password`, `session`, `passkey`, `mfa`,
`social`, and `oidc`.

## What you can do 💾

**Open or share an auto-migrated SQLite store.** `open` and `open_memory` configure and migrate
the net-new schema through `neotales-migration-sqlite`. `migrate_with_pool` and `SqliteStore::new`
attach directly to an existing `neotales_dbapi::SqlitePool` without `sqlx`.

**Enforce transactional and append-only invariants.** Multi-row identity state transitions execute
inside `BEGIN IMMEDIATE` transactions, and database triggers block `UPDATE` or `DELETE` on
`auth_audit`. Pre-existing tables without the auth migration ledger are rejected rather than
adopted.

## Licence 📜

[MIT](../LICENSE.md). See [LICENSE.md](../LICENSE.md).
