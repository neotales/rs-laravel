# neotales-laravel-auth-store-postgres

PostgreSQL `AuthStore` implementation over `neotales-dbapi` for `neotales-laravel-auth`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-laravel)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add neotales-laravel-auth-store-postgres --features password,session
```

Optional features are `password`, `session`, `mfa`, `social`, and `oidc`.

## What you can do 🐘

**Run net-new migrations and transactional auth queries over `neotales-dbapi-postgres`.** `open`
and `migrate_with_pool` apply `SCHEMA` under `neotales-migration-postgres` advisory locking and
return a `PostgresStore`. Databases with pre-existing auth objects outside the migration ledger are
rejected rather than adopted.

## Licence 📜

[MIT](../LICENSE.md). See [LICENSE.md](../LICENSE.md).
