# neotales-laravel-dbapi

`neotales-dbapi` database pools and zero-`sqlx` session and cache stores for `laravel-rust`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-laravel)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add neotales-laravel-dbapi
cargo add laravel-rust --no-default-features
```

Enable backend features as needed: `sqlite` (default), `postgres`, `mysql`, `mariadb`, or `mssql`.

## What you can do 🗄️

**Replace Laravel's built-in database drivers.** Calling `with_dbapi` registers `DbapiManager` in
Laravel's container and binds `DbapiSessionStore` and `DbapiCacheStore` under both `"database"` and
`"dbapi"` driver names without compiling `sqlx`.

```rust,no_run
use laravel::Application;
use neotales_laravel_dbapi::{DbapiConfig, DbapiExt};

let app = Application::configure()
    .with_dbapi(DbapiConfig::sqlite("storage/app.sqlite"))
    .create();
```

**Run atomic cache and session storage.** `DbapiCacheStore` supports `add`, atomic `increment` and
`decrement`, expiration checks, and `forget`. `DbapiSessionStore` reads and writes serialized Laravel
sessions via `neotales-dbapi` across SQLite, PostgreSQL, MySQL, MariaDB, and SQL Server dialects.

**Reuse the pool outside Laravel drivers.** Resolve `DbapiManager` from Laravel's container to
borrow a `ManagedPool` (`Pool` or `SqlitePool`) for migrations and custom queries.

## Licence 📜

[MIT](../LICENSE.md). See [LICENSE.md](../LICENSE.md).
