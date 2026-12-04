# Architecture and layering

`rs-laravel` currently serves as a single-repo proof of concept that mixes two different responsibilities. The target layout separates framework-independent application modules from `laravel-rust` integration glue.

## Three-layer model

```mermaid
flowchart TD
    L3["Layer 3: Framework adapters (rs-laravel)<br/>neotales-laravel-dbapi, neotales-laravel-auth, ..."]
    L2["Layer 2: Mid-level application modules (rs-vael-*)<br/>rs-vael-auth, rs-vael-cache, rs-vael-config, rs-vael-vaults"]
    L1["Layer 1: Foundation crates (neotales-*)<br/>rs-db, rs-config, rs-dotenv, rs-env, rs-vaults, rs-age, rs-keepass"]

    L3 --> L2
    L3 --> L1
    L2 --> L1
```

Dependencies point strictly downward:

- **Layer 1 (`neotales-*`)** owns low-level protocols, drivers, parsers, and storage primitives with no application framework coupling.
- **Layer 2 (`vael-*` / `rs-vael-*`)** composes Layer 1 crates into reusable, framework-agnostic mid-level building blocks (auth workflows and stores, cache/session abstractions, config loaders, vault orchestration) usable by Vael applications, CLIs, workers, or any web stack.
- **Layer 3 (`rs-laravel`)** holds thin integration crates that adapt Layer 1 and Layer 2 crates to `laravel-rust` (`ServiceProvider`, container singletons, drivers, middleware, route mounts, and environment conventions).

## Current POC layout vs target layout

The current six-crate POC workspace lives on the orphan `prototypes` branch, while `dev` stays clean for the layered Layer 3 adapters. Today `prototypes` contains six workspace crates:

| Crate | Layer today | Target home |
| --- | --- | --- |
| `dbapi/` (`neotales-laravel-dbapi`) | Layer 3 (`laravel-rust` adapter) | Stays in `rs-laravel` |
| `auth/` (`neotales-laravel-auth`) | Layer 3 (`laravel-rust` adapter) | Stays in `rs-laravel` |
| `auth-core/` (`neotales-laravel-auth-core`) | Layer 2 (framework-agnostic) | Moves to `rs-vael-auth` |
| `auth-engine/` (`neotales-laravel-auth-engine`) | Layer 2 (framework-agnostic) | Moves to `rs-vael-auth` |
| `auth-store-sqlite/` (`neotales-laravel-auth-store-sqlite`) | Layer 2 (framework-agnostic) | Moves to `rs-vael-auth` |
| `auth-store-postgres/` (`neotales-laravel-auth-store-postgres`) | Layer 2 (framework-agnostic) | Moves to `rs-vael-auth` |

Notice that `dbapi/` already follows the target pattern: it depends on external `neotales-dbapi*` crates in `rs-db` and adds only Laravel's `DbapiManager`, session/cache store traits, and `DbapiServiceProvider`. Future adapters in `rs-laravel` (such as `cache/`, `config/`, or `vaults/` wrapping `rs-vael-cache`, `rs-vael-config`, and `rs-vael-vaults`) should follow the exact same shape.

## Checklist to extract `rs-vael-auth`

1. Bootstrap `neotales/rs-vael-auth` as a top-level virtual Cargo workspace on branch `dev` following `AGENTS.md` and `README.STYLE.md`.
2. Move `auth-core/`, `auth-engine/`, `auth-store-sqlite/`, and `auth-store-postgres/` into `rs-vael-auth` with `vael-auth-*` (or `neotales-vael-auth-*`) package names, preserving `FinishedSignIn`/`IntoFinishedSignIn`, net-new migrations, and RBAC hooks.
3. Publish or tag `rs-vael-auth` crates (`0.0.0-alpha.0`).
4. Update `rs-laravel/Cargo.toml` and `rs-laravel/auth/Cargo.toml` to depend on the external `rs-vael-auth` crates and remove the four `auth-*` directories from `rs-laravel`.
5. Keep `dbapi/` and `auth/` (plus any future `laravel-rust` adapters for `vael-*` modules) as the sole shippable crates in `rs-laravel`.

See [docs/poc-findings.md](poc-findings.md) for the verified technical boundaries discovered during the POC.
