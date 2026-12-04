# neotales-laravel-auth-engine

Embeddable Vaelspire authentication workflows for `neotales-laravel-auth`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-laravel)

By [x0craft](https://github.com/x0craft).

<!-- badges: crates.io, docs.rs, CI. Add once the crate name and first version exist. -->

## Install

```sh
cargo add neotales-laravel-auth-engine
```

Default features are `password` and `session`. Optional features are `apikeys`, `email-signin`,
`mfa`, `social`, `oidc`, and `passkey` (requires OpenSSL development headers for `webauthn-rs`).

## What you can do ⚙️

**Keep CPU hashing off async executor threads.** Callers run `hash_password` and `verify_password`
(Argon2id with transparent bcrypt verification and rehash signals) on a blocking pool between
`Auth::begin_sign_in` and `Auth::finish_sign_in`.

**Commit mutations and audit events atomically.** Enable `.auditing(true)` on `Auth` to pass one
`AuditEvent` alongside each persisted mutation inside the store's transaction, with keyed BLAKE3
digests protecting session tokens, API keys, and one-time proofs.

## Licence 📜

[MIT](../LICENSE.md). See [LICENSE.md](../LICENSE.md).
