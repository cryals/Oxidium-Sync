# Oxidium Sync Node — Agent Instructions

`Oxidium-Sync` (`oxidium-node`) is the zero-knowledge, self-hosted E2EE synchronization node for [Oxidium](https://github.com/cryals/Oxidium).

## Architecture

- `node/` — Rust (`edition = 2024`) standalone sync server and administrative CLI (`oxidium-node`).
  - `src/crypto.rs` — `Ed25519` key management, `oxsync-v1:...` invite codec, `HKDF-SHA256` + `HMAC-SHA256` session tokens, `OXE1` framing validation.
  - `src/storage.rs` — SQLite WAL persistence, SHA-256 hashed pairing tickets, atomic CAS blob storage, optimistic locking (`409 Conflict`), retention & GC.
  - `src/middleware.rs` — sliding-window rate limiters and security headers.
  - `src/api.rs` — Axum HTTP + WebSocket `/v1/ws` router.
  - `src/main.rs` — Clap CLI (`serve`, `init`, `invite`, `key`, `vault`, `healthcheck`).
- `protocol-vectors/` — Golden cryptographic and wire vectors shared bit-for-bit with `Oxidium`. Any protocol change MUST update and re-verify `protocol-vectors/v1-vectors.json` in both repositories.
- `docker/` — Multi-stage non-root (`uid=10001`) Dockerfile, hardened Compose stack, and optional Caddy TLS proxy.
- `docs/` & `mkdocs.yml` — MkDocs Material documentation and Pure Flat M3 Expressive README assets.

## Security Rules

- Every SQL query MUST be parameterized (`rusqlite::params!`).
- Private keys (`node_identity.key`) and session secrets MUST be restricted (`0600` on Unix), zeroized in memory, and never logged.
- `oxsync-v1:...` invite tickets MUST be stored strictly as SHA-256 hashes and consumed atomically inside `BEGIN IMMEDIATE` transactions.
- Never allow plaintext or unauthenticated snapshot uploads (`OXE1` framing + live non-revoked Bearer token check required).
- Keep all SVGs in `docs/assets/` pure flat Material Design 3 Expressive: zero `<linearGradient>`, `<radialGradient>`, or `<filter>` tags.

## Verification Commands

```sh
cd node
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit
cargo deny check
```
