# Changelog

All notable changes to **Oxidium Sync Node** are documented in this file.

## [0.1.0] - 2026-11-27

### Added
- **Mutual SSH-style Ed25519 Authentication (`oxsync-v1`)**: Server host identity keys (`node_identity.key`/`.pub`), per-device Ed25519 keys, one-time SHA-256 hashed invite tickets (`oxsync-v1:...`), manual `key add` / `key list` / `key revoke`, and replay-protected challenge–response sessions (`oxtok1.*`).
- **Zero-Knowledge E2EE Snapshot Relay (`OXE1`)**: Client-encrypted `gzip` + `XChaCha20-Poly1305` blob storage in atomic Content-Addressed Storage (`CAS`), optimistic locking (`X-OxSync-Expected-Seq` -> `409 Conflict`), historical revision retention (`N=30`), and `vault gc`.
- **Realtime Push & REST API**: Axum server with `/v1/health`, `/v1/info`, `/v1/pair`, `/v1/auth/*`, `/v1/vault/*`, `/v1/devices/*`, and WebSocket `/v1/ws` broadcast hub with instant revocation enforcement.
- **Hardened Docker Deployment**: Multi-arch (`linux/amd64`, `linux/arm64`) non-root `uid=10001` image (`ghcr.io/cryals/oxidium-node`), hardened `compose.yml`, optional Caddy HTTPS reverse proxy (`compose.caddy.yml`), and built-in `oxidium-node healthcheck`.
- **MkDocs Material Documentation & CI/CD**: Full Bilingual README (`RU` / `EN`) with pure Flat M3 Expressive SVG assets, MkDocs Material site, and GitHub Actions workflows for Rust audits/tests, Docker container verification, GHCR publishing, and Pages deployment.
