<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg">
    <img src="docs/assets/banner-dark.svg" alt="Oxidium Sync Node" width="900">
  </picture>
</p>

<p align="center">
  <sub><code>RUST · ED25519 SSH-STYLE AUTH · XCHACHA20-POLY1305 · DOCKER</code></sub><br>
  <sub><a href="README.md">Русский</a> · <b>English</b></sub>
</p>

<p align="center">
  <b>Zero-knowledge end-to-end encrypted self-hosted sync node for Oxidium.</b><br>
  Pair devices with one-time invites or SSH-style Ed25519 keys — zero passwords, zero plaintext on the server.
</p>

<p align="center">
  <a href="#quick-start-on-vps">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/cta-docker-en-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/cta-docker-en-light.svg">
      <img src="docs/assets/badges/cta-docker-en-dark.svg" alt="Docker Compose">
    </picture>
  </a>
  <a href="docs/index.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/cta-docs-en-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/cta-docs-en-light.svg">
      <img src="docs/assets/badges/cta-docs-en-dark.svg" alt="Documentation">
    </picture>
  </a>
  <a href="docs/protocol.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/cta-protocol-en-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/cta-protocol-en-light.svg">
      <img src="docs/assets/badges/cta-protocol-en-dark.svg" alt="Protocol Spec">
    </picture>
  </a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-rust-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-rust-light.svg">
    <img src="docs/assets/badges/chip-rust-dark.svg" alt="Rust 2024">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-ed25519-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-ed25519-light.svg">
    <img src="docs/assets/badges/chip-ed25519-dark.svg" alt="Ed25519 Mutual Auth">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-e2ee-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-e2ee-light.svg">
    <img src="docs/assets/badges/chip-e2ee-dark.svg" alt="XChaCha20-Poly1305">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-docker-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-docker-light.svg">
    <img src="docs/assets/badges/chip-docker-dark.svg" alt="Docker Non-Root">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/badges/chip-sqlite-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/badges/chip-sqlite-light.svg">
    <img src="docs/assets/badges/chip-sqlite-dark.svg" alt="SQLite CAS">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/cryals/Oxidium-Sync/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cryals/Oxidium-Sync/ci.yml?branch=main&amp;style=flat-square&amp;logo=githubactions&amp;logoColor=E7DFF8&amp;label=CI&amp;labelColor=2B292D&amp;color=7C6FA6" alt="CI Status"></a>
  <a href="https://github.com/cryals/Oxidium-Sync/pkgs/container/oxidium-node"><img src="https://img.shields.io/badge/GHCR-oxidium--node-7C6FA6?style=flat-square&amp;logo=docker&amp;logoColor=E7DFF8&amp;labelColor=2B292D" alt="GHCR Image"></a>
  <a href="https://cryals.github.io/Oxidium-Sync/"><img src="https://img.shields.io/badge/DOCS-MKDOCS_MATERIAL-4A4459?style=flat-square&amp;logo=materialformkdocs&amp;logoColor=E7DFF8&amp;labelColor=2B292D" alt="MkDocs Material Docs"></a>
  <a href="LICENSE.txt"><img src="https://img.shields.io/badge/LICENSE-MIT-4A4459?style=flat-square&amp;labelColor=2B292D" alt="MIT License"></a>
</p>

**Oxidium Sync Node** (`oxidium-node`) is the dedicated zero-knowledge synchronization relay for [Oxidium](https://github.com/cryals/Oxidium). Run a single Docker container on your VPS/VDS and connect your devices using mutual **Ed25519** keys while all grades, tasks, and notes stay client-side encrypted with **XChaCha20-Poly1305**.

## Quick Start on VPS

```bash
mkdir -p ~/oxidium-sync && cd ~/oxidium-sync
curl -fsSLO https://raw.githubusercontent.com/cryals/Oxidium-Sync/main/docker/compose.yml
curl -fsSLO https://raw.githubusercontent.com/cryals/Oxidium-Sync/main/.env.example
cp .env.example .env

# Set OXIDIUM_NODE_PUBLIC_URL in .env, then start
docker compose up -d

# Issue a one-time pairing invite for your first device
docker compose exec oxidium-node oxidium-node invite --ttl 15m
```

For automatic Let's Encrypt HTTPS, see [`docker/compose.caddy.yml`](docker/compose.caddy.yml) and [`docker/Caddyfile.example`](docker/Caddyfile.example).

## Architecture & Security

- **Mutual SSH-style Ed25519 Authentication**: Server host keys (`node_identity.{key,pub}`) and per-device keys (`sync-device.{key,pub}`) verify both endpoints on pairing and challenge–response auth.
- **One-Time Invite Tickets (`oxsync-v1:...`)**: Pins the node's public key in the invite code against MITM, stores only SHA-256 ticket hashes on disk, and burns tickets atomically.
- **Zero-Knowledge `OXE1` Snapshots**: Compressed SQLite snapshots are encrypted client-side with a 256-bit Vault Master Key (`oxvault-v1-...`) never seen by the VPS.
- **Batched Sync & 3-Way SQLite Auto-Merge**: Edits are debounced and pushed in batches (`8s`); on `409 Conflict`, the client runs a tombstone-aware row-level merge and keeps **only 1 latest merged snapshot** (`retention_count=1`).
- **Multi-User Namespace Isolation**: Optimized for 1 node = 1 user (`default`), with strict per-user namespace, device, sequence, CAS directory, and WebSocket isolation when hosting multiple users.
- **Hardened Container**: Non-root `uid=10001`, compatible with `read_only: true`, `cap_drop: ALL`, and `no-new-privileges`.

## Verification

```sh
cd node
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit
cargo deny check
```

## License

Licensed under the [MIT License](LICENSE.txt).
