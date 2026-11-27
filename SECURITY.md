# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Security Model of Oxidium Sync Node

`oxidium-node` is a self-hosted, **zero-knowledge end-to-end encrypted** synchronization relay built for **Oxidium**.

1. **Passwordless Mutual SSH-Style Key Authentication (`Ed25519`)**:
   - The node generates an `Ed25519` host identity keypair (`node_identity.key` with `0600` permissions + `node_identity.pub`).
   - One-time invite codes (`oxsync-v1:...`) pin the node's public key on the client so even initial pairing cannot be MITM-replaced.
   - Both `/v1/pair` and `/v1/auth/challenge` + `/v1/auth/verify` authenticate **both** sides: the client verifies the node's signature, and the node verifies the client's `Ed25519` key signature over a fresh single-use 256-bit challenge.
   - Invite tickets are 128-bit CSPRNG values hashed with SHA-256 before storage (`pairing_tickets`), expire automatically, and are burned atomically in an immediate SQLite transaction.

2. **Short-Lived Replay-Protected Session Tokens**:
   - After mutual `Ed25519` verification, the node issues a 15-minute `oxtok1.*` session token signed via HMAC-SHA256 using an in-memory key derived with HKDF-SHA256 from `node_identity.key`.
   - Every authenticated request verifies the MAC in constant time (`subtle::ConstantTimeEq`) **and** checks live `devices.revoked_at IS NULL` in SQLite, making device revocation immediate across HTTP and WebSocket `/v1/ws`.

3. **Zero-Knowledge Storage (`OXE1`)**:
   - Vault snapshots are compressed and encrypted exclusively on client devices using `XChaCha20-Poly1305` and keys derived via `HKDF-SHA256` from the client-only 256-bit Vault Master Key (`VMK`).
   - The server validates only the `OXE1` framing header and JSON AAD structure, storing ciphertext blobs atomically in Content-Addressed Storage (`CAS`) without any ability to decrypt user data.

4. **Optimistic Concurrency & Hardening**:
   - Snapshot uploads require `X-OxSync-Expected-Seq` checked atomically inside a SQLite `BEGIN IMMEDIATE` transaction (`409 Conflict` on mismatch — concurrent edits are never silently overwritten).
   - Non-root container execution (`uid=10001`), read-only rootfs in Compose, dropped Linux capabilities (`ALL`), bounded body sizes, strict per-IP/per-device rate limiting, and parameterized SQLite queries throughout.

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`https://github.com/cryals/Oxidium-Sync/security/advisories/new`) or contact the maintainer directly. Include reproduction steps, affected version, and impact. Do not post exploit details in public issues before a fix is available.
