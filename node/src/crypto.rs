use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const PROTOCOL_ID: &str = "oxsync-v1";
pub const PUB_KEY_PREFIX: &str = "oxd-ed25519 ";
pub const PRIV_KEY_PREFIX: &str = "oxd-ed25519-priv-v1:";
pub const FINGERPRINT_PREFIX: &str = "SHA256:";
pub const INVITE_PREFIX: &str = "oxsync-v1:";
pub const SESSION_TOKEN_PREFIX: &str = "oxtok1.";
pub const OXE1_MAGIC: &[u8; 4] = b"OXE1";
pub const MAX_OXE1_AAD_BYTES: usize = 4096;
pub const MIN_OXE1_OVERHEAD_AFTER_AAD: usize = 32 + 24 + 16; // salt + nonce + poly1305 tag

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct NodeIdentity {
    signing: SigningKey,
    secret_bytes: Zeroizing<[u8; 32]>,
    pub public_key_str: String,
    pub fingerprint: String,
}

impl NodeIdentity {
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&secret);
        let verifying = signing.verifying_key();
        let public_key_str = format_pub_key(&verifying);
        let fingerprint = key_fingerprint(&verifying);
        Self {
            signing,
            secret_bytes: Zeroizing::new(secret),
            public_key_str,
            fingerprint,
        }
    }

    pub fn load_or_generate(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create data_dir {}", data_dir.display()))?;
        let priv_path = data_dir.join("node_identity.key");
        let pub_path = data_dir.join("node_identity.pub");

        if priv_path.exists() {
            let raw = std::fs::read_to_string(&priv_path)
                .with_context(|| format!("failed to read {}", priv_path.display()))?;
            let secret = parse_priv_key(&raw)?;
            let id = Self::from_secret_bytes(*secret);
            if !pub_path.exists() {
                std::fs::write(&pub_path, format!("{}\n", id.public_key_str))?;
            }
            return Ok(id);
        }

        let mut secret = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut *secret);
        let id = Self::from_secret_bytes(*secret);

        let encoded_priv = format_priv_key(&secret);
        write_secret_file(&priv_path, encoded_priv.as_bytes())?;
        std::fs::write(&pub_path, format!("{}\n", id.public_key_str))?;
        Ok(id)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> String {
        let sig: Signature = self.signing.sign(message);
        STANDARD_NO_PAD.encode(sig.to_bytes())
    }

    pub fn session_manager(&self) -> SessionTokenManager {
        SessionTokenManager::from_identity_secret(&self.secret_bytes)
    }
}

pub fn format_pub_key(vk: &VerifyingKey) -> String {
    format!("{PUB_KEY_PREFIX}{}", STANDARD_NO_PAD.encode(vk.to_bytes()))
}

pub fn parse_pub_key(input: &str) -> Result<VerifyingKey> {
    let trimmed = input.trim();
    let encoded = trimmed
        .strip_prefix(PUB_KEY_PREFIX)
        .context("public key must start with 'oxd-ed25519 '")?
        .trim();
    let bytes = STANDARD_NO_PAD
        .decode(encoded)
        .context("invalid base64 in public key")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).context("invalid Ed25519 public key point")
}

pub fn key_fingerprint(vk: &VerifyingKey) -> String {
    let digest = Sha256::digest(vk.to_bytes());
    format!("{FINGERPRINT_PREFIX}{}", STANDARD_NO_PAD.encode(digest))
}

pub fn format_priv_key(secret: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "{PRIV_KEY_PREFIX}{}\n",
        STANDARD_NO_PAD.encode(secret)
    ))
}

pub fn parse_priv_key(input: &str) -> Result<Zeroizing<[u8; 32]>> {
    let trimmed = input.trim();
    let encoded = trimmed
        .strip_prefix(PRIV_KEY_PREFIX)
        .context("private key must start with 'oxd-ed25519-priv-v1:'")?
        .trim();
    let bytes = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(encoded)
            .context("invalid base64 in private key")?,
    );
    if bytes.len() != 32 {
        bail!("Ed25519 private key must be 32 bytes");
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

pub fn verify_signature(vk: &VerifyingKey, message: &[u8], sig_b64: &str) -> Result<()> {
    let raw = STANDARD_NO_PAD
        .decode(sig_b64.trim())
        .context("invalid base64 signature")?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&arr);
    vk.verify(message, &sig)
        .context("Ed25519 signature verification failed")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn random_b64url(len: usize) -> String {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvitePayload {
    pub v: u8,
    pub u: String,
    pub k: String,
    pub t: String,
    pub e: i64,
}

impl InvitePayload {
    pub fn encode(&self) -> Result<String> {
        let json = serde_json::to_vec(self)?;
        Ok(format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    pub fn decode(code: &str) -> Result<Self> {
        let body = code
            .trim()
            .strip_prefix(INVITE_PREFIX)
            .context("invite code must start with 'oxsync-v1:'")?;
        let raw = URL_SAFE_NO_PAD
            .decode(body.trim())
            .context("invalid base64url in invite code")?;
        let payload: Self = serde_json::from_slice(&raw).context("invalid JSON in invite code")?;
        if payload.v != 1 {
            bail!("unsupported invite version {}", payload.v);
        }
        Ok(payload)
    }

    pub fn ticket_sha256_hex(&self) -> Result<String> {
        let raw = URL_SAFE_NO_PAD
            .decode(self.t.trim())
            .context("invalid invite ticket encoding")?;
        if raw.len() != 16 {
            bail!("invite ticket must be 16 bytes");
        }
        Ok(sha256_hex(&raw))
    }
}

pub fn canonical_pair_message(
    ticket_sha256_hex: &str,
    server_fp: &str,
    client_pub: &str,
    device_name: &str,
    timestamp_unix: i64,
) -> String {
    format!(
        "{PROTOCOL_ID}|pair|{ticket_sha256_hex}|{server_fp}|{client_pub}|{device_name}|{timestamp_unix}"
    )
}

pub fn canonical_pair_ack_message(
    device_id: &str,
    server_fp: &str,
    client_fp: &str,
    timestamp_unix: i64,
) -> String {
    format!("{PROTOCOL_ID}|pair-ack|{device_id}|{server_fp}|{client_fp}|{timestamp_unix}")
}

pub fn canonical_server_challenge_message(
    challenge_id: &str,
    server_nonce_b64: &str,
    client_nonce_b64: &str,
    client_fp: &str,
    expires_at_unix: i64,
) -> String {
    format!(
        "{PROTOCOL_ID}|server-challenge|{challenge_id}|{server_nonce_b64}|{client_nonce_b64}|{client_fp}|{expires_at_unix}"
    )
}

pub fn canonical_client_auth_message(
    challenge_id: &str,
    server_nonce_b64: &str,
    client_nonce_b64: &str,
    server_fp: &str,
    client_fp: &str,
) -> String {
    format!(
        "{PROTOCOL_ID}|client-auth|{challenge_id}|{server_nonce_b64}|{client_nonce_b64}|{server_fp}|{client_fp}"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub v: u8,
    pub u: String,
    pub d: String,
    pub f: String,
    pub exp: i64,
    pub jti: String,
}

#[derive(Clone)]
pub struct SessionTokenManager {
    hmac_key: Zeroizing<[u8; 32]>,
}

impl SessionTokenManager {
    pub fn from_identity_secret(identity_secret: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"oxsync-v1-session"), identity_secret);
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(b"hmac-key", &mut *key)
            .expect("32-byte HKDF expansion never fails");
        Self { hmac_key: key }
    }

    pub fn issue(
        &self,
        user_id: &str,
        device_id: &str,
        client_fp: &str,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Result<String> {
        let mut jti_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut jti_bytes);
        let claims = SessionClaims {
            v: 1,
            u: user_id.to_string(),
            d: device_id.to_string(),
            f: client_fp.to_string(),
            exp: now_unix + ttl_secs,
            jti: hex::encode(jti_bytes),
        };
        let payload_json = serde_json::to_vec(&claims)?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*self.hmac_key)?;
        mac.update(payload_b64.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mac_b64 = URL_SAFE_NO_PAD.encode(tag);

        Ok(format!("{SESSION_TOKEN_PREFIX}{payload_b64}.{mac_b64}"))
    }

    pub fn verify(&self, token: &str, now_unix: i64) -> Result<SessionClaims> {
        let rest = token
            .trim()
            .strip_prefix(SESSION_TOKEN_PREFIX)
            .context("invalid token prefix")?;
        let (payload_b64, mac_b64) = rest.split_once('.').context("malformed session token")?;

        let provided_mac = URL_SAFE_NO_PAD
            .decode(mac_b64)
            .context("invalid token signature encoding")?;
        if provided_mac.len() != 32 {
            bail!("invalid session MAC length");
        }

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*self.hmac_key)?;
        mac.update(payload_b64.as_bytes());
        let expected_mac = mac.finalize().into_bytes();

        if expected_mac.as_slice().ct_eq(&provided_mac).unwrap_u8() != 1 {
            bail!("invalid session token signature");
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .context("invalid session claims encoding")?;
        let claims: SessionClaims =
            serde_json::from_slice(&payload_bytes).context("invalid session claims JSON")?;
        if claims.v != 1 {
            bail!("unsupported session token version");
        }
        if now_unix > claims.exp {
            bail!("session token expired");
        }
        Ok(claims)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Oxe1Aad {
    pub v: u8,
    pub vault_id: String,
    pub seq: i64,
    pub device_id: String,
    pub schema_version: i64,
    pub uncompressed_sha256: String,
    pub uncompressed_size: u64,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct ValidatedOxe1 {
    pub aad: Oxe1Aad,
    pub aad_json: String,
    pub blob_sha256: String,
    pub blob_size: usize,
}

pub fn inspect_oxe1_envelope(bytes: &[u8]) -> Result<ValidatedOxe1> {
    if bytes.len() < 8 {
        bail!("snapshot blob too short");
    }
    if &bytes[..4] != OXE1_MAGIC {
        bail!("snapshot blob must start with OXE1 encrypted envelope header");
    }
    let aad_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if aad_len == 0 || aad_len > MAX_OXE1_AAD_BYTES {
        bail!("invalid OXE1 AAD length");
    }
    if bytes.len() < 8 + aad_len + MIN_OXE1_OVERHEAD_AFTER_AAD {
        bail!("truncated OXE1 envelope");
    }

    let aad_slice = &bytes[8..8 + aad_len];
    let aad_json = std::str::from_utf8(aad_slice)
        .context("OXE1 AAD must be valid UTF-8")?
        .to_string();
    let aad: Oxe1Aad = serde_json::from_str(&aad_json).context("invalid OXE1 AAD JSON")?;
    if aad.v != 1 {
        bail!("unsupported OXE1 envelope version {}", aad.v);
    }
    if aad.vault_id.trim().is_empty() || aad.vault_id.len() > 64 {
        bail!("invalid vault_id in OXE1 AAD");
    }
    if aad.schema_version < 1 {
        bail!("invalid schema_version in OXE1 AAD");
    }
    if aad.uncompressed_sha256.len() != 64
        || !aad
            .uncompressed_sha256
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    {
        bail!("invalid uncompressed_sha256 in OXE1 AAD");
    }

    Ok(ValidatedOxe1 {
        aad,
        aad_json,
        blob_sha256: sha256_hex(bytes),
        blob_size: bytes.len(),
    })
}

pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}
