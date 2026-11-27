use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use hkdf::Hkdf;
use oxidium_node::crypto::{
    InvitePayload, NodeIdentity, Oxe1Aad, SessionTokenManager, canonical_client_auth_message,
    canonical_pair_ack_message, canonical_pair_message, canonical_server_challenge_message,
    format_pub_key, inspect_oxe1_envelope, key_fingerprint, parse_priv_key, parse_pub_key,
    sha256_hex, verify_signature,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;

#[derive(Serialize, Deserialize)]
struct GoldenVectors {
    version: u8,
    server_seed_hex: String,
    server_pub: String,
    server_fingerprint: String,
    client_seed_hex: String,
    client_pub: String,
    client_fingerprint: String,
    vmk_hex: String,
    vmk_recovery_code: String,
    vault_id: String,
    invite_code: String,
    ticket_sha256_hex: String,
    device_id: String,
    device_name: String,
    timestamp_unix: i64,
    pair_message: String,
    pair_client_sig: String,
    pair_ack_message: String,
    pair_server_sig: String,
    challenge_id: String,
    server_nonce_b64: String,
    client_nonce_b64: String,
    challenge_expires_at: i64,
    server_challenge_message: String,
    server_challenge_sig: String,
    client_auth_message: String,
    client_auth_sig: String,
    oxe1_plaintext_utf8: String,
    oxe1_salt_hex: String,
    oxe1_nonce_hex: String,
    oxe1_created_at: String,
    oxe1_envelope_b64: String,
}

fn encode_vault_recovery_code(vmk: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oxvault-v1");
    hasher.update(vmk);
    let check = hasher.finalize();

    let mut payload = [0u8; 36];
    payload[..32].copy_from_slice(vmk);
    payload[32..36].copy_from_slice(&check[..4]);

    let encoded = BASE32_NOPAD.encode(&payload);
    let grouped = encoded
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-");
    format!("oxvault-v1-{grouped}")
}

fn decode_vault_recovery_code(code: &str) -> anyhow::Result<[u8; 32]> {
    let clean: String = code
        .trim()
        .strip_prefix("oxvault-v1-")
        .ok_or_else(|| anyhow::anyhow!("missing oxvault-v1- prefix"))?
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(|c| c.to_uppercase())
        .collect();
    let payload = BASE32_NOPAD.decode(clean.as_bytes())?;
    if payload.len() != 36 {
        anyhow::bail!("invalid vault key payload length {}", payload.len());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"oxvault-v1");
    hasher.update(&payload[..32]);
    let expected = hasher.finalize();
    if payload[32..36] != expected[..4] {
        anyhow::bail!("vault key checksum mismatch");
    }
    let mut vmk = [0u8; 32];
    vmk.copy_from_slice(&payload[..32]);
    Ok(vmk)
}

fn compute_vault_id(vmk: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"oxvault-id");
    hasher.update(vmk);
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

#[allow(clippy::too_many_arguments)]
fn seal_oxe1(
    vmk: &[u8; 32],
    seq: i64,
    device_id: &str,
    schema_version: i64,
    created_at: &str,
    plaintext: &[u8],
    salt: [u8; 32],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(plaintext).unwrap();
    let gz = enc.finish().unwrap();

    let aad = Oxe1Aad {
        v: 1,
        vault_id: compute_vault_id(vmk),
        seq,
        device_id: device_id.to_string(),
        schema_version,
        uncompressed_sha256: sha256_hex(plaintext),
        uncompressed_size: plaintext.len() as u64,
        created_at: created_at.to_string(),
    };
    let aad_bytes = serde_json::to_vec(&aad).unwrap();
    let aad_len_be = (aad_bytes.len() as u32).to_be_bytes();

    let hk = Hkdf::<Sha256>::new(Some(&salt), vmk);
    let mut enc_key = [0u8; 32];
    hk.expand(b"oxsync-v1-snapshot-xchacha20poly1305", &mut enc_key)
        .unwrap();

    let mut aead_aad = Vec::with_capacity(8 + aad_bytes.len());
    aead_aad.extend_from_slice(b"OXE1");
    aead_aad.extend_from_slice(&aad_len_be);
    aead_aad.extend_from_slice(&aad_bytes);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&enc_key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &gz,
                aad: &aead_aad,
            },
        )
        .unwrap();

    let mut out = Vec::with_capacity(8 + aad_bytes.len() + 32 + 24 + ct.len());
    out.extend_from_slice(b"OXE1");
    out.extend_from_slice(&aad_len_be);
    out.extend_from_slice(&aad_bytes);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

fn open_oxe1(vmk: &[u8; 32], blob: &[u8]) -> anyhow::Result<(Oxe1Aad, Vec<u8>)> {
    let meta = inspect_oxe1_envelope(blob)?;
    let expected_vault_id = compute_vault_id(vmk);
    if meta.aad.vault_id != expected_vault_id {
        anyhow::bail!("vault_id mismatch");
    }
    let aad_len = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    let header_end = 8 + aad_len;
    let aead_aad = &blob[..header_end];
    let salt = &blob[header_end..header_end + 32];
    let nonce = &blob[header_end + 32..header_end + 56];
    let ct = &blob[header_end + 56..];

    let hk = Hkdf::<Sha256>::new(Some(salt), vmk);
    let mut enc_key = [0u8; 32];
    hk.expand(b"oxsync-v1-snapshot-xchacha20poly1305", &mut enc_key)
        .unwrap();
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&enc_key));
    let gz = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: aead_aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("AEAD decryption failed"))?;

    let mut dec = GzDecoder::new(&gz[..]);
    let mut plain = Vec::new();
    dec.read_to_end(&mut plain)?;
    if sha256_hex(&plain) != meta.aad.uncompressed_sha256 {
        anyhow::bail!("uncompressed SHA-256 mismatch");
    }
    Ok((meta.aad, plain))
}

#[test]
fn verify_protocol_golden_vectors() {
    let vec_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("protocol-vectors")
        .join("v1-vectors.json");
    let raw = std::fs::read_to_string(&vec_path).expect("v1-vectors.json must exist");
    let v: GoldenVectors = serde_json::from_str(&raw).unwrap();

    assert_eq!(v.version, 1);

    let server_seed: [u8; 32] = hex::decode(&v.server_seed_hex).unwrap().try_into().unwrap();
    let server = NodeIdentity::from_secret_bytes(server_seed);
    assert_eq!(server.public_key_str, v.server_pub);
    assert_eq!(server.fingerprint, v.server_fingerprint);

    let client_vk = parse_pub_key(&v.client_pub).unwrap();
    assert_eq!(key_fingerprint(&client_vk), v.client_fingerprint);

    let invite = InvitePayload::decode(&v.invite_code).unwrap();
    assert_eq!(invite.ticket_sha256_hex().unwrap(), v.ticket_sha256_hex);

    let vmk_bytes: [u8; 32] = hex::decode(&v.vmk_hex).unwrap().try_into().unwrap();
    assert_eq!(encode_vault_recovery_code(&vmk_bytes), v.vmk_recovery_code);
    assert_eq!(
        decode_vault_recovery_code(&v.vmk_recovery_code).unwrap(),
        vmk_bytes
    );
    assert_eq!(compute_vault_id(&vmk_bytes), v.vault_id);

    // Tampered recovery code fails checksum
    let mut bad_code = v.vmk_recovery_code.clone();
    bad_code.pop();
    bad_code.push('A');
    assert!(decode_vault_recovery_code(&bad_code).is_err());

    verify_signature(&client_vk, v.pair_message.as_bytes(), &v.pair_client_sig).unwrap();
    verify_signature(
        &server.verifying_key(),
        v.pair_ack_message.as_bytes(),
        &v.pair_server_sig,
    )
    .unwrap();
    verify_signature(
        &server.verifying_key(),
        v.server_challenge_message.as_bytes(),
        &v.server_challenge_sig,
    )
    .unwrap();
    verify_signature(
        &client_vk,
        v.client_auth_message.as_bytes(),
        &v.client_auth_sig,
    )
    .unwrap();

    // Cross-message tampering fails verification
    assert!(verify_signature(&client_vk, b"tampered", &v.client_auth_sig).is_err());

    let blob = STANDARD_NO_PAD.decode(&v.oxe1_envelope_b64).unwrap();
    let (aad, plain) = open_oxe1(&vmk_bytes, &blob).unwrap();
    assert_eq!(aad.seq, 1);
    assert_eq!(aad.vault_id, v.vault_id);
    assert_eq!(String::from_utf8(plain).unwrap(), v.oxe1_plaintext_utf8);

    // Deterministic seal -> open roundtrip
    let client_signing =
        SigningKey::from_bytes(&hex::decode(&v.client_seed_hex).unwrap().try_into().unwrap());
    assert_eq!(
        format_pub_key(&client_signing.verifying_key()),
        v.client_pub
    );
    let salt: [u8; 32] = hex::decode(&v.oxe1_salt_hex).unwrap().try_into().unwrap();
    let nonce: [u8; 24] = hex::decode(&v.oxe1_nonce_hex).unwrap().try_into().unwrap();
    let re_sealed = seal_oxe1(
        &vmk_bytes,
        1,
        &v.device_id,
        4,
        &v.oxe1_created_at,
        v.oxe1_plaintext_utf8.as_bytes(),
        salt,
        nonce,
    );
    let (_, re_plain) = open_oxe1(&vmk_bytes, &re_sealed).unwrap();
    assert_eq!(String::from_utf8(re_plain).unwrap(), v.oxe1_plaintext_utf8);
    assert_eq!(
        STANDARD_NO_PAD.encode(
            client_signing
                .sign(v.client_auth_message.as_bytes())
                .to_bytes()
        ),
        v.client_auth_sig
    );

    // Canonical signing strings match golden vectors
    assert_eq!(
        canonical_pair_message(
            &v.ticket_sha256_hex,
            &v.server_fingerprint,
            &v.client_pub,
            &v.device_name,
            v.timestamp_unix
        ),
        v.pair_message
    );
    assert_eq!(
        canonical_pair_ack_message(
            &v.device_id,
            &v.server_fingerprint,
            &v.client_fingerprint,
            v.timestamp_unix
        ),
        v.pair_ack_message
    );
    assert_eq!(
        canonical_server_challenge_message(
            &v.challenge_id,
            &v.server_nonce_b64,
            &v.client_nonce_b64,
            &v.client_fingerprint,
            v.challenge_expires_at
        ),
        v.server_challenge_message
    );
    assert_eq!(
        canonical_client_auth_message(
            &v.challenge_id,
            &v.server_nonce_b64,
            &v.client_nonce_b64,
            &v.server_fingerprint,
            &v.client_fingerprint
        ),
        v.client_auth_message
    );

    // Wrong VMK rejected cleanly
    assert!(open_oxe1(&[0x99u8; 32], &blob).is_err());
}

#[test]
fn session_tokens_and_key_files_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let id1 = NodeIdentity::load_or_generate(dir.path()).unwrap();
    let id2 = NodeIdentity::load_or_generate(dir.path()).unwrap();
    assert_eq!(id1.public_key_str, id2.public_key_str);
    assert_eq!(id1.fingerprint, id2.fingerprint);

    let key_text = std::fs::read_to_string(dir.path().join("node_identity.key")).unwrap();
    assert!(key_text.starts_with("oxd-ed25519-priv-v1:"));
    let parsed = parse_priv_key(&key_text).unwrap();
    assert_eq!(
        NodeIdentity::from_secret_bytes(*parsed).fingerprint,
        id1.fingerprint
    );

    let mgr = SessionTokenManager::from_identity_secret(&parsed);
    let now = 1_800_000_000i64;
    let tok = mgr
        .issue("default", "dev-1", &id1.fingerprint, now, 900)
        .unwrap();
    assert!(tok.starts_with("oxtok1."));
    let claims = mgr.verify(&tok, now + 100).unwrap();
    assert_eq!(claims.u, "default");
    assert_eq!(claims.d, "dev-1");
    assert!(mgr.verify(&tok, now + 901).is_err());

    let mut tampered = tok.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(mgr.verify(&tampered, now + 10).is_err());
}
