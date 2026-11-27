use axum::http::{HeaderValue, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::StreamExt;
use hkdf::Hkdf;
use oxidium_node::config::NodeConfig;
use oxidium_node::create_app;
use oxidium_node::crypto::{
    InvitePayload, Oxe1Aad, canonical_client_auth_message, canonical_pair_ack_message,
    canonical_pair_message, canonical_server_challenge_message, format_pub_key, key_fingerprint,
    random_b64url, sha256_hex, verify_signature,
};
use oxidium_node::storage::DEFAULT_USER_ID;
use rand::RngCore;
use reqwest::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

struct TestServer {
    base_url: String,
    ws_url: String,
    state: std::sync::Arc<oxidium_node::api::AppState>,
    _dir: tempfile::TempDir,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_test_server(mut cfg: NodeConfig, dir: tempfile::TempDir) -> TestServer {
    cfg.data_dir = dir.path().to_path_buf();
    cfg.bind_addr = "127.0.0.1:0".to_string();
    let (state, router) = create_app(cfg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let ws_url = format!("ws://{addr}/v1/ws");

    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    TestServer {
        base_url,
        ws_url,
        state,
        _dir: dir,
        handle,
    }
}

fn default_test_config() -> NodeConfig {
    NodeConfig {
        rate_limit_auth_per_min: 1000,
        rate_limit_api_per_min: 1000,
        retention_count: 1,
        ..NodeConfig::default()
    }
}

fn build_dummy_oxe1(vmk: &[u8; 32], seq: i64, device_id: &str, payload: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload).unwrap();
    let gz = enc.finish().unwrap();

    let mut hasher = Sha256::new();
    hasher.update(b"oxvault-id");
    hasher.update(vmk);
    let vault_id = hex::encode(&hasher.finalize()[..8]);

    let aad = Oxe1Aad {
        v: 1,
        vault_id,
        seq,
        device_id: device_id.to_string(),
        schema_version: 4,
        uncompressed_sha256: sha256_hex(payload),
        uncompressed_size: payload.len() as u64,
        created_at: Utc::now().to_rfc3339(),
    };
    let aad_bytes = serde_json::to_vec(&aad).unwrap();
    let aad_len_be = (aad_bytes.len() as u32).to_be_bytes();

    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);

    let hk = Hkdf::<Sha256>::new(Some(&salt), vmk);
    let mut key = [0u8; 32];
    hk.expand(b"oxsync-v1-snapshot-xchacha20poly1305", &mut key)
        .unwrap();

    let mut aead_aad = Vec::new();
    aead_aad.extend_from_slice(b"OXE1");
    aead_aad.extend_from_slice(&aad_len_be);
    aead_aad.extend_from_slice(&aad_bytes);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &gz,
                aad: &aead_aad,
            },
        )
        .unwrap();

    let mut out = Vec::new();
    out.extend_from_slice(b"OXE1");
    out.extend_from_slice(&aad_len_be);
    out.extend_from_slice(&aad_bytes);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

async fn authenticate_client(
    http: &Client,
    base_url: &str,
    client_signing: &SigningKey,
    server_vk: &VerifyingKey,
    server_fp: &str,
) -> (String, String) {
    let client_vk = client_signing.verifying_key();
    let client_pub = format_pub_key(&client_vk);
    let client_fp = key_fingerprint(&client_vk);
    let client_nonce = random_b64url(32);

    let ch_resp: Value = http
        .post(format!("{base_url}/v1/auth/challenge"))
        .json(&serde_json::json!({
            "client_pub": client_pub,
            "client_nonce": client_nonce,
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let challenge_id = ch_resp["challenge_id"].as_str().unwrap().to_string();
    let server_nonce = ch_resp["server_nonce"].as_str().unwrap();
    let expires_at = ch_resp["expires_at"].as_i64().unwrap();
    let server_sig = ch_resp["server_sig"].as_str().unwrap();

    let server_msg = canonical_server_challenge_message(
        &challenge_id,
        server_nonce,
        &client_nonce,
        &client_fp,
        expires_at,
    );
    verify_signature(server_vk, server_msg.as_bytes(), server_sig)
        .expect("server challenge signature must verify");

    let auth_msg = canonical_client_auth_message(
        &challenge_id,
        server_nonce,
        &client_nonce,
        server_fp,
        &client_fp,
    );
    let client_sig = STANDARD_NO_PAD.encode(client_signing.sign(auth_msg.as_bytes()).to_bytes());

    let verify_resp: Value = http
        .post(format!("{base_url}/v1/auth/verify"))
        .json(&serde_json::json!({
            "challenge_id": challenge_id,
            "client_sig": client_sig,
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    (
        verify_resp["token"].as_str().unwrap().to_string(),
        verify_resp["device_id"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn full_pairing_auth_single_snapshot_retention_ws_and_revocation_e2e() {
    let srv = spawn_test_server(default_test_config(), tempfile::tempdir().unwrap()).await;
    let http = Client::new();

    // 1. Health & Info + security headers
    let health_resp = http
        .get(format!("{}/v1/health", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    assert_eq!(
        health_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        health_resp.headers().get("x-frame-options").unwrap(),
        "DENY"
    );

    let info: Value = http
        .get(format!("{}/v1/info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["protocol"], "oxsync-v1");
    assert_eq!(info["retention_count"], 1);
    let server_fp = info["fingerprint"].as_str().unwrap().to_string();
    let server_vk = srv.state.identity.verifying_key();

    // 2. Pair Device A via single-use invite ticket under default user
    let raw_ticket = [0x9Au8; 16];
    let ticket_b64 = URL_SAFE_NO_PAD.encode(raw_ticket);
    let ticket_hash = sha256_hex(&raw_ticket);
    srv.state
        .storage
        .create_pairing_ticket(
            DEFAULT_USER_ID,
            &ticket_hash,
            "test",
            Utc::now().timestamp() + 600,
        )
        .unwrap();

    let invite_code = InvitePayload {
        v: 1,
        u: srv.base_url.clone(),
        k: STANDARD_NO_PAD.encode(server_vk.to_bytes()),
        t: ticket_b64.clone(),
        e: Utc::now().timestamp() + 600,
    }
    .encode()
    .unwrap();
    assert_eq!(InvitePayload::decode(&invite_code).unwrap().u, srv.base_url);

    let dev_a_key = SigningKey::from_bytes(&[0xA1u8; 32]);
    let dev_a_pub = format_pub_key(&dev_a_key.verifying_key());
    let dev_a_fp = key_fingerprint(&dev_a_key.verifying_key());
    let pair_ts = Utc::now().timestamp();
    let pair_msg =
        canonical_pair_message(&ticket_hash, &server_fp, &dev_a_pub, "Laptop-A", pair_ts);
    let pair_sig = STANDARD_NO_PAD.encode(dev_a_key.sign(pair_msg.as_bytes()).to_bytes());

    let pair_res: Value = http
        .post(format!("{}/v1/pair", srv.base_url))
        .json(&serde_json::json!({
            "ticket_b64": ticket_b64,
            "device_name": "Laptop-A",
            "client_pub": dev_a_pub,
            "timestamp": pair_ts,
            "client_sig": pair_sig,
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_a_id = pair_res["device_id"].as_str().unwrap().to_string();
    let ack_ts = pair_res["timestamp"].as_i64().unwrap();
    let ack_msg = canonical_pair_ack_message(&dev_a_id, &server_fp, &dev_a_fp, ack_ts);
    verify_signature(
        &server_vk,
        ack_msg.as_bytes(),
        pair_res["server_sig"].as_str().unwrap(),
    )
    .unwrap();

    // 3. Reusing the same invite ticket MUST fail
    let second_pair = http
        .post(format!("{}/v1/pair", srv.base_url))
        .json(&serde_json::json!({
            "ticket_b64": ticket_b64,
            "device_name": "Attacker",
            "client_pub": dev_a_pub,
            "timestamp": pair_ts,
            "client_sig": pair_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(second_pair.status(), StatusCode::UNAUTHORIZED);

    // 4. Register Device B via manual SSH-style key add
    let dev_b_key = SigningKey::from_bytes(&[0xB2u8; 32]);
    let dev_b_pub = format_pub_key(&dev_b_key.verifying_key());
    let dev_b_fp = key_fingerprint(&dev_b_key.verifying_key());
    let dev_b = srv
        .state
        .storage
        .add_manual_device(DEFAULT_USER_ID, "Desktop-B", &dev_b_pub, &dev_b_fp)
        .unwrap();

    let (token_a, _) =
        authenticate_client(&http, &srv.base_url, &dev_a_key, &server_vk, &server_fp).await;
    let (token_b, _) =
        authenticate_client(&http, &srv.base_url, &dev_b_key, &server_vk, &server_fp).await;

    // 5. Connect WebSocket for Device B and verify hello + live head_updated push
    let mut ws_req = srv.ws_url.clone().into_client_request().unwrap();
    ws_req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token_b}")).unwrap(),
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let hello = ws_stream.next().await.unwrap().unwrap();
    let hello_json: Value = serde_json::from_str(hello.to_text().unwrap()).unwrap();
    assert_eq!(hello_json["type"], "hello");
    assert_eq!(hello_json["head_seq"], 0);

    // 6. Push 3 E2EE snapshots from Device A; retention=1 must keep only the single latest blob!
    let vmk = [0x55u8; 32];
    let mut blob_hashes = Vec::new();
    for expected_seq in 0..3i64 {
        let blob = build_dummy_oxe1(
            &vmk,
            expected_seq + 1,
            &dev_a_id,
            format!("payload-{expected_seq}").as_bytes(),
        );
        let hash = sha256_hex(&blob);
        blob_hashes.push(hash);
        let push = http
            .post(format!("{}/v1/vault/snapshots", srv.base_url))
            .bearer_auth(&token_a)
            .header("X-OxSync-Expected-Seq", expected_seq.to_string())
            .body(blob)
            .send()
            .await
            .unwrap();
        assert_eq!(push.status(), StatusCode::OK);
    }

    // Superseded CAS files removed from disk immediately; only latest exists
    assert!(
        !srv.state
            .storage
            .blob_path(DEFAULT_USER_ID, &blob_hashes[0])
            .exists()
    );
    assert!(
        !srv.state
            .storage
            .blob_path(DEFAULT_USER_ID, &blob_hashes[1])
            .exists()
    );
    assert!(
        srv.state
            .storage
            .blob_path(DEFAULT_USER_ID, &blob_hashes[2])
            .exists()
    );

    let ws_msg = ws_stream.next().await.unwrap().unwrap();
    if let Message::Text(txt) = ws_msg {
        let ev: Value = serde_json::from_str(&txt).unwrap();
        assert_eq!(ev["type"], "head_updated");
        assert_eq!(ev["seq"], 1);
    } else {
        panic!("expected text WS event");
    }

    let revs: Vec<Value> = http
        .get(format!("{}/v1/vault/revisions", srv.base_url))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(revs.len(), 1);
    assert_eq!(revs[0]["seq"], 3);

    // 7. Optimistic locking conflict from Device B using stale expected_seq = 1
    let stale_blob = build_dummy_oxe1(&vmk, 2, &dev_b.id, b"offline-conflict");
    let conflict_resp = http
        .post(format!("{}/v1/vault/snapshots", srv.base_url))
        .bearer_auth(&token_b)
        .header("X-OxSync-Expected-Seq", "1")
        .body(stale_blob)
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    let conflict_json: Value = conflict_resp.json().await.unwrap();
    assert_eq!(conflict_json["current_seq"], 3);

    // 8. Non-OXE1 blob is rejected with 400
    let bad_blob = http
        .post(format!("{}/v1/vault/snapshots", srv.base_url))
        .bearer_auth(&token_a)
        .header("X-OxSync-Expected-Seq", "3")
        .body(b"SQLite format 3\0not encrypted".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_blob.status(), StatusCode::BAD_REQUEST);

    // 9. Latest snapshot downloads cleanly
    let latest_resp = http
        .get(format!("{}/v1/vault/snapshots/latest", srv.base_url))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap();
    assert_eq!(latest_resp.status(), StatusCode::OK);
    assert_eq!(latest_resp.headers().get("x-oxsync-seq").unwrap(), "3");

    // 10. Revoking Device B invalidates its token immediately
    let del_resp = http
        .delete(format!("{}/v1/devices/{}", srv.base_url, dev_b.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);

    let revoked_head = http
        .get(format!("{}/v1/vault/head", srv.base_url))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_head.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn multi_user_strict_isolation_e2e() {
    let srv = spawn_test_server(default_test_config(), tempfile::tempdir().unwrap()).await;
    let http = Client::new();
    let server_vk = srv.state.identity.verifying_key();
    let server_fp = srv.state.identity.fingerprint.clone();

    let alice = srv
        .state
        .storage
        .create_user("alice", "Alice", None)
        .unwrap();
    let bob = srv.state.storage.create_user("bob", "Bob", None).unwrap();

    let alice_key = SigningKey::from_bytes(&[0x1Au8; 32]);
    let alice_pub = format_pub_key(&alice_key.verifying_key());
    let alice_fp = key_fingerprint(&alice_key.verifying_key());
    let alice_dev = srv
        .state
        .storage
        .add_manual_device(&alice.id, "Alice-Laptop", &alice_pub, &alice_fp)
        .unwrap();

    let bob_key = SigningKey::from_bytes(&[0x2Bu8; 32]);
    let bob_pub = format_pub_key(&bob_key.verifying_key());
    let bob_fp = key_fingerprint(&bob_key.verifying_key());
    let bob_dev = srv
        .state
        .storage
        .add_manual_device(&bob.id, "Bob-PC", &bob_pub, &bob_fp)
        .unwrap();

    // Same pubkey CANNOT be added to Bob
    assert!(
        srv.state
            .storage
            .add_manual_device(&bob.id, "Duplicate", &alice_pub, &alice_fp)
            .is_err()
    );

    let (tok_alice, _) =
        authenticate_client(&http, &srv.base_url, &alice_key, &server_vk, &server_fp).await;
    let (tok_bob, _) =
        authenticate_client(&http, &srv.base_url, &bob_key, &server_vk, &server_fp).await;

    // Connect Bob WebSocket
    let mut ws_req = srv.ws_url.clone().into_client_request().unwrap();
    ws_req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {tok_bob}")).unwrap(),
    );
    let (mut bob_ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let _ = bob_ws.next().await.unwrap().unwrap(); // hello(0)

    // Alice pushes her vault
    let alice_vmk = [0xAAu8; 32];
    let alice_blob = build_dummy_oxe1(&alice_vmk, 1, &alice_dev.id, b"alice-grades");
    let push_a = http
        .post(format!("{}/v1/vault/snapshots", srv.base_url))
        .bearer_auth(&tok_alice)
        .header("X-OxSync-Expected-Seq", "0")
        .body(alice_blob)
        .send()
        .await
        .unwrap();
    assert_eq!(push_a.status(), StatusCode::OK);

    // Bob's WebSocket MUST NOT receive Alice's HeadUpdated event
    let ws_wait = tokio::time::timeout(Duration::from_millis(200), bob_ws.next()).await;
    assert!(ws_wait.is_err(), "Bob WS must not see Alice events");

    // Bob's head stays 0 and latest returns 404
    let bob_head: Value = http
        .get(format!("{}/v1/vault/head", srv.base_url))
        .bearer_auth(&tok_bob)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_head["seq"], 0);

    let bob_latest = http
        .get(format!("{}/v1/vault/snapshots/latest", srv.base_url))
        .bearer_auth(&tok_bob)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_latest.status(), StatusCode::NOT_FOUND);

    // Bob pushes his own vault starting from seq 0 independently
    let bob_vmk = [0xBBu8; 32];
    let bob_blob = build_dummy_oxe1(&bob_vmk, 1, &bob_dev.id, b"bob-grades");
    let push_b = http
        .post(format!("{}/v1/vault/snapshots", srv.base_url))
        .bearer_auth(&tok_bob)
        .header("X-OxSync-Expected-Seq", "0")
        .body(bob_blob)
        .send()
        .await
        .unwrap();
    assert_eq!(push_b.status(), StatusCode::OK);

    // Alice cannot list or revoke Bob's device
    let alice_devices: Vec<Value> = http
        .get(format!("{}/v1/devices", srv.base_url))
        .bearer_auth(&tok_alice)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_devices.len(), 1);
    assert_eq!(alice_devices[0]["id"], alice_dev.id);

    let cross_revoke = http
        .delete(format!("{}/v1/devices/{}", srv.base_url, bob_dev.id))
        .bearer_auth(&tok_alice)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_revoke.status(), StatusCode::NOT_FOUND);

    // Disabling Bob blocks Bob immediately while Alice keeps working
    srv.state.storage.disable_user("bob").unwrap();
    let bob_blocked = http
        .get(format!("{}/v1/vault/head", srv.base_url))
        .bearer_auth(&tok_bob)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_blocked.status(), StatusCode::FORBIDDEN);

    let alice_ok = http
        .get(format!("{}/v1/vault/head", srv.base_url))
        .bearer_auth(&tok_alice)
        .send()
        .await
        .unwrap();
    assert_eq!(alice_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn rate_limiting_challenge_replay_and_gc_orphan_blobs() {
    let mut cfg = default_test_config();
    cfg.rate_limit_auth_per_min = 3;
    let srv = spawn_test_server(cfg, tempfile::tempdir().unwrap()).await;
    let http = Client::new();

    let dev_key = SigningKey::from_bytes(&[0xC3u8; 32]);
    let dev_pub = format_pub_key(&dev_key.verifying_key());
    let dev_fp = key_fingerprint(&dev_key.verifying_key());
    srv.state
        .storage
        .add_manual_device(DEFAULT_USER_ID, "RateTest", &dev_pub, &dev_fp)
        .unwrap();

    let client_nonce = random_b64url(32);
    let ch: Value = http
        .post(format!("{}/v1/auth/challenge", srv.base_url))
        .json(&serde_json::json!({
            "client_pub": dev_pub,
            "client_nonce": client_nonce,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch_id = ch["challenge_id"].as_str().unwrap();
    let msg = canonical_client_auth_message(
        ch_id,
        ch["server_nonce"].as_str().unwrap(),
        &client_nonce,
        &srv.state.identity.fingerprint,
        &dev_fp,
    );
    let sig = STANDARD_NO_PAD.encode(dev_key.sign(msg.as_bytes()).to_bytes());

    let ok_verify = http
        .post(format!("{}/v1/auth/verify", srv.base_url))
        .json(&serde_json::json!({ "challenge_id": ch_id, "client_sig": sig }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_verify.status(), StatusCode::OK);

    let replay_verify = http
        .post(format!("{}/v1/auth/verify", srv.base_url))
        .json(&serde_json::json!({ "challenge_id": ch_id, "client_sig": sig }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_verify.status(), StatusCode::UNAUTHORIZED);

    let rate_limited = http
        .post(format!("{}/v1/auth/challenge", srv.base_url))
        .json(&serde_json::json!({ "client_pub": dev_pub, "client_nonce": random_b64url(32) }))
        .send()
        .await
        .unwrap();
    assert_eq!(rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);

    let orphan_dir: PathBuf = srv
        .state
        .storage
        .blobs_dir()
        .join(DEFAULT_USER_ID)
        .join("ab")
        .join("cd");
    std::fs::create_dir_all(&orphan_dir).unwrap();
    let orphan_file = orphan_dir.join("abcddeadbeef.oxe1");
    std::fs::write(&orphan_file, b"orphan").unwrap();
    let (removed, reclaimed) = srv.state.storage.gc_orphan_blobs().unwrap();
    assert_eq!(removed, 1);
    assert_eq!(reclaimed, 6);
    assert!(!orphan_file.exists());
}
