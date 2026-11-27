use crate::config::NodeConfig;
use crate::crypto::{
    NodeIdentity, PROTOCOL_ID, SessionTokenManager, canonical_client_auth_message,
    canonical_pair_ack_message, canonical_pair_message, canonical_server_challenge_message,
    inspect_oxe1_envelope, key_fingerprint, parse_pub_key, random_b64url, verify_signature,
};
use crate::error::{NodeError, NodeResult};
use crate::middleware::{RateLimiter, extract_client_ip};
use crate::storage::{DeviceRecord, NodeStorage, RevisionSummary, VaultHead};
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::broadcast;
use tower_http::set_header::SetResponseHeaderLayer;

const PAIR_TIMESTAMP_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsEvent {
    Hello {
        head_seq: i64,
    },
    HeadUpdated {
        #[serde(skip_serializing)]
        user_id: String,
        seq: i64,
        vault_id: String,
        device_id: String,
        device_name: String,
        updated_at: String,
        blob_sha256: String,
    },
}

pub struct AppState {
    pub config: NodeConfig,
    pub identity: NodeIdentity,
    pub tokens: SessionTokenManager,
    pub storage: Arc<NodeStorage>,
    pub auth_limiter: RateLimiter,
    pub api_limiter: RateLimiter,
    pub ws_tx: broadcast::Sender<WsEvent>,
    pub revoked_tx: broadcast::Sender<String>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let max_body = state.config.max_blob_bytes;
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/info", get(info))
        .route("/v1/pair", post(pair))
        .route("/v1/auth/challenge", post(auth_challenge))
        .route("/v1/auth/verify", post(auth_verify))
        .route("/v1/vault/head", get(vault_head))
        .route("/v1/vault/snapshots", post(push_snapshot))
        .route("/v1/vault/snapshots/latest", get(get_latest_snapshot))
        .route("/v1/vault/revisions", get(list_revisions))
        .route("/v1/vault/revisions/{seq}", get(get_revision_by_seq))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_device))
        .route("/v1/ws", get(ws_handler))
        .with_state(state)
        .layer(DefaultBodyLimit::max(max_body))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        ))
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Serialize)]
struct InfoResponse {
    protocol: &'static str,
    version: &'static str,
    node_pub: String,
    fingerprint: String,
    max_blob_bytes: usize,
    max_vault_bytes: u64,
    retention_count: usize,
}

async fn info(State(state): State<Arc<AppState>>) -> Json<InfoResponse> {
    Json(InfoResponse {
        protocol: PROTOCOL_ID,
        version: env!("CARGO_PKG_VERSION"),
        node_pub: state.identity.public_key_str.clone(),
        fingerprint: state.identity.fingerprint.clone(),
        max_blob_bytes: state.config.max_blob_bytes,
        max_vault_bytes: state.config.max_vault_bytes,
        retention_count: state.config.retention_count,
    })
}

#[derive(Deserialize)]
struct PairRequest {
    ticket_b64: String,
    device_name: String,
    client_pub: String,
    timestamp: i64,
    client_sig: String,
}

#[derive(Serialize)]
struct PairResponse {
    device_id: String,
    server_pub: String,
    server_fingerprint: String,
    timestamp: i64,
    server_sig: String,
}

async fn pair(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PairRequest>,
) -> NodeResult<Json<PairResponse>> {
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);
    if let Err(retry) = state
        .auth_limiter
        .check_and_record(&format!("ip:{client_ip}"))
    {
        return Err(NodeError::TooManyRequests(format!(
            "pairing rate limit exceeded; retry in {retry}s"
        )));
    }

    let device_name = sanitize_device_name(&req.device_name)?;
    let now = Utc::now().timestamp();
    if (now - req.timestamp).abs() > PAIR_TIMESTAMP_SKEW_SECS {
        return Err(NodeError::Unauthorized(
            "pairing timestamp outside allowed clock skew window".into(),
        ));
    }

    let client_vk = parse_pub_key(&req.client_pub)
        .map_err(|e| NodeError::BadRequest(format!("invalid client_pub: {e}")))?;
    let canonical_client_pub = crate::crypto::format_pub_key(&client_vk);
    let client_fp = key_fingerprint(&client_vk);

    let dummy_invite = crate::crypto::InvitePayload {
        v: 1,
        u: String::new(),
        k: String::new(),
        t: req.ticket_b64.trim().to_string(),
        e: 0,
    };
    let ticket_hash = dummy_invite
        .ticket_sha256_hex()
        .map_err(|e| NodeError::BadRequest(format!("invalid ticket_b64: {e}")))?;

    let msg = canonical_pair_message(
        &ticket_hash,
        &state.identity.fingerprint,
        &canonical_client_pub,
        &device_name,
        req.timestamp,
    );
    verify_signature(&client_vk, msg.as_bytes(), &req.client_sig)
        .map_err(|_| NodeError::Unauthorized("invalid client Ed25519 pair signature".into()))?;

    let device = state.storage.consume_invite_and_register_device(
        &ticket_hash,
        &device_name,
        &canonical_client_pub,
        &client_fp,
        now,
        Some(&client_ip),
    )?;

    let server_ts = Utc::now().timestamp();
    let ack_msg = canonical_pair_ack_message(
        &device.id,
        &state.identity.fingerprint,
        &device.fingerprint,
        server_ts,
    );
    let server_sig = state.identity.sign(ack_msg.as_bytes());

    Ok(Json(PairResponse {
        device_id: device.id,
        server_pub: state.identity.public_key_str.clone(),
        server_fingerprint: state.identity.fingerprint.clone(),
        timestamp: server_ts,
        server_sig,
    }))
}

#[derive(Deserialize)]
struct AuthChallengeRequest {
    client_pub: String,
    client_nonce: String,
}

#[derive(Serialize)]
struct AuthChallengeResponse {
    challenge_id: String,
    server_nonce: String,
    expires_at: i64,
    server_sig: String,
}

async fn auth_challenge(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AuthChallengeRequest>,
) -> NodeResult<Json<AuthChallengeResponse>> {
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);
    if let Err(retry) = state
        .auth_limiter
        .check_and_record(&format!("ip:{client_ip}"))
    {
        return Err(NodeError::TooManyRequests(format!(
            "auth rate limit exceeded; retry in {retry}s"
        )));
    }

    if req.client_nonce.trim().len() < 16 || req.client_nonce.trim().len() > 128 {
        return Err(NodeError::BadRequest(
            "client_nonce must be 16..128 characters".into(),
        ));
    }

    let client_vk = parse_pub_key(&req.client_pub)
        .map_err(|e| NodeError::BadRequest(format!("invalid client_pub: {e}")))?;
    let canonical_pub = crate::crypto::format_pub_key(&client_vk);
    let client_fp = key_fingerprint(&client_vk);

    let dev = state
        .storage
        .find_active_device_for_auth(&canonical_pub, &client_fp)?;

    let now = Utc::now().timestamp();
    let challenge = state.storage.create_challenge(
        &dev.id,
        req.client_nonce.trim(),
        now,
        state.config.challenge_ttl_secs,
    )?;

    let sig_msg = canonical_server_challenge_message(
        &challenge.id,
        &challenge.server_nonce,
        &challenge.client_nonce,
        &dev.fingerprint,
        challenge.expires_at,
    );
    let server_sig = state.identity.sign(sig_msg.as_bytes());

    Ok(Json(AuthChallengeResponse {
        challenge_id: challenge.id,
        server_nonce: challenge.server_nonce,
        expires_at: challenge.expires_at,
        server_sig,
    }))
}

#[derive(Deserialize)]
struct AuthVerifyRequest {
    challenge_id: String,
    client_sig: String,
}

#[derive(Serialize)]
struct AuthVerifyResponse {
    token: String,
    expires_at: i64,
    device_id: String,
}

async fn auth_verify(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AuthVerifyRequest>,
) -> NodeResult<Json<AuthVerifyResponse>> {
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);
    if let Err(retry) = state
        .auth_limiter
        .check_and_record(&format!("ip:{client_ip}"))
    {
        return Err(NodeError::TooManyRequests(format!(
            "auth rate limit exceeded; retry in {retry}s"
        )));
    }

    let now = Utc::now().timestamp();
    let (challenge, dev, client_vk) = state
        .storage
        .consume_challenge(req.challenge_id.trim(), now)?;

    let expected_msg = canonical_client_auth_message(
        &challenge.id,
        &challenge.server_nonce,
        &challenge.client_nonce,
        &state.identity.fingerprint,
        &dev.fingerprint,
    );
    verify_signature(&client_vk, expected_msg.as_bytes(), &req.client_sig)
        .map_err(|_| NodeError::Unauthorized("invalid client Ed25519 auth signature".into()))?;

    let token = state
        .tokens
        .issue(
            &dev.user_id,
            &dev.id,
            &dev.fingerprint,
            now,
            state.config.session_ttl_secs,
        )
        .map_err(NodeError::Internal)?;

    Ok(Json(AuthVerifyResponse {
        token,
        expires_at: now + state.config.session_ttl_secs,
        device_id: dev.id,
    }))
}

async fn authenticate_device(state: &AppState, headers: &HeaderMap) -> NodeResult<DeviceRecord> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| NodeError::Unauthorized("missing Authorization Bearer header".into()))?;
    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or_else(|| {
            NodeError::Unauthorized("Authorization header must use Bearer scheme".into())
        })?;

    let now = Utc::now().timestamp();
    let claims = state
        .tokens
        .verify(token, now)
        .map_err(|e| NodeError::Unauthorized(format!("invalid session token: {e}")))?;

    if let Err(retry) = state
        .api_limiter
        .check_and_record(&format!("dev:{}", claims.d))
    {
        return Err(NodeError::TooManyRequests(format!(
            "API rate limit exceeded; retry in {retry}s"
        )));
    }

    let dev = state
        .storage
        .is_device_active(&claims.d)?
        .ok_or_else(|| NodeError::Forbidden("device is revoked or user is disabled".into()))?;
    if dev.user_id != claims.u {
        return Err(NodeError::Forbidden("user namespace mismatch".into()));
    }
    Ok(dev)
}

async fn vault_head(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> NodeResult<Json<VaultHead>> {
    let dev = authenticate_device(&state, &headers).await?;
    Ok(Json(state.storage.get_head(&dev.user_id)?))
}

#[derive(Serialize)]
struct PushSnapshotResponse {
    seq: i64,
    created_at: String,
    blob_sha256: String,
    blob_size: usize,
    pruned_revisions: usize,
}

async fn push_snapshot(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> NodeResult<Json<PushSnapshotResponse>> {
    let dev = authenticate_device(&state, &headers).await?;
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);

    if body.len() > state.config.max_blob_bytes {
        return Err(NodeError::PayloadTooLarge(format!(
            "blob size {} exceeds limit {}",
            body.len(),
            state.config.max_blob_bytes
        )));
    }

    let expected_seq: i64 = headers
        .get("x-oxsync-expected-seq")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| NodeError::BadRequest("missing X-OxSync-Expected-Seq header".into()))?
        .trim()
        .parse()
        .map_err(|_| NodeError::BadRequest("invalid X-OxSync-Expected-Seq header".into()))?;

    let validated = inspect_oxe1_envelope(&body)
        .map_err(|e| NodeError::BadRequest(format!("invalid OXE1 envelope: {e}")))?;

    if let Some(hdr_vault_id) = headers
        .get("x-oxsync-vault-id")
        .and_then(|v| v.to_str().ok())
        && hdr_vault_id.trim() != validated.aad.vault_id
    {
        return Err(NodeError::BadRequest(
            "X-OxSync-Vault-Id header does not match OXE1 AAD".into(),
        ));
    }

    let res = state.storage.put_snapshot(
        &dev.user_id,
        expected_seq,
        &dev.id,
        &validated,
        &body,
        state.config.retention_count,
        state.config.max_vault_bytes,
        Some(&client_ip),
    )?;

    let _ = state.ws_tx.send(WsEvent::HeadUpdated {
        user_id: dev.user_id,
        seq: res.seq,
        vault_id: validated.aad.vault_id,
        device_id: dev.id,
        device_name: dev.name,
        updated_at: res.created_at.clone(),
        blob_sha256: res.blob_sha256.clone(),
    });

    Ok(Json(PushSnapshotResponse {
        seq: res.seq,
        created_at: res.created_at,
        blob_sha256: res.blob_sha256,
        blob_size: res.blob_size,
        pruned_revisions: res.pruned_revisions,
    }))
}

async fn get_latest_snapshot(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> NodeResult<Response> {
    let dev = authenticate_device(&state, &headers).await?;
    let (summary, bytes) = state.storage.get_revision_blob(&dev.user_id, None)?;
    Ok(snapshot_binary_response(summary, bytes))
}

async fn list_revisions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> NodeResult<Json<Vec<RevisionSummary>>> {
    let dev = authenticate_device(&state, &headers).await?;
    Ok(Json(state.storage.list_revisions(&dev.user_id, 100)?))
}

async fn get_revision_by_seq(
    State(state): State<Arc<AppState>>,
    Path(seq): Path<i64>,
    headers: HeaderMap,
) -> NodeResult<Response> {
    let dev = authenticate_device(&state, &headers).await?;
    let (summary, bytes) = state.storage.get_revision_blob(&dev.user_id, Some(seq))?;
    Ok(snapshot_binary_response(summary, bytes))
}

fn snapshot_binary_response(summary: RevisionSummary, bytes: Vec<u8>) -> Response {
    let mut resp = (StatusCode::OK, bytes).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&summary.seq.to_string()) {
        h.insert(HeaderName::from_static("x-oxsync-seq"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&summary.blob_sha256) {
        h.insert(HeaderName::from_static("x-oxsync-sha256"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&summary.vault_id) {
        h.insert(HeaderName::from_static("x-oxsync-vault-id"), v);
    }
    resp
}

async fn list_devices(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> NodeResult<Json<Vec<DeviceRecord>>> {
    let dev = authenticate_device(&state, &headers).await?;
    Ok(Json(state.storage.list_devices(Some(&dev.user_id))?))
}

#[derive(Deserialize, Default)]
struct RevokeQuery {
    #[serde(default)]
    force: bool,
}

async fn revoke_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<RevokeQuery>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> NodeResult<Json<DeviceRecord>> {
    let actor = authenticate_device(&state, &headers).await?;
    if actor.id == id && !query.force {
        return Err(NodeError::BadRequest(
            "refusing to revoke current active device without ?force=true".into(),
        ));
    }
    let client_ip = extract_client_ip(&headers, peer_addr, state.config.trust_proxy_headers);
    let revoked = state.storage.revoke_device_scoped(
        Some(&actor.user_id),
        &id,
        Some(&actor.id),
        Some(&client_ip),
    )?;
    let _ = state.revoked_tx.send(revoked.id.clone());
    Ok(Json(revoked))
}

async fn ws_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> NodeResult<Response> {
    let dev = authenticate_device(&state, &headers).await?;
    let head = state.storage.get_head(&dev.user_id)?;
    let ws_tx = state.ws_tx.clone();
    let revoked_tx = state.revoked_tx.clone();
    Ok(ws.on_upgrade(move |socket| {
        run_ws_session(socket, dev.user_id, dev.id, head.seq, ws_tx, revoked_tx)
    }))
}

async fn run_ws_session(
    mut socket: WebSocket,
    user_id: String,
    device_id: String,
    head_seq: i64,
    ws_tx: broadcast::Sender<WsEvent>,
    revoked_tx: broadcast::Sender<String>,
) {
    let hello = WsEvent::Hello { head_seq };
    if let Ok(json) = serde_json::to_string(&hello)
        && socket.send(Message::Text(json.into())).await.is_err()
    {
        return;
    }

    let mut events_rx = ws_tx.subscribe();
    let mut rev_rx = revoked_tx.subscribe();

    loop {
        tokio::select! {
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
            ev = events_rx.recv() => {
                match ev {
                    Ok(event) => {
                        if let WsEvent::HeadUpdated { user_id: ref ev_uid, .. } = event
                            && ev_uid != &user_id
                        {
                            continue;
                        }
                        if let Ok(text) = serde_json::to_string(&event)
                            && socket.send(Message::Text(text.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            rev = rev_rx.recv() => {
                if let Ok(revoked_id) = rev
                    && revoked_id == device_id
                {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
        }
    }
}

fn sanitize_device_name(raw: &str) -> NodeResult<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '|')
        .take(64)
        .collect();
    if clean.is_empty() {
        return Err(NodeError::BadRequest(
            "device_name must be a non-empty string".into(),
        ));
    }
    Ok(clean)
}

pub fn generate_nonce_b64() -> String {
    random_b64url(32)
}
