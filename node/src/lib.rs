pub mod api;
pub mod config;
pub mod crypto;
pub mod error;
pub mod middleware;
pub mod storage;

use crate::api::{AppState, WsEvent, build_router};
use crate::config::NodeConfig;
use crate::crypto::NodeIdentity;
use crate::middleware::RateLimiter;
use crate::storage::NodeStorage;
use axum::Router;
use std::sync::Arc;
use tokio::sync::broadcast;

pub fn create_app(config: NodeConfig) -> anyhow::Result<(Arc<AppState>, Router)> {
    let identity = NodeIdentity::load_or_generate(&config.data_dir)?;
    let storage = Arc::new(NodeStorage::open(&config.data_dir, &identity.fingerprint)?);
    let tokens = identity.session_manager();
    let (ws_tx, _) = broadcast::channel::<WsEvent>(256);
    let (revoked_tx, _) = broadcast::channel::<String>(64);

    let state = Arc::new(AppState {
        auth_limiter: RateLimiter::per_minute(config.rate_limit_auth_per_min),
        api_limiter: RateLimiter::per_minute(config.rate_limit_api_per_min),
        config,
        identity,
        tokens,
        storage,
        ws_tx,
        revoked_tx,
    });
    let router = build_router(Arc::clone(&state));
    Ok((state, router))
}
