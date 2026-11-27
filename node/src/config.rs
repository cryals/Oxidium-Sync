use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    pub bind_addr: String,
    pub data_dir: PathBuf,
    pub public_url: Option<String>,
    pub max_blob_bytes: usize,
    pub max_vault_bytes: u64,
    pub retention_count: usize,
    pub session_ttl_secs: i64,
    pub challenge_ttl_secs: i64,
    pub rate_limit_auth_per_min: u32,
    pub rate_limit_api_per_min: u32,
    pub trust_proxy_headers: bool,
    pub log_format: String,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:8443".to_string(),
            data_dir: PathBuf::from("/data"),
            public_url: None,
            max_blob_bytes: 32 * 1024 * 1024,
            max_vault_bytes: 256 * 1024 * 1024,
            retention_count: 1,
            session_ttl_secs: 900,
            challenge_ttl_secs: 60,
            rate_limit_auth_per_min: 20,
            rate_limit_api_per_min: 120,
            trust_proxy_headers: false,
            log_format: "pretty".to_string(),
        }
    }
}

impl NodeConfig {
    /// Loads defaults, merges optional TOML file, then applies `OXIDIUM_NODE_*` env overrides.
    pub fn load(config_path: Option<&Path>, data_dir_override: Option<PathBuf>) -> Result<Self> {
        let mut cfg = Self::default();

        if let Some(env_dir) = std::env::var_os("OXIDIUM_NODE_DATA_DIR") {
            let p = PathBuf::from(env_dir);
            if !p.as_os_str().is_empty() {
                cfg.data_dir = p;
            }
        }
        if let Some(dir) = data_dir_override {
            cfg.data_dir = dir;
        }

        let explicit_or_default_toml = config_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| cfg.data_dir.join("config.toml"));
        if explicit_or_default_toml.exists() {
            let raw = std::fs::read_to_string(&explicit_or_default_toml).with_context(|| {
                format!(
                    "failed to read config {}",
                    explicit_or_default_toml.display()
                )
            })?;
            let parsed: Self = toml::from_str(&raw).with_context(|| {
                format!(
                    "failed to parse TOML config {}",
                    explicit_or_default_toml.display()
                )
            })?;
            cfg = parsed;
            if let Ok(env_dir) = std::env::var("OXIDIUM_NODE_DATA_DIR")
                && !env_dir.trim().is_empty()
            {
                cfg.data_dir = PathBuf::from(env_dir);
            }
        }

        cfg.apply_env_overrides()?;
        cfg.retention_count = cfg.retention_count.max(1);
        cfg.session_ttl_secs = cfg.session_ttl_secs.clamp(60, 86_400);
        cfg.challenge_ttl_secs = cfg.challenge_ttl_secs.clamp(15, 600);
        cfg.max_blob_bytes = cfg.max_blob_bytes.clamp(4096, 256 * 1024 * 1024);
        cfg.max_vault_bytes = cfg.max_vault_bytes.max(cfg.max_blob_bytes as u64);
        Ok(cfg)
    }

    fn apply_env_overrides(&mut self) -> Result<()> {
        if let Ok(v) = std::env::var("OXIDIUM_NODE_BIND_ADDR")
            && !v.trim().is_empty()
        {
            self.bind_addr = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_PUBLIC_URL")
            && !v.trim().is_empty()
        {
            self.public_url = Some(v.trim().trim_end_matches('/').to_string());
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_MAX_BLOB_BYTES")
            && !v.trim().is_empty()
        {
            self.max_blob_bytes = v.trim().parse().context("invalid MAX_BLOB_BYTES")?;
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_MAX_VAULT_BYTES")
            && !v.trim().is_empty()
        {
            self.max_vault_bytes = v.trim().parse().context("invalid MAX_VAULT_BYTES")?;
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_RETENTION_COUNT")
            && !v.trim().is_empty()
        {
            self.retention_count = v.trim().parse().context("invalid RETENTION_COUNT")?;
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_SESSION_TTL_SECS")
            && !v.trim().is_empty()
        {
            self.session_ttl_secs = v.trim().parse().context("invalid SESSION_TTL_SECS")?;
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_CHALLENGE_TTL_SECS")
            && !v.trim().is_empty()
        {
            self.challenge_ttl_secs = v.trim().parse().context("invalid CHALLENGE_TTL_SECS")?;
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_RATE_LIMIT_AUTH_PER_MIN")
            && !v.trim().is_empty()
        {
            self.rate_limit_auth_per_min = v
                .trim()
                .parse()
                .context("invalid RATE_LIMIT_AUTH_PER_MIN")?;
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_RATE_LIMIT_API_PER_MIN")
            && !v.trim().is_empty()
        {
            self.rate_limit_api_per_min =
                v.trim().parse().context("invalid RATE_LIMIT_API_PER_MIN")?;
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_TRUST_PROXY_HEADERS")
            && !v.trim().is_empty()
        {
            self.trust_proxy_headers = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        if let Ok(v) = std::env::var("OXIDIUM_NODE_LOG_FORMAT")
            && !v.trim().is_empty()
        {
            self.log_format = v.trim().to_ascii_lowercase();
        }
        Ok(())
    }

    pub fn healthcheck_addr(&self) -> String {
        if let Ok(addr) = self.bind_addr.parse::<std::net::SocketAddr>() {
            return format!("127.0.0.1:{}", addr.port());
        }
        if let Some((_, port)) = self.bind_addr.rsplit_once(':') {
            return format!("127.0.0.1:{port}");
        }
        "127.0.0.1:8443".to_string()
    }
}
