use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use clap::{Parser, Subcommand};
use oxidium_node::config::NodeConfig;
use oxidium_node::create_app;
use oxidium_node::crypto::{
    InvitePayload, NodeIdentity, key_fingerprint, parse_pub_key, sha256_hex,
};
use oxidium_node::storage::{DEFAULT_USER_HANDLE, NodeStorage};
use rand::RngCore;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

#[derive(Parser)]
#[command(
    name = "oxidium-node",
    version,
    about = "Zero-knowledge E2EE sync node for Oxidium"
)]
struct Cli {
    /// Path to optional TOML config file
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Persistent node data directory (SQLite DB, CAS blobs, host Ed25519 keys)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the sync server (HTTP + WebSocket)
    Serve {
        /// Override bind address (e.g. 0.0.0.0:8443)
        #[arg(long)]
        bind: Option<String>,
    },
    /// Initialize data directory and generate Ed25519 host identity keys if missing
    Init,
    /// Generate a one-time pairing invite code (oxsync-v1:...)
    Invite {
        /// Target user handle (defaults to 'default' single-user namespace)
        #[arg(long, default_value = DEFAULT_USER_HANDLE)]
        user: String,
        /// Ticket time-to-live (e.g. 15m, 2h, 300s)
        #[arg(long, default_value = "15m")]
        ttl: String,
        /// Override public URL encoded into invite code
        #[arg(long)]
        url: Option<String>,
        /// Human label for audit log
        #[arg(long, default_value = "cli")]
        label: String,
    },
    /// Manage authorized client Ed25519 public keys (SSH-style)
    Key {
        #[command(subcommand)]
        action: KeyCommands,
    },
    /// Manage isolated multi-user namespaces
    User {
        #[command(subcommand)]
        action: UserCommands,
    },
    /// Inspect and clean encrypted snapshot storage
    Vault {
        #[command(subcommand)]
        action: VaultCommands,
    },
    /// Probe local /v1/health endpoint and exit 0 if healthy (used by Docker HEALTHCHECK)
    Healthcheck,
}

#[derive(Subcommand)]
enum KeyCommands {
    /// Authorize a client device public key manually
    Add {
        #[arg(long)]
        name: String,
        #[arg(long = "pub")]
        public_key: String,
        #[arg(long, default_value = DEFAULT_USER_HANDLE)]
        user: String,
    },
    /// List authorized and revoked client keys
    List {
        /// Filter by user handle (omit or pass --all for all users)
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// Revoke a client device immediately by ID or SHA256 fingerprint
    Revoke { target: String },
}

#[derive(Subcommand)]
enum UserCommands {
    /// Create a new isolated user namespace on this node
    Create {
        handle: String,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long)]
        quota_mb: Option<u64>,
    },
    /// List all user namespaces
    List,
    /// Disable a user namespace and immediately block all of its devices
    Disable { handle: String },
}

#[derive(Subcommand)]
enum VaultCommands {
    /// Print vault revision head, disk usage, and connected devices count
    Status {
        #[arg(long)]
        user: Option<String>,
    },
    /// Garbage-collect unreferenced CAS encrypted blobs
    Gc,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut cfg = NodeConfig::load(cli.config.as_deref(), cli.data_dir)?;

    init_tracing(&cfg.log_format);

    match cli.command {
        Commands::Init => {
            let id = NodeIdentity::load_or_generate(&cfg.data_dir)?;
            let _storage = NodeStorage::open(&cfg.data_dir, &id.fingerprint)?;
            println!(
                "Initialized Oxidium Sync Node at {}",
                cfg.data_dir.display()
            );
            println!("Node Public Key: {}", id.public_key_str);
            println!("Node Fingerprint: {}", id.fingerprint);
            Ok(())
        }
        Commands::Invite {
            user,
            ttl,
            url,
            label,
        } => {
            let id = NodeIdentity::load_or_generate(&cfg.data_dir)?;
            let storage = NodeStorage::open(&cfg.data_dir, &id.fingerprint)?;
            let target_user = storage.resolve_active_user(&user)?;

            let duration = parse_ttl(&ttl)?;
            let expires_at = (Utc::now() + duration).timestamp();
            let server_url = url
                .or(cfg.public_url.clone())
                .unwrap_or_else(|| format!("http://{}", cfg.healthcheck_addr()))
                .trim_end_matches('/')
                .to_string();

            let mut raw_ticket = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut raw_ticket);
            let ticket_b64 = URL_SAFE_NO_PAD.encode(raw_ticket);
            let ticket_hash = sha256_hex(&raw_ticket);

            let ticket_id =
                storage.create_pairing_ticket(&target_user.id, &ticket_hash, &label, expires_at)?;
            let payload = InvitePayload {
                v: 1,
                u: server_url.clone(),
                k: STANDARD_NO_PAD.encode(id.public_key_bytes()),
                t: ticket_b64,
                e: expires_at,
            };
            let code = payload.encode()?;
            println!("{code}");
            eprintln!(
                "User: {} | Ticket ID: {ticket_id} | Server URL: {server_url} | Fingerprint: {} | Expires: {}",
                target_user.handle,
                id.fingerprint,
                chrono::DateTime::from_timestamp(expires_at, 0)
                    .map(|dt| dt.to_rfc3339())
                    .unwrap_or_default()
            );
            Ok(())
        }
        Commands::Key { action } => {
            let id = NodeIdentity::load_or_generate(&cfg.data_dir)?;
            let storage = NodeStorage::open(&cfg.data_dir, &id.fingerprint)?;
            match action {
                KeyCommands::Add {
                    name,
                    public_key,
                    user,
                } => {
                    let target_user = storage.resolve_active_user(&user)?;
                    let vk = parse_pub_key(&public_key)?;
                    let canon_pub = oxidium_node::crypto::format_pub_key(&vk);
                    let fp = key_fingerprint(&vk);
                    let dev = storage.add_manual_device(&target_user.id, &name, &canon_pub, &fp)?;
                    println!(
                        "Authorized device {} ({}) for user '{}' | Fingerprint: {}",
                        dev.name, dev.id, target_user.handle, dev.fingerprint
                    );
                    println!(
                        "Node Fingerprint for client verification: {}",
                        id.fingerprint
                    );
                }
                KeyCommands::List { user, all } => {
                    let filter_uid = if all {
                        None
                    } else if let Some(u) = user {
                        Some(storage.resolve_active_user(&u)?.id)
                    } else {
                        None
                    };
                    let devices = storage.list_devices(filter_uid.as_deref())?;
                    if devices.is_empty() {
                        println!("No devices registered.");
                    } else {
                        for d in devices {
                            let status = if d.revoked_at.is_some() {
                                "REVOKED"
                            } else {
                                "ACTIVE"
                            };
                            println!(
                                "{status:7} | {} | {} | {} | {} | last_seen={}",
                                d.user_id,
                                d.id,
                                d.name,
                                d.fingerprint,
                                d.last_seen_at.as_deref().unwrap_or("never")
                            );
                        }
                    }
                }
                KeyCommands::Revoke { target } => {
                    let dev = storage.revoke_device_scoped(None, &target, None, None)?;
                    println!(
                        "Revoked device {} ({}) [user={}] | Fingerprint: {}",
                        dev.name, dev.id, dev.user_id, dev.fingerprint
                    );
                }
            }
            Ok(())
        }
        Commands::User { action } => {
            let id = NodeIdentity::load_or_generate(&cfg.data_dir)?;
            let storage = NodeStorage::open(&cfg.data_dir, &id.fingerprint)?;
            match action {
                UserCommands::Create {
                    handle,
                    name,
                    quota_mb,
                } => {
                    let max_bytes = quota_mb.map(|mb| mb.saturating_mul(1024 * 1024));
                    let u = storage.create_user(&handle, &name, max_bytes)?;
                    println!(
                        "Created user '{}' (id={}, display='{}')",
                        u.handle, u.id, u.display_name
                    );
                }
                UserCommands::List => {
                    for u in storage.list_users()? {
                        let status = if u.disabled_at.is_some() {
                            "DISABLED"
                        } else {
                            "ACTIVE"
                        };
                        println!("{status:8} | {} | {} | {}", u.handle, u.id, u.display_name);
                    }
                }
                UserCommands::Disable { handle } => {
                    let u = storage.disable_user(&handle)?;
                    println!("Disabled user '{}' ({})", u.handle, u.id);
                }
            }
            Ok(())
        }
        Commands::Vault { action } => {
            let id = NodeIdentity::load_or_generate(&cfg.data_dir)?;
            let storage = NodeStorage::open(&cfg.data_dir, &id.fingerprint)?;
            match action {
                VaultCommands::Status { user } => {
                    let uid = match user {
                        Some(u) => Some(storage.resolve_active_user(&u)?.id),
                        None => None,
                    };
                    let report = storage.vault_status(uid.as_deref())?;
                    println!("Node Fingerprint: {}", id.fingerprint);
                    println!("Scope:            {}", report.scope);
                    println!("Active Users:     {}", report.active_users);
                    println!("Head Seq:         {}", report.head_seq);
                    println!(
                        "Vault ID:         {}",
                        report.vault_id.as_deref().unwrap_or("empty")
                    );
                    println!("Revisions Kept:   {}", report.revision_count);
                    println!("CAS Bytes Used:   {}", report.total_blob_bytes);
                    println!(
                        "Devices:          {} active, {} revoked",
                        report.active_devices, report.revoked_devices
                    );
                }
                VaultCommands::Gc => {
                    let (removed, reclaimed) = storage.gc_orphan_blobs()?;
                    println!(
                        "GC complete: removed {removed} orphan blob(s), reclaimed {reclaimed} bytes"
                    );
                }
            }
            Ok(())
        }
        Commands::Healthcheck => run_healthcheck(&cfg.healthcheck_addr()).await,
        Commands::Serve { bind } => {
            if let Some(b) = bind {
                cfg.bind_addr = b;
            }
            let bind_addr: SocketAddr = cfg
                .bind_addr
                .parse()
                .with_context(|| format!("invalid bind address '{}'", cfg.bind_addr))?;
            let (state, router) = create_app(cfg)?;
            tracing::info!(
                bind = %bind_addr,
                fingerprint = %state.identity.fingerprint,
                data_dir = %state.config.data_dir.display(),
                retention_count = state.config.retention_count,
                "starting Oxidium Sync Node"
            );
            let listener = tokio::net::TcpListener::bind(bind_addr).await?;
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;
            Ok(())
        }
    }
}

fn init_tracing(log_format: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,oxidium_node=info"));
    if log_format == "json" {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().json().with_writer(std::io::stderr))
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().with_writer(std::io::stderr))
            .init();
    }
}

fn parse_ttl(spec: &str) -> Result<Duration> {
    let s = spec.trim().to_ascii_lowercase();
    if let Some(mins) = s.strip_suffix('m') {
        let v: i64 = mins.parse().context("invalid minutes TTL")?;
        return Ok(Duration::minutes(v.clamp(1, 60 * 24 * 30)));
    }
    if let Some(hours) = s.strip_suffix('h') {
        let v: i64 = hours.parse().context("invalid hours TTL")?;
        return Ok(Duration::hours(v.clamp(1, 24 * 30)));
    }
    let secs_str = s.strip_suffix('s').unwrap_or(&s);
    let v: i64 = secs_str.parse().context("invalid seconds TTL")?;
    Ok(Duration::seconds(v.clamp(30, 86_400 * 30)))
}

async fn run_healthcheck(addr: &str) -> Result<()> {
    let fut = async {
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .with_context(|| format!("failed to connect to {addr}"))?;
        stream
            .write_all(
                format!("GET /v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf);
        if text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200") {
            Ok(())
        } else {
            bail!(
                "unhealthy response from /v1/health: {}",
                text.lines().next().unwrap_or("")
            )
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), fut)
        .await
        .context("healthcheck timed out")?
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
