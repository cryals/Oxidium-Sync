use crate::crypto::{ValidatedOxe1, parse_pub_key, random_b64url};
use crate::error::{ConflictBody, NodeError, NodeResult};
use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const SCHEMA_SQL: &str = include_str!("../migrations/0001_node_schema.sql");
pub const DEFAULT_USER_ID: &str = "default";
pub const DEFAULT_USER_HANDLE: &str = "default";

#[derive(Debug, Clone, Serialize)]
pub struct UserRecord {
    pub id: String,
    pub handle: String,
    pub display_name: String,
    pub max_vault_bytes: Option<u64>,
    pub created_at: String,
    pub disabled_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceRecord {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RevisionSummary {
    pub user_id: String,
    pub seq: i64,
    pub vault_id: String,
    pub device_id: String,
    pub device_name: String,
    pub blob_sha256: String,
    pub blob_size: i64,
    pub schema_version: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultHead {
    pub seq: i64,
    pub vault_id: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub blob_sha256: Option<String>,
    pub blob_size: Option<i64>,
    pub schema_version: Option<i64>,
    pub updated_at: Option<String>,
    pub revision_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatusReport {
    pub scope: String,
    pub head_seq: i64,
    pub vault_id: Option<String>,
    pub updated_at: Option<String>,
    pub revision_count: i64,
    pub total_blob_bytes: u64,
    pub active_users: i64,
    pub active_devices: i64,
    pub revoked_devices: i64,
}

#[derive(Debug, Clone)]
pub struct ChallengeRow {
    pub id: String,
    pub device_id: String,
    pub server_nonce: String,
    pub client_nonce: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct SnapshotWriteResult {
    pub seq: i64,
    pub created_at: String,
    pub blob_sha256: String,
    pub blob_size: usize,
    pub pruned_revisions: usize,
}

pub struct NodeStorage {
    conn: Arc<Mutex<Connection>>,
    blobs_dir: PathBuf,
}

impl NodeStorage {
    pub fn open(data_dir: &Path, server_fingerprint: &str) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let blobs_dir = data_dir.join("blobs").join("sha256");
        std::fs::create_dir_all(&blobs_dir)?;

        let db_path = data_dir.join("node.db");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed to open node sqlite {}", db_path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;

        conn.execute_batch(SCHEMA_SQL)?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, name, applied_at) VALUES (1, '0001_node_schema', ?1)",
            params![now],
        )?;
        conn.execute(
            "INSERT INTO node_meta(id, protocol_version, server_fingerprint, created_at)
             VALUES (1, 1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET server_fingerprint = excluded.server_fingerprint",
            params![server_fingerprint, now],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO users(id, handle, display_name, max_vault_bytes, created_at)
             VALUES (?1, ?2, 'Default User', NULL, ?3)",
            params![DEFAULT_USER_ID, DEFAULT_USER_HANDLE, now],
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            blobs_dir,
        })
    }

    pub fn blobs_dir(&self) -> &Path {
        &self.blobs_dir
    }

    pub fn blob_path(&self, user_id: &str, sha256_hex: &str) -> PathBuf {
        let p1 = sha256_hex.get(0..2).unwrap_or("00");
        let p2 = sha256_hex.get(2..4).unwrap_or("00");
        self.blobs_dir
            .join(user_id)
            .join(p1)
            .join(p2)
            .join(format!("{sha256_hex}.oxe1"))
    }

    pub fn resolve_active_user(&self, handle_or_id: &str) -> NodeResult<UserRecord> {
        let clean = handle_or_id.trim();
        let conn = self.conn.lock().expect("node db mutex");
        let rec: Option<UserRecord> = conn
            .query_row(
                "SELECT id, handle, display_name, max_vault_bytes, created_at, disabled_at
                 FROM users WHERE handle = ?1 OR id = ?1",
                params![clean],
                map_user_row,
            )
            .optional()?;
        let rec = rec.ok_or_else(|| NodeError::NotFound(format!("user '{clean}' not found")))?;
        if rec.disabled_at.is_some() {
            return Err(NodeError::Forbidden(format!(
                "user '{}' is disabled",
                rec.handle
            )));
        }
        Ok(rec)
    }

    pub fn create_user(
        &self,
        handle: &str,
        display_name: &str,
        max_vault_bytes: Option<u64>,
    ) -> NodeResult<UserRecord> {
        let clean = handle.trim().to_ascii_lowercase();
        if clean.is_empty()
            || clean.len() > 64
            || !clean
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return Err(NodeError::BadRequest(
                "user handle must be 1..64 lowercase [a-z0-9_-] characters".into(),
            ));
        }

        let mut conn = self.conn.lock().expect("node db mutex");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: i64 = tx.query_row(
            "SELECT COUNT(*) FROM users WHERE handle = ?1 OR id = ?1",
            params![clean],
            |r| r.get(0),
        )?;
        if exists > 0 {
            return Err(NodeError::BadRequest(format!(
                "user '{clean}' already exists"
            )));
        }

        let id = format!("usr-{}", Uuid::new_v4().simple());
        let name = if display_name.trim().is_empty() {
            clean.clone()
        } else {
            display_name.trim().to_string()
        };
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO users(id, handle, display_name, max_vault_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, clean, name, max_vault_bytes.map(|v| v as i64), now],
        )?;
        record_audit(
            &tx,
            "user_created",
            None,
            None,
            &format!("user_id={id} handle={clean}"),
        )?;
        let rec = tx.query_row(
            "SELECT id, handle, display_name, max_vault_bytes, created_at, disabled_at FROM users WHERE id = ?1",
            params![id],
            map_user_row,
        )?;
        tx.commit()?;
        Ok(rec)
    }

    pub fn list_users(&self) -> NodeResult<Vec<UserRecord>> {
        let conn = self.conn.lock().expect("node db mutex");
        let mut stmt = conn.prepare(
            "SELECT id, handle, display_name, max_vault_bytes, created_at, disabled_at
             FROM users ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map([], map_user_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn disable_user(&self, handle_or_id: &str) -> NodeResult<UserRecord> {
        let clean = handle_or_id.trim();
        let mut conn = self.conn.lock().expect("node db mutex");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut rec: UserRecord = tx
            .query_row(
                "SELECT id, handle, display_name, max_vault_bytes, created_at, disabled_at
                 FROM users WHERE handle = ?1 OR id = ?1",
                params![clean],
                map_user_row,
            )
            .optional()?
            .ok_or_else(|| NodeError::NotFound(format!("user '{clean}' not found")))?;
        if rec.id == DEFAULT_USER_ID {
            return Err(NodeError::BadRequest(
                "cannot disable built-in default user".into(),
            ));
        }
        let now = Utc::now().to_rfc3339();
        if rec.disabled_at.is_none() {
            tx.execute(
                "UPDATE users SET disabled_at = ?1 WHERE id = ?2",
                params![now, rec.id],
            )?;
            rec.disabled_at = Some(now);
        }
        record_audit(
            &tx,
            "user_disabled",
            None,
            None,
            &format!("user_id={} handle={}", rec.id, rec.handle),
        )?;
        tx.commit()?;
        Ok(rec)
    }

    pub fn create_pairing_ticket(
        &self,
        user_id: &str,
        ticket_hash_hex: &str,
        label: &str,
        expires_at: i64,
    ) -> NodeResult<String> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("node db mutex");
        let active_user: Option<Option<String>> = conn
            .query_row(
                "SELECT disabled_at FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        match active_user {
            None => return Err(NodeError::NotFound("target user not found".into())),
            Some(Some(_)) => return Err(NodeError::Forbidden("target user is disabled".into())),
            Some(None) => {}
        }
        conn.execute(
            "INSERT INTO pairing_tickets(id, user_id, ticket_hash, label, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, user_id, ticket_hash_hex, label, now, expires_at],
        )?;
        record_audit(
            &conn,
            "invite_created",
            None,
            None,
            &format!("user_id={user_id} label={label} expires_at={expires_at}"),
        )?;
        Ok(id)
    }

    pub fn consume_invite_and_register_device(
        &self,
        ticket_hash_hex: &str,
        device_name: &str,
        client_pub: &str,
        client_fp: &str,
        now_unix: i64,
        ip_addr: Option<&str>,
    ) -> NodeResult<DeviceRecord> {
        let mut conn = self.conn.lock().expect("node db mutex");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        struct TicketRow {
            id: String,
            user_id: String,
            expires_at: i64,
            used_at: Option<String>,
            user_disabled: Option<String>,
        }
        let ticket = tx
            .query_row(
                "SELECT t.id, t.user_id, t.expires_at, t.used_at, u.disabled_at
                 FROM pairing_tickets t
                 JOIN users u ON u.id = t.user_id
                 WHERE t.ticket_hash = ?1",
                params![ticket_hash_hex],
                |r| {
                    Ok(TicketRow {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        expires_at: r.get(2)?,
                        used_at: r.get(3)?,
                        user_disabled: r.get(4)?,
                    })
                },
            )
            .optional()?;

        let TicketRow {
            id: ticket_id,
            user_id,
            expires_at,
            used_at,
            user_disabled,
        } = ticket
            .ok_or_else(|| NodeError::Unauthorized("unknown or invalid invite ticket".into()))?;
        if user_disabled.is_some() {
            return Err(NodeError::Forbidden(
                "target user account is disabled".into(),
            ));
        }
        if used_at.is_some() {
            return Err(NodeError::Unauthorized(
                "invite ticket has already been used".into(),
            ));
        }
        if now_unix > expires_at {
            return Err(NodeError::Unauthorized("invite ticket has expired".into()));
        }

        let existing: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT id, user_id, revoked_at FROM devices WHERE public_key = ?1 OR fingerprint = ?2",
                params![client_pub, client_fp],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let now_iso = Utc::now().to_rfc3339();
        let device_id = match existing {
            Some((_, existing_user_id, _)) if existing_user_id != user_id => {
                return Err(NodeError::Forbidden(
                    "this device key is already bound to a different user namespace".into(),
                ));
            }
            Some((_, _, Some(_revoked))) => {
                return Err(NodeError::Forbidden(
                    "this device key was revoked; unrevoke or use a newly generated keypair".into(),
                ));
            }
            Some((id, _, None)) => {
                tx.execute(
                    "UPDATE devices SET name = ?1, last_seen_at = ?2 WHERE id = ?3",
                    params![device_name, now_iso, id],
                )?;
                id
            }
            None => {
                let id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO devices(id, user_id, name, public_key, fingerprint, created_at, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![id, user_id, device_name, client_pub, client_fp, now_iso, now_iso],
                )?;
                id
            }
        };

        tx.execute(
            "UPDATE pairing_tickets SET used_at = ?1, used_by_device_id = ?2 WHERE id = ?3",
            params![now_iso, device_id, ticket_id],
        )?;
        record_audit(
            &tx,
            "device_paired",
            Some(&device_id),
            ip_addr,
            &format!("user_id={user_id} name={device_name} fp={client_fp}"),
        )?;

        let rec = tx.query_row(
            "SELECT id, user_id, name, public_key, fingerprint, created_at, last_seen_at, revoked_at
             FROM devices WHERE id = ?1",
            params![device_id],
            map_device_row,
        )?;
        tx.commit()?;
        Ok(rec)
    }

    pub fn add_manual_device(
        &self,
        user_id: &str,
        name: &str,
        client_pub: &str,
        client_fp: &str,
    ) -> NodeResult<DeviceRecord> {
        let mut conn = self.conn.lock().expect("node db mutex");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let user_disabled: Option<Option<String>> = tx
            .query_row(
                "SELECT disabled_at FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        match user_disabled {
            None => return Err(NodeError::NotFound("target user not found".into())),
            Some(Some(_)) => return Err(NodeError::Forbidden("target user is disabled".into())),
            Some(None) => {}
        }

        let existing: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT id, user_id, revoked_at FROM devices WHERE public_key = ?1 OR fingerprint = ?2",
                params![client_pub, client_fp],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let now_iso = Utc::now().to_rfc3339();
        let id = match existing {
            Some((_, existing_uid, _)) if existing_uid != user_id => {
                return Err(NodeError::Forbidden(
                    "device public key already belongs to another user".into(),
                ));
            }
            Some((id, _, None)) => {
                tx.execute(
                    "UPDATE devices SET name = ?1 WHERE id = ?2",
                    params![name, id],
                )?;
                id
            }
            Some((id, _, Some(_))) => {
                tx.execute(
                    "UPDATE devices SET name = ?1, revoked_at = NULL WHERE id = ?2",
                    params![name, id],
                )?;
                id
            }
            None => {
                let id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO devices(id, user_id, name, public_key, fingerprint, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![id, user_id, name, client_pub, client_fp, now_iso],
                )?;
                id
            }
        };
        record_audit(
            &tx,
            "device_added_manual",
            Some(&id),
            None,
            &format!("user_id={user_id} name={name} fp={client_fp}"),
        )?;
        let rec = tx.query_row(
            "SELECT id, user_id, name, public_key, fingerprint, created_at, last_seen_at, revoked_at
             FROM devices WHERE id = ?1",
            params![id],
            map_device_row,
        )?;
        tx.commit()?;
        Ok(rec)
    }

    pub fn find_active_device_for_auth(
        &self,
        client_pub: &str,
        client_fp: &str,
    ) -> NodeResult<DeviceRecord> {
        let conn = self.conn.lock().expect("node db mutex");
        let rec: Option<(DeviceRecord, Option<String>)> = conn
            .query_row(
                "SELECT d.id, d.user_id, d.name, d.public_key, d.fingerprint, d.created_at, d.last_seen_at, d.revoked_at, u.disabled_at
                 FROM devices d
                 JOIN users u ON u.id = d.user_id
                 WHERE d.public_key = ?1 AND d.fingerprint = ?2",
                params![client_pub, client_fp],
                |r| Ok((map_device_row(r)?, r.get(8)?)),
            )
            .optional()?;
        let (rec, user_disabled) = rec.ok_or_else(|| {
            NodeError::Unauthorized("device key is not registered on this node".into())
        })?;
        if user_disabled.is_some() {
            return Err(NodeError::Forbidden(
                "user namespace for this device has been disabled".into(),
            ));
        }
        if rec.revoked_at.is_some() {
            return Err(NodeError::Forbidden(
                "device key has been revoked on this node".into(),
            ));
        }
        Ok(rec)
    }

    pub fn is_device_active(&self, device_id: &str) -> NodeResult<Option<DeviceRecord>> {
        let conn = self.conn.lock().expect("node db mutex");
        let rec: Option<DeviceRecord> = conn
            .query_row(
                "SELECT d.id, d.user_id, d.name, d.public_key, d.fingerprint, d.created_at, d.last_seen_at, d.revoked_at
                 FROM devices d
                 JOIN users u ON u.id = d.user_id
                 WHERE d.id = ?1 AND d.revoked_at IS NULL AND u.disabled_at IS NULL",
                params![device_id],
                map_device_row,
            )
            .optional()?;
        Ok(rec)
    }

    pub fn list_devices(&self, user_id: Option<&str>) -> NodeResult<Vec<DeviceRecord>> {
        let conn = self.conn.lock().expect("node db mutex");
        match user_id {
            Some(uid) => {
                let mut stmt = conn.prepare(
                    "SELECT id, user_id, name, public_key, fingerprint, created_at, last_seen_at, revoked_at
                     FROM devices WHERE user_id = ?1 ORDER BY created_at ASC",
                )?;
                let rows = stmt
                    .query_map(params![uid], map_device_row)?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                Ok(rows)
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT id, user_id, name, public_key, fingerprint, created_at, last_seen_at, revoked_at
                     FROM devices ORDER BY created_at ASC",
                )?;
                let rows = stmt
                    .query_map([], map_device_row)?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                Ok(rows)
            }
        }
    }

    pub fn revoke_device_scoped(
        &self,
        required_user_id: Option<&str>,
        id_or_fp: &str,
        actor_device_id: Option<&str>,
        ip_addr: Option<&str>,
    ) -> NodeResult<DeviceRecord> {
        let mut conn = self.conn.lock().expect("node db mutex");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rec: Option<DeviceRecord> = match required_user_id {
            Some(uid) => tx
                .query_row(
                    "SELECT id, user_id, name, public_key, fingerprint, created_at, last_seen_at, revoked_at
                     FROM devices WHERE user_id = ?1 AND (id = ?2 OR fingerprint = ?2)",
                    params![uid, id_or_fp],
                    map_device_row,
                )
                .optional()?,
            None => tx
                .query_row(
                    "SELECT id, user_id, name, public_key, fingerprint, created_at, last_seen_at, revoked_at
                     FROM devices WHERE id = ?1 OR fingerprint = ?1",
                    params![id_or_fp],
                    map_device_row,
                )
                .optional()?,
        };
        let mut rec = rec.ok_or_else(|| NodeError::NotFound("device not found".into()))?;
        let now_iso = Utc::now().to_rfc3339();
        if rec.revoked_at.is_none() {
            tx.execute(
                "UPDATE devices SET revoked_at = ?1 WHERE id = ?2",
                params![now_iso, rec.id],
            )?;
            rec.revoked_at = Some(now_iso.clone());
        }
        tx.execute(
            "DELETE FROM auth_challenges WHERE device_id = ?1",
            params![rec.id],
        )?;
        record_audit(
            &tx,
            "device_revoked",
            actor_device_id,
            ip_addr,
            &format!(
                "user_id={} target_device_id={} fp={}",
                rec.user_id, rec.id, rec.fingerprint
            ),
        )?;
        tx.commit()?;
        Ok(rec)
    }

    pub fn create_challenge(
        &self,
        device_id: &str,
        client_nonce: &str,
        now_unix: i64,
        ttl_secs: i64,
    ) -> NodeResult<ChallengeRow> {
        let mut conn = self.conn.lock().expect("node db mutex");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM auth_challenges WHERE expires_at < ?1",
            params![now_unix - 60],
        )?;

        let id = Uuid::new_v4().to_string();
        let server_nonce = random_b64url(32);
        let expires_at = now_unix + ttl_secs;
        tx.execute(
            "INSERT INTO auth_challenges(id, device_id, server_nonce, client_nonce, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, device_id, server_nonce, client_nonce, expires_at],
        )?;
        tx.commit()?;

        Ok(ChallengeRow {
            id,
            device_id: device_id.to_string(),
            server_nonce,
            client_nonce: client_nonce.to_string(),
            expires_at,
        })
    }

    pub fn consume_challenge(
        &self,
        challenge_id: &str,
        now_unix: i64,
    ) -> NodeResult<(ChallengeRow, DeviceRecord, ed25519_dalek::VerifyingKey)> {
        let mut conn = self.conn.lock().expect("node db mutex");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String, String, String, i64, Option<String>)> = tx
            .query_row(
                "SELECT id, device_id, server_nonce, client_nonce, expires_at, used_at
                 FROM auth_challenges WHERE id = ?1",
                params![challenge_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;

        let (id, device_id, server_nonce, client_nonce, expires_at, used_at) = row
            .ok_or_else(|| NodeError::Unauthorized("auth challenge not found or expired".into()))?;
        if used_at.is_some() {
            return Err(NodeError::Unauthorized(
                "auth challenge has already been consumed".into(),
            ));
        }
        if now_unix > expires_at {
            return Err(NodeError::Unauthorized("auth challenge expired".into()));
        }

        let (dev, user_disabled): (DeviceRecord, Option<String>) = tx
            .query_row(
                "SELECT d.id, d.user_id, d.name, d.public_key, d.fingerprint, d.created_at, d.last_seen_at, d.revoked_at, u.disabled_at
                 FROM devices d
                 JOIN users u ON u.id = d.user_id
                 WHERE d.id = ?1",
                params![device_id],
                |r| Ok((map_device_row(r)?, r.get(8)?)),
            )
            .optional()?
            .ok_or_else(|| NodeError::Unauthorized("device does not exist".into()))?;

        if user_disabled.is_some() {
            return Err(NodeError::Forbidden(
                "user account has been disabled".into(),
            ));
        }
        if dev.revoked_at.is_some() {
            return Err(NodeError::Forbidden("device key has been revoked".into()));
        }

        let vk = parse_pub_key(&dev.public_key)
            .map_err(|e| NodeError::Internal(e.context("stored device pubkey corrupted")))?;

        let now_iso = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE auth_challenges SET used_at = ?1 WHERE id = ?2",
            params![now_iso, id],
        )?;
        tx.execute(
            "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
            params![now_iso, dev.id],
        )?;
        tx.commit()?;

        Ok((
            ChallengeRow {
                id,
                device_id: dev.id.clone(),
                server_nonce,
                client_nonce,
                expires_at,
            },
            dev,
            vk,
        ))
    }

    pub fn get_head(&self, user_id: &str) -> NodeResult<VaultHead> {
        let conn = self.conn.lock().expect("node db mutex");
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vault_revisions WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )?;
        let head = conn
            .query_row(
                "SELECT r.seq, r.vault_id, r.device_id, d.name, r.blob_sha256, r.blob_size, r.schema_version, r.created_at
                 FROM vault_revisions r
                 JOIN devices d ON d.id = r.device_id
                 WHERE r.user_id = ?1
                 ORDER BY r.seq DESC LIMIT 1",
                params![user_id],
                |r| {
                    Ok(VaultHead {
                        seq: r.get(0)?,
                        vault_id: Some(r.get(1)?),
                        device_id: Some(r.get(2)?),
                        device_name: Some(r.get(3)?),
                        blob_sha256: Some(r.get(4)?),
                        blob_size: Some(r.get(5)?),
                        schema_version: Some(r.get(6)?),
                        updated_at: Some(r.get(7)?),
                        revision_count: count,
                    })
                },
            )
            .optional()?;

        Ok(head.unwrap_or(VaultHead {
            seq: 0,
            vault_id: None,
            device_id: None,
            device_name: None,
            blob_sha256: None,
            blob_size: None,
            schema_version: None,
            updated_at: None,
            revision_count: 0,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_snapshot(
        &self,
        user_id: &str,
        expected_seq: i64,
        device_id: &str,
        validated: &ValidatedOxe1,
        blob_bytes: &[u8],
        retention_count: usize,
        default_max_vault_bytes: u64,
        ip_addr: Option<&str>,
    ) -> NodeResult<SnapshotWriteResult> {
        let stage_path = self.stage_temp_blob(blob_bytes)?;

        let write_outcome = (|| -> NodeResult<(SnapshotWriteResult, Vec<String>)> {
            let mut conn = self.conn.lock().expect("node db mutex");
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let user_quota_opt: Option<i64> = tx
                .query_row(
                    "SELECT max_vault_bytes FROM users WHERE id = ?1",
                    params![user_id],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            let max_vault_bytes = user_quota_opt
                .map(|v| v.max(0) as u64)
                .unwrap_or(default_max_vault_bytes);

            let current_head = tx
                .query_row(
                    "SELECT r.seq, r.device_id, d.name, r.created_at, r.blob_sha256, r.vault_id
                     FROM vault_revisions r
                     JOIN devices d ON d.id = r.device_id
                     WHERE r.user_id = ?1
                     ORDER BY r.seq DESC LIMIT 1",
                    params![user_id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                        ))
                    },
                )
                .optional()?;

            let current_seq = current_head.as_ref().map(|h| h.0).unwrap_or(0);
            if expected_seq != current_seq {
                let h = current_head.expect("non-zero seq must exist when expected_seq != 0");
                return Err(NodeError::Conflict(Box::new(ConflictBody {
                    error: "conflict",
                    message: format!(
                        "expected_seq {expected_seq} does not match remote head seq {current_seq}"
                    ),
                    current_seq: h.0,
                    current_device_id: h.1,
                    current_device_name: h.2,
                    current_updated_at: h.3,
                    current_blob_sha256: h.4,
                })));
            }

            if let Some(ref h) = current_head
                && h.5 != validated.aad.vault_id
            {
                return Err(NodeError::BadRequest(format!(
                    "vault_id mismatch: user vault holds '{}', upload carried '{}'",
                    h.5, validated.aad.vault_id
                )));
            }

            let keep = retention_count.max(1);
            let projected_bytes = if keep == 1 {
                validated.blob_size as u64
            } else {
                let already_has_blob: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM vault_revisions WHERE user_id = ?1 AND blob_sha256 = ?2",
                    params![user_id, validated.blob_sha256],
                    |r| r.get(0),
                )?;
                let distinct_bytes: i64 = tx.query_row(
                    "SELECT COALESCE(SUM(size), 0) FROM (
                        SELECT blob_sha256, MAX(blob_size) AS size
                        FROM vault_revisions WHERE user_id = ?1 GROUP BY blob_sha256
                     )",
                    params![user_id],
                    |r| r.get(0),
                )?;
                distinct_bytes.max(0) as u64
                    + if already_has_blob > 0 {
                        0
                    } else {
                        validated.blob_size as u64
                    }
            };
            if projected_bytes > max_vault_bytes {
                return Err(NodeError::PayloadTooLarge(format!(
                    "vault storage quota exceeded ({projected_bytes} > {max_vault_bytes} bytes)"
                )));
            }

            let cas_path = self.blob_path(user_id, &validated.blob_sha256);
            if !cas_path.exists() {
                if let Some(parent) = cas_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| NodeError::Internal(e.into()))?;
                }
                std::fs::rename(&stage_path, &cas_path)
                    .map_err(|e| NodeError::Internal(e.into()))?;
            } else {
                let _ = std::fs::remove_file(&stage_path);
            }

            let new_seq = current_seq + 1;
            let now_iso = Utc::now().to_rfc3339();
            tx.execute(
                "INSERT INTO vault_revisions(user_id, seq, vault_id, device_id, blob_sha256, blob_size, aad_json, schema_version, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    user_id,
                    new_seq,
                    validated.aad.vault_id,
                    device_id,
                    validated.blob_sha256,
                    validated.blob_size as i64,
                    validated.aad_json,
                    validated.aad.schema_version,
                    now_iso,
                ],
            )?;
            tx.execute(
                "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
                params![now_iso, device_id],
            )?;

            let mut pruned_seqs = Vec::new();
            let mut candidate_hashes = HashSet::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT seq, blob_sha256 FROM vault_revisions
                     WHERE user_id = ?1
                     ORDER BY seq DESC LIMIT -1 OFFSET ?2",
                )?;
                let rows = stmt.query_map(params![user_id, keep as i64], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })?;
                for row in rows {
                    let (seq, hash) = row?;
                    pruned_seqs.push(seq);
                    candidate_hashes.insert(hash);
                }
            }
            for seq in &pruned_seqs {
                tx.execute(
                    "DELETE FROM vault_revisions WHERE user_id = ?1 AND seq = ?2",
                    params![user_id, seq],
                )?;
            }

            let mut delete_hashes = Vec::new();
            for hash in candidate_hashes {
                let refs: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM vault_revisions WHERE user_id = ?1 AND blob_sha256 = ?2",
                    params![user_id, hash],
                    |r| r.get(0),
                )?;
                if refs == 0 {
                    delete_hashes.push(hash);
                }
            }

            record_audit(
                &tx,
                "snapshot_pushed",
                Some(device_id),
                ip_addr,
                &format!(
                    "user_id={user_id} seq={new_seq} bytes={} sha256={} pruned={}",
                    validated.blob_size,
                    validated.blob_sha256,
                    pruned_seqs.len()
                ),
            )?;
            tx.commit()?;

            Ok((
                SnapshotWriteResult {
                    seq: new_seq,
                    created_at: now_iso,
                    blob_sha256: validated.blob_sha256.clone(),
                    blob_size: validated.blob_size,
                    pruned_revisions: pruned_seqs.len(),
                },
                delete_hashes,
            ))
        })();

        let _ = std::fs::remove_file(&stage_path);
        let (res, delete_hashes) = write_outcome?;
        for hash in delete_hashes {
            let _ = std::fs::remove_file(self.blob_path(user_id, &hash));
        }
        Ok(res)
    }

    pub fn list_revisions(&self, user_id: &str, limit: usize) -> NodeResult<Vec<RevisionSummary>> {
        let conn = self.conn.lock().expect("node db mutex");
        let mut stmt = conn.prepare(
            "SELECT r.user_id, r.seq, r.vault_id, r.device_id, d.name, r.blob_sha256, r.blob_size, r.schema_version, r.created_at
             FROM vault_revisions r
             JOIN devices d ON d.id = r.device_id
             WHERE r.user_id = ?1
             ORDER BY r.seq DESC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![user_id, limit.clamp(1, 200) as i64], |r| {
                Ok(RevisionSummary {
                    user_id: r.get(0)?,
                    seq: r.get(1)?,
                    vault_id: r.get(2)?,
                    device_id: r.get(3)?,
                    device_name: r.get(4)?,
                    blob_sha256: r.get(5)?,
                    blob_size: r.get(6)?,
                    schema_version: r.get(7)?,
                    created_at: r.get(8)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_revision_blob(
        &self,
        user_id: &str,
        seq: Option<i64>,
    ) -> NodeResult<(RevisionSummary, Vec<u8>)> {
        let conn = self.conn.lock().expect("node db mutex");
        let summary = match seq {
            Some(target_seq) => conn
                .query_row(
                    "SELECT r.user_id, r.seq, r.vault_id, r.device_id, d.name, r.blob_sha256, r.blob_size, r.schema_version, r.created_at
                     FROM vault_revisions r
                     JOIN devices d ON d.id = r.device_id
                     WHERE r.user_id = ?1 AND r.seq = ?2",
                    params![user_id, target_seq],
                    |r| {
                        Ok(RevisionSummary {
                            user_id: r.get(0)?,
                            seq: r.get(1)?,
                            vault_id: r.get(2)?,
                            device_id: r.get(3)?,
                            device_name: r.get(4)?,
                            blob_sha256: r.get(5)?,
                            blob_size: r.get(6)?,
                            schema_version: r.get(7)?,
                            created_at: r.get(8)?,
                        })
                    },
                )
                .optional()?,
            None => conn
                .query_row(
                    "SELECT r.user_id, r.seq, r.vault_id, r.device_id, d.name, r.blob_sha256, r.blob_size, r.schema_version, r.created_at
                     FROM vault_revisions r
                     JOIN devices d ON d.id = r.device_id
                     WHERE r.user_id = ?1
                     ORDER BY r.seq DESC LIMIT 1",
                    params![user_id],
                    |r| {
                        Ok(RevisionSummary {
                            user_id: r.get(0)?,
                            seq: r.get(1)?,
                            vault_id: r.get(2)?,
                            device_id: r.get(3)?,
                            device_name: r.get(4)?,
                            blob_sha256: r.get(5)?,
                            blob_size: r.get(6)?,
                            schema_version: r.get(7)?,
                            created_at: r.get(8)?,
                        })
                    },
                )
                .optional()?,
        };

        let summary =
            summary.ok_or_else(|| NodeError::NotFound("snapshot revision not found".into()))?;
        let path = self.blob_path(user_id, &summary.blob_sha256);
        let bytes =
            std::fs::read(&path).with_context(|| format!("missing CAS blob {}", path.display()))?;
        Ok((summary, bytes))
    }

    pub fn vault_status(&self, user_id: Option<&str>) -> NodeResult<VaultStatusReport> {
        if let Some(uid) = user_id {
            let head = self.get_head(uid)?;
            let conn = self.conn.lock().expect("node db mutex");
            let total_blob_bytes: i64 = conn.query_row(
                "SELECT COALESCE(SUM(size), 0) FROM (
                    SELECT blob_sha256, MAX(blob_size) AS size
                    FROM vault_revisions WHERE user_id = ?1 GROUP BY blob_sha256
                 )",
                params![uid],
                |r| r.get(0),
            )?;
            let active_devices: i64 = conn.query_row(
                "SELECT COUNT(*) FROM devices WHERE user_id = ?1 AND revoked_at IS NULL",
                params![uid],
                |r| r.get(0),
            )?;
            let revoked_devices: i64 = conn.query_row(
                "SELECT COUNT(*) FROM devices WHERE user_id = ?1 AND revoked_at IS NOT NULL",
                params![uid],
                |r| r.get(0),
            )?;
            return Ok(VaultStatusReport {
                scope: uid.to_string(),
                head_seq: head.seq,
                vault_id: head.vault_id,
                updated_at: head.updated_at,
                revision_count: head.revision_count,
                total_blob_bytes: total_blob_bytes.max(0) as u64,
                active_users: 1,
                active_devices,
                revoked_devices,
            });
        }

        let conn = self.conn.lock().expect("node db mutex");
        let active_users: i64 = conn.query_row(
            "SELECT COUNT(*) FROM users WHERE disabled_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        let revision_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM vault_revisions", [], |r| r.get(0))?;
        let head_seq: i64 = conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM vault_revisions",
            [],
            |r| r.get(0),
        )?;
        let total_blob_bytes: i64 = conn.query_row(
            "SELECT COALESCE(SUM(size), 0) FROM (
                SELECT user_id, blob_sha256, MAX(blob_size) AS size
                FROM vault_revisions GROUP BY user_id, blob_sha256
             )",
            [],
            |r| r.get(0),
        )?;
        let active_devices: i64 = conn.query_row(
            "SELECT COUNT(*) FROM devices WHERE revoked_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        let revoked_devices: i64 = conn.query_row(
            "SELECT COUNT(*) FROM devices WHERE revoked_at IS NOT NULL",
            [],
            |r| r.get(0),
        )?;
        Ok(VaultStatusReport {
            scope: "all".to_string(),
            head_seq,
            vault_id: None,
            updated_at: None,
            revision_count,
            total_blob_bytes: total_blob_bytes.max(0) as u64,
            active_users,
            active_devices,
            revoked_devices,
        })
    }

    pub fn gc_orphan_blobs(&self) -> NodeResult<(usize, u64)> {
        let live_blobs: HashSet<(String, String)> = {
            let conn = self.conn.lock().expect("node db mutex");
            let mut stmt =
                conn.prepare("SELECT DISTINCT user_id, blob_sha256 FROM vault_revisions")?;
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<std::result::Result<HashSet<_>, _>>()?
        };

        let mut removed_count = 0usize;
        let mut reclaimed_bytes = 0u64;
        if let Ok(files) = collect_files_recursive(&self.blobs_dir) {
            for path in files {
                if path.extension().and_then(|e| e.to_str()) != Some("oxe1") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let rel = path.strip_prefix(&self.blobs_dir).ok();
                let user_id = rel
                    .and_then(|r| r.components().next())
                    .and_then(|c| c.as_os_str().to_str())
                    .unwrap_or("");
                if !live_blobs.contains(&(user_id.to_string(), stem.to_string())) {
                    let len = path.metadata().map(|m| m.len()).unwrap_or(0);
                    if std::fs::remove_file(&path).is_ok() {
                        removed_count += 1;
                        reclaimed_bytes += len;
                    }
                }
            }
        }
        Ok((removed_count, reclaimed_bytes))
    }

    fn stage_temp_blob(&self, bytes: &[u8]) -> NodeResult<PathBuf> {
        let stage_path = self
            .blobs_dir
            .join(format!(".stage-{}.tmp", Uuid::new_v4()));
        let write_res: Result<()> = (|| {
            let mut file = std::fs::File::create(&stage_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&stage_path);
            return Err(NodeError::Internal(err));
        }
        Ok(stage_path)
    }
}

fn map_user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRecord> {
    let max_bytes: Option<i64> = r.get(3)?;
    Ok(UserRecord {
        id: r.get(0)?,
        handle: r.get(1)?,
        display_name: r.get(2)?,
        max_vault_bytes: max_bytes.map(|v| v.max(0) as u64),
        created_at: r.get(4)?,
        disabled_at: r.get(5)?,
    })
}

fn map_device_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRecord> {
    Ok(DeviceRecord {
        id: r.get(0)?,
        user_id: r.get(1)?,
        name: r.get(2)?,
        public_key: r.get(3)?,
        fingerprint: r.get(4)?,
        created_at: r.get(5)?,
        last_seen_at: r.get(6)?,
        revoked_at: r.get(7)?,
    })
}

fn record_audit(
    conn: &Connection,
    event_type: &str,
    actor_device_id: Option<&str>,
    ip_addr: Option<&str>,
    details: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO audit_events(event_type, actor_device_id, ip_addr, details, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            event_type,
            actor_device_id,
            ip_addr,
            details,
            Utc::now().to_rfc3339()
        ],
    )?;
    Ok(())
}

fn collect_files_recursive(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            out.extend(collect_files_recursive(&path)?);
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(out)
}
