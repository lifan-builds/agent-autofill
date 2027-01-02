// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Wire-compatible encrypted SQLite store matching Python `agent_autofill/storage.py`.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use parking_lot::ReentrantMutex;
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::error::BrokerError;
use crate::fernet::FernetCipher;
use crate::keychain::KeyringProvider;
use crate::scope::parse_iso_datetime;
use crate::secrets::SecretBytes;

const LEGACY_AX_AUDIT_TRIGGER: &str = "
create trigger if not exists block_legacy_ax_audit
before insert on audit
when new.operation = 'messages.otp'
  and exists (select 1 from store_meta where key = 'ax_stable_replay_v1:' || new.resource)
  and not exists (
    select 1 from store_meta
    where key = 'sms_audit_token:' || new.resource and value = new.created_at
  )
begin
  select raise(abort, 'legacy_ax_replay_unsupported');
end;
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmsClaimOutcome {
    Claimed,
    Consumed,
    LegacyAxIsolated,
}

const SECRET_AUDIT_KEY_PARTS: &[&str] = &[
    "access",
    "account_number",
    "auth_code",
    "body",
    "card_number",
    "code",
    "cookie",
    "credential_handle",
    "cvc",
    "cvv",
    "handle",
    "number",
    "otp",
    "password",
    "raw",
    "refresh",
    "routing_number",
    "secret",
    "security_code",
    "session",
    "token",
    "value",
    "values",
];

fn normalize_audit_key(key: &str) -> String {
    let replaced = key.replace('-', "_");
    let mut out = String::with_capacity(replaced.len() + 4);
    let chars: Vec<char> = replaced.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if i > 0
            && ch.is_ascii_uppercase()
            && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit())
        {
            out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

pub fn is_secret_audit_key(key: &str) -> bool {
    let normalized = normalize_audit_key(key);
    if SECRET_AUDIT_KEY_PARTS.contains(&normalized.as_str()) {
        return true;
    }
    if normalized.contains("credential_handle")
        || normalized.contains("access_token")
        || normalized.contains("refresh_token")
    {
        return true;
    }
    normalized
        .split('_')
        .filter(|part| !part.is_empty())
        .any(|part| SECRET_AUDIT_KEY_PARTS.contains(&part))
}

pub fn redact_audit(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if !is_secret_audit_key(k) {
                    out.insert(k.clone(), redact_audit(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_audit).collect()),
        other => other.clone(),
    }
}

fn looks_encrypted_audit(value: &str) -> bool {
    !value.is_empty() && !value.trim_start().starts_with('{')
}

fn prepare_private_sqlite_file(db_path: &Path) -> Result<(), BrokerError> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| BrokerError::Storage(format!("failed to create db directory: {e}")))?;
    }
    let c_path = std::ffi::CString::new(db_path.to_string_lossy().as_bytes())
        .map_err(|_| BrokerError::Storage("invalid database path".into()))?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, 0o600 as libc::c_uint) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(BrokerError::Storage(format!(
            "failed to open private database file: {err}"
        )));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| BrokerError::Storage(format!("failed to stat database file: {e}")))?;
    if !meta.is_file() {
        return Err(BrokerError::Storage(
            "database path must be a regular file".into(),
        ));
    }
    let uid = unsafe { libc::getuid() };
    if meta.uid() != uid {
        return Err(BrokerError::Storage(
            "database file is not owned by the current user".into(),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if rc != 0 {
            return Err(BrokerError::Storage(
                "failed to tighten database file permissions".into(),
            ));
        }
    }
    Ok(())
}

fn tighten_existing_private_file(path: &Path) -> Result<(), BrokerError> {
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| BrokerError::Storage("invalid sidecar path".into()))?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(BrokerError::Storage(format!(
            "failed to inspect database sidecar: {err}"
        )));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| BrokerError::Storage(format!("failed to stat database sidecar: {e}")))?;
    if !meta.is_file() {
        return Err(BrokerError::Storage(
            "database sidecar path must be a regular file".into(),
        ));
    }
    let uid = unsafe { libc::getuid() };
    if meta.uid() != uid {
        return Err(BrokerError::Storage(
            "database sidecar file is not owned by the current user".into(),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if rc != 0 {
            return Err(BrokerError::Storage(
                "failed to tighten database sidecar permissions".into(),
            ));
        }
    }
    Ok(())
}

pub struct AuditWrite {
    pub agent_id: String,
    pub operation: String,
    pub resource: String,
    pub created_at: String,
    pub metadata: Value,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Revision {
    local: u64,
    external: i64,
    file: Option<(i64, i64, u64)>,
}

#[derive(Clone)]
pub struct Store {
    // Atomic updates call get() while holding the connection lock.
    conn: Arc<ReentrantMutex<Connection>>,
    cipher: Arc<FernetCipher>,
    ax_index_key: SecretBytes,
    db_path: Option<PathBuf>,
    identity: Option<(u64, u64)>,
}

impl Store {
    pub fn open_in_memory(key: Option<&[u8]>) -> Result<Self, BrokerError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| BrokerError::Storage(format!("sqlite open failed: {e}")))?;
        let raw_key = match key {
            Some(k) => SecretBytes::from_slice(k),
            None => {
                let mut buf = vec![0u8; 32];
                OsRng.fill_bytes(&mut buf);
                SecretBytes::new(buf)
            }
        };
        Self::initialize(conn, None, Some(raw_key), None, "default")
    }

    pub fn open_with_key(path: &Path, key: &[u8]) -> Result<Self, BrokerError> {
        prepare_private_sqlite_file(path)?;
        for suffix in ["-wal", "-shm"] {
            tighten_existing_private_file(&PathBuf::from(format!("{}{}", path.display(), suffix)))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| BrokerError::Storage(format!("sqlite open failed: {e}")))?;
        Self::initialize(
            conn,
            Some(path.to_path_buf()),
            Some(SecretBytes::from_slice(key)),
            None,
            "default",
        )
    }

    pub fn open_with_provider(
        path: &Path,
        provider: &KeyringProvider,
        key_name: &str,
    ) -> Result<Self, BrokerError> {
        prepare_private_sqlite_file(path)?;
        for suffix in ["-wal", "-shm"] {
            tighten_existing_private_file(&PathBuf::from(format!("{}{}", path.display(), suffix)))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| BrokerError::Storage(format!("sqlite open failed: {e}")))?;
        Self::initialize(conn, Some(path.to_path_buf()), None, Some(provider), key_name)
    }

    fn initialize(
        conn: Connection,
        db_path: Option<PathBuf>,
        explicit_key: Option<SecretBytes>,
        provider: Option<&KeyringProvider>,
        key_name: &str,
    ) -> Result<Self, BrokerError> {
        conn.execute_batch("PRAGMA busy_timeout=10000;")
            .map_err(|e| BrokerError::Storage(format!("sqlite pragma failed: {e}")))?;
        if let Some(path) = &db_path {
            conn.execute_batch("PRAGMA journal_mode=wal;")
                .map_err(|e| BrokerError::Storage(format!("sqlite wal failed: {e}")))?;
            for suffix in ["-wal", "-shm"] {
                tighten_existing_private_file(&PathBuf::from(format!(
                    "{}{}",
                    path.display(),
                    suffix
                )))?;
            }
        }

        conn.execute_batch(
            "create table if not exists kv (namespace text, key text, value text not null, primary key(namespace,key));
             create table if not exists audit (id integer primary key, agent_id text, operation text, resource text, created_at text, metadata text);
             create table if not exists store_meta (key text primary key, value text not null);",
        )
        .map_err(|e| BrokerError::Storage(format!("sqlite schema failed: {e}")))?;

        let meta_row: Option<String> = conn
            .query_row(
                "select value from store_meta where key='key_check'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;

        let kv_row: Option<String> = conn
            .query_row("select value from kv limit 1", [], |row| row.get(0))
            .optional()
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;

        let audit_row: Option<String> = conn
            .query_row(
                "select metadata from audit where metadata is not null limit 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;

        let encrypted_audit_row = audit_row.filter(|s| looks_encrypted_audit(s));
        let has_existing_data =
            meta_row.is_some() || kv_row.is_some() || encrypted_audit_row.is_some();

        let key = match (explicit_key, provider) {
            (Some(k), _) => k,
            (None, Some(prov)) => {
                if !has_existing_data {
                    prov.load_or_create(key_name)?
                } else {
                    prov.load(key_name)?.ok_or_else(|| {
                        BrokerError::Storage("existing database key unavailable".into())
                    })?
                }
            }
            (None, None) => {
                if has_existing_data {
                    return Err(BrokerError::Storage(
                        "existing database key unavailable".into(),
                    ));
                }
                let mut buf = vec![0u8; 32];
                OsRng.fill_bytes(&mut buf);
                SecretBytes::new(buf)
            }
        };

        let cipher = FernetCipher::from_raw_key(key.expose());
        let raw = crate::secrets::SecretKey::from_raw_padded(key.expose());
        let mut mac = Hmac::<Sha256>::new_from_slice(raw.expose()).unwrap();
        mac.update(b"agent-autofill/ax-replay/v1");
        if let Some(ref val) = meta_row {
            let _ = cipher.decrypt(val)?;
        }
        if let Some(ref val) = kv_row {
            let _ = cipher.decrypt(val)?;
        }
        if let Some(ref val) = encrypted_audit_row {
            let _ = cipher.decrypt(val)?;
        }

        let identity = db_path.as_ref().map(|path| path.metadata()
            .map(|m| (m.dev(), m.ino()))
            .map_err(|e| BrokerError::Storage(format!("sqlite metadata failed: {e}"))))
            .transpose()?;
        let store = Self {
            identity,
            conn: Arc::new(ReentrantMutex::new(conn)),
            cipher: Arc::new(cipher),
            ax_index_key: SecretBytes::from_slice(&mac.finalize().into_bytes()),
            db_path,
        };

        if meta_row.is_none() {
            let sealed = store.seal(&json!({"version": 1}))?;
            store.conn.lock()
                .execute(
                    "insert or ignore into store_meta(key, value) values ('key_check', ?1)",
                    params![sealed],
                )
                .map_err(|e| BrokerError::Storage(format!("sqlite key_check insert failed: {e}")))?;
        }

        store.conn.lock()
            .execute_batch(LEGACY_AX_AUDIT_TRIGGER)
            .map_err(|e| BrokerError::Storage(format!("sqlite trigger failed: {e}")))?;

        store.purge_legacy_otp_markers()?;
        Ok(store)
    }

    /// Bind identical previews across display label changes without a public code hash.
    pub(crate) fn ax_replay_key(&self, source: &str, sender: &str, body: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.ax_index_key.expose()).unwrap();
        for field in [source, sender, body] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field.as_bytes());
        }
        hex::encode(mac.finalize().into_bytes())
    }

    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    /// total_changes counts our writes, data_version covers other connections (including WAL).
    pub(crate) fn revision(&self) -> Result<Revision, BrokerError> {
        let conn = self.conn.lock();
        let external = conn.query_row("pragma data_version", [], |row| row.get(0))
            .map_err(|e| BrokerError::Storage(format!("sqlite data_version failed: {e}")))?;
        let file = if let Some(path) = &self.db_path {
            let m = path.metadata()
                .map_err(|e| BrokerError::Storage(format!("sqlite metadata failed: {e}")))?;
            if Some((m.dev(), m.ino())) != self.identity {
                return Err(BrokerError::Invalid(
                    "form_fingerprint_miss: reopen the replaced store and send full field metadata".into()
                ));
            }
            Some((m.mtime(), m.mtime_nsec(), m.len()))
        } else {
            None
        };
        Ok(Revision { local: conn.total_changes(), external, file })
    }

    pub fn seal(&self, value: &Value) -> Result<String, BrokerError> {
        let raw = Zeroizing::new(
            serde_json::to_vec(value)
                .map_err(|e| BrokerError::Storage(format!("json encode failed: {e}")))?,
        );
        self.cipher.encrypt(&raw)
    }

    pub fn open_envelope(&self, envelope: &str) -> Result<Value, BrokerError> {
        let pt = self.cipher.decrypt(envelope)?;
        serde_json::from_slice(&pt)
            .map_err(|_| BrokerError::Storage("store integrity check failed".into()))
    }

    pub fn count(&self, namespace: &str) -> Result<usize, BrokerError> {
        let count: i64 = self.conn.lock()
            .query_row(
                "select count(*) from kv where namespace=?1",
                params![namespace],
                |row| row.get(0),
            )
            .map_err(|e| BrokerError::Storage(format!("sqlite count failed: {e}")))?;
        Ok(count.max(0) as usize)
    }

    pub fn put(&self, namespace: &str, key: &str, value: &Value) -> Result<(), BrokerError> {
        let sealed = self.seal(value)?;
        self.conn.lock()
            .execute(
                "insert or replace into kv values (?1,?2,?3)",
                params![namespace, key, sealed],
            )
            .map_err(|e| BrokerError::Storage(format!("sqlite put failed: {e}")))?;
        Ok(())
    }

    pub fn get(&self, namespace: &str, key: &str) -> Result<Option<Value>, BrokerError> {
        let conn = self.conn.lock();
        let row: Option<String> = conn
            .query_row(
                "select value from kv where namespace=?1 and key=?2",
                params![namespace, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| BrokerError::Storage(format!("sqlite get failed: {e}")))?;
        match row {
            None => Ok(None),
            Some(env) => Ok(Some(self.open_envelope(&env)?)),
        }
    }

    pub fn delete(&self, namespace: &str, key: &str) -> Result<(), BrokerError> {
        self.conn.lock()
            .execute(
                "delete from kv where namespace=?1 and key=?2",
                params![namespace, key],
            )
            .map_err(|e| BrokerError::Storage(format!("sqlite delete failed: {e}")))?;
        Ok(())
    }

    pub fn list_keys(&self, namespace: &str) -> Result<Vec<String>, BrokerError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("select key from kv where namespace=?1 order by key")
            .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![namespace], |row| row.get::<_, String>(0))
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;
        let mut keys = Vec::new();
        for k in rows {
            keys.push(k.map_err(|e| BrokerError::Storage(format!("sqlite row failed: {e}")))?);
        }
        Ok(keys)
    }

    pub fn list_entries(&self, namespace: &str) -> Result<Vec<(String, Value)>, BrokerError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("select key, value from kv where namespace=?1 order by key")
            .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![namespace], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;
        let mut out = Vec::new();
        for pair in rows {
            let (k, env) =
                pair.map_err(|e| BrokerError::Storage(format!("sqlite row failed: {e}")))?;
            out.push((k, self.open_envelope(&env)?));
        }
        Ok(out)
    }

    pub fn list_keys_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, Value)>, BrokerError> {
        let like_pattern = format!("{prefix}%");
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("select key, value from kv where namespace=?1 and key like ?2 order by key")
            .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![namespace, like_pattern], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;
        let mut out = Vec::new();
        for pair in rows {
            let (k, env) =
                pair.map_err(|e| BrokerError::Storage(format!("sqlite row failed: {e}")))?;
            out.push((k, self.open_envelope(&env)?));
        }
        Ok(out)
    }

    pub fn apply_changes(
        &self,
        records: &[(String, String, Value)],
        deletes: &[(String, String)],
        audits: &[AuditWrite],
        expected: &[(String, String, Option<Value>)],
        cascade_field_references: bool,
    ) -> Result<(), BrokerError> {
        let mut sealed = Vec::with_capacity(records.len());
        for (ns, k, v) in records {
            sealed.push((ns.as_str(), k.as_str(), self.seal(v)?));
        }
        let mut delete_keys: Vec<(String, String)> = deletes.to_vec();
        let mut sealed_audits = Vec::with_capacity(audits.len());
        for a in audits {
            let safe = redact_audit(&a.metadata);
            sealed_audits.push((
                a.agent_id.as_str(),
                a.operation.as_str(),
                a.resource.as_str(),
                a.created_at.as_str(),
                self.seal(&safe)?,
            ));
        }

        let conn = self.conn.lock();
        conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| BrokerError::Storage(format!("sqlite begin failed: {e}")))?;

        let tx_result: Result<(), BrokerError> = (|| {
            for (ns, k, exp) in expected {
                let current = self.get(ns, k)?;
                if &current != exp {
                    return Err(BrokerError::Storage(
                        "record changed; review the current revision".into(),
                    ));
                }
            }

            if cascade_field_references {
                let forgotten: HashSet<String> = delete_keys
                    .iter()
                    .filter(|(ns, _)| ns == "profile")
                    .map(|(_, k)| k.clone())
                    .collect();
                if !forgotten.is_empty() {
                    let mut dependents = Vec::new();
                    for ns in ["context", "context-history", "form-mapping"] {
                        for (k, item) in self.list_entries(ns)? {
                            dependents.push((ns.to_string(), k, item));
                        }
                    }
                    let mut removed_bundles = HashSet::new();
                    for (ns, _, item) in &dependents {
                        if ns == "context"
                            && item.get("kind").and_then(Value::as_str) == Some("bundle")
                            && item
                                .get("field_ids")
                                .and_then(Value::as_array)
                                .is_some_and(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .any(|fid| forgotten.contains(fid))
                                })
                            && let Some(id) = item.get("id").and_then(Value::as_str)
                        {
                            removed_bundles.insert(id.to_string());
                        }
                    }
                    for (ns, k, item) in &dependents {
                        let touches_field = item
                            .get("field_ids")
                            .and_then(Value::as_array)
                            .is_some_and(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .any(|fid| forgotten.contains(fid))
                            });
                        let touches_bundle = item
                            .get("bundle_versions")
                            .and_then(Value::as_object)
                            .is_some_and(|obj| {
                                obj.keys().any(|bid| removed_bundles.contains(bid))
                            });
                        if touches_field || touches_bundle {
                            delete_keys.push((ns.clone(), k.clone()));
                        }
                    }
                }
            }

            if !sealed.is_empty() {
                let mut stmt = conn
                    .prepare("insert or replace into kv values (?1,?2,?3)")
                    .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
                for (ns, k, env) in &sealed {
                    stmt.execute(params![ns, k, env])
                        .map_err(|e| BrokerError::Storage(format!("sqlite write failed: {e}")))?;
                }
            }

            if !delete_keys.is_empty() {
                let mut stmt = conn
                    .prepare("delete from kv where namespace=?1 and key=?2")
                    .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
                for (ns, k) in &delete_keys {
                    stmt.execute(params![ns, k])
                        .map_err(|e| BrokerError::Storage(format!("sqlite delete failed: {e}")))?;
                }
            }

            if !sealed_audits.is_empty() {
                let mut stmt = conn
                    .prepare(
                        "insert into audit(agent_id,operation,resource,created_at,metadata) values(?1,?2,?3,?4,?5)",
                    )
                    .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
                for (agent_id, op, res, ts, meta) in &sealed_audits {
                    stmt.execute(params![agent_id, op, res, ts, meta])
                        .map_err(|e| BrokerError::Storage(format!("sqlite audit failed: {e}")))?;
                }
            }
            Ok(())
        })();

        match tx_result {
            Ok(()) => {
                conn
                    .execute_batch("COMMIT")
                    .map_err(|e| BrokerError::Storage(format!("sqlite commit failed: {e}")))?;
                Ok(())
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    pub fn update_if<P, U>(
        &self,
        namespace: &str,
        key: &str,
        predicate: P,
        update: U,
    ) -> Result<bool, BrokerError>
    where
        P: FnOnce(&Value) -> bool,
        U: FnOnce(Value) -> Value,
    {
        let conn = self.conn.lock();
        conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| BrokerError::Storage(format!("sqlite begin failed: {e}")))?;

        let outcome: Result<bool, BrokerError> = (|| {
            let current = match self.get(namespace, key)? {
                Some(v) => v,
                None => return Ok(false),
            };
            if !predicate(&current) {
                return Ok(false);
            }
            let updated = update(current);
            let sealed = self.seal(&updated)?;
            conn
                .execute(
                    "update kv set value=?1 where namespace=?2 and key=?3",
                    params![sealed, namespace, key],
                )
                .map_err(|e| BrokerError::Storage(format!("sqlite update failed: {e}")))?;
            Ok(true)
        })();

        match outcome {
            Ok(true) => {
                conn
                    .execute_batch("COMMIT")
                    .map_err(|e| BrokerError::Storage(format!("sqlite commit failed: {e}")))?;
                Ok(true)
            }
            Ok(false) => {
                let _ = conn.execute_batch("ROLLBACK");
                Ok(false)
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    pub(crate) fn sms_consumed_count(&self, keys: &[String]) -> Result<usize, BrokerError> {
        let conn = self.conn.lock();
        let mut present = 0usize;
        for key in keys {
            let exists: Option<i64> = conn
                .query_row(
                    "select 1 from kv where namespace='otp-consumed' and key=?1 limit 1",
                    params![key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;
            if exists.is_some() {
                present += 1;
            }
        }
        Ok(present)
    }

    fn has_legacy_ax_audit_conn(
        &self,
        conn: &Connection,
        source: &str,
        conversation_id: &str,
        cutoff: DateTime<Utc>,
    ) -> Result<bool, BrokerError> {
        let mut stmt = conn
            .prepare(
                "select created_at, metadata from audit
                 where operation='messages.otp' and resource=?1 order by id desc",
            )
            .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
        let rows = stmt
            .query_map(params![source], |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                ))
            })
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;
        for row in rows {
            let (created_at, raw_meta) =
                row.map_err(|e| BrokerError::Storage(format!("sqlite row failed: {e}")))?;
            if let Some(ts) = created_at.as_deref().and_then(parse_iso_datetime)
                && ts < cutoff
            {
                continue;
            }
            let Some(raw) = raw_meta else {
                continue;
            };
            let meta = match self.open_envelope(&raw) {
                Ok(v) => v,
                Err(_) => match serde_json::from_str::<Value>(&raw) {
                    Ok(v) => v,
                    Err(_) => continue,
                },
            };
            let Some(obj) = meta.as_object() else {
                continue;
            };
            if obj.get("ax_replay_v1").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(msg_id) = obj.get("message_id").and_then(Value::as_str) else {
                continue;
            };
            if !msg_id.starts_with("ax:") {
                continue;
            }
            let row_conv = obj.get("conversation_id").and_then(Value::as_str);
            if row_conv.is_none() || row_conv == Some(conversation_id) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn has_legacy_ax_audit(
        &self,
        source: &str,
        conversation_id: &str,
        cutoff: DateTime<Utc>,
    ) -> Result<bool, BrokerError> {
        let conn = self.conn.lock();
        self.has_legacy_ax_audit_conn(&conn, source, conversation_id, cutoff)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn claim_and_audit_sms(
        &self,
        keys: &[String],
        value: &Value,
        agent_id: &str,
        source: &str,
        created_at: &str,
        metadata: &Value,
        is_ax: bool,
        conversation_id: &str,
        cutoff: DateTime<Utc>,
    ) -> Result<SmsClaimOutcome, BrokerError> {
        if keys.is_empty() {
            return Ok(SmsClaimOutcome::Consumed);
        }
        let sealed_keys: Vec<String> = keys
            .iter()
            .map(|_| self.seal(value))
            .collect::<Result<_, _>>()?;
        let mut audit_meta = metadata.clone();
        if is_ax && let Some(obj) = audit_meta.as_object_mut() {
            obj.insert("ax_replay_v1".into(), Value::Bool(true));
        }
        let sealed_audit = self.seal(&redact_audit(&audit_meta))?;

        let conn = self.conn.lock();
        let tx = rusqlite::Transaction::new_unchecked(
            &conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(|e| BrokerError::Storage(format!("sqlite begin failed: {e}")))?;

        if is_ax && self.has_legacy_ax_audit_conn(&tx, source, conversation_id, cutoff)? {
            let _ = tx.rollback();
            return Ok(SmsClaimOutcome::LegacyAxIsolated);
        }

        let mut inserted = 0;
        for (key, sealed_val) in keys.iter().zip(sealed_keys.iter()) {
            inserted += tx
                .execute(
                    "insert into kv(namespace,key,value) values('otp-consumed',?1,?2)
                     on conflict(namespace,key) do nothing",
                    params![key, sealed_val],
                )
                .map_err(|e| BrokerError::Storage(format!("sqlite insert failed: {e}")))?;
        }
        if inserted < keys.len() {
            tx.commit()
                .map_err(|e| BrokerError::Storage(format!("sqlite commit failed: {e}")))?;
            return Ok(SmsClaimOutcome::Consumed);
        }
        if is_ax {
            tx.execute(
                "insert or replace into store_meta(key, value) values (?1, '1')",
                params![format!("ax_stable_replay_v1:{source}")],
            )
            .map_err(|e| BrokerError::Storage(format!("sqlite meta insert failed: {e}")))?;
        }
        let token_key = format!("sms_audit_token:{source}");
        tx.execute(
            "insert or replace into store_meta(key, value) values (?1, ?2)",
            params![token_key, created_at],
        )
        .map_err(|e| BrokerError::Storage(format!("sqlite token insert failed: {e}")))?;
        tx.execute(
            "insert into audit(agent_id,operation,resource,created_at,metadata) values(?1,'messages.otp',?2,?3,?4)",
            params![agent_id, source, created_at, sealed_audit],
        )
        .map_err(|e| BrokerError::Storage(format!("sqlite audit failed: {e}")))?;
        tx.execute("delete from store_meta where key=?1", params![token_key])
            .map_err(|e| BrokerError::Storage(format!("sqlite token cleanup failed: {e}")))?;
        tx.commit()
            .map_err(|e| BrokerError::Storage(format!("sqlite commit failed: {e}")))?;
        Ok(SmsClaimOutcome::Claimed)
    }

    // Complete partial claims from older clients. Only a writer that inserted
    // every alias in this transaction owns the right to issue the code.
    pub(crate) fn claim_sms(&self, keys: &[String], value: &Value) -> Result<bool, BrokerError> {
        let sealed: Vec<String> = keys
            .iter()
            .map(|_| self.seal(value))
            .collect::<Result<_, _>>()?;
        let conn = self.conn.lock();
        let tx = rusqlite::Transaction::new_unchecked(
            &conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(|e| BrokerError::Storage(format!("sqlite begin failed: {e}")))?;
        let mut inserted = 0;
        for (key, sealed_val) in keys.iter().zip(sealed.iter()) {
            inserted += tx
                .execute(
                    "insert into kv(namespace,key,value) values('otp-consumed',?1,?2)
                     on conflict(namespace,key) do nothing",
                    params![key, sealed_val],
                )
                .map_err(|e| BrokerError::Storage(format!("sqlite insert failed: {e}")))?;
        }
        tx.commit()
            .map_err(|e| BrokerError::Storage(format!("sqlite commit failed: {e}")))?;
        Ok(inserted == keys.len())
    }

    pub fn put_if_absent(
        &self,
        namespace: &str,
        key: &str,
        value: &Value,
    ) -> Result<bool, BrokerError> {
        let sealed = self.seal(value)?;
        let conn = self.conn.lock();
        conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| BrokerError::Storage(format!("sqlite begin failed: {e}")))?;
        let outcome: Result<bool, BrokerError> = (|| {
            let exists: Option<i64> = conn
                .query_row(
                    "select 1 from kv where namespace=?1 and key=?2",
                    params![namespace, key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;
            if exists.is_some() {
                return Ok(false);
            }
            conn
                .execute(
                    "insert into kv(namespace,key,value) values(?1,?2,?3)",
                    params![namespace, key, sealed],
                )
                .map_err(|e| BrokerError::Storage(format!("sqlite insert failed: {e}")))?;
            Ok(true)
        })();
        match outcome {
            Ok(true) => {
                conn
                    .execute_batch("COMMIT")
                    .map_err(|e| BrokerError::Storage(format!("sqlite commit failed: {e}")))?;
                Ok(true)
            }
            Ok(false) => {
                let _ = conn.execute_batch("ROLLBACK");
                Ok(false)
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    pub fn connection_fingerprint(&self) -> Result<Vec<(String, String)>, BrokerError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("select key, value from kv where namespace='connection' order by key")
            .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(
                row.map_err(|e| BrokerError::Storage(format!("sqlite row failed: {e}")))?,
            );
        }
        Ok(out)
    }

    pub fn purge_legacy_otp_markers(&self) -> Result<(), BrokerError> {
        self.conn.lock()
            .execute("delete from kv where namespace='otp-used'", [])
            .map_err(|e| BrokerError::Storage(format!("sqlite purge failed: {e}")))?;
        Ok(())
    }

    pub fn audit(
        &self,
        agent_id: &str,
        operation: &str,
        resource: &str,
        created_at: &str,
        metadata: &Value,
    ) -> Result<(), BrokerError> {
        let safe = redact_audit(metadata);
        let sealed = self.seal(&safe)?;
        self.conn.lock()
            .execute(
                "insert into audit(agent_id,operation,resource,created_at,metadata) values(?1,?2,?3,?4,?5)",
                params![agent_id, operation, resource, created_at, sealed],
            )
            .map_err(|e| BrokerError::Storage(format!("sqlite audit failed: {e}")))?;
        Ok(())
    }

    pub fn audits(&self) -> Result<Vec<Value>, BrokerError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("select id, agent_id, operation, resource, created_at, metadata from audit order by id")
            .map_err(|e| BrokerError::Storage(format!("sqlite prepare failed: {e}")))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(|e| BrokerError::Storage(format!("sqlite query failed: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, agent_id, operation, resource, created_at, raw_meta) =
                row.map_err(|e| BrokerError::Storage(format!("sqlite row failed: {e}")))?;
            let metadata = match raw_meta {
                None => Value::Null,
                Some(s) => match self.open_envelope(&s) {
                    Ok(v) => v,
                    Err(_) => serde_json::from_str(&s).unwrap_or(Value::Null),
                },
            };
            out.push(json!({
                "id": id,
                "agent_id": agent_id,
                "operation": operation,
                "resource": resource,
                "created_at": created_at,
                "metadata": metadata,
            }));
        }
        Ok(out)
    }
}
