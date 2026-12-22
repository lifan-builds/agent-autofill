// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Wire-compatible OS credential-store vault (`vault:v1`) matching Python `KeyringProvider`.

use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use rand::RngCore;
use rand::rngs::OsRng;
#[cfg(target_os = "macos")]
use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

use crate::error::{BrokerError, CredentialStoreError};
use crate::secrets::SecretBytes;

pub const DEFAULT_SERVICE: &str = "agent-autofill";
pub const VAULT_ACCOUNT: &str = "vault:v1";
pub const VAULT_VERSION: u32 = 1;

/// Create or verify a user-owned `0700` directory without following symlinks.
pub fn ensure_private_dir(path: &Path) -> Result<PathBuf, BrokerError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(BrokerError::Storage(
            "private application directory must not be a symlink".into(),
        ));
    }
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| BrokerError::Storage(format!("failed to create directory: {e}")))?;
        }
        match std::fs::create_dir(path) {
            Ok(()) => {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(BrokerError::Storage(format!(
                    "failed to create private directory: {e}"
                )));
            }
        }
    }

    let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| BrokerError::Storage("invalid directory path".into()))?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(BrokerError::Storage(format!(
            "private application directory check failed: {err}"
        )));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| BrokerError::Storage(format!("failed to stat private directory: {e}")))?;
    if !meta.is_dir() {
        return Err(BrokerError::Storage(
            "private application directory is not a directory".into(),
        ));
    }
    let uid = unsafe { libc::getuid() };
    if meta.uid() != uid {
        return Err(BrokerError::Storage(
            "private application directory is not owned by the current user".into(),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
        if rc != 0 {
            return Err(BrokerError::Storage(
                "failed to tighten private directory permissions".into(),
            ));
        }
    }
    Ok(path.to_path_buf())
}

pub fn home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home);
    }
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

pub fn vault_lock_dir() -> Result<PathBuf, BrokerError> {
    let app_dir = ensure_private_dir(&home_dir().join(".agent-autofill"))?;
    ensure_private_dir(&app_dir.join("locks"))
}

/// Exclusive `flock` guard over a user-owned `0600` non-symlink lock file.
pub struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn acquire_lock_file(filename: &str) -> Result<FileLockGuard, BrokerError> {
    let lock_dir = vault_lock_dir()?;
    let lock_path = lock_dir.join(filename);
    let c_path = std::ffi::CString::new(lock_path.to_string_lossy().as_bytes())
        .map_err(|_| BrokerError::Storage("invalid lock path".into()))?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, 0o600 as libc::c_uint) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(BrokerError::Storage(format!(
            "failed to open lock file: {err}"
        )));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| BrokerError::Storage(format!("failed to stat lock file: {e}")))?;
    if !meta.is_file() {
        return Err(BrokerError::Storage(
            "vault lock path is not a regular file".into(),
        ));
    }
    let uid = unsafe { libc::getuid() };
    if meta.uid() != uid {
        return Err(BrokerError::Storage(
            "vault lock file is not owned by the current user".into(),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if rc != 0 {
            return Err(BrokerError::Storage(
                "failed to tighten vault lock file permissions".into(),
            ));
        }
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(BrokerError::Storage("failed to acquire vault lock".into()));
    }
    Ok(FileLockGuard { file })
}

/// Low-level OS credential-store backend (macOS Keychain or in-memory test mock).
pub trait KeychainBackend: Send + Sync {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, CredentialStoreError>;

    fn set_password(
        &self,
        service: &str,
        account: &str,
        password: &str,
    ) -> Result<(), CredentialStoreError>;

    fn delete_password(&self, service: &str, account: &str) -> Result<(), CredentialStoreError>;
}

/// Native macOS Keychain backend wire-compatible with Python `keyring.backends.macOS`.
#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
pub struct MacOsKeychain;

#[cfg(target_os = "macos")]
impl MacOsKeychain {
    pub(crate) fn disable_user_interaction()
    -> Result<Option<KeychainUserInteractionLock>, CredentialStoreError> {
        // The framework lock always enables UI on drop. Preserve an existing restriction.
        SecKeychain::user_interaction_allowed()
            .and_then(|allowed| {
                allowed
                    .then(SecKeychain::disable_user_interaction)
                    .transpose()
            })
            .map_err(|err| CredentialStoreError::from_macos_status(err.code()))
    }

    fn ensure_default_keychain() -> Result<(), CredentialStoreError> {
        SecKeychain::default()
            .map(|_| ())
            .map_err(|err| CredentialStoreError::from_macos_status(err.code()))
    }
}

#[cfg(target_os = "macos")]
impl KeychainBackend for MacOsKeychain {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
        use security_framework::passwords::get_generic_password;
        Self::ensure_default_keychain()?;
        let data = if crate::local_keychain::configured(service, account) {
            crate::local_keychain::read()
        } else {
            get_generic_password(service, account).map_err(|e| e.code())
        };
        match data {
            Ok(raw_bytes) => {
                let raw = Zeroizing::new(raw_bytes);
                let text = String::from_utf8(raw.to_vec())
                    .map_err(|_| CredentialStoreError::generic())?;
                Ok(Some(Zeroizing::new(text)))
            }
            Err(code) => {
                if code == -25300 {
                    // errSecItemNotFound
                    return Ok(None);
                }
                Err(CredentialStoreError::from_macos_status(code))
            }
        }
    }

    fn set_password(
        &self,
        service: &str,
        account: &str,
        password: &str,
    ) -> Result<(), CredentialStoreError> {
        use security_framework::passwords::set_generic_password;
        Self::ensure_default_keychain()?;
        if crate::local_keychain::configured(service, account) {
            return crate::local_keychain::write(password)
                .map_err(CredentialStoreError::from_macos_status);
        }
        set_generic_password(service, account, password.as_bytes())
            .map_err(|err| CredentialStoreError::from_macos_status(err.code()))
    }

    fn delete_password(&self, service: &str, account: &str) -> Result<(), CredentialStoreError> {
        use security_framework::passwords::delete_generic_password;
        Self::ensure_default_keychain()?;
        match delete_generic_password(service, account) {
            Ok(()) => Ok(()),
            Err(err) => {
                let code = err.code();
                if code == -25300 {
                    // errSecItemNotFound -> idempotent delete
                    return Ok(());
                }
                Err(CredentialStoreError::from_macos_status(code))
            }
        }
    }
}

/// Fallback backend on non-macOS systems when no OS keyring is configured.
#[cfg(not(target_os = "macos"))]
#[derive(Debug, Default)]
pub struct UnavailableKeychain;

#[cfg(not(target_os = "macos"))]
impl KeychainBackend for UnavailableKeychain {
    fn get_password(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
        Err(CredentialStoreError::generic())
    }

    fn set_password(
        &self,
        _service: &str,
        _account: &str,
        _password: &str,
    ) -> Result<(), CredentialStoreError> {
        Err(CredentialStoreError::generic())
    }

    fn delete_password(&self, _service: &str, _account: &str) -> Result<(), CredentialStoreError> {
        Err(CredentialStoreError::generic())
    }
}

type KeychainMap = BTreeMap<(String, String), Zeroizing<String>>;

/// Thread-safe in-memory Keychain backend for unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MemoryKeychain {
    values: Arc<Mutex<KeychainMap>>,
}

impl MemoryKeychain {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_raw(&self, service: &str, account: &str, value: &str) {
        let mut guard = self.values.lock().unwrap();
        guard.insert(
            (service.to_string(), account.to_string()),
            Zeroizing::new(value.to_string()),
        );
    }

    pub fn snapshot(&self) -> BTreeMap<(String, String), String> {
        let guard = self.values.lock().unwrap();
        guard
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_string()))
            .collect()
    }
}

impl KeychainBackend for MemoryKeychain {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
        let guard = self.values.lock().unwrap();
        Ok(guard
            .get(&(service.to_string(), account.to_string()))
            .cloned())
    }

    fn set_password(
        &self,
        service: &str,
        account: &str,
        password: &str,
    ) -> Result<(), CredentialStoreError> {
        let mut guard = self.values.lock().unwrap();
        guard.insert(
            (service.to_string(), account.to_string()),
            Zeroizing::new(password.to_string()),
        );
        Ok(())
    }

    fn delete_password(&self, service: &str, account: &str) -> Result<(), CredentialStoreError> {
        let mut guard = self.values.lock().unwrap();
        guard.remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultPayload {
    database_keys: BTreeMap<String, String>,
    secrets: BTreeMap<String, String>,
    version: u32,
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for secret in self.database_keys.values_mut().chain(self.secrets.values_mut()) {
            secret.zeroize();
        }
    }
}

impl Default for VaultPayload {
    fn default() -> Self {
        Self {
            database_keys: BTreeMap::new(),
            secrets: BTreeMap::new(),
            version: VAULT_VERSION,
        }
    }
}

/// High-level vault provider matching Python `storage.KeyringProvider`.
pub struct KeyringProvider {
    service: String,
    backend: Arc<dyn KeychainBackend>,
    cached_vault: Mutex<Option<VaultPayload>>,
}

impl KeyringProvider {
    pub fn system() -> Self {
        #[cfg(target_os = "macos")]
        let backend: Arc<dyn KeychainBackend> = Arc::new(MacOsKeychain);
        #[cfg(not(target_os = "macos"))]
        let backend: Arc<dyn KeychainBackend> = Arc::new(UnavailableKeychain);
        Self::with_backend(DEFAULT_SERVICE, backend)
    }

    pub fn with_backend(service: impl Into<String>, backend: Arc<dyn KeychainBackend>) -> Self {
        Self {
            service: service.into(),
            backend,
            cached_vault: Mutex::new(None),
        }
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    fn vault_lock(&self) -> Result<FileLockGuard, BrokerError> {
        let mut hasher = Sha256::new();
        hasher.update(self.service.as_bytes());
        let digest = hex::encode(hasher.finalize());
        acquire_lock_file(&format!("keyring-{}.lock", &digest[..24]))
    }

    fn encode_bytes(raw: &[u8]) -> String {
        URL_SAFE.encode(raw)
    }

    fn decode_bytes(value: &str, label: &str) -> Result<SecretBytes, BrokerError> {
        let decoded = URL_SAFE
            .decode(value.as_bytes())
            .or_else(|_| URL_SAFE_NO_PAD.decode(value.as_bytes()))
            .map_err(|_| BrokerError::Storage(format!("Keychain vault contains an invalid {label}")))?;
        if decoded.is_empty() {
            return Err(BrokerError::Storage(format!(
                "Keychain vault contains an empty {label}"
            )));
        }
        Ok(SecretBytes::new(decoded))
    }

    fn load_vault(&self, force: bool) -> Result<VaultPayload, BrokerError> {
        if !force
            && let Some(vault) = self.cached_vault.lock().unwrap().clone()
        {
            return Ok(vault);
        }
        let serialized = self.backend.get_password(&self.service, VAULT_ACCOUNT)?;
        let vault = match serialized {
            None => VaultPayload::default(),
            Some(raw) => {
                if raw.is_empty() {
                    return Err(BrokerError::Storage(
                        "Keychain vault format is unsupported".into(),
                    ));
                }
                let parsed: VaultPayload = serde_json::from_str(raw.as_str()).map_err(|_| {
                    BrokerError::Storage("Keychain vault format is unsupported".into())
                })?;
                if parsed.version != VAULT_VERSION {
                    return Err(BrokerError::Storage(
                        "Keychain vault format is unsupported".into(),
                    ));
                }
                parsed
            }
        };
        *self.cached_vault.lock().unwrap() = Some(vault.clone());
        Ok(vault)
    }

    fn persist_vault(&self, vault: VaultPayload) -> Result<(), BrokerError> {
        // BTreeMap fields + compact serialization produce exact sorted-key JSON matching Python.
        let serialized = Zeroizing::new(
            serde_json::to_string(&vault)
                .map_err(|_| BrokerError::Storage("failed to serialize Keychain vault".into()))?,
        );
        self.backend
            .set_password(&self.service, VAULT_ACCOUNT, serialized.as_str())?;
        *self.cached_vault.lock().unwrap() = Some(vault);
        Ok(())
    }

    fn legacy_get(&self, name: &str) -> Result<Option<SecretBytes>, BrokerError> {
        if name == VAULT_ACCOUNT {
            return Ok(None);
        }
        match self.backend.get_password(&self.service, name)? {
            Some(val) if !val.is_empty() => Ok(Some(Self::decode_bytes(val.as_str(), "legacy secret")?)),
            _ => Ok(None),
        }
    }

    fn legacy_delete(&self, name: &str) -> Result<(), BrokerError> {
        if name == VAULT_ACCOUNT {
            return Ok(());
        }
        self.backend.delete_password(&self.service, name)?;
        Ok(())
    }

    /// Check whether the OS credential store is readable (used by `status`/`doctor`).
    pub fn check_available(&self) -> Result<(), BrokerError> {
        self.load_vault(true)?;
        Ok(())
    }

    /// Read a database key without creating or migrating any Keychain entry.
    pub fn load(&self, name: &str) -> Result<Option<SecretBytes>, BrokerError> {
        let vault = self.load_vault(true)?;
        let raw = if let Some(encoded) = vault.database_keys.get(name) {
            Some(Self::decode_bytes(encoded, "database key")?)
        } else {
            self.legacy_get(name)?
        };
        Ok(raw.filter(|b| b.len() >= 16))
    }

    /// Load an existing database key, migrate a legacy item, or create a fresh 32-byte key.
    pub fn load_or_create(&self, name: &str) -> Result<SecretBytes, BrokerError> {
        let _guard = self.vault_lock()?;
        let vault = self.load_vault(true)?;
        if let Some(encoded) = vault.database_keys.get(name) {
            let raw = Self::decode_bytes(encoded, "database key")?;
            if raw.len() < 16 {
                return Err(BrokerError::Storage(
                    "Keychain vault contains an invalid database key".into(),
                ));
            }
            return Ok(raw);
        }

        let legacy = self.legacy_get(name)?;
        let raw = match &legacy {
            Some(existing) => existing.clone(),
            None => {
                let mut buf = vec![0u8; 32];
                OsRng.fill_bytes(&mut buf);
                SecretBytes::new(buf)
            }
        };
        let mut updated = vault;
        updated
            .database_keys
            .insert(name.to_string(), Self::encode_bytes(raw.expose()));
        self.persist_vault(updated)?;
        if legacy.is_some() {
            self.legacy_delete(name)?;
        }
        Ok(raw)
    }

    pub fn get_secret(&self, name: &str) -> Result<Option<SecretBytes>, BrokerError> {
        let vault = self.load_vault(false)?;
        if let Some(encoded) = vault.secrets.get(name) {
            return Ok(Some(Self::decode_bytes(encoded, "connector secret")?));
        }
        let _guard = self.vault_lock()?;
        let vault = self.load_vault(true)?;
        if let Some(encoded) = vault.secrets.get(name) {
            return Ok(Some(Self::decode_bytes(encoded, "connector secret")?));
        }
        let Some(legacy) = self.legacy_get(name)? else {
            return Ok(None);
        };
        let mut updated = vault;
        updated
            .secrets
            .insert(name.to_string(), Self::encode_bytes(legacy.expose()));
        self.persist_vault(updated)?;
        self.legacy_delete(name)?;
        Ok(Some(legacy))
    }

    pub fn set_secret(&self, name: &str, value: &[u8]) -> Result<(), BrokerError> {
        if value.is_empty() {
            return Err(BrokerError::Storage(
                "connector secret must be nonempty bytes".into(),
            ));
        }
        let _guard = self.vault_lock()?;
        let mut updated = self.load_vault(true)?;
        updated
            .secrets
            .insert(name.to_string(), Self::encode_bytes(value));
        self.persist_vault(updated)?;
        self.legacy_delete(name)?;
        Ok(())
    }

    pub fn delete_secret(&self, name: &str) -> Result<(), BrokerError> {
        let _guard = self.vault_lock()?;
        let mut updated = self.load_vault(true)?;
        if updated.secrets.remove(name).is_some() {
            self.persist_vault(updated)?;
        }
        self.legacy_delete(name)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_default_keychain_status() {
        for status in [-25307, -25294] {
            let err = CredentialStoreError::from_macos_status(status);
            assert_eq!(err.code, "keychain_not_found");
            assert_eq!(err.os_status, Some(status));
        }
    }

    #[test]
    fn keyring_vault_roundtrip_and_legacy_migration() {
        let backend = Arc::new(MemoryKeychain::new());
        let legacy_key = b"legacy-database-key-32-bytes-ok!";
        backend.insert_raw(
            DEFAULT_SERVICE,
            "/tmp/db.sqlite3",
            &URL_SAFE.encode(legacy_key),
        );
        let provider = KeyringProvider::with_backend(DEFAULT_SERVICE, backend.clone());

        // Read-only load never migrates.
        let loaded = provider.load("/tmp/db.sqlite3").unwrap().unwrap();
        assert_eq!(loaded.expose(), legacy_key);
        assert!(!backend.snapshot().contains_key(&(DEFAULT_SERVICE.into(), VAULT_ACCOUNT.into())));

        // load_or_create migrates into vault:v1 and deletes legacy item.
        let migrated = provider.load_or_create("/tmp/db.sqlite3").unwrap();
        assert_eq!(migrated.expose(), legacy_key);
        let snap = backend.snapshot();
        assert!(!snap.contains_key(&(DEFAULT_SERVICE.into(), "/tmp/db.sqlite3".into())));
        let vault_json = snap.get(&(DEFAULT_SERVICE.into(), VAULT_ACCOUNT.into())).unwrap();
        assert!(vault_json.contains("\"version\":1"));
        assert!(vault_json.contains("\"database_keys\""));

        // Connector secret roundtrip.
        provider.set_secret("local-agent:v1:abc", b"tok-123").unwrap();
        let got = provider.get_secret("local-agent:v1:abc").unwrap().unwrap();
        assert_eq!(got.expose(), b"tok-123");
        provider.delete_secret("local-agent:v1:abc").unwrap();
        assert!(provider.get_secret("local-agent:v1:abc").unwrap().is_none());
    }
}
