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
}

/// Native macOS Keychain backend wire-compatible with Python `keyring.backends.macOS`.
///
/// Uses Apple-signed `/usr/bin/security` (`apple-tool:` Keychain partition) with in-process
/// `Security.framework` preflight checks so ad-hoc / Homebrew / GitHub Release upgrades across
/// arbitrary CDHashes never trigger OSStatus -25293 or repeated approval prompts. Secrets are
/// never placed on `argv`: reads arrive via stdout pipe into `Zeroizing` memory and writes are
/// sent over stdin to `/usr/bin/security -i`.
#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
pub struct MacOsKeychain;

#[cfg(any(target_os = "macos", test))]
pub(crate) mod security_cli {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    pub(crate) const SECURITY_BIN: &str = "/usr/bin/security";
    // Apple's `/usr/bin/security -i` reads lines with a fixed 4096-byte buffer (4095 + NUL).
    pub(crate) const SECURITY_INTERACTIVE_MAX_LINE: usize = 4094;
    // Base64url chunk size keeps each `add-generic-password -w <chunk>` stdin line well under 4094 bytes.
    pub(crate) const CHUNK_ENCODED_LEN: usize = 3600;
    pub(crate) const CHUNK_STORAGE_TAG: &str = "chunked-v1";
    pub(crate) const CHUNK_ENCODING_TAG: &str = "base64url";
    #[cfg(target_os = "macos")]
    pub(crate) const K_SEC_UNLOCK_STATE_STATUS: u32 = 1;
    #[cfg(target_os = "macos")]
    pub(crate) const K_SEC_WRITE_PERM_STATUS: u32 = 4;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub(crate) struct ChunkManifest {
        pub(crate) chunks: usize,
        pub(crate) encoding: String,
        #[serde(rename = "gen")]
        pub(crate) generation: String,
        pub(crate) sha256: String,
        pub(crate) storage: String,
    }

    pub(crate) fn chunk_account(base_account: &str, generation: &str, index: usize) -> String {
        format!("{base_account}:c:{generation}:{index}")
    }

    pub(crate) fn parse_chunk_manifest(raw: &str) -> Option<ChunkManifest> {
        if !raw.starts_with('{') || !raw.contains(CHUNK_STORAGE_TAG) {
            return None;
        }
        let manifest: ChunkManifest = serde_json::from_str(raw).ok()?;
        if manifest.storage != CHUNK_STORAGE_TAG
            || manifest.encoding != CHUNK_ENCODING_TAG
            || manifest.chunks == 0
            || manifest.chunks > 256
            || manifest.generation.is_empty()
            || manifest.generation.len() > 32
            || !manifest.generation.bytes().all(|b| b.is_ascii_hexdigit())
            || manifest.sha256.len() != 64
            || !manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        Some(manifest)
    }

    pub(crate) fn split_payload_into_chunks(
        payload: &str,
        generation: &str,
    ) -> (ChunkManifest, Vec<Zeroizing<String>>) {
        let mut hasher = Sha256::new();
        hasher.update(payload.as_bytes());
        let sha256 = hex::encode(hasher.finalize());
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(payload.as_bytes()));
        let mut chunks = Vec::new();
        let bytes = encoded.as_bytes();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = (offset + CHUNK_ENCODED_LEN).min(bytes.len());
            let slice = std::str::from_utf8(&bytes[offset..end]).expect("base64url is ASCII");
            chunks.push(Zeroizing::new(slice.to_owned()));
            offset = end;
        }
        let manifest = ChunkManifest {
            chunks: chunks.len(),
            encoding: CHUNK_ENCODING_TAG.to_owned(),
            generation: generation.to_owned(),
            sha256,
            storage: CHUNK_STORAGE_TAG.to_owned(),
        };
        (manifest, chunks)
    }

    pub(crate) fn reassemble_chunks(
        manifest: &ChunkManifest,
        chunks: &[Zeroizing<String>],
    ) -> Result<Zeroizing<String>, i32> {
        if chunks.len() != manifest.chunks {
            return Err(-25293);
        }
        let total_len: usize = chunks.iter().map(|c| c.len()).sum();
        let mut joined = Zeroizing::new(String::with_capacity(total_len));
        for chunk in chunks {
            joined.push_str(chunk.as_str());
        }
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(joined.as_bytes())
                .map_err(|_| -25293)?,
        );
        let mut hasher = Sha256::new();
        hasher.update(decoded.as_slice());
        let actual_sha = hex::encode(hasher.finalize());
        if !actual_sha.eq_ignore_ascii_case(&manifest.sha256) {
            return Err(-25293);
        }
        let utf8 = String::from_utf8(decoded.to_vec()).map_err(|_| -25293)?;
        Ok(Zeroizing::new(utf8))
    }

    pub(crate) fn escape_security_arg(value: &str) -> Result<String, i32> {
        if value.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r')) {
            return Err(-50); // errSecParam
        }
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                other => out.push(other),
            }
        }
        out.push('"');
        Ok(out)
    }

    pub(crate) fn build_security_add_line(
        update: bool,
        service: &str,
        account: &str,
        password: &str,
        keychain_path: &str,
    ) -> Result<Zeroizing<String>, i32> {
        let svc = escape_security_arg(service)?;
        let acct = escape_security_arg(account)?;
        let kc = escape_security_arg(keychain_path)?;
        let flag = if update { " -U" } else { "" };

        // Prefer `-X <hex>` whenever it fits in `security -i`'s 4095-byte line buffer:
        // pure hex avoids all quoting/escaping edge cases and supports arbitrary UTF-8.
        let hex_value = Zeroizing::new(hex::encode(password.as_bytes()));
        let hex_line = Zeroizing::new(format!(
            "add-generic-password{flag} -s {svc} -a {acct} -X {} {kc}\n",
            hex_value.as_str()
        ));
        if hex_line.len() <= SECURITY_INTERACTIVE_MAX_LINE {
            return Ok(hex_line);
        }

        // Larger printable-ASCII payloads (e.g. compact vault JSON or 3600-byte base64url chunks)
        // use `-w "..."` over stdin so secrets never appear on argv and never truncate at 4095 bytes.
        if password.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            let escaped = Zeroizing::new(escape_security_arg(password)?);
            let text_line = Zeroizing::new(format!(
                "add-generic-password{flag} -s {svc} -a {acct} -w {} {kc}\n",
                escaped.as_str()
            ));
            if text_line.len() <= SECURITY_INTERACTIVE_MAX_LINE {
                return Ok(text_line);
            }
        }
        Err(-50) // errSecParam: payload exceeds `/usr/bin/security -i` stdin line buffer
    }

    /// Decode stdout from `/usr/bin/security find-generic-password -w`.
    ///
    /// Apple's `security` prints raw bytes when every byte is printable ASCII (`0x20..=0x7e`),
    /// and prints lowercase hexadecimal when any byte is `< 0x20` or `>= 0x7f` (such as
    /// multibyte UTF-8 characters).
    pub(crate) fn decode_security_password_output(raw: &[u8]) -> Result<Zeroizing<String>, i32> {
        let mut trimmed = raw;
        while let Some(&last) = trimmed.last() {
            if last == b'\n' || last == b'\r' {
                trimmed = &trimmed[..trimmed.len() - 1];
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(trimmed).map_err(|_| -25293)?;
        if !text.is_empty()
            && text.len().is_multiple_of(2)
            && text.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(decoded_bytes) = hex::decode(text)
        {
            let decoded = Zeroizing::new(decoded_bytes);
            if decoded.iter().any(|&b| !(0x20..=0x7e).contains(&b))
                && let Ok(utf8) = String::from_utf8(decoded.to_vec())
            {
                return Ok(Zeroizing::new(utf8));
            }
        }
        Ok(Zeroizing::new(text.to_owned()))
    }

    pub(crate) fn trusted_app_matches_security(blob: &[u8]) -> bool {
        let target = SECURITY_BIN.as_bytes();
        blob == target
            || blob
                .windows(target.len() + 1)
                .any(|w| &w[..target.len()] == target && w[target.len()] == 0)
            || blob.ends_with(target)
    }

    pub(crate) fn partition_plist_allows_apple_tool(desc: &str) -> bool {
        let trimmed = desc.trim();
        let xml = if trimmed.starts_with("<?xml") || trimmed.starts_with("<plist") {
            trimmed.to_owned()
        } else if !trimmed.is_empty()
            && trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            match hex::decode(trimmed).ok().and_then(|b| String::from_utf8(b).ok()) {
                Some(s) => s,
                None => return false,
            }
        } else {
            return false;
        };
        xml.contains("<string>apple-tool:</string>")
    }
}

#[cfg(target_os = "macos")]
mod macos_security {
    use super::security_cli::{
        ChunkManifest, K_SEC_UNLOCK_STATE_STATUS, K_SEC_WRITE_PERM_STATUS, SECURITY_BIN,
        build_security_add_line, chunk_account, decode_security_password_output,
        escape_security_arg, parse_chunk_manifest, partition_plist_allows_apple_tool,
        reassemble_chunks, split_payload_into_chunks, trusted_app_matches_security,
    };
    use rand::RngCore;
    use rand::rngs::OsRng;
    use std::ffi::{c_char, c_void};
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use zeroize::Zeroizing;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_AUTH_FAILED: i32 = -25293;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
    const ERR_SEC_USER_CANCELED: i32 = -128;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainCopyDefault(keychain: *mut *const c_void) -> i32;
        fn SecKeychainGetStatus(keychain: *const c_void, status: *mut u32) -> i32;
        fn SecKeychainGetPath(
            keychain: *const c_void,
            io_path_length: *mut u32,
            path_name: *mut c_char,
        ) -> i32;
        fn SecKeychainFindGenericPassword(
            keychain_or_array: *const c_void,
            service_name_length: u32,
            service_name: *const c_char,
            account_name_length: u32,
            account_name: *const c_char,
            password_length: *mut u32,
            password_data: *mut *mut c_void,
            item_ref: *mut *const c_void,
        ) -> i32;
        fn SecKeychainItemCopyAccess(
            item_ref: *const c_void,
            access: *mut *const c_void,
        ) -> i32;
        fn SecAccessCopyACLList(access: *const c_void, acl_list: *mut *const c_void) -> i32;
        fn SecACLCopyAuthorizations(acl: *const c_void) -> *const c_void;
        fn SecACLCopyContents(
            acl: *const c_void,
            application_list: *mut *const c_void,
            description: *mut *const c_void,
            prompt_selector: *mut u32,
        ) -> i32;
        fn SecTrustedApplicationCopyData(
            app_ref: *const c_void,
            data: *mut *const c_void,
        ) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
        fn CFArrayGetCount(array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(array: *const c_void, idx: isize) -> *const c_void;
        fn CFDataGetLength(data: *const c_void) -> isize;
        fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
        fn CFStringGetLength(string: *const c_void) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFStringGetCString(
            string: *const c_void,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
    }

    struct CfRef(*const c_void);

    impl CfRef {
        fn new(ptr: *const c_void) -> Self {
            Self(ptr)
        }
        fn as_ptr(&self) -> *const c_void {
            self.0
        }
    }

    impl Drop for CfRef {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_string_to_rust(cf_str: *const c_void) -> Option<String> {
        if cf_str.is_null() {
            return None;
        }
        let len = unsafe { CFStringGetLength(cf_str) };
        let max_size = unsafe { CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) };
        if max_size < 0 {
            return None;
        }
        let buf_len = (max_size as usize).saturating_add(1);
        let mut buf = vec![0u8; buf_len];
        let ok = unsafe {
            CFStringGetCString(
                cf_str,
                buf.as_mut_ptr() as *mut c_char,
                buf_len as isize,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8(buf[..nul].to_vec()).ok()
    }

    pub(crate) struct DefaultKeychainInfo {
        pub(crate) path: PathBuf,
        pub(crate) status_flags: u32,
    }

    impl DefaultKeychainInfo {
        pub(crate) fn is_unlocked(&self) -> bool {
            (self.status_flags & K_SEC_UNLOCK_STATE_STATUS) != 0
        }
        pub(crate) fn is_writable(&self) -> bool {
            (self.status_flags & K_SEC_WRITE_PERM_STATUS) != 0
        }
    }

    pub(crate) enum ItemAccess {
        Missing,
        Present { security_tool_allowed: bool },
    }

    pub(crate) fn default_keychain_info() -> Result<DefaultKeychainInfo, i32> {
        let mut kc_raw: *const c_void = std::ptr::null();
        let st = unsafe { SecKeychainCopyDefault(&mut kc_raw) };
        if st != 0 || kc_raw.is_null() {
            return Err(if st != 0 { st } else { -25307 });
        }
        let kc = CfRef::new(kc_raw);
        let mut flags: u32 = 0;
        let st_flags = unsafe { SecKeychainGetStatus(kc.as_ptr(), &mut flags) };
        if st_flags != 0 {
            return Err(st_flags);
        }
        let mut path_buf = vec![0u8; 4096];
        let mut path_len = path_buf.len() as u32;
        let st_path = unsafe {
            SecKeychainGetPath(
                kc.as_ptr(),
                &mut path_len,
                path_buf.as_mut_ptr() as *mut c_char,
            )
        };
        if st_path != 0 {
            return Err(st_path);
        }
        let used = (path_len as usize).min(path_buf.len());
        let nul = path_buf[..used].iter().position(|&b| b == 0).unwrap_or(used);
        let path_str = String::from_utf8(path_buf[..nul].to_vec()).map_err(|_| -50)?;
        Ok(DefaultKeychainInfo {
            path: PathBuf::from(path_str),
            status_flags: flags,
        })
    }

    /// Inspect Keychain item existence and ACL metadata without reading secret data or prompting.
    pub(crate) fn inspect_item_access(service: &str, account: &str) -> Result<ItemAccess, i32> {
        let mut kc_raw: *const c_void = std::ptr::null();
        let st = unsafe { SecKeychainCopyDefault(&mut kc_raw) };
        if st != 0 || kc_raw.is_null() {
            return Err(if st != 0 { st } else { -25307 });
        }
        let kc = CfRef::new(kc_raw);

        let mut item_raw: *const c_void = std::ptr::null();
        let st_find = unsafe {
            SecKeychainFindGenericPassword(
                kc.as_ptr(),
                service.len() as u32,
                service.as_ptr() as *const c_char,
                account.len() as u32,
                account.as_ptr() as *const c_char,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut item_raw,
            )
        };
        if st_find == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(ItemAccess::Missing);
        }
        if st_find != 0 || item_raw.is_null() {
            return Err(if st_find != 0 { st_find } else { ERR_SEC_AUTH_FAILED });
        }
        let item = CfRef::new(item_raw);

        let mut access_raw: *const c_void = std::ptr::null();
        if unsafe { SecKeychainItemCopyAccess(item.as_ptr(), &mut access_raw) } != 0
            || access_raw.is_null()
        {
            return Ok(ItemAccess::Present {
                security_tool_allowed: false,
            });
        }
        let access = CfRef::new(access_raw);

        let mut acls_raw: *const c_void = std::ptr::null();
        if unsafe { SecAccessCopyACLList(access.as_ptr(), &mut acls_raw) } != 0
            || acls_raw.is_null()
        {
            return Ok(ItemAccess::Present {
                security_tool_allowed: false,
            });
        }
        let acls = CfRef::new(acls_raw);

        let mut decrypt_allows_security = false;
        let mut has_partition_acl = false;
        let mut partition_allows_apple_tool = false;

        let count = unsafe { CFArrayGetCount(acls.as_ptr()) };
        for idx in 0..count {
            let acl = unsafe { CFArrayGetValueAtIndex(acls.as_ptr(), idx) };
            if acl.is_null() {
                continue;
            }
            let auths_raw = unsafe { SecACLCopyAuthorizations(acl) };
            if auths_raw.is_null() {
                continue;
            }
            let auths = CfRef::new(auths_raw);
            let auth_count = unsafe { CFArrayGetCount(auths.as_ptr()) };
            let mut is_decrypt = false;
            let mut is_partition = false;
            for j in 0..auth_count {
                let auth_cf = unsafe { CFArrayGetValueAtIndex(auths.as_ptr(), j) };
                if let Some(name) = cf_string_to_rust(auth_cf) {
                    if name == "ACLAuthorizationDecrypt" {
                        is_decrypt = true;
                    } else if name == "ACLAuthorizationPartitionID" {
                        is_partition = true;
                    }
                }
            }
            if !is_decrypt && !is_partition {
                continue;
            }
            let mut apps_raw: *const c_void = std::ptr::null();
            let mut desc_raw: *const c_void = std::ptr::null();
            let mut prompt_selector: u32 = 0;
            let st_acl = unsafe {
                SecACLCopyContents(acl, &mut apps_raw, &mut desc_raw, &mut prompt_selector)
            };
            let _apps_guard = CfRef::new(apps_raw);
            let _desc_guard = CfRef::new(desc_raw);
            if st_acl != 0 {
                continue;
            }
            if is_decrypt && prompt_selector == 0 {
                if apps_raw.is_null() {
                    decrypt_allows_security = true;
                } else {
                    let app_count = unsafe { CFArrayGetCount(apps_raw) };
                    for j in 0..app_count {
                        let ta = unsafe { CFArrayGetValueAtIndex(apps_raw, j) };
                        if ta.is_null() {
                            continue;
                        }
                        let mut data_raw: *const c_void = std::ptr::null();
                        if unsafe { SecTrustedApplicationCopyData(ta, &mut data_raw) } == 0
                            && !data_raw.is_null()
                        {
                            let data_guard = CfRef::new(data_raw);
                            let len = unsafe { CFDataGetLength(data_guard.as_ptr()) };
                            let ptr = unsafe { CFDataGetBytePtr(data_guard.as_ptr()) };
                            if len > 0 && !ptr.is_null() {
                                let slice =
                                    unsafe { std::slice::from_raw_parts(ptr, len as usize) };
                                if trusted_app_matches_security(slice) {
                                    decrypt_allows_security = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if is_partition {
                has_partition_acl = true;
                if let Some(desc_str) = cf_string_to_rust(desc_raw)
                    && partition_plist_allows_apple_tool(&desc_str)
                {
                    partition_allows_apple_tool = true;
                }
            }
        }

        Ok(ItemAccess::Present {
            security_tool_allowed: decrypt_allows_security
                && (!has_partition_acl || partition_allows_apple_tool),
        })
    }

    fn security_command() -> Command {
        let mut cmd = Command::new(SECURITY_BIN);
        cmd.env_clear();
        for key in ["HOME", "USER", "LOGNAME", "TMPDIR", "CFFIXED_USER_HOME"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        cmd
    }

    fn map_security_exit_code(code: Option<i32>) -> i32 {
        match code {
            Some(44) => ERR_SEC_ITEM_NOT_FOUND,
            Some(36) => ERR_SEC_AUTH_FAILED,
            Some(50) => ERR_SEC_INTERACTION_NOT_ALLOWED,
            Some(128) => ERR_SEC_USER_CANCELED,
            _ => ERR_SEC_AUTH_FAILED,
        }
    }

    pub(crate) fn security_read_raw(
        service: &str,
        account: &str,
        keychain_path: &std::path::Path,
    ) -> Result<Zeroizing<String>, i32> {
        let output = security_command()
            .args([
                "find-generic-password",
                "-s",
                service,
                "-a",
                account,
                "-w",
            ])
            .arg(keychain_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| ERR_SEC_AUTH_FAILED)?;
        let stdout = Zeroizing::new(output.stdout);
        if !output.status.success() {
            return Err(map_security_exit_code(output.status.code()));
        }
        decode_security_password_output(&stdout)
    }

    fn security_read_chunks(
        service: &str,
        base_account: &str,
        manifest: &ChunkManifest,
        keychain_path: &std::path::Path,
        interactive: bool,
    ) -> Result<Zeroizing<String>, i32> {
        let svc = escape_security_arg(service)?;
        let kc_str = keychain_path.to_str().ok_or(-50)?;
        let kc = escape_security_arg(kc_str)?;
        let mut script = String::new();
        for idx in 0..manifest.chunks {
            let acct_name = chunk_account(base_account, &manifest.generation, idx);
            if !interactive {
                match inspect_item_access(service, &acct_name)? {
                    ItemAccess::Present {
                        security_tool_allowed: true,
                    } => {}
                    ItemAccess::Missing => return Err(ERR_SEC_ITEM_NOT_FOUND),
                    ItemAccess::Present {
                        security_tool_allowed: false,
                    } => return Err(ERR_SEC_AUTH_FAILED),
                }
            }
            let acct = escape_security_arg(&acct_name)?;
            script.push_str(&format!(
                "find-generic-password -s {svc} -a {acct} -w {kc}\n"
            ));
        }
        let mut child = security_command()
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| ERR_SEC_AUTH_FAILED)?;
        if let Some(mut stdin) = child.stdin.take()
            && stdin.write_all(script.as_bytes()).is_err()
        {
            let _ = child.wait();
            return Err(ERR_SEC_AUTH_FAILED);
        }
        let output = child.wait_with_output().map_err(|_| ERR_SEC_AUTH_FAILED)?;
        let stdout = Zeroizing::new(output.stdout);
        let stderr = Zeroizing::new(output.stderr);
        if !output.status.success() || !stderr.is_empty() {
            return Err(map_security_exit_code(output.status.code()));
        }
        let mut chunks = Vec::with_capacity(manifest.chunks);
        for line in stdout.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            chunks.push(decode_security_password_output(line)?);
        }
        reassemble_chunks(manifest, &chunks)
    }

    pub(crate) fn security_read(
        service: &str,
        account: &str,
        keychain_path: &std::path::Path,
        interactive: bool,
    ) -> Result<Zeroizing<String>, i32> {
        let raw = security_read_raw(service, account, keychain_path)?;
        if let Some(manifest) = parse_chunk_manifest(raw.as_str()) {
            return security_read_chunks(service, account, &manifest, keychain_path, interactive);
        }
        Ok(raw)
    }

    pub(crate) fn security_delete(
        service: &str,
        account: &str,
        keychain_path: &std::path::Path,
    ) -> Result<(), i32> {
        let status = security_command()
            .args(["delete-generic-password", "-s", service, "-a", account])
            .arg(keychain_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| ERR_SEC_AUTH_FAILED)?;
        if status.success() || status.code() == Some(44) {
            return Ok(());
        }
        Err(map_security_exit_code(status.code()))
    }

    fn run_security_batch(script: &Zeroizing<String>) -> Result<(), i32> {
        let mut child = security_command()
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| ERR_SEC_AUTH_FAILED)?;
        if let Some(mut stdin) = child.stdin.take()
            && stdin.write_all(script.as_bytes()).is_err()
        {
            let _ = child.wait();
            return Err(ERR_SEC_AUTH_FAILED);
        }
        let output = child.wait_with_output().map_err(|_| ERR_SEC_AUTH_FAILED)?;
        let stderr = Zeroizing::new(output.stderr);
        if !output.status.success() || !stderr.is_empty() {
            return Err(map_security_exit_code(output.status.code()));
        }
        Ok(())
    }

    fn cleanup_old_chunks(
        service: &str,
        base_account: &str,
        old_manifest: &ChunkManifest,
        keychain_path: &std::path::Path,
    ) {
        let Ok(svc) = escape_security_arg(service) else {
            return;
        };
        let Some(kc_str) = keychain_path.to_str() else {
            return;
        };
        let Ok(kc) = escape_security_arg(kc_str) else {
            return;
        };
        let mut script = Zeroizing::new(String::new());
        for idx in 0..old_manifest.chunks {
            let acct_name = chunk_account(base_account, &old_manifest.generation, idx);
            if let Ok(acct) = escape_security_arg(&acct_name) {
                script.push_str(&format!(
                    "delete-generic-password -s {svc} -a {acct} {kc}\n"
                ));
            }
        }
        let _ = run_security_batch(&script);
    }

    pub(crate) fn security_write(
        service: &str,
        account: &str,
        password: &str,
        keychain_path: &std::path::Path,
        replace_legacy: bool,
    ) -> Result<(), i32> {
        let kc_str = keychain_path.to_str().ok_or(-50)?;
        // Check if current manifest is chunked so stale chunks can be cleaned up after commit.
        let previous_manifest = if !replace_legacy {
            security_read_raw(service, account, keychain_path)
                .ok()
                .and_then(|raw| parse_chunk_manifest(raw.as_str()))
        } else {
            None
        };

        // Fast path: small payloads fit in one single `vault:v1` item via stdin.
        if let Ok(add_line) =
            build_security_add_line(!replace_legacy, service, account, password, kc_str)
        {
            if replace_legacy {
                security_delete(service, account, keychain_path)?;
            }
            run_security_batch(&add_line)?;
            if let Some(old) = previous_manifest {
                cleanup_old_chunks(service, account, &old, keychain_path);
            }
            return Ok(());
        }

        // Large payloads (> ~3.9KB, e.g. multi-connector vaults): store as base64url chunks
        // under a fresh generation ID, then atomically flip the manifest item, then delete old chunks.
        let mut gen_bytes = [0u8; 6];
        OsRng.fill_bytes(&mut gen_bytes);
        let generation = hex::encode(gen_bytes);
        let (manifest, chunks) = split_payload_into_chunks(password, &generation);

        let mut chunk_script = Zeroizing::new(String::new());
        for (idx, chunk) in chunks.iter().enumerate() {
            let acct_name = chunk_account(account, &generation, idx);
            let line = build_security_add_line(true, service, &acct_name, chunk.as_str(), kc_str)?;
            chunk_script.push_str(line.as_str());
        }
        run_security_batch(&chunk_script)?;

        let manifest_json = serde_json::to_string(&manifest).map_err(|_| -50)?;
        let manifest_line = build_security_add_line(
            !replace_legacy,
            service,
            account,
            &manifest_json,
            kc_str,
        )?;
        if replace_legacy {
            security_delete(service, account, keychain_path)?;
        }
        if let Err(err) = run_security_batch(&manifest_line) {
            cleanup_old_chunks(service, account, &manifest, keychain_path);
            return Err(err);
        }
        if let Some(old) = previous_manifest {
            cleanup_old_chunks(service, account, &old, keychain_path);
        }
        Ok(())
    }
}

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

    /// Migrate a legacy (cdhash-partitioned) item to `/usr/bin/security` (`apple-tool:`) ownership.
    ///
    /// Restores the in-memory secret via `set_generic_password` if replacement ever fails.
    fn migrate_legacy_item(
        service: &str,
        account: &str,
        secret: &str,
        keychain_path: &Path,
    ) {
        let mut hasher = Sha256::new();
        hasher.update(service.as_bytes());
        hasher.update(b"\0");
        hasher.update(account.as_bytes());
        let digest = hex::encode(hasher.finalize());
        let Ok(_guard) = acquire_lock_file(&format!("keychain-migrate-{}.lock", &digest[..24]))
        else {
            return;
        };
        if matches!(
            macos_security::inspect_item_access(service, account),
            Ok(macos_security::ItemAccess::Present {
                security_tool_allowed: true
            })
        ) {
            return;
        }
        if macos_security::security_write(service, account, secret, keychain_path, true).is_err() {
            // Preserve the existing secret if `/usr/bin/security` replacement fails (e.g. >4KB).
            let _ = security_framework::passwords::set_generic_password(
                service,
                account,
                secret.as_bytes(),
            );
        }
    }

    fn read_legacy_non_interactive(
        service: &str,
        account: &str,
    ) -> Result<Zeroizing<String>, i32> {
        let raw_bytes = if crate::local_keychain::configured(service, account) {
            let _lock = Self::disable_user_interaction().map_err(|e| e.os_status.unwrap_or(-25293))?;
            crate::local_keychain::read()?
        } else {
            let _lock = Self::disable_user_interaction().map_err(|e| e.os_status.unwrap_or(-25293))?;
            security_framework::passwords::get_generic_password(service, account)
                .map_err(|e| e.code())?
        };
        let raw = Zeroizing::new(raw_bytes);
        String::from_utf8(raw.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| -25293)
    }
}

#[cfg(target_os = "macos")]
impl KeychainBackend for MacOsKeychain {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
        let info = macos_security::default_keychain_info()
            .map_err(CredentialStoreError::from_macos_status)?;
        let interactive = SecKeychain::user_interaction_allowed()
            .map_err(|err| CredentialStoreError::from_macos_status(err.code()))?;
        if !interactive && !info.is_unlocked() {
            return Err(CredentialStoreError::from_macos_status(-25308));
        }
        match macos_security::inspect_item_access(service, account)
            .map_err(CredentialStoreError::from_macos_status)?
        {
            macos_security::ItemAccess::Missing => Ok(None),
            macos_security::ItemAccess::Present {
                security_tool_allowed: true,
            } => match macos_security::security_read(service, account, &info.path, interactive) {
                Ok(secret) => Ok(Some(secret)),
                Err(-25300) => Ok(None),
                Err(code) => Err(CredentialStoreError::from_macos_status(code)),
            },
            macos_security::ItemAccess::Present {
                security_tool_allowed: false,
            } => {
                // Legacy cdhash-partitioned item: try non-interactive read via current binary
                // or configured local helper first; migrate to `/usr/bin/security` if readable.
                if let Ok(secret) = Self::read_legacy_non_interactive(service, account) {
                    if info.is_writable() {
                        Self::migrate_legacy_item(service, account, secret.as_str(), &info.path);
                    }
                    return Ok(Some(secret));
                }
                if !interactive {
                    return Err(CredentialStoreError::from_macos_status(-25293));
                }
                // Interactive authorization path (e.g. `authorize-keychain`): prompt once for
                // Apple-signed `/usr/bin/security`, then re-stamp ownership to `apple-tool:` so
                // future binary upgrades never prompt again.
                match macos_security::security_read(service, account, &info.path, true) {
                    Ok(secret) => {
                        if info.is_writable() {
                            Self::migrate_legacy_item(
                                service,
                                account,
                                secret.as_str(),
                                &info.path,
                            );
                        }
                        Ok(Some(secret))
                    }
                    Err(-25300) => Ok(None),
                    Err(code) => Err(CredentialStoreError::from_macos_status(code)),
                }
            }
        }
    }

    fn set_password(
        &self,
        service: &str,
        account: &str,
        password: &str,
    ) -> Result<(), CredentialStoreError> {
        let info = macos_security::default_keychain_info()
            .map_err(CredentialStoreError::from_macos_status)?;
        let interactive = SecKeychain::user_interaction_allowed()
            .map_err(|err| CredentialStoreError::from_macos_status(err.code()))?;
        if !interactive && !info.is_unlocked() {
            return Err(CredentialStoreError::from_macos_status(-25308));
        }
        let replace_legacy = matches!(
            macos_security::inspect_item_access(service, account)
                .map_err(CredentialStoreError::from_macos_status)?,
            macos_security::ItemAccess::Present {
                security_tool_allowed: false
            }
        );
        macos_security::security_write(service, account, password, &info.path, replace_legacy)
            .map_err(CredentialStoreError::from_macos_status)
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

    fn load_vault(&self) -> Result<VaultPayload, BrokerError> {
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

    /// Check whether the OS credential store is readable (used by `status`/`doctor`).
    pub fn check_available(&self) -> Result<(), BrokerError> {
        self.load_vault()?;
        Ok(())
    }

    /// Read a database key without creating a Keychain entry.
    pub fn load(&self, name: &str) -> Result<Option<SecretBytes>, BrokerError> {
        if let Some(vault) = self.cached_vault.lock().unwrap().as_ref()
            && let Some(encoded) = vault.database_keys.get(name)
        {
            let raw = Self::decode_bytes(encoded, "database key")?;
            return Ok((raw.len() >= 16).then_some(raw));
        }
        let vault = self.load_vault()?;
        let Some(encoded) = vault.database_keys.get(name) else {
            return Ok(None);
        };
        let raw = Self::decode_bytes(encoded, "database key")?;
        Ok((raw.len() >= 16).then_some(raw))
    }

    /// Load an existing database key or create a fresh 32-byte key.
    pub fn load_or_create(&self, name: &str) -> Result<SecretBytes, BrokerError> {
        if let Some(vault) = self.cached_vault.lock().unwrap().as_ref()
            && let Some(encoded) = vault.database_keys.get(name)
        {
            let raw = Self::decode_bytes(encoded, "database key")?;
            if raw.len() < 16 {
                return Err(BrokerError::Storage(
                    "Keychain vault contains an invalid database key".into(),
                ));
            }
            return Ok(raw);
        }
        let _guard = self.vault_lock()?;
        let vault = self.load_vault()?;
        if let Some(encoded) = vault.database_keys.get(name) {
            let raw = Self::decode_bytes(encoded, "database key")?;
            if raw.len() < 16 {
                return Err(BrokerError::Storage(
                    "Keychain vault contains an invalid database key".into(),
                ));
            }
            return Ok(raw);
        }

        let mut buf = vec![0u8; 32];
        OsRng.fill_bytes(&mut buf);
        let raw = SecretBytes::new(buf);
        let mut updated = vault;
        updated
            .database_keys
            .insert(name.to_string(), Self::encode_bytes(raw.expose()));
        self.persist_vault(updated)?;
        Ok(raw)
    }

    pub fn get_secret(&self, name: &str) -> Result<Option<SecretBytes>, BrokerError> {
        if let Some(vault) = self.cached_vault.lock().unwrap().as_ref()
            && let Some(encoded) = vault.secrets.get(name)
        {
            return Self::decode_bytes(encoded, "connector secret").map(Some);
        }
        // A different process may have added this connector since our last read.
        self.load_vault()?
            .secrets
            .get(name)
            .map(|encoded| Self::decode_bytes(encoded, "connector secret"))
            .transpose()
    }

    pub fn set_secret(&self, name: &str, value: &[u8]) -> Result<(), BrokerError> {
        if value.is_empty() {
            return Err(BrokerError::Storage(
                "connector secret must be nonempty bytes".into(),
            ));
        }
        let _guard = self.vault_lock()?;
        let mut updated = self.load_vault()?;
        updated
            .secrets
            .insert(name.to_string(), Self::encode_bytes(value));
        self.persist_vault(updated)
    }

    pub fn delete_secret(&self, name: &str) -> Result<(), BrokerError> {
        let _guard = self.vault_lock()?;
        let mut updated = self.load_vault()?;
        if updated.secrets.remove(name).is_some() {
            self.persist_vault(updated)?;
        }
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
    fn keyring_vault_roundtrip() {
        let backend = Arc::new(MemoryKeychain::new());
        let provider = KeyringProvider::with_backend(DEFAULT_SERVICE, backend.clone());
        let db = "/tmp/db.sqlite3";
        assert!(provider.load(db).unwrap().is_none());
        assert!(backend.snapshot().is_empty());
        let key = provider.load_or_create(db).unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(provider.load(db).unwrap().unwrap().expose(), key.expose());
        let snap = backend.snapshot();
        assert_eq!(snap.len(), 1);
        let vault_json = snap.get(&(DEFAULT_SERVICE.into(), VAULT_ACCOUNT.into())).unwrap();
        assert!(vault_json.contains("\"version\":1"));
        assert!(vault_json.contains("\"database_keys\""));

        let other = KeyringProvider::with_backend(DEFAULT_SERVICE, backend);
        other.set_secret("local-agent:v1:abc", b"tok-123").unwrap();
        let got = provider.get_secret("local-agent:v1:abc").unwrap().unwrap();
        assert_eq!(got.expose(), b"tok-123");
        provider.delete_secret("local-agent:v1:abc").unwrap();
        assert!(provider.get_secret("local-agent:v1:abc").unwrap().is_none());
    }

    #[test]
    fn keyring_provider_caches_database_key_in_memory() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingKeychain {
            inner: MemoryKeychain,
            reads: AtomicUsize,
        }

        impl KeychainBackend for CountingKeychain {
            fn get_password(
                &self,
                service: &str,
                account: &str,
            ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.inner.get_password(service, account)
            }

            fn set_password(
                &self,
                service: &str,
                account: &str,
                password: &str,
            ) -> Result<(), CredentialStoreError> {
                self.inner.set_password(service, account, password)
            }
        }

        let backend = Arc::new(CountingKeychain {
            inner: MemoryKeychain::new(),
            reads: AtomicUsize::new(0),
        });
        let provider = KeyringProvider::with_backend(DEFAULT_SERVICE, backend.clone());
        let db = "/tmp/cached-db.sqlite3";
        let key = provider.load_or_create(db).unwrap();
        assert_eq!(backend.reads.load(Ordering::SeqCst), 1);

        // Subsequent load and load_or_create hit in-memory cache without re-reading Keychain.
        assert_eq!(provider.load(db).unwrap().unwrap().expose(), key.expose());
        assert_eq!(provider.load_or_create(db).unwrap().expose(), key.expose());
        assert_eq!(backend.reads.load(Ordering::SeqCst), 1);

        // check_available always performs a live backend read.
        provider.check_available().unwrap();
        assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn security_cli_add_line_uses_stdin_hex_or_escaped_ascii_and_rejects_control_chars() {
        use super::security_cli::{
            SECURITY_INTERACTIVE_MAX_LINE, build_security_add_line,
            decode_security_password_output, partition_plist_allows_apple_tool,
            trusted_app_matches_security,
        };

        let small = r#"{"database_keys":{"/tmp/db":"abc=="},"secrets":{},"version":1}"#;
        let line = build_security_add_line(
            true,
            DEFAULT_SERVICE,
            VAULT_ACCOUNT,
            small,
            "/Users/Jane Doe/Library/Keychains/login.keychain-db",
        )
        .unwrap();
        assert!(line.starts_with("add-generic-password -U -s \"agent-autofill\" -a \"vault:v1\" -X "));
        assert!(line.contains("\"/Users/Jane Doe/Library/Keychains/login.keychain-db\"\n"));
        assert!(line.len() <= SECURITY_INTERACTIVE_MAX_LINE);

        // Larger ASCII JSON (between 2KB and 3.8KB) falls back to `-w "..."` within 4094 bytes.
        let large = format!(
            r#"{{"database_keys":{{"/tmp/db":"{}"}},"secrets":{{}},"version":1}}"#,
            "A".repeat(2800)
        );
        let large_line = build_security_add_line(
            false,
            DEFAULT_SERVICE,
            VAULT_ACCOUNT,
            &large,
            "/tmp/login.keychain-db",
        )
        .unwrap();
        assert!(large_line.starts_with("add-generic-password -s \"agent-autofill\" -a \"vault:v1\" -w \""));
        assert!(large_line.len() <= SECURITY_INTERACTIVE_MAX_LINE);

        // Oversized payload (> 4094 bytes) fails fast instead of truncating.
        let oversized = "B".repeat(4200);
        assert!(
            build_security_add_line(true, DEFAULT_SERVICE, VAULT_ACCOUNT, &oversized, "/tmp/kc")
                .is_err()
        );

        // Newline / NUL injection in metadata arguments is rejected.
        assert!(
            build_security_add_line(true, "bad\nsvc", VAULT_ACCOUNT, small, "/tmp/kc").is_err()
        );

        // Output decoder handles raw ASCII JSON, non-ASCII hex output, and literal hex strings.
        assert_eq!(
            decode_security_password_output(format!("{small}\n").as_bytes())
                .unwrap()
                .as_str(),
            small
        );
        let utf8_json = r#"{"database_keys":{"/tmp/café":"abc=="},"secrets":{},"version":1}"#;
        let hex_encoded = format!("{}\n", hex::encode(utf8_json.as_bytes()));
        assert_eq!(
            decode_security_password_output(hex_encoded.as_bytes())
                .unwrap()
                .as_str(),
            utf8_json
        );
        assert_eq!(
            decode_security_password_output(b"deadbeef\n").unwrap().as_str(),
            "deadbeef"
        );

        // ACL helpers distinguish `/usr/bin/security` + `apple-tool:` from cdhash-only items.
        assert!(trusted_app_matches_security(b"/usr/bin/security\0extra"));
        assert!(!trusted_app_matches_security(b"/usr/local/bin/other\0"));

        let apple_plist = "<?xml version=\"1.0\"?><plist><dict><key>Partitions</key><array><string>apple-tool:</string></array></dict></plist>";
        let cdhash_plist = "<?xml version=\"1.0\"?><plist><dict><key>Partitions</key><array><string>cdhash:0ff7f891b74e4f9e87da98d2bf8ce907f994892c</string></array></dict></plist>";
        assert!(partition_plist_allows_apple_tool(&hex::encode(apple_plist.as_bytes())));
        assert!(partition_plist_allows_apple_tool(apple_plist));
        assert!(!partition_plist_allows_apple_tool(&hex::encode(cdhash_plist.as_bytes())));
        assert!(!partition_plist_allows_apple_tool("not-valid"));

        // Large payload chunking (e.g. 15KB vault) splits cleanly under 4094 bytes and checks SHA-256.
        let huge = format!(
            r#"{{"database_keys":{{"/tmp/café":"{}"}},"secrets":{{}},"version":1}}"#,
            "X".repeat(15_000)
        );
        let (manifest, chunks) = super::security_cli::split_payload_into_chunks(&huge, "0123456789ab");
        assert!(manifest.chunks >= 5);
        for (idx, chunk) in chunks.iter().enumerate() {
            let acct = super::security_cli::chunk_account(VAULT_ACCOUNT, &manifest.generation, idx);
            let line = build_security_add_line(
                true,
                DEFAULT_SERVICE,
                &acct,
                chunk.as_str(),
                "/Users/Jane Doe/Library/Keychains/login.keychain-db",
            )
            .unwrap();
            assert!(line.len() <= SECURITY_INTERACTIVE_MAX_LINE);
        }
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let parsed = super::security_cli::parse_chunk_manifest(&manifest_json).unwrap();
        assert_eq!(parsed, manifest);
        let restored = super::security_cli::reassemble_chunks(&parsed, &chunks).unwrap();
        assert_eq!(restored.as_str(), huge);

        // Tampered chunk fails SHA-256 integrity check.
        let mut tampered = chunks.clone();
        tampered[0] = Zeroizing::new("AAAA".to_owned());
        assert!(super::security_cli::reassemble_chunks(&parsed, &tampered).is_err());
    }
}
