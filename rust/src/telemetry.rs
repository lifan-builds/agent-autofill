// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use crate::error::BrokerError;
use crate::keychain::{acquire_lock_file, ensure_private_dir, home_dir};
use crate::mcp::PACKAGE_VERSION;
use crate::scope::now_iso;
use serde_json::json;
use std::cell::Cell;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Instant;

const LIMIT: u64 = 5 * 1024 * 1024;

thread_local! {
    static CHANNEL: Cell<Option<&'static str>> = const { Cell::new(None) };
    static RETRIES: Cell<u32> = const { Cell::new(0) };
}

pub fn otp_attempt(channel: &'static str) {
    CHANNEL.set(Some(channel));
}

pub fn otp_retry() {
    RETRIES.set(RETRIES.get() + 1);
}

fn append(mut data: Vec<u8>) -> io::Result<()> {
    data.push(b'\n');
    let path = match std::env::var_os("AGENT_AUTOFILL_METRICS_PATH").filter(|p| !p.is_empty()) {
        Some(custom) => {
            let path = PathBuf::from(custom);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            path
        }
        None => ensure_private_dir(&home_dir().join(".local/state/agent-autofill"))
            .map_err(io::Error::other)?
            .join("metrics.jsonl"),
    };
    let _guard = acquire_lock_file("metrics.lock").map_err(io::Error::other)?;
    let open = || -> io::Result<File> {
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600)
            .open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != unsafe { libc::getuid() } {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if meta.mode() & 0o777 != 0o600 {
            file.set_permissions(Permissions::from_mode(0o600))?;
        }
        Ok(file)
    };
    let mut file = open()?;
    if file.metadata()?.len() + data.len() as u64 > LIMIT {
        drop(file);
        let mut rotated = path.as_os_str().to_owned();
        rotated.push(".1");
        fs::rename(&path, rotated)?;
        file = open()?;
    }
    file.write_all(&data)
}

pub fn measure<T>(
    op: &'static str,
    handle: bool,
    persona: bool,
    run: impl FnOnce() -> Result<T, BrokerError>,
) -> Result<T, BrokerError> {
    let start = Instant::now();
    CHANNEL.set(match op {
        "request_auth_code" | "request_auth_code_for_recipient" => Some("email"),
        "request_messages_auth_code" => Some("messages"),
        "request_totp_code" => Some("totp"),
        _ => None,
    });
    RETRIES.set(0);
    let result = run();
    let error_code = result.as_ref().err().map(|error| match error {
        BrokerError::AuthCode { reason, .. }
            if matches!(
                reason.as_str(),
                "otp_not_found"
                    | "otp_stale"
                    | "otp_timestamp_unavailable"
                    | "otp_delivery_uncertain"
                    | "otp_service_mismatch"
                    | "otp_ambiguous"
                    | "otp_consumed"
            ) =>
        {
            reason.as_str()
        }
        _ => error.error_type(),
    });
    let event = json!({
        "ts": now_iso(), "version": PACKAGE_VERSION, "op": op,
        "latency_ms": start.elapsed().as_millis(),
        "outcome": if result.is_ok() {"ok"} else {"error"},
        "error_code": error_code,
        "otp_channel": CHANNEL.take(), "otp_retries": RETRIES.take(),
        "handle_mode": handle, "persona_used": persona,
    });
    let _ = append(event.to_string().into_bytes());
    result
}
