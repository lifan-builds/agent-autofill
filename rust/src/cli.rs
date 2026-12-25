// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Zero-bloat CLI for `agent-autofill-rs` (`serve`, `status`, `doctor`, `peer-check`).

use chrono::{Duration, Utc};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;

use crate::broker::Broker;
use crate::error::BrokerError;
use crate::fill_server::{REQUEST_TIMEOUT_SECONDS, pair_browser, serve as serve_fill_server};
use crate::keychain::{KeyringProvider, home_dir};
use crate::local::{database_key_name, default_database_path};
use crate::mcp::{ATTRIBUTION, PACKAGE_VERSION, Profile, ServerTarget, serve_io};
use crate::messages_adapter::{
    ax_app_next_action, ax_fmu_next_action, ax_permission_next_action, parse_menubar_status,
};
use crate::peer_auth::{default_fmu_socket_path, query_fmu_socket, verify_fmu_socket};
use crate::scope::parse_iso_datetime;
use crate::storage::Store;

const PERMISSION_STATES: &[&str] = &[
    "not_needed",
    "ready",
    "needs_action",
    "requested_pending",
    "denied",
    "restart_required",
    "host_mismatch",
    "unknown",
    "blocked_os_auth",
    "unsupported",
];

const DIAGNOSTIC_KEYCHAIN_COMMAND: &str =
    "security show-keychain-info ~/Library/Keychains/login.keychain-db";
const TOUCH_ID_NOTE: &str = "Unsigned CLI binaries do not support Touch ID vault unlock; optional step-up Touch ID with Data Protection Keychain belongs to a future signed native helper.";

fn print_version() {
    println!(
        "agent-autofill-rs {PACKAGE_VERSION}\n{ATTRIBUTION}\nLicense: AGPL-3.0-only with Section 7 attribution terms (ATTRIBUTION.md)"
    );
}

fn print_help() {
    println!(
        "usage: agent-autofill-rs [--db PATH] [--version] [--help] <command> [options]

Local-first personal information broker (native Rust binary).
Values stay encrypted locally with zeroize-on-drop memory protection.

commands:
  daemon ensure|health                            start or inspect the shared local broker
  serve [--service NAME] [--key-name NAME] [--profile core|full]  run the stdio MCP server
  check-keychain                                   check macOS vault access without prompts
  authorize-keychain                               request access once and verify in a fresh process
  fill-server [--host HOST] [--port PORT]           run the loopback HTTP bridge for the MV3 browser extension
  pair-browser --agent-id ID --extension-id ID      pair a browser extension session to an active agent
  status [--task TASK] [--json] [--strict]          show value-free vault readiness summary
  doctor [--task TASK] [--json] [--strict]          diagnose vault, Keychain, grants, and fmu-ax peer auth
  peer-check [--socket PATH]                        verify fmu-ax Unix socket peer UID/PID via LOCAL_PEERPID
  report-issue --category CAT --title T --description D [options]  draft or submit a redacted GitHub issue"
    );
}

fn probe_chrome_default_profile() -> (usize, &'static str) {
    let default_dir = if cfg!(target_os = "macos") {
        home_dir().join("Library/Application Support/Google/Chrome/Default")
    } else {
        home_dir().join(".config/google-chrome/Default")
    };
    if default_dir.is_dir() {
        (1, "available")
    } else {
        (0, "not-found")
    }
}

fn is_messages_app_running() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    std::process::Command::new("pgrep")
        .args(["-x", "Messages"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn classify_keychain_permission_state(
    code: Option<&str>,
    os_status: Option<i32>,
) -> (&'static str, bool) {
    match (code, os_status) {
        (Some("keychain_auth_failed"), _) | (_, Some(-25293)) => ("blocked_os_auth", false),
        (Some("keychain_request_cancelled"), _) | (_, Some(-128)) => ("denied", true),
        (Some("keychain_interaction_unavailable"), _) | (_, Some(-25308)) => ("needs_action", true),
        (Some("keychain_not_found"), _) | (_, Some(-25307 | -25294)) => ("unknown", false),
        _ => ("unknown", false),
    }
}

fn explicitly_excluded_permissions_json() -> Value {
    json!({
        "full_disk_access": {
            "state": "not_needed",
            "policy": "advanced_only",
            "note": "Not requested by default. Messages 2FA defaults to zero-FDA Messages.app + faster-mac-use Accessibility."
        },
        "apple_mail": {
            "state": "unsupported",
            "policy": "excluded",
            "note": "Mail supports Gmail OAuth, IMAP, and Thunderbird. Apple Mail is not requested."
        },
        "contacts": {
            "state": "unsupported",
            "policy": "excluded",
            "note": "macOS Contacts (CNContactStore) is not used and never requested."
        },
        "touch_id_default_unlock": {
            "state": "unsupported",
            "policy": "phase_2_native_only",
            "note": TOUCH_ID_NOTE
        }
    })
}

/// Side-effect-free Messages AX readiness probe.
///
/// Sends ONLY `{"statusBar":true}\n` over the peer-verified `fmu-ax` socket
/// (never `snapshot`, never cold-starting `fmu`, never reading `chat.db`) and
/// checks `Messages.app` process presence.
fn probe_messages_ax_status(
    sock: &std::path::Path,
    messages_app_running: bool,
) -> (Value, Value) {
    let fmu_query = query_fmu_socket(sock, b"{\"statusBar\":true}\n");
    match fmu_query {
        Err(err) => {
            let fmu_peer = json!({
                "status": "unavailable",
                "socket_path": sock.to_string_lossy(),
                "detail": err.to_string(),
            });
            let messages_probe = json!({
                "state": "needs_action",
                "messages_status": "unavailable",
                "backend": "ax",
                "socket_path": sock.to_string_lossy(),
                "fmu_socket_present": false,
                "ax_trusted": Value::Null,
                "fmu_stopped": false,
                "messages_app_running": messages_app_running,
                "fda_required": false,
                "summary": "faster-mac-use AX helper is not running (zero Full Disk Access required)",
                "next_action": ax_fmu_next_action(),
            });
            (fmu_peer, messages_probe)
        }
        Ok((resp, creds)) => {
            let fmu_peer = json!({
                "status": "ready",
                "socket_path": creds.socket_path,
                "peer_uid": creds.peer_uid,
                "peer_pid": creds.peer_pid,
                "peer_executable": creds.peer_executable,
                "same_user": creds.same_user,
            });
            let (valid, ax_trusted, stopped_opt) = parse_menubar_status(&resp);
            let stopped = stopped_opt == Some(true);
            let (state, messages_status, summary, next_action) = if !valid || ax_trusted.is_none() {
                (
                    "unknown",
                    "unavailable",
                    "faster-mac-use AX helper did not report a valid axTrusted status",
                    "Restart faster-mac-use (fmu-ax) and rerun doctor",
                )
            } else if stopped {
                (
                    "needs_action",
                    "paused",
                    "faster-mac-use is currently paused by the user",
                    "Click Resume in the faster-mac-use menu bar item, then recheck",
                )
            } else if ax_trusted == Some(false) {
                (
                    "denied",
                    "accessibility-denied",
                    "macOS Accessibility permission is not yet granted for faster-mac-use",
                    ax_permission_next_action(),
                )
            } else if !messages_app_running {
                (
                    "needs_action",
                    "app-not-running",
                    "Accessibility is ready, but Messages.app is not running",
                    ax_app_next_action(),
                )
            } else {
                (
                    "ready",
                    "available",
                    "Messages.app and zero-FDA faster-mac-use Accessibility are ready",
                    "",
                )
            };
            let messages_probe = json!({
                "state": state,
                "messages_status": messages_status,
                "backend": "ax",
                "socket_path": sock.to_string_lossy(),
                "fmu_socket_present": true,
                "ax_trusted": ax_trusted,
                "fmu_stopped": stopped,
                "messages_app_running": messages_app_running,
                "fda_required": false,
                "summary": summary,
                "next_action": next_action,
            });
            (fmu_peer, messages_probe)
        }
    }
}

fn probe_fmu_and_messages() -> (Value, Value) {
    let sock = default_fmu_socket_path();
    if !cfg!(target_os = "macos") {
        let fmu_peer = json!({
            "status": "unavailable",
            "socket_path": sock.to_string_lossy(),
            "detail": "macOS only",
        });
        let messages_probe = json!({
            "state": "unsupported",
            "messages_status": "unsupported",
            "backend": "ax",
            "socket_path": sock.to_string_lossy(),
            "fmu_socket_present": false,
            "ax_trusted": Value::Null,
            "fmu_stopped": false,
            "messages_app_running": false,
            "fda_required": false,
            "summary": "Mac Messages 2FA requires macOS",
            "next_action": "",
        });
        return (fmu_peer, messages_probe);
    }
    probe_messages_ax_status(&sock, is_messages_app_running())
}

fn grant_attention(grants: &[Value]) -> Value {
    let now = Utc::now();
    let mut revoked = 0usize;
    let mut expired = 0usize;
    let mut expiring = 0usize;
    let mut invalid_expiry = 0usize;
    for g in grants {
        if g.get("revoked").and_then(Value::as_bool) == Some(true) {
            revoked += 1;
            continue;
        }
        let Some(exp) = g
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(parse_iso_datetime)
        else {
            invalid_expiry += 1;
            continue;
        };
        if exp <= now {
            expired += 1;
        } else if exp - now <= Duration::hours(24) {
            expiring += 1;
        }
    }
    json!({
        "revoked": revoked,
        "expired": expired,
        "expiring_24h": expiring,
        "invalid_expiry": invalid_expiry,
    })
}

pub fn build_status_snapshot(
    db: Option<&str>,
    task: &str,
    keyring: Option<Arc<KeyringProvider>>,
) -> Result<Value, BrokerError> {
    if !matches!(task, "profile" | "login" | "email" | "messages") {
        return Err(BrokerError::Invalid("unknown readiness task".into()));
    }
    #[cfg(target_os = "macos")]
    let keyring_is_system = keyring.is_none();
    let provider = keyring.unwrap_or_else(|| Arc::new(KeyringProvider::system()));
    let path = default_database_path(db);
    let key_name = database_key_name(&path);
    let (fmu_peer, messages_probe) = probe_fmu_and_messages();
    let (chrome_profiles, chrome_status) = probe_chrome_default_profile();
    let messages_status = messages_probe
        .get("messages_status")
        .and_then(Value::as_str)
        .unwrap_or("unavailable");
    let messages_perm_state = messages_probe
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    let exe_path = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let installation = json!({
        "runtime": "rust",
        "version": PACKAGE_VERSION,
        "executable": exe_path,
    });
    #[cfg(target_os = "macos")]
    let installation = {
        let mut info = installation;
        info["native_signing"] = crate::signing::inspect(std::path::Path::new(&exe_path));
        info
    };
    let open_result = {
        #[cfg(target_os = "macos")]
        let _unattended = if keyring_is_system {
            crate::keychain::MacOsKeychain::disable_user_interaction().ok()
        } else {
            None
        };
        Store::open_with_provider(&path, &provider, &key_name).and_then(Broker::new)
    };
    match open_result {
        Err(err) => {
            let (code, os_status, next_action) = match &err {
                BrokerError::CredentialStore(cs) => (
                    Some(cs.code),
                    cs.os_status,
                    cs.next_action.clone(),
                ),
                _ => (
                    None,
                    None,
                    "Unlock the login Keychain and rerun this command in a host process with Keychain access".into(),
                ),
            };
            let (kc_state, allow_retry) = classify_keychain_permission_state(code, os_status);
            let mut kc = serde_json::Map::new();
            kc.insert("status".into(), json!("needs-attention"));
            kc.insert("permission_state".into(), json!(kc_state));
            kc.insert("allow_retry".into(), json!(allow_retry));
            kc.insert("executable".into(), json!(exe_path));
            kc.insert("runtime".into(), json!("rust"));
            kc.insert("diagnostic_command".into(), json!(DIAGNOSTIC_KEYCHAIN_COMMAND));
            kc.insert("touch_id_supported".into(), json!(false));
            kc.insert("touch_id_note".into(), json!(TOUCH_ID_NOTE));
            kc.insert("summary".into(), json!(err.to_string()));
            kc.insert("next_action".into(), json!(next_action));
            if let Some(c) = code {
                kc.insert("code".into(), json!(c));
            }
            if let Some(s) = os_status {
                kc.insert("os_status".into(), json!(s));
            }
            Ok(json!({
                "status": "needs-attention",
                "task": task,
                "installation": installation,
                "broker": {
                    "status": "unavailable",
                    "summary": "The encrypted local broker could not be opened",
                    "database": path.to_string_lossy(),
                },
                "inventory_status": "unknown",
                "keychain": Value::Object(kc),
                "next_action": next_action,
                "stored": {
                    "sources": null,
                    "profile_fields": null,
                    "profile_groups": null,
                    "credentials": null,
                    "financial_records": null,
                    "agents": null,
                    "active_grants": null,
                    "recent_activity": null,
                },
                "attention": [next_action],
                "local_sources": {
                    "chrome_profiles": chrome_profiles,
                    "chrome_status": chrome_status,
                    "messages_status": messages_status,
                    "messages_permission_state": messages_perm_state,
                    "messages_probe": messages_probe,
                    "fmu_peer": fmu_peer,
                },
                "permissions": {
                    "protocol_version": 1,
                    "states": PERMISSION_STATES,
                    "keychain": {
                        "state": kc_state,
                        "code": code,
                        "os_status": os_status,
                        "allow_retry": allow_retry,
                        "executable": exe_path,
                        "runtime": "rust",
                        "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
                        "touch_id_supported": false,
                        "touch_id_note": TOUCH_ID_NOTE,
                        "summary": err.to_string(),
                        "next_action": next_action,
                    },
                    "messages": messages_probe,
                    "explicitly_excluded": explicitly_excluded_permissions_json(),
                },
            }))
        }
        Ok(broker) => {
            let sources = broker.list_sources(None, None, None)?;
            let agents = broker.list_agents()?;
            let grants = broker.list_grants()?;
            let g_attn = grant_attention(&grants);
            let active_grants = grants
                .iter()
                .filter(|g| g.get("active").and_then(Value::as_bool) == Some(true))
                .count();
            let profile_fields = broker.store().count("profile")?;
            let profile_groups = broker.list_profile_groups()?.len();
            let credentials = broker.store().count("credential")?;
            let financial_records = broker.store().count("financial")?;
            let audits = broker.store().audits()?;
            let recent_activity = audits.len().min(20);
            let revoked_agents = agents
                .iter()
                .filter(|a| a.get("revoked").and_then(Value::as_bool) == Some(true))
                .count();

            let keychain = match provider.check_available() {
                Ok(()) => json!({
                    "status": "ready",
                    "permission_state": "ready",
                    "allow_retry": false,
                    "executable": exe_path,
                    "runtime": "rust",
                    "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
                    "touch_id_supported": false,
                    "touch_id_note": TOUCH_ID_NOTE,
                    "summary": "The operating-system credential store is available",
                    "next_action": "",
                }),
                Err(err) => {
                    let (code, os_status, next_action) = match &err {
                        BrokerError::CredentialStore(cs) => (
                            Some(cs.code),
                            cs.os_status,
                            cs.next_action.clone(),
                        ),
                        _ => (
                            None,
                            None,
                            "Unlock the login Keychain and rerun Agent Autofill in a host process with Keychain access".into(),
                        ),
                    };
                    let (kc_state, allow_retry) =
                        classify_keychain_permission_state(code, os_status);
                    let mut obj = serde_json::Map::new();
                    obj.insert("status".into(), json!("needs-attention"));
                    obj.insert("permission_state".into(), json!(kc_state));
                    obj.insert("allow_retry".into(), json!(allow_retry));
                    if let Some(c) = code {
                        obj.insert("code".into(), json!(c));
                    }
                    if let Some(s) = os_status {
                        obj.insert("os_status".into(), json!(s));
                    }
                    obj.insert("executable".into(), json!(exe_path));
                    obj.insert("runtime".into(), json!("rust"));
                    obj.insert("diagnostic_command".into(), json!(DIAGNOSTIC_KEYCHAIN_COMMAND));
                    obj.insert("touch_id_supported".into(), json!(false));
                    obj.insert("touch_id_note".into(), json!(TOUCH_ID_NOTE));
                    obj.insert("summary".into(), json!(err.to_string()));
                    obj.insert("next_action".into(), json!(next_action));
                    Value::Object(obj)
                }
            };

            let mut attention: Vec<String> = Vec::new();
            if keychain.get("status").and_then(Value::as_str) != Some("ready")
                && let Some(na) = keychain.get("next_action").and_then(Value::as_str)
            {
                attention.push(na.to_string());
            }
            if !agents
                .iter()
                .any(|a| a.get("revoked").and_then(Value::as_bool) != Some(true))
            {
                attention.push(
                    "Create an agent identity with agent-create before connecting a consumer".into(),
                );
            }
            if task == "profile" && profile_fields == 0 {
                attention.push(
                    "Add a profile field with profile add when a local value is needed".into(),
                );
            }
            if task == "login" && credentials == 0 {
                attention.push(
                    "Add one website credential through the approved local import flow".into(),
                );
            }
            if matches!(task, "email" | "messages")
                && !sources
                    .iter()
                    .any(|s| s.get("kind").and_then(Value::as_str) == Some(task))
            {
                attention.push(format!(
                    "Run setup to connect the {task} source needed for this task"
                ));
            }

            let status = if attention.is_empty() {
                "ready"
            } else {
                "needs-attention"
            };
            let next_action = attention
                .first()
                .cloned()
                .unwrap_or_else(|| "The local broker is ready for reviewed reads".into());

            Ok(json!({
                "task": task,
                "installation": installation,
                "readiness_scope": "Local prerequisites only; the task still needs authorized access",
                "status": status,
                "next_action": next_action,
                "broker": {
                    "status": "ready",
                    "summary": "Encrypted local broker opened successfully",
                    "database": path.to_string_lossy(),
                },
                "keychain": keychain,
                "stored": {
                    "sources": sources.len(),
                    "profile_fields": profile_fields,
                    "profile_groups": profile_groups,
                    "credentials": credentials,
                    "financial_records": financial_records,
                    "agents": agents.len(),
                    "active_grants": active_grants,
                    "recent_activity": recent_activity,
                },
                "agents": {
                    "configured": agents.len(),
                    "revoked": revoked_agents,
                },
                "grants": {
                    "active": active_grants,
                    "expired": g_attn["expired"],
                    "expiring_24h": g_attn["expiring_24h"],
                    "invalid_expiry": g_attn["invalid_expiry"],
                    "revoked": g_attn["revoked"],
                },
                "attention": attention,
                "local_sources": {
                    "chrome_profiles": chrome_profiles,
                    "chrome_status": chrome_status,
                    "messages_status": messages_status,
                    "messages_permission_state": messages_perm_state,
                    "messages_probe": messages_probe,
                    "fmu_peer": fmu_peer,
                },
                "permissions": {
                    "protocol_version": 1,
                    "states": PERMISSION_STATES,
                    "vault": {
                        "state": "ready",
                        "summary": "Encrypted local broker opened successfully",
                        "next_action": "",
                    },
                    "keychain": {
                        "state": keychain.get("permission_state").and_then(Value::as_str).unwrap_or("unknown"),
                        "allow_retry": keychain.get("allow_retry").and_then(Value::as_bool).unwrap_or(false),
                        "executable": exe_path,
                        "runtime": "rust",
                        "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
                        "touch_id_supported": false,
                        "touch_id_note": TOUCH_ID_NOTE,
                        "summary": keychain.get("summary").and_then(Value::as_str).unwrap_or(""),
                        "next_action": keychain.get("next_action").and_then(Value::as_str).unwrap_or(""),
                    },
                    "messages": messages_probe,
                    "explicitly_excluded": explicitly_excluded_permissions_json(),
                },
            }))
        }
    }
}

fn print_status_human(snapshot: &Value, title: &str) {
    println!(
        "{title}: {}",
        snapshot
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
    );
    if let Some(inst) = snapshot.get("installation").and_then(Value::as_object) {
        println!(
            "Runtime: {} {}",
            inst.get("runtime").and_then(Value::as_str).unwrap_or("rust"),
            inst.get("version").and_then(Value::as_str).unwrap_or(PACKAGE_VERSION)
        );
        if let Some(summary) = inst.get("native_signing").and_then(|s| s["summary"].as_str()) {
            println!("Native signing: {summary}");
        }
    }
    println!(
        "Next action: {}",
        snapshot
            .get("next_action")
            .and_then(Value::as_str)
            .unwrap_or("")
    );
    println!("Summary is metadata-only; stored values and secrets are omitted.");
    if let Some(b) = snapshot.get("broker").and_then(Value::as_object) {
        println!(
            "Broker: {}",
            b.get("summary").and_then(Value::as_str).unwrap_or("")
        );
    }
    if let Some(k) = snapshot.get("keychain").and_then(Value::as_object) {
        println!(
            "Keychain: {}",
            k.get("summary").and_then(Value::as_str).unwrap_or("")
        );
    }
    if snapshot
        .get("broker")
        .and_then(|b| b.get("status"))
        .and_then(Value::as_str)
        == Some("unavailable")
    {
        println!(
            "Inventory: unknown because the broker could not open; saved data was not counted."
        );
        return;
    }
    if let Some(s) = snapshot.get("stored").and_then(Value::as_object) {
        println!(
            "Stored: {} profile fields, {} credentials, {} financial records, {} agents, {} active grants",
            s.get("profile_fields").and_then(Value::as_u64).unwrap_or(0),
            s.get("credentials").and_then(Value::as_u64).unwrap_or(0),
            s.get("financial_records").and_then(Value::as_u64).unwrap_or(0),
            s.get("agents").and_then(Value::as_u64).unwrap_or(0),
            s.get("active_grants").and_then(Value::as_u64).unwrap_or(0),
        );
    }
}

fn read_secret_line(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = io::stdin().as_raw_fd();
        let is_tty = unsafe { libc::isatty(fd) == 1 };
        if is_tty {
            let mut orig: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(fd, &mut orig) } == 0 {
                let mut no_echo = orig;
                no_echo.c_lflag &= !libc::ECHO;
                let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) };
                let mut line = String::new();
                let res = io::stdin().lock().read_line(&mut line);
                let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &orig) };
                eprintln!();
                res?;
                return Ok(line.trim_end_matches(['\r', '\n']).to_string());
            }
        }
    }
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

// Use the same read as load_vault, without its missing-item default, cache or any DB setup.
#[cfg(any(target_os = "macos", test))]
fn read_existing_item(backend: &dyn crate::keychain::KeychainBackend) -> Result<(), &'static str> {
    use crate::keychain::{DEFAULT_SERVICE, VAULT_ACCOUNT};

    match backend.get_password(DEFAULT_SERVICE, VAULT_ACCOUNT) {
        Ok(Some(item)) if !item.is_empty() => Ok(()),
        Ok(_) => Err("Existing vault item missing or empty. Nothing was created."),
        Err(err) => match err.os_status {
            Some(-128) => Err("Keychain request cancelled."),
            Some(-25293) => Err("Keychain access denied (-25293). Check the requesting executable."),
            Some(-25308) => Err("Keychain interaction unavailable (-25308)."),
            _ => Err("Could not read the existing Keychain item."),
        },
    }
}

#[cfg(any(target_os = "macos", test))]
fn authorize_keychain(
    backend: &dyn crate::keychain::KeychainBackend,
    verify: impl FnOnce() -> io::Result<bool>,
) -> (i32, &'static str) {
    // The zeroizing item has been dropped before starting the independent check.
    if let Err(message) = read_existing_item(backend) {
        return (1, message);
    }
    match verify() {
        Ok(true) => (0, "A fresh process read the vault item without prompting."),
        Ok(false) => (
            1,
            "The first read succeeded, but a fresh process could not read without prompting. \
             Do not repeat authorization. Review this executable's access to the vault item.",
        ),
        Err(_) => (
            1,
            "The first read succeeded, but headless access is unverified. \
             Run check-keychain with this executable.",
        ),
    }
}

#[cfg(target_os = "macos")]
fn verify_in_fresh_process(path: &std::path::Path, original: &std::fs::Metadata) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    use std::process::{Command, Stdio};

    // An update while the consent prompt was open could replace the executable.
    let current = path.metadata()?;
    if (current.dev(), current.ino()) != (original.dev(), original.ino()) {
        return Err(io::Error::other("executable changed"));
    }
    let mut child = Command::new(path);
    child.arg("check-keychain").env_clear();
    if let Some(home) = std::env::var_os("HOME") {
        child.env("HOME", home);
    }
    let status = child
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(io::Error::other("headless check did not complete")),
    }
}

pub fn run_cli(args: Vec<String>) -> i32 {
    let mut db: Option<String> = None;
    let mut idx = 1usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_help();
                return 0;
            }
            "-V" | "--version" => {
                print_version();
                return 0;
            }
            "--db" => {
                if idx + 1 >= args.len() {
                    eprintln!("error: --db requires a path");
                    return 2;
                }
                db = Some(args[idx + 1].clone());
                idx += 2;
            }
            _ => break,
        }
    }

    if idx >= args.len() {
        print_help();
        return 0;
    }

    let cmd = args[idx].as_str();
    idx += 1;

    match cmd {
        "authorize-keychain" | "check-keychain" => {
            let usage = format!("usage: agent-autofill-rs {cmd}");
            if db.is_none() && matches!(&args[idx..], [arg] if arg == "-h" || arg == "--help") {
                println!("{usage}");
                if cmd == "check-keychain" {
                    println!("Reads the existing macOS vault item once without prompting.");
                } else {
                    println!(
                        "Requests one read, then checks without prompts in a fresh process. macOS may prompt on the first read."
                    );
                }
                return 0;
            }
            if db.is_some() || idx != args.len() {
                eprintln!("{usage}");
                return 2;
            }
            #[cfg(target_os = "macos")]
            let (code, message) = if cmd == "check-keychain" {
                use crate::keychain::MacOsKeychain;
                let Ok(_lock) = MacOsKeychain::disable_user_interaction() else {
                    eprintln!("error: Could not disable Keychain interaction. No read attempted.");
                    return 1;
                };
                match read_existing_item(&MacOsKeychain) {
                    Ok(()) => (0, "Vault item readable without prompting in this process."),
                    Err(message) => (1, message),
                }
            } else {
                let executable =
                    std::env::current_exe().and_then(|path| Ok((path.metadata()?, path)));
                let Ok((original, path)) = executable else {
                    eprintln!("error: Cannot identify this executable. No read attempted.");
                    return 1;
                };
                let signing = crate::signing::inspect(&path);
                eprintln!("Native signing: {}", signing["summary"].as_str().unwrap_or_default());
                authorize_keychain(&crate::keychain::MacOsKeychain, || {
                    verify_in_fresh_process(&path, &original)
                })
            };
            #[cfg(not(target_os = "macos"))]
            let (code, message) = (1, "Keychain access requires macOS.");
            if code == 0 {
                println!("{message}");
            } else {
                eprintln!("error: {message}");
            }
            code
        }
        "daemon" => {
            match crate::daemon::command(args.get(idx).map(String::as_str).unwrap_or("health")) {
                Ok(()) => 0,
                Err(err) => {eprintln!("Broker unavailable: {err}"); 1}
            }
        }
        "serve" => {
            let mut profile = Profile::Core;
            let mut key_name: Option<String> = None;
            let mut service: Option<String> = None;
            while idx < args.len() {
                let arg = args[idx].as_str();
                if arg == "--profile" || arg.starts_with("--profile=") {
                    let value = if arg == "--profile" {
                        idx += 1;
                        args.get(idx).map(String::as_str)
                    } else {
                        arg.strip_prefix("--profile=")
                    };
                    profile = match value {
                        Some("full") => Profile::Full,
                        Some("core") => Profile::Core,
                        _ => {
                            eprintln!("error: --profile must be core or full");
                            return 2;
                        }
                    };
                    idx += 1;
                } else if let Some(val) = arg.strip_prefix("--db=") {
                    db = Some(val.to_string());
                    idx += 1;
                } else if let Some(val) = arg.strip_prefix("--key-name=") {
                    key_name = Some(val.to_string());
                    idx += 1;
                } else if let Some(val) = arg.strip_prefix("--service=") {
                    service = Some(val.to_string());
                    idx += 1;
                } else {
                    match arg {
                        "--db" if idx + 1 < args.len() => {
                            db = Some(args[idx + 1].clone());
                            idx += 2;
                        }
                        "--key-name" if idx + 1 < args.len() => {
                            key_name = Some(args[idx + 1].clone());
                            idx += 2;
                        }
                        "--service" if idx + 1 < args.len() => {
                            service = Some(args[idx + 1].clone());
                            idx += 2;
                        }
                        "-h" | "--help" => {
                            println!(
                                "usage: agent-autofill-rs serve [--db PATH] [--key-name NAME] [--service NAME] [--profile core|full]"
                            );
                            return 0;
                        }
                        other => {
                            eprintln!("error: unknown serve argument: {other}");
                            return 2;
                        }
                    }
                }
            }
            if let Some(name) = service.as_deref() {
                return match crate::daemon::proxy(name, db.as_deref(), profile) {
                    Ok(()) => 0,
                    Err(err) => {eprintln!("MCP server stopped: {err}"); 1}
                };
            }
            let mut target = ServerTarget::lazy(profile, db, key_name, service, None);
            if let Err(err) = serve_io(io::stdin().lock(), io::stdout().lock(), &mut target) {
                eprintln!("MCP server stopped: {err}");
                return 1;
            }
            0
        }
        "fill-server" => {
            let mut host = "127.0.0.1".to_string();
            let mut port: u16 = 8766;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--db" if idx + 1 < args.len() => {
                        db = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--host" if idx + 1 < args.len() => {
                        host = args[idx + 1].clone();
                        idx += 2;
                    }
                    "--port" if idx + 1 < args.len() => {
                        match args[idx + 1].parse::<u16>() {
                            Ok(p) => port = p,
                            Err(_) => {
                                eprintln!("error: invalid port: {}", args[idx + 1]);
                                return 2;
                            }
                        }
                        idx += 2;
                    }
                    "-h" | "--help" => {
                        println!(
                            "usage: agent-autofill-rs fill-server [--db PATH] [--host 127.0.0.1] [--port 8766]"
                        );
                        return 0;
                    }
                    other => {
                        eprintln!("error: unknown fill-server argument: {other}");
                        return 2;
                    }
                }
            }
            let provider = Arc::new(KeyringProvider::system());
            let path = default_database_path(db.as_deref());
            let key_name = database_key_name(&path);
            let broker = match Store::open_with_provider(&path, &provider, &key_name)
                .and_then(Broker::new)
            {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: {err}");
                    return 1;
                }
            };
            if let Err(err) = serve_fill_server(broker, &host, port, REQUEST_TIMEOUT_SECONDS) {
                eprintln!("error: {err}");
                return 1;
            }
            0
        }
        "pair-browser" => {
            let mut agent_id: Option<String> = None;
            let mut extension_id: Option<String> = None;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--db" if idx + 1 < args.len() => {
                        db = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--agent-id" if idx + 1 < args.len() => {
                        agent_id = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--extension-id" if idx + 1 < args.len() => {
                        extension_id = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    "-h" | "--help" => {
                        println!(
                            "usage: agent-autofill-rs pair-browser [--db PATH] --agent-id ID --extension-id ID"
                        );
                        return 0;
                    }
                    other => {
                        eprintln!("error: unknown pair-browser argument: {other}");
                        return 2;
                    }
                }
            }
            let (Some(aid), Some(eid)) = (agent_id, extension_id) else {
                eprintln!("error: --agent-id and --extension-id are required");
                return 2;
            };
            println!(
                "This extension session may discover approved login requests for this agent for eight hours."
            );
            let code = match read_secret_line("Pairing code from the extension (not echoed): ") {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("error: {err}");
                    return 1;
                }
            };
            let provider = Arc::new(KeyringProvider::system());
            let path = default_database_path(db.as_deref());
            let key_name = database_key_name(&path);
            let broker = match Store::open_with_provider(&path, &provider, &key_name)
                .and_then(Broker::new)
            {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: {err}");
                    return 1;
                }
            };
            if let Err(err) = pair_browser(&broker, &aid, &eid, &code) {
                eprintln!("error: {err}");
                return 1;
            }
            println!("Browser session paired. Refresh requests in the extension.");
            0
        }
        "status" | "doctor" | "quickstart" => {
            let mut task = "profile".to_string();
            let mut as_json = false;
            let mut strict = false;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--db" if idx + 1 < args.len() => {
                        db = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--task" if idx + 1 < args.len() => {
                        task = args[idx + 1].clone();
                        idx += 2;
                    }
                    "--json" => {
                        as_json = true;
                        idx += 1;
                    }
                    "--strict" => {
                        strict = true;
                        idx += 1;
                    }
                    "-h" | "--help" => {
                        println!(
                            "usage: agent-autofill-rs {cmd} [--db PATH] [--task profile|login|email|messages] [--json] [--strict]"
                        );
                        return 0;
                    }
                    other => {
                        eprintln!("error: unknown {cmd} argument: {other}");
                        return 2;
                    }
                }
            }
            match build_status_snapshot(db.as_deref(), &task, None) {
                Ok(snapshot) => {
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&snapshot).unwrap());
                    } else {
                        let title = if cmd == "doctor" {
                            "Agent Autofill doctor"
                        } else {
                            "Agent Autofill status"
                        };
                        print_status_human(&snapshot, title);
                    }
                    if strict && snapshot.get("status").and_then(Value::as_str) != Some("ready") {
                        1
                    } else {
                        0
                    }
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        "peer-check" => {
            let mut sock_path: Option<PathBuf> = None;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--socket" if idx + 1 < args.len() => {
                        sock_path = Some(PathBuf::from(&args[idx + 1]));
                        idx += 2;
                    }
                    "-h" | "--help" => {
                        println!("usage: agent-autofill-rs peer-check [--socket PATH]");
                        return 0;
                    }
                    other => {
                        eprintln!("error: unknown peer-check argument: {other}");
                        return 2;
                    }
                }
            }
            let target = sock_path.unwrap_or_else(default_fmu_socket_path);
            match verify_fmu_socket(&target) {
                Ok(creds) => {
                    println!("{}", serde_json::to_string_pretty(&creds).unwrap());
                    0
                }
                Err(err) => {
                    let out = json!({
                        "verified": false,
                        "socket_path": target.to_string_lossy(),
                        "error": err.to_string(),
                    });
                    println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    1
                }
            }
        }
        "report-issue" => run_report_issue_cli(&args[idx..], &crate::issue_report::SystemGhRunner),
        other => {
            eprintln!("error: unknown command '{other}'. Run with --help for usage.");
            2
        }
    }
}

pub fn run_report_issue_cli(
    args: &[String],
    gh: &dyn crate::issue_report::GhRunner,
) -> i32 {
    let mut params = serde_json::Map::new();
    let mut as_json = false;
    let mut i = 0usize;

    let usage = "usage: agent-autofill-rs report-issue --category <bug|wrong_behavior|missing_feature|compatibility|docs|other> --title <TITLE> --description <DESC> [--tool-name <NAME>] [--version <VER>] [--diagnostics <TEXT>] [--confirmed-by-user] [--json]";

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (arg, None),
        };
        match flag {
            "-h" | "--help" => {
                println!("{usage}");
                return 0;
            }
            "--json" => {
                if inline.is_some() {
                    eprintln!("error: --json does not accept a value");
                    return 2;
                }
                as_json = true;
                i += 1;
            }
            "--confirmed-by-user" | "--confirm" => {
                if inline.is_some() {
                    eprintln!("error: {flag} does not accept a value");
                    return 2;
                }
                params.insert("confirmedByUser".into(), Value::Bool(true));
                i += 1;
            }
            "--category" | "--title" | "--description" | "--tool-name" | "--version"
            | "--diagnostics" | "--redacted-diagnostics" => {
                let value = if let Some(v) = inline {
                    i += 1;
                    v.to_string()
                } else if i + 1 < args.len() {
                    let v = args[i + 1].clone();
                    i += 2;
                    v
                } else {
                    eprintln!("error: {flag} requires a value");
                    return 2;
                };
                let key = match flag {
                    "--category" => "category",
                    "--title" => "title",
                    "--description" => "description",
                    "--tool-name" => "toolName",
                    "--version" => "version",
                    "--diagnostics" | "--redacted-diagnostics" => "redactedDiagnostics",
                    _ => unreachable!(),
                };
                params.insert(key.into(), Value::String(value));
            }
            other => {
                eprintln!("error: unknown report-issue argument: {other}");
                return 2;
            }
        }
    }

    match crate::issue_report::execute_report_issue(&params, gh) {
        Ok(payload) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                let status = payload
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                println!("Issue report status: {status}");
                if let Some(url) = payload.get("issueUrl").and_then(Value::as_str) {
                    println!("Issue URL: {url}");
                }
                if let Some(url) = payload.get("githubIssueUrl").and_then(Value::as_str) {
                    println!("Prefilled GitHub URL: {url}");
                }
                if let Some(msg) = payload.get("message").and_then(Value::as_str) {
                    println!("{msg}");
                }
            }
            0
        }
        Err(err) => {
            if as_json {
                let mut err_obj = serde_json::Map::new();
                err_obj.insert("type".into(), json!(err.error_type()));
                err_obj.insert("message".into(), json!(err.to_string()));
                if let BrokerError::Validation { reason, field, .. } = &err {
                    err_obj.insert("reason".into(), json!(reason));
                    if let Some(f) = field {
                        err_obj.insert("field".into(), json!(f));
                    }
                }
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"error": Value::Object(err_obj)})).unwrap()
                );
            } else {
                eprintln!("error: {err}");
            }
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{authorize_keychain, read_existing_item};
    use crate::error::CredentialStoreError;
    use crate::keychain::{DEFAULT_SERVICE, KeychainBackend, VAULT_ACCOUNT};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zeroize::Zeroizing;

    struct ReadOnce {
        reads: AtomicUsize,
        result: Result<Option<&'static str>, i32>,
    }

    impl KeychainBackend for ReadOnce {
        fn get_password(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
            assert_eq!((service, account), (DEFAULT_SERVICE, VAULT_ACCOUNT));
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.result
                .map(|value| value.map(|s| Zeroizing::new(s.to_owned())))
                .map_err(|status| {
                    let mut error = CredentialStoreError::from_macos_status(status);
                    error.message = "private-sentinel".into();
                    error.next_action = "private-sentinel".into();
                    error
                })
        }

        fn set_password(&self, _: &str, _: &str, _: &str) -> Result<(), CredentialStoreError> {
            panic!("unexpected Keychain write")
        }
    }

    #[test]
    fn failed_consent_stops_before_verification_and_redacts_results() {
        for (result, expected, hint) in [
            (Ok(None), 1, "missing"),
            (Ok(Some("")), 1, "empty"),
            (Err(-25293), 1, "denied"),
            (Err(-128), 1, "cancelled"),
            (Err(-25308), 1, "interaction unavailable"),
            (Err(-1), 1, "Could not read"),
        ] {
            let backend = ReadOnce {
                reads: AtomicUsize::new(0),
                result,
            };
            let (code, message) = authorize_keychain(&backend, || panic!("unexpected check"));
            assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
            assert_eq!(code, expected);
            assert!(message.contains(hint));
            assert!(!message.contains("private-sentinel"));
        }
    }

    #[test]
    fn one_read_does_not_establish_headless_access() {
        for (result, expected, hint) in [
            (Err(-25293), 1, "Do not repeat"),
            (Err(-25308), 1, "Do not repeat"),
            (Ok(None), 1, "Do not repeat"),
            (Ok(Some("private-sentinel")), 0, "without prompting"),
        ] {
            let first = ReadOnce {
                reads: AtomicUsize::new(0),
                result: Ok(Some("private-sentinel")),
            };
            let fresh = ReadOnce {
                reads: AtomicUsize::new(0),
                result,
            };
            let (code, message) = authorize_keychain(&first, || {
                assert_eq!(first.reads.load(Ordering::SeqCst), 1);
                Ok(read_existing_item(&fresh).is_ok())
            });
            assert_eq!(first.reads.load(Ordering::SeqCst), 1);
            assert_eq!(fresh.reads.load(Ordering::SeqCst), 1);
            assert_eq!(code, expected);
            assert!(message.contains(hint));
            assert!(!message.contains("private-sentinel"));
        }
    }

    #[test]
    fn failed_spawn_leaves_headless_access_unverified() {
        let backend = ReadOnce {
            reads: AtomicUsize::new(0),
            result: Ok(Some("private-sentinel")),
        };
        let (code, message) =
            authorize_keychain(&backend, || Err(std::io::Error::other("private-sentinel")));
        assert_eq!(code, 1);
        assert!(message.contains("unverified"));
        assert!(message.contains("check-keychain"));
        assert!(!message.contains("private-sentinel"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verification_rejects_a_replaced_executable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate");
        std::fs::write(&path, []).unwrap();
        let original = path.metadata().unwrap();
        std::fs::rename(&path, dir.path().join("old")).unwrap();
        std::fs::write(&path, []).unwrap();
        let err = super::verify_in_fresh_process(&path, &original).unwrap_err();
        assert_eq!(err.to_string(), "executable changed");
    }

    #[test]
    fn parse_menubar_status_rejects_quoted_spoof_and_parses_unquoted_fields() {
        use crate::messages_adapter::parse_menubar_status;

        assert_eq!(
            parse_menubar_status(
                r#"# fmu-menubar state="idle" title="axTrusted=true" axTrusted=false stopped=false"#
            ),
            (true, Some(false), Some(false))
        );
        assert_eq!(
            parse_menubar_status(
                r#"# fmu-menubar state="idle" title="fmu" axTrusted=true stopped=false"#
            ),
            (true, Some(true), Some(false))
        );
        assert_eq!(
            parse_menubar_status(r#"# fmu-menubar state="stopped" title="fmu" axTrusted=true stopped=true"#),
            (true, Some(true), Some(true))
        );
        assert_eq!(
            parse_menubar_status(r#"# fmu-menubar state="idle" title="axTrusted=true""#),
            (true, None, None)
        );
        assert_eq!(parse_menubar_status("not a menubar line"), (false, None, None));
    }

    #[test]
    fn probe_messages_ax_status_uses_status_bar_only_and_never_sends_snapshot() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::{Arc, Mutex};
        use std::thread;

        let cases = [
            (
                r#"# fmu-menubar state="idle" axTrusted=true stopped=false"#,
                true,
                "ready",
                "available",
            ),
            (
                r#"# fmu-menubar state="idle" axTrusted=true stopped=false"#,
                false,
                "needs_action",
                "app-not-running",
            ),
            (
                r#"# fmu-menubar state="idle" title="axTrusted=true" axTrusted=false stopped=false"#,
                true,
                "denied",
                "accessibility-denied",
            ),
            (
                r#"# fmu-menubar state="stopped" axTrusted=true stopped=true"#,
                true,
                "needs_action",
                "paused",
            ),
            (
                r#"# fmu-menubar state="idle" title="missing field""#,
                true,
                "unknown",
                "unavailable",
            ),
        ];

        for (idx, (reply, app_running, expected_state, expected_status)) in cases.iter().enumerate() {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join(format!("fmu-{idx}.sock"));
            let listener = UnixListener::bind(&sock).unwrap();
            let captured = Arc::new(Mutex::new(String::new()));
            let captured_server = Arc::clone(&captured);
            let reply_owned = (*reply).to_string();

            let handle = thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut req = String::new();
                let _ = conn.read_to_string(&mut req);
                *captured_server.lock().unwrap() = req;
                let _ = conn.write_all(reply_owned.as_bytes());
            });

            let (_peer, probe) = super::probe_messages_ax_status(&sock, *app_running);
            handle.join().unwrap();

            let sent = captured.lock().unwrap().clone();
            assert!(sent.contains("statusBar"), "expected statusBar probe, got {sent}");
            assert!(!sent.contains("snapshot"), "must never send snapshot, got {sent}");
            assert_eq!(probe["state"], *expected_state);
            assert_eq!(probe["messages_status"], *expected_status);
            assert_eq!(probe["fda_required"], false);
            if *expected_state == "denied" {
                let next_action = probe["next_action"].as_str().unwrap();
                assert!(next_action.contains("System & App Protection Overrides"));
                assert!(next_action.contains("allow it only if trusted"));
                assert!(!next_action.contains("27.3"));
                assert!(!next_action.contains("Full Disk Access"));
            }
        }
    }

    #[test]
    fn keychain_permission_state_blocks_retry_on_25293() {
        assert_eq!(
            super::classify_keychain_permission_state(Some("keychain_auth_failed"), Some(-25293)),
            ("blocked_os_auth", false)
        );
        assert_eq!(
            super::classify_keychain_permission_state(Some("keychain_request_cancelled"), Some(-128)),
            ("denied", true)
        );
        assert_eq!(
            super::classify_keychain_permission_state(Some("keychain_interaction_unavailable"), Some(-25308)),
            ("needs_action", true)
        );
        assert_eq!(
            super::classify_keychain_permission_state(Some("keychain_not_found"), Some(-25307)),
            ("unknown", false)
        );
    }
}
