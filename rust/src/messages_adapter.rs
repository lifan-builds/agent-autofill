// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Read-only macOS Messages adapter: zero-FDA `fmu-ax` Unix socket (verified with `peer_auth`)
//! plus optional read-only `chat.db` SQLite backend matching `agent_autofill/messages_adapter.py`.

use chrono::{DateTime, Duration, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use regex::Regex;
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock};

use crate::error::BrokerError;
use crate::keychain::home_dir;
use crate::local::expand_user_path;
use crate::peer_auth::{default_fmu_socket_path, query_fmu_socket};

const APPLE_EPOCH_UNIX_SECS: i64 = 978_307_200; // 2001-01-01T00:00:00Z
const APPLE_NANO_THRESHOLD: f64 = 1_000_000_000_000.0;
const APPLE_NANO_THRESHOLD_I64: i64 = 1_000_000_000_000;
const APPLE_SECOND_MIN: f64 = 100_000_000.0;

const AX_APP_NEXT_ACTION: &str = "Open the Messages app on this Mac (it can stay in the background) and enable iPhone Settings > Apps > Messages > Text Message Forwarding for SMS 2FA, then run 'agent-autofill messages-test'";
const AX_PERMISSION_NEXT_ACTION: &str = "Check System Settings > Privacy & Security > Accessibility (or System & App Protection Overrides if macOS routes there), verify the app macOS identifies (possibly your terminal, IDE, or fmu-ax) and allow it only if trusted, keep Messages.app open in the background, then run 'agent-autofill messages-test'";
const AX_FMU_NEXT_ACTION: &str = "Start faster-mac-use (fmu-ax) with Messages.app open in the background (zero Full Disk Access required), then run 'agent-autofill messages-test'";
const DB_NOT_FOUND_NEXT_ACTION: &str = "Open Messages on this Mac (and enable iPhone Settings > Apps > Messages > Text Message Forwarding for SMS 2FA), or pass --database to 'agent-autofill messages-add'";
const DB_DENIED_NEXT_ACTION: &str = "Use the default faster-mac-use AX backend (no Full Disk Access required) with Messages.app open, or grant read access to the configured Messages database";

static RE_MENUBAR_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:^|\s)(\w+)=(?:"[^"]*"|(\S+))"#).unwrap());

/// Strictly parse unquoted `axTrusted` and `stopped` fields from a `# fmu-menubar ` line.
///
/// Mirrors FMU `b4a4bc0` `parse_menubar_ax_trusted`: quoted values such as
/// `title="axTrusted=true"` are ignored so window titles cannot spoof trust state.
pub fn parse_menubar_status(status_line: &str) -> (bool, Option<bool>, Option<bool>) {
    let first_line = status_line.lines().next().unwrap_or("").trim();
    let Some(rest) = first_line.strip_prefix("# fmu-menubar ") else {
        return (false, None, None);
    };
    let mut ax_trusted: Option<bool> = None;
    let mut stopped: Option<bool> = None;
    for cap in RE_MENUBAR_FIELD.captures_iter(rest) {
        let key = &cap[1];
        let unquoted = cap.get(2).map(|m| m.as_str());
        match key {
            "axTrusted" => {
                ax_trusted = match unquoted {
                    Some("true") => Some(true),
                    Some("false") => Some(false),
                    _ => None,
                };
            }
            "stopped" => {
                stopped = match unquoted {
                    Some("true") => Some(true),
                    Some("false") => Some(false),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    (true, ax_trusted, stopped)
}

pub fn ax_permission_next_action() -> &'static str {
    AX_PERMISSION_NEXT_ACTION
}

pub fn ax_app_next_action() -> &'static str {
    AX_APP_NEXT_ACTION
}

pub fn ax_fmu_next_action() -> &'static str {
    AX_FMU_NEXT_ACTION
}

static RE_AX_STATICTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^@\S+\s+statictext\s+"(.*)"\s*$"#).unwrap());
static RE_AX_TIME_12H: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(\d{1,2}):(\d{2})[\s\u{202f}\u{00a0}]*(AM|PM)$").unwrap());
static RE_AX_TIME_24H: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{1,2}):(\d{2})$").unwrap());
static RE_AX_DATE_SLASH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{1,2})/(\d{1,2})/(\d{2,4})$").unwrap());
static RE_AX_DATE_ISO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{4})-(\d{2})-(\d{2})$").unwrap());
static RE_AX_TAPBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)^(?:reacted\s+[^\s"\u{201c}]{1,24}\s+to|removed\s+(?:an?\s+)?[^"\u{201c}]{1,32}\s+from)\s+["\u{201c}]"#,
    )
    .unwrap()
});

const AX_WEEKDAYS: &[&str] = &[
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
    "mon",
    "tue",
    "wed",
    "thu",
    "fri",
    "sat",
    "sun",
];

const AX_ROW_FLAGS: &[&str] = &["unread", "pinned", "muted", "alerts off", "hide alerts"];

const AX_TAPBACK_PREFIXES: &[&str] = &[
    "liked \"",
    "liked \u{201c}",
    "loved \"",
    "loved \u{201c}",
    "disliked \"",
    "disliked \u{201c}",
    "laughed at \"",
    "laughed at \u{201c}",
    "emphasized \"",
    "emphasized \u{201c}",
    "questioned \"",
    "questioned \u{201c}",
];

const TYPEDSTREAM_TOKENS: &[&str] = &[
    "streamtyped",
    "NSMutableAttributedString",
    "NSAttributedString",
    "NSMutableString",
    "NSString",
    "NSDictionary",
    "NSMutableDictionary",
    "NSNumber",
    "NSValue",
    "NSObject",
    "__kIMMessagePartAttributeName",
    "__kIMFileTransferGUIDAttributeName",
    "__kIMCalendarEventAttributeName",
    "__kIMBaseWritingDirectionAttributeName",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextMessage {
    pub message_id: String,
    pub conversation_id: String,
    pub sender: String,
    pub body: String,
    pub sent_at: Option<String>,
}

impl TextMessage {
    pub fn to_json_with_provenance(&self) -> Value {
        json!({
            "message_id": self.message_id,
            "conversation_id": self.conversation_id,
            "sender": self.sender,
            "body": self.body,
            "sent_at": self.sent_at,
            "provenance": {
                "source": "messages",
                "conversation_id": self.conversation_id,
                "message_id": self.message_id,
            }
        })
    }
}

pub trait MessageAdapter: Send + Sync {
    fn check_connection(&self) -> Result<Value, BrokerError>;
    fn recent(
        &self,
        max_age_seconds: i64,
        conversation_scope: &str,
        sender: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TextMessage>, BrokerError>;
    fn search(
        &self,
        query: &str,
        conversation_scope: &str,
        limit: usize,
    ) -> Result<Vec<TextMessage>, BrokerError>;
    fn get(&self, message_id: &str) -> Result<Option<TextMessage>, BrokerError>;
    fn list_conversations(&self) -> Result<Vec<Value>, BrokerError>;
}

fn digits_only(value: &str) -> String {
    value.chars().filter(|c| c.is_ascii_digit()).collect()
}

pub fn sender_matches_filter(candidate: &str, wanted: &str) -> bool {
    let cand_clean = candidate.trim();
    let want_clean = wanted.trim();
    if want_clean.is_empty() {
        return true;
    }
    if cand_clean.to_lowercase() == want_clean.to_lowercase() {
        return true;
    }
    if cand_clean
        .chars()
        .chain(want_clean.chars())
        .any(|c| c == '@' || c.is_alphabetic())
    {
        return false;
    }
    let cand_digits = digits_only(cand_clean);
    let want_digits = digits_only(want_clean);
    if cand_digits.len().min(want_digits.len()) < 5 {
        return false;
    }
    if cand_digits == want_digits {
        return true;
    }
    if want_digits.len() == 10
        && cand_digits.len() == 11
        && cand_digits.starts_with('1')
        && cand_digits[1..] == want_digits
    {
        return true;
    }
    if cand_digits.len() == 10
        && want_digits.len() == 11
        && want_digits.starts_with('1')
        && want_digits[1..] == cand_digits
    {
        return true;
    }
    false
}

fn sender_from_chat(chat_identifier: Option<&str>, guid: Option<&str>) -> String {
    if let Some(ident) = chat_identifier.map(str::trim).filter(|s| !s.is_empty()) {
        return ident.to_string();
    }
    if let Some(g) = guid
        && let Some((_, tail)) = g.rsplit_once(";-;")
    {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    String::new()
}

pub fn is_tapback_reaction_body(body: &str) -> bool {
    let cleaned = body.trim();
    if cleaned.is_empty() {
        return false;
    }
    let lowered = cleaned.to_lowercase();
    if AX_TAPBACK_PREFIXES.iter().any(|p| lowered.starts_with(p)) {
        return true;
    }
    RE_AX_TAPBACK.is_match(cleaned)
}

fn unescape_ax_text(raw: &str) -> String {
    raw.replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
        .replace('\u{fffc}', "")
}

pub fn parse_ax_timestamp(token: &str, now_local: DateTime<Local>) -> Option<DateTime<Utc>> {
    let cleaned = token
        .replace(['\u{202f}', '\u{00a0}'], " ")
        .trim()
        .to_string();
    if cleaned.is_empty() {
        return None;
    }
    let lowered = cleaned.to_lowercase();
    if lowered == "now" || lowered == "just now" {
        return Some(now_local.with_timezone(&Utc));
    }
    if lowered == "yesterday" {
        return Some((now_local - Duration::days(1)).with_timezone(&Utc));
    }
    if AX_WEEKDAYS.contains(&lowered.as_str()) {
        return Some((now_local - Duration::days(2)).with_timezone(&Utc));
    }

    if let Some(caps) = RE_AX_TIME_12H.captures(&cleaned) {
        let hour: u32 = caps.get(1)?.as_str().parse().ok()?;
        let minute: u32 = caps.get(2)?.as_str().parse().ok()?;
        let meridiem = caps.get(3)?.as_str().to_ascii_uppercase();
        if !(1..=12).contains(&hour) || minute > 59 {
            return None;
        }
        let hour24 = (hour % 12) + if meridiem == "PM" { 12 } else { 0 };
        let time = NaiveTime::from_hms_opt(hour24, minute, 0)?;
        let naive = NaiveDateTime::new(now_local.date_naive(), time);
        let mut candidate = Local
            .from_local_datetime(&naive)
            .earliest()
            .or_else(|| Local.from_local_datetime(&naive).latest())?;
        if candidate > now_local + Duration::seconds(60) {
            candidate -= Duration::days(1);
        } else if candidate > now_local {
            candidate = now_local;
        }
        return Some(candidate.with_timezone(&Utc));
    }

    if let Some(caps) = RE_AX_TIME_24H.captures(&cleaned) {
        let hour24: u32 = caps.get(1)?.as_str().parse().ok()?;
        let minute: u32 = caps.get(2)?.as_str().parse().ok()?;
        if hour24 > 23 || minute > 59 {
            return None;
        }
        let time = NaiveTime::from_hms_opt(hour24, minute, 0)?;
        let naive = NaiveDateTime::new(now_local.date_naive(), time);
        let mut candidate = Local
            .from_local_datetime(&naive)
            .earliest()
            .or_else(|| Local.from_local_datetime(&naive).latest())?;
        if candidate > now_local + Duration::seconds(60) {
            candidate -= Duration::days(1);
        } else if candidate > now_local {
            candidate = now_local;
        }
        return Some(candidate.with_timezone(&Utc));
    }

    if let Some(caps) = RE_AX_DATE_SLASH.captures(&cleaned) {
        let month: u32 = caps.get(1)?.as_str().parse().ok()?;
        let day: u32 = caps.get(2)?.as_str().parse().ok()?;
        let mut year: i32 = caps.get(3)?.as_str().parse().ok()?;
        if year < 100 {
            year += 2000;
        }
        let date = NaiveDate::from_ymd_opt(year, month, day)?;
        let naive = date.and_hms_opt(0, 0, 0)?;
        let dt = Local
            .from_local_datetime(&naive)
            .earliest()
            .or_else(|| Local.from_local_datetime(&naive).latest())?;
        return Some(dt.with_timezone(&Utc));
    }

    if let Some(caps) = RE_AX_DATE_ISO.captures(&cleaned) {
        let year: i32 = caps.get(1)?.as_str().parse().ok()?;
        let month: u32 = caps.get(2)?.as_str().parse().ok()?;
        let day: u32 = caps.get(3)?.as_str().parse().ok()?;
        let date = NaiveDate::from_ymd_opt(year, month, day)?;
        let naive = date.and_hms_opt(0, 0, 0)?;
        let dt = Local
            .from_local_datetime(&naive)
            .earliest()
            .or_else(|| Local.from_local_datetime(&naive).latest())?;
        return Some(dt.with_timezone(&Utc));
    }

    None
}

// Snapshot locators retain their historical wire format. They are not replay keys.
pub(crate) fn ax_row_id(sender: &str, label: &str, body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sender);
    hasher.update([0]);
    hasher.update(label);
    hasher.update([0]);
    hasher.update(body);
    let digest = hex::encode(hasher.finalize());
    format!("ax:{}", &digest[..20])
}

fn parse_ax_sidebar_row(text: &str, now_local: DateTime<Local>) -> Option<TextMessage> {
    let (prefix, ts_token) = text.rsplit_once(", ")?;
    let sent_utc = parse_ax_timestamp(ts_token, now_local)?;
    if !prefix.contains(", ") {
        return None;
    }
    let parts: Vec<&str> = prefix.split(", ").collect();
    let flag_idx = (1..parts.len())
        .find(|&idx| AX_ROW_FLAGS.contains(&parts[idx].trim().to_lowercase().as_str()));
    let (sender, body) = if let Some(fidx) = flag_idx {
        let s = parts[..fidx].join(", ").trim().to_string();
        let mut body_start = fidx;
        while body_start < parts.len()
            && AX_ROW_FLAGS.contains(&parts[body_start].trim().to_lowercase().as_str())
        {
            body_start += 1;
        }
        let b = parts[body_start..].join(", ").trim().to_string();
        (s, b)
    } else {
        (
            parts[0].trim().to_string(),
            parts[1..].join(", ").trim().to_string(),
        )
    };
    if sender.is_empty() || body.is_empty() {
        return None;
    }
    Some(TextMessage {
        message_id: ax_row_id(&sender, ts_token.trim(), &body),
        conversation_id: format!("ax:{sender}"),
        sender,
        body,
        sent_at: Some(sent_utc.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()),
    })
}

pub fn parse_ax_messages_snapshot(
    snapshot: &str,
    now_local: Option<DateTime<Local>>,
) -> Vec<TextMessage> {
    let now = now_local.unwrap_or_else(Local::now);
    let mut messages = Vec::new();
    let mut seen_ids = HashSet::new();
    for line in snapshot.lines() {
        let Some(caps) = RE_AX_STATICTEXT.captures(line.trim()) else {
            continue;
        };
        let raw_text = unescape_ax_text(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
        if let Some(msg) = parse_ax_sidebar_row(&raw_text, now)
            && seen_ids.insert(msg.message_id.clone())
        {
            messages.push(msg);
        }
    }
    messages
}

pub fn extract_attributed_text(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    for marker in [b"NSString".as_slice(), b"NSMutableString".as_slice()] {
        if let Some(idx) = raw.windows(marker.len()).position(|w| w == marker) {
            let tail = &raw[idx + marker.len()..];
            if let Some(plus) = tail.iter().position(|&b| b == b'+')
                && plus <= 16
            {
                let mut pos = plus + 1;
                if pos < tail.len() {
                    let length_byte = tail[pos];
                    pos += 1;
                    let length = if length_byte == 0x81 && pos + 2 <= tail.len() {
                        let l = u16::from_le_bytes([tail[pos], tail[pos + 1]]) as usize;
                        pos += 2;
                        l
                    } else if length_byte == 0x82 && pos + 4 <= tail.len() {
                        let l = u32::from_le_bytes([
                            tail[pos],
                            tail[pos + 1],
                            tail[pos + 2],
                            tail[pos + 3],
                        ]) as usize;
                        pos += 4;
                        l
                    } else {
                        length_byte as usize
                    };
                    if length > 0 && length <= tail.len() - pos {
                        let candidate = String::from_utf8_lossy(&tail[pos..pos + length])
                            .replace('\u{fffc}', "")
                            .trim()
                            .to_string();
                        if !candidate.is_empty() {
                            return candidate;
                        }
                    }
                }
            }
        }
    }
    let mut decoded = String::from_utf8_lossy(raw).replace('\u{fffc}', " ");
    for token in TYPEDSTREAM_TOKENS {
        decoded = decoded.replace(token, " ");
    }
    let printable: String = decoded
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    printable
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn apple_date_to_iso(value: ValueRef<'_>) -> Option<String> {
    let raw = match value {
        // Never round the last nanosecond before a challenge up to its start.
        ValueRef::Integer(ns) if ns.unsigned_abs() >= APPLE_NANO_THRESHOLD_I64 as u64 => {
            let secs = APPLE_EPOCH_UNIX_SECS + ns.div_euclid(1_000_000_000);
            let dt = DateTime::from_timestamp(secs, ns.rem_euclid(1_000_000_000) as u32)?;
            return Some(dt.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string());
        }
        ValueRef::Integer(i) => i as f64,
        ValueRef::Real(f) => f,
        ValueRef::Text(t) => std::str::from_utf8(t).ok()?.parse().ok()?,
        _ => return None,
    };
    if !raw.is_finite() {
        return None;
    }
    let seconds = if raw.abs() >= APPLE_SECOND_MIN && raw.abs() < APPLE_NANO_THRESHOLD {
        raw
    } else {
        raw / 1_000_000_000.0
    };
    let whole = seconds.trunc() as i64;
    let nanos = ((seconds - whole as f64) * 1_000_000_000.0).round() as i64;
    let unix_secs = APPLE_EPOCH_UNIX_SECS.checked_add(whole)?;
    let (adj_secs, adj_nanos) = if nanos < 0 {
        (unix_secs - 1, (1_000_000_000 + nanos) as u32)
    } else if nanos >= 1_000_000_000 {
        (unix_secs + 1, (nanos - 1_000_000_000) as u32)
    } else {
        (unix_secs, nanos as u32)
    };
    let dt = DateTime::from_timestamp(adj_secs, adj_nanos)?;
    Some(dt.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string())
}

fn apple_timestamp_cutoffs(cutoff: DateTime<Utc>) -> (i64, i64) {
    let secs = cutoff.timestamp() - APPLE_EPOCH_UNIX_SECS;
    (secs.saturating_mul(1_000_000_000), secs)
}

fn default_fmu_command() -> Option<PathBuf> {
    if let Ok(env_cmd) = std::env::var("AGENT_AUTOFILL_FMU_COMMAND") {
        let trimmed = env_cmd.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for candidate in ["agy-cua", "fmu"] {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(candidate);
            if is_executable(&p) {
                return Some(p);
            }
        }
    }
    let home = home_dir();
    for dir in [
        home.join(".local/bin"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ] {
        for candidate in ["agy-cua", "fmu"] {
            let p = dir.join(candidate);
            if is_executable(&p) {
                return Some(p);
            }
        }
    }
    let local_script = home.join("Project/agent/scripts/agy-cua");
    if is_executable(&local_script) {
        return Some(local_script);
    }
    None
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.is_file()
            && std::fs::metadata(path)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

fn translate_db_error(detail: &str) -> BrokerError {
    let lower = detail.to_lowercase();
    if [
        "unable to open",
        "authorization denied",
        "permission",
        "not permitted",
        "access is denied",
    ]
    .iter()
    .any(|tok| lower.contains(tok))
    {
        return BrokerError::messages_unavailable(
            "messages_permission_denied",
            "Messages database could not be read directly",
            DB_DENIED_NEXT_ACTION,
        );
    }
    if lower.contains("locked") || lower.contains("busy") {
        return BrokerError::messages_unavailable(
            "messages_busy",
            "Messages database is temporarily busy",
            "Retry in a moment or use the default faster-mac-use AX backend with Messages.app open",
        );
    }
    BrokerError::messages_unavailable(
        "messages_unavailable",
        "Messages database could not be read",
        "Verify Messages is synced on this Mac and rerun 'agent-autofill messages-test'",
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SqliteFileFingerprint {
    ino: u64,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn sqlite_file_fingerprint(path: &Path) -> Option<SqliteFileFingerprint> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let ino = 0;
    Some(SqliteFileFingerprint {
        ino,
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

fn is_closed_wal_sqlite(path: &Path) -> bool {
    if sidecar_path(path, "-wal").exists() || sidecar_path(path, "-shm").exists() {
        return false;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 20];
    if std::io::Read::read_exact(&mut file, &mut header).is_err() {
        return false;
    }
    &header[..16] == b"SQLite format 3\0" && header[18] == 2 && header[19] == 2
}

fn sqlite_immutable_snapshot_stale(path: &Path, before: SqliteFileFingerprint) -> bool {
    if sidecar_path(path, "-wal").exists() || sidecar_path(path, "-shm").exists() {
        return true;
    }
    sqlite_file_fingerprint(path) != Some(before)
}

fn sqlite_readonly_uri(path: &Path, immutable: bool) -> Result<String, BrokerError> {
    let mut uri = url::Url::from_file_path(path)
        .map_err(|()| translate_db_error("invalid database path"))?;
    uri.set_query(Some(if immutable {
        "mode=ro&immutable=1"
    } else {
        "mode=ro"
    }));
    Ok(uri.into())
}

type SnapshotFn = Arc<dyn Fn() -> Result<String, BrokerError> + Send + Sync>;

pub struct MacMessagesAdapter {
    database: PathBuf,
    backend: String,
    fmu_socket: PathBuf,
    fmu_command: Option<PathBuf>,
    snapshot_override: Option<SnapshotFn>,
}

impl MacMessagesAdapter {
    pub fn new(
        database: Option<&str>,
        backend: Option<&str>,
        fmu_socket: Option<PathBuf>,
        fmu_command: Option<PathBuf>,
    ) -> Result<Self, BrokerError> {
        let normalized_backend = backend
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        let normalized_backend = if normalized_backend.is_empty() {
            "auto".to_string()
        } else {
            normalized_backend
        };
        if !matches!(normalized_backend.as_str(), "auto" | "ax" | "db") {
            return Err(BrokerError::Invalid(
                "Messages backend must be auto, ax, or db".into(),
            ));
        }
        let explicit_db = database.map(str::trim).filter(|s| !s.is_empty());
        let resolved_backend = if normalized_backend == "auto" && explicit_db.is_some() {
            "db".to_string()
        } else {
            normalized_backend
        };
        let db_path = match explicit_db {
            Some(p) => expand_user_path(p),
            None => home_dir().join("Library/Messages/chat.db"),
        };
        Ok(Self {
            database: db_path,
            backend: resolved_backend,
            fmu_socket: fmu_socket.unwrap_or_else(default_fmu_socket_path),
            fmu_command,
            snapshot_override: None,
        })
    }

    pub fn with_snapshot_override(mut self, snapshot_fn: SnapshotFn) -> Self {
        self.snapshot_override = Some(snapshot_fn);
        self
    }

    fn query_fmu_cli(&self, request_json: &str) -> Option<String> {
        let cmd = self.fmu_command.clone().or_else(default_fmu_command)?;
        let output = Command::new(cmd).arg(request_json).output().ok()?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !output.status.success() {
            let detail = if !stderr.is_empty() {
                stderr
            } else {
                stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('@') && !l.starts_with('#'))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            if detail.is_empty() {
                return Some(format!(
                    "Error: faster-mac-use exited with status {}",
                    output.status.code().unwrap_or(1)
                ));
            }
            return Some(if detail.starts_with("Error:") {
                detail
            } else {
                format!("Error: {detail}")
            });
        }
        if !stdout.is_empty() {
            return Some(stdout);
        }
        if !stderr.is_empty() {
            return Some(if stderr.starts_with("Error:") {
                stderr
            } else {
                format!("Error: {stderr}")
            });
        }
        None
    }

    fn ax_snapshot(&self) -> Result<String, BrokerError> {
        let raw = if let Some(ref override_fn) = self.snapshot_override {
            override_fn()?
        } else {
            let req = json!({"app": "Messages", "steps": [{"op": "snapshot"}]}).to_string();
            let sock_payload = format!("{req}\n");
            let from_sock = query_fmu_socket(&self.fmu_socket, sock_payload.as_bytes())
                .ok()
                .map(|(resp, _creds)| resp)
                .filter(|s| !s.is_empty());
            match from_sock.or_else(|| self.query_fmu_cli(&req)) {
                Some(data) => data,
                None => {
                    return Err(BrokerError::messages_unavailable(
                        "messages_fmu_unavailable",
                        "faster-mac-use Accessibility engine is unavailable for reading Messages.app",
                        AX_FMU_NEXT_ACTION,
                    ));
                }
            }
        };

        let non_ax_lines: Vec<&str> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('@') && !l.starts_with('#'))
            .collect();
        if !non_ax_lines.is_empty() {
            let diagnostic = non_ax_lines.join("\n");
            let lowered = diagnostic.to_lowercase();
            if lowered.contains("user_stopped") {
                return Err(BrokerError::messages_unavailable(
                    "messages_paused",
                    "faster-mac-use is currently paused by the user",
                    "Click Resume in the faster-mac-use menu bar item, then retry",
                ));
            }
            if lowered.contains("axisprocesstrusted=false")
                || lowered.contains("accessibility permission")
            {
                return Err(BrokerError::messages_unavailable(
                    "messages_accessibility_denied",
                    "macOS Accessibility permission is required for faster-mac-use to read Messages.app",
                    AX_PERMISSION_NEXT_ACTION,
                ));
            }
            if non_ax_lines.iter().any(|l| l.starts_with("Error:"))
                || lowered.contains("not running")
                || lowered.contains("no window")
            {
                if [
                    "not running",
                    "not found",
                    "no window",
                    "cannot find",
                    "could not find",
                ]
                .iter()
                .any(|tok| lowered.contains(tok))
                {
                    return Err(BrokerError::messages_unavailable(
                        "messages_app_not_running",
                        "Messages.app is not open with an accessible window",
                        AX_APP_NEXT_ACTION,
                    ));
                }
                return Err(BrokerError::messages_unavailable(
                    "messages_unavailable",
                    "Messages.app could not be read through faster-mac-use Accessibility",
                    AX_APP_NEXT_ACTION,
                ));
            }
        }
        Ok(raw)
    }

    fn ax_messages(&self) -> Result<Vec<TextMessage>, BrokerError> {
        let snap = self.ax_snapshot()?;
        Ok(parse_ax_messages_snapshot(&snap, None))
    }

    fn run_db_query<T, F>(&self, mut query_fn: F) -> Result<T, BrokerError>
    where
        F: FnMut(&Connection) -> Result<T, BrokerError>,
    {
        match std::fs::metadata(&self.database) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(BrokerError::messages_unavailable(
                    "messages_permission_denied",
                    "Messages database could not be read directly",
                    DB_DENIED_NEXT_ACTION,
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(BrokerError::messages_unavailable(
                    "messages_not_found",
                    format!("Messages database not found: {}", self.database.display()),
                    DB_NOT_FOUND_NEXT_ACTION,
                ));
            }
            Err(err) => return Err(translate_db_error(&err.to_string())),
        }

        let resolved = if self.database.is_absolute() {
            self.database.clone()
        } else {
            std::env::current_dir()
                .map_err(|e| translate_db_error(&e.to_string()))?
                .join(&self.database)
        };
        for _ in 0..3 {
            let before = if is_closed_wal_sqlite(&resolved) {
                Some(sqlite_file_fingerprint(&resolved)
                    .ok_or_else(|| translate_db_error("database snapshot unavailable"))?)
            } else {
                None
            };
            let uri = sqlite_readonly_uri(&resolved, before.is_some())?;
            let result = Connection::open_with_flags(
                &uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_URI,
            )
                .and_then(|conn| {
                    conn.busy_timeout(std::time::Duration::from_secs(5))?;
                    conn.execute_batch("PRAGMA query_only = ON")?;
                    Ok(conn)
                })
                .map_err(|err| translate_db_error(&err.to_string()))
                .and_then(|conn| query_fn(&conn));
            if !before.is_some_and(|b| sqlite_immutable_snapshot_stale(&resolved, b)) {
                return result;
            }
        }
        Err(translate_db_error("database snapshot changed repeatedly"))
    }

    fn table_columns(conn: &Connection, table: &str) -> HashSet<String> {
        let sql = format!("pragma table_info({table})");
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return HashSet::new();
        };
        let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
            return HashSet::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    fn select_clause(conn: &Connection) -> (String, HashSet<String>) {
        let msg_cols = Self::table_columns(conn, "message");
        let chat_cols = Self::table_columns(conn, "chat");
        let attr_expr = if msg_cols.contains("attributedBody") {
            "m.attributedBody"
        } else {
            "NULL"
        };
        let ident_expr = if chat_cols.contains("chat_identifier") {
            "c.chat_identifier"
        } else {
            "NULL"
        };
        let from_me_expr = if msg_cols.contains("is_from_me") {
            "m.is_from_me"
        } else {
            "NULL"
        };
        let cols = format!(
            "m.ROWID,m.text,{attr_expr},h.id,m.date,c.guid,cmj.chat_id,{ident_expr},{from_me_expr}"
        );
        (cols, msg_cols)
    }

    fn row_to_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<TextMessage> {
        let rowid: i64 = row.get(0)?;
        let text: Option<String> = row.get(1)?;
        let attr_body: Option<Vec<u8>> = match row.get_ref(2)? {
            ValueRef::Null => None,
            ValueRef::Blob(b) => Some(b.to_vec()),
            ValueRef::Text(t) => Some(t.to_vec()),
            _ => None,
        };
        let sender: Option<String> = row.get(3)?;
        let sent_at = apple_date_to_iso(row.get_ref(4)?);
        let guid: Option<String> = row.get(5)?;
        let chat_id: Option<i64> = row.get(6)?;
        let chat_identifier: Option<String> = row.get(7)?;
        let is_from_me: Option<i64> = row.get(8)?;

        let clean_text = text
            .as_deref()
            .map(|t| t.replace('\u{fffc}', "").trim().to_string())
            .filter(|s| !s.is_empty());
        let body = match clean_text {
            Some(t) => t,
            None => attr_body
                .as_deref()
                .map(extract_attributed_text)
                .unwrap_or_default(),
        };

        let resolved_sender = if is_from_me == Some(1) {
            "me".to_string()
        } else {
            let direct = sender.as_deref().map(str::trim).unwrap_or("");
            if !direct.is_empty() {
                direct.to_string()
            } else {
                let from_chat = sender_from_chat(chat_identifier.as_deref(), guid.as_deref());
                if !from_chat.is_empty() {
                    from_chat
                } else {
                    "me".to_string()
                }
            }
        };

        let conversation_id = guid
            .filter(|g| !g.is_empty())
            .unwrap_or_else(|| match chat_id {
                Some(id) => format!("chat:{id}"),
                None => "chat:None".to_string(),
            });

        Ok(TextMessage {
            message_id: rowid.to_string(),
            conversation_id,
            sender: resolved_sender,
            body,
            sent_at,
        })
    }

    fn dispatch<T, FA, FD>(&self, ax_fn: FA, db_fn: FD) -> Result<T, BrokerError>
    where
        FA: FnOnce() -> Result<T, BrokerError>,
        FD: FnOnce() -> Result<T, BrokerError>,
    {
        match self.backend.as_str() {
            "ax" => ax_fn(),
            "db" => db_fn(),
            _ => match ax_fn() {
                Ok(v) => Ok(v),
                Err(ax_err @ BrokerError::MessagesUnavailable { .. }) => match db_fn() {
                    Ok(v) => Ok(v),
                    Err(BrokerError::MessagesUnavailable { .. }) => Err(ax_err),
                    Err(other) => Err(other),
                },
                Err(other) => Err(other),
            },
        }
    }

    fn ax_recent(
        &self,
        max_age_seconds: i64,
        conversation_scope: &str,
        sender: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TextMessage>, BrokerError> {
        let now = Utc::now();
        let effective_max_age = (max_age_seconds + 60).max(60) as f64;
        let bounded = limit.clamp(1, 200);
        let mut results = Vec::new();
        for msg in self.ax_messages()? {
            if is_tapback_reaction_body(&msg.body) {
                continue;
            }
            if conversation_scope != "*" && msg.conversation_id != conversation_scope {
                continue;
            }
            if let Some(want_sender) = sender
                && !sender_matches_filter(&msg.sender, want_sender)
            {
                continue;
            }
            let Some(ref raw_ts) = msg.sent_at else {
                continue;
            };
            let Ok(dt) = DateTime::parse_from_rfc3339(raw_ts) else {
                continue;
            };
            let age = (now - dt.with_timezone(&Utc)).num_milliseconds() as f64 / 1000.0;
            if age < -60.0 || age > effective_max_age {
                continue;
            }
            results.push(msg);
            if results.len() >= bounded {
                break;
            }
        }
        Ok(results)
    }

    fn db_recent(
        &self,
        max_age_seconds: i64,
        conversation_scope: &str,
        sender: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TextMessage>, BrokerError> {
        self.run_db_query(|conn| {
            let (cols, msg_cols) = Self::select_clause(conn);
            let cutoff = Utc::now() - Duration::seconds(max_age_seconds.max(1));
            let (cutoff_ns, cutoff_sec) = apple_timestamp_cutoffs(cutoff);

            let mut clauses = vec![format!(
                "(m.date >= ?1 OR (m.date >= ?2 AND m.date < {APPLE_NANO_THRESHOLD_I64}))"
            )];
            let mut params: Vec<rusqlite::types::Value> = vec![
                rusqlite::types::Value::Integer(cutoff_ns),
                rusqlite::types::Value::Integer(cutoff_sec),
            ];
            clauses.push(if msg_cols.contains("is_from_me") {
                "m.is_from_me = 0 AND typeof(m.date) = 'integer'".into()
            } else {
                "0".into()
            });
            if msg_cols.contains("associated_message_type") {
                clauses.push(
                    "(m.associated_message_type = 0 OR m.associated_message_type IS NULL)".into(),
                );
            }
            if conversation_scope != "*" {
                let p1 = params.len() + 1;
                let p2 = params.len() + 2;
                clauses.push(format!("(c.guid=?{p1} or ('chat:' || cmj.chat_id)=?{p2})"));
                params.push(rusqlite::types::Value::Text(conversation_scope.to_string()));
                params.push(rusqlite::types::Value::Text(conversation_scope.to_string()));
            }

            let bounded = limit.clamp(1, 200);
            let mut sql = format!(
                "select {cols} \
                 from message m left join handle h on h.ROWID=m.handle_id \
                 left join chat_message_join cmj on cmj.message_id=m.ROWID \
                 left join chat c on c.ROWID=cmj.chat_id \
                 where {} order by m.date desc",
                clauses.join(" and ")
            );
            if sender.is_none() {
                let pl = params.len() + 1;
                sql.push_str(&format!(" limit ?{pl}"));
                params.push(rusqlite::types::Value::Integer(bounded as i64));
            }

            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| translate_db_error(&e.to_string()))?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params.iter()), Self::row_to_message)
                .map_err(|e| translate_db_error(&e.to_string()))?;

            let mut matches = Vec::new();
            for row in rows {
                let msg = row.map_err(|e| translate_db_error(&e.to_string()))?;
                if msg.body.is_empty() {
                    continue;
                }
                if let Some(want_sender) = sender
                    && !sender_matches_filter(&msg.sender, want_sender)
                {
                    continue;
                }
                matches.push(msg);
                if matches.len() >= bounded {
                    break;
                }
            }
            Ok(matches)
        })
    }

    fn ax_search(
        &self,
        query: &str,
        conversation_scope: &str,
        limit: usize,
    ) -> Result<Vec<TextMessage>, BrokerError> {
        let needle = query.to_lowercase();
        let mut matches = Vec::new();
        for msg in self.ax_messages()? {
            if conversation_scope != "*" && msg.conversation_id != conversation_scope {
                continue;
            }
            let hay = format!("{} {}", msg.body, msg.sender).to_lowercase();
            if hay.contains(&needle) {
                matches.push(msg);
                if matches.len() >= limit {
                    break;
                }
            }
        }
        Ok(matches)
    }

    fn db_search(
        &self,
        query: &str,
        conversation_scope: &str,
        limit: usize,
    ) -> Result<Vec<TextMessage>, BrokerError> {
        self.run_db_query(|conn| {
            let (cols, msg_cols) = Self::select_clause(conn);
            let has_attr = msg_cols.contains("attributedBody");
            let like_pat = format!("%{query}%");
            let mut params: Vec<rusqlite::types::Value> =
                vec![rusqlite::types::Value::Text(like_pat)];

            let where_text = if has_attr {
                "(m.text like ?1 or ((m.text is null or m.text = '') and m.attributedBody is not null))"
            } else {
                "m.text like ?1"
            };
            let mut sql = format!(
                "select {cols} \
                 from message m left join handle h on h.ROWID=m.handle_id \
                 left join chat_message_join cmj on cmj.message_id=m.ROWID \
                 left join chat c on c.ROWID=cmj.chat_id \
                 where {where_text}"
            );
            if conversation_scope != "*" {
                let p1 = params.len() + 1;
                let p2 = params.len() + 2;
                sql.push_str(&format!(
                    " and (c.guid=?{p1} or ('chat:' || cmj.chat_id)=?{p2})"
                ));
                params.push(rusqlite::types::Value::Text(conversation_scope.to_string()));
                params.push(rusqlite::types::Value::Text(conversation_scope.to_string()));
            }
            sql.push_str(" order by m.date desc");
            if !has_attr {
                let pl = params.len() + 1;
                sql.push_str(&format!(" limit ?{pl}"));
                params.push(rusqlite::types::Value::Integer(limit as i64));
            }

            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| translate_db_error(&e.to_string()))?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params.iter()), Self::row_to_message)
                .map_err(|e| translate_db_error(&e.to_string()))?;

            let needle = query.to_lowercase();
            let mut matches = Vec::new();
            for row in rows {
                let msg = row.map_err(|e| translate_db_error(&e.to_string()))?;
                if !has_attr || msg.body.to_lowercase().contains(&needle) {
                    matches.push(msg);
                    if matches.len() >= limit {
                        break;
                    }
                }
            }
            Ok(matches)
        })
    }

    fn ax_get(&self, message_id: &str) -> Result<Option<TextMessage>, BrokerError> {
        for msg in self.ax_messages()? {
            if msg.message_id == message_id {
                return Ok(Some(msg));
            }
        }
        Ok(None)
    }

    fn db_get(&self, message_id: &str) -> Result<Option<TextMessage>, BrokerError> {
        let Ok(row_id) = message_id.parse::<i64>() else {
            return Ok(None);
        };
        self.run_db_query(|conn| {
            let (cols, _) = Self::select_clause(conn);
            let sql = format!(
                "select {cols} \
                 from message m left join handle h on h.ROWID=m.handle_id \
                 left join chat_message_join cmj on cmj.message_id=m.ROWID \
                 left join chat c on c.ROWID=cmj.chat_id where m.ROWID=?1 limit 1"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| translate_db_error(&e.to_string()))?;
            let mut rows = stmt
                .query_map([row_id], Self::row_to_message)
                .map_err(|e| translate_db_error(&e.to_string()))?;
            match rows.next() {
                Some(Ok(msg)) => Ok(Some(msg)),
                Some(Err(e)) => Err(translate_db_error(&e.to_string())),
                None => Ok(None),
            }
        })
    }

    fn ax_list_conversations(&self) -> Result<Vec<Value>, BrokerError> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for msg in self.ax_messages()? {
            if seen.insert(msg.conversation_id.clone()) {
                out.push(json!({
                    "conversation_id": msg.conversation_id,
                    "title": msg.sender,
                    "source": "mac-messages-ax",
                }));
            }
        }
        Ok(out)
    }

    fn db_list_conversations(&self) -> Result<Vec<Value>, BrokerError> {
        self.run_db_query(|conn| {
            let mut stmt = conn
                .prepare("select c.guid,c.ROWID,c.display_name from chat c order by c.ROWID")
                .map_err(|e| translate_db_error(&e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    let guid: Option<String> = row.get(0)?;
                    let rowid: i64 = row.get(1)?;
                    let display_name: Option<String> = row.get(2)?;
                    Ok(json!({
                        "conversation_id": guid.filter(|g| !g.is_empty()).unwrap_or_else(|| format!("chat:{rowid}")),
                        "title": display_name.unwrap_or_default(),
                        "source": "mac-messages",
                    }))
                })
                .map_err(|e| translate_db_error(&e.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| translate_db_error(&e.to_string()))?);
            }
            Ok(out)
        })
    }
}

impl MessageAdapter for MacMessagesAdapter {
    fn check_connection(&self) -> Result<Value, BrokerError> {
        self.dispatch(
            || {
                self.ax_snapshot()?;
                Ok(json!({"status": "ready", "backend": "ax"}))
            },
            || {
                self.run_db_query(|conn| {
                    conn.query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |_| Ok(()))
                        .map_err(|e| translate_db_error(&e.to_string()))?;
                    Ok(json!({"status": "ready", "backend": "db"}))
                })
            },
        )
    }

    fn recent(
        &self,
        max_age_seconds: i64,
        conversation_scope: &str,
        sender: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TextMessage>, BrokerError> {
        self.dispatch(
            || self.ax_recent(max_age_seconds, conversation_scope, sender, limit),
            || self.db_recent(max_age_seconds, conversation_scope, sender, limit),
        )
    }

    fn search(
        &self,
        query: &str,
        conversation_scope: &str,
        limit: usize,
    ) -> Result<Vec<TextMessage>, BrokerError> {
        self.dispatch(
            || self.ax_search(query, conversation_scope, limit),
            || self.db_search(query, conversation_scope, limit),
        )
    }

    fn get(&self, message_id: &str) -> Result<Option<TextMessage>, BrokerError> {
        if self.backend != "db" && message_id.starts_with("ax:") {
            return self.ax_get(message_id);
        }
        self.dispatch(|| self.ax_get(message_id), || self.db_get(message_id))
    }

    fn list_conversations(&self) -> Result<Vec<Value>, BrokerError> {
        self.dispatch(
            || self.ax_list_conversations(),
            || self.db_list_conversations(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_apple_time_never_rounds_up_across_challenge_start() {
        let ns = 800_000_000_000_000_000_i64;
        let timestamp = |n| {
            DateTime::parse_from_rfc3339(&apple_date_to_iso(ValueRef::Integer(n)).unwrap()).unwrap()
        };
        assert_eq!(timestamp(ns) - timestamp(ns - 1), Duration::microseconds(1));
        assert_eq!(timestamp(ns), timestamp(ns + 1));
    }

    #[test]
    fn parses_ax_snapshot_with_flags_and_tapback_detection() {
        let snap = concat!(
            "# Messages\n",
            "@a1 statictext \"729725, Unread, Your GitHub verification code is 491820, Now\"\n",
            "@a2 statictext \"Alice, Liked \u{201c}Your code is 111111\u{201d}, Now\"\n",
        );
        let msgs = parse_ax_messages_snapshot(snap, None);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].sender, "729725");
        assert_eq!(msgs[0].body, "Your GitHub verification code is 491820");
        assert!(!is_tapback_reaction_body(&msgs[0].body));
        assert!(is_tapback_reaction_body(&msgs[1].body));
    }

    #[test]
    fn reads_chat_db_sqlite_with_attributed_body() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("chat.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "create table handle (ROWID integer primary key, id text);
             create table chat (ROWID integer primary key, guid text, display_name text, chat_identifier text);
             create table message (ROWID integer primary key, text text, attributedBody blob, handle_id integer, date integer, is_from_me integer, associated_message_type integer);
             create table chat_message_join (chat_id integer, message_id integer);",
        )
        .unwrap();
        let now_apple_ns = (Utc::now().timestamp() - APPLE_EPOCH_UNIX_SECS) * 1_000_000_000;
        let mut attr = b"streamtyped\x00NSString\x01\x94\x84\x01+".to_vec();
        let msg_text = b"Your Chase code is 738291";
        attr.push(msg_text.len() as u8);
        attr.extend_from_slice(msg_text);
        conn.execute("insert into handle values (1, '+18005551234')", [])
            .unwrap();
        conn.execute(
            "insert into chat values (1, 'SMS;-;+18005551234', 'Chase', '+18005551234')",
            [],
        )
        .unwrap();
        conn.execute(
            "insert into message values (42, NULL, ?1, 1, ?2, 0, 0)",
            rusqlite::params![attr, now_apple_ns],
        )
        .unwrap();
        conn.execute("insert into chat_message_join values (1, 42)", [])
            .unwrap();
        drop(conn);

        let adapter =
            MacMessagesAdapter::new(Some(db_path.to_str().unwrap()), Some("db"), None, None)
                .unwrap();
        let convs = adapter.list_conversations().unwrap();
        assert_eq!(convs.len(), 1);
        assert_eq!(convs[0]["conversation_id"], "SMS;-;+18005551234");
        let recent = adapter.recent(300, "*", Some("8005551234"), 10).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].body, "Your Chase code is 738291");
        let got = adapter.get("42").unwrap().unwrap();
        assert_eq!(got.body, "Your Chase code is 738291");
    }

    #[test]
    fn repeated_closed_checkpoints_retry_schema_and_data_then_fail_if_still_stale() {
        let dir = tempfile::tempdir().unwrap();
        for changes in [2, 3] {
            let path = dir.path().join(format!("checkpoint-{changes}.db"));
            Connection::open(&path).unwrap().execute_batch(
                "pragma journal_mode=wal; create table fixture(old_name integer);"
            ).unwrap();
            let adapter = MacMessagesAdapter::new(path.to_str(), Some("db"), None, None).unwrap();
            let mut attempts = 0;
            let result = adapter.run_db_query(|reader| {
                attempts += 1;
                let count = reader.query_row("select count(value) from fixture", [], |r| r.get::<_, i64>(0));
                if attempts <= changes {
                    let writer = Connection::open(&path).unwrap();
                    if attempts == 1 {
                        writer.execute_batch("alter table fixture rename column old_name to value").unwrap();
                    }
                    writer.execute("insert into fixture values (?1)", [attempts]).unwrap();
                }
                count.map_err(|err| translate_db_error(&err.to_string()))
            });
            assert_eq!(attempts, 3);
            if changes == 2 {
                assert_eq!(result.unwrap(), 2);
            } else {
                assert!(result.is_err());
            }
            assert!(is_closed_wal_sqlite(&path));
        }
    }

    #[test]
    fn closed_wal_db_reads_create_no_sidecars_and_active_wal_stays_visible() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wal_chat.db");
        let now_apple_ns = (Utc::now().timestamp() - APPLE_EPOCH_UNIX_SECS) * 1_000_000_000;
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "pragma journal_mode=wal;
                 create table handle (ROWID integer primary key, id text);
                 create table chat (ROWID integer primary key, guid text, display_name text, chat_identifier text);
                 create table message (ROWID integer primary key, text text, handle_id integer, date integer, is_from_me integer);
                 create table chat_message_join (chat_id integer, message_id integer);
                 insert into handle values (1, 'Care');
                 insert into chat values (1, 'thread', 'Care', 'Care');",
            )
            .unwrap();
            conn.execute(
                "insert into message values (1, 'Care code is 246810', 1, ?1, 0)",
                [now_apple_ns],
            )
            .unwrap();
            conn.execute("insert into chat_message_join values (1, 1)", [])
                .unwrap();
        }
        assert!(!sidecar_path(&db_path, "-wal").exists());
        assert!(!sidecar_path(&db_path, "-shm").exists());
        assert!(is_closed_wal_sqlite(&db_path));

        let adapter =
            MacMessagesAdapter::new(Some(db_path.to_str().unwrap()), Some("db"), None, None)
                .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        let check_res = adapter.check_connection();
        let recent_res = adapter.recent(300, "thread", Some("Care"), 10);
        let search_res = adapter.search("246810", "thread", 10);
        let get_res = adapter.get("1");
        let conv_res = adapter.list_conversations();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        assert_eq!(check_res.unwrap()["backend"], "db");
        assert_eq!(recent_res.unwrap().len(), 1);
        assert_eq!(search_res.unwrap().len(), 1);
        assert_eq!(get_res.unwrap().unwrap().body, "Care code is 246810");
        assert_eq!(conv_res.unwrap().len(), 1);
        assert!(!sidecar_path(&db_path, "-wal").exists());
        assert!(!sidecar_path(&db_path, "-shm").exists());

        // Active uncheckpointed WAL commit MUST remain visible without stale immutable reads.
        let writer = Connection::open(&db_path).unwrap();
        writer.execute_batch("pragma wal_autocheckpoint=0;").unwrap();
        writer
            .execute(
                "insert into message values (2, 'Care code is 135790', 1, ?1, 0)",
                [now_apple_ns + 1_000_000_000],
            )
            .unwrap();
        writer
            .execute("insert into chat_message_join values (1, 2)", [])
            .unwrap();
        assert!(sidecar_path(&db_path, "-wal").exists());
        let active_recent = adapter.recent(300, "thread", Some("Care"), 10).unwrap();
        assert_eq!(active_recent.len(), 2);
        assert_eq!(active_recent[0].body, "Care code is 135790");
        drop(writer);
    }
}
