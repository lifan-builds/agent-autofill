// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Local-first, zero-telemetry GitHub issue reporting (`report_issue` / `report-issue`).
//!
//! Enforces a single fail-fast boundary sanitizer before constructing any draft or
//! invoking `gh issue create`: never silently strips secrets/PII, never touches the
//! encrypted vault or OS Keychain, and requires explicit two-step user confirmation.

use regex::Regex;
use serde_json::{Map, Value, json};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use crate::error::BrokerError;
use crate::keychain::home_dir;
use crate::local::default_database_path;
use crate::mcp::PACKAGE_VERSION;
use crate::peer_auth::default_fmu_socket_path;

pub const GITHUB_REPO: &str = "lifan-builds/agent-autofill";
pub const GITHUB_ISSUES_NEW_BASE: &str =
    "https://github.com/lifan-builds/agent-autofill/issues/new";
pub const AGENT_REPORT_LABEL: &str = "agent-report";

pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
pub const TITLE_MIN_CHARS: usize = 3;
pub const TITLE_MAX_CHARS: usize = 160;
pub const DESCRIPTION_MIN_CHARS: usize = 10;
pub const DESCRIPTION_MAX_CHARS: usize = 4000;
pub const TOOL_NAME_MAX_CHARS: usize = 80;
pub const VERSION_MAX_CHARS: usize = 40;
pub const DIAGNOSTICS_MAX_CHARS: usize = 2000;
pub const MAX_GITHUB_ISSUE_URL_CHARS: usize = 6000;

pub const ISSUE_CATEGORIES: &[&str] = &[
    "bug",
    "wrong_behavior",
    "missing_feature",
    "compatibility",
    "docs",
    "other",
];

const ALLOWED_INPUT_KEYS: &[&str] = &[
    "category",
    "title",
    "description",
    "toolName",
    "version",
    "redactedDiagnostics",
    "confirmedByUser",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedIssueReport {
    pub category: String,
    pub title: String,
    pub description: String,
    pub tool_name: Option<String>,
    pub version: String,
    pub redacted_diagnostics: String,
    pub confirmed_by_user: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveMatch {
    pub code: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhSubmitReceipt {
    pub issue_url: String,
    pub issue_number: Option<u64>,
}

pub trait GhRunner {
    fn is_authenticated(&self) -> bool;
    fn create_issue(
        &self,
        repo: &str,
        title: &str,
        body: &str,
        labels: &[&str],
    ) -> Result<GhSubmitReceipt, String>;
}

pub struct SystemGhRunner;

impl GhRunner for SystemGhRunner {
    fn is_authenticated(&self) -> bool {
        Command::new("gh")
            .args(["auth", "status"])
            .env("GH_PROMPT_DISABLED", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn create_issue(
        &self,
        repo: &str,
        title: &str,
        body: &str,
        labels: &[&str],
    ) -> Result<GhSubmitReceipt, String> {
        let mut cmd = Command::new("gh");
        cmd.args([
            "issue", "create", "--repo", repo, "--title", title, "--body", body,
        ]);
        for label in labels {
            cmd.args(["--label", label]);
        }
        let output = cmd
            .env("GH_PROMPT_DISABLED", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| format!("failed to invoke gh CLI: {err}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let first_line = stderr
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("gh issue create failed");
            return Err(sanitize_home_dirs(first_line));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let url = stdout
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("https://") || l.starts_with("http://"))
            .unwrap_or_else(|| stdout.trim())
            .to_string();
        if url.is_empty() {
            return Err("gh issue create succeeded without returning an issue URL".into());
        }
        let issue_number = parse_issue_number(&url);
        Ok(GhSubmitReceipt {
            issue_url: url,
            issue_number,
        })
    }
}

pub fn parse_issue_number(url: &str) -> Option<u64> {
    let trimmed = url.trim().trim_end_matches('/');
    let (_, tail) = trimmed.rsplit_once("/issues/")?;
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

static RE_TOOL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.:/-]+$").unwrap());

static RE_HOME_UNIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/(?:Users|home)/[A-Za-z0-9._-]+").unwrap());
static RE_HOME_WIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)[A-Za-z]:[/\\]Users[/\\][A-Za-z0-9._-]+").unwrap());

struct SensitiveRule {
    code: &'static str,
    label: &'static str,
    regex: Regex,
}

static SENSITIVE_RULES: LazyLock<Vec<SensitiveRule>> = LazyLock::new(|| {
    vec![
        SensitiveRule {
            code: "private_key",
            label: "private key material",
            regex: Regex::new(r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----").unwrap(),
        },
        SensitiveRule {
            code: "credentialed_uri",
            label: "credentialed connection URI",
            regex: Regex::new(
                r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?|ftps?|sftp|imaps?|smtps?)://[^\s/:@]*:[^\s/@]+@",
            )
            .unwrap(),
        },
        SensitiveRule {
            code: "auth_header",
            label: "Bearer, Basic, or Cookie authorization header",
            regex: Regex::new(
                r"(?i)(?:\b(?:authorization\s*:\s*)?(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}|\b(?:cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n]{4,})",
            )
            .unwrap(),
        },
        SensitiveRule {
            code: "api_key_or_token",
            label: "API key, personal access token, or JWT",
            regex: Regex::new(
                r"(?:\b(?:sk-[A-Za-z0-9_-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|A(?:K|S)IA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|ya29\.[A-Za-z0-9._-]{20,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,})?)\b|(?:^|[^A-Za-z0-9_-])1//[A-Za-z0-9_-]{20,})",
            )
            .unwrap(),
        },
        SensitiveRule {
            code: "keychain_secret_or_label",
            label: "Keychain item label, command, or password",
            regex: Regex::new(
                r#"(?i)(?:\bvault:v\d+\b|\bcom\.lifan-builds\.agent-autofill(?:\.[A-Za-z0-9._-]+)?\b|\b(?:agent-autofill-vault|agent-autofill-db-key|chrome\s+safe\s+storage)\b|\bsecurity\s+(?:find|add|delete)-(?:generic|internet)-password\b|\bkeychain\s+(?:password|passphrase|secret|item(?:\s+label)?|label|account|service)\s*[:=]\s*["']?[^\s"',}\]]{2,}|"?(?:svce|acct|labl|genp)"?\s*<blob>\s*=\s*"[^"]+"|\bpassword\s*:\s*"[^"]{2,}")"#,
            )
            .unwrap(),
        },
        SensitiveRule {
            code: "vault_value",
            label: "vault value, encrypted token, or sensitive credential field",
            regex: Regex::new(
                r#"(?i)(?:\bgAAAAA[A-Za-z0-9_-]{30,}=*\b|\blocal-agent:v\d+:[0-9a-f]{16,}\b|\b(?:aa_tok|af_handle|fill_handle|fmu_handle)_[A-Za-z0-9_-]{8,}\b|(?:"|\b)(?:password|passwd|passphrase|cvv|cvc|security_code|card_number|totp_secret|otp_secret|recovery_code|backup_code|routing_number|account_number|bank_account|secret_value|plaintext_password|client_secret|refresh_token|access_token|agent_token|vault_key|master_key|db_key|encryption_key|fernet_key|handle_id|fill_handle)(?:"|\b)\s*[:=]\s*["']?[^\s"',}\]]{3,}|"values"\s*:\s*\{[^}]{2,}\}|"(?:credential_id|record_id|field_id)"\s*:\s*"[^"]+"[\s\S]{0,200}"value"\s*:\s*"[^"]{2,}"|"value"\s*:\s*"[^"]{2,}"[\s\S]{0,200}"(?:credential_id|record_id|field_id)"\s*:\s*"[^"]+")"#,
            )
            .unwrap(),
        },
        SensitiveRule {
            code: "otp_or_verification_code",
            label: "OTP or verification code",
            regex: Regex::new(
                r"(?i)(?:otpauth://(?:totp|hotp)/[^\s]+|@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s+#\d{4,8}\b|\b(?:otp|one[- ]time(?:\s+pass(?:code|word))?|passcode|2fa|mfa|totp)\s*(?:code|pin|token)?\s*(?:[:=#]|\bis\b)?\s*\b(?:\d{4,8}|\d{3}[-\s]\d{3}|\d{4}[-\s]\d{4})\b|\b(?:verification|verify|auth(?:entication)?|security|login|sign[- ]?in|sms|confirmation)\s+(?:code|pin|passcode|token)\s*(?:[:=#]|\bis\b)?\s*\b(?:\d{4,8}|\d{3}[-\s]\d{3}|\d{4}[-\s]\d{4})\b|\b(?:\d{4,8}|\d{3}-\d{3})\b\s+(?:is\s+(?:your|the)\s+)?(?:otp|verification|security|login|2fa|totp|auth)\s*(?:code|pin)\b)",
            )
            .unwrap(),
        },
        SensitiveRule {
            code: "email_address",
            label: "email address",
            regex: Regex::new(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b").unwrap(),
        },
        SensitiveRule {
            code: "ssn",
            label: "Social Security Number",
            regex: Regex::new(r"(?i)(?:\b\d{3}-\d{2}-\d{4}\b|\bssn\b[^0-9\n]{0,12}\d{9}\b)")
                .unwrap(),
        },
        SensitiveRule {
            code: "phone_number",
            label: "phone number",
            regex: Regex::new(
                r"(?i)(?:(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\b\d{3}[\s.-])\d{3}[\s.-]\d{4}\b|(?:^|[^\w+])\+\d{1,3}(?:[\s.-]?\d){9,14}\b|\b(?:phone|telephone|tel|mobile|cell|sms\s+number)\b[^0-9\n]{0,12}\d{10}\b)",
            )
            .unwrap(),
        },
        SensitiveRule {
            code: "raw_home_path",
            label: "raw user home directory path",
            regex: Regex::new(
                r"(?i)(?:/(?:Users|home)/[A-Za-z0-9._-]+|[A-Za-z]:[/\\]Users[/\\][A-Za-z0-9._-]+)",
            )
            .unwrap(),
        },
    ]
});

fn contains_card_or_account_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let prev_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
        if !prev_alnum && bytes[i].is_ascii_digit() {
            let mut j = i;
            let mut digits = 0usize;
            let mut last_digit_end = i;
            let mut last_was_sep = false;
            while j < len {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    digits += 1;
                    last_digit_end = j + 1;
                    last_was_sep = false;
                    j += 1;
                } else if (b == b' ' || b == b'-') && !last_was_sep {
                    last_was_sep = true;
                    j += 1;
                } else {
                    break;
                }
            }
            let next_alnum = last_digit_end < len && bytes[last_digit_end].is_ascii_alphanumeric();
            if !next_alnum && (13..=19).contains(&digits) {
                return true;
            }
            i = last_digit_end.max(i + 1);
        } else {
            i += 1;
        }
    }
    false
}

/// Detect any secret, PII, raw home path, vault value, OTP, or Keychain data.
/// Never returns the matched substring to avoid leaking sensitive data in errors.
pub fn detect_sensitive_data(text: &str) -> Option<SensitiveMatch> {
    for rule in SENSITIVE_RULES.iter() {
        if rule.regex.is_match(text) {
            return Some(SensitiveMatch {
                code: rule.code,
                label: rule.label,
            });
        }
    }
    if contains_card_or_account_number(text) {
        return Some(SensitiveMatch {
            code: "card_or_account_number",
            label: "13-19 digit payment card or account number",
        });
    }
    None
}

/// Replace local user home directory paths with `~` for auto-generated diagnostics.
pub fn sanitize_home_dirs(text: &str) -> String {
    let mut out = text.to_string();
    let home = home_dir().to_string_lossy().into_owned();
    let home_trimmed = home.trim_end_matches(['/', '\\']);
    if !home_trimmed.is_empty() && home_trimmed != "." && home_trimmed != "~" {
        out = out.replace(home_trimmed, "~");
    }
    let replaced_unix = RE_HOME_UNIX.replace_all(&out, "~");
    RE_HOME_WIN.replace_all(&replaced_unix, "~").into_owned()
}

/// Collect Keychain-free, vault-free local diagnostics with home paths replaced by `~/`.
pub fn default_redacted_diagnostics() -> String {
    let db_path = default_database_path(None);
    let db_display = sanitize_home_dirs(&db_path.to_string_lossy());
    let db_present = db_path.is_file();
    let mut lines = vec![
        format!("runtime=rust version={PACKAGE_VERSION}"),
        format!("os={} arch={}", std::env::consts::OS, std::env::consts::ARCH),
        format!("db={db_display} exists={db_present}"),
    ];
    if cfg!(target_os = "macos") {
        let sock = default_fmu_socket_path();
        let sock_display = sanitize_home_dirs(&sock.to_string_lossy());
        lines.push(format!("fmu_socket={sock_display} present={}", sock.exists()));
    }
    let joined = lines.join("\n");
    truncate_chars(&sanitize_home_dirs(&joined), DIAGNOSTICS_MAX_CHARS)
}

fn has_single_line_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn has_multiline_control(s: &str) -> bool {
    s.bytes().any(|b| {
        matches!(b, 0x00..=0x08 | 0x0b | 0x0c | 0x0e..=0x1f | 0x7f)
    })
}

fn assert_clean_field(field: &str, value: &str) -> Result<(), BrokerError> {
    if let Some(hit) = detect_sensitive_data(value) {
        return Err(BrokerError::validation(
            hit.code,
            Some(field),
            format!(
                "Field \"{field}\" was rejected because it appears to contain {}. Remove all secrets, PII, raw home paths, vault values, OTPs, and Keychain data before retrying.",
                hit.label
            ),
        ));
    }
    Ok(())
}

/// Validate and parse the raw `report_issue` payload once at the external boundary.
pub fn parse_issue_report_input(params: &Map<String, Value>) -> Result<ValidatedIssueReport, BrokerError> {
    let encoded_len = serde_json::to_vec(&Value::Object(params.clone()))
        .map_err(|_| BrokerError::validation("invalid_payload", None, "Invalid JSON payload."))?
        .len();
    if encoded_len > MAX_PAYLOAD_BYTES {
        return Err(BrokerError::validation(
            "payload_too_large",
            None,
            format!(
                "Issue report payload exceeds the {MAX_PAYLOAD_BYTES}-byte (16 KiB) maximum size limit."
            ),
        ));
    }

    for key in params.keys() {
        if !ALLOWED_INPUT_KEYS.contains(&key.as_str()) {
            return Err(BrokerError::validation(
                "unknown_field",
                Some(key),
                format!("Unknown field \"{key}\" is not allowed in report_issue."),
            ));
        }
    }

    let category = match params.get("category") {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if !ISSUE_CATEGORIES.contains(&trimmed) {
                return Err(BrokerError::validation(
                    "invalid_category",
                    Some("category"),
                    format!(
                        "category must be one of: {}.",
                        ISSUE_CATEGORIES.join(", ")
                    ),
                ));
            }
            trimmed.to_string()
        }
        None | Some(Value::Null) => {
            return Err(BrokerError::validation(
                "missing_field",
                Some("category"),
                "category is required.",
            ));
        }
        _ => {
            return Err(BrokerError::validation(
                "invalid_type",
                Some("category"),
                "category must be a string.",
            ));
        }
    };

    let title = match params.get("title") {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            let count = trimmed.chars().count();
            if !(TITLE_MIN_CHARS..=TITLE_MAX_CHARS).contains(&count) {
                return Err(BrokerError::validation(
                    "invalid_length",
                    Some("title"),
                    format!(
                        "title must be between {TITLE_MIN_CHARS} and {TITLE_MAX_CHARS} characters."
                    ),
                ));
            }
            if has_single_line_control(trimmed) {
                return Err(BrokerError::validation(
                    "invalid_format",
                    Some("title"),
                    "title must be a single line without control characters.",
                ));
            }
            trimmed.to_string()
        }
        None | Some(Value::Null) => {
            return Err(BrokerError::validation(
                "missing_field",
                Some("title"),
                "title is required.",
            ));
        }
        _ => {
            return Err(BrokerError::validation(
                "invalid_type",
                Some("title"),
                "title must be a string.",
            ));
        }
    };

    let description = match params.get("description") {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            let count = trimmed.chars().count();
            if !(DESCRIPTION_MIN_CHARS..=DESCRIPTION_MAX_CHARS).contains(&count) {
                return Err(BrokerError::validation(
                    "invalid_length",
                    Some("description"),
                    format!(
                        "description must be between {DESCRIPTION_MIN_CHARS} and {DESCRIPTION_MAX_CHARS} characters."
                    ),
                ));
            }
            if has_multiline_control(trimmed) {
                return Err(BrokerError::validation(
                    "invalid_format",
                    Some("description"),
                    "description contains invalid control characters.",
                ));
            }
            trimmed.to_string()
        }
        None | Some(Value::Null) => {
            return Err(BrokerError::validation(
                "missing_field",
                Some("description"),
                "description is required.",
            ));
        }
        _ => {
            return Err(BrokerError::validation(
                "invalid_type",
                Some("description"),
                "description must be a string.",
            ));
        }
    };

    let tool_name = match params.get("toolName") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            let count = trimmed.chars().count();
            if trimmed.is_empty() || count > TOOL_NAME_MAX_CHARS || !RE_TOOL_NAME.is_match(trimmed) {
                return Err(BrokerError::validation(
                    "invalid_format",
                    Some("toolName"),
                    format!(
                        "toolName must be 1-{TOOL_NAME_MAX_CHARS} characters using letters, digits, '_', '-', '.', ':', or '/'."
                    ),
                ));
            }
            Some(trimmed.to_string())
        }
        _ => {
            return Err(BrokerError::validation(
                "invalid_type",
                Some("toolName"),
                "toolName must be a string.",
            ));
        }
    };

    let version = match params.get("version") {
        None | Some(Value::Null) => PACKAGE_VERSION.to_string(),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                PACKAGE_VERSION.to_string()
            } else {
                if trimmed.chars().count() > VERSION_MAX_CHARS || has_single_line_control(trimmed) {
                    return Err(BrokerError::validation(
                        "invalid_format",
                        Some("version"),
                        format!(
                            "version must be a single line of at most {VERSION_MAX_CHARS} characters."
                        ),
                    ));
                }
                trimmed.to_string()
            }
        }
        _ => {
            return Err(BrokerError::validation(
                "invalid_type",
                Some("version"),
                "version must be a string.",
            ));
        }
    };

    let redacted_diagnostics = match params.get("redactedDiagnostics") {
        None | Some(Value::Null) => default_redacted_diagnostics(),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                default_redacted_diagnostics()
            } else {
                if trimmed.chars().count() > DIAGNOSTICS_MAX_CHARS {
                    return Err(BrokerError::validation(
                        "invalid_length",
                        Some("redactedDiagnostics"),
                        format!(
                            "redactedDiagnostics must be at most {DIAGNOSTICS_MAX_CHARS} characters."
                        ),
                    ));
                }
                if has_multiline_control(trimmed) {
                    return Err(BrokerError::validation(
                        "invalid_format",
                        Some("redactedDiagnostics"),
                        "redactedDiagnostics contains invalid control characters.",
                    ));
                }
                trimmed.to_string()
            }
        }
        _ => {
            return Err(BrokerError::validation(
                "invalid_type",
                Some("redactedDiagnostics"),
                "redactedDiagnostics must be a string.",
            ));
        }
    };

    let confirmed_by_user = match params.get("confirmedByUser") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        _ => {
            return Err(BrokerError::validation(
                "invalid_type",
                Some("confirmedByUser"),
                "confirmedByUser must be a boolean.",
            ));
        }
    };

    assert_clean_field("title", &title)?;
    assert_clean_field("description", &description)?;
    if let Some(ref tn) = tool_name {
        assert_clean_field("toolName", tn)?;
    }
    assert_clean_field("version", &version)?;
    assert_clean_field("redactedDiagnostics", &redacted_diagnostics)?;

    Ok(ValidatedIssueReport {
        category,
        title,
        description,
        tool_name,
        version,
        redacted_diagnostics,
        confirmed_by_user,
    })
}

pub fn render_markdown_body(input: &ValidatedIssueReport) -> String {
    let mut sections = vec![
        format!("### Category\n`{}`", input.category),
        format!("### Description\n{}", input.description),
    ];
    if let Some(ref tool) = input.tool_name {
        sections.push(format!("### Tool\n`{tool}`"));
    }
    sections.push(format!("### Version\n`{}`", input.version));
    sections.push(format!(
        "### Redacted Diagnostics\n```text\n{}\n```",
        input.redacted_diagnostics
    ));
    sections.push(
        "---\n_Drafted locally via `agent-autofill` `report_issue` (zero cloud telemetry; user-confirmed)._"
            .to_string(),
    );
    sections.join("\n\n")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn encode_github_issue_url(title: &str, body: &str, labels_csv: &str) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("title", title);
    ser.append_pair("body", body);
    ser.append_pair("labels", labels_csv);
    format!("{GITHUB_ISSUES_NEW_BASE}?{}", ser.finish())
}

/// Build the prefilled GitHub new-issue URL capped at `MAX_GITHUB_ISSUE_URL_CHARS`.
/// Returns `(url, truncated)`.
pub fn build_github_issue_url(
    title: &str,
    body: &str,
    category: &str,
) -> (String, bool) {
    let labels_csv = format!("{AGENT_REPORT_LABEL},{category}");
    let full = encode_github_issue_url(title, body, &labels_csv);
    if full.len() <= MAX_GITHUB_ISSUE_URL_CHARS {
        return (full, false);
    }

    const SUFFIX: &str =
        "\n\n[Truncated to fit GitHub URL length limit; paste markdownFallback here.]";
    let chars: Vec<char> = body.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    let mut best = encode_github_issue_url(title, SUFFIX.trim_start(), &labels_csv);
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let mut candidate_body: String = chars[..mid].iter().collect();
        candidate_body.push_str(SUFFIX);
        let candidate_url = encode_github_issue_url(title, &candidate_body, &labels_csv);
        if candidate_url.len() <= MAX_GITHUB_ISSUE_URL_CHARS {
            best = candidate_url;
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    (best, true)
}

pub fn execute_report_issue(
    params: &Map<String, Value>,
    gh: &dyn GhRunner,
) -> Result<Value, BrokerError> {
    let validated = parse_issue_report_input(params)?;
    let body = render_markdown_body(&validated);
    let labels = [AGENT_REPORT_LABEL, validated.category.as_str()];
    let (github_issue_url, url_truncated) =
        build_github_issue_url(&validated.title, &body, &validated.category);
    let can_submit_via_gh = gh.is_authenticated();

    let mut draft = Map::new();
    draft.insert("repository".into(), json!(GITHUB_REPO));
    draft.insert("category".into(), json!(validated.category));
    draft.insert("labels".into(), json!(labels));
    draft.insert("title".into(), json!(validated.title));
    draft.insert("body".into(), json!(body));
    if let Some(ref tool) = validated.tool_name {
        draft.insert("toolName".into(), json!(tool));
    }
    draft.insert("version".into(), json!(validated.version));
    draft.insert(
        "redactedDiagnostics".into(),
        json!(validated.redacted_diagnostics),
    );

    if !validated.confirmed_by_user {
        let mut out = Map::new();
        out.insert("status".into(), json!("draft_ready"));
        out.insert(
            "message".into(),
            json!(
                "Draft prepared and verified free of secrets/PII. Review the exact draft with the user, then call report_issue again with confirmedByUser=true to submit via gh (if authenticated) or open githubIssueUrl."
            ),
        );
        out.insert("draft".into(), Value::Object(draft));
        out.insert("githubIssueUrl".into(), json!(github_issue_url));
        out.insert("canSubmitViaGh".into(), json!(can_submit_via_gh));
        out.insert("urlTruncated".into(), json!(url_truncated));
        if url_truncated {
            out.insert("markdownFallback".into(), json!(body));
        }
        return Ok(Value::Object(out));
    }

    if !can_submit_via_gh {
        let mut out = Map::new();
        out.insert("status".into(), json!("manual_submission_required"));
        out.insert("reason".into(), json!("gh_unavailable_or_unauthenticated"));
        out.insert(
            "message".into(),
            json!(
                "GitHub CLI (gh) is not installed or not authenticated. Open githubIssueUrl in your browser to submit the issue, or authenticate with `gh auth login`."
            ),
        );
        out.insert("draft".into(), Value::Object(draft));
        out.insert("githubIssueUrl".into(), json!(github_issue_url));
        out.insert("canSubmitViaGh".into(), json!(false));
        out.insert("urlTruncated".into(), json!(url_truncated));
        if url_truncated {
            out.insert("markdownFallback".into(), json!(body));
        }
        return Ok(Value::Object(out));
    }

    match gh.create_issue(GITHUB_REPO, &validated.title, &body, &labels) {
        Ok(receipt) => {
            let mut out = Map::new();
            out.insert("status".into(), json!("submitted"));
            out.insert("submittedVia".into(), json!("gh"));
            out.insert("issueUrl".into(), json!(receipt.issue_url));
            if let Some(num) = receipt.issue_number {
                out.insert("issueNumber".into(), json!(num));
            }
            out.insert("draft".into(), Value::Object(draft));
            out.insert("githubIssueUrl".into(), json!(github_issue_url));
            out.insert("canSubmitViaGh".into(), json!(true));
            out.insert("urlTruncated".into(), json!(url_truncated));
            if url_truncated {
                out.insert("markdownFallback".into(), json!(body));
            }
            Ok(Value::Object(out))
        }
        Err(gh_err) => {
            let mut out = Map::new();
            out.insert("status".into(), json!("manual_submission_required"));
            out.insert("reason".into(), json!("gh_submit_failed"));
            out.insert(
                "message".into(),
                json!(format!(
                    "Could not create the issue via gh CLI ({gh_err}). Open githubIssueUrl in your browser to submit."
                )),
            );
            out.insert("draft".into(), Value::Object(draft));
            out.insert("githubIssueUrl".into(), json!(github_issue_url));
            out.insert("canSubmitViaGh".into(), json!(true));
            out.insert("urlTruncated".into(), json!(url_truncated));
            if url_truncated {
                out.insert("markdownFallback".into(), json!(body));
            }
            Ok(Value::Object(out))
        }
    }
}

pub fn handle_report_issue(params: &Map<String, Value>) -> Result<Value, BrokerError> {
    execute_report_issue(params, &SystemGhRunner)
}
