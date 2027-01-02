// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Email, macOS Messages, verification-link, and OTP extraction & broker tool methods
//! matching Python `agent_autofill/service_otp.py`.

use chrono::{DateTime, Utc};
use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use unicode_normalization::UnicodeNormalization;
use url::Url;

use crate::broker::Broker;
use crate::email_adapter::{EmailAdapter, OtpMail};
use crate::email_mime::EmailMessage;
use crate::error::BrokerError;
use crate::handles::Delivery;
use crate::secrets::SecretOtp;
use crate::messages_adapter::{
    MessageAdapter, TextMessage, ax_row_id, is_tapback_reaction_body, sender_matches_filter,
};
use crate::scope::{
    bounded_limit, normal_text, normalize_origin_str, now_iso, origin_hostname, origin_matches,
    parse_iso_datetime, registrable_domain,
};

const VERIFICATION_LINK_TRAILING: &[char] = &[
    '.', ',', ';', ':', '!', '?', ')', ']', '}', '>', '\'',
];

#[derive(serde::Deserialize)]
struct Aliases {
    sender_domains: HashMap<String, Vec<String>>,
    brands: HashMap<String, Vec<String>>,
}
static ALIASES: LazyLock<Aliases> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../agent_autofill/otp_aliases.json")).unwrap()
});

const SMS_OTP_BRAND_STOPWORDS: &[&str] = &[
    "and", "app", "auth", "code", "com", "for", "login", "mail", "net", "not", "one", "org", "otp",
    "pin", "sms", "sso", "the", "use", "web", "you", "your",
];

static RE_VERIFICATION_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s<>"']+"#).unwrap());

static RE_CHALLENGE_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$").unwrap()
});

static RE_UNICODE_DASH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{2010}-\u{2015}\u{2212}\u{fe63}\u{ff0d}]").unwrap());

static RE_UNICODE_SPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{00a0}\u{2009}\u{202f}\u{3000}]").unwrap());

static RE_DASH_OR_SPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-\s]+").unwrap());

const AUTH_CODE_VALUE: &str = concat!(
    r"(?<![A-Za-z0-9]-)(?<![A-Za-z0-9])(?:(?:G|FB)-)?",
    r"(\d{4,8}|\d{4}[-\s]\d{4}|\d{3}[-\s]\d{3}|\d{2}[-\s]\d{2}[-\s]\d{2})",
    r"(?!-\d)(?!\d)"
);

const AUTH_CODE_LABEL: &str =
    r"(?:one[\s-]*time|verification|confirmation|security|authentication|login|sign[\s-]*in|2fa|mfa|temporary|access)?[\s-]*(?:code|passcode|otp|pin)";

const AUTH_CODE_CONNECTOR: &str = concat!(
    r"(?:[^0-9.!?()]{0,40}",
    r"(?:\([^)]{0,40}\)[^0-9.!?()]{0,30}",
    r"|(?:valid|expires?)\s+(?:for|in)\s+\d{1,2}\s*(?:min(?:ute)?s?|sec(?:ond)?s?|hrs?|hours?)[^0-9.!?]{0,30})?)"
);

static RE_AUTH_CODE_WEBOTP: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(r"(?i)(?:^|\n)\s*@([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)\s+#(\d{4,8})(?!\d)")
        .unwrap()
});

static RE_AUTH_CODE_PREFIXED: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(concat!(
        r"(?<![A-Za-z0-9]-)(?<![A-Za-z0-9])(?:G|FB)-",
        r"(\d{4,8}|\d{4}[-\s]\d{4}|\d{3}[-\s]\d{3}|\d{2}[-\s]\d{2}[-\s]\d{2})",
        r"(?!-\d)(?!\d)"
    ))
    .unwrap()
});

static RE_AUTH_CODE_AFTER_LABEL: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(&format!(
        r"(?i)\b{AUTH_CODE_LABEL}\b{AUTH_CODE_CONNECTOR}{AUTH_CODE_VALUE}"
    ))
    .unwrap()
});

static RE_AUTH_CODE_BEFORE_LABEL: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(&format!(
        r"(?i){AUTH_CODE_VALUE}(?:\s+is\s+(?:your\s+)?(?:[A-Za-z][A-Za-z0-9 ._-]{{0,50}}?\s+)?|[^A-Za-z0-9]{{0,40}}){AUTH_CODE_LABEL}\b"
    ))
    .unwrap()
});

static RE_AUTH_CODE_BRANDED: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(&format!(
        r"(?i)\byour\s+[A-Za-z][A-Za-z0-9 ._-]{{0,80}}?\b(?:code|passcode|otp|pin)\b{AUTH_CODE_CONNECTOR}{AUTH_CODE_VALUE}"
    ))
    .unwrap()
});

static RE_AUTH_CODE_ACTION: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(&format!(
        r"(?i)\b(?:use|enter|input)\s+{AUTH_CODE_VALUE}\s+(?:to\s+(?:verify|confirm|sign[\s-]*in|log[\s-]*in|authenticate|complete)|as\s+your)\b"
    ))
    .unwrap()
});

static RE_AUTH_CODE_ALPHANUMERIC: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(concat!(
        r"(?i)\b(?:one[\s-]*time|verification|confirmation|security|authentication|login|sign[\s-]*in|2fa|mfa|temporary|access)[\s-]*(?:code|passcode|otp)\b",
        r"(?:\s+is|\s*[:=])\s*",
        r"(?<![A-Za-z0-9-])([A-Za-z0-9]{5,10}|[A-Za-z0-9]{3,4}-[A-Za-z0-9]{3,4})(?![A-Za-z0-9-])"
    ))
    .unwrap()
});

static RE_AUTH_CODE_INTL: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(&format!(
        r"(?i)(?:\bc[oó]digo(?:\s+(?:de\s+)?(?:verificaci[oó]n|verifica[çc][aã]o|seguridad|seguran[çc]a|acceso|inicio|confirmaci[oó]n))?\b|\bcodice(?:\s+di\s+(?:verifica|sicurezza|accesso))?\b|\b(?:bestätigungs|sicherheits|verifizierungs|anmelde|einmal|zugangs)code\b|код\s+(?:подтверждения|безопасности|входа|доступа)|одноразовый\s+код){AUTH_CODE_CONNECTOR}{AUTH_CODE_VALUE}"
    ))
    .unwrap()
});

static RE_AUTH_CODE_CJK_AFTER: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(&format!(
        r"(?:验证码|驗證碼|动态密码|動態密碼|校验码|校驗碼|安全码|安全碼|一次性密码|一次性密碼|認証コード|確認コード|ワンタイムパスワード|セキュリティコード|인증번호|인증\s*코드|확인코드|보안코드)[^0-9.!?。！？]{{0,20}}{AUTH_CODE_VALUE}"
    ))
    .unwrap()
});

static RE_AUTH_CODE_CJK_BEFORE: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(&format!(
        r"{AUTH_CODE_VALUE}[^0-9.!?。！？]{{0,12}}(?:验证码|驗證碼|动态密码|動態密碼|校验码|校驗碼|安全码|安全碼|認証コード|確認コード|인증번호|확인코드)"
    ))
    .unwrap()
});

static RE_GOOGLE_SMS_PREFIX: LazyLock<FancyRegex> =
    LazyLock::new(|| FancyRegex::new(r"(?<![A-Za-z0-9])G-(\d{4,8})(?!\d)").unwrap());

static RE_UNLABELED_CODE: LazyLock<FancyRegex> =
    LazyLock::new(|| FancyRegex::new(r"(?<![A-Za-z0-9]-)\b(\d{4,8})\b(?!-\d)").unwrap());

static NON_OTP_NOISE_PATTERNS: LazyLock<Vec<FancyRegex>> = LazyLock::new(|| {
    vec![
        FancyRegex::new(
            r"(?i)\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+\d{1,2},?\s+(?:19|20)\d{2}\b",
        )
        .unwrap(),
        FancyRegex::new(
            r"(?i)\b\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?,?\s+(?:19|20)\d{2}\b",
        )
        .unwrap(),
        FancyRegex::new(r"\b(?:19|20)\d{2}[-/.]\d{1,2}[-/.]\d{1,2}\b").unwrap(),
        FancyRegex::new(r"\b\d{1,2}[-/.]\d{1,2}[-/.](?:19|20)\d{2}\b").unwrap(),
        FancyRegex::new(r"(?i)(?:©|\(c\)|copyright)\s*(?:19|20)\d{2}\b").unwrap(),
        FancyRegex::new(
            r"(?i)\b(?:order|invoice|inv|sku|po|tracking|case|ticket|ref|reference|zip|postal(?:\s+code)?|suite|ext|phone|tel|call)\b\s*(?:#|no\.?|number|:)?\s*[A-Za-z0-9-]{4,24}",
        )
        .unwrap(),
        FancyRegex::new(r"\b(?!(?:G|FB)-)[A-Za-z]{2,8}-\d{3,10}\b").unwrap(),
    ]
});

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn parse_max_age_seconds(value: Option<&Value>) -> Result<i64, BrokerError> {
    let parsed = match value {
        None | Some(Value::Null) => 300,
        Some(Value::Bool(_)) => {
            return Err(BrokerError::Invalid(
                "max_age_seconds must be an integer".into(),
            ));
        }
        Some(Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| BrokerError::Invalid("max_age_seconds must be an integer".into()))?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| BrokerError::Invalid("max_age_seconds must be an integer".into()))?,
        _ => {
            return Err(BrokerError::Invalid(
                "max_age_seconds must be an integer".into(),
            ));
        }
    };
    if !(1..=3600).contains(&parsed) {
        return Err(BrokerError::Invalid(
            "max_age_seconds must be between 1 and 3600 seconds".into(),
        ));
    }
    Ok(parsed)
}

fn normalize_otp_origin_policy(value: Option<&Value>) -> Result<String, BrokerError> {
    match value {
        None | Some(Value::Null) => Ok("target-origin".into()),
        Some(Value::String(s)) => {
            let p = s.trim().to_ascii_lowercase();
            if p == "target-origin" || p == "mailbox-read" {
                Ok(p)
            } else {
                Err(BrokerError::Invalid(
                    "origin_policy must be target-origin or mailbox-read".into(),
                ))
            }
        }
        _ => Err(BrokerError::Invalid(
            "origin_policy must be target-origin or mailbox-read".into(),
        )),
    }
}

fn normalize_messages_otp_origin_policy(value: Option<&Value>) -> Result<String, BrokerError> {
    match value {
        None | Some(Value::Null) => Ok("target-origin".into()),
        Some(Value::String(s)) => {
            let p = s.trim().to_ascii_lowercase();
            if p == "target-origin" || p == "messages-read" {
                Ok(p)
            } else {
                Err(BrokerError::Invalid(
                    "origin_policy must be target-origin or messages-read".into(),
                ))
            }
        }
        _ => Err(BrokerError::Invalid(
            "origin_policy must be target-origin or messages-read".into(),
        )),
    }
}

/// Extract RFC 2822 email addresses from a From header (rejecting multiple addresses or spoofed display names).
fn extract_header_addresses(sender: &str) -> Vec<String> {
    let mut addrs = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_depth = 0usize;
    let mut paren_depth = 0usize;

    let mut segments = Vec::new();
    for ch in sender.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            current.push(ch);
            escaped = true;
            continue;
        }
        match ch {
            '"' if paren_depth == 0 => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            '(' if !in_quotes => {
                paren_depth += 1;
            }
            ')' if !in_quotes && paren_depth > 0 => {
                paren_depth -= 1;
            }
            '<' if !in_quotes && paren_depth == 0 => {
                angle_depth += 1;
                current.push(ch);
            }
            '>' if !in_quotes && paren_depth == 0 && angle_depth > 0 => {
                angle_depth -= 1;
                current.push(ch);
            }
            ',' if !in_quotes && paren_depth == 0 && angle_depth == 0 => {
                segments.push(std::mem::take(&mut current));
            }
            _ => {
                if paren_depth == 0 {
                    current.push(ch);
                }
            }
        }
    }
    if !current.trim().is_empty() {
        segments.push(current);
    }

    for seg in segments {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>'))
            && lt < gt
        {
            let inner = trimmed[lt + 1..gt].trim();
            if !inner.is_empty() {
                addrs.push(inner.to_string());
                continue;
            }
        }
        // Bare address without angle brackets (reject if display name outside quotes contains @)
        let mut stripped = String::new();
        let mut q = false;
        let mut esc = false;
        for ch in trimmed.chars() {
            if esc {
                esc = false;
                continue;
            }
            if ch == '\\' && q {
                esc = true;
                continue;
            }
            if ch == '"' {
                q = !q;
                continue;
            }
            if !q {
                stripped.push(ch);
            }
        }
        let tokens: Vec<&str> = stripped.split_whitespace().collect();
        if tokens.len() == 1 && tokens[0].contains('@') {
            addrs.push(tokens[0].to_string());
        } else if !tokens.is_empty() {
            // Multiple unquoted tokens without angle brackets: not a clean single addr-spec
            let at_tokens: Vec<&str> = tokens.into_iter().filter(|t| t.contains('@')).collect();
            for t in at_tokens {
                addrs.push(t.to_string());
            }
        }
    }
    addrs
}

pub fn otp_sender_matches(sender: &str, target_origin: &str) -> bool {
    sender_matches(sender, target_origin, &[])
}

fn sender_matches(sender: &str, target_origin: &str, learned: &[String]) -> bool {
    let addresses = extract_header_addresses(sender);
    if addresses.len() != 1 {
        return false;
    }
    let address = &addresses[0];
    let parts: Vec<&str> = address.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return false;
    }
    let domain = parts[1].to_ascii_lowercase();
    let Ok(host) = origin_hostname(target_origin) else {
        return false;
    };
    if domain == host || learned.contains(&domain) {
        return true;
    }
    ALIASES.sender_domains
        .get(host.as_str())
        .is_some_and(|aliases| aliases.contains(&domain))
}

pub fn extract_webotp_bindings(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for cap in RE_AUTH_CODE_WEBOTP.captures_iter(body).flatten() {
        if let (Some(dom), Some(code)) = (cap.get(1), cap.get(2)) {
            out.push((
                dom.as_str().trim().trim_end_matches('.').to_ascii_lowercase(),
                code.as_str().to_string(),
            ));
        }
    }
    out
}

pub fn messages_otp_matches_target(sender: &str, body: &str, target_origin: &str) -> bool {
    sms_matches(sender, body, target_origin, &[])
}

fn sms_matches(sender: &str, body: &str, target_origin: &str, learned: &[String]) -> bool {
    let Ok(host) = origin_hostname(target_origin) else {
        return false;
    };
    let reg_domain = registrable_domain(&host);
    let mut allowed_domains: HashSet<String> = HashSet::new();
    allowed_domains.insert(host.clone());
    if let Some(ref rd) = reg_domain {
        allowed_domains.insert(rd.clone());
    }
    if let Some(aliases) = ALIASES.sender_domains.get(host.as_str()) {
        for a in aliases {
            allowed_domains.insert((*a).to_string());
        }
    }
    if let Some(ref rd) = reg_domain
        && let Some(aliases) = ALIASES.sender_domains.get(rd.as_str())
    {
        for a in aliases {
            allowed_domains.insert((*a).to_string());
        }
    }

    let bindings = extract_webotp_bindings(body);
    if !bindings.is_empty() {
        for (bound_domain, _) in bindings {
            if allowed_domains.contains(&bound_domain) {
                return true;
            }
            if let Some(ref rd) = reg_domain
                && registrable_domain(&bound_domain).as_deref() == Some(rd.as_str())
            {
                return true;
            }
        }
        return false;
    }

    let combined = format!("{sender}\n{body}");
    for m in RE_VERIFICATION_LINK.find_iter(&combined) {
        let cleaned_url = m.as_str().trim_end_matches(VERIFICATION_LINK_TRAILING);
        if let Ok(parsed) = Url::parse(cleaned_url)
            && let Some(url_host_raw) = parsed.host_str()
        {
            let url_host = url_host_raw.trim_end_matches('.').to_ascii_lowercase();
            if url_host.is_empty() {
                continue;
            }
            if allowed_domains.contains(&url_host)
                || reg_domain
                    .as_deref()
                    .is_some_and(|rd| registrable_domain(&url_host).as_deref() == Some(rd))
            {
                return true;
            }
        }
    }

    let without_urls = RE_VERIFICATION_LINK.replace_all(&combined, " ");
    for domain in &allowed_domains {
        let pat = format!(
            r"(?i)(?<![A-Za-z0-9./-]){}(?![A-Za-z0-9-]|(?:\.[A-Za-z0-9-]))",
            regex::escape(domain)
        );
        if let Ok(re) = FancyRegex::new(&pat)
            && re.is_match(&without_urls).unwrap_or(false)
        {
            return true;
        }
    }

    let mut keywords: HashSet<String> = learned.iter().cloned().collect();
    if let Some(aliases) = ALIASES.brands.get(host.as_str()) {
        for a in aliases {
            keywords.insert((*a).to_string());
        }
    }
    if let Some(ref rd) = reg_domain {
        if let Some(aliases) = ALIASES.brands.get(rd.as_str()) {
            for a in aliases {
                keywords.insert((*a).to_string());
            }
        }
        let primary_label = rd.split('.').next().unwrap_or("");
        if primary_label.len() >= 3 && !SMS_OTP_BRAND_STOPWORDS.contains(&primary_label) {
            keywords.insert(primary_label.to_string());
        }
    }
    if reg_domain.as_deref() == Some("google.com")
        && RE_GOOGLE_SMS_PREFIX.is_match(body).unwrap_or(false)
    {
        return true;
    }
    for keyword in &keywords {
        let pat = format!(
            r"(?i)(?<![A-Za-z0-9]){}(?![A-Za-z0-9])",
            regex::escape(keyword)
        );
        if let Ok(re) = FancyRegex::new(&pat)
            && re.is_match(&without_urls).unwrap_or(false)
        {
            return true;
        }
    }
    false
}

pub fn normalize_otp_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mapped: String = text
        .chars()
        .map(|ch| {
            let cp = ch as u32;
            if (0xFF01..=0xFF5E).contains(&cp) {
                char::from_u32(cp - 0xFEE0).unwrap_or(ch)
            } else {
                ch
            }
        })
        .collect();
    let mapped = RE_UNICODE_DASH.replace_all(&mapped, "-");
    RE_UNICODE_SPACE.replace_all(&mapped, " ").into_owned()
}

fn normalize_code_digits(raw: &str) -> String {
    let cleaned: String = raw.nfkc().collect();
    RE_DASH_OR_SPACE
        .replace_all(&cleaned, "")
        .to_ascii_uppercase()
}

pub fn extract_labeled_auth_codes(text: &str) -> Vec<String> {
    let normalized = normalize_otp_text(text);
    let bindings = extract_webotp_bindings(&normalized);
    if !bindings.is_empty() {
        return dedup_preserve_order(
            bindings
                .into_iter()
                .map(|(_, code)| normalize_code_digits(&code))
                .collect(),
        );
    }
    let mut labeled = Vec::new();
    for pattern in [
        &*RE_AUTH_CODE_AFTER_LABEL,
        &*RE_AUTH_CODE_BEFORE_LABEL,
        &*RE_AUTH_CODE_BRANDED,
        &*RE_AUTH_CODE_ACTION,
        &*RE_AUTH_CODE_INTL,
        &*RE_AUTH_CODE_CJK_AFTER,
        &*RE_AUTH_CODE_CJK_BEFORE,
        &*RE_AUTH_CODE_PREFIXED,
    ] {
        for cap in pattern.captures_iter(&normalized).flatten() {
            if let Some(m) = cap.get(1) {
                labeled.push(normalize_code_digits(m.as_str()));
            }
        }
    }
    if labeled.is_empty() {
        for cap in RE_AUTH_CODE_ALPHANUMERIC.captures_iter(&normalized).flatten() {
            if let Some(m) = cap.get(1) {
                let raw_tok = m.as_str();
                let compact = normalize_code_digits(raw_tok);
                if raw_tok == raw_tok.to_uppercase()
                    && compact.chars().any(char::is_alphabetic)
                    && compact.chars().any(char::is_numeric)
                {
                    labeled.push(compact);
                }
            }
        }
    }
    dedup_preserve_order(labeled)
}

pub fn extract_unlabeled_auth_codes(text: &str) -> Vec<String> {
    let mut scrubbed = normalize_otp_text(text);
    for pattern in NON_OTP_NOISE_PATTERNS.iter() {
        scrubbed = pattern.replace_all(&scrubbed, " ").into_owned();
    }
    let mut out = Vec::new();
    for cap in RE_UNLABELED_CODE.captures_iter(&scrubbed).flatten() {
        if let Some(m) = cap.get(1) {
            out.push(m.as_str().to_string());
        }
    }
    dedup_preserve_order(out)
}

pub fn extract_auth_codes(body: &str) -> Vec<String> {
    let labeled = extract_labeled_auth_codes(body);
    if !labeled.is_empty() {
        return labeled;
    }
    extract_unlabeled_auth_codes(body)
}

pub fn extract_email_auth_codes(subject: &str, body: &str) -> Vec<String> {
    let body_labeled = extract_labeled_auth_codes(body);
    if !body_labeled.is_empty() {
        return body_labeled;
    }
    let subject_labeled = extract_labeled_auth_codes(subject);
    if !subject_labeled.is_empty() {
        return subject_labeled;
    }
    let body_bare = extract_unlabeled_auth_codes(body);
    if !body_bare.is_empty() {
        return body_bare;
    }
    extract_unlabeled_auth_codes(subject)
}

fn message_received_at(raw: Option<&str>) -> Option<DateTime<Utc>> {
    let s = raw?;
    parse_iso_datetime(s)
}

// Keep only what selection needs across retries, never entire message bodies.
#[derive(Clone)]
pub struct OtpEmail {
    pub(crate) message_id: String,
    account_id: String,
    sender: String,
    received_at: Option<String>,
    pub(crate) timestamp: Option<DateTime<Utc>>,
    pub(crate) codes: Vec<SecretOtp>,
}

impl From<EmailMessage> for OtpEmail {
    fn from(message: EmailMessage) -> Self {
        let timestamp = message_received_at(message.received_at.as_deref());
        Self::new(message, timestamp)
    }
}

impl OtpEmail {
    pub(crate) fn new(message: EmailMessage, timestamp: Option<DateTime<Utc>>) -> Self {
        Self {
            timestamp,
            message_id: message.message_id,
            account_id: message.account_id,
            sender: message.sender,
            received_at: message.received_at,
            codes: extract_email_auth_codes(&message.subject, &message.body)
                .into_iter()
                .map(SecretOtp::new)
                .collect(),
        }
    }
}

// Only an empty selection is retryable. A mismatch or an expired code is final.
pub(crate) fn select_email_auth_code(
    messages: Vec<OtpEmail>,
    account_id: &str,
    target_origin: Option<&str>,
    max_age_seconds: i64,
    domains: &[String],
) -> Result<Option<(OtpEmail, SecretOtp)>, BrokerError> {
    let now = Utc::now();
    let max_age = chrono::Duration::seconds(max_age_seconds);
    let mut candidates: Vec<(OtpEmail, SecretOtp, DateTime<Utc>)> = Vec::new();
    let mut stale = false;
    let mut unmatched = false;

    for mut m in messages {
        if m.account_id != account_id {
            return Err(BrokerError::Invalid(
                "Email message belongs to a different mailbox".into(),
            ));
        }
        let Some(received_at) = m.timestamp else {
            continue;
        };
        let age = now - received_at;
        if age < chrono::Duration::zero() || age > chrono::Duration::hours(1) {
            continue;
        }
        let codes = std::mem::take(&mut m.codes);
        if codes.is_empty() {
            continue;
        }
        if target_origin.is_some_and(|target| !sender_matches(&m.sender, target, domains)) {
            unmatched = unmatched || age <= max_age;
            continue;
        }
        if age > max_age {
            stale = true;
            continue;
        }
        for code in codes {
            candidates.push((m.clone(), code, received_at));
        }
    }

    if candidates.is_empty() {
        if stale {
            return Err(BrokerError::auth_code(
                "otp_stale",
                "Only expired authentication codes were found",
                "Request a new code on the website, then retry",
            ));
        }
        if unmatched {
            return Err(BrokerError::auth_code(
                "otp_service_mismatch",
                "No recent code matched the target service",
                "Verify the service's sender domain; complete sign-in manually if it is unsupported",
            ));
        }
        return Ok(None);
    }

    let newest_received_at = candidates.iter().map(|c| c.2).max().unwrap();
    let newest: Vec<_> = candidates
        .into_iter()
        .filter(|c| c.2 == newest_received_at)
        .collect();
    if newest.len() != 1 {
        return Err(BrokerError::auth_code(
            "otp_ambiguous",
            "No unambiguous recent authentication code",
            "Complete verification manually or request one new code; do not guess",
        ));
    }
    let (msg, code, _) = newest.into_iter().next().unwrap();
    Ok(Some((msg, code)))
}

pub(crate) fn poll_with<T>(
    wait: u64,
    clock: impl Fn() -> u64,
    sleep: impl Fn(u64),
    mut attempt: impl FnMut() -> Result<T, BrokerError>,
) -> Result<T, BrokerError> {
    let mut elapsed = 0;
    for step in [1, 2, 4, 7, 11, 16, 22, 29, 30] {
        let result = attempt();
        if !matches!(&result, Err(BrokerError::AuthCode { retryable: true, .. })) {
            return result;
        }
        let used = elapsed.max(clock());
        if used >= wait {
            return result;
        }
        let delay = (step.min(wait) - elapsed).min(wait - used);
        sleep(delay);
        crate::telemetry::otp_retry();
        elapsed += delay;
    }
    attempt()
}

impl Broker {
    fn learned(&self, target: Option<&str>, kind: &str) -> Result<Vec<String>, BrokerError> {
        let Some(origin) = target else {
            return Ok(Vec::new());
        };
        let row = self.store.get("otp-sender-alias", &sha256_hex(origin))?;
        Ok(crate::scope::value_string_vec(
            row.as_ref().and_then(|v| v.get(kind)),
        ))
    }

    fn poll(
        &self,
        params: &Map<String, Value>,
        mut attempt: impl FnMut() -> Result<Value, BrokerError>,
    ) -> Result<Value, BrokerError> {
        let wait = match params.get("wait_seconds") {
            None => 15,
            Some(v) => v
                .as_i64()
                .ok_or_else(|| BrokerError::Invalid("wait_seconds must be an integer".into()))?
                .clamp(0, 30) as u64,
        };
        let fp = self.store.connection_fingerprint()?;
        let start = std::time::Instant::now();
        poll_with(
            wait,
            || start.elapsed().as_secs(),
            |s| std::thread::sleep(std::time::Duration::from_secs(s)),
            || {
                if self.store.connection_fingerprint()? != fp {
                    return Err(BrokerError::Invalid(
                        "Source changed during authentication".into(),
                    ));
                }
                attempt()
            },
        )
    }

    pub fn request_otp(
        &self,
        agent: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let delivery = crate::handles::Delivery::parse(params)?;
        let origin = crate::scope::normalize_origin(params.get("target_origin"), "target_origin")?;
        let purpose = normal_text(params.get("purpose"), "purpose", true, true)?;
        let channels: Vec<String> = match params.get("channels") {
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|_| BrokerError::Invalid("invalid OTP channels".into()))?,
            None => ["totp", "messages", "email"].map(String::from).to_vec(),
        };
        if channels.is_empty()
            || channels
                .iter()
                .any(|c| !matches!(c.as_str(), "totp" | "messages" | "email"))
        {
            return Err(BrokerError::Invalid("invalid OTP channels".into()));
        }
        let recipient = params.get("recipient").filter(|v| !v.is_null());
        if recipient.is_some() {
            normal_text(recipient, "recipient", true, true)?;
        }
        let mut options = json!({"target_origin":origin,"purpose":purpose});
        if channels.iter().any(|c| c == "totp") {
            let matches = self.match_credentials(json!({"target_origin":origin,"limit":100}).as_object().unwrap())?;
            let mut ids = matches.iter().filter(|m| {
                m["has_totp"] == true
                    && recipient.is_none_or(|v| {
                        v.as_str().is_some_and(|s| {
                            s.eq_ignore_ascii_case(m["username"].as_str().unwrap_or_default())
                        })
                    })
            });
            if let Some(row) = ids.next() {
                if ids.next().is_some() {
                    return Err(BrokerError::auth_code(
                        "otp_ambiguous",
                        "Multiple TOTP credentials",
                        "Select a credential",
                    ));
                }
                let mut args = params.clone();
                args.insert("credential_id".into(), row["credential_id"].clone());
                crate::telemetry::otp_attempt("totp");
                return self.request_totp_code(agent, &args);
            }
        }
        let mut selected = Vec::new();
        for c in &channels {
            match c.as_str() {
                "messages"
                    if !self.message_adapters.is_empty() || !self.memory_texts.is_empty() =>
                {
                    options["source_id"] = json!(self.resolve_messages_source(None)?.0);
                    if !selected.contains(&"messages") {
                        selected.push("messages")
                    }
                }
                "email" if !self.email_adapters.is_empty() || !self.memory_emails.is_empty() => {
                    let accounts: HashSet<_> = self
                        .email_adapters
                        .keys()
                        .chain(self.memory_emails.keys())
                        .collect();
                    if recipient.is_some() {
                        options["account_id"] = json!(self.resolve_email_account(recipient)?);
                    } else if accounts.len() == 1 {
                        options["account_id"] = json!(accounts.into_iter().next().unwrap());
                    } else {
                        continue;
                    }
                    if !selected.contains(&"email") {
                        selected.push("email")
                    }
                }
                _ => {}
            }
        }
        if selected.is_empty() {
            return Err(BrokerError::Invalid(
                "No unique OTP source. Specify recipient or credential.".into(),
            ));
        }
        let args = options.as_object().unwrap();
        let mut mail = OtpMail::default();
        let mut sms_floor: Option<DateTime<Utc>> = None;
        self.poll(params, || {
            let mut mismatch = None;
            let mut stale_sms = None;
            let mut sms_unavailable = None;
            let mut missing = false;
            for channel in &selected {
                crate::telemetry::otp_attempt(channel);
                let result = if *channel == "messages" {
                    self.messages_once(agent, args, None, &delivery, &mut sms_floor)
                } else {
                    self.email_once(agent, args, &mut mail, &delivery, &mut sms_floor)
                };
                match result {
                    Err(BrokerError::AuthCode { ref reason, .. })
                        if *channel == "messages"
                            && (reason == "otp_stale" || reason == "otp_consumed") =>
                    {
                        stale_sms = Some(result)
                    }
                    Err(BrokerError::AuthCode { ref reason, .. })
                        if *channel == "messages" && reason == "otp_timestamp_unavailable" =>
                    {
                        sms_unavailable = Some(result)
                    }
                    Err(BrokerError::AuthCode { ref reason, .. }) if reason == "otp_not_found" => {
                        missing = true
                    }
                    Err(BrokerError::AuthCode { ref reason, .. })
                        if reason == "otp_service_mismatch" =>
                    {
                        mismatch = Some(result)
                    }
                    _ => return result,
                }
            }
            if let Some(error) = stale_sms {
                return error;
            }
            if !missing && let Some(error) = mismatch {
                return error;
            }
            if !missing && let Some(error) = sms_unavailable {
                return error;
            }
            Err(BrokerError::auth_code(
                "otp_not_found",
                "No recent code found",
                "Check delivery on the site",
            ))
        })
    }

    fn ensure_email_source(&self, account_id: &str) -> Result<Option<Arc<dyn EmailAdapter>>, BrokerError> {
        if self.removed_email_sources.contains(account_id) {
            return Err(BrokerError::Invalid(
                "email account is not configured".into(),
            ));
        }
        if self.unavailable_email_sources.contains(account_id) {
            return Err(BrokerError::Invalid(
                "email source is unavailable; run email-test".into(),
            ));
        }
        if let Some(adapter) = self.email_adapters.get(account_id) {
            return Ok(Some(Arc::clone(adapter)));
        }
        if self.memory_emails.contains_key(account_id) {
            let kind = self
                .sources
                .get(account_id)
                .and_then(|s| s.get("kind"))
                .and_then(Value::as_str);
            if kind.is_some() && kind != Some("email") {
                return Err(BrokerError::Invalid(
                    "email account is not configured".into(),
                ));
            }
            return Ok(None);
        }
        if self
            .sources
            .get(account_id)
            .and_then(|s| s.get("kind"))
            .and_then(Value::as_str)
            == Some("email")
        {
            return Err(BrokerError::Invalid(
                "email source is unavailable; run email-test".into(),
            ));
        }
        Err(BrokerError::Invalid(
            "email account is not configured".into(),
        ))
    }

    pub fn match_email_sources(&self, recipient: Option<&Value>) -> Result<Vec<Value>, BrokerError> {
        let raw = recipient
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::Invalid("recipient must be a string".into()))?;
        let address = raw.trim().to_lowercase();
        if address.is_empty()
            || address.len() > 320
            || address.matches('@').count() != 1
            || address.starts_with('@')
            || address.ends_with('@')
        {
            return Err(BrokerError::Invalid(
                "recipient must be an email address".into(),
            ));
        }

        let mut configs: HashMap<String, Map<String, Value>> = HashMap::new();
        for (key, val) in self.store.list_entries("connection")? {
            let Some(obj) = val.as_object() else {
                continue;
            };
            if !matches!(obj.get("kind").and_then(Value::as_str), Some("imap" | "gmail")) {
                continue;
            }
            let sid = obj
                .get("source_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&key)
                .to_string();
            configs.insert(sid, obj.clone());
        }

        let mut matches: BTreeMap<String, Value> = BTreeMap::new();
        for (source_id, source) in &self.sources {
            if source.get("kind").and_then(Value::as_str) != Some("email") {
                continue;
            }
            let Some(config) = configs.get(source_id) else {
                continue;
            };
            let username = config.get("username").and_then(Value::as_str);
            if username.map(|u| u.trim().to_lowercase()) != Some(address.clone()) {
                continue;
            }
            let label = source
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let provider = label
                .or_else(|| config.get("provider").and_then(Value::as_str).filter(|s| !s.is_empty()))
                .or_else(|| config.get("host").and_then(Value::as_str).filter(|s| !s.is_empty()))
                .unwrap_or("email")
                .to_string();
            matches.insert(
                source_id.clone(),
                json!({
                    "source_id": source_id,
                    "provider": provider,
                    "label": provider,
                    "kind": "email",
                }),
            );
        }

        for (source_id, config) in &configs {
            if matches.contains_key(source_id) {
                continue;
            }
            let username = config.get("username").and_then(Value::as_str);
            if username.map(|u| u.trim().to_lowercase()) != Some(address.clone()) {
                continue;
            }
            let provider = config
                .get("provider")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| config.get("host").and_then(Value::as_str).filter(|s| !s.is_empty()))
                .unwrap_or("email")
                .to_string();
            matches.insert(
                source_id.clone(),
                json!({
                    "source_id": source_id,
                    "provider": provider,
                    "label": provider,
                    "kind": "email",
                }),
            );
        }

        Ok(matches.into_values().collect())
    }

    pub fn resolve_email_account(&self, recipient: Option<&Value>) -> Result<String, BrokerError> {
        let matches = self.match_email_sources(recipient)?;
        if matches.is_empty() {
            return Err(BrokerError::Invalid(
                "email recipient is not configured".into(),
            ));
        }
        if matches.len() != 1 {
            return Err(BrokerError::Invalid("email recipient is ambiguous".into()));
        }
        Ok(matches[0]["source_id"]
            .as_str()
            .unwrap_or_default()
            .to_string())
    }

    pub fn search_email(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let account_id = params
            .get("account_id")
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::Invalid("account_id must be a string".into()))?;
        let query = params
            .get("query")
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::Invalid("query must be a string".into()))?;
        let limit = bounded_limit(params.get("limit"), 20)?;
        self.authorized(agent_id, "email.search", account_id, None, None)?;
        let adapter = self.ensure_email_source(account_id)?;

        let rows: Vec<EmailMessage> = if let Some(ad) = adapter {
            ad.search(query, limit)?
        } else {
            let q = query.to_lowercase();
            self.memory_emails
                .get(account_id)
                .into_iter()
                .flatten()
                .filter(|m| {
                    format!("{} {} {}", m.subject, m.sender, m.body)
                        .to_lowercase()
                        .contains(&q)
                })
                .take(limit)
                .cloned()
                .collect()
        };

        self.store.audit(
            agent_id,
            "email.search",
            account_id,
            &now_iso(),
            &json!({
                "query_hash": sha256_hex(query),
                "count": rows.len(),
            }),
        )?;

        Ok(Value::Array(
            rows.iter()
                .map(|m| m.to_json_with_provenance(account_id))
                .collect(),
        ))
    }

    pub fn get_email_message(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let account_id = params
            .get("account_id")
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::Invalid("account_id must be a string".into()))?;
        let message_id = params
            .get("message_id")
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::Invalid("message_id must be a string".into()))?;
        self.authorized(agent_id, "email.read", account_id, None, None)?;
        let adapter = self.ensure_email_source(account_id)?;

        if let Some(ad) = adapter {
            let msg = ad.get(message_id)?;
            self.store.audit(
                agent_id,
                "email.read",
                account_id,
                &now_iso(),
                &json!({"message_id": message_id}),
            )?;
            return Ok(msg.to_json_with_provenance(account_id));
        }

        if let Some(msg) = self
            .memory_emails
            .get(account_id)
            .into_iter()
            .flatten()
            .find(|m| m.message_id == message_id)
        {
            self.store.audit(
                agent_id,
                "email.read",
                account_id,
                &now_iso(),
                &json!({"message_id": message_id}),
            )?;
            return Ok(msg.to_json_with_provenance(account_id));
        }
        Err(BrokerError::Invalid("message not found".into()))
    }

    pub fn request_auth_code(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let delivery = crate::handles::Delivery::parse(params)?;
        let mut mail = OtpMail::default();
        let mut sms_floor: Option<DateTime<Utc>> = None;
        self.poll(params, || {
            self.email_once(agent_id, params, &mut mail, &delivery, &mut sms_floor)
        })
    }

    fn email_once(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
        mail: &mut OtpMail,
        delivery: &Delivery,
        sms_floor: &mut Option<DateTime<Utc>>,
    ) -> Result<Value, BrokerError> {
        let account_id = params
            .get("account_id")
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::Invalid("account_id must be a string".into()))?;

        let is_messages_source = self
            .sources
            .get(account_id)
            .and_then(|s| s.get("kind"))
            .and_then(Value::as_str)
            == Some("messages")
            || self.message_adapters.contains_key(account_id);
        if is_messages_source {
            let mut forwarded = Map::new();
            forwarded.insert("source_id".into(), Value::String(account_id.to_string()));
            if let Some(v) = params.get("target_origin") {
                forwarded.insert("target_origin".into(), v.clone());
            }
            if let Some(v) = params.get("purpose") {
                forwarded.insert("purpose".into(), v.clone());
            }
            if let Some(v) = params.get("max_age_seconds") {
                forwarded.insert("max_age_seconds".into(), v.clone());
            }
            if let Some(v) = params.get("origin_policy") {
                let mapped = match v.as_str() {
                    Some(s) if s.trim().eq_ignore_ascii_case("mailbox-read") => {
                        Value::String("messages-read".into())
                    }
                    _ => v.clone(),
                };
                forwarded.insert("origin_policy".into(), mapped);
            }
            return self.messages_once(agent_id, &forwarded, None, delivery, sms_floor);
        }

        let origin_policy = normalize_otp_origin_policy(params.get("origin_policy"))?;
        let max_age_seconds = parse_max_age_seconds(params.get("max_age_seconds"))?;
        let normalized_target = match params.get("target_origin") {
            Some(Value::String(s)) if !s.is_empty() => {
                Some(normalize_origin_str(s, "target_origin")?)
            }
            None | Some(Value::Null) => None,
            Some(Value::String(_)) => None,
            _ => {
                return Err(BrokerError::Invalid(
                    "target_origin must be a valid http(s) origin".into(),
                ));
            }
        };
        let normalized_purpose = match params.get("purpose") {
            Some(Value::String(s)) if !s.is_empty() => {
                Some(normal_text(Some(&Value::String(s.clone())), "purpose", true, true)?)
            }
            None | Some(Value::Null) | Some(Value::String(_)) => None,
            other => Some(normal_text(other, "purpose", true, true)?),
        };
        if origin_policy == "target-origin" && normalized_target.is_none() {
            return Err(BrokerError::Invalid(
                "target-origin OTP selection requires target_origin".into(),
            ));
        }

        self.authorized(
            agent_id, "email.otp", account_id,
            normalized_target.as_deref(), normalized_purpose.as_deref(),
        )?;
        let adapter = self.ensure_email_source(account_id)?;
        let lookback = (max_age_seconds * 2).clamp(900, 3600);
        let target = normalized_target.as_deref().filter(|_| origin_policy == "target-origin");
        let messages = match &adapter {
            Some(ad) => ad.recent_for_otp(lookback, mail)?,
            None => self.memory_emails
                .get(account_id)
                .into_iter()
                .flatten()
                .cloned()
                .map(OtpEmail::from)
                .collect(),
        };
        let domains = self.learned(target,"sender_domains")?;
        let (msg, code) = select_email_auth_code(messages, account_id, target, max_age_seconds, &domains)?
            .ok_or_else(|| BrokerError::auth_code(
                "otp_not_found", "No authentication code was found within the wait window",
                "Stop checking this request. Ask the user to verify delivery on the original site",
            ))?;
        let used_key = sha256_hex(&format!("{account_id}\0{}", msg.message_id));
        if !self
            .store
            .put_if_absent("otp-consumed", &used_key, &json!({"used_at": now_iso()}))?
        {
            return Err(BrokerError::auth_code(
                "otp_consumed",
                "Authentication code already consumed",
                "Check whether sign-in succeeded; otherwise request a new code on the website",
            ));
        }

        self.store.audit(
            agent_id,
            "email.otp",
            account_id,
            &now_iso(),
            &json!({
                "message_id": msg.message_id,
                "target_origin": normalized_target,
                "purpose": normalized_purpose,
                "origin_policy": origin_policy,
            }),
        )?;

        delivery.finish(self, json!({
            "code": code.expose(),
            "provenance": {
                "source": "email",
                "account_id": account_id,
                "message_id": msg.message_id,
                "received_at": msg.received_at,
            }
        }))
    }

    pub fn request_auth_code_for_recipient(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let account_id = self.resolve_email_account(params.get("recipient"))?;
        let mut forwarded = params.clone();
        forwarded.remove("recipient");
        forwarded.insert("account_id".into(), Value::String(account_id));
        self.request_auth_code(agent_id, &forwarded)
    }

    pub fn request_verification_link_for_recipient(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        self.poll(params, || self.link_once(agent_id, params))
    }

    fn link_once(&self, agent_id: &str, params: &Map<String, Value>) -> Result<Value, BrokerError> {
        let target_raw = params
            .get("target_origin")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BrokerError::Invalid("target_origin must be a valid http(s) origin".into())
            })?;
        let target = normalize_origin_str(target_raw, "target_origin")?;
        let purpose = normal_text(params.get("purpose"), "purpose", true, true)?;
        let max_age_seconds = parse_max_age_seconds(params.get("max_age_seconds"))?;

        let account_id = self.resolve_email_account(params.get("recipient"))?;
        self.authorized(
            agent_id,
            "email.verification_link",
            &account_id,
            Some(&target),
            Some(&purpose),
        )?;
        let adapter = self.ensure_email_source(&account_id)?;
        let messages: Vec<EmailMessage> = if let Some(ad) = adapter {
            ad.recent(max_age_seconds)?
        } else {
            self.memory_emails
                .get(&account_id)
                .cloned()
                .unwrap_or_default()
        };

        let now = Utc::now();
        let mut candidates: Vec<(EmailMessage, String)> = Vec::new();
        for message in messages {
            if message.account_id != account_id {
                return Err(BrokerError::Invalid(
                    "Email message belongs to a different mailbox".into(),
                ));
            }
            let mut seen = HashSet::new();
            let Some(received_at) = message_received_at(message.received_at.as_deref()) else {
                continue;
            };
            let age = (now - received_at).num_milliseconds() as f64 / 1000.0;
            if age < 0.0 || age > max_age_seconds as f64 {
                continue;
            }
            let text = format!("{} {} {}", message.sender, message.subject, message.body);
            for m in RE_VERIFICATION_LINK.find_iter(&text) {
                let link = m.as_str().trim_end_matches(VERIFICATION_LINK_TRAILING);
                if seen.insert(link)
                    && let Ok(link_origin) = normalize_origin_str(link, "verification link")
                    && origin_matches(Some(&link_origin), Some(&target))
                {
                    candidates.push((message.clone(), link.to_string()));
                }
            }
        }

        if candidates.len() > 1 {
            let narrowed: Vec<_> = candidates.iter().filter(|(_,link)| {
                Url::parse(link).is_ok_and(|url| {
                    static AUTH_PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(
                        r"(?i)(?:^|[/_.-])(?:verify|verification|confirm|confirmation|activate|activation|auth|login|log-in|signin|sign-in|magic|session|callback|sso|oauth|token|reset|invite|accept|approve|challenge|register|signup|sign-up|validate|redeem)(?:$|[/_.-])"
                    ).unwrap());
                    static AUTH_QUERY: LazyLock<Regex> = LazyLock::new(|| Regex::new(
                        r"(?i)(?:^|&)(?:token|code|signature|sig|expires|key|nonce|oobcode|ticket|hash|secret|auth|jwt|session|verify|confirm|magic|state)="
                    ).unwrap());
                    AUTH_PATH.is_match(url.path()) || AUTH_QUERY.is_match(url.query().unwrap_or_default())
                })
            }).cloned().collect();
            if narrowed.len() == 1 {
                candidates = narrowed;
            }
        }
        if candidates.is_empty() {
            return Err(BrokerError::auth_code(
                "otp_not_found",
                "no unambiguous recent verification link associated with target origin",
                "Check delivery on the site",
            ));
        }
        if candidates.len() != 1 {
            return Err(BrokerError::Invalid(
                "no unambiguous recent verification link associated with target origin".into(),
            ));
        }
        let (message, link) = candidates.into_iter().next().unwrap();
        let link_digest = sha256_hex(&link);
        let consumed_key = sha256_hex(&format!(
            "{account_id}\0{}\0{link_digest}",
            message.message_id
        ));
        if !self.store.put_if_absent(
            "verification-link-consumed",
            &consumed_key,
            &json!({"used_at": now_iso()}),
        )? {
            return Err(BrokerError::Invalid(
                "verification link already consumed".into(),
            ));
        }
        self.store.audit(
            agent_id,
            "email.verification_link",
            &account_id,
            &now_iso(),
            &json!({
                "message_id": message.message_id,
                "target_origin": target,
                "purpose": purpose,
            }),
        )?;

        Ok(json!({
            "url": link,
            "provenance": {
                "source": "email",
                "account_id": account_id,
                "message_id": message.message_id,
                "received_at": message.received_at,
            }
        }))
    }

    fn resolve_messages_source(
        &self,
        source_id: Option<&str>,
    ) -> Result<(String, Option<Arc<dyn MessageAdapter>>), BrokerError> {
        if let Some(raw_sid) = source_id {
            let sid = normal_text(Some(&Value::String(raw_sid.into())), "source_id", true, true)?;
            if self.removed_email_sources.contains(&sid) {
                return Err(BrokerError::Invalid(
                    "messages source is not configured".into(),
                ));
            }
            if let Some(ad) = self.message_adapters.get(&sid) {
                return Ok((sid, Some(Arc::clone(ad))));
            }
            if self
                .sources
                .get(&sid)
                .and_then(|s| s.get("kind"))
                .and_then(Value::as_str)
                == Some("messages")
            {
                if !self.memory_texts.is_empty() {
                    return Ok((sid, None));
                }
                return Err(BrokerError::Invalid(
                    "messages source is unavailable; run messages-test".into(),
                ));
            }
            if sid == "messages"
                && !self.memory_texts.is_empty()
                && self.message_adapters.is_empty()
            {
                return Ok((sid, None));
            }
            return Err(BrokerError::Invalid(
                "messages source is not configured".into(),
            ));
        }

        let mut configured: BTreeSet<String> = BTreeSet::new();
        for (sid, src) in &self.sources {
            if src.get("kind").and_then(Value::as_str) == Some("messages") {
                configured.insert(sid.clone());
            }
        }
        for sid in self.message_adapters.keys() {
            configured.insert(sid.clone());
        }
        if configured.len() == 1 {
            let only = configured.into_iter().next().unwrap();
            return self.resolve_messages_source(Some(&only));
        }
        if configured.len() > 1 {
            return Err(BrokerError::Invalid(
                "multiple messages sources configured; specify source_id".into(),
            ));
        }
        if !self.memory_texts.is_empty() {
            return Ok(("messages".into(), None));
        }
        Err(BrokerError::Invalid(
            "no messages source is configured; run messages-add".into(),
        ))
    }

    fn portal_brand(&self, agent_id: &str, target: Option<&str>) -> Result<Option<String>, BrokerError> {
        if !self.is_trusted_local(agent_id)? { return Ok(None); }
        let query = json!({"target_origin":target, "limit":2});
        let matches = self.match_credentials(query.as_object().unwrap())?;
        if let [row] = matches.as_slice() && row["match"] == "linked-origin"
            && let Some(host) = row["origin"].as_str().and_then(|o| origin_hostname(o).ok())
            && let Some(domain) = registrable_domain(&host)
            && let Some(brand) = domain.split('.').next()
            && brand.len() >= 3 && !SMS_OTP_BRAND_STOPWORDS.contains(&brand)
        {
            return Ok(Some(brand.to_owned()));
        }
        Ok(None)
    }

    pub fn request_messages_auth_code(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let delivery = crate::handles::Delivery::parse(params)?;
        let started = match params.get("challenge_started_at") {
            None | Some(Value::Null) => None,
            Some(raw) => Some(
                raw.as_str()
                    .filter(|s| RE_CHALLENGE_START.is_match(s))
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .filter(|dt| dt.timestamp_subsec_nanos() < 1_000_000_000 && *dt <= Utc::now())
                    .ok_or_else(|| BrokerError::Invalid(
                        "challenge_started_at must be a non-future UTC timestamp ending in Z".into(),
                    ))?
                    .with_timezone(&Utc),
            ),
        };
        let mut floor: Option<DateTime<Utc>> = None;
        self.poll(params, || {
            self.messages_once(agent_id, params, started, &delivery, &mut floor)
        })
    }

    fn messages_once(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
        started: Option<DateTime<Utc>>,
        delivery: &Delivery,
        floor_received_at: &mut Option<DateTime<Utc>>,
    ) -> Result<Value, BrokerError> {
        let policy = normalize_messages_otp_origin_policy(params.get("origin_policy"))?;
        let max_age_seconds = parse_max_age_seconds(params.get("max_age_seconds"))?;
        let normalized_target = match params.get("target_origin") {
            Some(Value::String(s)) if !s.is_empty() => {
                Some(normalize_origin_str(s, "target_origin")?)
            }
            None | Some(Value::Null) | Some(Value::String(_)) => None,
            _ => {
                return Err(BrokerError::Invalid(
                    "target_origin must be a valid http(s) origin".into(),
                ));
            }
        };
        let normalized_purpose = match params.get("purpose") {
            Some(Value::String(s)) if !s.is_empty() => {
                Some(normal_text(Some(&Value::String(s.clone())), "purpose", true, true)?)
            }
            None | Some(Value::Null) | Some(Value::String(_)) => None,
            other => Some(normal_text(other, "purpose", true, true)?),
        };
        let normalized_scope = match params.get("conversation_scope") {
            None | Some(Value::Null) => "*".to_string(),
            other => normal_text(other, "conversation_scope", true, true)?,
        };
        let normalized_sender = match params.get("sender") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.trim().is_empty() => None,
            other => Some(normal_text(other, "sender", true, true)?),
        };
        if policy == "target-origin" && normalized_target.is_none() {
            return Err(BrokerError::Invalid(
                "target-origin OTP selection requires target_origin".into(),
            ));
        }

        let mut brands = self.learned(normalized_target.as_deref(), "brands")?;
        let mut checked_federation = false;
        let source_id_opt = match params.get("source_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            _ => {
                return Err(BrokerError::Invalid("source_id must be a string".into()));
            }
        };
        let (resolved_source_id, adapter) = self.resolve_messages_source(source_id_opt)?;

        if let Err(err) = self.authorized(
            agent_id,
            "messages.otp",
            &resolved_source_id,
            normalized_target.as_deref(),
            normalized_purpose.as_deref(),
        ) {
            if matches!(err, BrokerError::Authorization(_)) && normalized_scope != "*" {
                self.authorized(
                    agent_id,
                    "messages.otp",
                    &normalized_scope,
                    normalized_target.as_deref(),
                    normalized_purpose.as_deref(),
                )?;
            } else {
                return Err(err);
            }
        }

        let lookback = (max_age_seconds * 2).clamp(900, 3600);
        let messages: Vec<TextMessage> = if let Some(ad) = adapter {
            ad.recent(
                lookback,
                &normalized_scope,
                normalized_sender.as_deref(),
                100,
            )?
        } else {
            self.memory_texts
                .iter()
                .filter(|m| {
                    (normalized_scope == "*" || m.conversation_id == normalized_scope)
                        && m.sender != "me"
                })
                .cloned()
                .collect()
        };

        let now = Utc::now();
        let mut candidates: Vec<(TextMessage, SecretOtp, DateTime<Utc>)> = Vec::new();
        let mut stale = false;
        let mut unmatched = false;

        for m in messages {
            if normalized_scope != "*" && m.conversation_id != normalized_scope {
                continue;
            }
            if m.sender == "me" || is_tapback_reaction_body(&m.body) {
                continue;
            }
            if let Some(ref want_sender) = normalized_sender
                && !sender_matches_filter(&m.sender, want_sender)
            {
                continue;
            }
            let Some(received_at) = message_received_at(m.sent_at.as_deref()) else {
                continue;
            };
            let age = now - received_at;
            let sidebar = m.message_id.starts_with("ax:");
            let earliest = chrono::Duration::seconds(if sidebar && started.is_none() { -5 } else { 0 });
            if age < earliest || age > chrono::Duration::hours(1) {
                continue;
            }
            let codes = extract_auth_codes(&m.body);
            if codes.is_empty() {
                continue;
            }
            if policy == "target-origin"
                && !sms_matches(
                    &m.sender,
                    &m.body,
                    normalized_target.as_deref().unwrap_or(""),
                    &brands,
                )
            {
                let before = brands.len();
                if !checked_federation && extract_webotp_bindings(&m.body).is_empty() {
                    checked_federation = true;
                    brands.extend(self.portal_brand(agent_id, normalized_target.as_deref())?);
                }
                if before == brands.len() || !sms_matches(&m.sender, &m.body,
                    normalized_target.as_deref().unwrap_or(""), &brands[before..]) {
                    unmatched = unmatched || age <= chrono::Duration::seconds(max_age_seconds);
                    continue;
                }
            }
            // The sidebar can stamp a relative "Now" with the observation time.
            if sidebar && started.is_some() {
                return Err(BrokerError::auth_code(
                    "otp_timestamp_unavailable",
                    "Messages sidebar timestamps cannot establish challenge freshness",
                    "Use a configured source with precise message timestamps",
                ));
            }
            if sidebar
                && (!self.store.supports_stable_ax_replay()?
                    || (self.forward_handles
                        && !crate::daemon::supports_stable_ax_replay(matches!(
                            delivery,
                            Delivery::Fmu(_)
                        ))
                        .unwrap_or(false)))
            {
                return Err(BrokerError::auth_code(
                    "otp_timestamp_unavailable",
                    "Messages sidebar replay protection requires an isolated 0.3.10+ store and local broker",
                    "Use a configured database Messages source or upgrade and isolate local readers",
                ));
            }
            if age > chrono::Duration::seconds(max_age_seconds) || started.is_some_and(|t| received_at < t) {
                stale = true;
                continue;
            }
            for code in codes {
                candidates.push((m.clone(), SecretOtp::new(code), received_at));
            }
        }

        if candidates.is_empty() {
            if stale {
                return Err(BrokerError::AuthCode {
                    reason: "otp_stale".into(),
                    message: "Only expired or pre-challenge codes were found in Messages".into(),
                    next_action: "Check the current challenge and Messages delivery before retrying".into(),
                    retryable: true,
                });
            }
            if unmatched {
                return Err(BrokerError::auth_code(
                    "otp_service_mismatch",
                    "No recent Messages code matched the target service",
                    "Verify the SMS sender or retry with explicit origin_policy='messages-read' or a sender filter if the service sends generic texts",
                ));
            }
            if floor_received_at.is_some() {
                return Err(BrokerError::AuthCode {
                    reason: "otp_consumed".into(),
                    message: "Authentication code already consumed".into(),
                    next_action: "Check whether sign-in succeeded before requesting another code".into(),
                    retryable: true,
                });
            }
            return Err(BrokerError::auth_code(
                "otp_not_found",
                "No authentication code was found in recent Messages",
                "Wait for SMS delivery and retry; ensure iPhone Text Message Forwarding to this Mac is enabled",
            ));
        }

        let batch_newest = candidates.iter().map(|c| c.2).max().unwrap();
        let floor = match *floor_received_at {
            Some(prev) => prev.max(batch_newest),
            None => batch_newest,
        };
        *floor_received_at = Some(floor);
        let newest: Vec<_> = candidates
            .into_iter()
            .filter(|c| c.2 == floor)
            .collect();
        if newest.is_empty() {
            return Err(BrokerError::AuthCode {
                reason: "otp_consumed".into(),
                message: "Authentication code already consumed".into(),
                next_action: "Check whether sign-in succeeded before requesting another code".into(),
                retryable: true,
            });
        }

        // Check the newest candidates before any replay markers are written.
        if floor.timestamp_subsec_micros() == 0
            && newest.iter().any(|(m, _, _)| !m.message_id.starts_with("ax:"))
        {
            return Err(BrokerError::auth_code(
                "otp_timestamp_unavailable",
                "Whole-second timestamps cannot establish message freshness",
                "Use a configured source with precise message timestamps",
            ));
        }

        let legacy_key = |id: &str| sha256_hex(&format!("messages\0{resolved_source_id}\0{id}"));
        let replay_keys = |msg: &TextMessage| {
            let mut keys = vec![legacy_key(&msg.message_id)];
            if msg.message_id.starts_with("ax:") {
                keys.push(
                    self.store
                        .ax_replay_key(&resolved_source_id, &msg.sender, &msg.body),
                );
                for label in ["Now", "Just now", "Just Now", "now", "just now"] {
                    keys.push(legacy_key(&ax_row_id(&msg.sender, label, &msg.body)));
                }
                keys.sort_unstable();
                keys.dedup();
            }
            keys
        };

        let mut fresh = Vec::new();
        for (cand_msg, cand_code, _) in newest {
            let cand_keys = replay_keys(&cand_msg);
            let present = self.store.sms_consumed_count(&cand_keys)?;
            if present > 0 {
                if present < cand_keys.len() {
                    let _ = self.store.claim_sms(&cand_keys, &json!({"used_at": now_iso()}))?;
                }
                continue;
            }
            fresh.push((cand_msg, cand_code, cand_keys));
        }
        if fresh.is_empty() {
            return Err(BrokerError::AuthCode {
                reason: "otp_consumed".into(),
                message: "Authentication code already consumed".into(),
                next_action: "Check whether sign-in succeeded before requesting another code".into(),
                retryable: true,
            });
        }
        if fresh.len() != 1 {
            return Err(BrokerError::auth_code(
                "otp_ambiguous",
                "No unambiguous recent authentication code in Messages",
                "Complete verification manually, narrow with sender/conversation_scope, or request one new code",
            ));
        }

        let (msg, code, keys) = fresh.into_iter().next().unwrap();
        let claim = || {
            if !self.store.claim_and_audit_sms(
                &keys,
                &json!({"used_at": now_iso()}),
                agent_id,
                &resolved_source_id,
                &now_iso(),
                &json!({
                    "conversation_id": msg.conversation_id,
                    "message_id": msg.message_id,
                    "target_origin": normalized_target,
                    "purpose": normalized_purpose,
                    "origin_policy": policy,
                }),
            )? {
                return Err(BrokerError::AuthCode {
                    reason: "otp_consumed".into(),
                    message: "Authentication code already consumed".into(),
                    next_action: "Check whether sign-in succeeded before requesting another code"
                        .into(),
                    retryable: true,
                });
            }
            Ok(())
        };

        delivery.finish_with_claim(self, json!({
            "code": code.expose(),
            "provenance": {
                "source": "messages",
                "source_id": resolved_source_id,
                "conversation_id": msg.conversation_id,
                "message_id": msg.message_id,
                "received_at": msg.sent_at,
            }
        }), claim)
    }

    pub fn search_messages(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let conversation_scope = params
            .get("conversation_scope")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BrokerError::Invalid("conversation_scope must be a non-empty string".into())
            })?;
        let query = params
            .get("query")
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::Invalid("query must be a string".into()))?;
        let limit = bounded_limit(params.get("limit"), 20)?;
        self.authorized(agent_id, "messages.search", conversation_scope, None, None)?;

        let q = query.to_lowercase();
        let mut rows: Vec<TextMessage> = Vec::new();
        for adapter in self.message_adapters.values() {
            rows.extend(adapter.search(query, conversation_scope, limit)?);
        }
        rows.extend(
            self.memory_texts
                .iter()
                .filter(|m| {
                    (conversation_scope == "*" || m.conversation_id == conversation_scope)
                        && format!("{}{}", m.body, m.sender)
                            .to_lowercase()
                            .contains(&q)
                })
                .take(limit)
                .cloned(),
        );
        rows.truncate(limit);

        self.store.audit(
            agent_id,
            "messages.search",
            conversation_scope,
            &now_iso(),
            &json!({
                "query_hash": sha256_hex(query),
                "count": rows.len(),
            }),
        )?;

        Ok(Value::Array(
            rows.iter().map(TextMessage::to_json_with_provenance).collect(),
        ))
    }

    pub fn list_conversations(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let source_id = match params.get("source_id") {
            None | Some(Value::Null) => "*",
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim(),
            _ => {
                return Err(BrokerError::Invalid(
                    "source_id must be a non-empty string".into(),
                ));
            }
        };
        self.authorized(agent_id, "messages.list", source_id, None, None)?;

        let mut result: Vec<Value> = Vec::new();
        for (adapter_source_id, adapter) in &self.message_adapters {
            if source_id != "*" && adapter_source_id != source_id {
                continue;
            }
            result.extend(adapter.list_conversations()?);
        }
        let memory_cids: BTreeSet<&str> = self
            .memory_texts
            .iter()
            .map(|m| m.conversation_id.as_str())
            .collect();
        for cid in memory_cids {
            if source_id == "*" || source_id == cid {
                result.push(json!({"conversation_id": cid, "source": "memory"}));
            }
        }

        self.store.audit(
            agent_id,
            "messages.list",
            source_id,
            &now_iso(),
            &json!({"count": result.len()}),
        )?;

        Ok(Value::Array(result))
    }

    pub fn get_message(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let message_id = params
            .get("message_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BrokerError::Invalid("message_id must be a non-empty string".into()))?;

        for adapter in self.message_adapters.values() {
            if let Some(m) = adapter.get(message_id)? {
                self.authorized(agent_id, "messages.read", &m.conversation_id, None, None)?;
                self.store.audit(
                    agent_id,
                    "messages.read",
                    &m.conversation_id,
                    &now_iso(),
                    &json!({"message_id": message_id}),
                )?;
                return Ok(m.to_json_with_provenance());
            }
        }
        if let Some(m) = self.memory_texts.iter().find(|m| m.message_id == message_id) {
            self.authorized(agent_id, "messages.read", &m.conversation_id, None, None)?;
            self.store.audit(
                agent_id,
                "messages.read",
                &m.conversation_id,
                &now_iso(),
                &json!({"message_id": message_id}),
            )?;
            return Ok(m.to_json_with_provenance());
        }
        Err(BrokerError::Invalid("message not found".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::{messages_otp_matches_target, otp_sender_matches, poll_with, BrokerError};

    #[test]
    fn sms_forward_failure_respects_claim_boundary() {
        use crate::{broker::Broker, messages_adapter::TextMessage, storage::Store};
        use serde_json::json;
        use std::{
            env, fs,
            io::Read,
            os::unix::{fs::PermissionsExt, net::UnixListener},
            process::Command,
        };

        // Give the broker a private socket without changing HOME for concurrent tests.
        let Ok(dir) = env::var("AA_TEST_SMS_SOCKET_HOME") else {
            let home = tempfile::tempdir_in("/tmp").unwrap();
            let status = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "otp::tests::sms_forward_failure_respects_claim_boundary",
                ])
                .env("HOME", home.path())
                .env("AA_TEST_SMS_SOCKET_HOME", home.path())
                .status()
                .unwrap();
            assert!(status.success());
            return;
        };
        let socket = std::path::Path::new(&dir).join(".local/state/agent-autofill/broker.sock");
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        let mut b = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
        let agent = "service:fixture";
        b.create_agent(agent).unwrap();
        b.enable_trusted_local(agent).unwrap();
        b.forward_handles = true;
        b.set_memory_texts(vec![TextMessage {
            message_id: "fresh".into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "71".repeat(3)),
            sent_at: Some(super::now_iso()),
        }]);
        let args = json!({"target_origin":"https://care.test","purpose":"login",
                          "wait_seconds":0,"delivery":"fmu"});
        let request = || b.request_messages_auth_code(agent, args.as_object().unwrap());
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(matches!(request(), Err(BrokerError::Storage(_))));
        assert_eq!(b.store().count("otp-consumed").unwrap(), 0);
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_exact(&mut [0; 1]).unwrap();
            drop(stream); // Request started, no acknowledgement.
            listener
        });
        assert!(
            matches!(request(), Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_delivery_uncertain")
        );
        let _listener = peer.join().unwrap();
        assert!(
            matches!(request(), Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_consumed")
        );
        assert_eq!(b.store().count("otp-consumed").unwrap(), 1);
    }

    #[test]
    fn consumed_sms_rules_never_fallback_hide_email_or_touch_daemon() {
        use crate::{
            broker::Broker,
            email_mime::EmailMessage,
            messages_adapter::{TextMessage, parse_ax_messages_snapshot},
            storage::Store,
        };
        use chrono::{Duration, Local, Utc};
        use serde_json::json;

        let agent = "service:fixture";
        let mut b = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
        b.create_agent(agent).unwrap();
        b.enable_trusted_local(agent).unwrap();
        b.add_source("messages", "messages", "Fixture").unwrap();
        b.add_source("mail", "email", "Mail").unwrap();
        let now = Utc::now();
        let older = TextMessage {
            message_id: "older".into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "81".repeat(3)),
            sent_at: Some((now - Duration::seconds(30)).to_rfc3339()),
        };
        let newer = TextMessage {
            message_id: "newer".into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "82".repeat(3)),
            sent_at: Some((now - Duration::seconds(1)).to_rfc3339()),
        };
        b.set_memory_texts(vec![older, newer]);
        let sms_args = json!({"target_origin":"https://care.test","purpose":"login","wait_seconds":0});
        assert_eq!(
            b.request_messages_auth_code(agent, sms_args.as_object().unwrap())
                .unwrap()["provenance"]["message_id"],
            "newer"
        );
        // Newer consumed SMS must not fall back to older unconsumed SMS.
        assert!(matches!(
            b.request_messages_auth_code(agent, sms_args.as_object().unwrap()),
            Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_consumed"
        ));
        // Consumed SMS must not hide a fresh email code in request_otp.
        b.set_memory_emails(
            "mail",
            vec![EmailMessage {
                message_id: "m1".into(),
                account_id: "mail".into(),
                sender: "otp@care.test".into(),
                subject: "Login".into(),
                body: format!("Care verification code is {}", "83".repeat(3)),
                received_at: Some(now.to_rfc3339()),
            }],
        );
        let otp_args = json!({"target_origin":"https://care.test","purpose":"login","wait_seconds":0});
        assert_eq!(
            b.request_otp(agent, otp_args.as_object().unwrap()).unwrap()["provenance"]["source"],
            "email"
        );

        // Same-timestamp AX previews: two unconsumed -> ambiguous; one consumed -> fresh wins.
        let mut ax_broker = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
        ax_broker.create_agent(agent).unwrap();
        ax_broker.enable_trusted_local(agent).unwrap();
        ax_broker.add_source("messages", "messages", "Fixture").unwrap();
        let local_now = Local::now();
        let r1 = parse_ax_messages_snapshot(
            &format!("@a1 statictext \"Care, Care verification code is {}, Now\"", "71".repeat(3)),
            Some(local_now),
        );
        let r2 = parse_ax_messages_snapshot(
            &format!("@a2 statictext \"Care, Care verification code is {}, Now\"", "72".repeat(3)),
            Some(local_now),
        );
        ax_broker.set_memory_texts([r1.clone(), r2.clone()].concat());
        let fmu_args = json!({"target_origin":"https://care.test","purpose":"login","wait_seconds":0,"delivery":"fmu"});
        assert!(matches!(
            ax_broker.request_messages_auth_code(agent, fmu_args.as_object().unwrap()),
            Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_ambiguous"
        ));
        ax_broker.set_memory_texts(r1.clone());
        ax_broker
            .request_messages_auth_code(agent, fmu_args.as_object().unwrap())
            .unwrap();
        ax_broker.set_memory_texts([r1, r2].concat());
        assert!(
            ax_broker
                .request_messages_auth_code(agent, fmu_args.as_object().unwrap())
                .unwrap()["handle"]
                .is_string()
        );
    }

    #[test]
    fn ax_relabel_cannot_reissue_sms() {
        use crate::{broker::Broker, messages_adapter::parse_ax_messages_snapshot, storage::Store};
        use chrono::Local;
        use serde_json::json;

        let agent = "service:fixture";
        let now = Local::now();
        let rows = |label: &str, pair: &str| {
            let snapshot = format!(
                "@a2 statictext \"Care, Unread, Care verification code is {}, {label}\"",
                pair.repeat(3)
            );
            parse_ax_messages_snapshot(&snapshot, Some(now))
        };
        let args = json!({"target_origin":"https://care.test","purpose":"login",
                          "wait_seconds":0,"delivery":"fmu"});
        let request = |b: &Broker| b.request_messages_auth_code(agent, args.as_object().unwrap());
        for legacy in [false, true] {
            let mut b = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
            b.create_agent(agent).unwrap();
            b.enable_trusted_local(agent).unwrap();
            b.set_memory_texts(rows("Now", "71"));
            let old = super::sha256_hex(&format!(
                "Care\0Now\0Care verification code is {}",
                "71".repeat(3)
            ));
            let key = super::sha256_hex(&format!("messages\0messages\0ax:{}", &old[..20]));
            if legacy {
                b.store()
                    .put("otp-consumed", &key, &json!({"used_at":super::now_iso()}))
                    .unwrap();
            } else {
                request(&b).unwrap();
                assert!(!b.store().put_if_absent("otp-consumed", &key, &json!({})).unwrap());
            }
            for label in [&now.format("%H:%M").to_string()[..], "Just now", "Now"] {
                b.set_memory_texts(rows(label, "71"));
                assert!(
                    matches!(request(&b), Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_consumed")
                );
            }
            b.set_memory_texts(rows("Now", "72"));
            assert!(request(&b).unwrap()["handle"].is_string());
        }
    }

    #[test]
    fn sms_waits_for_fresh_match() {
        use crate::{broker::Broker, messages_adapter::TextMessage, storage::Store};
        use chrono::{Duration, Utc};
        use serde_json::json;

        let mut broker = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
        let agent = "service:fixture";
        broker.create_agent(agent).unwrap();
        broker.enable_trusted_local(agent).unwrap();
        let text = |id: &str, age| TextMessage {
            message_id: id.into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "71".repeat(3)),
            sent_at: Some((Utc::now() - Duration::seconds(age)).to_rfc3339()),
        };
        let args = json!({"target_origin":"https://care.test","purpose":"login",
                          "wait_seconds":0,"max_age_seconds":105});
        let request = |b: &Broker| b.request_messages_auth_code(agent, args.as_object().unwrap());
        broker.set_memory_texts(vec![text("used", 1)]);
        request(&broker).unwrap();
        for (delay, old, age, expected) in [
            (21, "expired", 120, "otp_stale"),
            (21, "used", 1, "otp_consumed"),
            (3, "expired", 120, "otp_stale"),
            (3, "used", 1, "otp_consumed"),
        ] {
            let seconds = std::cell::Cell::new(0);
            let result = poll_with(
                20,
                || seconds.get(),
                |t| seconds.set(seconds.get() + t),
                || {
                    let mut rows = vec![text(old, age)];
                    if seconds.get() >= delay {
                        rows.push(text(expected, 0));
                    }
                    broker.set_memory_texts(rows);
                    request(&broker)
                },
            );
            if delay > 20 {
                assert!(matches!(result, Err(BrokerError::AuthCode { reason, .. }) if reason == expected));
                assert_eq!(seconds.get(), 20);
            } else {
                assert_eq!(result.unwrap()["provenance"]["message_id"], expected);
                assert_eq!(seconds.get(), 4);
                assert!(matches!(request(&broker), Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_consumed"));
            }
        }
    }

    #[test]
    fn polling_uses_one_deadline_and_stops_on_terminal_results() {
        for delay in [3, 8, 18, 31] {
            let seconds = std::cell::Cell::new(0);
            let mut reads = Vec::new();
            let outcome = poll_with(
                30,
                || seconds.get(),
                |t| seconds.set(seconds.get() + t),
                || {
                    reads.push(seconds.get());
                    if seconds.get() < delay {
                        Err(BrokerError::auth_code("otp_not_found", "missing", "stop"))
                    } else {
                        Ok(seconds.get())
                    }
                },
            );
            assert_eq!(
                outcome.ok(),
                match delay {
                    3 => Some(4),
                    8 => Some(11),
                    18 => Some(22),
                    _ => None,
                }
            );
            assert_eq!(reads, [0, 1, 2, 4, 7, 11, 16, 22, 29, 30][..reads.len()]);
        }
    }

    #[test]
    fn jal_origins_match_jal_com_sender() {
        for origin in [
            "https://jallogin.jal.co.jp",
            "https://www.jal.co.jp",
            "https://jal.co.jp",
            "https://www121.jal.co.jp",
            "https://www.jal.com",
        ] {
            assert!(
                otp_sender_matches("jmb_confirmation@jal.com", origin),
                "expected {origin} to match jmb_confirmation@jal.com"
            );
        }
        assert!(!otp_sender_matches("spoof@evil.example", "https://jallogin.jal.co.jp"));
    }

    #[test]
    fn empower_retirement_sms_matches_empower_brand() {
        for origin in [
            "https://participant.empower-retirement.com",
            "https://empower-retirement.com",
            "https://empower.com",
        ] {
            assert!(
                messages_otp_matches_target(
                    "83524",
                    "Empower: Your security code is 5059.",
                    origin
                ),
                "expected {origin} to match Empower SMS"
            );
            assert!(
                !messages_otp_matches_target(
                    "83524",
                    "UnrelatedBank: Your security code is 5059.",
                    origin
                ),
                "expected {origin} to reject unrelated SMS"
            );
        }
        assert!(otp_sender_matches(
            "alerts@empower.com",
            "https://participant.empower-retirement.com"
        ));
    }

    #[test]
    fn ax_mixed_legacy_clock_labels_single_issuance() {
        use crate::{
            broker::Broker,
            email_mime::EmailMessage,
            messages_adapter::{TextMessage, ax_row_id, parse_ax_messages_snapshot},
            storage::Store,
        };
        use chrono::{Local, Timelike};
        use serde_json::json;
        use std::sync::{Arc, Barrier, Mutex};

        let agent = "service:fixture";
        let now = Local::now();
        let body = format!("Care verification code is {}", "71".repeat(3));
        let fresh_body = format!("Care verification code is {}", "79".repeat(3));
        let hour24 = now.hour();
        let minute = now.minute();
        let hour12 = if hour24 % 12 == 0 { 12 } else { hour24 % 12 };
        let meridiem = if hour24 < 12 { "AM" } else { "PM" };
        let meridiem_lower = meridiem.to_lowercase();
        let mut clock_labels = vec![
            format!("{hour12}:{minute:02} {meridiem_lower}"),
            format!("{hour12}:{minute:02}  {}{}", &meridiem_lower[..1], &meridiem[1..]),
            format!("{hour12:02}:{minute:02}\u{202f}{meridiem_lower}"),
            format!("{hour12}:{minute:02} {meridiem}"),
            format!("{hour24:02}:{minute:02}"),
        ];
        let unpadded = format!("{hour24}:{minute:02}");
        if !clock_labels.contains(&unpadded) {
            clock_labels.push(unpadded);
        }
        let ax_rows = |label: &str, text: &str| {
            parse_ax_messages_snapshot(
                &format!("@a2 statictext \"Care, Unread, {text}, {label}\""),
                Some(now),
            )
        };
        let legacy_claim_and_audit = |store: &Store, row_id: &str, conv: &str| -> &'static str {
            let used_key = super::sha256_hex(&format!("messages\0messages\0{row_id}"));
            if !store
                .put_if_absent("otp-consumed", &used_key, &json!({"used_at": super::now_iso()}))
                .unwrap()
            {
                return "consumed";
            }
            store
                .audit(
                    agent,
                    "messages.otp",
                    "messages",
                    &super::now_iso(),
                    &json!({
                        "conversation_id": conv,
                        "message_id": row_id,
                        "target_origin": "https://care.test",
                        "purpose": "login",
                        "origin_policy": "target-origin",
                    }),
                )
                .unwrap();
            "issued"
        };
        let args = json!({"target_origin":"https://care.test","purpose":"login",
                          "wait_seconds":0,"delivery":"fmu"});
        let dir = tempfile::tempdir().unwrap();

        // Part A: Default legacy-compatible file store isolates AX BEFORE consumption
        // (0 markers, 0 audits, 0 triggers), preserves same-source DB & rollback, and
        // avoids conversation-wide suppression.
        let db_compat = dir.path().join("compat.sqlite3");
        {
            let mut b = Broker::new(Store::open_with_key(&db_compat, &[b'k'; 32]).unwrap()).unwrap();
            assert!(Store::create_stable_ax_only(&db_compat, &[b'k'; 32]).is_err());
            assert!(b.store().enable_stable_ax_only().is_err());
            assert!(!b.store().supports_stable_ax_replay().unwrap());
            b.create_agent(agent).unwrap();
            b.enable_trusted_local(agent).unwrap();
            b.add_source("messages", "messages", "Fixture").unwrap();
            b.set_memory_texts(ax_rows("Now", &body));
            assert!(matches!(
                b.request_messages_auth_code(agent, args.as_object().unwrap()),
                Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_timestamp_unavailable"
            ));
            assert_eq!(b.store().count("otp-consumed").unwrap(), 0);
            assert!(b.store().audits().unwrap().is_empty());

            // request_otp does NOT let AX otp_timestamp_unavailable hide authorized email.
            b.add_source("mail", "email", "Mail").unwrap();
            b.set_memory_emails(
                "mail",
                vec![EmailMessage {
                    message_id: "m-fallback".into(),
                    account_id: "mail".into(),
                    sender: "otp@care.test".into(),
                    subject: "Login".into(),
                    body: format!("Care verification code is {}", "75".repeat(3)),
                    received_at: Some(super::now_iso()),
                }],
            );
            let via_mail = b.request_otp(agent, args.as_object().unwrap()).unwrap();
            assert!(via_mail["handle"].is_string());
            assert_eq!(b.store().audits().unwrap().last().unwrap()["operation"], "email.otp");
            assert_eq!(b.store().count("otp-consumed").unwrap(), 1);

            // Legacy AX on default store succeeds once, and a fresh DB SMS on the SAME source
            // and SAME conversation succeeds in both Candidate and legacy rollback.
            let legacy_ax_id = ax_row_id("Care", &clock_labels[0], &body);
            assert_eq!(legacy_claim_and_audit(b.store(), &legacy_ax_id, "ax:Care"), "issued");
            assert!(b.store().enable_stable_ax_only().is_err());
            assert!(matches!(
                b.request_messages_auth_code(agent, args.as_object().unwrap()),
                Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_timestamp_unavailable"
            ));
            assert_eq!(b.store().count("otp-consumed").unwrap(), 2);
            assert_eq!(b.store().audits().unwrap().len(), 2);
            b.set_memory_texts(vec![TextMessage {
                message_id: "db-1".into(),
                conversation_id: "ax:Care".into(),
                sender: "Care".into(),
                body: fresh_body.clone(),
                sent_at: Some(super::now_iso()),
            }]);
            assert!(
                b.request_messages_auth_code(agent, args.as_object().unwrap())
                    .unwrap()["handle"]
                    .is_string()
            );
            assert_eq!(legacy_claim_and_audit(b.store(), "db-rollback-2", "thread"), "issued");
            assert_eq!(b.store().audits().unwrap().len(), 4);
        }

        // Concurrent mixed-runtime races on default store: strictly 1 winner & 1 audit.
        for trial in 0..4 {
            let race_db = dir.path().join(format!("compat_race_{trial}.sqlite3"));
            {
                let mut b = Broker::new(Store::open_with_key(&race_db, &[b'k'; 32]).unwrap()).unwrap();
                b.create_agent(agent).unwrap();
                b.enable_trusted_local(agent).unwrap();
                b.add_source("messages", "messages", "Fixture").unwrap();
            }
            let barrier = Arc::new(Barrier::new(2));
            let outcomes = Arc::new(Mutex::new(Vec::<String>::new()));
            let race_label = clock_labels[trial % 3].clone();

            let db_c = race_db.clone();
            let bar_c = barrier.clone();
            let out_c = outcomes.clone();
            let rows_c = ax_rows("Now", &body);
            let args_c = args.clone();
            let t_cand = std::thread::spawn(move || {
                let mut b = Broker::new(Store::open_with_key(&db_c, &[b'k'; 32]).unwrap()).unwrap();
                b.set_memory_texts(rows_c);
                bar_c.wait();
                let res = match b.request_messages_auth_code(agent, args_c.as_object().unwrap()) {
                    Ok(_) => "issued".to_string(),
                    Err(BrokerError::AuthCode { reason, .. }) => reason,
                    Err(err) => panic!("unexpected cand error: {err:?}"),
                };
                out_c.lock().unwrap().push(res);
            });

            let db_l = race_db.clone();
            let bar_l = barrier.clone();
            let out_l = outcomes.clone();
            let body_l = body.clone();
            let t_legacy = std::thread::spawn(move || {
                let s = Store::open_with_key(&db_l, &[b'k'; 32]).unwrap();
                bar_l.wait();
                let row_id = ax_row_id("Care", &race_label, &body_l);
                let used_key = super::sha256_hex(&format!("messages\0messages\0{row_id}"));
                let res = if !s
                    .put_if_absent("otp-consumed", &used_key, &json!({"used_at": super::now_iso()}))
                    .unwrap()
                {
                    "consumed"
                } else {
                    s.audit(
                        agent,
                        "messages.otp",
                        "messages",
                        &super::now_iso(),
                        &json!({
                            "conversation_id": "ax:Care",
                            "message_id": row_id,
                            "target_origin": "https://care.test",
                            "purpose": "login",
                            "origin_policy": "target-origin",
                        }),
                    )
                    .unwrap();
                    "issued"
                };
                out_l.lock().unwrap().push(res.to_string());
            });

            t_cand.join().unwrap();
            t_legacy.join().unwrap();
            let res = outcomes.lock().unwrap();
            assert_eq!(
                res.iter().filter(|r| r.as_str() == "issued").count(),
                1,
                "trial={trial} outcomes={res:?}"
            );
            let check = Store::open_with_key(&race_db, &[b'k'; 32]).unwrap();
            assert_eq!(check.audits().unwrap().len(), 1);
            assert_eq!(check.count("otp-consumed").unwrap(), 1);
        }

        // Part B: Explicitly isolated 0.3.10+-only file store.
        let db_iso = dir.path().join("isolated.sqlite3");
        {
            let mut b = Broker::new(Store::create_stable_ax_only(&db_iso, &[b'k'; 32]).unwrap()).unwrap();
            assert!(b.store().supports_stable_ax_replay().unwrap());
            b.create_agent(agent).unwrap();
            b.enable_trusted_local(agent).unwrap();
            b.add_source("messages", "messages", "Fixture").unwrap();
            b.set_memory_texts(ax_rows("Now", &body));
            assert!(
                b.request_messages_auth_code(agent, args.as_object().unwrap())
                    .unwrap()["handle"]
                    .is_string()
            );
            assert_eq!(b.store().count("otp-consumed").unwrap(), 6);
        }
        let reopened_iso = Store::open_with_key(&db_iso, &[b'k'; 32]).unwrap();
        assert!(reopened_iso.supports_stable_ax_replay().unwrap());
        let mut cand_iso = Broker::new(reopened_iso).unwrap();
        for label in &clock_labels {
            cand_iso.set_memory_texts(ax_rows(label, &body));
            assert!(matches!(
                cand_iso.request_messages_auth_code(agent, args.as_object().unwrap()),
                Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_consumed"
            ));
        }
        assert_eq!(cand_iso.store().audits().unwrap().len(), 1);
        cand_iso.set_memory_texts(ax_rows("Now", &fresh_body));
        assert!(
            cand_iso
                .request_messages_auth_code(agent, args.as_object().unwrap())
                .unwrap()["handle"]
                .is_string()
        );
        assert_eq!(cand_iso.store().audits().unwrap().len(), 2);

        // Concurrent Candidate-vs-Candidate AX races on isolated store across relabels.
        for trial in 0..4 {
            let iso_race = dir.path().join(format!("iso_race_{trial}.sqlite3"));
            {
                let mut b = Broker::new(Store::create_stable_ax_only(&iso_race, &[b'k'; 32]).unwrap()).unwrap();
                b.create_agent(agent).unwrap();
                b.enable_trusted_local(agent).unwrap();
                b.add_source("messages", "messages", "Fixture").unwrap();
            }
            let barrier = Arc::new(Barrier::new(2));
            let outcomes = Arc::new(Mutex::new(Vec::<String>::new()));
            let label_b = clock_labels[trial % 3].clone();

            let spawn_reader = |label: String| {
                let db_r = iso_race.clone();
                let bar_r = barrier.clone();
                let out_r = outcomes.clone();
                let rows_r = ax_rows(&label, &body);
                let args_r = args.clone();
                std::thread::spawn(move || {
                    let mut b = Broker::new(Store::open_with_key(&db_r, &[b'k'; 32]).unwrap()).unwrap();
                    b.set_memory_texts(rows_r);
                    bar_r.wait();
                    let res = match b.request_messages_auth_code(agent, args_r.as_object().unwrap()) {
                        Ok(_) => "issued".to_string(),
                        Err(BrokerError::AuthCode { reason, .. }) => reason,
                        Err(err) => panic!("unexpected iso error: {err:?}"),
                    };
                    out_r.lock().unwrap().push(res);
                })
            };
            let t1 = spawn_reader("Now".into());
            let t2 = spawn_reader(label_b);
            t1.join().unwrap();
            t2.join().unwrap();
            let mut res = outcomes.lock().unwrap().clone();
            res.sort();
            assert_eq!(res, vec!["issued".to_string(), "otp_consumed".to_string()]);
            let check = Store::open_with_key(&iso_race, &[b'k'; 32]).unwrap();
            assert_eq!(check.audits().unwrap().len(), 1);
        }
    }

    #[test]
    fn disappearing_newest_consumed_sms_never_falls_back_across_polls() {
        use crate::{
            broker::Broker,
            email_mime::EmailMessage,
            messages_adapter::{MessageAdapter, TextMessage},
            storage::Store,
        };
        use chrono::{Duration, Utc};
        use serde_json::{Value, json};
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};

        struct SeqAdapter {
            batches: Mutex<VecDeque<Vec<TextMessage>>>,
            fallback: Vec<TextMessage>,
        }
        impl MessageAdapter for SeqAdapter {
            fn check_connection(&self) -> Result<Value, BrokerError> {
                Ok(json!({"status": "ready", "backend": "db"}))
            }
            fn recent(
                &self,
                _max_age: i64,
                _scope: &str,
                _sender: Option<&str>,
                _limit: usize,
            ) -> Result<Vec<TextMessage>, BrokerError> {
                let mut q = self.batches.lock().unwrap();
                Ok(q.pop_front().unwrap_or_else(|| self.fallback.clone()))
            }
            fn search(&self, _q: &str, _scope: &str, _limit: usize) -> Result<Vec<TextMessage>, BrokerError> {
                Ok(Vec::new())
            }
            fn get(&self, _id: &str) -> Result<Option<TextMessage>, BrokerError> {
                Ok(None)
            }
            fn list_conversations(&self) -> Result<Vec<Value>, BrokerError> {
                Ok(Vec::new())
            }
        }

        let agent = "service:fixture";
        let now = Utc::now();
        let older = TextMessage {
            message_id: "older".into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "81".repeat(3)),
            sent_at: Some((now - Duration::seconds(30)).to_rfc3339()),
        };
        let newer = TextMessage {
            message_id: "newer".into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "82".repeat(3)),
            sent_at: Some((now - Duration::seconds(8)).to_rfc3339()),
        };
        let tied = TextMessage {
            message_id: "tied".into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "83".repeat(3)),
            sent_at: newer.sent_at.clone(),
        };
        let fresh = TextMessage {
            message_id: "fresh".into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "84".repeat(3)),
            sent_at: Some(now.to_rfc3339()),
        };
        let started = (now - Duration::seconds(40))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();

        let make_broker = |batches: Vec<Vec<TextMessage>>, fallback: Vec<TextMessage>| {
            let mut b = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
            b.create_agent(agent).unwrap();
            b.enable_trusted_local(agent).unwrap();
            let mut all = vec![vec![newer.clone()]];
            all.extend(batches);
            b.register_message_adapter(
                "messages",
                Arc::new(SeqAdapter {
                    batches: Mutex::new(VecDeque::from(all)),
                    fallback,
                }),
                Some("Fixture"),
            )
            .unwrap();
            let prime = json!({"target_origin":"https://care.test","purpose":"login","wait_seconds":0});
            assert_eq!(
                b.request_messages_auth_code(agent, prime.as_object().unwrap())
                    .unwrap()["provenance"]["message_id"],
                "newer"
            );
            b
        };

        // 1. Direct scoped SMS: [older, consumed newer] -> [older] must time out otp_consumed.
        let b1 = make_broker(vec![vec![older.clone(), newer.clone()], vec![older.clone()]], vec![older.clone()]);
        let scoped = json!({
            "target_origin": "https://care.test",
            "purpose": "login",
            "conversation_scope": "thread",
            "sender": "Care",
            "max_age_seconds": 105,
            "challenge_started_at": started,
            "wait_seconds": 1
        });
        assert!(matches!(
            b1.request_messages_auth_code(agent, scoped.as_object().unwrap()),
            Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_consumed"
        ));
        assert_eq!(b1.store().count("otp-consumed").unwrap(), 1);

        // 2. Direct SMS: disappearing newest -> delayed fresh within budget succeeds.
        let b2 = make_broker(
            vec![vec![older.clone(), newer.clone()], vec![older.clone()], vec![older.clone(), fresh.clone()]],
            vec![older.clone(), fresh.clone()],
        );
        let scoped2 = json!({
            "target_origin": "https://care.test",
            "purpose": "login",
            "max_age_seconds": 105,
            "challenge_started_at": started,
            "wait_seconds": 2
        });
        assert_eq!(
            b2.request_messages_auth_code(agent, scoped2.as_object().unwrap()).unwrap()["provenance"]["message_id"],
            "fresh"
        );

        // 3. Direct SMS: tied fresh candidate at the consumed newest timestamp is allowed.
        let b3 = make_broker(
            vec![vec![older.clone(), newer.clone()], vec![older.clone(), tied.clone()]],
            vec![older.clone(), tied.clone()],
        );
        assert_eq!(
            b3.request_messages_auth_code(agent, scoped.as_object().unwrap()).unwrap()["provenance"]["message_id"],
            "tied"
        );

        // 4. request_otp: disappearing newest consumed SMS must NOT fall back to older across polls.
        let b4 = make_broker(vec![vec![older.clone(), newer.clone()], vec![older.clone()]], vec![older.clone()]);
        let otp_args = json!({"target_origin":"https://care.test","purpose":"login","wait_seconds":1});
        assert!(matches!(
            b4.request_otp(agent, otp_args.as_object().unwrap()),
            Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_consumed"
        ));
        assert_eq!(b4.store().count("otp-consumed").unwrap(), 1);

        // 5. request_otp: disappearing newest SMS does not hide a fresh authorized email.
        let mut b5 = make_broker(vec![vec![older.clone(), newer.clone()], vec![older.clone()]], vec![older.clone()]);
        b5.add_source("mail", "email", "Mail").unwrap();
        b5.set_memory_emails(
            "mail",
            vec![EmailMessage {
                message_id: "m1".into(),
                account_id: "mail".into(),
                sender: "otp@care.test".into(),
                subject: "Login".into(),
                body: format!("Care verification code is {}", "85".repeat(3)),
                received_at: Some(now.to_rfc3339()),
            }],
        );
        assert_eq!(
            b5.request_otp(agent, otp_args.as_object().unwrap()).unwrap()["provenance"]["source"],
            "email"
        );
        assert_eq!(b5.store().count("otp-consumed").unwrap(), 2);
        assert!(
            b5.store()
                .audits()
                .unwrap()
                .iter()
                .all(|a| a["metadata"]["message_id"] != "older")
        );
    }

    #[test]
    fn shared_legacy_daemon_excludes_ax_but_allows_db_queue() {
        use crate::{
            broker::Broker,
            messages_adapter::{TextMessage, parse_ax_messages_snapshot},
            storage::Store,
        };
        use serde_json::json;
        use std::{
            fs,
            io::{Read, Write},
            os::unix::{fs::PermissionsExt, net::UnixListener},
            process::Command,
        };

        let Ok(dir) = std::env::var("AA_TEST_LEGACY_DAEMON_HOME") else {
            let home = tempfile::tempdir().unwrap();
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "otp::tests::shared_legacy_daemon_excludes_ax_but_allows_db_queue"])
                .env("HOME", home.path())
                .env("AA_TEST_LEGACY_DAEMON_HOME", home.path())
                .status()
                .unwrap();
            assert!(status.success());
            return;
        };
        let socket = std::path::Path::new(&dir).join(".local/state/agent-autofill/broker.sock");
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();

        let peer = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let payload = if req.starts_with("GET /v1/health") {
                    json!({"status": "ok", "pid": std::process::id(), "build": [1, 1], "version": "0.3.7"})
                        .to_string()
                } else {
                    json!({"handle": format!("afh_v1_{}", "b".repeat(64))}).to_string()
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                )
                .unwrap();
            }
        });

        let agent = "service:fixture";
        let mut b = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
        b.create_agent(agent).unwrap();
        b.enable_trusted_local(agent).unwrap();
        b.add_source("messages", "messages", "Fixture").unwrap();
        b.forward_handles = true;
        b.set_memory_texts(parse_ax_messages_snapshot(
            &format!("@a1 statictext \"Care, Care verification code is {}, Now\"", "71".repeat(3)),
            None,
        ));
        let args = json!({"target_origin":"https://care.test","purpose":"login",
                          "wait_seconds":0,"delivery":"fmu"});
        assert!(matches!(
            b.request_messages_auth_code(agent, args.as_object().unwrap()),
            Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_timestamp_unavailable"
        ));
        assert_eq!(b.store().count("otp-consumed").unwrap(), 0);

        // DB row still works against the legacy 0.3.7 daemon's /v1/issue-local queue.
        b.set_memory_texts(vec![TextMessage {
            message_id: "db-1".into(),
            conversation_id: "thread".into(),
            sender: "Care".into(),
            body: format!("Care verification code is {}", "73".repeat(3)),
            sent_at: Some(super::now_iso()),
        }]);
        let out = b.request_messages_auth_code(agent, args.as_object().unwrap()).unwrap();
        assert_eq!(out["handle"], format!("afh_v1_{}", "b".repeat(64)));
        peer.join().unwrap();
    }
}
