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
use crate::email_adapter::EmailAdapter;
use crate::email_mime::EmailMessage;
use crate::error::BrokerError;
use crate::messages_adapter::{
    MessageAdapter, TextMessage, is_tapback_reaction_body, sender_matches_filter,
};
use crate::scope::{
    bounded_limit, normal_text, normalize_origin_str, now_iso, origin_hostname, origin_matches,
    parse_iso_datetime, registrable_domain,
};

const VERIFICATION_LINK_TRAILING: &[char] = &[
    '.', ',', ';', ':', '!', '?', ')', ']', '}', '>', '\'',
];

static OTP_SENDER_DOMAINS: LazyLock<HashMap<&'static str, &'static [&'static str]>> =
    LazyLock::new(|| {
        HashMap::from([
            (
                "accountscenter.facebook.com",
                &["facebookmail.com", "email.meta.com", "account.meta.com"][..],
            ),
            ("airfrance.com", &["service-flyingblue.com"][..]),
            ("auth.openai.com", &["tm.openai.com", "tm1.openai.com"][..]),
            ("chatgpt.com", &["tm.openai.com", "tm1.openai.com"][..]),
            ("empower-retirement.com", &["empower.com"][..]),
            (
                "facebook.com",
                &["facebookmail.com", "email.meta.com", "account.meta.com"][..],
            ),
            ("flyingblue.com", &["service-flyingblue.com"][..]),
            ("identity.airfranceklm.com", &["service-flyingblue.com"][..]),
            ("jal.co.jp", &["jal.com"][..]),
            ("jallogin.jal.co.jp", &["jal.com"][..]),
            ("klm.com", &["service-flyingblue.com"][..]),
            (
                "m.facebook.com",
                &["facebookmail.com", "email.meta.com", "account.meta.com"][..],
            ),
            (
                "participant.empower-retirement.com",
                &["empower.com", "empower-retirement.com"][..],
            ),
            ("www.airfrance.com", &["service-flyingblue.com"][..]),
            (
                "www.facebook.com",
                &["facebookmail.com", "email.meta.com", "account.meta.com"][..],
            ),
            ("www.flyingblue.com", &["service-flyingblue.com"][..]),
            ("www.jal.co.jp", &["jal.com"][..]),
            ("www.jal.com", &["jal.com"][..]),
            ("www.klm.com", &["service-flyingblue.com"][..]),
            ("www121.jal.co.jp", &["jal.com"][..]),
        ])
    });

static SMS_OTP_BRAND_ALIASES: LazyLock<HashMap<&'static str, &'static [&'static str]>> =
    LazyLock::new(|| {
        HashMap::from([
            ("accounts.google.com", &["google"][..]),
            ("amazon.com", &["amazon", "aws"][..]),
            ("americanexpress.com", &["amex", "american express"][..]),
            ("apple.com", &["apple", "icloud"][..]),
            ("auth.openai.com", &["openai", "chatgpt"][..]),
            ("aws.amazon.com", &["amazon", "aws"][..]),
            ("bankofamerica.com", &["bank of america", "bofa"][..]),
            ("capitalone.com", &["capital one"][..]),
            ("chase.com", &["chase", "jpmorgan"][..]),
            ("chatgpt.com", &["openai", "chatgpt"][..]),
            ("citi.com", &["citi", "citibank"][..]),
            ("citibank.com", &["citi", "citibank"][..]),
            ("empower-retirement.com", &["empower", "empower retirement"][..]),
            ("empower.com", &["empower", "empower retirement"][..]),
            ("facebook.com", &["facebook", "meta"][..]),
            ("fb.com", &["facebook", "meta"][..]),
            ("google.com", &["google"][..]),
            ("icloud.com", &["apple", "icloud"][..]),
            ("instagram.com", &["instagram", "meta"][..]),
            ("live.com", &["microsoft"][..]),
            ("microsoft.com", &["microsoft"][..]),
            ("microsoftonline.com", &["microsoft"][..]),
            ("office.com", &["microsoft"][..]),
            ("openai.com", &["openai", "chatgpt"][..]),
            ("paypal.com", &["paypal"][..]),
            ("twitter.com", &["twitter"][..]),
            ("wellsfargo.com", &["wells fargo"][..]),
            ("x.com", &["twitter"][..]),
        ])
    });

const SMS_OTP_BRAND_STOPWORDS: &[&str] = &[
    "and", "app", "auth", "code", "com", "for", "login", "mail", "net", "not", "one", "org", "otp",
    "pin", "sms", "sso", "the", "use", "web", "you", "your",
];

static RE_VERIFICATION_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s<>"']+"#).unwrap());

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
    if domain == host {
        return true;
    }
    OTP_SENDER_DOMAINS
        .get(host.as_str())
        .is_some_and(|aliases| aliases.contains(&domain.as_str()))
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
    let Ok(host) = origin_hostname(target_origin) else {
        return false;
    };
    let reg_domain = registrable_domain(&host);
    let mut allowed_domains: HashSet<String> = HashSet::new();
    allowed_domains.insert(host.clone());
    if let Some(ref rd) = reg_domain {
        allowed_domains.insert(rd.clone());
    }
    if let Some(aliases) = OTP_SENDER_DOMAINS.get(host.as_str()) {
        for a in *aliases {
            allowed_domains.insert((*a).to_string());
        }
    }
    if let Some(ref rd) = reg_domain
        && let Some(aliases) = OTP_SENDER_DOMAINS.get(rd.as_str())
    {
        for a in *aliases {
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

    let mut keywords: HashSet<String> = HashSet::new();
    if let Some(aliases) = SMS_OTP_BRAND_ALIASES.get(host.as_str()) {
        for a in *aliases {
            keywords.insert((*a).to_string());
        }
    }
    if let Some(ref rd) = reg_domain {
        if let Some(aliases) = SMS_OTP_BRAND_ALIASES.get(rd.as_str()) {
            for a in *aliases {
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

// Only an empty selection is retryable. A mismatch or an expired code is final.
fn select_email_auth_code(
    messages: Vec<EmailMessage>,
    account_id: &str,
    target_origin: Option<&str>,
    max_age_seconds: i64,
) -> Result<Option<(EmailMessage, String)>, BrokerError> {
    let now = Utc::now();
    let max_age = chrono::Duration::seconds(max_age_seconds);
    let mut candidates: Vec<(EmailMessage, String, DateTime<Utc>)> = Vec::new();
    let mut stale = false;
    let mut unmatched = false;

    for m in messages {
        if m.account_id != account_id {
            return Err(BrokerError::Invalid(
                "Email message belongs to a different mailbox".into(),
            ));
        }
        let Some(received_at) = message_received_at(m.received_at.as_deref()) else {
            continue;
        };
        let age = now - received_at;
        if age < chrono::Duration::zero() || age > chrono::Duration::hours(1) {
            continue;
        }
        let codes = extract_email_auth_codes(&m.subject, &m.body);
        if codes.is_empty() {
            continue;
        }
        if target_origin.is_some_and(|target| !otp_sender_matches(&m.sender, target)) {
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

impl Broker {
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
            return self.request_messages_auth_code(agent_id, &forwarded);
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

        let authorize = || {
            self.authorized(
                agent_id,
                "email.otp",
                account_id,
                normalized_target.as_deref(),
                normalized_purpose.as_deref(),
            )
        };
        authorize()?;
        self.store.purge_legacy_otp_markers()?;
        let adapter = self.ensure_email_source(account_id)?;
        let lookback = (max_age_seconds * 2).clamp(900, 3600);
        let sender_target = normalized_target
            .as_deref()
            .filter(|_| origin_policy == "target-origin");
        let check_mailbox = || {
            let messages = match &adapter {
                Some(ad) => ad.recent(lookback)?,
                None => self.memory_emails.get(account_id).cloned().unwrap_or_default(),
            };
            select_email_auth_code(messages, account_id, sender_target, max_age_seconds)
        };
        let (msg, code) = match check_mailbox()? {
            Some(found) => found,
            None => {
                std::thread::sleep(std::time::Duration::from_secs(1));
                authorize()?;
                check_mailbox()?.ok_or_else(|| {
                    BrokerError::auth_code(
                        "otp_not_found",
                        "No authentication code was found after one recheck",
                        "Stop checking this request. Ask the user to verify delivery on the original site",
                    )
                })?
            }
        };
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

        Ok(json!({
            "code": code,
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
        self.store.purge_legacy_otp_markers()?;
        let adapter = self.ensure_email_source(&account_id)?;
        let now = Utc::now();
        let messages: Vec<EmailMessage> = if let Some(ad) = adapter {
            ad.recent(max_age_seconds)?
        } else {
            self.memory_emails
                .get(&account_id)
                .cloned()
                .unwrap_or_default()
        };

        let mut candidates: Vec<(EmailMessage, String)> = Vec::new();
        for message in messages {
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
                if let Ok(link_origin) = normalize_origin_str(link, "verification link")
                    && origin_matches(Some(&link_origin), Some(&target))
                {
                    candidates.push((message.clone(), link.to_string()));
                }
            }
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

    pub fn request_messages_auth_code(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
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

        self.store.purge_legacy_otp_markers()?;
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
        let mut candidates: Vec<(TextMessage, String, DateTime<Utc>)> = Vec::new();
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
            let age = (now - received_at).num_milliseconds() as f64 / 1000.0;
            if !(-5.0..=3600.0).contains(&age) {
                continue;
            }
            let codes = extract_auth_codes(&m.body);
            if codes.is_empty() {
                continue;
            }
            if policy == "target-origin"
                && !messages_otp_matches_target(
                    &m.sender,
                    &m.body,
                    normalized_target.as_deref().unwrap_or(""),
                )
            {
                unmatched = unmatched || age <= max_age_seconds as f64;
                continue;
            }
            if age > max_age_seconds as f64 {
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
                    "Only expired authentication codes were found in Messages",
                    "Request a new SMS code on the website, then retry",
                ));
            }
            if unmatched {
                return Err(BrokerError::auth_code(
                    "otp_service_mismatch",
                    "No recent Messages code matched the target service",
                    "Verify the SMS sender or retry with explicit origin_policy='messages-read' or a sender filter if the service sends generic texts",
                ));
            }
            return Err(BrokerError::auth_code(
                "otp_not_found",
                "No authentication code was found in recent Messages",
                "Wait for SMS delivery and retry; ensure iPhone Text Message Forwarding to this Mac is enabled",
            ));
        }

        let newest_received_at = candidates.iter().map(|c| c.2).max().unwrap();
        let newest: Vec<_> = candidates
            .into_iter()
            .filter(|c| c.2 == newest_received_at)
            .collect();
        if newest.len() != 1 {
            return Err(BrokerError::auth_code(
                "otp_ambiguous",
                "No unambiguous recent authentication code in Messages",
                "Complete verification manually, narrow with sender/conversation_scope, or request one new code",
            ));
        }

        let (msg, code, _) = newest.into_iter().next().unwrap();
        let used_key = sha256_hex(&format!(
            "messages\0{resolved_source_id}\0{}",
            msg.message_id
        ));
        if !self
            .store
            .put_if_absent("otp-consumed", &used_key, &json!({"used_at": now_iso()}))?
        {
            return Err(BrokerError::auth_code(
                "otp_consumed",
                "Authentication code already consumed",
                "Check whether sign-in succeeded; otherwise request a new SMS code on the website",
            ));
        }

        self.store.audit(
            agent_id,
            "messages.otp",
            &resolved_source_id,
            &now_iso(),
            &json!({
                "conversation_id": msg.conversation_id,
                "message_id": msg.message_id,
                "target_origin": normalized_target,
                "purpose": normalized_purpose,
                "origin_policy": policy,
            }),
        )?;

        Ok(json!({
            "code": code,
            "provenance": {
                "source": "messages",
                "source_id": resolved_source_id,
                "conversation_id": msg.conversation_id,
                "message_id": msg.message_id,
                "received_at": msg.sent_at,
            }
        }))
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
    use super::{messages_otp_matches_target, otp_sender_matches};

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
}
