// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Scope, identifier, origin, registrable-domain, and provenance validation matching `service_scope.py`.

use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use url::Url;

use crate::error::BrokerError;

pub const MAX_BATCH_RECORDS: usize = 100;
pub const MAX_RECORD_ID_LENGTH: usize = 128;
pub const MAX_FIELD_ID_LENGTH: usize = 128;
pub const MAX_TEXT_LENGTH: usize = 4096;
pub const MAX_SCOPE_ITEMS: usize = 100;
pub const FORM_MAPPING_NAMESPACE: &str = "form-mapping";

pub const RECORD_TYPES: &[&str] = &["profile", "credential", "financial"];
pub const PROFILE_METADATA_FIELDS: &[&str] = &[
    "persona",
    "field_id",
    "category",
    "display_name",
    "sensitivity",
    "allowed_origins",
    "allowed_purposes",
    "provenance",
    "updated_at",
];

pub const TRUSTED_LOCAL_READ_OPERATIONS: &[&str] = &[
    "profile.read",
    "credential.read",
    "credential.use",
    "financial.read",
    "email.search",
    "email.read",
    "email.otp",
    "email.verification_link",
    "messages.search",
    "messages.list",
    "messages.read",
    "messages.otp",
];

const FORBIDDEN_TRANSIENT_PARTS: &[&str] = &[
    "access_token",
    "auth_code",
    "captcha",
    "cookie",
    "csrf",
    "credential_handle",
    "handle",
    "login_code",
    "one_time",
    "otp",
    "refresh_token",
    "session",
    "token",
    "verification_code",
];

const FORBIDDEN_SENSITIVE_PARTS: &[&str] = &[
    "account_number",
    "card_number",
    "credential",
    "cvc",
    "cvv",
    "financial",
    "handle",
    "password",
    "payment",
    "routing_number",
    "security_code",
];

const FORBIDDEN_PROVENANCE_EXTRA: &[&str] = &[
    "account_number",
    "card_number",
    "cvc",
    "cvv",
    "number",
    "password",
    "raw",
    "routing_number",
    "secret",
    "security_code",
    "value",
    "values",
];

pub const FORBIDDEN_PROFILE_CATEGORIES: &[&str] = &[
    "credential",
    "financial",
    "handle",
    "otp",
    "password",
    "payment",
    "session",
    "token",
    "cookie",
];

const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "com.au", "net.au", "org.au", "edu.au",
    "gov.au", "co.nz", "org.nz", "govt.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.br",
    "org.br", "com.cn", "net.cn", "org.cn", "gov.cn", "com.hk", "com.sg", "com.tw", "co.kr",
    "co.in", "net.in", "org.in", "co.za", "com.mx", "com.ar", "com.tr", "co.il",
];

const SHARED_HOSTING_SUFFIXES: &[&str] = &[
    "github.io",
    "gitlab.io",
    "bitbucket.io",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "herokuapp.com",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "cloudfront.net",
    "azurewebsites.net",
    "onrender.com",
    "fly.dev",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "surge.sh",
];

const SSO_SUBDOMAIN_PREFIXES: &[&str] = &[
    "auth",
    "login",
    "id",
    "sso",
    "signin",
    "accounts",
    "account",
    "identity",
    "oauth",
];

static LAST_NOW: Mutex<Option<DateTime<Utc>>> = Mutex::new(None);
static RE_RAW_DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{8,}").unwrap());
static RE_IDENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_.:-]*$").unwrap());
static RE_FIELD_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$").unwrap());
static RE_NON_ALNUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^A-Za-z0-9]+").unwrap());

/// Monotonic UTC ISO-8601 timestamp matching Python `models.now_iso()`.
pub fn now_iso() -> String {
    let mut guard = LAST_NOW.lock().unwrap();
    let mut current = Utc::now();
    if let Some(prev) = *guard
        && current <= prev
    {
        current = prev + Duration::microseconds(1);
    }
    *guard = Some(current);
    current.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
}

pub fn parse_iso_datetime(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S") {
        return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
    }
    None
}

/// Detect common full-number forms without treating safe last-four hints as raw.
pub fn contains_raw_financial_number(value: &str) -> bool {
    if RE_RAW_DIGITS.is_match(value) {
        return true;
    }
    // Check for >=12 digits separated only by spaces or hyphens not bounded by alnum.
    let chars: Vec<char> = value.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i].is_ascii_digit()
            && (i == 0 || !chars[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i;
            let mut digits = 0usize;
            while j < n && (chars[j].is_ascii_digit() || chars[j].is_ascii_whitespace() || chars[j] == '-') {
                if chars[j].is_ascii_digit() {
                    digits += 1;
                }
                j += 1;
            }
            if digits >= 12 && (j == n || !chars[j].is_ascii_alphanumeric()) {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

pub fn normalize_snake_case(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut camel_split = String::with_capacity(value.len() + 8);
    for (i, &ch) in chars.iter().enumerate() {
        if i > 0
            && ch.is_ascii_uppercase()
            && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit())
        {
            camel_split.push('_');
        }
        camel_split.push(ch);
    }
    RE_NON_ALNUM
        .replace_all(&camel_split, "_")
        .to_ascii_lowercase()
        .trim_matches('_')
        .to_string()
}

pub fn matches_forbidden_parts(value: &str, forbidden_parts: &[&str]) -> bool {
    let normalized = normalize_snake_case(value);
    if normalized.is_empty() {
        return false;
    }
    let parts: Vec<&str> = normalized.split('_').collect();
    for &forbidden in forbidden_parts {
        let tokens: Vec<&str> = forbidden.split('_').collect();
        if tokens.len() == 1 {
            if parts.contains(&tokens[0]) {
                return true;
            }
        } else if parts.len() >= tokens.len()
            && parts.windows(tokens.len()).any(|w| w == tokens.as_slice())
        {
            return true;
        }
    }
    false
}

pub fn forbidden_transient_name(value: &str) -> bool {
    matches_forbidden_parts(value, FORBIDDEN_TRANSIENT_PARTS)
}

pub fn forbidden_sensitive_name(value: &str) -> bool {
    matches_forbidden_parts(value, FORBIDDEN_SENSITIVE_PARTS)
}

pub fn validate_no_transient_name(value: &str, label: &str) -> Result<(), BrokerError> {
    if forbidden_transient_name(value) {
        return Err(BrokerError::Invalid(format!(
            "{label} cannot store transient authentication material"
        )));
    }
    Ok(())
}

pub fn normal_identifier(value: Option<&Value>, label: &str) -> Result<String, BrokerError> {
    let raw = value
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::Invalid(format!("{label} must be a string")))?;
    if forbidden_transient_name(raw) {
        return Err(BrokerError::Invalid(format!(
            "{label} cannot store transient authentication material"
        )));
    }
    let result = raw.trim().to_ascii_lowercase();
    if result.is_empty() || result.len() > MAX_RECORD_ID_LENGTH {
        return Err(BrokerError::Invalid(format!(
            "{label} must be 1 to {MAX_RECORD_ID_LENGTH} characters"
        )));
    }
    if !RE_IDENT.is_match(&result) {
        return Err(BrokerError::Invalid(format!(
            "{label} contains unsupported characters"
        )));
    }
    if RE_RAW_DIGITS.is_match(&result) {
        return Err(BrokerError::Invalid(format!(
            "{label} must not contain a raw financial number"
        )));
    }
    Ok(result)
}

pub fn normal_field_id(value: Option<&Value>, label: &str) -> Result<String, BrokerError> {
    let raw = value
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::Invalid(format!("{label} must be a string")))?;
    if forbidden_transient_name(raw) {
        return Err(BrokerError::Invalid(format!(
            "{label} cannot store transient authentication material"
        )));
    }
    let result = raw.trim().to_ascii_lowercase();
    if result.is_empty() || result.len() > MAX_FIELD_ID_LENGTH {
        return Err(BrokerError::Invalid(format!(
            "{label} must be 1 to {MAX_FIELD_ID_LENGTH} characters"
        )));
    }
    if !RE_FIELD_ID.is_match(&result) {
        return Err(BrokerError::Invalid(format!(
            "{label} contains unsupported characters"
        )));
    }
    if RE_RAW_DIGITS.is_match(&result) {
        return Err(BrokerError::Invalid(format!(
            "{label} must not contain a raw financial number"
        )));
    }
    Ok(result)
}

pub fn normal_text(
    value: Option<&Value>,
    label: &str,
    required: bool,
    strip: bool,
) -> Result<String, BrokerError> {
    let raw = value
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::Invalid(format!("{label} must be a string")))?;
    let result = if strip { raw.trim() } else { raw };
    if required && result.is_empty() {
        return Err(BrokerError::Invalid(format!("{label} is required")));
    }
    if result.chars().count() > MAX_TEXT_LENGTH {
        return Err(BrokerError::Invalid(format!("{label} is too long")));
    }
    Ok(result.to_string())
}

fn parse_origin_parts(raw: &str) -> Option<(String, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let has_scheme = trimmed.contains("://");
    let candidate = if has_scheme {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    let host_raw = parsed.host_str()?;
    if host_raw.chars().any(char::is_whitespace) {
        return None;
    }
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let scheme = if has_scheme {
        parsed.scheme().to_ascii_lowercase()
    } else {
        String::new()
    };
    let port = parsed.port();
    let normalized_port = match (scheme.as_str(), port) {
        ("https", Some(443)) | ("http", Some(80)) => None,
        _ => port,
    };
    Some((scheme, host, normalized_port))
}

pub fn normalize_origin_str(raw: &str, label: &str) -> Result<String, BrokerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BrokerError::Invalid(format!("{label} is required")));
    }
    if trimmed.chars().count() > MAX_TEXT_LENGTH {
        return Err(BrokerError::Invalid(format!("{label} is too long")));
    }
    let (scheme, host, port) =
        parse_origin_parts(trimmed).ok_or_else(|| BrokerError::Invalid(format!("{label} is invalid")))?;
    if !scheme.is_empty() && scheme != "http" && scheme != "https" {
        return Err(BrokerError::Invalid(format!(
            "{label} must use http or https"
        )));
    }
    let suffix = match port {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    if !scheme.is_empty() {
        Ok(format!("{scheme}://{host}{suffix}"))
    } else {
        Ok(format!("{host}{suffix}"))
    }
}

pub fn normalize_origin(value: Option<&Value>, label: &str) -> Result<String, BrokerError> {
    let text = normal_text(value, label, true, true)?;
    normalize_origin_str(&text, label)
}

pub fn origin_hostname(value: &str) -> Result<String, BrokerError> {
    let normalized = normalize_origin_str(value, "origin")?;
    let (_, host, _) = parse_origin_parts(&normalized)
        .ok_or_else(|| BrokerError::Invalid("origin is invalid".into()))?;
    Ok(host)
}

pub fn origin_matches(left: Option<&str>, right: Option<&str>) -> bool {
    let (Some(l), Some(r)) = (left, right) else {
        return left.is_none() && right.is_none();
    };
    if l.trim() == "*" {
        return !r.trim().is_empty();
    }
    let (Some(a), Some(b)) = (parse_origin_parts(l), parse_origin_parts(r)) else {
        return false;
    };
    a == b || ((a.0.is_empty() || b.0.is_empty()) && a.1 == b.1 && a.2 == b.2)
}

pub fn registrable_domain(hostname: &str) -> Option<String> {
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    let ip_cand = host.trim_matches(|c| c == '[' || c == ']');
    if ip_cand.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 || *labels.last()? == "localhost" {
        return None;
    }
    let two_label = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if SHARED_HOSTING_SUFFIXES.contains(&two_label.as_str())
        || MULTI_LABEL_PUBLIC_SUFFIXES.contains(&two_label.as_str())
    {
        if labels.len() < 3 {
            return None;
        }
        return Some(format!("{}.{}", labels[labels.len() - 3], two_label));
    }
    Some(two_label)
}

pub fn registrable_domains_match(left_host: &str, right_host: &str) -> bool {
    match (registrable_domain(left_host), registrable_domain(right_host)) {
        (Some(l), Some(r)) => l == r,
        _ => false,
    }
}

pub fn sso_subdomain_rank(hostname: &str, reg_domain: &str) -> u8 {
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if host == reg_domain {
        return 1;
    }
    let dot_reg = format!(".{reg_domain}");
    let prefix = host.strip_suffix(&dot_reg).unwrap_or("");
    let sub_labels: Vec<&str> = prefix.split('.').filter(|p| !p.is_empty()).collect();
    if let (Some(first), Some(last)) = (sub_labels.first(), sub_labels.last())
        && (SSO_SUBDOMAIN_PREFIXES.contains(first) || SSO_SUBDOMAIN_PREFIXES.contains(last))
    {
        return 0;
    }
    if sub_labels == ["www"] {
        return 1;
    }
    2
}

pub fn scope_origins(value: Option<&Value>, label: &str) -> Result<Vec<String>, BrokerError> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| BrokerError::Invalid(format!("{label} must be a list of at most {MAX_SCOPE_ITEMS} origins")))?;
    if arr.len() > MAX_SCOPE_ITEMS {
        return Err(BrokerError::Invalid(format!(
            "{label} must be a list of at most {MAX_SCOPE_ITEMS} origins"
        )));
    }
    for item in arr {
        if item.as_str().is_some_and(|s| s.trim() == "*") {
            return Ok(Vec::new());
        }
    }
    let mut out = Vec::new();
    for item in arr {
        let norm = normalize_origin(Some(item), label)?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

pub fn scope_purposes(value: Option<&Value>, label: &str) -> Result<Vec<String>, BrokerError> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| BrokerError::Invalid(format!("{label} must be a list of at most {MAX_SCOPE_ITEMS} purposes")))?;
    if arr.len() > MAX_SCOPE_ITEMS {
        return Err(BrokerError::Invalid(format!(
            "{label} must be a list of at most {MAX_SCOPE_ITEMS} purposes"
        )));
    }
    for item in arr {
        if item.as_str().is_some_and(|s| s.trim() == "*") {
            return Ok(Vec::new());
        }
    }
    let mut out = Vec::new();
    for item in arr {
        let p = normal_text(Some(item), label, true, true)?;
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

fn is_forbidden_provenance_key(key: &str) -> bool {
    if forbidden_transient_name(key) || forbidden_sensitive_name(key) {
        return true;
    }
    let normalized = normalize_snake_case(key);
    if normalized == "body"
        || normalized == "code"
        || FORBIDDEN_TRANSIENT_PARTS.contains(&normalized.as_str())
        || FORBIDDEN_PROVENANCE_EXTRA.contains(&normalized.as_str())
    {
        return true;
    }
    normalized.split('_').any(|part| {
        FORBIDDEN_TRANSIENT_PARTS.contains(&part) || FORBIDDEN_PROVENANCE_EXTRA.contains(&part)
    })
}

fn clean_provenance_value(item: &Value, depth: usize) -> Result<Value, BrokerError> {
    if depth > 4 {
        return Err(BrokerError::Invalid("provenance is too deeply nested".into()));
    }
    match item {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_forbidden_provenance_key(k) {
                    continue;
                }
                out.insert(k.clone(), clean_provenance_value(v, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        Value::Array(arr) => {
            if arr.len() > MAX_SCOPE_ITEMS {
                return Err(BrokerError::Invalid("provenance list is too long".into()));
            }
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                out.push(clean_provenance_value(v, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::String(s) => {
            if s.chars().count() > MAX_TEXT_LENGTH {
                return Err(BrokerError::Invalid("provenance text is too long".into()));
            }
            if contains_raw_financial_number(s) {
                return Err(BrokerError::Invalid(
                    "provenance contains a raw financial number".into(),
                ));
            }
            Ok(Value::String(s.clone()))
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(item.clone()),
    }
}

pub fn safe_provenance(
    value: Option<&Value>,
    default_source: &str,
) -> Result<Map<String, Value>, BrokerError> {
    let Some(val) = value else {
        let mut m = Map::new();
        m.insert("source".into(), Value::String(default_source.into()));
        return Ok(m);
    };
    if val.is_null() {
        let mut m = Map::new();
        m.insert("source".into(), Value::String(default_source.into()));
        return Ok(m);
    }
    if !val.is_object() {
        return Err(BrokerError::Invalid("provenance must be an object".into()));
    }
    let cleaned = clean_provenance_value(val, 0)?;
    let mut map = match cleaned {
        Value::Object(m) => m,
        _ => return Err(BrokerError::Invalid("provenance must be an object".into())),
    };
    map.entry("source".to_string())
        .or_insert_with(|| Value::String(default_source.into()));
    Ok(map)
}

pub fn profile_scalar(value: &Value, label: &str) -> Result<Value, BrokerError> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(value.clone()),
        Value::String(s) => {
            if s.chars().count() > MAX_TEXT_LENGTH {
                return Err(BrokerError::Invalid(format!("{label} is too long")));
            }
            Ok(value.clone())
        }
        Value::Array(arr) => {
            if arr.len() > MAX_SCOPE_ITEMS {
                return Err(BrokerError::Invalid(format!("{label} list is too long")));
            }
            for item in arr {
                match item {
                    Value::Null | Value::Bool(_) | Value::Number(_) => {}
                    Value::String(s) => {
                        if s.chars().count() > MAX_TEXT_LENGTH {
                            return Err(BrokerError::Invalid(format!("{label} is too long")));
                        }
                    }
                    _ => {
                        return Err(BrokerError::Invalid(format!(
                            "{label} must be a scalar or short list of scalars"
                        )));
                    }
                }
            }
            Ok(value.clone())
        }
        Value::Object(_) => Err(BrokerError::Invalid(format!(
            "{label} must be a scalar or short list of scalars"
        ))),
    }
}

pub fn record_type(value: Option<&Value>) -> Result<String, BrokerError> {
    let raw = value
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::Invalid("record_type must be a string".into()))?;
    let norm = raw.trim().to_ascii_lowercase();
    if !RECORD_TYPES.contains(&norm.as_str()) {
        return Err(BrokerError::Invalid(
            "record_type must be profile, credential, or financial".into(),
        ));
    }
    Ok(norm)
}

pub fn entry_record_id(entry: &Map<String, Value>, rtype: &str) -> Result<String, BrokerError> {
    let mut provided = Vec::new();
    if let Some(v) = entry.get("record_id")
        && !v.is_null()
    {
        provided.push(v);
    }
    if rtype == "profile"
        && let Some(v) = entry.get("field_id")
        && !v.is_null()
    {
        provided.push(v);
    }
    if rtype == "credential"
        && let Some(v) = entry.get("credential_id")
        && !v.is_null()
    {
        provided.push(v);
    }
    if provided.is_empty() {
        return Err(BrokerError::Invalid("record_id is required".into()));
    }
    let mut normalized_set = HashSet::new();
    let mut first = None;
    for cand in provided {
        let id = normal_identifier(Some(cand), "record_id")?;
        validate_no_transient_name(&id, "record_id")?;
        if first.is_none() {
            first = Some(id.clone());
        }
        normalized_set.insert(id);
    }
    if normalized_set.len() != 1 {
        return Err(BrokerError::Invalid("record id aliases must match".into()));
    }
    Ok(first.unwrap())
}

pub fn record_scope_allowed(
    allowed_origins: &[String],
    allowed_purposes: &[String],
    target_origin: &str,
    purpose: &str,
    trusted_local: bool,
) -> Result<(), BrokerError> {
    if trusted_local {
        return Ok(());
    }
    if !allowed_origins.is_empty()
        && !allowed_origins
            .iter()
            .any(|allowed| origin_matches(Some(allowed.as_str()), Some(target_origin)))
    {
        return Err(BrokerError::Authorization(
            "target origin is not allowed for record".into(),
        ));
    }
    if !allowed_purposes.is_empty() && !allowed_purposes.iter().any(|p| p == purpose) {
        return Err(BrokerError::Authorization(
            "purpose is not allowed for record".into(),
        ));
    }
    Ok(())
}

pub fn credential_scope_allowed(
    item: &Map<String, Value>,
    target_origin: &str,
    purpose: &str,
    trusted_local: bool,
) -> Result<(), BrokerError> {
    if trusted_local {
        return Ok(());
    }
    let allowed_origins = value_string_vec(item.get("allowed_origins"));
    let allowed_purposes = value_string_vec(item.get("allowed_purposes"));
    if !allowed_purposes.is_empty() && !allowed_purposes.iter().any(|p| p == purpose) {
        return Err(BrokerError::Authorization(
            "purpose is not allowed for record".into(),
        ));
    }
    if allowed_origins.is_empty() {
        return Ok(());
    }
    if allowed_origins
        .iter()
        .any(|allowed| origin_matches(Some(allowed.as_str()), Some(target_origin)))
    {
        return Ok(());
    }
    if let Some(raw_origin) = item.get("origin").and_then(Value::as_str)
        && !raw_origin.trim().is_empty()
        && let (Ok(default_origin), Ok(target_host)) = (
            normalize_origin_str(raw_origin, "credential origin"),
            origin_hostname(target_origin),
        )
        && let Ok(cred_host) = origin_hostname(&default_origin)
        && allowed_origins == vec![default_origin]
        && registrable_domains_match(&cred_host, &target_host)
    {
        return Ok(());
    }
    Err(BrokerError::Authorization(
        "target origin is not allowed for record".into(),
    ))
}

pub fn bounded_limit(value: Option<&Value>, default: usize) -> Result<usize, BrokerError> {
    let Some(val) = value else {
        return Ok(default.clamp(1, 100));
    };
    if val.is_null() {
        return Ok(default.clamp(1, 100));
    }
    if val.is_boolean() {
        return Err(BrokerError::Invalid("limit must be an integer".into()));
    }
    let n = val
        .as_i64()
        .ok_or_else(|| BrokerError::Invalid("limit must be an integer".into()))?;
    Ok(n.clamp(1, 100) as usize)
}

pub fn parse_offset(value: Option<&Value>) -> Result<usize, BrokerError> {
    let Some(val) = value else {
        return Ok(0);
    };
    if val.is_null() {
        return Ok(0);
    }
    if val.is_boolean() {
        return Err(BrokerError::Invalid(
            "offset must be a nonnegative integer".into(),
        ));
    }
    let n = val
        .as_i64()
        .ok_or_else(|| BrokerError::Invalid("offset must be a nonnegative integer".into()))?;
    if n < 0 {
        return Err(BrokerError::Invalid(
            "offset must be a nonnegative integer".into(),
        ));
    }
    Ok(n as usize)
}

pub fn metadata_page<T>(items: Vec<T>, limit: usize, offset: usize) -> Vec<T> {
    items.into_iter().skip(offset).take(limit.clamp(1, 100)).collect()
}

pub fn value_string_vec(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}
