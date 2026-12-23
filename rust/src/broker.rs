// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Local-first personal information broker matching Python `agent_autofill/service*.py`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use rand::RngCore;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use crate::context_memory::{
    CONTEXT_NAMESPACE, authorized_context_fields, get_task_context, is_context_fresh,
    persona_fields, scope_matches, write_context,
};
use crate::email_adapter::EmailAdapter;
use crate::email_mime::EmailMessage;
use crate::error::BrokerError;
use crate::messages_adapter::{MessageAdapter, TextMessage};
use crate::form_cache::{self, FormCache};
use crate::form_classify::{
    build_group_summary, chrome_field_semantic_ci, effective_form_field_label, field_semantics,
    is_ephemeral_locator_uid, masked_recipient_initials, normalize_form_label, safe_country_code,
    safe_state_code,
};
use crate::form_memory::{match_form_fields as match_form_fields_impl, profile_group_id};
use crate::scope::{
    FORBIDDEN_PROFILE_CATEGORIES, FORM_MAPPING_NAMESPACE, MAX_BATCH_RECORDS, MAX_RECORD_ID_LENGTH,
    MAX_SCOPE_ITEMS, MAX_TEXT_LENGTH, PROFILE_METADATA_FIELDS, TRUSTED_LOCAL_READ_OPERATIONS,
    bounded_limit, contains_raw_financial_number, credential_scope_allowed, entry_record_id,
    forbidden_sensitive_name, forbidden_transient_name, metadata_page, normal_field_id,
    normal_identifier, normal_text, normalize_origin, normalize_origin_str, normalize_snake_case,
    now_iso, origin_hostname, origin_matches, parse_iso_datetime, parse_offset, profile_scalar,
    record_scope_allowed, record_type, registrable_domain, registrable_domains_match,
    safe_provenance, scope_origins, scope_purposes, sso_subdomain_rank, validate_no_transient_name,
    value_string_vec,
};
use crate::secrets::{SecretPan, SecretString, ct_eq_str};
use crate::storage::{AuditWrite, Store};

pub const PROFILE_ENTRY_KEYS: &[&str] = &[
    "record_type",
    "record_id",
    "field_id",
    "persona",
    "category",
    "display_name",
    "value",
    "sensitivity",
    "allowed_origins",
    "allowed_purposes",
    "provenance",
];

const CREDENTIAL_ENTRY_KEYS: &[&str] = &[
    "record_type",
    "record_id",
    "credential_id",
    "name",
    "origin",
    "username",
    "password",
    "totp_uri",
    "linked_origins",
    "auth_method",
    "sso_account_hint",
    "proxy_profiles",
    "post_login_notes",
    "date_last_used",
    "note",
    "sensitivity",
    "allowed_origins",
    "allowed_purposes",
    "provenance",
];

const LOGIN_METADATA: &[&str] = &[
    "linked_origins", "auth_method", "sso_account_hint", "proxy_profiles",
    "post_login_notes", "date_last_used",
];

fn login_metadata(entry: &Map<String, Value>, prior: Option<&Value>) -> Result<Map<String, Value>, BrokerError> {
    let mut meta = Map::new();
    for &key in LOGIN_METADATA {
        let Some(v) = entry.get(key).filter(|v| !v.is_null()).or_else(|| prior?.get(key)) else {
            continue;
        };
        let value = match key {
            "linked_origins" => {
                let links = scope_origins(Some(v), key)?;
                if (links.is_empty() && v != &json!([])) || links.iter().any(|s| !s.contains("://") || s.contains('*')) {
                    return Err(BrokerError::Invalid("linked_origins must be explicit HTTP or HTTPS origins".into()));
                }
                json!(links)
            }
            "proxy_profiles" => {
                let values = v.as_array().filter(|a| a.len() <= MAX_SCOPE_ITEMS)
                    .ok_or_else(|| BrokerError::Invalid("invalid proxy_profiles".into()))?;
                let mut profiles = Vec::new();
                for raw in values {
                    let profile = normal_identifier(Some(raw), "proxy profile")?;
                    if !profiles.contains(&profile) { profiles.push(profile); }
                }
                json!(profiles)
            }
            _ => {
                let text = normal_text(Some(v), key, true, true)?;
                if key == "auth_method" && !matches!(text.as_str(), "password" | "apple_sso" | "google_sso" | "passkey" | "magic_link") {
                    return Err(BrokerError::Invalid("invalid auth_method".into()));
                }
                if key == "date_last_used" && parse_iso_datetime(&text).is_none() {
                    return Err(BrokerError::Invalid("invalid date_last_used".into()));
                }
                if matches!(key, "post_login_notes" | "sso_account_hint") &&
                    (contains_raw_financial_number(&text) || text.to_lowercase().contains("otpauth://")) {
                    return Err(BrokerError::Invalid("login hints must not contain secrets".into()));
                }
                text.into()
            }
        };
        meta.insert(key.into(), value);
    }
    Ok(meta)
}

fn login_rank(meta: &Value) -> (std::cmp::Reverse<i64>, &str) {
    let stamp = meta.get("date_last_used").unwrap_or(&meta["updated_at"]);
    let rank = stamp.as_str().and_then(parse_iso_datetime).map_or(0, |t| t.timestamp_micros());
    (std::cmp::Reverse(rank), meta["credential_id"].as_str().unwrap_or_default())
}

fn login_step<'a>(meta: &'a Map<String, Value>, state: &str, proxy: Option<&str>) -> Option<&'a str> {
    let method = meta.get("auth_method").and_then(Value::as_str).unwrap_or("password");
    match state {
        "proxy_select" => {
            let profiles = value_string_vec(meta.get("proxy_profiles"));
            (!profiles.is_empty() && proxy.is_none_or(|p| profiles.iter().any(|s| s == p))).then_some("select_proxy")
        }
        "otp_challenge" => Some("request_otp"),
        "google_sso" | "apple_sso" | "login_sso_only" =>
            (matches!(method, "google_sso" | "apple_sso") && (state == method || state == "login_sso_only")).then_some(method),
        _ if method != "password" => Some(method),
        "login_username" => Some("fill_username"),
        "login_password" => Some("fill_password"),
        _ => Some("login"),
    }
}

const FINANCIAL_ENTRY_KEYS: &[&str] = &[
    "record_type",
    "record_id",
    "kind",
    "display_name",
    "values",
    "matching_hints",
    "is_default",
    "sensitivity",
    "allowed_origins",
    "allowed_purposes",
    "provenance",
];

const PROFILE_SCOPE_PATCH_KEYS: &[&str] = &[
    "mode",
    "record_type",
    "record_id",
    "field_id",
    "group_id",
    "category",
    "display_name",
    "sensitivity",
    "allowed_origins",
    "allowed_purposes",
    "group_label",
    "is_primary",
    "provenance",
];

const CREDENTIAL_SCOPE_PATCH_KEYS: &[&str] = &[
    "mode",
    "record_type",
    "record_id",
    "credential_id",
    "name",
    "origin",
    "username",
    "note",
    "allowed_origins",
    "allowed_purposes",
    "provenance",
];

const FINANCIAL_SCOPE_PATCH_KEYS: &[&str] = &[
    "mode",
    "record_type",
    "record_id",
    "display_name",
    "matching_hints",
    "is_default",
    "allowed_origins",
    "allowed_purposes",
    "provenance",
];

const FORBIDDEN_SCOPE_PATCH_SECRET_KEYS: &[&str] = &[
    "value",
    "values",
    "password",
    "card_number",
    "security_code",
    "additional_security_code",
    "cvv",
    "cvc",
    "account_number",
    "bank_account_number",
    "routing_number",
];

const CREDENTIAL_FIELDS: &[&str] = &["name", "origin", "username", "password", "note"];
const CREDENTIAL_FILL_MODES: &[&str] = &["signup", "password_change", "login", "chrome_save"];
const CHROME_SYNC_STATUSES: &[&str] = &["pending", "synced", "skipped"];

const FINANCIAL_KINDS: &[&str] = &[
    "payment_card",
    "bank_account",
    "financial_account",
    "custom_financial",
];

const SAFE_HINT_KEYS: &[&str] = &[
    "account_last4",
    "aliases",
    "country",
    "currency",
    "expiration_month",
    "expiration_year",
    "hint",
    "institution",
    "last4",
    "network",
    "nickname",
];

const FINANCIAL_RESERVED_FIELDS: &[&str] = &[
    "allowed_origins",
    "allowed_purposes",
    "created_at",
    "display_name",
    "is_default",
    "kind",
    "matching_hints",
    "provenance",
    "record_id",
    "sensitivity",
    "updated_at",
    "values",
];

const PASSWORD_UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const PASSWORD_LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const PASSWORD_DIGITS: &str = "0123456789";
const PASSWORD_DEFAULT_SYMBOLS: &str = "!@#$%^&*-_+=?";
const PASSWORD_AMBIGUOUS_CHARS: &str = "O0Il1|";
const PASSWORD_MIN_LENGTH: usize = 8;
const PASSWORD_MAX_LENGTH: usize = 128;
const PASSWORD_DEFAULT_LENGTH: usize = 20;

static RE_FOUR_DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{4}$").unwrap());
static RE_EXP_MONTH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:0?[1-9]|1[0-2])$").unwrap());
static RE_EIGHT_DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{8,}").unwrap());
static RE_CARD_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]{4,5}$").unwrap());
static RE_PAN_DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]{12,19}$").unwrap());
static RE_SLUG_HOST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9._-]+").unwrap());
static RE_SLUG_USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9_-]+").unwrap());

fn token_urlsafe_32() -> SecretString {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    SecretString::new(URL_SAFE_NO_PAD.encode(bytes))
}

fn token_hex_12() -> String {
    let mut bytes = [0u8; 12];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn dedup_chars(s: &str) -> String {
    let mut seen = HashSet::new();
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if seen.insert(ch) {
            out.push(ch);
        }
    }
    out
}

/// Generate a Chrome-compatible cryptographically strong password locally into a `Zeroizing` wrapper.
#[allow(clippy::too_many_arguments)]
pub fn generate_strong_password(
    length: usize,
    include_uppercase: bool,
    include_lowercase: bool,
    include_digits: bool,
    include_symbols: bool,
    symbols: Option<&str>,
    exclude_ambiguous: bool,
) -> Result<(SecretString, Vec<String>), BrokerError> {
    if !(PASSWORD_MIN_LENGTH..=PASSWORD_MAX_LENGTH).contains(&length) {
        return Err(BrokerError::Invalid(format!(
            "password length must be between {PASSWORD_MIN_LENGTH} and {PASSWORD_MAX_LENGTH}"
        )));
    }
    let symbol_pool = match symbols {
        None => PASSWORD_DEFAULT_SYMBOLS.to_string(),
        Some(s) => {
            if s.is_empty() || s.chars().count() > 64 {
                return Err(BrokerError::Invalid(
                    "symbols must be a non-empty string of at most 64 characters".into(),
                ));
            }
            if s.chars().any(|ch| {
                let ord = ch as u32;
                !(33..=126).contains(&ord)
            }) {
                return Err(BrokerError::Invalid(
                    "symbols must contain only printable ASCII non-whitespace characters".into(),
                ));
            }
            dedup_chars(s)
        }
    };

    let mut pools: Vec<(&'static str, String)> = Vec::new();
    if include_uppercase {
        pools.push(("uppercase", PASSWORD_UPPERCASE.to_string()));
    }
    if include_lowercase {
        pools.push(("lowercase", PASSWORD_LOWERCASE.to_string()));
    }
    if include_digits {
        pools.push(("digits", PASSWORD_DIGITS.to_string()));
    }
    if include_symbols {
        pools.push(("symbols", symbol_pool));
    }
    if exclude_ambiguous {
        for (_, chars) in &mut pools {
            chars.retain(|c| !PASSWORD_AMBIGUOUS_CHARS.contains(c));
        }
    }
    if pools.is_empty() {
        return Err(BrokerError::Invalid(
            "at least one password character class must be enabled".into(),
        ));
    }
    for (name, chars) in &pools {
        if chars.is_empty() {
            return Err(BrokerError::Invalid(format!(
                "password character class '{name}' has no available characters"
            )));
        }
    }
    if length < pools.len() {
        return Err(BrokerError::Invalid(
            "password length is too short for the selected character classes".into(),
        ));
    }

    let mut rng = OsRng;
    let mut chars_out: Vec<char> = Vec::with_capacity(length);
    for (_, chars) in &pools {
        let vec: Vec<char> = chars.chars().collect();
        chars_out.push(*vec.choose(&mut rng).unwrap());
    }
    let combined_str = dedup_chars(&pools.iter().map(|(_, c)| c.as_str()).collect::<String>());
    let combined: Vec<char> = combined_str.chars().collect();
    while chars_out.len() < length {
        chars_out.push(*combined.choose(&mut rng).unwrap());
    }
    chars_out.shuffle(&mut rng);
    let pw: String = chars_out.into_iter().collect();
    let class_names = pools.into_iter().map(|(n, _)| n.to_string()).collect();
    Ok((SecretString::new(pw), class_names))
}

type ScopePatchEntry = (String, String, Map<String, Value>, Map<String, Value>);
type PreparedRecordWrite = (String, String, Map<String, Value>, Option<Map<String, Value>>);

pub struct Broker {
    form_cache: FormCache,
    pub(crate) forward_handles: bool,
    pub(crate) sign_in: crate::saved_sign_in::Session,
    pub(crate) store: Store,
    pub(crate) sources: BTreeMap<String, Value>,
    pub(crate) email_adapters: HashMap<String, Arc<dyn EmailAdapter>>,
    pub(crate) unavailable_email_sources: HashSet<String>,
    pub(crate) removed_email_sources: HashSet<String>,
    pub(crate) message_adapters: BTreeMap<String, Arc<dyn MessageAdapter>>,
    pub(crate) memory_emails: HashMap<String, Vec<EmailMessage>>,
    pub(crate) memory_texts: Vec<TextMessage>,
}

impl Broker {
    pub fn new(store: Store) -> Result<Self, BrokerError> {
        store.purge_legacy_otp_markers()?;
        let mut sources = BTreeMap::new();
        for (key, item) in store.list_entries("source")? {
            sources.insert(key, item);
        }
        Ok(Self {
            form_cache: FormCache::default(),
            forward_handles: false,
            sign_in: Default::default(),
            store,
            sources,
            email_adapters: HashMap::new(),
            unavailable_email_sources: HashSet::new(),
            removed_email_sources: HashSet::new(),
            message_adapters: BTreeMap::new(),
            memory_emails: HashMap::new(),
            memory_texts: Vec::new(),
        })
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn add_source(&mut self, source_id: &str, kind: &str, label: &str) -> Result<(), BrokerError> {
        let item = json!({
            "source_id": source_id,
            "kind": kind,
            "label": label,
        });
        self.store.put("source", source_id, &item)?;
        self.sources.insert(source_id.to_string(), item);
        Ok(())
    }

    pub fn register_email_adapter(
        &mut self,
        source_id: &str,
        adapter: Arc<dyn EmailAdapter>,
        label: Option<&str>,
    ) -> Result<(), BrokerError> {
        if !self.sources.contains_key(source_id) {
            self.add_source(source_id, "email", label.unwrap_or(source_id))?;
        }
        self.unavailable_email_sources.remove(source_id);
        self.removed_email_sources.remove(source_id);
        self.email_adapters.insert(source_id.to_string(), adapter);
        Ok(())
    }

    pub fn mark_email_unavailable(&mut self, source_id: &str) {
        self.email_adapters.remove(source_id);
        self.unavailable_email_sources.insert(source_id.to_string());
    }

    pub fn remove_email_adapter(&mut self, source_id: &str) {
        self.email_adapters.remove(source_id);
        self.unavailable_email_sources.remove(source_id);
    }

    pub fn register_message_adapter(
        &mut self,
        source_id: &str,
        adapter: Arc<dyn MessageAdapter>,
        label: Option<&str>,
    ) -> Result<(), BrokerError> {
        if !self.sources.contains_key(source_id) {
            self.add_source(source_id, "messages", label.unwrap_or(source_id))?;
        }
        self.removed_email_sources.remove(source_id);
        self.message_adapters.insert(source_id.to_string(), adapter);
        Ok(())
    }

    pub fn remove_message_adapter(&mut self, source_id: &str) {
        self.message_adapters.remove(source_id);
    }

    pub fn has_unavailable_email_sources(&self) -> bool {
        !self.unavailable_email_sources.is_empty()
    }

    pub fn set_memory_emails(&mut self, account_id: &str, messages: Vec<EmailMessage>) {
        self.memory_emails.insert(account_id.to_string(), messages);
    }

    pub fn set_memory_texts(&mut self, messages: Vec<TextMessage>) {
        self.memory_texts = messages;
    }

    // -- Agent identities & Grants -------------------------------------------

    pub fn create_agent(&self, agent_id: &str) -> Result<SecretString, BrokerError> {
        let token = token_urlsafe_32();
        let token_hash = sha256_hex(token.expose());
        self.store.put(
            "agent",
            agent_id,
            &json!({
                "agent_id": agent_id,
                "token_hash": token_hash,
                "created_at": now_iso(),
                "revoked": false,
            }),
        )?;
        Ok(token)
    }

    pub fn enable_trusted_local(&self, agent_id: &str) -> Result<(), BrokerError> {
        let mut item = self
            .store
            .get("agent", agent_id)?
            .ok_or_else(|| BrokerError::Authorization("unknown agent identity".into()))?;
        if item.get("revoked").and_then(Value::as_bool) == Some(true) {
            return Err(BrokerError::Authorization(
                "agent identity is revoked".into(),
            ));
        }
        if item.get("trusted_local").and_then(Value::as_bool) != Some(true) {
            if let Some(obj) = item.as_object_mut() {
                obj.insert("trusted_local".into(), Value::Bool(true));
            }
            self.store.put("agent", agent_id, &item)?;
        }
        Ok(())
    }

    pub fn is_trusted_local(&self, agent_id: &str) -> Result<bool, BrokerError> {
        if !agent_id.starts_with("service:") {
            return Ok(false);
        }
        let Some(item) = self.store.get("agent", agent_id)? else {
            return Ok(false);
        };
        Ok(item.get("trusted_local").and_then(Value::as_bool) == Some(true)
            && item.get("revoked").and_then(Value::as_bool) != Some(true))
    }

    pub fn authenticate_agent(&self, agent_id: &str, token: Option<&str>) -> Result<bool, BrokerError> {
        let Some(tok) = token.filter(|s| !s.is_empty()) else {
            return Ok(false);
        };
        let Some(item) = self.store.get("agent", agent_id)? else {
            return Ok(false);
        };
        if item.get("revoked").and_then(Value::as_bool) == Some(true) {
            return Ok(false);
        }
        let Some(stored_hash) = item.get("token_hash").and_then(Value::as_str) else {
            return Ok(false);
        };
        let computed = sha256_hex(tok);
        Ok(ct_eq_str(stored_hash, &computed))
    }

    pub fn list_agents(&self) -> Result<Vec<Value>, BrokerError> {
        let mut out = Vec::new();
        for (_, item) in self.store.list_entries("agent")? {
            if let Some(obj) = item.as_object() {
                let trusted = obj.get("trusted_local").and_then(Value::as_bool) == Some(true);
                out.push(json!({
                    "agent_id": obj.get("agent_id").cloned().unwrap_or(Value::Null),
                    "created_at": obj.get("created_at").cloned().unwrap_or(Value::Null),
                    "revoked": obj.get("revoked").and_then(Value::as_bool).unwrap_or(false),
                    "access_mode": if trusted { "trusted-local-read" } else { "grant-required" },
                }));
            }
        }
        Ok(out)
    }

    pub fn revoke_agent(&self, agent_id: &str) -> Result<(), BrokerError> {
        let mut writes = Vec::new();
        for (key, mut grant) in self.store.list_entries("grant")? {
            if grant.get("agent_id").and_then(Value::as_str) == Some(agent_id) {
                if let Some(obj) = grant.as_object_mut() {
                    obj.insert("revoked".into(), Value::Bool(true));
                }
                writes.push(("grant".to_string(), key, grant));
            }
        }
        if let Some(mut item) = self.store.get("agent", agent_id)? {
            if let Some(obj) = item.as_object_mut() {
                obj.insert("revoked".into(), Value::Bool(true));
            }
            writes.push(("agent".to_string(), agent_id.to_string(), item));
        }
        self.store.apply_changes(&writes, &[], &[], &[], false)
    }

    pub fn grant(
        &self,
        agent_id: &str,
        operation: &str,
        resource_scope: &str,
        target_origin: Option<&str>,
        purpose: Option<&str>,
        expires_in: i64,
    ) -> Result<Value, BrokerError> {
        if !(1..=86400).contains(&expires_in) {
            return Err(BrokerError::Invalid(
                "expires_in must be between 1 and 86400 seconds".into(),
            ));
        }
        let issued = Utc::now();
        let expires = issued + Duration::seconds(expires_in);
        let grant_val = json!({
            "agent_id": agent_id,
            "operation": operation,
            "resource_scope": resource_scope,
            "target_origin": target_origin,
            "purpose": purpose,
            "issued_at": issued.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string(),
            "expires_at": expires.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string(),
            "revoked": false,
        });
        self.store.put("grant", &token_hex_12(), &grant_val)?;
        Ok(grant_val)
    }

    pub fn list_grants(&self) -> Result<Vec<Value>, BrokerError> {
        let now = Utc::now();
        let mut out = Vec::new();
        for (key, item) in self.store.list_entries("grant")? {
            if let Some(mut obj) = item.as_object().cloned() {
                let revoked = obj.get("revoked").and_then(Value::as_bool).unwrap_or(false);
                let active = !revoked
                    && obj
                        .get("expires_at")
                        .and_then(Value::as_str)
                        .and_then(parse_iso_datetime)
                        .is_some_and(|exp| exp > now);
                obj.insert("grant_id".into(), Value::String(key));
                obj.insert("active".into(), Value::Bool(active));
                out.push(Value::Object(obj));
            }
        }
        Ok(out)
    }

    pub fn authorized(
        &self,
        agent_id: &str,
        operation: &str,
        resource: &str,
        origin: Option<&str>,
        purpose: Option<&str>,
    ) -> Result<(), BrokerError> {
        if TRUSTED_LOCAL_READ_OPERATIONS.contains(&operation) && self.is_trusted_local(agent_id)? {
            return Ok(());
        }
        let now = Utc::now();
        for (_, d) in self.store.list_entries("grant")? {
            let Some(obj) = d.as_object() else {
                continue;
            };
            if obj.get("agent_id").and_then(Value::as_str) != Some(agent_id) {
                continue;
            }
            if obj.get("operation").and_then(Value::as_str) != Some(operation) {
                continue;
            }
            let scope = obj.get("resource_scope").and_then(Value::as_str);
            if scope != Some("*") && scope != Some(resource) {
                continue;
            }
            let grant_origin = obj.get("target_origin").and_then(Value::as_str);
            if let Some(go) = grant_origin
                && !origin_matches(Some(go), origin)
            {
                continue;
            }
            let grant_purpose = obj.get("purpose").and_then(Value::as_str);
            if let Some(gp) = grant_purpose
                && Some(gp) != purpose
            {
                continue;
            }
            if obj.get("revoked").and_then(Value::as_bool).unwrap_or(false) {
                continue;
            }
            if obj
                .get("expires_at")
                .and_then(Value::as_str)
                .and_then(parse_iso_datetime)
                .is_some_and(|exp| exp > now)
            {
                return Ok(());
            }
        }
        Err(BrokerError::Authorization(format!(
            "no active grant for {operation}:{resource}"
        )))
    }

    fn read_context(
        &self,
        agent_id: &str,
        target_origin: Option<&Value>,
        purpose: Option<&Value>,
    ) -> Result<(String, String), BrokerError> {
        let to_nonempty = target_origin.and_then(Value::as_str).filter(|s| !s.is_empty());
        let p_nonempty = purpose.and_then(Value::as_str).filter(|s| !s.is_empty());
        if to_nonempty.is_none() || p_nonempty.is_none() {
            if !self.is_trusted_local(agent_id)? {
                return Err(BrokerError::Invalid(
                    "target_origin and purpose are required".into(),
                ));
            }
            return Ok(("local://agent-autofill".into(), "local-read".into()));
        }
        Ok((
            normalize_origin(target_origin, "target_origin")?,
            normal_text(purpose, "purpose", true, true)?,
        ))
    }

    fn requested_fields(
        field_ids: Option<&Value>,
        label: &str,
        allowed: Option<&[&str]>,
        identifiers: bool,
    ) -> Result<Vec<String>, BrokerError> {
        let arr = field_ids
            .and_then(Value::as_array)
            .ok_or_else(|| BrokerError::Invalid(format!("{label} must contain 1 to 100 fields")))?;
        if arr.is_empty() || arr.len() > MAX_SCOPE_ITEMS {
            return Err(BrokerError::Invalid(format!(
                "{label} must contain 1 to 100 fields"
            )));
        }
        let singular = label.trim_end_matches('s');
        let mut out = Vec::with_capacity(arr.len());
        for raw in arr {
            let fid = if identifiers {
                normal_identifier(Some(raw), singular)?
            } else {
                normal_field_id(Some(raw), singular)?
            };
            if out.contains(&fid) {
                return Err(BrokerError::Invalid(format!(
                    "{label} cannot contain duplicate fields"
                )));
            }
            if let Some(allowed_list) = allowed
                && !allowed_list.contains(&fid.as_str())
            {
                return Err(BrokerError::Invalid(format!("unknown {singular}: {fid}")));
            }
            out.push(fid);
        }
        Ok(out)
    }

    fn read_provenance(
        item: &Map<String, Value>,
        default_source: &str,
        record_id: &str,
        target_origin: &str,
        purpose: &str,
        identifier_key: &str,
    ) -> Result<Value, BrokerError> {
        let mut prov = safe_provenance(item.get("provenance"), default_source)?;
        prov.entry("source".to_string())
            .or_insert_with(|| Value::String(default_source.into()));
        prov.insert(identifier_key.into(), Value::String(record_id.into()));
        prov.insert("target_origin".into(), Value::String(target_origin.into()));
        prov.insert("purpose".into(), Value::String(purpose.into()));
        Ok(Value::Object(prov))
    }

    fn same_record(left: &Map<String, Value>, right: &Map<String, Value>) -> bool {
        right.iter().all(|(k, v)| {
            if k == "created_at" || k == "updated_at" {
                true
            } else {
                left.get(k) == Some(v)
            }
        })
    }

    // -- Sources -------------------------------------------------------------

    pub fn list_sources(
        &self,
        kind: Option<&Value>,
        query: Option<&Value>,
        limit: Option<&Value>,
    ) -> Result<Vec<Value>, BrokerError> {
        let norm_kind = match kind.filter(|v| !v.is_null()) {
            Some(v) => Some(normal_text(Some(v), "kind", true, true)?.to_lowercase()),
            None => None,
        };
        let norm_query = match query.filter(|v| !v.is_null()) {
            Some(v) => Some(normal_text(Some(v), "query", true, true)?.to_lowercase()),
            None => None,
        };
        let bounded = bounded_limit(limit, 100)?;
        let mut rows = Vec::new();
        for item in self.sources.values() {
            let item_kind = item
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            if let Some(ref nk) = norm_kind
                && &item_kind != nk
            {
                continue;
            }
            if let Some(ref nq) = norm_query {
                let searchable = format!(
                    "{} {} {}",
                    item.get("source_id").and_then(Value::as_str).unwrap_or(""),
                    item.get("kind").and_then(Value::as_str).unwrap_or(""),
                    item.get("label").and_then(Value::as_str).unwrap_or("")
                )
                .to_lowercase();
                if !searchable.contains(nq) {
                    continue;
                }
            }
            rows.push(item.clone());
            if rows.len() >= bounded {
                break;
            }
        }
        Ok(rows)
    }

    // -- Profile -------------------------------------------------------------

    pub fn profile_defaults(&self, key: &str, item: &Value) -> Result<Map<String, Value>, BrokerError> {
        let mut result = item.as_object().cloned().unwrap_or_default();
        result
            .entry("field_id".to_string())
            .or_insert_with(|| Value::String(key.to_string()));
        result
            .entry("category".to_string())
            .or_insert_with(|| Value::String("custom".into()));
        let fid = result["field_id"].clone();
        result.entry("display_name".to_string()).or_insert(fid);
        result.entry("value".to_string()).or_insert(Value::Null);
        result
            .entry("sensitivity".to_string())
            .or_insert_with(|| Value::String("normal".into()));
        let origins = scope_origins(result.get("allowed_origins"), "allowed_origins")?;
        result.insert("allowed_origins".into(), json!(origins));
        let purposes = scope_purposes(result.get("allowed_purposes"), "allowed_purposes")?;
        result.insert("allowed_purposes".into(), json!(purposes));
        let prov = safe_provenance(result.get("provenance"), "legacy-profile")?;
        result.insert("provenance".into(), Value::Object(prov));
        result
            .entry("updated_at".to_string())
            .or_insert_with(|| Value::String(now_iso()));
        Ok(result)
    }

    pub fn prepare_profile_record(&self, entry: &Map<String, Value>) -> Result<Value, BrokerError> {
        let field_id = entry_record_id(entry, "profile")?;
        validate_no_transient_name(&field_id, "field_id")?;
        if forbidden_sensitive_name(&field_id) {
            return Err(BrokerError::Invalid(
                "profile field id cannot store credential or financial record data".into(),
            ));
        }
        let category = normal_text(entry.get("category"), "category", true, true)?;
        let norm_cat = normalize_snake_case(&category);
        if forbidden_transient_name(&category)
            || norm_cat
                .split('_')
                .any(|part| FORBIDDEN_PROFILE_CATEGORIES.contains(&part))
        {
            return Err(BrokerError::Invalid(
                "profile category cannot hold sensitive record data".into(),
            ));
        }
        let display_name = normal_text(entry.get("display_name"), "display_name", true, true)?;
        if contains_raw_financial_number(&display_name) {
            return Err(BrokerError::Invalid(
                "display_name cannot contain a raw financial number".into(),
            ));
        }
        let default_sens = Value::String("normal".into());
        let sensitivity = normal_text(
            entry.get("sensitivity").or(Some(&default_sens)),
            "sensitivity",
            true,
            true,
        )?;
        let origins = scope_origins(entry.get("allowed_origins"), "allowed_origins")?;
        let purposes = scope_purposes(entry.get("allowed_purposes"), "allowed_purposes")?;
        let raw_val = entry
            .get("value")
            .ok_or_else(|| BrokerError::Invalid("profile value is required".into()))?;
        let val = profile_scalar(raw_val, "profile value")?;
        let prov = safe_provenance(entry.get("provenance"), "local-profile")?;

        let mut record = json!({
            "field_id": field_id,
            "category": category,
            "display_name": display_name,
            "value": val,
            "sensitivity": sensitivity,
            "allowed_origins": origins,
            "allowed_purposes": purposes,
            "provenance": Value::Object(prov),
            "updated_at": now_iso(),
        });
        if let Some(v) = entry.get("persona").filter(|v| !v.is_null()) {
            record["persona"] = normal_identifier(Some(v), "persona")?.into();
        } else if let Some(current) = self.store.get("profile", &field_id)?
            && let Some(persona) = current.get("persona") {
            record["persona"] = persona.clone();
        }
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_profile(
        &self,
        field_id: &str,
        category: &str,
        display_name: &str,
        value: Value,
        sensitivity: &str,
        allowed_origins: Option<Vec<String>>,
        allowed_purposes: Option<Vec<String>>,
        provenance: Option<Value>,
    ) -> Result<(), BrokerError> {
        let mut entry = Map::new();
        entry.insert("record_type".into(), json!("profile"));
        entry.insert("record_id".into(), json!(field_id));
        entry.insert("category".into(), json!(category));
        entry.insert("display_name".into(), json!(display_name));
        entry.insert("value".into(), value);
        entry.insert("sensitivity".into(), json!(sensitivity));
        if let Some(o) = allowed_origins {
            entry.insert("allowed_origins".into(), json!(o));
        }
        if let Some(p) = allowed_purposes {
            entry.insert("allowed_purposes".into(), json!(p));
        }
        if let Some(pr) = provenance {
            entry.insert("provenance".into(), pr);
        }
        let record = self.prepare_profile_record(&entry)?;
        self.store
            .put("profile", record["field_id"].as_str().unwrap(), &record)
    }

    fn iter_profile_fields(
        &self,
        category: Option<&Value>,
        query: Option<&Value>,
    ) -> Result<Vec<Map<String, Value>>, BrokerError> {
        let norm_cat = match category.filter(|v| !v.is_null()) {
            Some(v) => Some(normal_text(Some(v), "category", true, true)?.to_lowercase()),
            None => None,
        };
        let norm_query = match query.filter(|v| !v.is_null()) {
            Some(v) => Some(normal_text(Some(v), "query", true, true)?.to_lowercase()),
            None => None,
        };
        let mut out = Vec::new();
        for (key, raw_item) in self.store.list_entries("profile")? {
            let item = self.profile_defaults(&key, &raw_item)?;
            let mut meta = Map::new();
            for &k in PROFILE_METADATA_FIELDS {
                if let Some(v) = item.get(k) {
                    meta.insert(k.to_string(), v.clone());
                }
            }
            if let Some(ref nc) = norm_cat
                && meta
                    .get("category")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_lowercase()
                    != *nc
            {
                continue;
            }
            if let Some(ref nq) = norm_query {
                let prov = meta.get("provenance").and_then(Value::as_object);
                let searchable = format!(
                    "{} {} {} {} {}",
                    meta.get("field_id").and_then(Value::as_str).unwrap_or(""),
                    meta.get("display_name")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    meta.get("category").and_then(Value::as_str).unwrap_or(""),
                    prov.and_then(|p| p.get("hint"))
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    prov.and_then(|p| p.get("group_label"))
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )
                .to_lowercase();
                if !searchable.contains(nq) {
                    continue;
                }
            }
            out.push(meta);
        }
        Ok(out)
    }

    pub fn list_profile_fields(
        &self,
        category: Option<&Value>,
        query: Option<&Value>,
        limit: Option<&Value>,
        offset: Option<&Value>,
    ) -> Result<Vec<Value>, BrokerError> {
        let items = self.iter_profile_fields(category, query)?;
        let lim = bounded_limit(limit, 100)?;
        let off = parse_offset(offset)?;
        Ok(metadata_page(items, lim, off)
            .into_iter()
            .map(Value::Object)
            .collect())
    }

    pub fn list_profile_groups(&self) -> Result<Vec<Map<String, Value>>, BrokerError> {
        let mut raw_items_by_id: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
        for (key, item) in self.store.list_entries("profile")? {
            raw_items_by_id.insert(key.clone(), self.profile_defaults(&key, &item)?);
        }

        let mut confirmed_bundles_by_fid: HashMap<String, Map<String, Value>> = HashMap::new();
        let mut self_emails: HashSet<String> = HashSet::new();
        let mut self_name_pairs: HashSet<(String, String)> = HashSet::new();
        let mut self_full_names: HashSet<String> = HashSet::new();

        for (ctx_key, bundle_val) in self.store.list_keys_with_prefix(CONTEXT_NAMESPACE, "bundle:")? {
            let Some(bundle) = bundle_val.as_object() else {
                continue;
            };
            if bundle.get("authority").and_then(Value::as_str) != Some("confirmed") {
                continue;
            }
            let Some(fvs) = bundle.get("field_versions").and_then(Value::as_object) else {
                continue;
            };
            if fvs.is_empty()
                || !fvs.iter().all(|(fid, ver)| {
                    raw_items_by_id
                        .get(fid)
                        .and_then(|item| item.get("updated_at"))
                        == Some(ver)
                })
            {
                continue;
            }
            let data = bundle.get("data").and_then(Value::as_object);
            let mut meaning = Map::new();
            meaning.insert(
                "bundle_id".into(),
                bundle
                    .get("id")
                    .cloned()
                    .unwrap_or_else(|| Value::String(ctx_key.clone())),
            );
            meaning.insert(
                "subject".into(),
                data.and_then(|d| d.get("subject"))
                    .cloned()
                    .unwrap_or_else(|| json!("unknown")),
            );
            meaning.insert(
                "role".into(),
                data.and_then(|d| d.get("role"))
                    .cloned()
                    .unwrap_or_else(|| json!("unknown")),
            );
            meaning.insert(
                "currentness".into(),
                data.and_then(|d| d.get("currentness"))
                    .cloned()
                    .unwrap_or_else(|| json!("unknown")),
            );
            meaning.insert(
                "title".into(),
                data.and_then(|d| d.get("title"))
                    .cloned()
                    .unwrap_or_else(|| json!("")),
            );
            for fid in fvs.keys() {
                if !confirmed_bundles_by_fid.contains_key(fid)
                    || ctx_key.starts_with("bundle:review_")
                {
                    confirmed_bundles_by_fid.insert(fid.clone(), meaning.clone());
                }
            }
            if data.and_then(|d| d.get("subject")).and_then(Value::as_str) == Some("self")
                && let Some(fmap) = data.and_then(|d| d.get("fields")).and_then(Value::as_object)
            {
                let get_val = |k: &str| -> String {
                    fmap.get(k)
                        .and_then(Value::as_str)
                        .and_then(|fid| raw_items_by_id.get(fid))
                        .and_then(|item| item.get("value"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_lowercase()
                };
                let fn_val = get_val("first_name");
                let ln_val = get_val("last_name");
                let nm_raw = fmap
                    .get("name")
                    .or_else(|| fmap.get("full_name"))
                    .and_then(Value::as_str)
                    .and_then(|fid| raw_items_by_id.get(fid))
                    .and_then(|item| item.get("value"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let nm_val = normalize_form_label(nm_raw);
                let em_val = get_val("email");
                if !fn_val.is_empty() && !ln_val.is_empty() {
                    self_full_names.insert(normalize_form_label(&format!("{fn_val} {ln_val}")));
                    self_name_pairs.insert((fn_val, ln_val));
                }
                if !nm_val.is_empty() {
                    self_full_names.insert(nm_val);
                }
                if em_val.contains('@') {
                    self_emails.insert(em_val);
                }
            }
        }

        let mut local_fn = String::new();
        let mut local_ln = String::new();
        for item in raw_items_by_id.values() {
            if item
                .get("provenance")
                .and_then(Value::as_object)
                .and_then(|p| p.get("source"))
                .and_then(Value::as_str)
                == Some("chrome-structured-address")
            {
                continue;
            }
            let Some(val) = item.get("value").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            let label_norm = normalize_form_label(
                item.get("display_name")
                    .or_else(|| item.get("field_id"))
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            );
            let fid_norm =
                normalize_form_label(item.get("field_id").and_then(Value::as_str).unwrap_or(""));
            if matches!(label_norm.as_str(), "email" | "email address")
                || matches!(fid_norm.as_str(), "email" | "email address")
            {
                if val.contains('@') {
                    self_emails.insert(val.trim().to_lowercase());
                }
            } else if matches!(label_norm.as_str(), "first name" | "given name")
                || matches!(fid_norm.as_str(), "first name" | "given name")
            {
                local_fn = val.trim().to_lowercase();
            } else if matches!(label_norm.as_str(), "last name" | "family name" | "surname")
                || matches!(fid_norm.as_str(), "last name" | "family name" | "surname")
            {
                local_ln = val.trim().to_lowercase();
            } else if matches!(label_norm.as_str(), "full name" | "name")
                || matches!(fid_norm.as_str(), "full name" | "name")
            {
                self_full_names.insert(normalize_form_label(val));
            }
        }
        if !local_fn.is_empty() && !local_ln.is_empty() {
            self_full_names.insert(normalize_form_label(&format!("{local_fn} {local_ln}")));
            self_name_pairs.insert((local_fn, local_ln));
        }

        let mut groups: HashMap<String, Map<String, Value>> = HashMap::new();
        let mut group_raw_items: HashMap<String, Vec<&Map<String, Value>>> = HashMap::new();
        let mut group_field_ids: HashMap<String, Vec<String>> = HashMap::new();
        let mut group_field_types: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut group_fields_by_type: HashMap<String, BTreeMap<String, String>> = HashMap::new();

        for item in raw_items_by_id.values() {
            let prov = item.get("provenance").and_then(Value::as_object);
            let profile_id = prov
                .and_then(|p| p.get("source_profile_id"))
                .and_then(Value::as_str);
            let source_key = prov
                .and_then(|p| p.get("source_guid").or_else(|| p.get("source_guid_hash")))
                .and_then(Value::as_str);
            let source = if profile_id.is_some() && source_key.is_some() {
                prov.and_then(|p| p.get("source"))
                    .and_then(Value::as_str)
                    .unwrap_or("chrome-structured-address")
            } else {
                prov.and_then(|p| p.get("source"))
                    .and_then(Value::as_str)
                    .unwrap_or("local-profile")
            };
            let gid = profile_group_id(item);
            groups.entry(gid.clone()).or_insert_with(|| {
                let mut m = Map::new();
                m.insert("group_id".into(), Value::String(gid.clone()));
                if let Some(subject) = item.get("persona") {
                    m.insert("persona".into(), subject.clone());
                }
                m.insert("source".into(), Value::String(source.to_string()));
                m.insert(
                    "source_profile_id".into(),
                    profile_id
                        .map(|s| Value::String(s.to_string()))
                        .unwrap_or(Value::Null),
                );
                m
            });
            let fid = item["field_id"].as_str().unwrap_or("").to_string();
            group_field_ids.entry(gid.clone()).or_default().push(fid.clone());
            let ftype = prov
                .and_then(|p| p.get("field_type"))
                .or_else(|| item.get("display_name"))
                .and_then(Value::as_str);
            if let Some(ft) = ftype
                && !ft.is_empty()
            {
                group_field_types
                    .entry(gid.clone())
                    .or_default()
                    .insert(ft.to_string());
                group_fields_by_type
                    .entry(gid.clone())
                    .or_default()
                    .entry(ft.to_string())
                    .or_insert(fid);
            }
            group_raw_items.entry(gid).or_default().push(item);
        }

        let mut out_groups: Vec<Map<String, Value>> = Vec::with_capacity(groups.len());
        for (gid, mut group) in groups {
            let mut fids = group_field_ids.remove(&gid).unwrap_or_default();
            fids.sort();
            let ftypes: Vec<String> = group_field_types
                .remove(&gid)
                .unwrap_or_default()
                .into_iter()
                .collect();
            let fby_type = group_fields_by_type.remove(&gid).unwrap_or_default();
            let field_count = fids.len();
            let is_chrome_group =
                group.get("source").and_then(Value::as_str) == Some("chrome-structured-address");
            let needs_selection = is_chrome_group && field_count > 1;
            group.insert("field_ids".into(), json!(fids));
            group.insert("field_types".into(), json!(ftypes));
            group.insert("fields_by_type".into(), json!(fby_type));
            group.insert("field_count".into(), json!(field_count));
            group.insert("needs_selection".into(), Value::Bool(needs_selection));
            group.insert(
                "selection_reason".into(),
                if needs_selection {
                    Value::String(
                        "Choose this address group by meaning (for example home, work, \
                         origin, or destination) before filling a form."
                            .into(),
                    )
                } else {
                    Value::Null
                },
            );

            let mut confirmed_meaning: Option<Map<String, Value>> = None;
            if let Some(rb_val) = self
                .store
                .get(CONTEXT_NAMESPACE, &format!("bundle:review_{gid}"))?
                && let Some(rb) = rb_val.as_object()
                && rb.get("authority").and_then(Value::as_str) == Some("confirmed")
                && let Some(fvs) = rb.get("field_versions").and_then(Value::as_object)
                && fvs.iter().all(|(fid, ver)| {
                    raw_items_by_id
                        .get(fid)
                        .and_then(|item| item.get("updated_at"))
                        == Some(ver)
                })
            {
                let data = rb.get("data").and_then(Value::as_object);
                let mut m = Map::new();
                m.insert(
                    "bundle_id".into(),
                    rb.get("id").cloned().unwrap_or(Value::Null),
                );
                m.insert(
                    "subject".into(),
                    data.and_then(|d| d.get("subject"))
                        .cloned()
                        .unwrap_or_else(|| json!("unknown")),
                );
                m.insert(
                    "role".into(),
                    data.and_then(|d| d.get("role"))
                        .cloned()
                        .unwrap_or_else(|| json!("unknown")),
                );
                m.insert(
                    "currentness".into(),
                    data.and_then(|d| d.get("currentness"))
                        .cloned()
                        .unwrap_or_else(|| json!("unknown")),
                );
                m.insert(
                    "title".into(),
                    data.and_then(|d| d.get("title"))
                        .cloned()
                        .unwrap_or_else(|| json!("")),
                );
                confirmed_meaning = Some(m);
            } else {
                for fid in &fids {
                    if let Some(cm) = confirmed_bundles_by_fid.get(fid) {
                        confirmed_meaning = Some(cm.clone());
                        break;
                    }
                }
            }
            if let Some(ref cm) = confirmed_meaning {
                group.insert("confirmed_meaning".into(), Value::Object(cm.clone()));
            }

            let mut explicit_label: Option<String> = None;
            let mut explicit_primary = false;
            let mut first_val: Option<String> = None;
            let mut last_val: Option<String> = None;
            let mut full_val: Option<String> = None;
            let mut email_val = String::new();
            let mut state_raw: Option<String> = None;
            let mut country_raw: Option<String> = None;

            if let Some(g_items) = group_raw_items.get(&gid) {
                for g_item in g_items {
                    let prov = g_item.get("provenance").and_then(Value::as_object);
                    if explicit_label.is_none()
                        && let Some(cand) = prov
                            .and_then(|p| {
                                p.get("group_label")
                                    .or_else(|| p.get("label"))
                                    .or_else(|| p.get("hint"))
                            })
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    {
                        explicit_label = Some(cand.to_string());
                    }
                    if prov
                        .and_then(|p| p.get("is_primary"))
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        explicit_primary = true;
                    }
                    let ftype = prov
                        .and_then(|p| p.get("field_type"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let dname = normalize_form_label(
                        g_item
                            .get("display_name")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    );
                    let val_str = g_item.get("value").and_then(Value::as_str);
                    if matches!(ftype, "first_name" | "givenName")
                        || matches!(dname.as_str(), "first name" | "chrome first name")
                    {
                        first_val = val_str.map(ToString::to_string);
                    } else if matches!(ftype, "last_name" | "familyName")
                        || matches!(dname.as_str(), "last name" | "chrome last name")
                    {
                        last_val = val_str.map(ToString::to_string);
                    } else if ftype == "name"
                        || matches!(dname.as_str(), "full name" | "name" | "chrome name")
                    {
                        full_val = val_str.map(ToString::to_string);
                    } else if ftype == "email"
                        || matches!(dname.as_str(), "email" | "email address" | "chrome email")
                    {
                        if let Some(v) = val_str {
                            email_val = v.trim().to_lowercase();
                        }
                    } else if matches!(ftype, "state" | "addressLevel1")
                        || matches!(dname.as_str(), "state" | "province" | "chrome state")
                    {
                        state_raw = val_str.map(ToString::to_string);
                    } else if matches!(ftype, "country" | "countryCode")
                        || matches!(dname.as_str(), "country" | "chrome country")
                    {
                        country_raw = val_str.map(ToString::to_string);
                    }
                }
            }

            let confirmed_self_current = confirmed_meaning.as_ref().is_some_and(|cm| {
                cm.get("subject").and_then(Value::as_str) == Some("self")
                    && cm.get("currentness").and_then(Value::as_str) == Some("current")
            });
            let is_primary = explicit_primary || confirmed_self_current;
            if explicit_label.is_none()
                && let Some(ref cm) = confirmed_meaning
                && let Some(title) = cm
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                explicit_label = Some(title.to_string());
            }

            let mut initials = None;
            let mut state_code = None;
            let mut country_code = None;
            let mut matches_self = false;
            if is_chrome_group || field_count > 1 {
                initials = masked_recipient_initials(
                    first_val.as_deref(),
                    last_val.as_deref(),
                    full_val.as_deref(),
                );
                state_code = safe_state_code(state_raw.as_deref());
                country_code = safe_country_code(country_raw.as_deref());
                let name_pair_match = match (&first_val, &last_val) {
                    (Some(f), Some(l)) => {
                        self_name_pairs.contains(&(f.trim().to_lowercase(), l.trim().to_lowercase()))
                            || self_full_names.contains(&normalize_form_label(&format!("{f} {l}")))
                    }
                    _ => false,
                };
                let full_name_match = full_val.as_deref().is_some_and(|fv| {
                    let parts: Vec<&str> = fv.split_whitespace().collect();
                    self_full_names.contains(&normalize_form_label(fv))
                        || (parts.len() == 2
                            && self_name_pairs
                                .contains(&(parts[0].to_lowercase(), parts[1].to_lowercase())))
                });
                matches_self = confirmed_meaning
                    .as_ref()
                    .is_some_and(|cm| cm.get("subject").and_then(Value::as_str) == Some("self"))
                    || (!email_val.is_empty() && self_emails.contains(&email_val))
                    || name_pair_match
                    || full_name_match;
            }

            let summary = build_group_summary(
                explicit_label.as_deref(),
                is_primary,
                matches_self,
                confirmed_meaning.as_ref(),
                initials.as_deref(),
                state_code.as_deref(),
                country_code.as_deref(),
            );
            group.insert(
                "group_label".into(),
                explicit_label
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            );
            group.insert("is_primary".into(), Value::Bool(is_primary));
            group.insert("matches_self_profile".into(), Value::Bool(matches_self));
            group.insert(
                "recipient_initials".into(),
                initials.clone().map(Value::String).unwrap_or(Value::Null),
            );
            group.insert(
                "state".into(),
                state_code.clone().map(Value::String).unwrap_or(Value::Null),
            );
            group.insert(
                "country".into(),
                country_code.clone().map(Value::String).unwrap_or(Value::Null),
            );
            group.insert(
                "summary".into(),
                summary.map(Value::String).unwrap_or(Value::Null),
            );
            let mut disamb = Map::new();
            disamb.insert("is_primary".into(), Value::Bool(is_primary));
            if let Some(el) = explicit_label {
                disamb.insert("group_label".into(), Value::String(el));
            }
            if matches_self {
                disamb.insert("matches_self_profile".into(), Value::Bool(true));
            }
            if let Some(init) = initials {
                disamb.insert("recipient_initials".into(), Value::String(init));
            }
            if let Some(sc) = state_code {
                disamb.insert("state".into(), Value::String(sc));
            }
            if let Some(cc) = country_code {
                disamb.insert("country".into(), Value::String(cc));
            }
            group.insert("disambiguation".into(), Value::Object(disamb));
            out_groups.push(group);
        }

        out_groups.sort_by(|a, b| {
            let a_key = (
                if a.get("is_primary").and_then(Value::as_bool) == Some(true) {
                    0
                } else {
                    1
                },
                if a.get("matches_self_profile").and_then(Value::as_bool) == Some(true) {
                    0
                } else {
                    1
                },
                a.get("group_id").and_then(Value::as_str).unwrap_or(""),
            );
            let b_key = (
                if b.get("is_primary").and_then(Value::as_bool) == Some(true) {
                    0
                } else {
                    1
                },
                if b.get("matches_self_profile").and_then(Value::as_bool) == Some(true) {
                    0
                } else {
                    1
                },
                b.get("group_id").and_then(Value::as_str).unwrap_or(""),
            );
            a_key.cmp(&b_key)
        });
        Ok(out_groups)
    }

    fn form_mapping_key(target_origin: &str, purpose: &str, label: &str) -> String {
        let digest = sha256_hex(&format!("{target_origin}\0{purpose}\0{label}"));
        format!("mapping_{}", &digest[..24])
    }

    pub fn match_form_fields(
        &self, agent: &str, params: &Map<String, Value>,
    ) -> Result<Vec<Value>, BrokerError> {
        let target_origin = params.get("target_origin").filter(|v| !v.is_null());
        let purpose = params.get("purpose").filter(|v| !v.is_null());
        let persona = params.get("persona").filter(|v| !v.is_null())
            .map(|v| normal_identifier(Some(v), "persona")).transpose()?;
        if target_origin.is_some() != purpose.is_some() {
            return Err(BrokerError::Invalid(
                "target_origin and purpose must be provided together".into(),
            ));
        }
        let bounded = bounded_limit(params.get("limit"), 100)?;
        let norm_target = target_origin.map(|v| normalize_origin(Some(v), "target_origin")).transpose()?;
        let norm_purpose = purpose.map(|v| normal_text(Some(v), "purpose", true, true)).transpose()?;
        let supplied = params.get("form_fingerprint").filter(|v| !v.is_null());
        let alias = params.get("formFingerprint").filter(|v| !v.is_null());
        if supplied.is_some() && alias.is_some() && supplied != alias {
            return Err(BrokerError::Invalid(form_cache::MISMATCH.into()));
        }
        let supplied = supplied.or(alias);
        let invalid_fields = || BrokerError::Invalid("fields must contain 1 to 100 items".into());
        let mut field_objs = Vec::new();
        let digest = if let Some(fields) = params.get("fields").filter(|v| !v.is_null()) {
            let arr = fields.as_array().ok_or_else(invalid_fields)?;
            if arr.is_empty() || arr.len() > MAX_SCOPE_ITEMS {
                return Err(invalid_fields());
            }
            field_objs = arr.iter().map(form_cache::descriptor).collect::<Result<_, _>>()?;
            let digest = form_cache::fingerprint(&norm_target, &norm_purpose, &persona, &field_objs);
            if supplied.is_some_and(|v| v != &digest) {
                return Err(BrokerError::Invalid(form_cache::MISMATCH.into()));
            }
            digest
        } else {
            supplied.ok_or_else(invalid_fields)?.as_str()
                .ok_or_else(|| BrokerError::Invalid(form_cache::MISS.into()))?.to_owned()
        };
        let key = form_cache::Key {
            agent: agent.to_string(), origin: norm_target, purpose: norm_purpose,
            persona, limit: bounded, fingerprint: digest,
        };
        let revision = self.store.revision()?;
        if let Some(mut rows) = self.form_cache.lookup(&key, revision, self)? {
            rows[0]["form_fingerprint"] = Value::String(key.fingerprint);
            rows[0]["cache_hit"] = Value::Bool(true);
            return Ok(rows);
        }
        if field_objs.is_empty() {
            return Err(BrokerError::Invalid(form_cache::MISS.into()));
        }
        field_objs.truncate(bounded);
        // Grant expiry may change the persona join without a store write.
        let expiry = if self.store.count("context")? > 0 && !self.is_trusted_local(agent)? {
            self.list_grants()?.iter()
                .filter(|g| g["agent_id"] == agent && g["operation"] == "profile.read" && g["active"] == true)
                .filter_map(|g| parse_iso_datetime(g["expires_at"].as_str()?)).min()
        } else { None };
        let mut preferences: HashMap<String, Map<String, Value>> = HashMap::new();
        if let (Some(t), Some(p)) = (&key.origin, &key.purpose) {
            for raw in &field_objs {
                let label = effective_form_field_label(raw);
                let norm_label = normalize_form_label(&label);
                if norm_label.is_empty()
                    || is_ephemeral_locator_uid(&label)
                    || is_ephemeral_locator_uid(&norm_label)
                {
                    continue;
                }
                let key = Self::form_mapping_key(t, p, &norm_label);
                if let Some(Value::Object(pref)) = self.store.get(FORM_MAPPING_NAMESPACE, &key)? {
                    preferences.insert(norm_label, pref);
                }
            }
        }

        let group_metadata: HashMap<String, Map<String, Value>> = self
            .list_profile_groups()?
            .into_iter()
            .filter_map(|g| {
                let gid = g.get("group_id")?.as_str()?.to_string();
                Some((gid, g))
            })
            .collect();
        let mut profile_fields = self.iter_profile_fields(None, None)?;
        persona_fields(self, agent, key.origin.as_deref().unwrap_or("local://agent-autofill"),
            key.purpose.as_deref().unwrap_or("local-read"), &mut profile_fields)?;
        let mut rows = match_form_fields_impl(
            &field_objs,
            &profile_fields,
            &preferences,
            key.origin.as_deref(),
            key.purpose.as_deref(),
            &group_metadata,
            key.persona.as_deref(),
        )?;
        if revision != self.store.revision()? || expiry.is_some_and(|e| e <= Utc::now()) {
            return Err(BrokerError::Invalid(form_cache::MISS.into()));
        }
        let digest = key.fingerprint.clone();
        self.form_cache.remember(key, revision, expiry, &rows);
        rows[0]["form_fingerprint"] = Value::String(digest);
        rows[0]["cache_hit"] = Value::Bool(false);
        Ok(rows)
    }

    pub fn record_form_mapping_feedback(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        if params.get("confirmed").and_then(Value::as_bool) != Some(true) {
            return Err(BrokerError::Invalid("confirmed must be true".into()));
        }
        let target = normalize_origin(params.get("target_origin"), "target_origin")?;
        let norm_purpose = normal_text(params.get("purpose"), "purpose", true, true)?;
        let raw_label = params
            .get("field_label")
            .and_then(Value::as_str)
            .unwrap_or("");
        if is_ephemeral_locator_uid(raw_label) {
            return Err(BrokerError::Invalid(
                "field_label cannot be an ephemeral snapshot locator uid".into(),
            ));
        }
        let label = normalize_form_label(raw_label);
        if label.is_empty() {
            return Err(BrokerError::Invalid("field_label is required".into()));
        }
        if is_ephemeral_locator_uid(&label) {
            return Err(BrokerError::Invalid(
                "field_label cannot be an ephemeral snapshot locator uid".into(),
            ));
        }
        validate_no_transient_name(&label, "field_label")?;
        for forbidden in [
            "card number",
            "account number",
            "routing number",
            "security code",
            "credit card",
            "payment",
            "secret",
        ] {
            if label.contains(forbidden) {
                return Err(BrokerError::Invalid(
                    "field_label cannot identify a secret or financial field".into(),
                ));
            }
        }
        let sel_arr = params
            .get("selected_field_ids")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                BrokerError::Invalid("selected_field_ids must contain 1 to 100 items".into())
            })?;
        if sel_arr.is_empty() || sel_arr.len() > MAX_SCOPE_ITEMS {
            return Err(BrokerError::Invalid(
                "selected_field_ids must contain 1 to 100 items".into(),
            ));
        }
        let mut field_ids = Vec::with_capacity(sel_arr.len());
        let mut seen = HashSet::new();
        for item in sel_arr {
            let fid = normal_identifier(Some(item), "selected field id")?;
            if !seen.insert(fid.clone()) {
                return Err(BrokerError::Invalid(
                    "selected_field_ids contain duplicates".into(),
                ));
            }
            field_ids.push(fid);
        }
        let outcome = params
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("accepted");
        if !matches!(outcome, "accepted" | "corrected") {
            return Err(BrokerError::Invalid(
                "outcome must be accepted or corrected".into(),
            ));
        }
        let group_id = match params.get("group_id").filter(|v| !v.is_null()) {
            Some(v) => {
                let gid = normal_text(Some(v), "group_id", true, true)?;
                let group = self.profile_group(&gid)?;
                let gfields: HashSet<String> =
                    value_string_vec(group.get("field_ids")).into_iter().collect();
                if !field_ids.iter().all(|f| gfields.contains(f)) {
                    return Err(BrokerError::Invalid(
                        "selected fields are outside profile group".into(),
                    ));
                }
                Some(gid)
            }
            None => None,
        };
        let known_fields: HashSet<String> = self
            .iter_profile_fields(None, None)?
            .into_iter()
            .filter_map(|m| m.get("field_id").and_then(Value::as_str).map(ToString::to_string))
            .collect();
        if !field_ids.iter().all(|f| known_fields.contains(f)) {
            return Err(BrokerError::Invalid(
                "selected field is not in profile memory".into(),
            ));
        }
        let updated_at = now_iso();
        let record = json!({
            "target_origin": target,
            "purpose": norm_purpose,
            "label": label,
            "field_ids": field_ids,
            "group_id": group_id,
            "outcome": outcome,
            "updated_at": updated_at,
        });
        let key = Self::form_mapping_key(&target, &norm_purpose, &label);
        let audit = AuditWrite {
            agent_id: agent_id.to_string(),
            operation: "form-mapping.write".into(),
            resource: key.clone(),
            created_at: updated_at,
            metadata: json!({
                "target_origin": target,
                "purpose": norm_purpose,
                "label": label,
                "field_ids": field_ids,
                "group_id": group_id,
                "outcome": outcome,
            }),
        };
        self.store.apply_changes(
            &[(FORM_MAPPING_NAMESPACE.to_string(), key, record)],
            &[],
            &[audit],
            &[],
            false,
        )?;
        Ok(json!({
            "status": "stored",
            "target_origin": target,
            "purpose": norm_purpose,
            "label": label,
            "field_ids": field_ids,
            "group_id": group_id,
            "outcome": outcome,
        }))
    }

    fn profile_group(&self, group_id: &str) -> Result<Map<String, Value>, BrokerError> {
        if group_id.trim().is_empty() {
            return Err(BrokerError::Invalid("group_id must be a string".into()));
        }
        for group in self.list_profile_groups()? {
            if group.get("group_id").and_then(Value::as_str) == Some(group_id) {
                return Ok(group);
            }
        }
        Err(BrokerError::Invalid("unknown profile group".into()))
    }

    fn resolve_profile_group_fields(
        &self,
        group_id: &str,
        requested: &[String],
    ) -> Result<Vec<String>, BrokerError> {
        let group = self.profile_group(group_id)?;
        let group_fields: HashSet<String> =
            value_string_vec(group.get("field_ids")).into_iter().collect();
        let mut by_type_ci: HashMap<String, String> = HashMap::new();
        let mut by_semantic: HashMap<&'static str, Vec<String>> = HashMap::new();
        if let Some(fbt) = group.get("fields_by_type").and_then(Value::as_object) {
            for (ftype, fid_val) in fbt {
                if let Some(fid) = fid_val.as_str() {
                    let key_ci = ftype.trim().to_ascii_lowercase();
                    by_type_ci.insert(key_ci, fid.to_string());
                    if let Some(sem) = chrome_field_semantic_ci(ftype) {
                        by_semantic.entry(sem).or_default().push(fid.to_string());
                    }
                }
            }
        }

        let mut resolved = Vec::with_capacity(requested.len());
        for raw_fid in requested {
            let target_fid = if group_fields.contains(raw_fid) {
                raw_fid.clone()
            } else if let Some(mapped) = by_type_ci.get(raw_fid) {
                mapped.clone()
            } else if let Some(sem) = chrome_field_semantic_ci(raw_fid) {
                if let Some(cands) = by_semantic.get(sem)
                    && cands.len() == 1
                {
                    cands[0].clone()
                } else if let Some(mapped) = by_type_ci.get(sem) {
                    mapped.clone()
                } else {
                    return Err(BrokerError::Invalid(
                        "requested profile fields are outside profile group".into(),
                    ));
                }
            } else {
                return Err(BrokerError::Invalid(
                    "requested profile fields are outside profile group".into(),
                ));
            };
            if resolved.contains(&target_fid) {
                return Err(BrokerError::Invalid(
                    "field_ids cannot contain duplicate fields".into(),
                ));
            }
            resolved.push(target_fid);
        }
        Ok(resolved)
    }

    pub fn request_profile_fields(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let (target, purpose) = self.read_context(
            agent_id,
            params.get("target_origin"),
            params.get("purpose"),
        )?;
        let mut requested =
            Self::requested_fields(params.get("field_ids"), "field_ids", None, true)?;
        if let Some(gid) = params.get("group_id").filter(|v| !v.is_null()) {
            let gid_str = gid
                .as_str()
                .ok_or_else(|| BrokerError::Invalid("group_id must be a string".into()))?;
            requested = self.resolve_profile_group_fields(gid_str, &requested)?;
        }

        let mut versions = HashMap::new();
        if let Some(v) = params.get("persona").filter(|v| !v.is_null()) {
            let subject = normal_identifier(Some(v), "persona")?;
            let mut fields = self.iter_profile_fields(None, None)?;
            persona_fields(self, agent_id, &target, &purpose, &mut fields)?;
            fields.retain(|f| f.get("persona").is_some_and(|s| s == &subject));
            let mut resolved = Vec::new();
            for key in &requested {
                let exact = fields.iter().any(|field| field["field_id"] == *key);
                let mut matches = fields.iter().filter(|f| {
                    if exact { f["field_id"] == *key } else { field_semantics(f).contains(key.as_str()) }
                });
                let field = matches.next().filter(|f| matches.next().is_none() && !versions.contains_key(f["field_id"].as_str().unwrap()))
                    .ok_or_else(|| BrokerError::Invalid("field unavailable or ambiguous for persona".into()))?;
                let id = field["field_id"].as_str().unwrap().to_owned();
                versions.insert(id.clone(), field["updated_at"].clone());
                resolved.push(id);
            }
            requested = resolved;
        }
        let mut bundle: Option<Map<String, Value>> = None;
        if let Some(bid_val) = params.get("bundle_id").filter(|v| !v.is_null()) {
            let bid = normal_identifier(Some(bid_val), "bundle_id")?;
            let bval = self
                .store
                .get(CONTEXT_NAMESPACE, &format!("bundle:{bid}"))?
                .ok_or_else(|| BrokerError::Invalid("bundle unavailable in this context".into()))?;
            let bobj = bval
                .as_object()
                .ok_or_else(|| BrokerError::Invalid("bundle unavailable in this context".into()))?;
            if !scope_matches(bobj, &target, &purpose) {
                return Err(BrokerError::Invalid(
                    "bundle unavailable in this context".into(),
                ));
            }
            let bfids = value_string_vec(bobj.get("field_ids"));
            authorized_context_fields(self, agent_id, &bfids, &target, &purpose, false)?;
            let bfids_set: HashSet<String> = bfids.into_iter().collect();
            if !is_context_fresh(self, bobj)?
                || !requested.iter().all(|f| bfids_set.contains(f))
            {
                return Err(BrokerError::Invalid(
                    "bundle evidence changed or selected fields are outside bundle".into(),
                ));
            }
            bundle = Some(bobj.clone());
        }

        let trusted_local = self.is_trusted_local(agent_id)?;
        let mut out = Map::new();
        for fid in &requested {
            self.authorized(agent_id, "profile.read", fid, Some(&target), Some(&purpose))?;
            let raw_item = self
                .store
                .get("profile", fid)?
                .ok_or_else(|| BrokerError::Invalid(format!("unknown profile field: {fid}")))?;
            if !versions.is_empty() && versions.get(fid) != raw_item.get("updated_at") {
                return Err(BrokerError::Invalid("persona evidence changed during read".into()));
            }
            if let Some(ref b) = bundle
                && raw_item.get("updated_at")
                    != b.get("field_versions")
                        .and_then(Value::as_object)
                        .and_then(|fv| fv.get(fid))
            {
                return Err(BrokerError::Invalid(
                    "bundle evidence changed during read; review the bundle".into(),
                ));
            }
            let item = self.profile_defaults(fid, &raw_item)?;
            let allowed_origins = value_string_vec(item.get("allowed_origins"));
            let allowed_purposes = value_string_vec(item.get("allowed_purposes"));
            record_scope_allowed(
                &allowed_origins,
                &allowed_purposes,
                &target,
                &purpose,
                trusted_local,
            )?;
            let prov = Self::read_provenance(
                &item,
                "local-profile",
                fid,
                &target,
                &purpose,
                "field_id",
            )?;
            out.insert(
                fid.clone(),
                json!({
                    "value": item["value"],
                    "provenance": prov,
                }),
            );
        }

        if let Some(ref b) = bundle
            && !is_context_fresh(self, b)?
        {
            return Err(BrokerError::Invalid(
                "bundle evidence changed during read; review the bundle".into(),
            ));
        }

        self.store.audit(
            agent_id,
            "profile.read",
            &requested.join(","),
            &now_iso(),
            &json!({
                "target_origin": target,
                "purpose": purpose,
                "field_ids": requested,
            }),
        )?;
        Ok(Value::Object(out))
    }

    // -- Credentials ---------------------------------------------------------

    pub(crate) fn credential_defaults(
        &self,
        key: &str,
        item: &Value,
    ) -> Result<Map<String, Value>, BrokerError> {
        let mut result = item.as_object().cloned().unwrap_or_default();
        let cid = result
            .get("credential_id")
            .and_then(Value::as_str)
            .unwrap_or(key)
            .to_string();
        result.insert("credential_id".into(), Value::String(cid.clone()));
        result
            .entry("name".to_string())
            .or_insert_with(|| Value::String(cid));
        result
            .entry("origin".to_string())
            .or_insert_with(|| Value::String(String::new()));
        result
            .entry("username".to_string())
            .or_insert_with(|| Value::String(String::new()));
        result
            .entry("password".to_string())
            .or_insert_with(|| Value::String(String::new()));
        result
            .entry("note".to_string())
            .or_insert_with(|| Value::String(String::new()));

        let allowed_origins = match result.get("allowed_origins") {
            None | Some(Value::Null) => {
                let origin_str = result.get("origin").and_then(Value::as_str).unwrap_or("");
                if origin_str.is_empty() {
                    Vec::new()
                } else {
                    vec![normalize_origin_str(origin_str, "credential origin")?]
                }
            }
            Some(v) => scope_origins(Some(v), "allowed_origins")?,
        };
        result.insert("allowed_origins".into(), json!(allowed_origins));

        let allowed_purposes = scope_purposes(result.get("allowed_purposes"), "allowed_purposes")?;
        result.insert("allowed_purposes".into(), json!(allowed_purposes));

        result
            .entry("sensitivity".to_string())
            .or_insert_with(|| Value::String("credential".into()));
        let prov = safe_provenance(result.get("provenance"), "legacy-credential")?;
        let is_chrome_src = prov.get("source").and_then(Value::as_str) == Some("chrome-password-manager");
        result.insert("provenance".into(), Value::Object(prov));
        let valid_sync = result
            .get("chrome_sync_status")
            .and_then(Value::as_str)
            .filter(|s| CHROME_SYNC_STATUSES.contains(s))
            .map(str::to_string)
            .unwrap_or_else(|| {
                if is_chrome_src {
                    "synced".into()
                } else {
                    "pending".into()
                }
            });
        result.insert("chrome_sync_status".into(), Value::String(valid_sync));
        let fallback_ts = result
            .get("updated_at")
            .cloned()
            .unwrap_or_else(|| Value::String(now_iso()));
        let created = result
            .entry("created_at".to_string())
            .or_insert(fallback_ts)
            .clone();
        result.entry("updated_at".to_string()).or_insert(created);
        Ok(result)
    }

    fn credential_metadata(item: &Map<String, Value>) -> Result<Map<String, Value>, BrokerError> {
        let prov = safe_provenance(item.get("provenance"), "legacy-credential")?;
        let mut meta = Map::new();
        meta.insert("credential_id".into(), item["credential_id"].clone());
        meta.insert("name".into(), item["name"].clone());
        meta.insert("origin".into(), item["origin"].clone());
        meta.insert("username".into(), item["username"].clone());
        for &key in LOGIN_METADATA {
            if let Some(value) = item.get(key) {
                meta.insert(key.into(), value.clone());
            }
        }
        meta.insert("has_totp".into(), json!(item.get("totp_uri").and_then(Value::as_str).is_some_and(|u| !u.is_empty())));
        meta.insert("field_ids".into(), json!(CREDENTIAL_FIELDS));
        meta.insert("allowed_origins".into(), item["allowed_origins"].clone());
        meta.insert("allowed_purposes".into(), item["allowed_purposes"].clone());
        meta.insert("sensitivity".into(), json!("credential"));
        meta.insert(
            "chrome_sync_status".into(),
            item.get("chrome_sync_status")
                .cloned()
                .unwrap_or_else(|| json!("pending")),
        );
        meta.insert("provenance".into(), Value::Object(prov));
        meta.insert("created_at".into(), item["created_at"].clone());
        meta.insert("updated_at".into(), item["updated_at"].clone());
        Ok(meta)
    }

    fn prepare_credential_record(&self, entry: &Map<String, Value>) -> Result<Value, BrokerError> {
        let cid = entry_record_id(entry, "credential")?;
        let name = normal_text(entry.get("name"), "credential name", true, true)?;
        if contains_raw_financial_number(&name) {
            return Err(BrokerError::Invalid(
                "credential name cannot contain a raw financial number".into(),
            ));
        }
        let stored_origin = normal_text(entry.get("origin"), "credential origin", true, true)?;
        let norm_origin = normalize_origin_str(&stored_origin, "credential origin")?;
        let empty = Value::String(String::new());
        let username = normal_text(
            entry.get("username").or(Some(&empty)),
            "credential username",
            false,
            false,
        )?;
        let current = self.store.get("credential", &cid)?
            .filter(|v| v["origin"] == stored_origin && v["username"] == username);
        let hints = login_metadata(entry, current.as_ref())?;
        let password = SecretString::new(normal_text(
            entry.get("password").or(Some(&empty)),
            "credential password",
            hints.get("auth_method").is_none_or(|v| v == "password"),
            false,
        )?);
        let note = normal_text(
            entry.get("note").or(Some(&empty)),
            "credential note",
            false,
            false,
        )?;
        let default_sens = Value::String("credential".into());
        let sensitivity = normal_text(
            entry.get("sensitivity").or(Some(&default_sens)),
            "sensitivity",
            true,
            true,
        )?
        .to_ascii_lowercase();
        if sensitivity != "credential" {
            return Err(BrokerError::Invalid(
                "credential sensitivity must be credential".into(),
            ));
        }
        let origins = match entry.get("allowed_origins") {
            Some(v) if !v.is_null() => scope_origins(Some(v), "allowed_origins")?,
            _ => vec![norm_origin],
        };
        let purposes = scope_purposes(entry.get("allowed_purposes"), "allowed_purposes")?;
        let prov = safe_provenance(entry.get("provenance"), "local-credential-vault")?;
        let is_chrome_src = prov.get("source").and_then(Value::as_str) == Some("chrome-password-manager");
        let chrome_sync_status = entry
            .get("chrome_sync_status")
            .and_then(Value::as_str)
            .filter(|s| CHROME_SYNC_STATUSES.contains(s))
            .map(str::to_string)
            .unwrap_or_else(|| {
                if is_chrome_src {
                    "synced".into()
                } else {
                    "pending".into()
                }
            });
        let created_at = now_iso();
        let mut record = json!({
            "credential_id": cid,
            "name": name,
            "origin": stored_origin,
            "username": username,
            "password": password.expose(),
            "note": note,
            "allowed_origins": origins,
            "allowed_purposes": purposes,
            "sensitivity": "credential",
            "chrome_sync_status": chrome_sync_status,
            "provenance": Value::Object(prov),
            "created_at": created_at,
            "updated_at": created_at,
        });
        record.as_object_mut().unwrap().extend(hints);
        if let Some(value) = entry.get("totp_uri").filter(|v| !v.is_null()) {
            crate::totp::validate(value.as_str().ok_or_else(|| BrokerError::Invalid("invalid TOTP configuration".into()))?)?;
            record["totp_uri"] = value.clone();
        } else if let Some(current) = current && current["totp_uri"].is_string()
        {
            record["totp_uri"] = current["totp_uri"].clone();
        }
        Ok(record)
    }

    pub fn list_credentials(
        &self,
        params: &Map<String, Value>,
    ) -> Result<Vec<Value>, BrokerError> {
        if params.get("target_origin").is_some_and(|v| !v.is_null()) {
            return self.match_credentials(params);
        }
        let norm_query = match params.get("query").filter(|v| !v.is_null()) {
            Some(v) => Some(normal_text(Some(v), "query", true, true)?.to_lowercase()),
            None => None,
        };
        let hint = match params.get("username_hint").filter(|v| !v.is_null()) {
            Some(v) => normal_text(Some(v), "username_hint", false, true)?.to_lowercase(),
            None => String::new(),
        };
        let mut out = Vec::new();
        for (key, raw_item) in self.store.list_entries("credential")? {
            let item = self.credential_defaults(&key, &raw_item)?;
            let meta = Self::credential_metadata(&item)?;
            if let Some(ref nq) = norm_query {
                let prov_hint = meta
                    .get("provenance")
                    .and_then(Value::as_object)
                    .and_then(|p| p.get("hint"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let searchable = format!(
                    "{} {} {} {} {}",
                    meta.get("credential_id")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    meta.get("name").and_then(Value::as_str).unwrap_or(""),
                    meta.get("origin").and_then(Value::as_str).unwrap_or(""),
                    meta.get("username").and_then(Value::as_str).unwrap_or(""),
                    prov_hint
                )
                .to_lowercase();
                if !searchable.contains(nq) {
                    continue;
                }
            }
            if !hint.is_empty()
                && !meta
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&hint)
            {
                continue;
            }
            out.push(Value::Object(meta));
        }
        let lim = bounded_limit(params.get("limit"), 100)?;
        let off = parse_offset(params.get("offset"))?;
        Ok(metadata_page(out, lim, off))
    }

    pub fn match_credentials(&self, params: &Map<String, Value>) -> Result<Vec<Value>, BrokerError> {
        let target = normalize_origin(params.get("target_origin"), "target_origin")?;
        let username_hint = params.get("username_hint");
        let state = params.get("auth_state").filter(|v| !v.is_null()).map(|v| v.as_str().unwrap_or(""));
        match state {
            Some("authenticated") => return Ok(Vec::new()),
            None | Some("logged_out" | "login_username" | "login_password" | "login_sso_only" |
                "google_sso" | "apple_sso" | "otp_challenge" | "proxy_select") => (),
            _ => return Err(BrokerError::Invalid("invalid auth_state".into())),
        }
        let id = |key| params.get(key).filter(|v| !v.is_null())
            .map(|v| normal_identifier(Some(v), key)).transpose();
        let pinned = id("credential_id")?;
        let proxy = id("proxy_profile")?;
        let target_host = origin_hostname(&target)?;
        let target_reg = registrable_domain(&target_host);
        let hint = match username_hint.filter(|v| !v.is_null()) {
            Some(v) => normal_text(Some(v), "username_hint", false, true)?.to_lowercase(),
            None => String::new(),
        };

        let mut ranked: HashMap<_, ((u8, u8, String, String), Value)> = HashMap::new();
        for (key, raw_item) in self.store.list_entries("credential")? {
            if pinned.as_ref().is_some_and(|id| *id != key) {
                continue;
            }
            let item = self.credential_defaults(&key, &raw_item)?;
            let origin_str = item.get("origin").and_then(Value::as_str).unwrap_or("");
            let Ok(norm_origin) = normalize_origin_str(origin_str, "credential origin") else {
                continue;
            };
            let Ok(host) = origin_hostname(&norm_origin) else {
                continue;
            };
            let allowed_origins = value_string_vec(item.get("allowed_origins"));
            let (match_kind, tier, subtier) = if host == target_host {
                ("exact-host", 0, u8::from(norm_origin != target))
            } else if value_string_vec(item.get("linked_origins")).contains(&target) {
                ("linked-origin", 1, 0)
            } else if allowed_origins.iter().any(|a| origin_matches(Some(a), Some(&target))) {
                ("registrable-domain", 1, 1)
            } else if let Some(ref treg) = target_reg
                && registrable_domain(&host).as_deref() == Some(treg.as_str())
            {
                if !allowed_origins.is_empty()
                    && !allowed_origins.iter().any(|a| {
                        origin_hostname(a)
                            .ok()
                            .and_then(|h| registrable_domain(&h))
                            .as_deref()
                            == Some(treg.as_str())
                    })
                {
                    continue;
                }
                ("registrable-domain", 2u8, sso_subdomain_rank(&host, treg))
            } else {
                continue;
            };

            let username = item
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !hint.is_empty() && !username.to_lowercase().contains(&hint)
                && !item.get("sso_account_hint").and_then(Value::as_str)
                    .is_some_and(|s| s.to_lowercase().contains(&hint)) {
                continue;
            }
            let mut meta = Self::credential_metadata(&item)?;
            meta.insert("match".into(), Value::String(match_kind.into()));
            let cid = meta["credential_id"].as_str().unwrap_or("").to_string();
            if let Some(state) = state {
                let Some(action) = login_step(&meta, state, proxy.as_deref()).map(str::to_owned) else { continue };
                if action == "select_proxy" && let Some(ref profile) = proxy {
                    meta.insert("proxy_profile".into(), json!(profile));
                }
                meta.insert("next_action".into(), json!(action));
            }
            let method = meta.get("auth_method").and_then(Value::as_str).unwrap_or("password");
            let hint = meta.get("sso_account_hint").and_then(Value::as_str).unwrap_or("");
            let identity = (norm_origin, username.clone(), method.to_owned(), hint.to_owned());
            let row = Value::Object(meta);
            if let Some((_, prior)) = ranked.get(&identity) {
                let mut newer = login_rank(&row) < login_rank(prior);
                // Ignore import order only for identical unmodified copies.
                if [&row, prior].iter().all(|m| m.get("date_last_used").is_none() && m["created_at"] == m["updated_at"])
                    && let Some(previous_id) = prior["credential_id"].as_str()
                    && let Some(saved) = self.store.get("credential", previous_id)?
                    && ["password", "totp_uri"].iter().chain(LOGIN_METADATA).all(|&k| item.get(k) == saved.get(k))
                {
                    newer = cid.as_str() < previous_id;
                }
                if !newer { continue; }
            }
            ranked.insert(identity, ((tier, subtier, username.to_lowercase(), cid), row));
        }
        let mut sorted: Vec<_> = ranked.into_values().collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        let matches: Vec<Value> = sorted.into_iter().map(|(_, v)| v).collect();
        let lim = bounded_limit(params.get("limit"), 20)?;
        let off = parse_offset(params.get("offset"))?;
        Ok(metadata_page(matches, lim, off))
    }

    pub fn request_credential_fields(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let record_id = normal_identifier(params.get("credential_id"), "credential_id")?;
        let (target, purpose) = self.read_context(
            agent_id,
            params.get("target_origin"),
            params.get("purpose"),
        )?;
        let requested = Self::requested_fields(
            params.get("field_ids"),
            "field_ids",
            Some(CREDENTIAL_FIELDS),
            false,
        )?;
        self.authorized(agent_id, "credential.read", &record_id, Some(&target), Some(&purpose))?;
        let raw_item = self
            .store
            .get("credential", &record_id)?
            .ok_or_else(|| BrokerError::CredentialUse("credential not found".into()))?;
        let item = self.credential_defaults(&record_id, &raw_item)?;
        credential_scope_allowed(&item, &target, &purpose, self.is_trusted_local(agent_id)?)?;

        let mut result = Map::new();
        for fid in &requested {
            if let Some(v) = item.get(fid) {
                result.insert(fid.clone(), v.clone());
            }
        }
        result.insert(
            "provenance".into(),
            Self::read_provenance(
                &item,
                "local-credential-vault",
                &record_id,
                &target,
                &purpose,
                "credential_id",
            )?,
        );
        self.store.audit(
            agent_id,
            "credential.read",
            &record_id,
            &now_iso(),
            &json!({
                "field_ids": requested,
                "target_origin": target,
                "purpose": purpose,
            }),
        )?;
        if purpose == "login" {
            self.sign_in.replace(self, None)?;
        }
        Ok(Value::Object(result))
    }

    pub fn request_credential_use(
        &self,
        agent_id: &str,
        credential_id: &str,
        target_origin: &str,
        purpose: &str,
        expires_in: i64,
    ) -> Result<Value, BrokerError> {
        self.credential_handle(agent_id, credential_id, target_origin, purpose, expires_in, false)
    }

    pub(crate) fn credential_handle(
        &self,
        agent_id: &str,
        credential_id: &str,
        target_origin: &str,
        purpose: &str,
        expires_in: i64,
        chrome_save: bool,
    ) -> Result<Value, BrokerError> {
        if target_origin.is_empty() || purpose.is_empty() {
            return Err(BrokerError::CredentialUse(
                "target_origin and purpose are required".into(),
            ));
        }
        if !(1..=300).contains(&expires_in) {
            return Err(BrokerError::CredentialUse(
                "credential handle lifetime must be between 1 and 300 seconds".into(),
            ));
        }
        let cid = normal_identifier(Some(&Value::String(credential_id.into())), "credential_id")?;
        let target = normalize_origin_str(target_origin, "target_origin")?;
        let norm_purpose =
            normal_text(Some(&Value::String(purpose.into())), "purpose", true, true)?;
        self.authorized(
            agent_id,
            "credential.use",
            &cid,
            Some(&target),
            Some(&norm_purpose),
        )?;
        let raw_item = self
            .store
            .get("credential", &cid)?
            .ok_or_else(|| BrokerError::CredentialUse("credential not found".into()))?;
        let item = self.credential_defaults(&cid, &raw_item)?;
        if let Err(err) = credential_scope_allowed(
            &item,
            &target,
            &norm_purpose,
            self.is_trusted_local(agent_id)?,
        ) {
            return Err(BrokerError::CredentialUse(err.to_string()));
        }
        let cred_origin = item.get("origin").and_then(Value::as_str).unwrap_or("");
        let cred_host = origin_hostname(cred_origin)
            .map_err(|_| BrokerError::CredentialUse("credential origin is invalid".into()))?;
        let target_host = origin_hostname(&target)?;
        let allowed_origins = value_string_vec(item.get("allowed_origins"));
        if target_host != cred_host
            && !allowed_origins
                .iter()
                .any(|a| origin_matches(Some(a.as_str()), Some(&target)))
            && !registrable_domains_match(&cred_host, &target_host)
        {
            return Err(BrokerError::CredentialUse(
                "target origin does not match credential origin".into(),
            ));
        }

        if chrome_save && target != normalize_origin_str(cred_origin, "origin")? {
            return Err(BrokerError::CredentialUse("chrome_save requires the saved origin".into()));
        }
        let handle = token_urlsafe_32();
        let expires_at = (Utc::now() + Duration::seconds(expires_in))
            .format("%Y-%m-%dT%H:%M:%S%.6f+00:00")
            .to_string();
        let transaction = sha256_hex(handle.expose());
        let login = !chrome_save && agent_id.starts_with("service:") && norm_purpose == "login"
            && target.starts_with("https://") && target == cred_origin;
        self.sign_in.replace(self, login.then(|| transaction.clone()))?;
        let mut pending = json!({
            "agent_id": agent_id,
            "credential_id": cid,
            "purpose": norm_purpose,
            "target_origin": target,
            "expires_at": expires_at,
            "consumed": false,
            "credential_handle": handle.expose(),
        });
        let audit = if chrome_save {
            pending["fill_mode"] = json!("chrome_save");
            json!({"fill_mode": "chrome_save"})
        } else {
            json!({"target_origin": target, "purpose": norm_purpose})
        };
        self.store.put("credential-handle", &transaction, &pending)?;
        self.store.audit(agent_id, "credential.use", &cid, &now_iso(), &audit)?;
        Ok(json!({
            "handle": handle.expose(),
            "username": item["username"],
            "origin": item["origin"],
            "expires_in": expires_in,
            "provenance": {
                "source": "local-credential-vault",
                "credential_id": cid,
            },
        }))
    }

    pub fn request_credential(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let delivery = params
            .get("delivery")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BrokerError::Invalid("delivery must be exactly direct or extension".into())
            })?;
        if !matches!(delivery, "direct" | "extension" | "fmu") {
            return Err(BrokerError::Invalid(
                "delivery must be exactly direct or extension".into(),
            ));
        }
        let norm_id = normal_identifier(params.get("credential_id"), "credential_id")?;
        let expires_in = match params.get("expires_in") {
            None | Some(Value::Null) => 60i64,
            Some(v) if !v.is_boolean() => v
                .as_i64()
                .ok_or_else(|| BrokerError::Invalid("expires_in must be an integer".into()))?,
            _ => return Err(BrokerError::Invalid("expires_in must be an integer".into())),
        };
        if !(1..=300).contains(&expires_in) {
            return Err(BrokerError::Invalid(
                "credential handle lifetime must be between 1 and 300 seconds".into(),
            ));
        }

        if delivery == "fmu" {
            let mode = crate::handles::Delivery::parse(params)?;
            let mut forward = params.clone();
            forward.entry("field_ids").or_insert_with(||json!(["username","password"]));
            return mode.finish(self, self.request_credential_fields(agent_id, &forward)?);
        }
        if delivery == "direct" {
            let fids = params
                .get("field_ids")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    BrokerError::Invalid("field_ids must contain 1 to 5 fields".into())
                })?;
            if fids.is_empty() || fids.len() > 5 {
                return Err(BrokerError::Invalid(
                    "field_ids must contain 1 to 5 fields".into(),
                ));
            }
            let requested = Self::requested_fields(
                params.get("field_ids"),
                "field_ids",
                Some(CREDENTIAL_FIELDS),
                false,
            )?;
            let mut forward = Map::new();
            forward.insert("credential_id".into(), Value::String(norm_id));
            forward.insert("field_ids".into(), json!(requested));
            if let Some(to) = params.get("target_origin").filter(|v| !v.is_null()) {
                forward.insert(
                    "target_origin".into(),
                    Value::String(normalize_origin(Some(to), "target_origin")?),
                );
            }
            if let Some(p) = params.get("purpose").filter(|v| !v.is_null()) {
                forward.insert(
                    "purpose".into(),
                    Value::String(normal_text(Some(p), "purpose", true, true)?),
                );
            }
            return self.request_credential_fields(agent_id, &forward);
        }

        if params.get("field_ids").is_some_and(|v| !v.is_null()) {
            return Err(BrokerError::Invalid(
                "field_ids are not accepted for extension delivery".into(),
            ));
        }
        let to = params.get("target_origin").filter(|v| !v.is_null());
        let p = params.get("purpose").filter(|v| !v.is_null());
        if to.is_none() || p.is_none() {
            return Err(BrokerError::Invalid(
                "target_origin and purpose are required for extension delivery".into(),
            ));
        }
        let norm_target = normalize_origin(to, "target_origin")?;
        let norm_purpose = normal_text(p, "purpose", true, true)?;
        self.request_credential_use(agent_id, &norm_id, &norm_target, &norm_purpose, expires_in)
    }

    pub fn consume_credential_handle(
        &self,
        handle: &str,
        agent_id: &str,
        target_origin: Option<&str>,
    ) -> Result<Value, BrokerError> {
        let key = sha256_hex(handle);
        let item = self.store.get("credential-handle", &key)?;
        let now = Utc::now();
        let valid_item = item.as_ref().and_then(|v| {
            let exp = v
                .get("expires_at")
                .and_then(Value::as_str)
                .and_then(parse_iso_datetime)?;
            if v.get("agent_id").and_then(Value::as_str) == Some(agent_id)
                && v.get("consumed").and_then(Value::as_bool) != Some(true)
                && exp > now
            {
                Some(v)
            } else {
                None
            }
        });
        let Some(handle_val) = valid_item else {
            return Err(BrokerError::CredentialUse(
                "credential handle is invalid, expired, or already consumed".into(),
            ));
        };

        if let Some(raw_to) = target_origin {
            let target = normalize_origin_str(raw_to, "target_origin")
                .map_err(|_| BrokerError::CredentialUse("target origin is invalid".into()))?;
            let issued = handle_val
                .get("target_origin")
                .and_then(Value::as_str)
                .unwrap_or("");
            let matches_origin = origin_matches(Some(issued), Some(&target))
                || (issued.starts_with("https://")
                    && target.starts_with("https://")
                    && origin_hostname(issued)
                        .ok()
                        .zip(origin_hostname(&target).ok())
                        .is_some_and(|(a, b)| registrable_domains_match(&a, &b)));
            if !matches_origin {
                return Err(BrokerError::CredentialUse(
                    "target origin does not match credential handle".into(),
                ));
            }
        }

        let cid = handle_val
            .get("credential_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let issued_origin = handle_val
            .get("target_origin")
            .and_then(Value::as_str)
            .unwrap_or("");
        let purpose = handle_val
            .get("purpose")
            .and_then(Value::as_str)
            .unwrap_or("");

        let raw_cred = self
            .store
            .get("credential", cid)?
            .ok_or_else(|| BrokerError::CredentialUse("credential not found".into()))?;
        let cred = self.credential_defaults(cid, &raw_cred)?;
        self.authorized(
            agent_id,
            "credential.use",
            cid,
            Some(issued_origin),
            Some(purpose),
        )?;
        credential_scope_allowed(
            &cred,
            issued_origin,
            purpose,
            self.is_trusted_local(agent_id)?,
        )?;

        let claimed = self.store.update_if(
            "credential-handle",
            &key,
            |curr| {
                let exp = curr
                    .get("expires_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso_datetime);
                curr.get("agent_id").and_then(Value::as_str) == Some(agent_id)
                    && curr.get("consumed").and_then(Value::as_bool) != Some(true)
                    && exp.is_some_and(|e| e > Utc::now())
            },
            |mut curr| {
                if let Some(obj) = curr.as_object_mut() {
                    obj.insert("consumed".into(), Value::Bool(true));
                    obj.insert("credential_handle".into(), Value::Null);
                }
                curr
            },
        )?;
        if !claimed {
            return Err(BrokerError::CredentialUse(
                "credential handle is invalid, expired, or already consumed".into(),
            ));
        }

        let mut res = Map::new();
        res.insert("username".into(), cred["username"].clone());
        res.insert("password".into(), cred["password"].clone());
        res.insert("origin".into(), cred["origin"].clone());
        if let Some(fm) = handle_val
            .get("fill_mode")
            .and_then(Value::as_str)
            .filter(|m| CREDENTIAL_FILL_MODES.contains(m))
        {
            res.insert("fill_mode".into(), Value::String(fm.into()));
        }
        if handle_val.get("dual_save_chrome").and_then(Value::as_bool) == Some(true) {
            res.insert("dual_save_chrome".into(), Value::Bool(true));
            res.insert(
                "label".into(),
                cred.get("name")
                    .cloned()
                    .unwrap_or_else(|| Value::String(cid.into())),
            );
        }
        Ok(Value::Object(res))
    }

    fn derive_generated_credential_id(
        &self,
        origin_host: &str,
        username: &str,
    ) -> Result<String, BrokerError> {
        let host_low = origin_host.to_ascii_lowercase();
        let replaced = RE_SLUG_HOST.replace_all(&host_low, "-");
        let mut base = replaced.trim_matches(|c| c == '-' || c == '.').to_string();
        if base.is_empty() {
            base = "account".into();
        }
        if RE_EIGHT_DIGITS.is_match(&base) || forbidden_transient_name(&base) {
            base = format!("site-{}", &sha256_hex(&host_low)[..12]);
        }
        base.truncate(MAX_RECORD_ID_LENGTH);

        let existing = self.store.get("credential", &base)?;
        if existing.as_ref().is_none_or(|e| {
            e.get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(username.trim())
        }) {
            return normal_identifier(Some(&Value::String(base)), "credential_id");
        }
        let local_part = username
            .split('@')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let mut user_slug = RE_SLUG_USER
            .replace_all(&local_part, "-")
            .trim_matches('-')
            .to_string();
        if user_slug.is_empty()
            || RE_EIGHT_DIGITS.is_match(&user_slug)
            || forbidden_transient_name(&user_slug)
        {
            user_slug = sha256_hex(&username.trim().to_ascii_lowercase())[..8].to_string();
        }
        let suffix = format!("-{user_slug}");
        let max_prefix = MAX_RECORD_ID_LENGTH.saturating_sub(suffix.len());
        let candidate = format!("{}{}", &base[..base.len().min(max_prefix)], suffix);
        normal_identifier(Some(&Value::String(candidate)), "credential_id")
    }

    pub fn generate_and_store_password(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        if params.get("confirmed").and_then(Value::as_bool) != Some(true) {
            return Err(BrokerError::Invalid("confirmed must be true".into()));
        }
        let parse_bool = |key: &str, default: bool| -> Result<bool, BrokerError> {
            match params.get(key) {
                None | Some(Value::Null) => Ok(default),
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| BrokerError::Invalid(format!("{key} must be a boolean"))),
            }
        };
        let overwrite = parse_bool("overwrite", false)?;
        let issue_fill_handle = parse_bool("issue_fill_handle", true)?;
        let dual_save_chrome = parse_bool("dual_save_chrome", true)?;
        let include_uppercase = parse_bool("include_uppercase", true)?;
        let include_lowercase = parse_bool("include_lowercase", true)?;
        let include_digits = parse_bool("include_digits", true)?;
        let include_symbols = parse_bool("include_symbols", true)?;
        let exclude_ambiguous = parse_bool("exclude_ambiguous", false)?;

        let expires_in = match params.get("expires_in") {
            None | Some(Value::Null) => 120i64,
            Some(v) if !v.is_boolean() => v
                .as_i64()
                .ok_or_else(|| BrokerError::Invalid("expires_in must be an integer".into()))?,
            _ => return Err(BrokerError::Invalid("expires_in must be an integer".into())),
        };
        if !(1..=300).contains(&expires_in) {
            return Err(BrokerError::Invalid(
                "credential handle lifetime must be between 1 and 300 seconds".into(),
            ));
        }

        let length = match params.get("length") {
            None | Some(Value::Null) => PASSWORD_DEFAULT_LENGTH,
            Some(v) if !v.is_boolean() => {
                let n = v.as_i64().ok_or_else(|| {
                    BrokerError::Invalid("password length must be an integer".into())
                })?;
                if n < 0 {
                    return Err(BrokerError::Invalid(format!(
                        "password length must be between {PASSWORD_MIN_LENGTH} and {PASSWORD_MAX_LENGTH}"
                    )));
                }
                n as usize
            }
            _ => {
                return Err(BrokerError::Invalid(
                    "password length must be an integer".into(),
                ));
            }
        };

        let symbols = match params.get("symbols") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_str().ok_or_else(|| {
                BrokerError::Invalid(
                    "symbols must be a non-empty string of at most 64 characters".into(),
                )
            })?),
        };

        let stored_origin = normal_text(params.get("origin"), "origin", true, true)?;
        let norm_origin = normalize_origin_str(&stored_origin, "origin")?;
        let origin_host = origin_hostname(&norm_origin)?;
        let norm_target = match params.get("target_origin").filter(|v| !v.is_null()) {
            Some(v) => normalize_origin(Some(v), "target_origin")?,
            None => norm_origin.clone(),
        };
        let default_purpose = Value::String("signup".into());
        let norm_purpose = normal_text(
            params.get("purpose").or(Some(&default_purpose)),
            "purpose",
            true,
            true,
        )?;
        let norm_username = normal_text(params.get("username"), "username", true, true)?;
        let display_name = match params.get("name").filter(|v| !v.is_null()) {
            Some(v) if v.as_str().is_some_and(|s| !s.trim().is_empty()) => {
                normal_text(Some(v), "name", true, true)?
            }
            _ => origin_host.clone(),
        };
        let empty = Value::String(String::new());
        let norm_note = normal_text(
            params.get("note").or(Some(&empty)),
            "note",
            false,
            false,
        )?;

        let resolved_fill_mode = match params.get("fill_mode").filter(|v| !v.is_null()) {
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| BrokerError::Invalid("fill_mode must be a string".into()))?
                    .trim()
                    .to_ascii_lowercase();
                if s.is_empty() {
                    if overwrite {
                        "password_change".into()
                    } else {
                        "signup".into()
                    }
                } else {
                    s
                }
            }
            None => {
                if overwrite {
                    "password_change".into()
                } else {
                    "signup".into()
                }
            }
        };
        if !CREDENTIAL_FILL_MODES.contains(&resolved_fill_mode.as_str()) {
            return Err(BrokerError::Invalid(
                "fill_mode must be signup, password_change, login, or chrome_save".into(),
            ));
        }

        let resolved_id = if params.get("record_id").is_some_and(|v| !v.is_null())
            || params.get("credential_id").is_some_and(|v| !v.is_null())
        {
            entry_record_id(params, "credential")?
        } else {
            self.derive_generated_credential_id(&origin_host, &norm_username)?
        };

        let current_raw = self.store.get("credential", &resolved_id)?;
        let current = match current_raw {
            Some(ref raw) => Some(self.credential_defaults(&resolved_id, raw)?),
            None => None,
        };
        if current.is_some() && !overwrite {
            return Err(BrokerError::Invalid(
                "credential already exists; pass overwrite=true to rotate its password".into(),
            ));
        }

        let effective_origins = if let Some(ao) = params.get("allowed_origins").filter(|v| !v.is_null()) {
            scope_origins(Some(ao), "allowed_origins")?
        } else if let Some(ref curr) = current {
            let mut list = value_string_vec(curr.get("allowed_origins"));
            for cand in [&norm_origin, &norm_target] {
                if !list.is_empty()
                    && !list
                        .iter()
                        .any(|e| origin_matches(Some(e.as_str()), Some(cand.as_str())))
                {
                    list.push(cand.clone());
                }
            }
            list
        } else {
            let mut list = vec![norm_origin.clone()];
            if norm_target != norm_origin {
                list.push(norm_target.clone());
            }
            list
        };

        let effective_purposes = if let Some(ap) = params.get("allowed_purposes").filter(|v| !v.is_null()) {
            scope_purposes(Some(ap), "allowed_purposes")?
        } else if let Some(ref curr) = current {
            value_string_vec(curr.get("allowed_purposes"))
        } else {
            Vec::new()
        };

        let trusted_local = self.is_trusted_local(agent_id)?;
        if !trusted_local {
            self.authorized(
                agent_id,
                "credential.write",
                &resolved_id,
                Some(&norm_target),
                Some(&norm_purpose),
            )?;
            record_scope_allowed(
                &effective_origins,
                &effective_purposes,
                &norm_target,
                &norm_purpose,
                false,
            )?;
            if issue_fill_handle {
                self.authorized(
                    agent_id,
                    "credential.use",
                    &resolved_id,
                    Some(&norm_target),
                    Some(&norm_purpose),
                )?;
            }
        }

        if issue_fill_handle {
            let target_host = origin_hostname(&norm_target)?;
            if target_host != origin_host
                && !effective_origins
                    .iter()
                    .any(|a| origin_matches(Some(a.as_str()), Some(&norm_target)))
                && !registrable_domains_match(&origin_host, &target_host)
            {
                return Err(BrokerError::CredentialUse(
                    "target origin does not match credential origin".into(),
                ));
            }
        }

        let (password, char_classes) = generate_strong_password(
            length,
            include_uppercase,
            include_lowercase,
            include_digits,
            include_symbols,
            symbols,
            exclude_ambiguous,
        )?;
        let pw_len = password.len();

        let safe_prov = safe_provenance(params.get("provenance"), "local-password-generator")?;
        let mut entry = Map::new();
        entry.insert("record_type".into(), json!("credential"));
        entry.insert("record_id".into(), json!(resolved_id));
        entry.insert("name".into(), json!(display_name));
        entry.insert("origin".into(), json!(stored_origin));
        entry.insert("username".into(), json!(norm_username));
        entry.insert("password".into(), json!(password.expose()));
        entry.insert("note".into(), json!(norm_note));
        entry.insert("allowed_origins".into(), json!(effective_origins));
        entry.insert("allowed_purposes".into(), json!(effective_purposes));
        entry.insert("sensitivity".into(), json!("credential"));
        entry.insert(
            "chrome_sync_status".into(),
            json!(if dual_save_chrome { "pending" } else { "skipped" }),
        );
        entry.insert("provenance".into(), Value::Object(safe_prov));
        let mut normalized = self.prepare_credential_record(&entry)?;
        if let Some(ref curr) = current
            && let Some(ca) = curr.get("created_at")
            && let Some(obj) = normalized.as_object_mut()
        {
            obj.insert("created_at".into(), ca.clone());
        }
        let status = if current.is_some() { "updated" } else { "created" };

        let mut writes = vec![("credential".to_string(), resolved_id.clone(), normalized.clone())];
        let mut deletes = Vec::new();
        if current.is_some() {
            for (hkey, hval) in self.store.list_entries("credential-handle")? {
                if hval.get("credential_id").and_then(Value::as_str) == Some(resolved_id.as_str()) {
                    deletes.push(("credential-handle".to_string(), hkey));
                }
            }
        }

        let fill_handoff = if issue_fill_handle {
            // Generated handoffs supersede a saved login but cannot inherit
            // its verification authority or result.
            self.sign_in.replace(self, None)?;
            let handle = token_urlsafe_32();
            let expires_at = (Utc::now() + Duration::seconds(expires_in))
                .format("%Y-%m-%dT%H:%M:%S%.6f+00:00")
                .to_string();
            writes.push((
                "credential-handle".to_string(),
                sha256_hex(handle.expose()),
                json!({
                    "agent_id": agent_id,
                    "credential_id": resolved_id,
                    "purpose": norm_purpose,
                    "target_origin": norm_target,
                    "expires_at": expires_at,
                    "consumed": false,
                    "credential_handle": handle.expose(),
                    "fill_mode": resolved_fill_mode,
                    "dual_save_chrome": dual_save_chrome,
                }),
            ));
            Some(json!({
                "delivery": "extension",
                "handle": handle.expose(),
                "target_origin": norm_target,
                "purpose": norm_purpose,
                "fill_mode": resolved_fill_mode,
                "expires_in": expires_in,
                "expires_at": expires_at,
                "dual_save_chrome": dual_save_chrome,
            }))
        } else {
            None
        };

        let audit = AuditWrite {
            agent_id: agent_id.to_string(),
            operation: "credential.generate".into(),
            resource: resolved_id.clone(),
            created_at: now_iso(),
            metadata: json!({
                "origin": norm_origin,
                "target_origin": norm_target,
                "purpose": norm_purpose,
                "status": status,
                "password_length": pw_len,
                "character_classes": char_classes,
                "fill_handle_issued": issue_fill_handle,
                "fill_mode": resolved_fill_mode,
                "dual_save_chrome": dual_save_chrome,
            }),
        };
        self.store
            .apply_changes(&writes, &deletes, &[audit], &[], false)?;

        let export_cmd = if dual_save_chrome {
            Value::String(format!(
                "agent-autofill chrome passwords-export --credential-id {resolved_id} --confirm-export"
            ))
        } else {
            Value::Null
        };
        let chrome_dual_save = json!({
            "enabled": dual_save_chrome,
            "status": if dual_save_chrome { "pending" } else { "skipped" },
            "mode": if issue_fill_handle && dual_save_chrome {
                "extension_credential_store_and_native_prompt"
            } else if dual_save_chrome {
                "native_prompt_or_password_manager"
            } else {
                "disabled"
            },
            "verify_command": "agent-autofill chrome passwords-status",
            "export_command": export_cmd,
            "next_action": if issue_fill_handle && dual_save_chrome {
                format!(
                    "Open the paired Agent Autofill Chrome extension on the signup/password-change page \
                     and click Fill (or fill_mode='chrome_save' on any page of this origin) without exposing \
                     plaintext to chat. If registering in an isolated browser or without the extension, run \
                     'agent-autofill chrome passwords-export --credential-id {resolved_id} --confirm-export' \
                     and import the 0600 CSV at chrome://password-manager/settings, then verify with \
                     'agent-autofill chrome passwords-status'."
                )
            } else if dual_save_chrome {
                format!(
                    "Run 'agent-autofill chrome passwords-export --credential-id {resolved_id} --confirm-export' \
                     and import the 0600 CSV at chrome://password-manager/settings (or confirm Chrome's native \
                     Save Password prompt), then verify with 'agent-autofill chrome passwords-status'."
                )
            } else {
                "Credential stored in Agent Autofill only; Chrome dual-save was not requested.".into()
            },
        });

        Ok(json!({
            "status": status,
            "credential_id": resolved_id,
            "record_type": "credential",
            "name": normalized["name"],
            "origin": normalized["origin"],
            "username": normalized["username"],
            "allowed_origins": normalized["allowed_origins"],
            "password_generated": true,
            "password_policy": {
                "length": pw_len,
                "character_classes": char_classes,
                "chrome_compatible": true,
            },
            "fill_handoff": fill_handoff,
            "chrome_dual_save": chrome_dual_save,
            "provenance": {
                "source": "local-credential-vault",
                "credential_id": resolved_id,
                "origin": normalized["origin"],
            },
        }))
    }

    // -- Financial records ---------------------------------------------------

    fn matching_hints(
        values: &BTreeMap<String, String>,
        supplied: Option<&Value>,
    ) -> Result<BTreeMap<String, String>, BrokerError> {
        let mut result = BTreeMap::new();
        if let Some(sup) = supplied.filter(|v| !v.is_null()) {
            let obj = sup
                .as_object()
                .ok_or_else(|| BrokerError::Invalid("matching_hints must be an object".into()))?;
            for (raw_k, raw_v) in obj {
                let key = normal_field_id(Some(&Value::String(raw_k.clone())), "matching hint")?;
                if !SAFE_HINT_KEYS.contains(&key.as_str()) {
                    return Err(BrokerError::Invalid(format!(
                        "matching_hints contains an unsupported key: {key}"
                    )));
                }
                match key.as_str() {
                    "last4" | "account_last4" => {
                        let s = raw_v.as_str().ok_or_else(|| {
                            BrokerError::Invalid(
                                "matching hint last4 must contain four digits".into(),
                            )
                        })?;
                        if !RE_FOUR_DIGITS.is_match(s) {
                            return Err(BrokerError::Invalid(
                                "matching hint last4 must contain four digits".into(),
                            ));
                        }
                        result.insert(key, s.to_string());
                    }
                    "expiration_month" => {
                        let s = raw_v.as_str().ok_or_else(|| {
                            BrokerError::Invalid(
                                "matching hint expiration_month must be 1 to 12".into(),
                            )
                        })?;
                        if !RE_EXP_MONTH.is_match(s) {
                            return Err(BrokerError::Invalid(
                                "matching hint expiration_month must be 1 to 12".into(),
                            ));
                        }
                        let m: u32 = s.parse().unwrap();
                        result.insert(key, format!("{m:02}"));
                    }
                    "expiration_year" => {
                        let s = raw_v.as_str().ok_or_else(|| {
                            BrokerError::Invalid(
                                "matching hint expiration_year must contain four digits".into(),
                            )
                        })?;
                        if !RE_FOUR_DIGITS.is_match(s) {
                            return Err(BrokerError::Invalid(
                                "matching hint expiration_year must contain four digits".into(),
                            ));
                        }
                        result.insert(key, s.to_string());
                    }
                    "aliases" if raw_v.is_array() => {
                        let mut parts = Vec::new();
                        for item in raw_v.as_array().unwrap() {
                            let p = normal_text(Some(item), "matching hint", false, true)?;
                            if !p.is_empty() {
                                parts.push(p);
                            }
                        }
                        let hint_val = parts.join(", ");
                        if RE_EIGHT_DIGITS.is_match(&hint_val) {
                            return Err(BrokerError::Invalid(
                                "matching hint cannot contain a raw financial number".into(),
                            ));
                        }
                        result.insert(key, hint_val);
                    }
                    _ => {
                        let hint_val = normal_text(Some(raw_v), "matching hint", false, true)?;
                        if RE_EIGHT_DIGITS.is_match(&hint_val) {
                            return Err(BrokerError::Invalid(
                                "matching hint cannot contain a raw financial number".into(),
                            ));
                        }
                        result.insert(key, hint_val);
                    }
                }
            }
        }

        for (hint_key, val_key) in [
            ("last4", "card_number"),
            ("account_last4", "account_number"),
            ("account_last4", "bank_account_number"),
        ] {
            if !result.contains_key(hint_key)
                && let Some(raw_val) = values.get(val_key)
            {
                let pan = SecretPan::new(raw_val.clone());
                let digits = pan.digits_only();
                if digits.len() >= 4 {
                    let s = digits.expose();
                    result.insert(hint_key.to_string(), s[s.len() - 4..].to_string());
                    break;
                }
            }
        }
        if !result.contains_key("expiration_month")
            && let Some(m_str) = values.get("expiration_month")
            && RE_EXP_MONTH.is_match(m_str)
        {
            let m: u32 = m_str.parse().unwrap();
            result.insert("expiration_month".into(), format!("{m:02}"));
        }
        if !result.contains_key("expiration_year")
            && let Some(y_str) = values.get("expiration_year")
            && RE_FOUR_DIGITS.is_match(y_str)
        {
            result.insert("expiration_year".into(), y_str.clone());
        }
        Ok(result)
    }

    fn financial_defaults(
        &self,
        key: &str,
        item: &Value,
    ) -> Result<Map<String, Value>, BrokerError> {
        let mut result = item.as_object().cloned().unwrap_or_default();
        let default_id = Value::String(key.to_string());
        let rid = normal_identifier(
            result.get("record_id").or(Some(&default_id)),
            "record_id",
        )?;
        validate_no_transient_name(&rid, "record_id")?;
        result.insert("record_id".into(), Value::String(rid.clone()));

        let default_kind = Value::String("custom_financial".into());
        let kind = normal_text(
            result.get("kind").or(Some(&default_kind)),
            "financial kind",
            true,
            true,
        )?
        .to_ascii_lowercase();
        if !FINANCIAL_KINDS.contains(&kind.as_str()) {
            return Err(BrokerError::Invalid("financial kind is unsupported".into()));
        }
        result.insert("kind".into(), Value::String(kind));
        result
            .entry("display_name".to_string())
            .or_insert_with(|| Value::String(rid));

        let raw_vals = result
            .entry("values".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object()
            .ok_or_else(|| BrokerError::Invalid("financial values must be an object".into()))?;
        let mut norm_vals = BTreeMap::new();
        for (rk, rv) in raw_vals {
            let fid = normal_field_id(Some(&Value::String(rk.clone())), "financial field id")?;
            validate_no_transient_name(&fid, "financial field id")?;
            if FINANCIAL_RESERVED_FIELDS.contains(&fid.as_str()) {
                return Err(BrokerError::Invalid("financial field id is reserved".into()));
            }
            let s = rv.as_str().ok_or_else(|| {
                BrokerError::Invalid("financial values must contain strings".into())
            })?;
            if s.chars().count() > MAX_TEXT_LENGTH {
                return Err(BrokerError::Invalid("financial value is too long".into()));
            }
            norm_vals.insert(fid, s.to_string());
        }
        let hints = Self::matching_hints(&norm_vals, result.get("matching_hints"))?;
        result.insert("values".into(), json!(norm_vals));
        result.insert("matching_hints".into(), json!(hints));
        result.insert(
            "allowed_origins".into(),
            json!(scope_origins(result.get("allowed_origins"), "allowed_origins")?),
        );
        result.insert(
            "allowed_purposes".into(),
            json!(scope_purposes(result.get("allowed_purposes"), "allowed_purposes")?),
        );
        let is_default = result
            .get("is_default")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        result.insert("is_default".into(), Value::Bool(is_default));
        result.insert("sensitivity".into(), json!("financial"));
        result.insert(
            "provenance".into(),
            Value::Object(safe_provenance(
                result.get("provenance"),
                "local-financial-vault",
            )?),
        );
        let fallback_ts = result
            .get("updated_at")
            .cloned()
            .unwrap_or_else(|| Value::String(now_iso()));
        let created = result
            .entry("created_at".to_string())
            .or_insert(fallback_ts)
            .clone();
        result.entry("updated_at".to_string()).or_insert(created);
        Ok(result)
    }

    fn prepare_financial_record(&self, entry: &Map<String, Value>) -> Result<Value, BrokerError> {
        let rid = entry_record_id(entry, "financial")?;
        let kind = normal_text(entry.get("kind"), "financial kind", true, true)?.to_ascii_lowercase();
        if !FINANCIAL_KINDS.contains(&kind.as_str()) {
            return Err(BrokerError::Invalid("financial kind is unsupported".into()));
        }
        let display_name = normal_text(entry.get("display_name"), "display_name", true, true)?;
        if contains_raw_financial_number(&display_name) {
            return Err(BrokerError::Invalid(
                "display_name cannot contain a raw financial number".into(),
            ));
        }
        let raw_values = entry
            .get("values")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                BrokerError::Invalid("financial values must be a non-empty object".into())
            })?;
        if raw_values.is_empty() {
            return Err(BrokerError::Invalid(
                "financial values must be a non-empty object".into(),
            ));
        }
        if raw_values.len() > MAX_SCOPE_ITEMS {
            return Err(BrokerError::Invalid(
                "financial values contain too many fields".into(),
            ));
        }
        let mut values = BTreeMap::new();
        for (rk, rv) in raw_values {
            let fid = normal_field_id(Some(&Value::String(rk.clone())), "financial field id")?;
            if values.contains_key(&fid) {
                return Err(BrokerError::Invalid(
                    "financial values contain duplicate fields".into(),
                ));
            }
            validate_no_transient_name(&fid, "financial field id")?;
            if FINANCIAL_RESERVED_FIELDS.contains(&fid.as_str()) {
                return Err(BrokerError::Invalid("financial field id is reserved".into()));
            }
            let s = rv.as_str().ok_or_else(|| {
                BrokerError::Invalid("financial values must contain strings".into())
            })?;
            if s.chars().count() > MAX_TEXT_LENGTH {
                return Err(BrokerError::Invalid("financial value is too long".into()));
            }
            values.insert(fid, s.to_string());
        }
        let is_default = match entry.get("is_default") {
            None | Some(Value::Null) => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| BrokerError::Invalid("is_default must be a boolean".into()))?,
        };
        let default_sens = Value::String("financial".into());
        let sensitivity = normal_text(
            entry.get("sensitivity").or(Some(&default_sens)),
            "sensitivity",
            true,
            true,
        )?
        .to_ascii_lowercase();
        if sensitivity != "financial" {
            return Err(BrokerError::Invalid(
                "financial sensitivity must be financial".into(),
            ));
        }
        let hints = Self::matching_hints(&values, entry.get("matching_hints"))?;
        let origins = scope_origins(entry.get("allowed_origins"), "allowed_origins")?;
        let purposes = scope_purposes(entry.get("allowed_purposes"), "allowed_purposes")?;
        let prov = safe_provenance(entry.get("provenance"), "local-financial-vault")?;
        Ok(json!({
            "record_id": rid,
            "kind": kind,
            "display_name": display_name,
            "values": values,
            "matching_hints": hints,
            "is_default": is_default,
            "allowed_origins": origins,
            "allowed_purposes": purposes,
            "sensitivity": "financial",
            "provenance": Value::Object(prov),
            "created_at": now_iso(),
            "updated_at": now_iso(),
        }))
    }

    fn clear_other_default_financial_writes(
        &self,
        kind: &str,
        active_record_id: &str,
        skip_ids: &HashSet<String>,
    ) -> Result<Vec<(String, String, Value)>, BrokerError> {
        let mut writes = Vec::new();
        for (rid, raw) in self.store.list_entries("financial")? {
            if rid == active_record_id || skip_ids.contains(&rid) {
                continue;
            }
            let mut other = self.financial_defaults(&rid, &raw)?;
            if other.get("kind").and_then(Value::as_str) == Some(kind)
                && other.get("is_default").and_then(Value::as_bool) == Some(true)
            {
                other.insert("is_default".into(), Value::Bool(false));
                other.insert("updated_at".into(), Value::String(now_iso()));
                writes.push(("financial".to_string(), rid, Value::Object(other)));
            }
        }
        Ok(writes)
    }

    fn iter_financial_records(
        &self,
        kind: Option<&Value>,
        query: Option<&Value>,
        card_suffix: Option<&str>,
        is_default: Option<&Value>,
    ) -> Result<Vec<Map<String, Value>>, BrokerError> {
        let is_default_filter = match is_default {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_bool()
                    .ok_or_else(|| BrokerError::Invalid("is_default must be a boolean".into()))?,
            ),
        };
        let norm_kind = match kind.filter(|v| !v.is_null()) {
            Some(v) => Some(normal_text(Some(v), "financial kind", true, true)?.to_lowercase()),
            None => None,
        };
        let norm_query = match query.filter(|v| !v.is_null()) {
            Some(v) => Some(normal_text(Some(v), "query", true, true)?.to_lowercase()),
            None => None,
        };

        let mut items_out = Vec::new();
        for (rid, raw) in self.store.list_entries("financial")? {
            let item = self.financial_defaults(&rid, &raw)?;
            let item_default = item
                .get("is_default")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(want_def) = is_default_filter
                && item_default != want_def
            {
                continue;
            }
            if let Some(suffix) = card_suffix {
                let raw_num = item
                    .get("values")
                    .and_then(Value::as_object)
                    .and_then(|v| v.get("card_number"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                // Zeroized PAN comparison strictly inside vault; never returned.
                let pan = SecretPan::new(raw_num.replace([' ', '-'], ""));
                if item.get("kind").and_then(Value::as_str) != Some("payment_card")
                    || !RE_PAN_DIGITS.is_match(pan.expose())
                    || !pan.expose().ends_with(suffix)
                {
                    continue;
                }
            }

            let mut fids: Vec<String> = item
                .get("values")
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            fids.sort();
            let prov = safe_provenance(item.get("provenance"), "local-financial-vault")?;
            let mut meta = Map::new();
            meta.insert("record_id".into(), item["record_id"].clone());
            meta.insert("kind".into(), item["kind"].clone());
            meta.insert("display_name".into(), item["display_name"].clone());
            meta.insert("field_ids".into(), json!(fids));
            meta.insert("matching_hints".into(), item["matching_hints"].clone());
            meta.insert("is_default".into(), Value::Bool(item_default));
            meta.insert("allowed_origins".into(), item["allowed_origins"].clone());
            meta.insert("allowed_purposes".into(), item["allowed_purposes"].clone());
            meta.insert("sensitivity".into(), json!("financial"));
            meta.insert("provenance".into(), Value::Object(prov));
            meta.insert("created_at".into(), item["created_at"].clone());
            meta.insert("updated_at".into(), item["updated_at"].clone());

            if let Some(ref nk) = norm_kind
                && meta
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_lowercase()
                    != *nk
            {
                continue;
            }
            if let Some(ref nq) = norm_query {
                let mut parts = vec![
                    meta.get("record_id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    meta.get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    meta.get("display_name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    format!("{fids:?}"),
                ];
                if let Some(hints) = meta.get("matching_hints").and_then(Value::as_object) {
                    for v in hints.values() {
                        if let Some(s) = v.as_str() {
                            parts.push(s.to_string());
                        }
                    }
                }
                if let Some(ph) = meta
                    .get("provenance")
                    .and_then(Value::as_object)
                    .and_then(|p| p.get("hint"))
                    .and_then(Value::as_str)
                {
                    parts.push(ph.to_string());
                }
                if !parts.join(" ").to_lowercase().contains(nq) {
                    continue;
                }
            }
            items_out.push(meta);
        }

        items_out.sort_by(|a, b| {
            let a_key = (
                if a.get("is_default").and_then(Value::as_bool) == Some(true) {
                    0
                } else {
                    1
                },
                a.get("record_id").and_then(Value::as_str).unwrap_or(""),
            );
            let b_key = (
                if b.get("is_default").and_then(Value::as_bool) == Some(true) {
                    0
                } else {
                    1
                },
                b.get("record_id").and_then(Value::as_str).unwrap_or(""),
            );
            a_key.cmp(&b_key)
        });
        Ok(items_out)
    }

    pub fn list_financial_records(
        &self,
        params: &Map<String, Value>,
    ) -> Result<Vec<Value>, BrokerError> {
        let items = self.iter_financial_records(
            params.get("kind"),
            params.get("query"),
            None,
            params.get("is_default"),
        )?;
        let lim = bounded_limit(params.get("limit"), 100)?;
        let off = parse_offset(params.get("offset"))?;
        Ok(metadata_page(items, lim, off)
            .into_iter()
            .map(Value::Object)
            .collect())
    }

    pub fn match_financial_records(
        &self,
        params: &Map<String, Value>,
    ) -> Result<Vec<Value>, BrokerError> {
        let norm_kind = match params.get("kind").filter(|v| !v.is_null()) {
            Some(v) => {
                let k = normal_text(Some(v), "financial kind", true, true)?.to_ascii_lowercase();
                if !FINANCIAL_KINDS.contains(&k.as_str()) {
                    return Err(BrokerError::Invalid("financial kind is unsupported".into()));
                }
                Some(k)
            }
            None => None,
        };
        let suffix_opt = match params.get("card_suffix").filter(|v| !v.is_null()) {
            Some(v) => {
                let s = v.as_str().ok_or_else(|| {
                    BrokerError::Invalid("card_suffix must contain four or five digits".into())
                })?;
                if !RE_CARD_SUFFIX.is_match(s) {
                    return Err(BrokerError::Invalid(
                        "card_suffix must contain four or five digits".into(),
                    ));
                }
                if let Some(ref nk) = norm_kind
                    && nk != "payment_card"
                {
                    return Err(BrokerError::Invalid(
                        "card_suffix is only supported for payment cards".into(),
                    ));
                }
                Some(s)
            }
            None => None,
        };
        let requested_hints = Self::matching_hints(&BTreeMap::new(), params.get("matching_hints"))?;
        let kind_val = norm_kind.as_ref().map(|s| Value::String(s.clone()));
        let records = self.iter_financial_records(
            kind_val.as_ref(),
            params.get("query"),
            suffix_opt,
            params.get("is_default"),
        )?;
        let mut out = Vec::new();
        for item in records {
            if let Some(ref nk) = norm_kind
                && item.get("kind").and_then(Value::as_str) != Some(nk.as_str())
            {
                continue;
            }
            let avail = item.get("matching_hints").and_then(Value::as_object);
            let all_match = requested_hints.iter().all(|(k, v)| {
                avail
                    .and_then(|m| m.get(k))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .eq_ignore_ascii_case(v)
            });
            if all_match {
                out.push(Value::Object(item));
            }
        }
        Ok(out)
    }

    pub fn request_financial_fields(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let delivery = crate::handles::Delivery::parse(params)?;
        let record_id = normal_identifier(params.get("record_id"), "record_id")?;
        let (target, purpose) = self.read_context(
            agent_id,
            params.get("target_origin"),
            params.get("purpose"),
        )?;
        self.authorized(agent_id, "financial.read", &record_id, Some(&target), Some(&purpose))?;
        let raw_item = self
            .store
            .get("financial", &record_id)?
            .ok_or_else(|| BrokerError::Invalid("financial record not found".into()))?;
        let item = self.financial_defaults(&record_id, &raw_item)?;
        let requested = Self::requested_fields(params.get("field_ids"), "field_ids", None, false)?;
        let vals = item
            .get("values")
            .and_then(Value::as_object)
            .ok_or_else(|| BrokerError::Invalid("financial record values missing".into()))?;
        for fid in &requested {
            if !vals.contains_key(fid) {
                return Err(BrokerError::Invalid(format!(
                    "unknown financial field: {fid}"
                )));
            }
        }
        let allowed_origins = value_string_vec(item.get("allowed_origins"));
        let allowed_purposes = value_string_vec(item.get("allowed_purposes"));
        record_scope_allowed(
            &allowed_origins,
            &allowed_purposes,
            &target,
            &purpose,
            self.is_trusted_local(agent_id)?,
        )?;
        let mut out = Map::new();
        for fid in &requested {
            out.insert(fid.clone(), vals[fid].clone());
        }
        out.insert(
            "provenance".into(),
            Self::read_provenance(
                &item,
                "local-financial-vault",
                &record_id,
                &target,
                &purpose,
                "record_id",
            )?,
        );
        self.store.audit(
            agent_id,
            "financial.read",
            &record_id,
            &now_iso(),
            &json!({
                "field_ids": requested,
                "target_origin": target,
                "purpose": purpose,
            }),
        )?;
        delivery.finish(self, Value::Object(out))
    }

    // -- Scope updates & Batch writes ----------------------------------------

    fn prepare_scope_patch_entries(
        &self,
        raw_entry: &Map<String, Value>,
    ) -> Result<Vec<ScopePatchEntry>, BrokerError> {
        let rtype = record_type(raw_entry.get("record_type"))?;
        let allowed_keys = match rtype.as_str() {
            "profile" => PROFILE_SCOPE_PATCH_KEYS,
            "credential" => CREDENTIAL_SCOPE_PATCH_KEYS,
            "financial" => FINANCIAL_SCOPE_PATCH_KEYS,
            _ => unreachable!(),
        };
        for key in raw_entry.keys() {
            let norm_key = normalize_snake_case(key);
            if FORBIDDEN_SCOPE_PATCH_SECRET_KEYS.contains(&norm_key.as_str())
                || forbidden_transient_name(key)
            {
                return Err(BrokerError::Invalid(
                    "scope/metadata updates cannot include raw secrets or transient fields".into(),
                ));
            }
            if !allowed_keys.contains(&key.as_str()) {
                return Err(BrokerError::Invalid(format!(
                    "unknown {rtype} scope update field: {key}"
                )));
            }
        }

        if rtype == "profile" {
            let group_id = raw_entry.get("group_id").filter(|v| !v.is_null());
            let has_record_id = raw_entry.get("record_id").is_some_and(|v| !v.is_null())
                || raw_entry.get("field_id").is_some_and(|v| !v.is_null());
            if group_id.is_some() && has_record_id {
                return Err(BrokerError::Invalid(
                    "provide either record_id/field_id or group_id, not both".into(),
                ));
            }
            let mut targets: Vec<(String, Map<String, Value>)> = Vec::new();
            if let Some(gid_val) = group_id {
                let norm_gid = normal_identifier(Some(gid_val), "group_id")?;
                for (k, raw) in self.store.list_entries("profile")? {
                    let defs = self.profile_defaults(&k, &raw)?;
                    if profile_group_id(&defs) == norm_gid {
                        targets.push((k, defs));
                    }
                }
                if targets.is_empty() {
                    return Err(BrokerError::Invalid(format!(
                        "profile group not found: {norm_gid}"
                    )));
                }
            } else {
                let fid = entry_record_id(raw_entry, "profile")?;
                let stored = self
                    .store
                    .get("profile", &fid)?
                    .ok_or_else(|| BrokerError::Invalid(format!("profile record not found: {fid}")))?;
                targets.push((fid.clone(), self.profile_defaults(&fid, &stored)?));
            }

            let target_count = targets.len();
            let mut out = Vec::with_capacity(target_count);
            for (fid, current) in targets {
                let mut updated = current.clone();
                if let Some(cat_v) = raw_entry.get("category").filter(|v| !v.is_null()) {
                    let cat = normal_text(Some(cat_v), "category", true, true)?;
                    if FORBIDDEN_PROFILE_CATEGORIES.contains(&normalize_snake_case(&cat).as_str()) {
                        return Err(BrokerError::Invalid("profile category is forbidden".into()));
                    }
                    updated.insert("category".into(), Value::String(cat));
                }
                if let Some(dn_v) = raw_entry.get("display_name").filter(|v| !v.is_null()) {
                    if group_id.is_some() && target_count > 1 {
                        return Err(BrokerError::Invalid(
                            "display_name cannot be patched across a multi-field group; use group_label"
                                .into(),
                        ));
                    }
                    let dn = normal_text(Some(dn_v), "display_name", true, true)?;
                    if contains_raw_financial_number(&dn) {
                        return Err(BrokerError::Invalid(
                            "display_name cannot contain a raw financial number".into(),
                        ));
                    }
                    updated.insert("display_name".into(), Value::String(dn));
                }
                if let Some(s_v) = raw_entry.get("sensitivity").filter(|v| !v.is_null()) {
                    let sens = normal_text(Some(s_v), "sensitivity", true, true)?.to_ascii_lowercase();
                    if sens != "normal" && sens != "sensitive" {
                        return Err(BrokerError::Invalid(
                            "profile sensitivity must be normal or sensitive".into(),
                        ));
                    }
                    updated.insert("sensitivity".into(), Value::String(sens));
                }
                if let Some(ao) = raw_entry.get("allowed_origins") {
                    updated.insert(
                        "allowed_origins".into(),
                        json!(scope_origins(Some(ao), "allowed_origins")?),
                    );
                }
                if let Some(ap) = raw_entry.get("allowed_purposes") {
                    updated.insert(
                        "allowed_purposes".into(),
                        json!(scope_purposes(Some(ap), "allowed_purposes")?),
                    );
                }
                let mut prov = updated
                    .get("provenance")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let default_src = prov
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("local-profile")
                    .to_string();
                if let Some(p_v) = raw_entry.get("provenance").filter(|v| !v.is_null()) {
                    let cleaned = safe_provenance(Some(p_v), &default_src)?;
                    for (k, v) in cleaned {
                        prov.insert(k, v);
                    }
                }
                if let Some(gl_v) = raw_entry.get("group_label") {
                    if gl_v.is_null() || gl_v.as_str().is_some_and(|s| s.trim().is_empty()) {
                        prov.remove("group_label");
                    } else {
                        let lbl = normal_text(Some(gl_v), "group_label", true, true)?;
                        if contains_raw_financial_number(&lbl) {
                            return Err(BrokerError::Invalid(
                                "group_label cannot contain a raw financial number".into(),
                            ));
                        }
                        prov.insert("group_label".into(), Value::String(lbl));
                    }
                }
                if let Some(ip_v) = raw_entry.get("is_primary").filter(|v| !v.is_null()) {
                    let is_p = ip_v
                        .as_bool()
                        .ok_or_else(|| BrokerError::Invalid("is_primary must be a boolean".into()))?;
                    if is_p {
                        prov.insert("is_primary".into(), Value::Bool(true));
                    } else {
                        prov.remove("is_primary");
                    }
                }
                let final_src = prov
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("local-profile")
                    .to_string();
                let safe_p = safe_provenance(Some(&Value::Object(prov)), &final_src)?;
                updated.insert("provenance".into(), Value::Object(safe_p));
                updated.insert("updated_at".into(), Value::String(now_iso()));
                out.push(("profile".to_string(), fid, updated, current));
            }
            return Ok(out);
        }

        if rtype == "credential" {
            let cid = entry_record_id(raw_entry, "credential")?;
            let stored = self
                .store
                .get("credential", &cid)?
                .ok_or_else(|| BrokerError::Invalid(format!("credential record not found: {cid}")))?;
            let current = self.credential_defaults(&cid, &stored)?;
            let mut updated = current.clone();
            if let Some(v) = raw_entry.get("name").filter(|v| !v.is_null()) {
                let name = normal_text(Some(v), "credential name", true, true)?;
                if contains_raw_financial_number(&name) {
                    return Err(BrokerError::Invalid(
                        "credential name cannot contain a raw financial number".into(),
                    ));
                }
                updated.insert("name".into(), Value::String(name));
            }
            if let Some(v) = raw_entry.get("origin").filter(|v| !v.is_null()) {
                let orig = normal_text(Some(v), "credential origin", true, true)?;
                normalize_origin_str(&orig, "credential origin")?;
                updated.insert("origin".into(), Value::String(orig));
            }
            if let Some(v) = raw_entry.get("username").filter(|v| !v.is_null()) {
                updated.insert(
                    "username".into(),
                    Value::String(normal_text(Some(v), "credential username", false, false)?),
                );
            }
            if let Some(v) = raw_entry.get("note").filter(|v| !v.is_null()) {
                updated.insert(
                    "note".into(),
                    Value::String(normal_text(Some(v), "credential note", false, false)?),
                );
            }
            if let Some(ao) = raw_entry.get("allowed_origins") {
                updated.insert(
                    "allowed_origins".into(),
                    json!(scope_origins(Some(ao), "allowed_origins")?),
                );
            }
            if let Some(ap) = raw_entry.get("allowed_purposes") {
                updated.insert(
                    "allowed_purposes".into(),
                    json!(scope_purposes(Some(ap), "allowed_purposes")?),
                );
            }
            if let Some(p_v) = raw_entry.get("provenance").filter(|v| !v.is_null()) {
                let mut merged = updated
                    .get("provenance")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let def_src = merged
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("local-credential-vault")
                    .to_string();
                for (k, v) in safe_provenance(Some(p_v), &def_src)? {
                    merged.insert(k, v);
                }
                let final_src = merged
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("local-credential-vault")
                    .to_string();
                let safe_p = safe_provenance(Some(&Value::Object(merged)), &final_src)?;
                updated.insert("provenance".into(), Value::Object(safe_p));
            }
            updated.insert("updated_at".into(), Value::String(now_iso()));
            return Ok(vec![("credential".to_string(), cid, updated, current)]);
        }

        // Financial
        let rid = entry_record_id(raw_entry, "financial")?;
        let stored = self
            .store
            .get("financial", &rid)?
            .ok_or_else(|| BrokerError::Invalid(format!("financial record not found: {rid}")))?;
        let current = self.financial_defaults(&rid, &stored)?;
        let mut updated = current.clone();
        if let Some(v) = raw_entry.get("display_name").filter(|v| !v.is_null()) {
            let dn = normal_text(Some(v), "display_name", true, true)?;
            if contains_raw_financial_number(&dn) {
                return Err(BrokerError::Invalid(
                    "display_name cannot contain a raw financial number".into(),
                ));
            }
            updated.insert("display_name".into(), Value::String(dn));
        }
        if let Some(mh_v) = raw_entry.get("matching_hints").filter(|v| !v.is_null()) {
            let mh_obj = mh_v
                .as_object()
                .ok_or_else(|| BrokerError::Invalid("matching_hints must be an object".into()))?;
            let stored_vals: BTreeMap<String, String> = updated
                .get("values")
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            let mut merged_hints = Map::new();
            if let Some(existing_h) = updated.get("matching_hints").and_then(Value::as_object) {
                for (k, v) in existing_h {
                    if !matches!(
                        k.as_str(),
                        "last4" | "account_last4" | "expiration_month" | "expiration_year"
                    ) {
                        merged_hints.insert(k.clone(), v.clone());
                    }
                }
            }
            for (hk, hv) in mh_obj {
                if hv.is_null() || hv.as_str() == Some("") {
                    merged_hints.remove(hk);
                } else {
                    merged_hints.insert(hk.clone(), hv.clone());
                }
            }
            for (derived_key, val_keys) in [
                ("last4", &["card_number"][..]),
                ("account_last4", &["account_number", "bank_account_number"][..]),
                ("expiration_month", &["expiration_month"][..]),
                ("expiration_year", &["expiration_year"][..]),
            ] {
                let has_val = val_keys.iter().any(|vk| stored_vals.contains_key(*vk));
                if has_val && let Some(sup_v) = mh_obj.get(derived_key) {
                    let derived_expected = Self::matching_hints(&stored_vals, None)?;
                    let mut one = Map::new();
                    one.insert(derived_key.into(), sup_v.clone());
                    let sup_checked =
                        Self::matching_hints(&BTreeMap::new(), Some(&Value::Object(one)))?;
                    if sup_checked.get(derived_key) != derived_expected.get(derived_key) {
                        return Err(BrokerError::Invalid(format!(
                            "matching hint {derived_key} conflicts with stored financial record"
                        )));
                    }
                }
                if has_val {
                    merged_hints.remove(derived_key);
                }
            }
            let recomputed =
                Self::matching_hints(&stored_vals, Some(&Value::Object(merged_hints)))?;
            updated.insert("matching_hints".into(), json!(recomputed));
        }
        if let Some(v) = raw_entry.get("is_default").filter(|v| !v.is_null()) {
            let is_d = v
                .as_bool()
                .ok_or_else(|| BrokerError::Invalid("is_default must be a boolean".into()))?;
            updated.insert("is_default".into(), Value::Bool(is_d));
        }
        if let Some(ao) = raw_entry.get("allowed_origins") {
            updated.insert(
                "allowed_origins".into(),
                json!(scope_origins(Some(ao), "allowed_origins")?),
            );
        }
        if let Some(ap) = raw_entry.get("allowed_purposes") {
            updated.insert(
                "allowed_purposes".into(),
                json!(scope_purposes(Some(ap), "allowed_purposes")?),
            );
        }
        if let Some(p_v) = raw_entry.get("provenance").filter(|v| !v.is_null()) {
            let mut merged = updated
                .get("provenance")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let def_src = merged
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("local-financial-vault")
                .to_string();
            for (k, v) in safe_provenance(Some(p_v), &def_src)? {
                merged.insert(k, v);
            }
            let final_src = merged
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("local-financial-vault")
                .to_string();
            let safe_p = safe_provenance(Some(&Value::Object(merged)), &final_src)?;
            updated.insert("provenance".into(), Value::Object(safe_p));
        }
        updated.insert("updated_at".into(), Value::String(now_iso()));
        Ok(vec![("financial".to_string(), rid, updated, current)])
    }

    fn clear_other_primary_profile_writes(
        &self,
        active_field_ids: &HashSet<String>,
    ) -> Result<Vec<(String, String, Value)>, BrokerError> {
        let mut writes = Vec::new();
        for (fid, raw) in self.store.list_entries("profile")? {
            if active_field_ids.contains(&fid) {
                continue;
            }
            let mut other = self.profile_defaults(&fid, &raw)?;
            let mut prov = other
                .get("provenance")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if prov.get("is_primary").and_then(Value::as_bool) == Some(true) {
                prov.remove("is_primary");
                other.insert("provenance".into(), Value::Object(prov));
                other.insert("updated_at".into(), Value::String(now_iso()));
                writes.push(("profile".to_string(), fid, Value::Object(other)));
            }
        }
        Ok(writes)
    }

    pub fn update_record_scope(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        const KNOWN_PARAMS: &[&str] = &[
            "confirmed",
            "target_origin",
            "purpose",
            "record_type",
            "record_id",
            "credential_id",
            "field_id",
            "group_id",
            "allowed_origins",
            "allowed_purposes",
            "is_default",
            "matching_hints",
            "display_name",
            "name",
            "origin",
            "username",
            "note",
            "group_label",
            "is_primary",
            "category",
            "sensitivity",
            "provenance",
            "entries",
        ];
        for key in params.keys() {
            if !KNOWN_PARAMS.contains(&key.as_str()) {
                if matches!(
                    key.as_str(),
                    "value" | "values" | "password" | "card_number" | "security_code" | "cvv" | "cvc"
                ) {
                    return Err(BrokerError::Invalid(
                        "update_record_scope does not accept raw secret or record values".into(),
                    ));
                }
                return Err(BrokerError::Invalid(format!(
                    "unknown update_record_scope field: {key}"
                )));
            }
        }
        if params.get("confirmed").and_then(Value::as_bool) != Some(true) {
            return Err(BrokerError::Invalid("confirmed must be true".into()));
        }
        let trusted_local = self.is_trusted_local(agent_id)?;
        let (target, norm_purpose) = if trusted_local {
            let t = match params.get("target_origin").filter(|v| !v.is_null()) {
                Some(v) => normalize_origin(Some(v), "target_origin")?,
                None => "https://local.agent-autofill.invalid".into(),
            };
            let p = match params.get("purpose").filter(|v| !v.is_null()) {
                Some(v) => normal_text(Some(v), "purpose", true, true)?,
                None => "local-scope-update".into(),
            };
            (t, p)
        } else {
            (
                normalize_origin(params.get("target_origin"), "target_origin")?,
                normal_text(params.get("purpose"), "purpose", true, true)?,
            )
        };

        let raw_entries: Vec<Map<String, Value>> = if let Some(ent_val) =
            params.get("entries").filter(|v| !v.is_null())
        {
            if params.get("record_type").is_some_and(|v| !v.is_null())
                || params.get("record_id").is_some_and(|v| !v.is_null())
                || params.get("group_id").is_some_and(|v| !v.is_null())
            {
                return Err(BrokerError::Invalid(
                    "provide either entries or single-record fields, not both".into(),
                ));
            }
            let arr = ent_val
                .as_array()
                .ok_or_else(|| BrokerError::Invalid("entries must contain 1 to 100 records".into()))?;
            let mut v = Vec::with_capacity(arr.len());
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| BrokerError::Invalid("each entry must be an object".into()))?;
                v.push(obj.clone());
            }
            v
        } else {
            let mut single = Map::new();
            if let Some(rt) = params.get("record_type") {
                single.insert("record_type".into(), rt.clone());
            }
            for k in [
                "record_id",
                "credential_id",
                "field_id",
                "group_id",
                "allowed_origins",
                "allowed_purposes",
                "is_default",
                "matching_hints",
                "display_name",
                "name",
                "origin",
                "username",
                "note",
                "group_label",
                "is_primary",
                "category",
                "sensitivity",
                "provenance",
            ] {
                if let Some(val) = params.get(k).filter(|v| !v.is_null()) {
                    single.insert(k.into(), val.clone());
                }
            }
            vec![single]
        };

        if raw_entries.is_empty() || raw_entries.len() > MAX_BATCH_RECORDS {
            return Err(BrokerError::Invalid(
                "entries must contain 1 to 100 records".into(),
            ));
        }

        let mut prepared = Vec::new();
        let mut seen = HashSet::new();
        for entry in &raw_entries {
            for (rtype, rid, norm, curr) in self.prepare_scope_patch_entries(entry)? {
                let pair = (rtype.clone(), rid.clone());
                if !seen.insert(pair) {
                    return Err(BrokerError::Invalid(
                        "entries contain duplicate record ids".into(),
                    ));
                }
                if !trusted_local {
                    self.authorized(
                        agent_id,
                        &format!("{rtype}.write"),
                        &rid,
                        Some(&target),
                        Some(&norm_purpose),
                    )?;
                    record_scope_allowed(
                        &value_string_vec(norm.get("allowed_origins")),
                        &value_string_vec(norm.get("allowed_purposes")),
                        &target,
                        &norm_purpose,
                        false,
                    )?;
                }
                prepared.push((rtype, rid, norm, curr));
            }
        }

        let mut results = Vec::new();
        let mut writes = Vec::new();
        let mut default_financial_kinds: HashMap<String, String> = HashMap::new();
        let mut primary_profile_ids: HashSet<String> = HashSet::new();
        let patched_financial_ids: HashSet<String> = prepared
            .iter()
            .filter(|(rt, _, _, _)| rt == "financial")
            .map(|(_, rid, _, _)| rid.clone())
            .collect();

        for (rtype, rid, norm, curr) in &prepared {
            let status = if Self::same_record(curr, norm) {
                "unchanged"
            } else {
                writes.push((rtype.clone(), rid.clone(), Value::Object(norm.clone())));
                "updated"
            };
            if rtype == "financial" && norm.get("is_default").and_then(Value::as_bool) == Some(true) {
                let kind = norm["kind"].as_str().unwrap_or("").to_string();
                if default_financial_kinds.contains_key(&kind) {
                    return Err(BrokerError::Invalid(
                        "only one financial record per kind may set is_default=true".into(),
                    ));
                }
                default_financial_kinds.insert(kind, rid.clone());
            }
            if rtype == "profile"
                && norm
                    .get("provenance")
                    .and_then(Value::as_object)
                    .and_then(|p| p.get("is_primary"))
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                primary_profile_ids.insert(rid.clone());
            }
            results.push(json!({
                "record_type": rtype,
                "record_id": rid,
                "status": status,
            }));
        }

        for (kind, active_rid) in &default_financial_kinds {
            writes.extend(self.clear_other_default_financial_writes(
                kind,
                active_rid,
                &patched_financial_ids,
            )?);
        }
        if !primary_profile_ids.is_empty() {
            writes.extend(self.clear_other_primary_profile_writes(&primary_profile_ids)?);
        }

        let audit = AuditWrite {
            agent_id: agent_id.to_string(),
            operation: "records.scope_update".into(),
            resource: "batch".into(),
            created_at: now_iso(),
            metadata: json!({
                "target_origin": target,
                "purpose": norm_purpose,
                "records": results,
            }),
        };
        self.store
            .apply_changes(&writes, &[], &[audit], &[], false)?;

        let updated_count = results
            .iter()
            .filter(|r| r.get("status").and_then(Value::as_str) == Some("updated"))
            .count();
        let mut resp = Map::new();
        resp.insert(
            "status".into(),
            Value::String(if updated_count > 0 { "updated" } else { "unchanged" }.into()),
        );
        resp.insert("updated_count".into(), json!(updated_count));
        resp.insert("records".into(), Value::Array(results));
        if prepared.len() == 1 {
            let (st, sid, sn, _) = &prepared[0];
            resp.insert("record_type".into(), Value::String(st.clone()));
            resp.insert("record_id".into(), Value::String(sid.clone()));
            resp.insert(
                "allowed_origins".into(),
                sn.get("allowed_origins").cloned().unwrap_or_else(|| json!([])),
            );
            resp.insert(
                "allowed_purposes".into(),
                sn.get("allowed_purposes").cloned().unwrap_or_else(|| json!([])),
            );
            if st == "financial" {
                resp.insert(
                    "is_default".into(),
                    Value::Bool(sn.get("is_default").and_then(Value::as_bool).unwrap_or(false)),
                );
            }
        }
        Ok(Value::Object(resp))
    }

    pub fn write_records(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        if params.get("confirmed").and_then(Value::as_bool) != Some(true) {
            return Err(BrokerError::Invalid("confirmed must be true".into()));
        }
        let trusted_local = self.is_trusted_local(agent_id)?;
        let target = normalize_origin(params.get("target_origin"), "target_origin")?;
        let purpose = normal_text(params.get("purpose"), "purpose", true, true)?;
        let entries = params
            .get("entries")
            .and_then(Value::as_array)
            .ok_or_else(|| BrokerError::Invalid("entries must contain 1 to 100 records".into()))?;
        if entries.is_empty() || entries.len() > MAX_BATCH_RECORDS {
            return Err(BrokerError::Invalid(
                "entries must contain 1 to 100 records".into(),
            ));
        }

        let mut prepared: Vec<PreparedRecordWrite> = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();

        for raw_val in entries {
            let raw_entry = raw_val
                .as_object()
                .ok_or_else(|| BrokerError::Invalid("each entry must be an object".into()))?;
            if matches!(
                raw_entry.get("mode").and_then(Value::as_str),
                Some("update_scope" | "patch_metadata")
            ) {
                for (rtype, rid, patched_norm, patched_curr) in
                    self.prepare_scope_patch_entries(raw_entry)?
                {
                    let pair = (rtype.clone(), rid.clone());
                    if !seen.insert(pair) {
                        return Err(BrokerError::Invalid(
                            "entries contain duplicate record ids".into(),
                        ));
                    }
                    if !trusted_local {
                        self.authorized(
                            agent_id,
                            &format!("{rtype}.write"),
                            &rid,
                            Some(&target),
                            Some(&purpose),
                        )?;
                        record_scope_allowed(
                            &value_string_vec(patched_norm.get("allowed_origins")),
                            &value_string_vec(patched_norm.get("allowed_purposes")),
                            &target,
                            &purpose,
                            false,
                        )?;
                    }
                    prepared.push((rtype, rid, patched_norm, Some(patched_curr)));
                }
                continue;
            }

            let rtype = record_type(raw_entry.get("record_type"))?;
            let rid = entry_record_id(raw_entry, &rtype)?;
            let pair = (rtype.clone(), rid.clone());
            if !seen.insert(pair) {
                return Err(BrokerError::Invalid(
                    "entries contain duplicate record ids".into(),
                ));
            }
            let allowed_keys = match rtype.as_str() {
                "profile" => PROFILE_ENTRY_KEYS,
                "credential" => CREDENTIAL_ENTRY_KEYS,
                "financial" => FINANCIAL_ENTRY_KEYS,
                _ => unreachable!(),
            };
            for key in raw_entry.keys() {
                if !allowed_keys.contains(&key.as_str()) {
                    if forbidden_transient_name(key) {
                        return Err(BrokerError::Invalid(
                            "entries cannot store transient authentication material".into(),
                        ));
                    }
                    return Err(BrokerError::Invalid(format!(
                        "unknown {rtype} record field: {key}"
                    )));
                }
            }

            let (mut normalized, current) = match rtype.as_str() {
                "profile" => {
                    let norm_val = self.prepare_profile_record(raw_entry)?;
                    let norm = norm_val.as_object().unwrap().clone();
                    let fid = norm["field_id"].as_str().unwrap();
                    let curr = match self.store.get("profile", fid)? {
                        Some(v) => Some(self.profile_defaults(fid, &v)?),
                        None => None,
                    };
                    (norm, curr)
                }
                "credential" => {
                    let norm_val = self.prepare_credential_record(raw_entry)?;
                    let norm = norm_val.as_object().unwrap().clone();
                    let cid = norm["credential_id"].as_str().unwrap();
                    let curr = match self.store.get("credential", cid)? {
                        Some(v) => Some(self.credential_defaults(cid, &v)?),
                        None => None,
                    };
                    (norm, curr)
                }
                _ => {
                    let norm_val = self.prepare_financial_record(raw_entry)?;
                    let norm = norm_val.as_object().unwrap().clone();
                    let frid = norm["record_id"].as_str().unwrap();
                    let curr = match self.store.get("financial", frid)? {
                        Some(v) => Some(self.financial_defaults(frid, &v)?),
                        None => None,
                    };
                    (norm, curr)
                }
            };

            if !trusted_local {
                self.authorized(
                    agent_id,
                    &format!("{rtype}.write"),
                    &rid,
                    Some(&target),
                    Some(&purpose),
                )?;
                record_scope_allowed(
                    &value_string_vec(normalized.get("allowed_origins")),
                    &value_string_vec(normalized.get("allowed_purposes")),
                    &target,
                    &purpose,
                    false,
                )?;
            }
            if let Some(ref curr) = current
                && let Some(ca) = curr.get("created_at")
                && normalized.contains_key("created_at")
            {
                normalized.insert("created_at".into(), ca.clone());
            }
            prepared.push((rtype, rid, normalized, current));
        }

        let mut results = Vec::new();
        let mut writes = Vec::new();
        let mut default_financial_kinds: HashMap<String, String> = HashMap::new();
        let written_financial_ids: HashSet<String> = prepared
            .iter()
            .filter(|(rt, _, _, _)| rt == "financial")
            .map(|(_, rid, _, _)| rid.clone())
            .collect();

        for (rtype, rid, norm, curr_opt) in &prepared {
            if rtype == "financial" && norm.get("is_default").and_then(Value::as_bool) == Some(true)
            {
                let kind = norm["kind"].as_str().unwrap_or("").to_string();
                if default_financial_kinds.contains_key(&kind) {
                    return Err(BrokerError::Invalid(
                        "only one financial record per kind may set is_default=true".into(),
                    ));
                }
                default_financial_kinds.insert(kind, rid.clone());
            }
            let status = if let Some(curr) = curr_opt {
                if Self::same_record(curr, norm) {
                    "unchanged"
                } else {
                    let key = norm
                        .get("field_id")
                        .or_else(|| norm.get("credential_id"))
                        .and_then(Value::as_str)
                        .unwrap_or(rid);
                    writes.push((rtype.clone(), key.to_string(), Value::Object(norm.clone())));
                    "updated"
                }
            } else {
                let key = norm
                    .get("field_id")
                    .or_else(|| norm.get("credential_id"))
                    .and_then(Value::as_str)
                    .unwrap_or(rid);
                writes.push((rtype.clone(), key.to_string(), Value::Object(norm.clone())));
                "created"
            };
            results.push(json!({
                "record_type": rtype,
                "record_id": rid,
                "status": status,
            }));
        }

        for (kind, active_rid) in &default_financial_kinds {
            writes.extend(self.clear_other_default_financial_writes(
                kind,
                active_rid,
                &written_financial_ids,
            )?);
        }

        let audit = AuditWrite {
            agent_id: agent_id.to_string(),
            operation: "records.write".into(),
            resource: "batch".into(),
            created_at: now_iso(),
            metadata: json!({
                "target_origin": target,
                "purpose": purpose,
                "records": results,
            }),
        };
        self.store
            .apply_changes(&writes, &[], &[audit], &[], false)?;
        Ok(json!({ "records": results }))
    }

    // -- Contextual Memory ---------------------------------------------------

    pub fn write_context(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        write_context(self, agent_id, params)
    }

    pub fn get_task_context(
        &self,
        agent_id: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        get_task_context(self, agent_id, params)
    }
}
