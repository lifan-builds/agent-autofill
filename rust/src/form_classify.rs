// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Value-free form field classification, normalization, and group disambiguation summaries
//! matching Python `form_dictionaries.py` + `form_classify.py`.

use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;

use crate::error::BrokerError;

pub const MAX_CANDIDATE_ROWS: usize = 25;

static RE_REQUIRED_MARKERS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\s*[✱*†‡]+)+\s*$").unwrap());
static RE_PARENTHETICAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\([^)]*\)").unwrap());
static RE_PUNCTUATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9]+").unwrap());
static RE_SPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());
static RE_LOCATOR_UID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^@(?:u|a|e|ocr)\d{1,8}$").unwrap());
static RE_BARE_LOCATOR_UID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:u|a|e|ocr)\d{1,8}$").unwrap());
static RE_NAME_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s,._-]+").unwrap());

pub fn normalize_form_label(label: &str) -> String {
    let nfkc: String = label.nfkc().collect();
    let lowered = nfkc.to_lowercase();
    let trimmed = lowered.trim();
    let without_req = RE_REQUIRED_MARKERS.replace_all(trimmed, "");
    let replaced = without_req.replace('/', " ").replace('&', " and ");
    let no_punct = RE_PUNCTUATION.replace_all(&replaced, " ");
    RE_SPACE.replace_all(&no_punct, " ").trim().to_string()
}

#[derive(serde::Deserialize)]
struct Rules {
    aliases: HashMap<String, Vec<String>>,
    autocomplete: HashMap<String, String>,
    sections: HashMap<String, String>,
    dates: HashMap<String, String>,
    providers: HashMap<String, Vec<String>>,
    sites: HashMap<String, HashMap<String, String>>,
}

static RULES: LazyLock<Rules> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../agent_autofill/form_site_overrides.json")).unwrap()
});

pub static ALIAS_TO_SEMANTIC: LazyLock<HashMap<String, &'static str>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    for (semantic, aliases) in &RULES.aliases {
        for alias in aliases {
            map.insert(normalize_form_label(alias), semantic.as_str());
        }
    }
    map
});

pub fn autocomplete_to_semantic(token: &str) -> Option<&'static str> {
    RULES.autocomplete.get(token).map(String::as_str)
}

pub fn chrome_field_semantic(field_type: &str) -> Option<&'static str> {
    match field_type {
        "name" | "full_name" => Some("full_name"),
        "first_name" | "givenName" => Some("first_name"),
        "last_name" | "familyName" => Some("last_name"),
        "email" => Some("email"),
        "phone" => Some("phone"),
        "street" | "street_line1" | "street_address" | "streetAddress" => Some("street"),
        "city" | "addressLevel2" => Some("city"),
        "state" | "addressLevel1" => Some("state"),
        "postcode" | "postal_code" | "postalCode" => Some("postcode"),
        "country" | "countryCode" => Some("country"),
        _ => None,
    }
}

pub fn chrome_field_semantic_ci(field_type: &str) -> Option<&'static str> {
    match field_type.trim().to_ascii_lowercase().as_str() {
        "name" | "full_name" => Some("full_name"),
        "first_name" | "givenname" => Some("first_name"),
        "last_name" | "familyname" => Some("last_name"),
        "email" => Some("email"),
        "phone" => Some("phone"),
        "street" | "street_line1" | "street_address" | "streetaddress" => Some("street"),
        "city" | "addresslevel2" => Some("city"),
        "state" | "addresslevel1" => Some("state"),
        "postcode" | "postal_code" | "postalcode" => Some("postcode"),
        "country" | "countrycode" => Some("country"),
        _ => None,
    }
}

pub fn is_address_component_semantic(sem: &str) -> bool {
    matches!(sem, "street" | "city" | "state" | "postcode" | "country")
}

pub fn is_address_group_label(normalized: &str) -> bool {
    matches!(
        normalized,
        "delivery address" | "shipping address" | "billing address"
    )
}

pub fn composite_semantics(normalized: &str) -> Option<&'static [&'static str]> {
    match normalized {
        "phone number or email" | "email or phone" => Some(&["phone", "email"]),
        "legal name" => Some(&["full_name", "first_name", "last_name"]),
        "current location" | "delivery address" | "shipping address" | "billing address" => {
            Some(&["street", "city", "state", "postcode", "country"])
        }
        _ => None,
    }
}

const SPLIT_PHONE_AUTOCOMPLETE: &[&str] = &[
    "tel-country-code",
    "tel-area-code",
    "tel-local",
    "tel-local-prefix",
    "tel-local-suffix",
    "tel-extension",
];
const SPLIT_PHONE_TERMS: &[&str] = &[
    "area code",
    "phone prefix",
    "phone line number",
    "country dialing code",
    "dialing code",
    "country code",
    "phone part 1",
    "phone part 2",
    "phone part 3",
    "phone part 4",
];
const ADDRESS_LINE2_TERMS: &[&str] = &[
    "address line 2",
    "address 2",
    "apt",
    "apartment",
    "suite",
    "unit",
    "building",
    "floor",
];
const FINANCIAL_AUTOCOMPLETE: &[&str] = &[
    "cc-name",
    "cc-given-name",
    "cc-additional-name",
    "cc-family-name",
    "cc-number",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
    "cc-csc",
    "cc-type",
    "transaction-currency",
    "transaction-amount",
];
const FINANCIAL_TERMS: &[&str] = &[
    "card number",
    "credit card",
    "debit card",
    "card digits",
    "cardholder",
    "card holder",
    "name on card",
    "cvv",
    "cvc",
    "cid",
    "card security code",
    "expiration date",
    "expiration month",
    "expiration year",
    "exp month",
    "exp year",
    "expiry",
    "mm yy",
    "routing number",
    "bank routing",
    "iban",
    "bank account",
    "swift code",
    "sort code",
];
const CREDENTIAL_AUTOCOMPLETE: &[&str] = &["username", "current-password", "new-password"];
const STRIPPABLE_LABEL_QUALIFIERS: &[&str] = &["optional", "required", "line 1"];
const TRANSIENT_TERMS: &[&str] = &[
    "captcha",
    "challenge",
    "one time password",
    "one time code",
    "otp",
    "security code",
    "verification code",
    "confirmation code",
    "authenticator code",
    "2fa code",
    "mfa code",
    "sms code",
];
const CREDENTIAL_TERMS: &[&str] = &["password", "passphrase", "username", "user name", "login"];
const TASK_SPECIFIC_TERMS: &[&str] = &[
    "account number",
    "declared value",
    "destination",
    "shipment",
    "ship date",
    "package",
    "quantity",
    "comments",
    "message",
    "job description",
    "cover letter",
    "account",
    "origin",
    "usage",
    "job level",
    "job function",
    "mailing from",
    "mailing to",
    "mailing date",
    "mailing time",
    "date you plan to mail",
    "time you plan to mail",
    "shipping date",
    "shipping time",
    "mailpiece",
    "ground transportation",
    "what are you sending",
    "what zip code are you mailing",
    "package type",
    "promo code",
    "coupon code",
    "discount code",
    "coupon",
    "gift message",
    "gift recipient",
    "delivery instructions",
    "same as shipping",
    "same as billing",
    "access notes",
    "order reference",
    "order number",
];
const CONSENT_TERMS: &[&str] = &[
    "consent",
    "marketing",
    "opt in",
    "terms of service",
    "agree and continue",
    "privacy policy",
];

fn section_prefix(word: &str) -> Option<&'static str> {
    match word {
        "shipping" | "delivery" => Some("shipping"),
        "billing" => Some("billing"),
        _ => RULES.sections.get(word).map(String::as_str),
    }
}

fn contains_term(label: &str, terms: &[&str]) -> bool {
    let normalized = normalize_form_label(label);
    if normalized.is_empty() {
        return false;
    }
    let padded = format!(" {normalized} ");
    terms.iter().any(|t| padded.contains(&format!(" {t} ")))
}

fn parse_autocomplete(raw: &Map<String, Value>) -> (Option<String>, Option<String>) {
    let Some(ac) = raw.get("autocomplete").and_then(Value::as_str) else {
        return (None, None);
    };
    let tokens: Vec<String> = ac
        .split_whitespace()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return (None, None);
    }
    let mut section = None;
    let mut filtered = Vec::new();
    for tok in tokens {
        if tok == "shipping" || tok == "billing" {
            section = Some(tok);
        } else if tok.starts_with("section-")
            || matches!(
                tok.as_str(),
                "home" | "work" | "mobile" | "fax" | "pager" | "webauthn"
            )
        {
            continue;
        } else {
            filtered.push(tok);
        }
    }
    let field_token = filtered.pop();
    (section, field_token)
}

fn strip_label_hints(label: &str) -> String {
    let without_parens = RE_PARENTHETICAL.replace_all(label, " ");
    let mut cleaned = normalize_form_label(&without_parens);
    for qualifier in STRIPPABLE_LABEL_QUALIFIERS {
        let suffix = format!(" {qualifier}");
        if let Some(prefix) = cleaned.strip_suffix(&suffix) {
            cleaned = prefix.trim().to_string();
        }
    }
    cleaned
}

pub fn semantic_label(label: &str) -> Option<&'static str> {
    if contains_term(label, ADDRESS_LINE2_TERMS) {
        return None;
    }
    let mut candidates = vec![normalize_form_label(label)];
    let stripped = strip_label_hints(label);
    if !stripped.is_empty() && !candidates.contains(&stripped) {
        candidates.push(stripped);
    }
    let snapshot = candidates.clone();
    for cand in snapshot {
        if let Some((first, rest)) = cand.split_once(' ')
            && section_prefix(first).is_some()
        {
            let rest_trimmed = rest.trim().to_string();
            if !rest_trimmed.is_empty()
                && !is_address_group_label(&cand)
                && !candidates.contains(&rest_trimmed)
            {
                candidates.push(rest_trimmed);
            }
        }
    }
    for cand in candidates {
        if let Some(&sem) = ALIAS_TO_SEMANTIC.get(&cand) {
            return Some(sem);
        }
    }
    None
}

pub fn canonical_role(role: &str) -> String {
    let normalized = normalize_form_label(role);
    RULES.sections.get(&normalized).cloned().unwrap_or(normalized)
}

pub fn is_person_section(section: &str) -> bool {
    RULES.sections.values().any(|v| v == section)
}

fn infer_section(raw: &Map<String, Value>, label: &str) -> Option<String> {
    let text = |key| raw.get(key).and_then(Value::as_str).unwrap_or_default();
    for value in [text("section"), text("group_legend"), label, text("name")] {
        let norm = format!(" {} ", normalize_form_label(value));
        let roles: HashSet<_> = RULES.sections.iter()
            .filter(|(term, _)| norm.contains(&format!(" {term} ")))
            .map(|(_, role)| role.as_str()).collect();
        if roles.len() > 1 { return Some("ambiguous".into()); }
        if let Some(role) = roles.into_iter().next() { return Some(role.into()); }
    }
    if let Some(explicit) = raw.get("section").and_then(Value::as_str) {
        let low = explicit.trim().to_ascii_lowercase();
        if low == "shipping" || low == "billing" {
            return Some(low);
        }
    }
    let (ac_section, _) = parse_autocomplete(raw);
    if ac_section.is_some() {
        return ac_section;
    }
    let normalized = normalize_form_label(label);
    if let Some(first) = normalized.split(' ').next()
        && let Some(sec) = section_prefix(first)
        && !is_address_group_label(&normalized)
    {
        return Some(sec.to_string());
    }
    if let Some(name) = raw.get("name").and_then(Value::as_str) {
        let name_norm = normalize_form_label(name);
        if let Some(first) = name_norm.split(' ').next()
            && let Some(sec) = section_prefix(first)
        {
            return Some(sec.to_string());
        }
    }
    if let Some(legend) = raw.get("group_legend").and_then(Value::as_str)
        && !legend.trim().is_empty()
    {
        let legend_norm = normalize_form_label(legend);
        let has_ship = legend_norm.contains("shipping") || legend_norm.contains("delivery");
        let has_bill = legend_norm.contains("billing");
        if has_ship && !has_bill {
            return Some("shipping".into());
        }
        if has_bill && !has_ship {
            return Some("billing".into());
        }
    }
    None
}

pub fn is_address_line2_field(raw: &Map<String, Value>, label: &str) -> bool {
    let (_, ac_token) = parse_autocomplete(raw);
    if ac_token.as_deref() == Some("address-line2") {
        return true;
    }
    contains_term(label, ADDRESS_LINE2_TERMS)
}

fn is_financial_field(raw: &Map<String, Value>, label: &str) -> bool {
    let (_, ac_token) = parse_autocomplete(raw);
    if ac_token
        .as_deref()
        .is_some_and(|t| FINANCIAL_AUTOCOMPLETE.contains(&t))
    {
        return true;
    }
    if contains_term(label, FINANCIAL_TERMS) {
        return true;
    }
    raw.get("group_legend")
        .and_then(Value::as_str)
        .is_some_and(|l| contains_term(l, FINANCIAL_TERMS))
}

pub fn is_split_phone_field(
    raw: &Map<String, Value>,
    label: &str,
    semantic: Option<&str>,
) -> bool {
    let (_, ac_token) = parse_autocomplete(raw);
    if ac_token
        .as_deref()
        .is_some_and(|t| SPLIT_PHONE_AUTOCOMPLETE.contains(&t))
    {
        return true;
    }
    if contains_term(label, SPLIT_PHONE_TERMS) {
        return true;
    }
    if let Some(maxlen) = raw.get("maxlength").and_then(Value::as_i64)
        && (1..=4).contains(&maxlen)
    {
        let legend = raw.get("group_legend").and_then(Value::as_str).unwrap_or("");
        if semantic == Some("phone")
            || contains_term(label, &["phone", "telephone", "mobile"])
            || contains_term(legend, &["phone", "telephone", "mobile"])
        {
            return true;
        }
    }
    false
}

fn fuzzy_semantic(label: &str) -> Option<&'static str> {
    let norm = normalize_form_label(label);
    let tokens: HashSet<_> = norm.split_whitespace().collect();
    if tokens.len() < 2 { return None; }
    let mut scores = HashMap::new();
    for (alias, &semantic) in ALIAS_TO_SEMANTIC.iter() {
        let words: HashSet<_> = alias.split_whitespace().collect();
        let overlap = words.intersection(&tokens).count();
        if overlap < 2 || semantic == "ssn_last4" { continue; }
        let mut score = 100 * overlap / (words.len() + tokens.len() - overlap);
        if words.is_subset(&tokens) && format!(" {norm} ").contains(&format!(" {alias} ")) {
            score += 15;
        }
        if score >= 65 {
            let entry = scores.entry(semantic).or_insert(0);
            *entry = score.max(*entry);
        }
    }
    let best = *scores.values().max()?;
    let mut winners = scores.into_iter().filter(|(_, score)| *score == best);
    let winner = winners.next()?.0;
    winners.next().is_none().then_some(winner)
}

fn payment_provider(raw: &Map<String, Value>) -> Option<&'static str> {
    if !raw.get("tag")?.as_str()?.eq_ignore_ascii_case("iframe") { return None; }
    let parsed = url::Url::parse(raw.get("src")?.as_str()?).ok()?;
    if parsed.scheme() != "https" { return None; }
    let host = parsed.host_str()?.trim_end_matches('.');
    RULES.providers.iter().find_map(|(provider, domains)| {
        domains.iter().any(|d| host == d || host.ends_with(&format!(".{d}")))
            .then_some(provider.as_str())
    })
}

pub fn date_part(label: &str) -> Option<&'static str> {
    RULES.dates.get(label).map(String::as_str)
}

pub fn widget_descriptor(raw: &Map<String, Value>, item: &FormFieldClassification, base: &mut Map<String, Value>) {
    let text = |key| raw.get(key).and_then(Value::as_str).unwrap_or_default();
    if item.routed_status == Some("financial") && text("tag").eq_ignore_ascii_case("iframe") {
        base.insert("fill_strategy".into(), json!("iframe"));
        base.insert("provider".into(), json!(payment_provider(raw)));
        base.insert("requires_confirmation".into(), json!(true));
    }
    if item.routed_status.is_some() { return; }
    if let Some(part) = item.semantic.and_then(|sem| sem.strip_prefix("dob_")) {
        let format = match part { "month" => "MM", "day" => "DD", _ => "YYYY" };
        base.insert("fill_strategy".into(), json!("date_part"));
        base.insert("format".into(), json!(format));
        base.insert("date_part".into(), json!(part));
    }
    if matches!(text("role").to_ascii_lowercase().as_str(), "combobox" | "listbox")
        || text("aria-haspopup") == "listbox" || text("aria_haspopup") == "listbox" {
        let searchable = text("tag") == "input"
            || ["aria-autocomplete", "aria_autocomplete"].iter().any(|k| matches!(text(*k), "list" | "both"));
        base.insert("fill_strategy".into(), json!("combobox"));
        base.insert("select".into(), json!("exact_option"));
        base.insert("searchable".into(), json!(searchable));
    }
}

fn resolve_semantic(raw: &Map<String, Value>, label: &str, target_origin: Option<&str>) -> Option<&'static str> {
    if is_address_line2_field(raw, label) {
        return None;
    }
    let normalized = normalize_form_label(label);
    if let Some(sem) = target_origin.and_then(|o| RULES.sites.get(o)).and_then(|site| site.get(&normalized)) {
        return Some(sem);
    }
    if let Some(sem) = semantic_label(label) {
        return Some(sem);
    }
    if is_split_phone_field(raw, label, None) {
        return Some("phone");
    }
    let (_, ac_token) = parse_autocomplete(raw);
    if let Some(tok) = ac_token.as_deref()
        && let Some(sem) = autocomplete_to_semantic(tok)
    {
        return Some(sem);
    }
    for key in ["aria_label", "aria-label", "placeholder", "name"] {
        if let Some(cand) = raw.get(key).and_then(Value::as_str)
            && !cand.trim().is_empty()
            && let Some(sem) = semantic_label(cand)
        {
            return Some(sem);
        }
    }
    match raw
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("email") => Some("email"),
        Some("tel") => Some("phone"),
        _ if raw.get("group_legend").and_then(Value::as_str).and_then(semantic_label) == Some("date_of_birth") => {
            match normalized.as_str() {
                "month" => Some("dob_month"),
                "day" => Some("dob_day"),
                "year" => Some("dob_year"),
                _ => date_part(&normalized).or_else(|| fuzzy_semantic(label)),
            }
        }
        _ => fuzzy_semantic(label),
    }
}

pub fn field_semantics(field: &Map<String, Value>) -> HashSet<&'static str> {
    let mut sems = HashSet::new();
    if let Some(prov) = field.get("provenance").and_then(Value::as_object)
        && let Some(ft) = prov.get("field_type").and_then(Value::as_str)
        && let Some(sem) = chrome_field_semantic(ft)
    {
        sems.insert(sem);
    }
    let fid = field.get("field_id").and_then(Value::as_str).and_then(|s| s.rsplit('.').next());
    let display = field.get("display_name").and_then(Value::as_str);
    let bundle_semantics = field.get("bundle_semantics").and_then(Value::as_array)
        .into_iter().flatten().filter_map(Value::as_str);
    for text in [fid, display].into_iter().flatten().chain(bundle_semantics) {
        if let Some(sem) = semantic_label(text) { sems.insert(sem); }
    }
    sems
}

pub fn normalize_locator_uid(raw: Option<&str>, allow_bare: bool) -> Option<String> {
    let cleaned = raw?.trim();
    if cleaned.is_empty() {
        return None;
    }
    if RE_LOCATOR_UID.is_match(cleaned) {
        return Some(cleaned.to_ascii_lowercase());
    }
    if allow_bare && RE_BARE_LOCATOR_UID.is_match(cleaned) {
        return Some(format!("@{}", cleaned.to_ascii_lowercase()));
    }
    None
}

pub fn is_ephemeral_locator_uid(raw: &str) -> bool {
    normalize_locator_uid(Some(raw), true).is_some()
}

pub fn extract_locator_uid(field: &Map<String, Value>) -> Option<String> {
    if let Some(uid) = normalize_locator_uid(field.get("uid").and_then(Value::as_str), true) {
        return Some(uid);
    }
    normalize_locator_uid(field.get("field_id").and_then(Value::as_str), false)
}

pub fn effective_form_field_label(raw: &Map<String, Value>) -> String {
    for key in [
        "label",
        "display_name",
        "aria_label",
        "aria-label",
        "title",
        "placeholder",
        "name",
        "autocomplete",
        "field_id",
    ] {
        if let Some(val) = raw.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    extract_locator_uid(raw).unwrap_or_default()
}

pub fn locator_hints(field: &Map<String, Value>) -> BTreeMap<String, String> {
    let mut hints = BTreeMap::new();
    if let Some(uid) = extract_locator_uid(field) {
        hints.insert("uid".into(), uid);
    }
    for key in ["name", "autocomplete", "type", "role"] {
        if let Some(val) = field.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed.chars().count() <= 256 {
                hints.insert(key.into(), trimmed.to_string());
            }
        }
    }
    hints
}

#[derive(Debug, Clone)]
pub struct FormFieldClassification {
    pub label: String,
    pub normalized_label: String,
    pub routed_status: Option<&'static str>,
    pub reason: Option<&'static str>,
    pub classification_basis: Option<&'static str>,
    pub semantic: Option<&'static str>,
    pub section: Option<String>,
}

pub fn classify_form_field(raw: &Map<String, Value>, target_origin: Option<&str>) -> Result<FormFieldClassification, BrokerError> {
    let mut label = effective_form_field_label(raw);
    if label.is_empty() && payment_provider(raw).is_some() { label = "Payment frame".into(); }
    if label.is_empty() {
        return Err(BrokerError::Invalid("each form field needs a label".into()));
    }
    let normalized = normalize_form_label(&label);

    let truthy = |k: &str| raw.get(k).and_then(Value::as_bool).unwrap_or(false);
    if truthy("obscured") || truthy("blocked") {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("obstructed"),
            reason: Some("page UI is obscured or blocked; do not dismiss or consent automatically"),
            classification_basis: None,
            semantic: None,
            section: None,
        });
    }
    if truthy("validation_error") {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("validation_error"),
            reason: Some(
                "the site rejected the current value; ask the user before transforming or replacing it",
            ),
            classification_basis: None,
            semantic: None,
            section: None,
        });
    }
    if truthy("task_specific") {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("task_specific"),
            reason: Some("value belongs to the current task and needs acting-agent input"),
            classification_basis: Some("explicit_hint"),
            semantic: None,
            section: None,
        });
    }
    if truthy("consent") {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("consent"),
            reason: Some("consent and legal controls are decisions, not profile memory"),
            classification_basis: Some("explicit_hint"),
            semantic: None,
            section: None,
        });
    }
    if is_financial_field(raw, &label) || payment_provider(raw).is_some() {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("financial"),
            reason: Some(
                "payment and financial fields use the financial workflow and are never saved as profile memory",
            ),
            classification_basis: None,
            semantic: None,
            section: None,
        });
    }

    let label_semantic = semantic_label(&label);
    let (_, ac_token) = parse_autocomplete(raw);
    let input_type = raw
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if contains_term(&label, CREDENTIAL_TERMS)
        || input_type == "password"
        || (ac_token
            .as_deref()
            .is_some_and(|t| CREDENTIAL_AUTOCOMPLETE.contains(&t))
            && label_semantic.is_none()
            && !contains_term(&label, CONSENT_TERMS)
            && !contains_term(&label, TASK_SPECIFIC_TERMS)
            && !contains_term(&label, TRANSIENT_TERMS))
    {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("credential"),
            reason: Some("credential fields use the credential workflow and are not profile memory"),
            classification_basis: None,
            semantic: None,
            section: None,
        });
    }
    if contains_term(&label, CONSENT_TERMS) {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("consent"),
            reason: Some("consent and legal controls are decisions, not profile memory"),
            classification_basis: None,
            semantic: None,
            section: None,
        });
    }
    if contains_term(&label, TASK_SPECIFIC_TERMS) {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("task_specific"),
            reason: Some("value belongs to the current task and needs acting-agent input"),
            classification_basis: None,
            semantic: None,
            section: None,
        });
    }
    if contains_term(&label, TRANSIENT_TERMS)
        || (ac_token.as_deref() == Some("one-time-code") && label_semantic.is_none())
    {
        return Ok(FormFieldClassification {
            label,
            normalized_label: normalized,
            routed_status: Some("transient"),
            reason: Some("one-time or challenge values are never saved as profile memory"),
            classification_basis: None,
            semantic: None,
            section: None,
        });
    }

    let semantic = resolve_semantic(raw, &label, target_origin);
    let section = infer_section(raw, &label);
    Ok(FormFieldClassification {
        label,
        normalized_label: normalized,
        routed_status: None,
        reason: None,
        classification_basis: None,
        semantic,
        section,
    })
}

pub fn safe_country_code(raw: Option<&str>) -> Option<String> {
    let cleaned = raw?.trim();
    if cleaned.len() == 2 && cleaned.is_ascii() && cleaned.chars().all(|c| c.is_ascii_alphabetic()) {
        return Some(cleaned.to_ascii_uppercase());
    }
    let norm = normalize_form_label(cleaned);
    let code = match norm.as_str() {
        "united states" | "united states of america" | "usa" | "u s" | "u s a" => "US",
        "canada" | "can" => "CA",
        "united kingdom" | "great britain" | "england" | "uk" | "gbr" => "GB",
        "australia" | "aus" => "AU",
        "china" | "chn" => "CN",
        "japan" | "jpn" => "JP",
        "germany" | "deu" => "DE",
        "france" | "fra" => "FR",
        "mexico" | "mex" => "MX",
        "india" | "ind" => "IN",
        "singapore" | "sgp" => "SG",
        "south korea" | "korea" | "kor" => "KR",
        "taiwan" | "twn" => "TW",
        "hong kong" | "hkg" => "HK",
        "italy" | "ita" => "IT",
        "spain" | "esp" => "ES",
        "netherlands" | "nld" => "NL",
        "switzerland" | "che" => "CH",
        "brazil" | "bra" => "BR",
        "new zealand" | "nzl" => "NZ",
        "ireland" | "irl" => "IE",
        _ => return None,
    };
    Some(code.to_string())
}

pub fn safe_state_code(raw: Option<&str>) -> Option<String> {
    let cleaned = raw?.trim();
    if cleaned.len() == 2 && cleaned.is_ascii() && cleaned.chars().all(|c| c.is_ascii_alphabetic()) {
        return Some(cleaned.to_ascii_uppercase());
    }
    if cleaned.len() == 3 && cleaned.is_ascii() && cleaned.chars().all(|c| c.is_ascii_alphabetic()) {
        let upper = cleaned.to_ascii_uppercase();
        if matches!(upper.as_str(), "NSW" | "VIC" | "QLD" | "ACT" | "TAS") {
            return Some(upper);
        }
    }
    let norm = normalize_form_label(cleaned);
    let code = match norm.as_str() {
        "alabama" => "AL",
        "alaska" => "AK",
        "arizona" => "AZ",
        "arkansas" => "AR",
        "california" => "CA",
        "colorado" => "CO",
        "connecticut" => "CT",
        "delaware" => "DE",
        "district of columbia" => "DC",
        "florida" => "FL",
        "georgia" => "GA",
        "hawaii" => "HI",
        "idaho" => "ID",
        "illinois" => "IL",
        "indiana" => "IN",
        "iowa" => "IA",
        "kansas" => "KS",
        "kentucky" => "KY",
        "louisiana" => "LA",
        "maine" => "ME",
        "maryland" => "MD",
        "massachusetts" => "MA",
        "michigan" => "MI",
        "minnesota" => "MN",
        "mississippi" => "MS",
        "missouri" => "MO",
        "montana" => "MT",
        "nebraska" => "NE",
        "nevada" => "NV",
        "new hampshire" => "NH",
        "new jersey" => "NJ",
        "new mexico" => "NM",
        "new york" => "NY",
        "north carolina" => "NC",
        "north dakota" => "ND",
        "ohio" => "OH",
        "oklahoma" => "OK",
        "oregon" => "OR",
        "pennsylvania" => "PA",
        "puerto rico" => "PR",
        "rhode island" => "RI",
        "south carolina" => "SC",
        "south dakota" => "SD",
        "tennessee" => "TN",
        "texas" => "TX",
        "utah" => "UT",
        "vermont" => "VT",
        "virginia" => "VA",
        "washington" => "WA",
        "west virginia" => "WV",
        "wisconsin" => "WI",
        "wyoming" => "WY",
        "alberta" => "AB",
        "british columbia" => "BC",
        "manitoba" => "MB",
        "new brunswick" => "NB",
        "newfoundland and labrador" => "NL",
        "nova scotia" => "NS",
        "ontario" => "ON",
        "prince edward island" => "PE",
        "quebec" => "QC",
        "saskatchewan" => "SK",
        "new south wales" => "NSW",
        "victoria" => "VIC",
        "queensland" => "QLD",
        _ => return None,
    };
    Some(code.to_string())
}

pub fn masked_recipient_initials(
    first_name: Option<&str>,
    last_name: Option<&str>,
    full_name: Option<&str>,
) -> Option<String> {
    fn clean_tokens(raw: Option<&str>) -> Vec<String> {
        let Some(text) = raw else {
            return Vec::new();
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let tokens: Vec<String> = RE_NAME_SPLIT
            .split(trimmed)
            .filter(|t| !t.is_empty() && t.chars().any(char::is_alphabetic))
            .map(ToString::to_string)
            .collect();
        if tokens.iter().any(|t| t.eq_ignore_ascii_case("synthetic")) {
            return Vec::new();
        }
        tokens
    }

    let mut first_tokens = clean_tokens(first_name);
    let mut last_tokens = clean_tokens(last_name);
    if first_tokens.is_empty() && last_tokens.is_empty() {
        let full_tokens = clean_tokens(full_name);
        if full_tokens.len() >= 2 {
            first_tokens = vec![full_tokens[0].clone()];
            last_tokens = vec![full_tokens[full_tokens.len() - 1].clone()];
        } else if full_tokens.len() == 1 && full_tokens[0].chars().count() >= 2 {
            first_tokens = vec![full_tokens[0].clone()];
        }
    }

    fn initial(token: &str) -> Option<String> {
        token
            .chars()
            .find(|ch| ch.is_ascii_alphabetic())
            .map(|ch| format!("{}.", ch.to_ascii_uppercase()))
    }

    let mut parts = Vec::new();
    if let Some(first) = first_tokens.first()
        && (first.chars().count() >= 2 || !last_tokens.is_empty())
        && let Some(init) = initial(first)
    {
        parts.push(init);
    }
    if let Some(last) = last_tokens.last()
        && (last.chars().count() >= 2 || !parts.is_empty())
        && let Some(init) = initial(last)
    {
        parts.push(init);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

pub fn build_group_summary(
    group_label: Option<&str>,
    is_primary: bool,
    matches_self_profile: bool,
    confirmed_meaning: Option<&Map<String, Value>>,
    recipient_initials: Option<&str>,
    state: Option<&str>,
    country: Option<&str>,
) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if is_primary {
        parts.push("Primary".into());
    } else if matches_self_profile {
        parts.push("Self match".into());
    }
    let mut label = group_label.unwrap_or("").trim().to_string();
    if label.is_empty()
        && let Some(cm) = confirmed_meaning
    {
        let title = cm
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let role = cm.get("role").and_then(Value::as_str).unwrap_or("").trim();
        if !title.is_empty() {
            label = title.to_string();
        } else if !role.is_empty() && role != "unknown" {
            let mut chars = role.chars();
            if let Some(first) = chars.next() {
                label = format!("{}{}", first.to_uppercase(), chars.as_str().to_lowercase());
            }
        }
    }
    if !label.is_empty() {
        parts.push(label);
    }
    if let Some(init) = recipient_initials
        && !init.is_empty()
    {
        parts.push(init.to_string());
    }
    let region: Vec<&str> = [state, country]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect();
    if !region.is_empty() {
        parts.push(region.join(", "));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}
