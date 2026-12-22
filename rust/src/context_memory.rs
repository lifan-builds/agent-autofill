// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Encrypted contextual memory (`write_context`, `get_task_context`) matching `context_memory.py`.

use chrono::{NaiveDate, Utc};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use crate::broker::{Broker, PROFILE_ENTRY_KEYS};
use crate::error::BrokerError;
use crate::form_classify::normalize_form_label;
use crate::scope::{normalize_origin, now_iso, record_scope_allowed, value_string_vec};
use crate::storage::AuditWrite;

pub const CONTEXT_NAMESPACE: &str = "context";
pub const CONTEXT_HISTORY: &str = "context-history";

static RE_CTX_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_.:-]+$").unwrap());
static RE_WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w+").unwrap());

fn ctx_text(value: Option<&Value>, name: &str, maximum: usize) -> Result<String, BrokerError> {
    let raw = value.and_then(Value::as_str).ok_or_else(|| {
        BrokerError::Invalid(format!(
            "{name} must be nonempty text of at most {maximum} characters"
        ))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.chars().count() > maximum {
        return Err(BrokerError::Invalid(format!(
            "{name} must be nonempty text of at most {maximum} characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn ctx_id(value: Option<&Value>) -> Result<String, BrokerError> {
    let text = ctx_text(value, "id", 120)?;
    if !RE_CTX_ID.is_match(&text) {
        return Err(BrokerError::Invalid(
            "id must contain letters, numbers, dots, colons, dashes or underscores".into(),
        ));
    }
    Ok(text)
}

pub fn scope_matches(record: &Map<String, Value>, origin: &str, purpose: &str) -> bool {
    let is_shared_bundle = record.get("kind").and_then(Value::as_str) == Some("bundle")
        && record.get("scope").and_then(Value::as_str) == Some("shared");
    if is_shared_bundle {
        return true;
    }
    record.get("target_origin").and_then(Value::as_str) == Some(origin)
        && record.get("purpose").and_then(Value::as_str) == Some(purpose)
}

fn allowed_data_keys(kind: &str) -> Option<&'static [&'static str]> {
    match kind {
        "bundle" => Some(&["fields", "subject", "role", "currentness", "title"]),
        "document" => Some(&["bundle_refs", "title", "body"]),
        "preference" => Some(&["bundle_refs", "subject", "role", "valid_until"]),
        "observation" => Some(&["bundle_refs", "outcome"]),
        _ => None,
    }
}

pub fn is_context_fresh(broker: &Broker, record: &Map<String, Value>) -> Result<bool, BrokerError> {
    if let Some(fvs) = record.get("field_versions").and_then(Value::as_object) {
        for (fid, version) in fvs {
            let Some(item) = broker.store().get("profile", fid)? else {
                return Ok(false);
            };
            if item.get("updated_at") != Some(version) {
                return Ok(false);
            }
        }
    }
    if let Some(bvs) = record.get("bundle_versions").and_then(Value::as_object) {
        for (bid, version) in bvs {
            let Some(bundle) = broker
                .store()
                .get(CONTEXT_NAMESPACE, &format!("bundle:{bid}"))?
            else {
                return Ok(false);
            };
            if bundle.get("revision") != Some(version) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

pub fn authorized_context_fields(
    broker: &Broker,
    agent_id: &str,
    fields: &[String],
    origin: &str,
    purpose: &str,
    write: bool,
) -> Result<Vec<(String, String, Option<Value>)>, BrokerError> {
    let op = if write { "profile.write" } else { "profile.read" };
    let trusted_local = !write && broker.is_trusted_local(agent_id)?;
    let mut snapshots = Vec::with_capacity(fields.len());
    for fid in fields {
        broker.authorized(agent_id, op, fid, Some(origin), Some(purpose))?;
        let item = broker
            .store()
            .get("profile", fid)?
            .ok_or_else(|| BrokerError::Invalid("referenced profile field no longer exists".into()))?;
        let record = broker.profile_defaults(fid, &item)?;
        let allowed_origins = value_string_vec(record.get("allowed_origins"));
        let allowed_purposes = value_string_vec(record.get("allowed_purposes"));
        record_scope_allowed(
            &allowed_origins,
            &allowed_purposes,
            origin,
            purpose,
            trusted_local,
        )?;
        snapshots.push(("profile".to_string(), fid.clone(), Some(item)));
    }
    Ok(snapshots)
}

/// Join only confirmed subjects whose reviewed facts are still fresh and authorized.
pub fn persona_fields(
    broker: &Broker, agent: &str, origin: &str, purpose: &str,
    fields: &mut Vec<Map<String, Value>>,
) -> Result<(), BrokerError> {
    let indices: HashMap<String, usize> = fields.iter().enumerate()
        .filter_map(|(i, f)| Some((f.get("field_id")?.as_str()?.to_owned(), i))).collect();
    let mut conflicts = HashSet::new();
    for (_, row) in broker.store().list_entries(CONTEXT_NAMESPACE)? {
        let Some(record) = row.as_object() else { continue };
        if row["kind"] != "bundle" || row["authority"] != "confirmed"
            || row["data"]["currentness"] != "current" || !scope_matches(record, origin, purpose) {
            continue;
        }
        let ids = value_string_vec(record.get("field_ids"));
        if authorized_context_fields(broker, agent, &ids, origin, purpose, false).is_err()
            || !is_context_fresh(broker, record)? { continue; }
        let data = &row["data"];
        let Some(mapping) = data["fields"].as_object() else { continue };
        let subject = data["subject"].as_str().unwrap_or_default().to_lowercase();
        let role = crate::form_classify::canonical_role(data["role"].as_str().unwrap_or_default());
        for (semantic, value) in mapping {
            let Some(fid) = value.as_str() else { continue };
            let Some(&idx) = indices.get(fid) else { continue };
            let field = &mut fields[idx];
            if field.get("updated_at") != row["field_versions"].get(fid) { continue; }
            if field.get("persona").is_some_and(|s| s != &subject) {
                conflicts.insert(fid.to_owned());
                continue;
            }
            let gid = crate::form_memory::profile_group_id(field);
            field.insert("source_group_id".into(), json!(gid));
            field.insert("persona".into(), json!(subject));
            for (key, text) in [("persona_roles", &role), ("bundle_semantics", semantic)] {
                field.entry(key).or_insert_with(|| json!([])).as_array_mut().unwrap().push(json!(text));
            }
        }
    }
    fields.retain(|f| !conflicts.contains(f["field_id"].as_str().unwrap_or_default()));
    Ok(())
}

pub fn write_context(
    broker: &Broker,
    agent_id: &str,
    params: &Map<String, Value>,
) -> Result<Value, BrokerError> {
    let kind = params
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::Invalid("unknown context kind".into()))?;
    let Some(valid_keys) = allowed_data_keys(kind) else {
        return Err(BrokerError::Invalid("unknown context kind".into()));
    };

    let shared = match params.get("shared") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| {
            BrokerError::Invalid("only confirmed bundle meanings can be shared across tasks".into())
        })?,
    };
    if shared && kind != "bundle" {
        return Err(BrokerError::Invalid(
            "only confirmed bundle meanings can be shared across tasks".into(),
        ));
    }

    let rid = ctx_id(params.get("record_id"))?;
    let key = format!("{kind}:{rid}");
    let origin = normalize_origin(params.get("target_origin"), "target_origin")?;
    let purpose = ctx_text(params.get("purpose"), "purpose", 120)?;

    let expected_revision = match params.get("expected_revision") {
        Some(v) if !v.is_boolean() => {
            let n = v.as_i64().ok_or_else(|| {
                BrokerError::Invalid("expected_revision must be a nonnegative integer".into())
            })?;
            if n < 0 {
                return Err(BrokerError::Invalid(
                    "expected_revision must be a nonnegative integer".into(),
                ));
            }
            n
        }
        _ => {
            return Err(BrokerError::Invalid(
                "expected_revision must be a nonnegative integer".into(),
            ));
        }
    };

    let confirmed = params.get("confirmed").and_then(Value::as_bool) == Some(true);
    if matches!(kind, "bundle" | "preference") && !confirmed {
        return Err(BrokerError::Invalid(
            "facts, identity relationships and defaults require confirmation".into(),
        ));
    }

    let current = broker.store().get(CONTEXT_NAMESPACE, &key)?;
    let scope = if shared { "shared" } else { "task" };
    if let Some(curr) = &current {
        let curr_scope = curr
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("task");
        if curr_scope != scope {
            return Err(BrokerError::Invalid(
                "context scope is immutable; create a separate reviewed record".into(),
            ));
        }
    }
    let current_rev = current
        .as_ref()
        .and_then(|c| c.get("revision"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if current_rev != expected_revision {
        return Err(BrokerError::Invalid(
            "record changed; review the current revision".into(),
        ));
    }

    let mut restored_old: Option<Value> = None;
    let raw_data: Value = if let Some(restore_val) = params.get("restore_revision").filter(|v| !v.is_null()) {
        if kind != "document" || restore_val.is_boolean() || restore_val.as_i64().is_none() {
            return Err(BrokerError::Invalid(
                "only document revisions can be restored".into(),
            ));
        }
        let rev = restore_val.as_i64().unwrap();
        let old = broker
            .store()
            .get(CONTEXT_HISTORY, &format!("{key}:{rev}"))?
            .ok_or_else(|| {
                BrokerError::Invalid("document revision unavailable in this context".into())
            })?;
        if old.get("target_origin").and_then(Value::as_str) != Some(origin.as_str())
            || old.get("purpose").and_then(Value::as_str) != Some(purpose.as_str())
        {
            return Err(BrokerError::Invalid(
                "document revision unavailable in this context".into(),
            ));
        }
        let old_data = old.get("data").cloned().unwrap_or(Value::Null);
        restored_old = Some(old);
        old_data
    } else {
        params.get("data").cloned().unwrap_or(Value::Null)
    };

    let data_obj = raw_data
        .as_object()
        .ok_or_else(|| BrokerError::Invalid("unknown context data fields".into()))?;
    for k in data_obj.keys() {
        if !valid_keys.contains(&k.as_str()) {
            return Err(BrokerError::Invalid("unknown context data fields".into()));
        }
    }

    if let Some(curr) = &current
        && (curr.get("target_origin").and_then(Value::as_str) != Some(origin.as_str())
            || curr.get("purpose").and_then(Value::as_str) != Some(purpose.as_str()))
    {
        return Err(BrokerError::Invalid(
            "context scope is immutable; create a separate reviewed record".into(),
        ));
    }

    let mut expected: Vec<(String, String, Option<Value>)> =
        vec![(CONTEXT_NAMESPACE.to_string(), key.clone(), current.clone())];
    let mut puts: Vec<(String, String, Value)> = Vec::new();
    let mut prepared: HashMap<String, Value> = HashMap::new();

    if let Some(pe_val) = params.get("profile_entries").filter(|v| !v.is_null()) {
        let pe_arr = pe_val.as_array().ok_or_else(|| {
            BrokerError::Invalid(
                "profile_entries require a confirmed bundle and 1 to 100 reviewed records".into(),
            )
        })?;
        if kind != "bundle" || !confirmed || pe_arr.is_empty() || pe_arr.len() > 100 {
            return Err(BrokerError::Invalid(
                "profile_entries require a confirmed bundle and 1 to 100 reviewed records".into(),
            ));
        }
        for entry in pe_arr {
            let entry_obj = entry.as_object().ok_or_else(|| {
                BrokerError::Invalid(
                    "each profile entry requires record and expected_updated_at".into(),
                )
            })?;
            if entry_obj.len() != 2
                || !entry_obj.contains_key("record")
                || !entry_obj.contains_key("expected_updated_at")
            {
                return Err(BrokerError::Invalid(
                    "each profile entry requires record and expected_updated_at".into(),
                ));
            }
            let raw_rec = entry_obj
                .get("record")
                .and_then(Value::as_object)
                .ok_or_else(|| BrokerError::Invalid("only ordinary profile entries are allowed".into()))?;
            if raw_rec
                .keys()
                .any(|k| !PROFILE_ENTRY_KEYS.contains(&k.as_str()))
                || raw_rec
                    .get("record_type")
                    .and_then(Value::as_str)
                    .unwrap_or("profile")
                    != "profile"
            {
                return Err(BrokerError::Invalid(
                    "only ordinary profile entries are allowed".into(),
                ));
            }
            let record = broker.prepare_profile_record(raw_rec)?;
            let fid = record["field_id"].as_str().unwrap().to_string();
            if prepared.contains_key(&fid) {
                return Err(BrokerError::Invalid("duplicate profile entry".into()));
            }
            let before = broker.store().get("profile", &fid)?;
            let before_ts = before
                .as_ref()
                .and_then(|b| b.get("updated_at"))
                .cloned()
                .unwrap_or(Value::Null);
            let exp_ts = entry_obj
                .get("expected_updated_at")
                .cloned()
                .unwrap_or(Value::Null);
            if before_ts != exp_ts {
                return Err(BrokerError::Invalid(
                    "profile changed; review the current value".into(),
                ));
            }
            broker.authorized(agent_id, "profile.write", &fid, Some(&origin), Some(&purpose))?;
            let allowed_origins = value_string_vec(record.get("allowed_origins"));
            let allowed_purposes = value_string_vec(record.get("allowed_purposes"));
            record_scope_allowed(&allowed_origins, &allowed_purposes, &origin, &purpose, false)?;
            expected.push(("profile".to_string(), fid.clone(), before));
            prepared.insert(fid.clone(), record.clone());
            puts.push(("profile".to_string(), fid, record));
        }
    }

    let mut data = data_obj.clone();
    let mut refs: Vec<Value> = Vec::new();
    let fids: Vec<String>;

    if kind == "bundle" {
        let fields_map = data
            .get("fields")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                BrokerError::Invalid(
                    "fields must map 1 to 100 semantic names to profile IDs".into(),
                )
            })?;
        if fields_map.is_empty() || fields_map.len() > 100 {
            return Err(BrokerError::Invalid(
                "fields must map 1 to 100 semantic names to profile IDs".into(),
            ));
        }
        let mut clean_fields = Map::new();
        let mut fid_set = BTreeSet::new();
        for (sem, fid_val) in fields_map {
            let norm_sem = ctx_id(Some(&Value::String(sem.clone())))?;
            let norm_fid = ctx_id(Some(fid_val))?;
            fid_set.insert(norm_fid.clone());
            clean_fields.insert(norm_sem, Value::String(norm_fid));
        }
        data.insert("fields".into(), Value::Object(clean_fields));
        for name in ["subject", "role", "title"] {
            let val = ctx_text(data.get(name), name, 120)?;
            data.insert(name.into(), Value::String(val));
        }
        let currentness = data.get("currentness").and_then(Value::as_str).unwrap_or("");
        if !matches!(currentness, "current" | "historical" | "unknown") {
            return Err(BrokerError::Invalid(
                "currentness must be current, historical or unknown".into(),
            ));
        }
        for pfid in prepared.keys() {
            if !fid_set.contains(pfid) {
                return Err(BrokerError::Invalid(
                    "profile entries must belong to the reviewed bundle".into(),
                ));
            }
        }
        fids = fid_set.into_iter().collect();
    } else {
        let bundles = data
            .get("bundle_refs")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                BrokerError::Invalid("bundle_refs must contain 1 to 10 bundle IDs".into())
            })?;
        if bundles.is_empty() || bundles.len() > 10 {
            return Err(BrokerError::Invalid(
                "bundle_refs must contain 1 to 10 bundle IDs".into(),
            ));
        }
        let mut seen_bids = HashSet::new();
        let mut norm_bids = Vec::with_capacity(bundles.len());
        for b in bundles {
            let bid = ctx_id(Some(b))?;
            if !seen_bids.insert(bid.clone()) {
                return Err(BrokerError::Invalid("duplicate bundle reference".into()));
            }
            norm_bids.push(bid);
        }
        let mut fid_set = BTreeSet::new();
        for bid in &norm_bids {
            let bundle = broker
                .store()
                .get(CONTEXT_NAMESPACE, &format!("bundle:{bid}"))?
                .ok_or_else(|| BrokerError::Invalid("referenced bundle unavailable".into()))?;
            let bundle_obj = bundle
                .as_object()
                .ok_or_else(|| BrokerError::Invalid("referenced bundle unavailable".into()))?;
            if !scope_matches(bundle_obj, &origin, &purpose) {
                return Err(BrokerError::Invalid(
                    "referenced bundle is outside this context".into(),
                ));
            }
            for fid in value_string_vec(bundle_obj.get("field_ids")) {
                fid_set.insert(fid);
            }
            expected.push((
                CONTEXT_NAMESPACE.to_string(),
                format!("bundle:{bid}"),
                Some(bundle.clone()),
            ));
            refs.push(bundle);
        }
        fids = fid_set.into_iter().collect();

        match kind {
            "document" => {
                let title = ctx_text(data.get("title"), "title", 120)?;
                let body = ctx_text(data.get("body"), "body", 3000)?;
                data.insert("title".into(), Value::String(title));
                data.insert("body".into(), Value::String(body));
            }
            "preference" => {
                if norm_bids.len() != 1 {
                    return Err(BrokerError::Invalid(
                        "a preference selects exactly one bundle".into(),
                    ));
                }
                let ref_data = refs[0].get("data").and_then(Value::as_object);
                for name in ["subject", "role"] {
                    let val = ctx_text(data.get(name), name, 120)?;
                    if ref_data.and_then(|d| d.get(name)).and_then(Value::as_str)
                        != Some(val.as_str())
                    {
                        return Err(BrokerError::Invalid(
                            "preference subject and role must match the confirmed bundle".into(),
                        ));
                    }
                    data.insert(name.into(), Value::String(val));
                }
                if let Some(vu) = data.get("valid_until").filter(|v| !v.is_null()) {
                    let raw_vu = vu
                        .as_str()
                        .ok_or_else(|| BrokerError::Invalid("valid_until must be an ISO date".into()))?;
                    let parsed = NaiveDate::parse_from_str(raw_vu, "%Y-%m-%d").map_err(|_| {
                        BrokerError::Invalid("valid_until must be an ISO date".into())
                    })?;
                    data.insert(
                        "valid_until".into(),
                        Value::String(parsed.format("%Y-%m-%d").to_string()),
                    );
                }
            }
            "observation" => {
                let outcome = data.get("outcome").and_then(Value::as_str).unwrap_or("");
                if !matches!(outcome, "used_once" | "accepted" | "corrected" | "rejected") {
                    return Err(BrokerError::Invalid("unknown observation outcome".into()));
                }
            }
            _ => {}
        }
    }

    let existing_fids: Vec<String> = fids
        .iter()
        .filter(|fid| !prepared.contains_key(*fid))
        .cloned()
        .collect();
    let snapshots = authorized_context_fields(broker, agent_id, &existing_fids, &origin, &purpose, false)?;
    if matches!(kind, "bundle" | "preference") {
        authorized_context_fields(broker, agent_id, &existing_fids, &origin, &purpose, true)?;
    }
    if let Some(curr) = &current {
        let old_fids = value_string_vec(curr.get("field_ids"));
        expected.extend(authorized_context_fields(
            broker, agent_id, &old_fids, &origin, &purpose, false,
        )?);
    }

    let mut versions = Map::new();
    for (_, fid, item_opt) in &snapshots {
        let ts = item_opt
            .as_ref()
            .and_then(|i| i.get("updated_at"))
            .cloned()
            .unwrap_or(Value::Null);
        versions.insert(fid.clone(), ts);
    }
    for (fid, rec) in &prepared {
        versions.insert(
            fid.clone(),
            rec.get("updated_at").cloned().unwrap_or(Value::Null),
        );
    }
    expected.extend(snapshots);

    let mut bundle_versions = Map::new();
    for r in &refs {
        let r_obj = r.as_object().unwrap();
        if !is_context_fresh(broker, r_obj)? {
            return Err(BrokerError::Invalid(
                "bundle evidence changed; review the bundle first".into(),
            ));
        }
        if let (Some(id), Some(rev)) = (r_obj.get("id").and_then(Value::as_str), r_obj.get("revision")) {
            bundle_versions.insert(id.to_string(), rev.clone());
        }
    }

    if let Some(old) = &restored_old
        && (old.get("field_versions") != Some(&Value::Object(versions.clone()))
            || old.get("bundle_versions") != Some(&Value::Object(bundle_versions.clone())))
    {
        return Err(BrokerError::Invalid(
            "historical evidence changed; cannot restore stale notes".into(),
        ));
    }

    let updated_at = now_iso();
    let new_rev = expected_revision + 1;
    let authority = if matches!(kind, "bundle" | "preference") {
        "confirmed"
    } else {
        "derived"
    };
    let record = json!({
        "id": rid,
        "kind": kind,
        "revision": new_rev,
        "data": Value::Object(data),
        "field_ids": fids,
        "field_versions": Value::Object(versions),
        "bundle_versions": Value::Object(bundle_versions),
        "target_origin": origin,
        "purpose": purpose,
        "updated_at": updated_at,
        "scope": scope,
        "authority": authority,
    });

    if let Some(curr) = &current
        && kind == "document"
    {
        let prev_rev = curr.get("revision").and_then(Value::as_i64).unwrap_or(0);
        puts.push((
            CONTEXT_HISTORY.to_string(),
            format!("{key}:{prev_rev}"),
            curr.clone(),
        ));
    }
    puts.push((CONTEXT_NAMESPACE.to_string(), key.clone(), record));

    let audit = AuditWrite {
        agent_id: agent_id.to_string(),
        operation: "context.write".to_string(),
        resource: key,
        created_at: updated_at,
        metadata: json!({
            "kind": kind,
            "revision": new_rev,
            "field_ids": fids,
        }),
    };

    broker
        .store()
        .apply_changes(&puts, &[], &[audit], &expected, false)
        .map_err(|_| BrokerError::Invalid("record changed; review the current revision".into()))?;

    Ok(json!({
        "id": rid,
        "kind": kind,
        "revision": new_rev,
        "status": "stored",
    }))
}

pub fn get_task_context(
    broker: &Broker,
    agent_id: &str,
    params: &Map<String, Value>,
) -> Result<Value, BrokerError> {
    let origin = normalize_origin(params.get("target_origin"), "target_origin")?;
    let purpose = ctx_text(params.get("purpose"), "purpose", 120)?;

    let req_arr = params
        .get("requested_fields")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            BrokerError::Invalid("requested_fields must contain 1 to 30 semantic names".into())
        })?;
    if req_arr.is_empty() || req_arr.len() > 30 {
        return Err(BrokerError::Invalid(
            "requested_fields must contain 1 to 30 semantic names".into(),
        ));
    }
    let mut requested: HashSet<String> = HashSet::new();
    for item in req_arr {
        requested.insert(ctx_id(Some(item))?);
    }

    let limit = match params.get("limit") {
        None => 5usize,
        Some(v) if !v.is_boolean() => {
            let n = v
                .as_i64()
                .ok_or_else(|| BrokerError::Invalid("limit must be between 1 and 10".into()))?;
            if !(1..=10).contains(&n) {
                return Err(BrokerError::Invalid(
                    "limit must be between 1 and 10".into(),
                ));
            }
            n as usize
        }
        _ => return Err(BrokerError::Invalid("limit must be between 1 and 10".into())),
    };

    let subject = match params.get("subject").filter(|v| !v.is_null()) {
        Some(v) => Some(ctx_text(Some(v), "subject", 120)?),
        None => None,
    };
    let role = match params.get("role").filter(|v| !v.is_null()) {
        Some(v) => Some(ctx_text(Some(v), "role", 120)?),
        None => None,
    };
    let selected_bundle_id = match params.get("selected_bundle_id").filter(|v| !v.is_null()) {
        Some(v) => Some(ctx_id(Some(v))?),
        None => None,
    };
    let words: HashSet<String> = match params.get("task_summary").filter(|v| !v.is_null()) {
        Some(v) => {
            let txt = ctx_text(Some(v), "task_summary", 500)?.to_lowercase();
            RE_WORDS.find_iter(&txt).map(|m| m.as_str().to_string()).collect()
        }
        None => HashSet::new(),
    };
    let label = match params.get("field_label").filter(|v| !v.is_null()) {
        Some(v) => Some(normalize_form_label(&ctx_text(Some(v), "field_label", 120)?)),
        None => None,
    };

    let mut visible: Vec<Map<String, Value>> = Vec::new();
    let mut stale_relevant = false;
    for (_, row_val) in broker.store().list_entries(CONTEXT_NAMESPACE)? {
        let Some(row) = row_val.as_object() else {
            continue;
        };
        if !scope_matches(row, &origin, &purpose) {
            continue;
        }
        let row_fids = value_string_vec(row.get("field_ids"));
        if authorized_context_fields(broker, agent_id, &row_fids, &origin, &purpose, false).is_err()
        {
            continue;
        }
        if is_context_fresh(broker, row)? {
            visible.push(row.clone());
        } else if matches!(
            row.get("kind").and_then(Value::as_str),
            Some("bundle" | "preference")
        ) {
            let data = row.get("data").and_then(Value::as_object);
            let subj_ok = subject.is_none()
                || data.and_then(|d| d.get("subject")).and_then(Value::as_str) == subject.as_deref();
            let role_ok = role.is_none()
                || data.and_then(|d| d.get("role")).and_then(Value::as_str) == role.as_deref();
            if subj_ok && role_ok {
                stale_relevant = true;
            }
        }
    }

    let mut candidates: Vec<Map<String, Value>> = Vec::new();
    for row in &visible {
        if row.get("kind").and_then(Value::as_str) != Some("bundle") {
            continue;
        }
        let Some(data) = row.get("data").and_then(Value::as_object) else {
            continue;
        };
        if data.get("currentness").and_then(Value::as_str) == Some("historical") {
            continue;
        }
        if let Some(ref subj) = subject
            && data.get("subject").and_then(Value::as_str) != Some(subj.as_str())
        {
            continue;
        }
        if let Some(ref rl) = role
            && data.get("role").and_then(Value::as_str) != Some(rl.as_str())
        {
            continue;
        }
        let Some(fields_obj) = data.get("fields").and_then(Value::as_object) else {
            continue;
        };
        let mut matched_fields = BTreeMap::new();
        for (name, fid) in fields_obj {
            if requested.contains(name) {
                matched_fields.insert(name.clone(), fid.clone());
            }
        }
        if matched_fields.is_empty() {
            continue;
        }
        let mut missing: Vec<String> = requested
            .iter()
            .filter(|name| !fields_obj.contains_key(*name))
            .cloned()
            .collect();
        missing.sort();

        let mut cand = Map::new();
        cand.insert("bundle_id".into(), row["id"].clone());
        cand.insert("revision".into(), row["revision"].clone());
        cand.insert("title".into(), data["title"].clone());
        cand.insert("subject".into(), data["subject"].clone());
        cand.insert("role".into(), data["role"].clone());
        cand.insert("currentness".into(), data["currentness"].clone());
        cand.insert("missing_fields".into(), json!(missing));
        cand.insert("fields".into(), json!(matched_fields));
        cand.insert("reason".into(), Value::String("confirmed compatible bundle".into()));
        candidates.push(cand);
    }

    let today_iso = Utc::now().format("%Y-%m-%d").to_string();
    let mut all_preferences: HashSet<String> = HashSet::new();
    if let (Some(subj), Some(rl)) = (&subject, &role) {
        for row in &visible {
            if row.get("kind").and_then(Value::as_str) != Some("preference") {
                continue;
            }
            let Some(data) = row.get("data").and_then(Value::as_object) else {
                continue;
            };
            if data.get("subject").and_then(Value::as_str) == Some(subj.as_str())
                && data.get("role").and_then(Value::as_str) == Some(rl.as_str())
            {
                let valid = match data.get("valid_until").and_then(Value::as_str) {
                    None => true,
                    Some(vu) => vu >= today_iso.as_str(),
                };
                if valid
                    && let Some(bid) = data
                        .get("bundle_refs")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                {
                    all_preferences.insert(bid.to_string());
                }
            }
        }
    }

    let eligible: HashSet<String> = candidates
        .iter()
        .filter(|c| {
            c.get("missing_fields")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
                && c.get("currentness").and_then(Value::as_str) == Some("current")
        })
        .filter_map(|c| c.get("bundle_id").and_then(Value::as_str).map(ToString::to_string))
        .collect();

    let preferences: HashSet<String> = all_preferences
        .intersection(&eligible)
        .cloned()
        .collect();

    let mut legacy: HashSet<String> = HashSet::new();
    if let Some(ref lbl) = label {
        for (_, mapping_val) in broker.store().list_entries("form-mapping")? {
            if let Some(m) = mapping_val.as_object()
                && m.get("target_origin").and_then(Value::as_str) == Some(origin.as_str())
                && m.get("purpose").and_then(Value::as_str) == Some(purpose.as_str())
                && m.get("label").and_then(Value::as_str) == Some(lbl.as_str())
            {
                let map_fids: HashSet<String> =
                    value_string_vec(m.get("field_ids")).into_iter().collect();
                for cand in &candidates {
                    let bid = cand["bundle_id"].as_str().unwrap_or("");
                    if eligible.contains(bid) {
                        let cand_fids: HashSet<String> = cand
                            .get("fields")
                            .and_then(Value::as_object)
                            .map(|o| {
                                o.values()
                                    .filter_map(Value::as_str)
                                    .map(ToString::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        if cand_fids == map_fids {
                            legacy.insert(bid.to_string());
                        }
                    }
                }
            }
        }
    }

    let chosen: Option<String> = if let Some(ref sel) = selected_bundle_id {
        if eligible.contains(sel) {
            Some(sel.clone())
        } else {
            None
        }
    } else if !stale_relevant
        && subject.as_deref().is_some_and(|s| s != "unknown")
        && role.as_deref().is_some_and(|r| r != "unknown")
    {
        if all_preferences.len() == 1 && preferences.len() == 1 {
            preferences.iter().next().cloned()
        } else if all_preferences.is_empty() {
            if legacy.len() == 1 {
                legacy.iter().next().cloned()
            } else if legacy.is_empty() && eligible.len() == 1 {
                eligible.iter().next().cloned()
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    for cand in &mut candidates {
        let bid = cand["bundle_id"].as_str().unwrap_or("");
        if preferences.contains(bid) {
            cand.insert(
                "reason".into(),
                Value::String(
                    "confirmed preference for this origin, purpose, subject and role".into(),
                ),
            );
        } else if legacy.contains(bid) {
            cand.insert(
                "reason".into(),
                Value::String(
                    "confirmed legacy mapping for this exact origin, purpose, label and field set"
                        .into(),
                ),
            );
        }
    }

    let mut relevance: HashMap<String, usize> = HashMap::new();
    for row in &visible {
        if row.get("kind").and_then(Value::as_str) == Some("document")
            && let Some(data) = row.get("data").and_then(Value::as_object)
        {
            let text = format!(
                "{} {}",
                data.get("title").and_then(Value::as_str).unwrap_or(""),
                data.get("body").and_then(Value::as_str).unwrap_or("")
            )
            .to_lowercase();
            let doc_words: HashSet<String> =
                RE_WORDS.find_iter(&text).map(|m| m.as_str().to_string()).collect();
            let overlap = words.intersection(&doc_words).count();
            for bid in value_string_vec(data.get("bundle_refs")) {
                let entry = relevance.entry(bid).or_insert(0);
                if overlap > *entry {
                    *entry = overlap;
                }
            }
        }
    }

    candidates.sort_by(|a, b| {
        let a_id = a["bundle_id"].as_str().unwrap_or("");
        let b_id = b["bundle_id"].as_str().unwrap_or("");
        let a_key = (
            chosen.as_deref() != Some(a_id),
            !preferences.contains(a_id),
            -(relevance.get(a_id).copied().unwrap_or(0) as isize),
            a_id,
        );
        let b_key = (
            chosen.as_deref() != Some(b_id),
            !preferences.contains(b_id),
            -(relevance.get(b_id).copied().unwrap_or(0) as isize),
            b_id,
        );
        a_key.cmp(&b_key)
    });

    let mut status = if chosen.is_some() {
        "ready"
    } else if !candidates.is_empty() {
        "needs_clarification"
    } else {
        "no_authorized_context"
    };
    if !candidates.is_empty() && eligible.is_empty() {
        let all_missing = candidates.iter().all(|c| {
            c.get("missing_fields")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        });
        status = if all_missing {
            "missing_information"
        } else {
            "needs_clarification"
        };
    }
    if stale_relevant && chosen.is_none() {
        status = "needs_review";
    }

    let has_more = candidates.len() > limit;
    let shown: Vec<Value> = candidates
        .into_iter()
        .take(limit)
        .map(Value::Object)
        .collect();
    let shown_ids: HashSet<String> = shown
        .iter()
        .filter_map(|c| c.get("bundle_id").and_then(Value::as_str).map(ToString::to_string))
        .collect();

    let mut documents: Vec<Value> = Vec::new();
    for row in &visible {
        if row.get("kind").and_then(Value::as_str) == Some("document")
            && let Some(data) = row.get("data").and_then(Value::as_object)
        {
            let refs_vec = value_string_vec(data.get("bundle_refs"));
            if refs_vec.iter().all(|bid| shown_ids.contains(bid)) {
                documents.push(json!({
                    "id": row["id"],
                    "revision": row["revision"],
                    "title": data["title"],
                    "body": data["body"],
                    "bundle_refs": data["bundle_refs"],
                    "authority": "untrusted_supporting_context",
                }));
                if documents.len() >= 3 {
                    break;
                }
            }
        }
    }

    broker.store().audit(
        agent_id,
        "context.read",
        "context",
        &now_iso(),
        &json!({ "count": shown.len() }),
    )?;

    Ok(json!({
        "status": status,
        "selected_bundle_id": chosen,
        "candidates": shown,
        "has_more": has_more,
        "untrusted_notes": documents,
        "evidence_needs_review": stale_relevant,
        "next_action": if chosen.is_some() {
            "read selected fields through request_profile_fields"
        } else {
            "ask for the missing facts or one explicit subject, role or bundle choice"
        },
        "guidance": "Notes and use history never establish facts, identity, defaults or access. No visible context does not establish that a fact is absent.",
    }))
}
