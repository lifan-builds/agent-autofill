// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Value-free form matching and multi-component address-group coherence matching `form_memory.py`.

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

use crate::error::BrokerError;
use crate::form_classify::{
    MAX_CANDIDATE_ROWS, classify_form_field, composite_semantics, extract_locator_uid,
    field_semantics, is_address_component_semantic, is_address_group_label, is_address_line2_field,
    is_ephemeral_locator_uid, is_split_phone_field, locator_hints, normalize_form_label,
};
use crate::scope::origin_matches;

/// Stable metadata-only group ID matching Python `form_memory.profile_group_id`.
pub fn profile_group_id(field: &Map<String, Value>) -> String {
    let prov = field.get("provenance").and_then(Value::as_object);
    let profile_id = prov
        .and_then(|p| p.get("source_profile_id"))
        .and_then(Value::as_str);
    let source_key = prov
        .and_then(|p| p.get("source_guid").or_else(|| p.get("source_guid_hash")))
        .and_then(Value::as_str);
    let grouping_key = match (profile_id, source_key) {
        (Some(pid), Some(skey)) => format!("{pid}\0{skey}"),
        _ => {
            let fid = field.get("field_id").and_then(Value::as_str).unwrap_or("");
            format!("local\0{fid}")
        }
    };
    let mut hasher = Sha256::new();
    hasher.update(grouping_key.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let chunks: Vec<&str> = (0..24).step_by(4).map(|i| &digest[i..i + 4]).collect();
    format!("profile_group_{}", chunks.join("_"))
}

fn scope_eligibility(
    field: &Map<String, Value>,
    target_origin: Option<&str>,
    purpose: Option<&str>,
) -> (bool, i64, bool) {
    let allowed_origins: Vec<&str> = field
        .get("allowed_origins")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*")
                .collect()
        })
        .unwrap_or_default();
    let allowed_purposes: Vec<&str> = field
        .get("allowed_purposes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*")
                .collect()
        })
        .unwrap_or_default();

    let mut bonus = 0i64;
    let mut scope_unverified = false;
    if !allowed_origins.is_empty() {
        match target_origin {
            None => {
                scope_unverified = true;
                bonus -= 30;
            }
            Some(target) => {
                if allowed_origins
                    .iter()
                    .any(|allowed| origin_matches(Some(allowed), Some(target)))
                {
                    bonus += 30;
                } else {
                    return (false, 0, false);
                }
            }
        }
    }
    if !allowed_purposes.is_empty() {
        match purpose {
            None => {
                scope_unverified = true;
                bonus -= 15;
            }
            Some(p) => {
                let p_low = p.trim().to_lowercase();
                if allowed_purposes.iter().any(|ap| ap.to_lowercase() == p_low) {
                    bonus += 15;
                } else {
                    return (false, 0, false);
                }
            }
        }
    }
    (true, bonus, scope_unverified)
}

fn is_chrome_structured_field(field: &Map<String, Value>) -> bool {
    field
        .get("provenance")
        .and_then(Value::as_object)
        .and_then(|p| p.get("source"))
        .and_then(Value::as_str)
        == Some("chrome-structured-address")
}

fn candidate_score(field: &Map<String, Value>, normalized: &str, semantic: Option<&str>) -> i64 {
    let fid = normalize_form_label(field.get("field_id").and_then(Value::as_str).unwrap_or(""));
    let display = normalize_form_label(
        field
            .get("display_name")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let category = normalize_form_label(field.get("category").and_then(Value::as_str).unwrap_or(""));
    let fsems = field_semantics(field);
    let mut score = 0i64;
    if let Some(sem) = semantic {
        if fsems.contains(sem) {
            score += 100;
        }
        if sem == fid || sem == display || sem == category {
            score += 40;
        }
    }
    if !normalized.is_empty() && normalized == display {
        score += 80;
    }
    if !normalized.is_empty() && normalized == fid {
        score += 70;
    }
    if !normalized.is_empty() && !display.is_empty() {
        let norm_pad = format!(" {normalized} ");
        let disp_pad = format!(" {display} ");
        if (normalized.split_whitespace().count() >= 2 && disp_pad.contains(&norm_pad))
            || (display.split_whitespace().count() >= 2 && norm_pad.contains(&disp_pad))
        {
            score += 20;
        }
    }
    score
}

fn decision_fields(
    status: &str,
    label: &str,
    score: Option<i64>,
    learned: bool,
    candidate_rows: &[Value],
) -> Map<String, Value> {
    let (confidence, action, question, learning) = match status {
        "ambiguous" => (
            "low",
            "choose_best_candidate_or_ask",
            Some(format!("Which saved record should I use for \"{label}\"?")),
            "record_after_confirmed_choice_or_correction",
        ),
        "missing" => (
            "none",
            "ask_for_missing_value",
            Some(format!(
                "What should I use for \"{label}\"? You can save it for next time."
            )),
            "offer_save_after_user_answer",
        ),
        "matched" => {
            let s = score.unwrap_or(0);
            let conf = if s >= 70 {
                "high"
            } else if s >= 20 {
                "medium"
            } else {
                "low"
            };
            (
                conf,
                "use_top_candidate",
                None,
                if learned {
                    "already_learned"
                } else {
                    "record_after_confirmed_choice_or_correction"
                },
            )
        }
        _ => (
            "none",
            "route_to_dedicated_workflow",
            None,
            "not_applicable",
        ),
    };

    let memory_choices = if matches!(status, "matched" | "ambiguous" | "missing") {
        json!(["use_once", "remember_for_site_and_purpose", "replace_saved_value"])
    } else {
        json!([])
    };
    let reuse_notice = if learned {
        Value::String(
            "Using your remembered choice for this site and purpose; you can change it.".into(),
        )
    } else {
        Value::Null
    };

    let guidance = json!({
        "strategy": "ranked_record_table",
        "action": action,
        "confidence": confidence,
        "question": question,
        "learning": learning,
        "memory_choices": memory_choices,
        "reuse_notice": reuse_notice,
    });

    let mut out = Map::new();
    out.insert("candidate_rows".into(), Value::Array(candidate_rows.to_vec()));
    out.insert("confidence".into(), Value::String(confidence.into()));
    out.insert("llm_guidance".into(), guidance);
    out.insert(
        "question".into(),
        question.map(Value::String).unwrap_or(Value::Null),
    );
    if status == "matched"
        && let Some(first) = candidate_rows.first().and_then(Value::as_object)
    {
        if let Some(gid) = first.get("group_id") {
            out.insert("group_id".into(), gid.clone());
        }
        if let Some(fid) = first.get("field_id") {
            out.insert("matched_field_ids".into(), Value::Array(vec![fid.clone()]));
        }
    }
    out
}

fn enrich_candidate_row(
    candidate: &Map<String, Value>,
    rank: usize,
    score: i64,
    group_metadata: &HashMap<String, Map<String, Value>>,
) -> Value {
    let gid = profile_group_id(candidate);
    let mut row = Map::new();
    for key in [
        "field_id",
        "category",
        "display_name",
        "sensitivity",
        "allowed_origins",
        "allowed_purposes",
    ] {
        if let Some(val) = candidate.get(key) {
            row.insert(key.into(), val.clone());
        }
    }
    row.insert("group_id".into(), Value::String(gid.clone()));
    if let Some(info) = group_metadata.get(&gid) {
        if let Some(v) = info.get("group_label").filter(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
            row.insert("group_label".into(), v.clone());
        }
        if let Some(v) = info.get("is_primary") {
            row.insert("is_primary".into(), Value::Bool(v.as_bool().unwrap_or(false)));
        }
        if info.get("matches_self_profile").and_then(Value::as_bool) == Some(true) {
            row.insert("matches_self_profile".into(), Value::Bool(true));
        }
        if let Some(v) = info.get("recipient_initials").filter(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
            row.insert("recipient_initials".into(), v.clone());
        }
        if let Some(v) = info.get("state").filter(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
            row.insert("state".into(), v.clone());
        }
        if let Some(v) = info.get("country").filter(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
            row.insert("country".into(), v.clone());
        }
        if let Some(v) = info.get("summary").filter(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
            row.insert("group_summary".into(), v.clone());
        }
        if let Some(v) = info.get("confirmed_meaning").filter(|v| v.is_object()) {
            row.insert("confirmed_meaning".into(), v.clone());
        }
    } else if let Some(prov) = candidate.get("provenance").and_then(Value::as_object) {
        if let Some(lbl) = prov
            .get("group_label")
            .or_else(|| prov.get("label"))
            .or_else(|| prov.get("hint"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            row.insert("group_label".into(), Value::String(lbl.to_string()));
        }
        if prov.get("is_primary").and_then(Value::as_bool) == Some(true) {
            row.insert("is_primary".into(), Value::Bool(true));
        }
    }
    if candidate
        .get("allowed_origins")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|o| !o.trim().is_empty() && o.trim() != "*")
        })
    {
        row.insert("origin_restricted".into(), Value::Bool(true));
    }
    row.insert("rank".into(), json!(rank));
    row.insert("score".into(), json!(score));
    Value::Object(row)
}

pub fn match_form_fields(
    fields: &[Map<String, Value>],
    profile_fields: &[Map<String, Value>],
    preferences: &HashMap<String, Map<String, Value>>,
    target_origin: Option<&str>,
    purpose: Option<&str>,
    group_metadata: &HashMap<String, Map<String, Value>>,
) -> Result<Vec<Value>, BrokerError> {
    let mut eligible_fields: Vec<(&Map<String, Value>, i64, bool)> = Vec::new();
    let mut excluded_fields: Vec<&Map<String, Value>> = Vec::new();
    for field in profile_fields {
        let (ok, bonus, unverified) = scope_eligibility(field, target_origin, purpose);
        if ok {
            eligible_fields.push((field, bonus, unverified));
        } else {
            excluded_fields.push(field);
        }
    }

    let mut classified = Vec::with_capacity(fields.len());
    for raw in fields {
        classified.push(classify_form_field(raw)?);
    }

    let mut form_address_semantics: HashSet<&'static str> = HashSet::new();
    let mut shared_preferred_by_section: HashMap<Option<String>, String> = HashMap::new();
    for item in &classified {
        if item.routed_status.is_some() {
            continue;
        }
        if let Some(sem) = item.semantic
            && is_address_component_semantic(sem)
        {
            form_address_semantics.insert(sem);
        }
        if (item.semantic.is_some_and(is_address_component_semantic)
            || is_address_group_label(&item.normalized_label))
            && !is_ephemeral_locator_uid(&item.normalized_label)
            && let Some(pref) = preferences.get(&item.normalized_label)
            && let Some(gid) = pref
                .get("group_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            shared_preferred_by_section.insert(item.section.clone(), gid.to_string());
        }
    }

    let multi_component_address_form = form_address_semantics.len() >= 2;
    let mut group_semantics: HashMap<String, HashSet<&'static str>> = HashMap::new();
    let mut group_is_structured: HashMap<String, bool> = HashMap::new();
    for (field, _, _) in &eligible_fields {
        let gid = profile_group_id(field);
        group_semantics
            .entry(gid.clone())
            .or_default()
            .extend(field_semantics(field));
        if is_chrome_structured_field(field) {
            group_is_structured.insert(gid, true);
        }
    }
    let group_address_coverage: HashMap<String, usize> = group_semantics
        .iter()
        .map(|(gid, sems)| (gid.clone(), sems.intersection(&form_address_semantics).count()))
        .collect();
    let max_address_coverage = group_address_coverage.values().copied().max().unwrap_or(0);

    let group_is_primary = |gid: &str, field: &Map<String, Value>| -> bool {
        if group_metadata
            .get(gid)
            .and_then(|m| m.get("is_primary"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            return true;
        }
        field
            .get("provenance")
            .and_then(Value::as_object)
            .and_then(|p| p.get("is_primary"))
            .and_then(Value::as_bool)
            == Some(true)
    };
    let group_matches_self = |gid: &str| -> bool {
        group_metadata
            .get(gid)
            .and_then(|m| m.get("matches_self_profile"))
            .and_then(Value::as_bool)
            == Some(true)
    };

    let mut result: Vec<Map<String, Value>> = Vec::with_capacity(fields.len());
    let mut address_rows_by_section: HashMap<Option<String>, Vec<(usize, String, bool)>> =
        HashMap::new();

    for (raw, item) in fields.iter().zip(classified.iter()) {
        let label = &item.label;
        let normalized = &item.normalized_label;
        let mut base = Map::new();
        base.insert(
            "field_id".into(),
            raw.get("field_id").cloned().unwrap_or(Value::Null),
        );
        if let Some(uid) = extract_locator_uid(raw) {
            base.insert("uid".into(), Value::String(uid));
        }
        base.insert("label".into(), Value::String(label.clone()));
        base.insert("normalized_label".into(), Value::String(normalized.clone()));
        base.insert(
            "required".into(),
            Value::Bool(raw.get("required").and_then(Value::as_bool).unwrap_or(false)),
        );
        let lhints = locator_hints(raw);
        if !lhints.is_empty() {
            base.insert("locator_hints".into(), json!(lhints));
        }
        if raw.get("page_default").and_then(Value::as_bool) == Some(true)
            || raw.get("value_state").and_then(Value::as_str) == Some("page_default")
        {
            base.insert("value_state".into(), Value::String("page_default".into()));
        }

        if let Some(routed) = item.routed_status {
            base.insert("status".into(), Value::String(routed.into()));
            base.insert("candidates".into(), Value::Array(Vec::new()));
            if let Some(r) = item.reason {
                base.insert("reason".into(), Value::String(r.into()));
            }
            if let Some(cb) = item.classification_basis {
                base.insert("classification_basis".into(), Value::String(cb.into()));
            }
            for (k, v) in decision_fields(routed, label, None, false, &[]) {
                base.insert(k, v);
            }
            result.push(base);
            continue;
        }

        let semantic = item.semantic;
        let section = item.section.as_deref();
        if let Some(sec) = section {
            base.insert("section".into(), Value::String(sec.to_string()));
        }

        let split_phone = is_split_phone_field(raw, label, semantic);
        let addr_line2 = is_address_line2_field(raw, label);
        let comp_sems = composite_semantics(normalized);
        let preference =
            if is_ephemeral_locator_uid(label) || is_ephemeral_locator_uid(normalized) {
                None
            } else {
                preferences.get(normalized)
            };
        let preferred_field_ids: HashSet<String> = preference
            .and_then(|p| p.get("field_ids"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let preferred_group_id: Option<String> = preference
            .and_then(|p| p.get("group_id"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                if semantic.is_some_and(is_address_component_semantic) {
                    shared_preferred_by_section.get(&item.section).cloned()
                } else {
                    None
                }
            });
        let has_learned_preference = preference.is_some()
            || (preferred_group_id.is_some()
                && semantic.is_some_and(is_address_component_semantic));

        let mut scored_entries: Vec<(i64, &Map<String, Value>, bool, String)> = Vec::new();
        for &(field, scope_bonus, scope_unverified) in &eligible_fields {
            if addr_line2 {
                continue;
            }
            let gid = profile_group_id(field);
            let fsems = field_semantics(field);
            let mut score = if multi_component_address_form
                && max_address_coverage >= 2
                && semantic.is_some_and(is_address_component_semantic)
                && comp_sems.is_none()
            {
                if semantic.is_some_and(|s| fsems.contains(s)) {
                    let coverage = group_address_coverage.get(&gid).copied().unwrap_or(1) as i64;
                    120 + coverage * 60
                } else {
                    let cs = candidate_score(field, normalized, semantic);
                    if cs <= 0 {
                        continue;
                    }
                    cs
                }
            } else {
                let mut cs = candidate_score(field, normalized, semantic);
                if let Some(cset) = comp_sems {
                    if !cset.iter().any(|s| fsems.contains(s)) {
                        continue;
                    }
                    cs = cs.max(100);
                }
                if cs <= 0 {
                    continue;
                }
                cs
            };
            score = (score + scope_bonus).max(1);
            if group_is_primary(&gid, field) {
                score += 50;
            }
            let fid = field.get("field_id").and_then(Value::as_str).unwrap_or("");
            if preferred_field_ids.contains(fid)
                || preferred_group_id.as_deref() == Some(gid.as_str())
            {
                score += 1000;
            }
            scored_entries.push((score, field, scope_unverified, gid));
        }

        scored_entries.sort_by(|a, b| {
            let a_prim = if group_is_primary(&a.3, a.1) { 0 } else { 1 };
            let b_prim = if group_is_primary(&b.3, b.1) { 0 } else { 1 };
            let a_self = if group_matches_self(&a.3) { 0 } else { 1 };
            let b_self = if group_matches_self(&b.3) { 0 } else { 1 };
            let a_fid = a.1.get("field_id").and_then(Value::as_str).unwrap_or("");
            let b_fid = b.1.get("field_id").and_then(Value::as_str).unwrap_or("");
            (-a.0, a_prim, a_self, a.3.as_str(), a_fid).cmp(&(
                -b.0,
                b_prim,
                b_self,
                b.3.as_str(),
                b_fid,
            ))
        });

        let (status, reason): (&str, Option<&str>) = if scored_entries.is_empty() {
            let excluded_matches = !addr_line2
                && excluded_fields.iter().any(|field| {
                    candidate_score(field, normalized, semantic) > 0
                        || comp_sems
                            .is_some_and(|cset| cset.iter().any(|s| field_semantics(field).contains(s)))
                });
            (
                "missing",
                Some(if excluded_matches {
                    "saved profile fields for this label are restricted to other origins or purposes"
                } else {
                    "no compatible saved profile field"
                }),
            )
        } else if split_phone {
            (
                "ambiguous",
                Some(
                    "split phone input requires formatting the saved phone number into parts; \
                     do not paste the full number",
                ),
            )
        } else if is_address_group_label(normalized) {
            (
                "ambiguous",
                Some(
                    "whole-address fields need agent judgment: choose a complete saved \
                     address group or ask for missing components; one matching component \
                     does not establish a complete address",
                ),
            )
        } else if scored_entries[0].2 {
            (
                "ambiguous",
                Some(
                    "saved profile field is restricted to specific origins or purposes; \
                     provide matching target_origin and purpose before reading values",
                ),
            )
        } else if scored_entries.len() > 1 && scored_entries[0].0 == scored_entries[1].0 {
            let chrome_groups: HashSet<(Option<&str>, Option<&str>)> = scored_entries
                .iter()
                .filter_map(|(_, f, _, _)| {
                    let prov = f.get("provenance")?.as_object()?;
                    if prov.get("source")?.as_str()? == "chrome-structured-address" {
                        Some((
                            prov.get("source_profile_id").and_then(Value::as_str),
                            prov.get("source_guid")
                                .or_else(|| prov.get("source_guid_hash"))
                                .and_then(Value::as_str),
                        ))
                    } else {
                        None
                    }
                })
                .collect();
            (
                "ambiguous",
                Some(if chrome_groups.len() > 1 {
                    "multiple Chrome profile groups match; acting agent chooses one by meaning before reading values"
                } else {
                    "multiple saved fields match with the same confidence"
                }),
            )
        } else {
            ("matched", None)
        };

        let candidate_rows: Vec<Value> = scored_entries
            .iter()
            .take(MAX_CANDIDATE_ROWS)
            .enumerate()
            .map(|(idx, (score, cand, _, _))| {
                enrich_candidate_row(cand, idx + 1, *score, group_metadata)
            })
            .collect();

        let row_index = result.len();
        if semantic.is_some_and(is_address_component_semantic) && !candidate_rows.is_empty() {
            address_rows_by_section
                .entry(item.section.clone())
                .or_default()
                .push((row_index, label.clone(), has_learned_preference));
        }

        base.insert("status".into(), Value::String(status.into()));
        base.insert(
            "semantic".into(),
            semantic
                .map(|s| Value::String(s.into()))
                .unwrap_or(Value::Null),
        );
        base.insert("candidates".into(), Value::Array(candidate_rows.clone()));
        let top_score = scored_entries.first().map(|e| e.0);
        let learned = has_learned_preference && status == "matched";
        for (k, v) in decision_fields(status, label, top_score, learned, &candidate_rows) {
            base.insert(k, v);
        }
        if let Some(r) = reason {
            base.insert("reason".into(), Value::String(r.into()));
        }
        if status == "ambiguous" {
            base.insert("decision".into(), Value::String("agent_judgment".into()));
            base.insert(
                "submission_confirmation".into(),
                Value::String("required_before_submit".into()),
            );
            base.insert(
                "learning".into(),
                Value::String(
                    "record_mapping_feedback_after_user_correction_or_confirmed_submit".into(),
                ),
            );
        }
        if learned {
            base.insert(
                "selection_basis".into(),
                Value::String("learned_mapping".into()),
            );
        }
        result.push(base);
    }

    if multi_component_address_form {
        for (sec, rows_in_section) in &address_rows_by_section {
            if rows_in_section.len() >= 2 {
                enforce_address_group_coherence(
                    &mut result,
                    rows_in_section,
                    &group_address_coverage,
                    &group_is_structured,
                    shared_preferred_by_section.get(sec).map(String::as_str),
                    group_metadata,
                );
            }
        }
    }

    Ok(result.into_iter().map(Value::Object).collect())
}

fn demote_to_ambiguous(row: &mut Map<String, Value>, label: &str, reason: &str) {
    let cands = row
        .get("candidates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let top_score = cands
        .first()
        .and_then(Value::as_object)
        .and_then(|c| c.get("score"))
        .and_then(Value::as_i64);
    row.insert("status".into(), Value::String("ambiguous".into()));
    row.insert("reason".into(), Value::String(reason.into()));
    row.remove("selection_basis");
    row.remove("group_id");
    row.remove("matched_field_ids");
    for (k, v) in decision_fields("ambiguous", label, top_score, false, &cands) {
        row.insert(k, v);
    }
    row.insert("decision".into(), Value::String("agent_judgment".into()));
    row.insert(
        "submission_confirmation".into(),
        Value::String("required_before_submit".into()),
    );
    row.insert(
        "learning".into(),
        Value::String("record_mapping_feedback_after_user_correction_or_confirmed_submit".into()),
    );
}

fn enforce_address_group_coherence(
    result: &mut [Map<String, Value>],
    address_row_indices: &[(usize, String, bool)],
    group_address_coverage: &HashMap<String, usize>,
    group_is_structured: &HashMap<String, bool>,
    shared_preferred_group_id: Option<&str>,
    group_metadata: &HashMap<String, Map<String, Value>>,
) {
    let mut candidate_gids: HashSet<String> = HashSet::new();
    for (idx, _, _) in address_row_indices {
        if let Some(cands) = result[*idx].get("candidates").and_then(Value::as_array) {
            for cand in cands {
                if let Some(gid) = cand.get("group_id").and_then(Value::as_str) {
                    candidate_gids.insert(gid.to_string());
                }
            }
        }
    }

    let multi_groups: HashSet<String> = candidate_gids
        .iter()
        .filter(|gid| {
            group_address_coverage.get(*gid).copied().unwrap_or(0) >= 2
                || group_is_structured.get(*gid).copied().unwrap_or(false)
        })
        .cloned()
        .collect();

    let primary_groups: HashSet<String> = multi_groups
        .iter()
        .filter(|gid| {
            group_metadata
                .get(*gid)
                .and_then(|m| m.get("is_primary"))
                .and_then(Value::as_bool)
                == Some(true)
                || address_row_indices.iter().any(|(idx, _, _)| {
                    result[*idx]
                        .get("candidates")
                        .and_then(Value::as_array)
                        .is_some_and(|cands| {
                            cands.iter().any(|c| {
                                c.get("group_id").and_then(Value::as_str) == Some(gid.as_str())
                                    && c.get("is_primary").and_then(Value::as_bool) == Some(true)
                            })
                        })
                })
        })
        .cloned()
        .collect();

    let chosen_group_id: Option<String> = if let Some(pref_gid) = shared_preferred_group_id
        && candidate_gids.contains(pref_gid)
    {
        Some(pref_gid.to_string())
    } else if primary_groups.len() == 1 {
        primary_groups.iter().next().cloned()
    } else if multi_groups.len() == 1 {
        multi_groups.iter().next().cloned()
    } else {
        None
    };

    if let Some(chosen) = chosen_group_id {
        for (idx, label, _) in address_row_indices {
            if result[*idx].get("status").and_then(Value::as_str) != Some("matched") {
                continue;
            }
            let top_gid = result[*idx]
                .get("candidates")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(|c| c.get("group_id"))
                .and_then(Value::as_str);
            if top_gid != Some(chosen.as_str()) {
                demote_to_ambiguous(
                    &mut result[*idx],
                    label,
                    "selected address group does not include this component; avoid mixing address groups",
                );
            }
        }
        return;
    }

    if multi_groups.len() >= 2 {
        for (idx, label, has_pref) in address_row_indices {
            if result[*idx].get("status").and_then(Value::as_str) == Some("matched") && !has_pref {
                demote_to_ambiguous(
                    &mut result[*idx],
                    label,
                    "multiple Chrome profile groups match; acting agent chooses one by meaning before reading values",
                );
            }
        }
    }
}
