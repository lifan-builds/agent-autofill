// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Session-local structural plans. The digest is shared with Python's form_cache.

use crate::broker::Broker;
use crate::error::BrokerError;
use crate::form_classify::normalize_locator_uid;
use crate::form_memory::enrich_candidate_row;
use crate::storage::Revision;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

pub(crate) const MISS: &str = "form_fingerprint_miss: send full field metadata";
pub(crate) const MISMATCH: &str =
    "form_fingerprint_mismatch: send full field metadata without a fingerprint";
const RICH_GROUP_KEYS: &[&str] = &[
    "group_label",
    "matches_self_profile",
    "recipient_initials",
    "state",
    "country",
    "group_summary",
    "confirmed_meaning",
];

type Field = Map<String, Value>;

/// Project before both hashing and scoring. Never digest arbitrary request keys or values.
pub(crate) fn descriptor(raw: &Value) -> Result<Field, BrokerError> {
    let raw = raw
        .as_object()
        .ok_or_else(|| BrokerError::Invalid("each form field must be an object".into()))?;
    let mut field = Field::new();
    for (key, value) in raw {
        if value.is_null() {
            continue;
        }
        let valid = match key.as_str() {
            "field_id" | "id" | "label" | "display_name" | "name" | "autocomplete" | "type"
            | "role" | "tag" | "title" | "placeholder" | "aria_label" | "aria-label"
            | "aria_haspopup" | "aria-haspopup" | "aria_autocomplete" | "aria-autocomplete"
            | "section" | "group_legend" | "inputmode" => value.is_string(),
            "required" | "webauthn" | "obscured" | "blocked" | "validation_error"
            | "task_specific" | "consent" | "page_default" | "disabled" | "readonly" | "hidden"
            | "multiple" => value.is_boolean(),
            "maxlength" => value.is_i64(),
            "uid" => {
                if let Some(uid) = normalize_locator_uid(value.as_str(), true) {
                    field.insert(key.clone(), Value::String(uid));
                }
                continue;
            }
            "value_state" => matches!(
                value.as_str(),
                Some("stored_profile" | "page_default" | "user_entered")
            ),
            "src" if value.is_string() => {
                if let Ok(url) = url::Url::parse(value.as_str().unwrap())
                    && matches!(url.scheme(), "http" | "https")
                    && let Some(host) = url.host_str()
                {
                    field.insert(
                        key.clone(),
                        json!(format!("{}://{}", url.scheme(), host.trim_end_matches('.'))),
                    );
                }
                continue;
            }
            "src" => false,
            _ => continue,
        };
        if !valid {
            return Err(BrokerError::Invalid("invalid form field metadata".into()));
        }
        field.insert(key.clone(), value.clone());
    }
    Ok(field)
}

#[derive(PartialEq, Eq)]
pub(crate) struct Key {
    pub agent: String,
    pub origin: Option<String>,
    pub purpose: Option<String>,
    pub persona: Option<String>,
    pub limit: usize,
    pub fingerprint: String,
}

pub(crate) fn fingerprint(
    origin: &Option<String>,
    purpose: &Option<String>,
    persona: &Option<String>,
    fields: &[Field],
) -> String {
    // serde_json maps are sorted and its compact encoding is UTF-8.
    let canonical = serde_json::to_vec(&(origin, purpose, persona, fields)).unwrap();
    hex::encode(Sha256::digest(canonical))
}

struct Match {
    fid: String,
    gid: String,
    rank: usize,
    score: i64,
    primary: Option<bool>,
}

struct Plan {
    rows: Vec<(Field, Vec<Match>)>,
    rich_groups: bool,
    expiry: Option<DateTime<Utc>>,
}

impl Plan {
    fn expired(&self) -> bool {
        self.expiry.is_some_and(|e| e <= Utc::now())
    }

    fn render(&self, broker: &Broker) -> Result<Vec<Value>, BrokerError> {
        // Rehydrate display metadata, including any derived address hints, only on demand.
        let mut groups = HashMap::new();
        if self.rich_groups {
            for group in broker.list_profile_groups()? {
                groups.insert(group["group_id"].as_str().unwrap().to_owned(), group);
            }
        }
        let mut records = HashMap::new();
        let mut rows = Vec::with_capacity(self.rows.len());
        for (base, matches) in &self.rows {
            let mut row = base.clone();
            let mut candidates = Vec::with_capacity(matches.len());
            for m in matches {
                if !records.contains_key(&m.fid) {
                    let raw = broker
                        .store()
                        .get("profile", &m.fid)?
                        .ok_or_else(|| BrokerError::Invalid(MISS.into()))?;
                    records.insert(m.fid.clone(), broker.profile_defaults(&m.fid, &raw)?);
                }
                if !self.rich_groups
                    && let Some(primary) = m.primary
                {
                    let group = groups.entry(m.gid.clone()).or_default();
                    group.insert("is_primary".into(), Value::Bool(primary));
                }
                candidates.push(enrich_candidate_row(
                    &records[&m.fid],
                    &m.gid,
                    m.rank,
                    m.score,
                    &groups,
                ));
            }
            row.insert("candidate_rows".into(), Value::Array(candidates.clone()));
            row.insert("candidates".into(), Value::Array(candidates));
            rows.push(Value::Object(row));
        }
        Ok(rows)
    }
}

#[derive(Default)]
struct State {
    revision: Option<Revision>,
    plans: VecDeque<(Key, Arc<Plan>)>,
}

#[derive(Default)]
pub(crate) struct FormCache(Mutex<State>);

impl FormCache {
    pub fn lookup(
        &self,
        key: &Key,
        revision: Revision,
        broker: &Broker,
    ) -> Result<Option<Vec<Value>>, BrokerError> {
        let plan = {
            let mut state = self.0.lock();
            if state.revision != Some(revision) {
                state.plans.clear();
                state.revision = Some(revision);
                return Ok(None);
            }
            let Some(i) = state.plans.iter().position(|(k, _)| k == key) else {
                return Ok(None);
            };
            let (key, plan) = state.plans.remove(i).unwrap();
            if plan.expired() {
                return Ok(None);
            }
            state.plans.push_back((key, plan.clone()));
            plan
        };
        let rows = plan.render(broker)?;
        if revision != broker.store().revision()? || plan.expired() {
            return Err(BrokerError::Invalid(MISS.into()));
        }
        Ok(Some(rows))
    }

    pub fn remember(
        &self,
        key: Key,
        revision: Revision,
        expiry: Option<DateTime<Utc>>,
        rows: &[Value],
    ) {
        let mut rich_groups = false;
        let rows = rows
            .iter()
            .map(|row| {
                let base = row
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(k, _)| k.as_str() != "candidates" && k.as_str() != "candidate_rows")
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let matches = row["candidates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| {
                        rich_groups |= RICH_GROUP_KEYS.iter().any(|k| c.get(*k).is_some());
                        Match {
                            fid: c["field_id"].as_str().unwrap().to_owned(),
                            gid: c["group_id"].as_str().unwrap().to_owned(),
                            rank: c["rank"].as_u64().unwrap() as usize,
                            score: c["score"].as_i64().unwrap(),
                            primary: c.get("is_primary").and_then(Value::as_bool),
                        }
                    })
                    .collect();
                (base, matches)
            })
            .collect();
        let mut state = self.0.lock();
        if state.revision == Some(revision) {
            state.plans.retain(|(k, _)| *k != key);
            state.plans.push_back((
                key,
                Arc::new(Plan {
                    rows,
                    rich_groups,
                    expiry,
                }),
            ));
            if state.plans.len() > 32 {
                state.plans.pop_front();
            }
        }
    }
}
