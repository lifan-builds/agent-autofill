// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use agent_autofill_rs::broker::Broker;
use agent_autofill_rs::mcp::{ServerTarget, handle_jsonrpc_line};
use agent_autofill_rs::storage::Store;
use serde_json::{Value, json};
use std::process::Command;

const AGENT: &str = "agent-a";
const ORIGIN: &str = "https://checkout.example.test";
const PURPOSE: &str = "checkout";

fn seed_broker(store: Store) -> Broker {
    let b = Broker::new(store).unwrap();
    b.put_profile("first_name", "contact", "First Name", json!("Avery"), "normal", None, None, None).unwrap();
    b.put_profile("email", "contact", "Email", json!("avery@example.test"), "normal", None, None, None).unwrap();
    b.put_profile("street", "address", "Street Address", json!("742 Evergreen Terrace"), "normal", None, None, None).unwrap();
    b.put_profile("city", "address", "City", json!("Springfield"), "normal", None, None, None).unwrap();
    b
}

fn sample_fields() -> Value {
    json!([
        {
            "uid": "u10",
            "id": "first-name",
            "name": "given_name",
            "label": "First Name",
            "type": "text",
            "autocomplete": "given-name",
            "role": "textbox",
            "placeholder": "First name",
            "required": true
        },
        {
            "uid": "@u11",
            "id": "email-input",
            "name": "email",
            "label": "Email",
            "type": "email",
            "autocomplete": "email",
            "role": "textbox",
            "required": true
        }
    ])
}

fn strip_cache_hit(mut rows: Vec<Value>) -> Vec<Value> {
    for row in &mut rows {
        if let Some(obj) = row.as_object_mut() {
            obj.remove("cache_hit");
        }
    }
    rows
}

fn call_match(b: &Broker, agent: &str, params: Value) -> Result<Vec<Value>, String> {
    b.match_form_fields(agent, params.as_object().unwrap())
        .map_err(|e| e.to_string())
}

#[test]
fn cache_hit_alias_and_fail_fast_errors() {
    let b = seed_broker(Store::open_in_memory(Some(&[b'c'; 32])).unwrap());
    let fields = sample_fields();

    // Cold fingerprint-only call fails fast with form_fingerprint_miss.
    let miss = call_match(
        &b,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": "0".repeat(64)}),
    )
    .unwrap_err();
    assert!(miss.contains("form_fingerprint_miss"), "{miss}");

    // Cold call populates cache.
    let cold = call_match(
        &b,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields}),
    )
    .unwrap();
    assert_eq!(cold[0]["cache_hit"], Value::Bool(false));
    let fp = cold[0]["form_fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(fp.len(), 64);

    // Repeat with full fields, form_fingerprint, formFingerprint alias, and normalized origin.
    for params in [
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields}),
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fp}),
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "formFingerprint": fp}),
        json!({"target_origin": "HTTPS://CHECKOUT.EXAMPLE.TEST:443/", "purpose": PURPOSE, "form_fingerprint": fp}),
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields, "form_fingerprint": fp}),
    ] {
        let warm = call_match(&b, AGENT, params).unwrap();
        assert_eq!(warm[0]["cache_hit"], Value::Bool(true));
        assert_eq!(warm[0]["form_fingerprint"], Value::String(fp.clone()));
        assert_eq!(strip_cache_hit(warm), strip_cache_hit(cold.clone()));
    }

    // Mismatched fingerprint with fields or conflicting aliases fails fast.
    let mismatch = call_match(
        &b,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields, "form_fingerprint": "f".repeat(64)}),
    )
    .unwrap_err();
    assert!(mismatch.contains("form_fingerprint_mismatch"), "{mismatch}");

    let conflict = call_match(
        &b,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fp, "formFingerprint": "a".repeat(64)}),
    )
    .unwrap_err();
    assert!(conflict.contains("form_fingerprint_mismatch"), "{conflict}");

    // Wrong scope / persona / limit / agent misses.
    for (agent, params) in [
        (AGENT, json!({"target_origin": "https://other.example.test", "purpose": PURPOSE, "form_fingerprint": fp})),
        (AGENT, json!({"target_origin": ORIGIN, "purpose": "signup", "form_fingerprint": fp})),
        (AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "persona": "self", "form_fingerprint": fp})),
        (AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "limit": 1, "form_fingerprint": fp})),
        ("agent-b", json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fp})),
    ] {
        let err = call_match(&b, agent, params).unwrap_err();
        assert!(err.contains("form_fingerprint_miss"), "{err}");
    }

    // Mutating any field invalidates and changes fingerprint.
    let mut mutated = fields.clone();
    mutated[0]["required"] = json!(false);
    let after_mut = call_match(
        &b,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": mutated}),
    )
    .unwrap();
    assert_eq!(after_mut[0]["cache_hit"], Value::Bool(false));
    assert_ne!(after_mut[0]["form_fingerprint"], Value::String(fp));
}

#[test]
fn invalidation_on_store_writes_wal_replaced_db_and_lru() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.sqlite");
    let key = [b'w'; 32];
    let b1 = seed_broker(Store::open_with_key(&db_path, &key).unwrap());
    let b2 = Broker::new(Store::open_with_key(&db_path, &key).unwrap()).unwrap();
    let fields = sample_fields();

    let fp = call_match(
        &b1,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields}),
    )
    .unwrap()[0]["form_fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        call_match(&b1, AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fp})).unwrap()[0]["cache_hit"],
        Value::Bool(true)
    );

    // Local write invalidates immediately.
    b1.put_profile("email", "contact", "Email", json!("new@example.test"), "normal", None, None, None).unwrap();
    let err = call_match(
        &b1,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fp}),
    )
    .unwrap_err();
    assert!(err.contains("form_fingerprint_miss"), "{err}");

    // Re-warm, then write from a second connection on the same WAL database -> immediate invalidation.
    call_match(&b1, AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields})).unwrap();
    b2.put_profile("phone", "contact", "Phone", json!("+1-555-0199"), "normal", None, None, None).unwrap();
    let err = call_match(
        &b1,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fp}),
    )
    .unwrap_err();
    assert!(err.contains("form_fingerprint_miss"), "{err}");

    // LRU bound of 32 entries evicts oldest.
    let mut fps = Vec::new();
    for idx in 0..33 {
        let rows = call_match(
            &b1,
            AGENT,
            json!({
                "target_origin": ORIGIN,
                "purpose": PURPOSE,
                "fields": [{"uid": format!("@u{idx}"), "id": format!("f-{idx}"), "label": "Email", "type": "email"}]
            }),
        )
        .unwrap();
        assert_eq!(rows[0]["cache_hit"], Value::Bool(false));
        fps.push(rows[0]["form_fingerprint"].as_str().unwrap().to_owned());
    }
    let evicted = call_match(
        &b1,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fps[0]}),
    )
    .unwrap_err();
    assert!(evicted.contains("form_fingerprint_miss"), "{evicted}");
    assert_eq!(
        call_match(
            &b1,
            AGENT,
            json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fps[32]})
        )
        .unwrap()[0]["cache_hit"],
        Value::Bool(true)
    );

    // Replacing the database file atomically surfaces form_fingerprint_miss over MCP.
    let token = b1.create_agent(AGENT).unwrap();
    let replacement = dir.path().join("replacement.sqlite");
    let _b3 = seed_broker(Store::open_with_key(&replacement, &key).unwrap());
    std::fs::rename(&replacement, &db_path).unwrap();
    let mut target = ServerTarget::Direct {
        broker: Box::new(b1),
        bound_identity: Some((AGENT.to_owned(), token.expose().to_owned())),
    };
    let req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "match_form_fields",
            "arguments": {"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fps[32]}
        }
    });
    let resp = handle_jsonrpc_line(&req.to_string(), &mut target).unwrap();
    let msg = resp["error"]["message"].as_str().unwrap_or_default();
    assert!(msg.contains("form_fingerprint_miss"), "unexpected MCP error: {resp}");
}

#[test]
fn rich_group_metadata_secret_stripping_and_python_parity() {
    let b = Broker::new(Store::open_in_memory(Some(&[b'p'; 32])).unwrap()).unwrap();
    let prov = json!({
        "source": "chrome-structured-address",
        "source_profile_id": "Default",
        "source_guid": "guid-home-1",
        "group_label": "Home Address Label",
        "is_primary": true
    });
    let with_type = |t: &str| {
        let mut p = prov.clone();
        p["field_type"] = json!(t);
        Some(p)
    };
    b.put_profile("addr_name", "address", "Full Name", json!("Jordan Secretname"), "normal", None, None, with_type("name")).unwrap();
    b.put_profile("addr_street", "address", "Street", json!("9876 Secret Canyon Way"), "normal", None, None, with_type("street")).unwrap();
    b.put_profile("addr_state", "address", "State", json!("CA"), "normal", None, None, with_type("state")).unwrap();
    b.put_profile("addr_country", "address", "Country", json!("US"), "normal", None, None, with_type("country")).unwrap();

    let fields = json!([
        {
            "uid": "u1",
            "id": "street-line-1",
            "label": "Street Address",
            "name": "street",
            "required": true,
            "value": "SECRET-FORM-VALUE-1"
        },
        {
            "uid": "@u2",
            "tag": "iframe",
            "src": "https://js.stripe.com/v3/elements-inner-card.html?token=sk_live_secret_1",
            "title": "Secure card payment input frame"
        }
    ]);
    let cold = call_match(&b, AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields})).unwrap();
    let fp = cold[0]["form_fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(cold[0]["candidates"][0]["group_label"], json!("Home Address Label"));
    assert_eq!(cold[0]["candidates"][0]["state"], json!("CA"));
    assert_eq!(cold[0]["candidates"][0]["country"], json!("US"));
    assert_eq!(cold[0]["candidates"][0]["recipient_initials"], json!("J. S."));

    // Different secret values and iframe query tokens must hit the same fingerprint and preserve rich metadata.
    let fields_other = json!([
        {
            "uid": "@u1",
            "id": "street-line-1",
            "label": "Street Address",
            "name": "street",
            "required": true,
            "value": "SECRET-FORM-VALUE-2"
        },
        {
            "uid": "@u2",
            "tag": "iframe",
            "src": "https://js.stripe.com/v3/other?token=sk_live_secret_2",
            "title": "Secure card payment input frame"
        }
    ]);
    let warm = call_match(&b, AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields_other})).unwrap();
    assert_eq!(warm[0]["cache_hit"], Value::Bool(true));
    assert_eq!(warm[0]["form_fingerprint"], Value::String(fp.clone()));
    assert_eq!(strip_cache_hit(warm), strip_cache_hit(cold.clone()));

    // Verify exact SHA-256 form_fingerprint parity with Python Broker.
    let py_script = r#"
import json, sys
from agent_autofill.service import Broker
fields = json.loads(sys.argv[1])
b = Broker()
rows = b.match_form_fields(fields=fields, target_origin="https://checkout.example.test", purpose="checkout", agent_id="agent-a")
print(rows[0]["form_fingerprint"])
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(fields.to_string())
        .current_dir("..")
        .output()
        .unwrap();
    assert!(out.status.success(), "python failed: {}", String::from_utf8_lossy(&out.stderr));
    let py_fp = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    assert_eq!(fp, py_fp, "Rust and Python form_fingerprint diverged");
}

#[test]
fn invalidation_on_feedback_and_context_bundle_writes() {
    let b = seed_broker(Store::open_in_memory(Some(&[b'x'; 32])).unwrap());
    b.create_agent(AGENT).unwrap();
    b.grant(AGENT, "profile.read", "*", Some(ORIGIN), Some(PURPOSE), 600).unwrap();
    b.grant(AGENT, "profile.write", "*", Some(ORIGIN), Some(PURPOSE), 600).unwrap();
    let fields = sample_fields();

    let fp = call_match(&b, AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields}))
        .unwrap()[0]["form_fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        call_match(&b, AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fp})).unwrap()[0]["cache_hit"],
        Value::Bool(true)
    );

    let fb = json!({
        "target_origin": ORIGIN,
        "purpose": PURPOSE,
        "field_label": "Email",
        "selected_field_ids": ["email"],
        "outcome": "accepted",
        "confirmed": true
    });
    b.record_form_mapping_feedback(AGENT, fb.as_object().unwrap()).unwrap();
    let miss_after_fb = call_match(
        &b,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "form_fingerprint": fp}),
    )
    .unwrap_err();
    assert!(miss_after_fb.contains("form_fingerprint_miss"), "{miss_after_fb}");

    call_match(&b, AGENT, json!({"target_origin": ORIGIN, "purpose": PURPOSE, "fields": fields})).unwrap();
    let ctx = json!({
        "kind": "bundle",
        "record_id": "self_contact",
        "data": {
            "subject": "self",
            "role": "primary",
            "currentness": "current",
            "title": "Primary contact",
            "fields": {"email": "email", "first_name": "first_name"}
        },
        "expected_revision": 0,
        "target_origin": ORIGIN,
        "purpose": PURPOSE,
        "confirmed": true
    });
    b.write_context(AGENT, ctx.as_object().unwrap()).unwrap();
    let miss_after_ctx = call_match(
        &b,
        AGENT,
        json!({"target_origin": ORIGIN, "purpose": PURPOSE, "formFingerprint": fp}),
    )
    .unwrap_err();
    assert!(miss_after_ctx.contains("form_fingerprint_miss"), "{miss_after_ctx}");
}
