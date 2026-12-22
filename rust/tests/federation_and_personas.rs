// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use agent_autofill_rs::broker::Broker;
use agent_autofill_rs::form_memory::match_form_fields;
use agent_autofill_rs::mcp::dispatch_tool;
use agent_autofill_rs::messages_adapter::TextMessage;
use agent_autofill_rs::storage::Store;
use chrono::Utc;
use serde_json::{Value, json};
use std::process::Command;

const AGENT: &str = "service:fixture";
const PORTAL: &str = "https://care.test";
const SSO: &str = "https://central.test";

fn vault() -> (Broker, String) {
    let b = Broker::new(Store::open_in_memory(Some(&[b'f'; 32])).unwrap()).unwrap();
    let token = b.create_agent(AGENT).unwrap();
    b.enable_trusted_local(AGENT).unwrap();
    (b, token.expose().to_owned())
}

fn write(b: &Broker, entries: Value) {
    let params =
        json!({"target_origin":PORTAL, "purpose":"login", "confirmed":true,"entries":entries});
    b.write_records(AGENT, params.as_object().unwrap()).unwrap();
}

#[test]
fn rank_all_federation_fixtures_in_the_native_broker() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../evals/autofill/v1/credential_sso_matching.json"
    ))
    .unwrap();
    for case in cases.as_array().unwrap() {
        let (b, _) = vault();
        for record in case["records"].as_array().unwrap() {
            let id = record["id"].as_str().unwrap();
            let mut entry = json!({
                "record_type":"credential", "record_id":id, "name":"Fixture",
                "origin":format!("https://{}", record["host"].as_str().unwrap()),
                "username":record["user"].as_str().unwrap_or("primary"),
                "password":record["revision"].as_str().unwrap_or("synthetic")
            });
            for key in [
                "linked_origins",
                "auth_method",
                "sso_account_hint",
                "proxy_profiles",
                "allowed_origins",
            ] {
                if !record[key].is_null() {
                    entry[key] = record[key].clone();
                }
            }
            write(&b, json!([entry]));
            if let Some(ts) = record.get("updated_at") {
                let mut saved = b.store().get("credential", id).unwrap().unwrap();
                saved["updated_at"] = ts.clone();
                b.store().put("credential", id, &saved).unwrap();
            }
        }
        let query = json!({"target_origin":format!("https://{}",case["target"].as_str().unwrap()),"username_hint":case["hint"]});
        let rows = b.match_credentials(query.as_object().unwrap()).unwrap();
        assert_eq!(
            json!(rows.iter().map(|r| &r["credential_id"]).collect::<Vec<_>>()),
            case["want"],
            "{}",
            case["id"]
        );
        if let Some(meta) = case["metadata"].as_object() {
            for (key, value) in meta {
                assert_eq!(rows[0][key], *value);
            }
        }
    }
}

#[test]
fn native_form_rows_match_python_on_each_synthetic_page() {
    let python = Command::new("python3")
        .current_dir(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap(),
        )
        .arg("-c")
        .arg(
            r#"
import json
from pathlib import Path
from evals.autofill.pages import PROFILE, fields
from agent_autofill.form_memory import match_form_fields
cases=json.loads(Path("evals/autofill/v1/form_classification_and_personas.json").read_text())
out=[]
for case in cases:
    inputs=fields(case["html"])
    pool=[dict(field_id=(who+"." if who else "")+key, persona=who,display_name=key.replace("_"," "))
          for who in case.get("personas",[""]) for key in PROFILE]
    out.append([case["id"], inputs, pool, match_form_fields(inputs,pool)])
print(json.dumps(out))
"#,
        )
        .output()
        .unwrap();
    assert!(
        python.status.success(),
        "{}",
        String::from_utf8_lossy(&python.stderr)
    );
    let cases: Value = serde_json::from_slice(&python.stdout).unwrap();
    for case in cases.as_array().unwrap() {
        let fields = serde_json::from_value::<Vec<_>>(case[1].clone()).unwrap();
        let profile = serde_json::from_value::<Vec<_>>(case[2].clone()).unwrap();
        let rows = match_form_fields(
            &fields,
            &profile,
            &Default::default(),
            None,
            None,
            &Default::default(),
            None,
        )
        .unwrap();
        assert_eq!(json!(rows), case[3], "{}", case[0]);
    }
}

#[test]
fn linked_portal_continuity_through_sms_and_proxy_selection() {
    let (mut b, token) = vault();
    write(
        &b,
        json!([{"record_type":"credential","record_id":"family","origin":PORTAL,
        "username":"primary","password":"synthetic","name":"Synthetic","linked_origins":[SSO],
        "proxy_profiles":["dependent_1"],"post_login_notes":"Select a profile"}]),
    );
    b.set_memory_texts(vec![TextMessage {
        message_id: "a".into(),
        conversation_id: "b".into(),
        sender: "Care".into(),
        body: "Care verification code 234567".into(),
        sent_at: Some(Utc::now().to_rfc3339()),
    }]);
    let call = |tool, args: Value| {
        dispatch_tool(
            &b,
            tool,
            args.as_object().unwrap().clone(),
            Some((AGENT, &token)),
        )
        .unwrap()
    };
    for (origin, state, action) in [
        (PORTAL, "login_username", "fill_username"),
        (SSO, "login_password", "fill_password"),
        (SSO, "otp_challenge", "request_otp"),
        (PORTAL, "proxy_select", "select_proxy"),
    ] {
        let rows = call(
            "match_credentials",
            json!({"target_origin":origin,"auth_state":state,"credential_id":"family","proxy_profile":"dependent_1"}),
        );
        assert_eq!(rows[0]["next_action"], action);
        assert_eq!(rows[0]["credential_id"], "family");
        assert!(!rows.to_string().contains("synthetic"));
        if state == "otp_challenge" {
            let reply = call(
                "request_messages_auth_code",
                json!({"target_origin":origin,"purpose":"login","wait_seconds":0}),
            );
            assert_eq!(reply["code"], "234567");
        }
    }
    for query in [
        json!({"target_origin":PORTAL,"auth_state":"authenticated"}),
        json!({"target_origin":"https://other.test","credential_id":"family"}),
        json!({"target_origin":PORTAL,"auth_state":"proxy_select","proxy_profile":"dependent_2"}),
    ] {
        assert_eq!(call("match_credentials", query), json!([]));
    }
}

#[test]
fn native_personas_resolve_bundles_and_filter_reads() {
    let (b, token) = vault();
    b.grant(
        AGENT,
        "profile.write",
        "*",
        Some(PORTAL),
        Some("login"),
        3600,
    )
    .unwrap();
    for (id, subject, role) in [
        ("p", "dependent_1", "patient"),
        ("g", "self", "parent"),
        ("s", "spouse", "policyholder"),
    ] {
        write(
            &b,
            json!([{"record_type":"profile","record_id":id,"category":"contact","display_name":"Inbox","value":format!("{id}-fixture")}]),
        );
        let args = json!({"kind":"bundle","record_id":id,"expected_revision":0,"confirmed":true,
            "target_origin":PORTAL,"purpose":"login","data":{"title":"Fixture","subject":subject,
                "role":role,"currentness":"current","fields":{"email":id}}});
        b.write_context(AGENT, args.as_object().unwrap()).unwrap();
    }
    let call = |tool, args: Value| {
        dispatch_tool(
            &b,
            tool,
            args.as_object().unwrap().clone(),
            Some((AGENT, &token)),
        )
    };
    let rows=call("match_form_fields",json!({"fields":[{"label":"Email","group_legend":"Patient"},
        {"label":"Email","group_legend":"Parent / Guardian"},{"label":"Email","group_legend":"Policyholder"}],
        "target_origin":PORTAL,"purpose":"login"})).unwrap();
    for (i, key) in ["p", "g", "s"].iter().enumerate() {
        assert_eq!(rows[i]["matched_field_ids"], json!([key]));
        assert_eq!(rows[i]["candidate_rows"].as_array().unwrap().len(), 1);
    }
    let query =
        json!({"field_ids":["email"],"persona":"self","target_origin":PORTAL,"purpose":"login"});
    assert_eq!(
        call("request_profile_fields", query.clone()).unwrap()["g"]["value"],
        "g-fixture"
    );
    assert!(
        call(
            "request_profile_fields",
            json!({"field_ids":["p"],"persona":"self","target_origin":PORTAL,"purpose":"login"})
        )
        .is_err()
    );
    write(
        &b,
        json!([{"record_type":"profile","record_id":"g","category":"contact","display_name":"Inbox","value":"changed"}]),
    );
    assert!(call("request_profile_fields", query).is_err());
}

#[test]
fn provider_choice_fuzzy_labels_date_parts_and_tagged_profiles() {
    let (b, _) = vault();
    write(
        &b,
        json!([
            {"record_type":"credential","record_id":"provider","name":"Synthetic","origin":PORTAL,"auth_method":"apple_sso","sso_account_hint":"primary"},
            {"record_type":"profile","record_id":"local.personal","category":"contact","display_name":"Preferred name","persona":"self","value":"fixture"},
            {"record_type":"profile","record_id":"local.business","category":"contact","display_name":"Preferred name","persona":"business","value":"other"}
        ]),
    );
    let login = |state| {
        b.match_credentials(
            json!({"target_origin":PORTAL,"auth_state":state})
                .as_object()
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(login("login_sso_only")[0]["next_action"], "apple_sso");
    assert!(login("google_sso").is_empty());
    let query = json!({"persona":"business","target_origin":"https://www.visibly.com","purpose":"login",
        "fields":[{"label":"Your preferred name"},{"label":"Right power"},{"label":"Group insurance number"},
        {"label":"MM"},{"label":"DD"},{"label":"YYYY"},{"label":"State","aria_haspopup":"listbox"}]});
    let rows = b
        .match_form_fields(AGENT, query.as_object().unwrap())
        .unwrap();
    assert_eq!(rows[0]["matched_field_ids"], json!(["local.business"]));
    assert!(!rows[0].to_string().contains("local.personal"));
    assert_eq!(rows[1]["semantic"], "rx_od_sphere");
    assert_eq!(rows[2]["semantic"], "insurance_group_number");
    assert_eq!(rows[3]["format"], "MM");
    assert_eq!(rows[4]["format"], "DD");
    assert_eq!(rows[5]["format"], "YYYY");
    assert_eq!(rows[6]["fill_strategy"], "combobox");
}
