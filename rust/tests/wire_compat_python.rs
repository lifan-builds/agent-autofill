// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Cross-language wire-compatibility integration tests between Python `agent_autofill`
//! and Rust `agent-autofill-rs`.

use agent_autofill_rs::broker::Broker;
use agent_autofill_rs::keychain::{DEFAULT_SERVICE, KeyringProvider, MemoryKeychain, VAULT_ACCOUNT};
use agent_autofill_rs::mcp::{ServerTarget, handle_jsonrpc_line};
use agent_autofill_rs::storage::Store;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn run_python(script: &str, args: &[&str]) -> String {
    let output = Command::new("python3")
        .arg("-c")
        .arg(script)
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("failed to invoke python3");
    assert!(
        output.status.success(),
        "python3 failed (rc={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn python_ax_claim_blocks_rust_after_relabel_and_reopen() {
    use chrono::Timelike;

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("fixture.db");
    run_python(
        r#"
import sys
from agent_autofill.storage import Store
from agent_autofill.service import Broker, AuthCodeError
from agent_autofill.messages_adapter import parse_ax_messages_snapshot
b = Broker(Store(sys.argv[1], key=b"x"*32))
b.create_agent("service:fixture")
b.enable_trusted_local("service:fixture")
b.add_source("messages", "messages", "Fixture")
b.texts = parse_ax_messages_snapshot('@a1 statictext "Care, Care verification code is ' + "71"*3 + ', Now"')
# Default legacy-compatible file store refuses AX before consumption (0 markers, 0 audits).
try:
    b.request_messages_auth_code("service:fixture", target_origin="https://care.test",
                                 purpose="login", wait_seconds=0, delivery="fmu")
except AuthCodeError as err:
    assert err.reason == "otp_timestamp_unavailable", err.reason
else:
    raise AssertionError("expected otp_timestamp_unavailable on default legacy-compatible store")
assert b.store.count("otp-consumed") == 0
b.store.enable_stable_ax_only()
b.request_messages_auth_code("service:fixture", target_origin="https://care.test",
                             purpose="login", wait_seconds=0, delivery="fmu")
assert b.store.count("otp-consumed") == 6
"#,
        &[db.to_str().unwrap()],
    );
    let mut b = Broker::new(Store::open_with_key(&db, &[b'x'; 32]).unwrap()).unwrap();
    b.enable_trusted_local("service:fixture").unwrap();
    let now_local = chrono::Local::now();
    let hhmm = now_local.format("%H:%M").to_string();
    let hour12 = if now_local.hour() % 12 == 0 { 12 } else { now_local.hour() % 12 };
    let mer = if now_local.hour() < 12 { "am" } else { "pm" };
    let lower12 = format!("{hour12}:{:02} {mer}", now_local.minute());
    let multi12 = format!("{hour12}:{:02}  {}", now_local.minute(), mer.to_uppercase());
    let args = json!({"target_origin":"https://care.test","purpose":"login","wait_seconds":0});
    for label in ["Just now", hhmm.as_str(), lower12.as_str(), multi12.as_str()] {
        let snapshot = format!(
            "@a3 statictext \"Care, Pinned, Care verification code is {}, {label}\"",
            "71".repeat(3)
        );
        b.set_memory_texts(
            agent_autofill_rs::messages_adapter::parse_ax_messages_snapshot(&snapshot, Some(now_local)),
        );
        assert!(matches!(
            b.request_messages_auth_code("service:fixture", args.as_object().unwrap()),
            Err(agent_autofill_rs::error::BrokerError::AuthCode { reason, .. }) if reason == "otp_consumed"
        ));
    }
    assert_eq!(b.store().count("otp-consumed").unwrap(), 9);
    // Subsequent fresh AX code from the same sender still succeeds across runtimes.
    let fresh_snap = format!(
        "@a4 statictext \"Care, Care verification code is {}, Now\"",
        "78".repeat(3)
    );
    b.set_memory_texts(
        agent_autofill_rs::messages_adapter::parse_ax_messages_snapshot(&fresh_snap, Some(now_local)),
    );
    assert!(
        b.request_messages_auth_code("service:fixture", args.as_object().unwrap())
            .is_ok()
    );
}

#[test]
fn rust_ax_claim_blocks_python_after_relabel_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("fixture_rs_to_py.db");
    {
        let mut b = Broker::new(Store::open_with_key(&db, &[b'x'; 32]).unwrap()).unwrap();
        b.create_agent("service:fixture").unwrap();
        b.enable_trusted_local("service:fixture").unwrap();
        b.add_source("messages", "messages", "Fixture").unwrap();
        let snapshot = format!(
            "@a1 statictext \"Care, Care verification code is {}, Now\"",
            "71".repeat(3)
        );
        b.set_memory_texts(
            agent_autofill_rs::messages_adapter::parse_ax_messages_snapshot(&snapshot, None),
        );
        let args = json!({"target_origin":"https://care.test","purpose":"login","wait_seconds":0,"delivery":"fmu"});
        // Default legacy-compatible file store refuses AX before consumption (0 markers, 0 audits).
        assert!(matches!(
            b.request_messages_auth_code("service:fixture", args.as_object().unwrap()),
            Err(agent_autofill_rs::error::BrokerError::AuthCode { reason, .. }) if reason == "otp_timestamp_unavailable"
        ));
        assert_eq!(b.store().count("otp-consumed").unwrap(), 0);
        b.store().enable_stable_ax_only().unwrap();
        assert!(
            b.request_messages_auth_code("service:fixture", args.as_object().unwrap())
                .unwrap()["handle"]
                .is_string()
        );
        assert_eq!(b.store().count("otp-consumed").unwrap(), 6);
    }
    run_python(
        r#"
import sys
from datetime import datetime
from agent_autofill.storage import Store
from agent_autofill.service import Broker, AuthCodeError
from agent_autofill.messages_adapter import parse_ax_messages_snapshot
b = Broker(Store(sys.argv[1], key=b"x"*32))
now_local = datetime.now().astimezone()
h12 = now_local.hour % 12 or 12
mer = "am" if now_local.hour < 12 else "pm"
for label in ("Just now", now_local.strftime("%H:%M"), f"{h12}:{now_local.minute:02d} {mer}", f"{h12}:{now_local.minute:02d}  {mer.upper()}"):
    b.texts = parse_ax_messages_snapshot(
        '@a3 statictext "Care, Pinned, Care verification code is ' + "71"*3 + f', {label}"',
        now=now_local,
    )
    try:
        b.request_messages_auth_code("service:fixture", target_origin="https://care.test",
                                     purpose="login", wait_seconds=0, delivery="fmu")
    except AuthCodeError as err:
        assert err.reason == "otp_consumed", err.reason
    else:
        raise AssertionError(f"expected otp_consumed for {label}")
assert b.store.count("otp-consumed") == 9
b.texts = parse_ax_messages_snapshot(
    '@a4 statictext "Care, Care verification code is ' + "78"*3 + ', Now"',
    now=now_local,
)
out = b.request_messages_auth_code("service:fixture", target_origin="https://care.test",
                                   purpose="login", wait_seconds=0, delivery="fmu")
assert out["handle"].startswith("afh_v1_")
"#,
        &[db.to_str().unwrap()],
    );
}

#[test]
fn python_created_vault_is_fully_readable_and_queryable_in_rust() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("py_to_rs.sqlite3");
    let raw_key = b"0123456789abcdef0123456789abcdef";

    let py_seed = r#"
import json, sys
from agent_autofill.storage import Store
from agent_autofill.service import Broker
from agent_autofill.context_memory import ContextMemory

db_path = sys.argv[1]
key = b"0123456789abcdef0123456789abcdef"
store = Store(db_path, key=key)
broker = Broker(store)
broker.add_source("personal-mail", "email", "Personal Mail")
broker.put_profile(
    "chrome_first_name",
    "identity",
    "First name",
    "Grace",
    provenance={
        "source": "chrome-structured-address",
        "source_profile_id": "Default",
        "source_guid": "guid-grace-1",
        "field_type": "first_name",
    },
)
broker.put_profile(
    "chrome_street",
    "address",
    "Street address",
    "100 Compiler Ln",
    provenance={
        "source": "chrome-structured-address",
        "source_profile_id": "Default",
        "source_guid": "guid-grace-1",
        "field_type": "street",
    },
)
broker.put_credential(
    "github-login",
    "GitHub",
    "https://github.com/login",
    "grace@example.test",
    "py-vault-secret-pw!99",
    note="2FA enabled",
)
broker.put_payment_card(
    "amex-gold",
    "Amex Gold",
    "378282246310005",
    "11",
    "2028",
    security_code="4321",
    network="Amex",
    hint="dining",
    is_default=True,
)
token = broker.create_agent("service:py-seeded")
broker.enable_trusted_local("service:py-seeded")
broker.grant("service:py-seeded", "profile.write", "*", "https://checkout.example.test", "checkout", 600)
ContextMemory(broker).write(
    "service:py-seeded",
    kind="bundle",
    record_id="grace-home",
    expected_revision=0,
    target_origin="https://checkout.example.test",
    purpose="checkout",
    confirmed=True,
    data={
        "fields": {"first_name": "chrome_first_name", "street": "chrome_street"},
        "subject": "self",
        "role": "shipping",
        "currentness": "current",
        "title": "Grace Home",
    },
)
groups = broker.list_profile_groups()
store.db.close()
print(json.dumps({"token": token, "group_id": groups[0]["group_id"]}))
"#;
    let out = run_python(py_seed, &[db_path.to_str().unwrap()]);
    let seeded: Value = serde_json::from_str(out.trim()).unwrap();
    let py_token = seeded["token"].as_str().unwrap().to_string();
    let py_group_id = seeded["group_id"].as_str().unwrap().to_string();

    // Now open the exact Python-created SQLite vault in Rust with zero migration!
    let rs_store = Store::open_with_key(&db_path, raw_key).unwrap();
    let rs_broker = Broker::new(rs_store).unwrap();

    // Agent auth matches Python-created token hash.
    assert!(
        rs_broker
            .authenticate_agent("service:py-seeded", Some(&py_token))
            .unwrap()
    );
    assert!(rs_broker.is_trusted_local("service:py-seeded").unwrap());

    // Exact same group_id hash!
    let rs_groups = rs_broker.list_profile_groups().unwrap();
    assert_eq!(rs_groups.len(), 1);
    assert_eq!(rs_groups[0]["group_id"], py_group_id);

    // Run MCP tool calls in Rust against Python's data.
    let mut target = ServerTarget::direct(
        rs_broker,
        Some(("service:py-seeded".to_string(), py_token)),
    );

    let call = |t: &mut ServerTarget, name: &str, args: Value| -> Value {
        let resp = handle_jsonrpc_line(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string(),
            t,
        )
        .unwrap();
        assert!(resp.get("error").is_none(), "error on {name}: {resp}");
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };

    let sources = call(&mut target, "list_sources", json!({}));
    assert_eq!(sources[0]["source_id"], "personal-mail");

    let prof = call(
        &mut target,
        "request_profile_fields",
        json!({"group_id": py_group_id, "field_ids": ["first_name", "street"]}),
    );
    assert_eq!(prof["chrome_first_name"]["value"], "Grace");
    assert_eq!(prof["chrome_street"]["value"], "100 Compiler Ln");

    let cred = call(
        &mut target,
        "request_credential_fields",
        json!({"credential_id": "github-login", "field_ids": ["username", "password", "note"]}),
    );
    assert_eq!(cred["username"], "grace@example.test");
    assert_eq!(cred["password"], "py-vault-secret-pw!99");
    assert_eq!(cred["note"], "2FA enabled");

    let fin_match = call(
        &mut target,
        "match_financial_records",
        json!({"card_suffix": "10005"}),
    );
    assert_eq!(fin_match[0]["record_id"], "amex-gold");
    let fin_read = call(
        &mut target,
        "request_financial_fields",
        json!({"record_id": "amex-gold", "field_ids": ["card_number", "security_code"]}),
    );
    assert_eq!(fin_read["card_number"], "378282246310005");
    assert_eq!(fin_read["security_code"], "4321");

    let ctx = call(
        &mut target,
        "get_task_context",
        json!({
            "target_origin": "https://checkout.example.test",
            "purpose": "checkout",
            "requested_fields": ["first_name", "street"],
            "subject": "self",
            "role": "shipping"
        }),
    );
    assert_eq!(ctx["status"], "ready");
    assert_eq!(ctx["selected_bundle_id"], "grace-home");

    // Verify Rust decrypted Python's sealed audit log too.
    if let ServerTarget::Direct { ref broker, .. } = target {
        let audits = broker.store().audits().unwrap();
        assert!(audits.iter().any(|a| a["operation"] == "context.write"));
        assert!(audits.iter().any(|a| a["operation"] == "financial.read"));
        let dump = serde_json::to_string(&audits).unwrap();
        assert!(!dump.contains("378282246310005"));
        assert!(!dump.contains("py-vault-secret-pw!99"));
    }
}

#[test]
fn rust_created_vault_is_fully_readable_and_consumable_in_python() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("rs_to_py.sqlite3");
    let raw_key = b"fedcba9876543210fedcba9876543210";

    let rs_store = Store::open_with_key(&db_path, raw_key).unwrap();
    let mut rs_broker = Broker::new(rs_store).unwrap();
    rs_broker.add_source("work", "email", "Work Email").unwrap();
    let rs_token = rs_broker.create_agent("service:rs-seeded").unwrap();
    rs_broker.enable_trusted_local("service:rs-seeded").unwrap();
    rs_broker
        .grant(
            "service:rs-seeded",
            "profile.write",
            "*",
            Some("https://portal.example.test"),
            Some("onboarding"),
            600,
        )
        .unwrap();

    let token_str = rs_token.expose().to_string();
    let mut target = ServerTarget::direct(
        rs_broker,
        Some(("service:rs-seeded".to_string(), token_str.clone())),
    );

    let call = |t: &mut ServerTarget, name: &str, args: Value| -> Value {
        let resp = handle_jsonrpc_line(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string(),
            t,
        )
        .unwrap();
        assert!(resp.get("error").is_none(), "error on {name}: {resp}");
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };

    call(
        &mut target,
        "write_records",
        json!({
            "target_origin": "https://portal.example.test",
            "purpose": "onboarding",
            "confirmed": true,
            "entries": [
                {
                    "record_type": "profile",
                    "field_id": "work_email",
                    "category": "contact",
                    "display_name": "Work email",
                    "value": "rust@example.test"
                },
                {
                    "record_type": "financial",
                    "record_id": "corp-visa",
                    "kind": "payment_card",
                    "display_name": "Corp Visa",
                    "is_default": true,
                    "values": {
                        "card_number": "4242424242424242",
                        "expiration_month": "09",
                        "expiration_year": "2030",
                        "security_code": "888"
                    }
                }
            ]
        }),
    );

    let generated = call(
        &mut target,
        "generate_and_store_password",
        json!({
            "origin": "https://portal.example.test/signup",
            "username": "rust@example.test",
            "confirmed": true,
            "length": 22
        }),
    );
    let fill_handle = generated["fill_handoff"]["handle"].as_str().unwrap().to_string();

    call(
        &mut target,
        "write_context",
        json!({
            "kind": "bundle",
            "record_id": "work-contact",
            "expected_revision": 0,
            "target_origin": "https://portal.example.test",
            "purpose": "onboarding",
            "confirmed": true,
            "data": {
                "fields": {"email": "work_email"},
                "subject": "self",
                "role": "work",
                "currentness": "current",
                "title": "Work Contact"
            }
        }),
    );

    // Close Rust store cleanly before handing to Python.
    drop(target);

    let py_verify = r#"
import json, sys
from agent_autofill.storage import Store
from agent_autofill.service import Broker
from agent_autofill.context_memory import ContextMemory

db_path, token, handle = sys.argv[1], sys.argv[2], sys.argv[3]
key = b"fedcba9876543210fedcba9876543210"
store = Store(db_path, key=key)
broker = Broker(store)

assert broker.authenticate_agent("service:rs-seeded", token)
assert broker.list_sources()[0]["source_id"] == "work"

prof = broker.request_profile_fields("service:rs-seeded", ["work_email"])
assert prof["work_email"]["value"] == "rust@example.test"

fin = broker.match_financial_records(card_suffix="4242")
assert len(fin) == 1 and fin[0]["record_id"] == "corp-visa"
fin_vals = broker.request_financial_fields("service:rs-seeded", "corp-visa", ["card_number", "security_code"])
assert fin_vals["card_number"] == "4242424242424242"
assert fin_vals["security_code"] == "888"

# Consume the one-time extension handle generated in Rust!
consumed = broker.consume_credential_handle(handle, "service:rs-seeded", "https://portal.example.test")
assert consumed["username"] == "rust@example.test"
assert len(consumed["password"]) == 22
assert consumed["fill_mode"] == "signup"
assert consumed["dual_save_chrome"] is True

ctx = ContextMemory(broker).retrieve(
    "service:rs-seeded",
    target_origin="https://portal.example.test",
    purpose="onboarding",
    requested_fields=["email"],
    subject="self",
    role="work",
)
assert ctx["status"] == "ready"
assert ctx["selected_bundle_id"] == "work-contact"

audits = store.audits()
assert len(audits) >= 3
assert consumed["password"] not in json.dumps(audits)
store.db.close()
print("PY_VERIFY_OK")
"#;
    let out = run_python(py_verify, &[db_path.to_str().unwrap(), &token_str, &fill_handle]);
    assert_eq!(out.trim(), "PY_VERIFY_OK");
}

#[test]
fn keychain_vault_v1_json_wire_format_is_bidirectional_with_python() {
    // 1. Rust writes vault:v1 JSON via KeyringProvider -> Python KeyringProvider reads exact bytes.
    let backend = Arc::new(MemoryKeychain::new());
    let rs_provider = KeyringProvider::with_backend(DEFAULT_SERVICE, backend.clone());
    let rs_db_key = rs_provider.load_or_create("/tmp/wire-compat.sqlite3").unwrap();
    rs_provider
        .set_secret("local-agent:v1:deadbeef", b"rust-service-token")
        .unwrap();

    let snap = backend.snapshot();
    let rs_vault_json = snap
        .get(&(DEFAULT_SERVICE.to_string(), VAULT_ACCOUNT.to_string()))
        .unwrap();

    let py_check = r#"
import json, sys
from agent_autofill.storage import KeyringProvider

class MemKC:
    def __init__(self, vault_json):
        self.v = {("agent-autofill", "vault:v1"): vault_json}
    def get_password(self, s, a):
        return self.v.get((s, a))
    def set_password(self, s, a, val):
        self.v[(s, a)] = val

kc = MemKC(sys.argv[1])
prov = KeyringProvider(backend=kc)
db_key = prov.load("/tmp/wire-compat.sqlite3")
assert db_key is not None and len(db_key) == 32
assert prov.get_secret("local-agent:v1:deadbeef") == b"rust-service-token"
prov.set_secret("imap:v1:py", b"python-secret-value")
print(json.dumps({
    "db_key_hex": db_key.hex(),
    "updated_vault": kc.v[("agent-autofill", "vault:v1")],
}))
"#;
    let out = run_python(py_check, &[rs_vault_json]);
    let parsed: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(parsed["db_key_hex"].as_str().unwrap(), hex::encode(rs_db_key.expose()));

    // 2. Python writes updated vault:v1 JSON -> Rust KeyringProvider reads Python's secret!
    let updated_vault = parsed["updated_vault"].as_str().unwrap();
    let backend2 = Arc::new(MemoryKeychain::new());
    backend2.insert_raw(DEFAULT_SERVICE, VAULT_ACCOUNT, updated_vault);
    let rs_provider2 = KeyringProvider::with_backend(DEFAULT_SERVICE, backend2);
    let py_secret = rs_provider2.get_secret("imap:v1:py").unwrap().unwrap();
    assert_eq!(py_secret.expose(), b"python-secret-value");
    assert_eq!(
        rs_provider2
            .load("/tmp/wire-compat.sqlite3")
            .unwrap()
            .unwrap()
            .expose(),
        rs_db_key.expose()
    );
}

#[test]
fn selected_export_is_readable_and_save_back_requires_approval() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.db");
    let seed = r#"
import json, sys
from pathlib import Path
from agent_autofill.importers import import_bitwarden
from agent_autofill.service import Broker
from agent_autofill.storage import Store
db = Path(sys.argv[1])
b = Broker(Store(db, key=b"x"*32))
token = b.create_agent("service:fixture")
b.enable_trusted_local("service:fixture")
export = db.with_suffix(".json")
export.write_text(json.dumps({"items": [
    {"type": 1, "name": "Fixture", "login": {
        "username": "sample", "password": "synthetic-only",
        "totp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "uris": [{"uri": "https://provider.test"}, {"uri": "https://portal.test/signin"}]}},
    {"type": 4, "name": "Guardian", "persona": "guardian", "identity": {"firstName": "Fixture"}}
]}))
result = import_bitwarden(export, b)
assert result["added"] == 2
print(json.dumps([token, b.list_credentials()[0]["credential_id"],
    b.store.db.execute("select key from kv where namespace='profile'").fetchone()[0]]))
"#;
    let ids: Vec<String> = serde_json::from_str(&run_python(seed, &[db.to_str().unwrap()])).unwrap();
    let open = || Store::open_with_key(&db, &[b'x'; 32]).unwrap();
    let store = open();
    let profile = store.get("profile", &ids[2]).unwrap().unwrap();
    assert_eq!(profile["persona"], "guardian");
    let broker = Broker::new(store).unwrap();
    let params = json!({"target_origin": "https://portal.test"});
    let rows = broker.match_credentials(params.as_object().unwrap()).unwrap();
    assert_eq!(rows[0]["match"], "linked-origin");
    assert_eq!(rows[0]["has_totp"], true);
    let agent = "service:fixture";
    let mut target = ServerTarget::direct(broker, Some((agent.into(), ids[0].clone())));
    let origin = "https://provider.test";
    let mut save = |confirmed: bool, site: &str| {
        let request = json!({"id":1, "method":"tools/call", "params":{
            "name":"request_credential_use", "arguments":{
                "credential_id":ids[1], "target_origin":site, "purpose":"save",
                "fill_mode":"chrome_save", "confirmed":confirmed
            }
        }});
        handle_jsonrpc_line(&request.to_string(), &mut target).unwrap()
    };
    assert!(save(false, origin).get("error").is_some());
    assert!(save(true, "https://other.provider.test").get("error").is_some());
    let response = save(true, origin);
    assert!(!response.to_string().contains("synthetic-only"));
    let result: Value =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let receiver = Broker::new(open()).unwrap();
    let handle = result["handle"].as_str().unwrap();
    let approved = receiver.consume_credential_handle(handle, agent, Some(origin)).unwrap();
    assert_eq!(approved["fill_mode"], "chrome_save");
    assert_eq!(approved["password"], "synthetic-only");
    assert!(receiver.consume_credential_handle(handle, agent, Some(origin)).is_err());
    assert!(!json!(receiver.store().audits().unwrap()).to_string().contains("synthetic-only"));
}
