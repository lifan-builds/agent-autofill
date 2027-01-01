// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
use agent_autofill_rs::{
    broker::Broker,
    email_mime::EmailMessage,
    error::CredentialStoreError,
    handles,
    keychain::{KeychainBackend, KeyringProvider, MemoryKeychain, VAULT_ACCOUNT},
    local::connect_service,
    mcp::{Profile, ServerTarget, SharedVaults, dispatch_tool, handle_jsonrpc_line},
    messages_adapter::TextMessage,
    storage::Store,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::MetadataExt,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
use zeroize::Zeroizing;

const SITE: &str = "https://care.test";
const SERVICE: &str = "service:fixture";

#[test]
fn handles_cover_all_sources_and_never_enter_the_audit() {
    let mut b = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
    let token = b.create_agent(SERVICE).unwrap();
    b.enable_trusted_local(SERVICE).unwrap();
    let run = |b: &Broker, name: &str, args: Value| {
        dispatch_tool(
            b,
            name,
            args.as_object().unwrap().clone(),
            Some((SERVICE, token.expose())),
        )
        .unwrap()
    };
    let uri = "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    run(
        &b,
        "write_records",
        json!({"entries":[
        {"record_type":"credential","record_id":"primary","origin":SITE,"username":"fixture","password":"synthetic-password","name":"Test","totp_uri":uri},
        {"record_type":"financial","record_id":"card","kind":"payment_card","display_name":"Card","values":{"card_number":"4242424242424242","expiration_month":"03","expiration_year":"2099"}}
    ],"confirmed":true,"target_origin":SITE,"purpose":"login"}),
    );
    for tool in ["list_credentials", "match_credentials"] {
        let results = run(&b, tool, json!({"target_origin":SITE}));
        assert!(results[0]["has_totp"] == true && !results.to_string().contains("otpauth"));
    }
    let row = run(
        &b,
        "match_form_fields",
        json!({"fields":[{"autocomplete":"username webauthn","label":"Username"}]}),
    );
    assert_eq!(row[0]["passkey_handoff"]["detected"], true);
    b.store()
        .put(
            "connection",
            "mail",
            &json!({"kind":"imap","username":"fixture@inbox.test"}),
        )
        .unwrap();
    b.store()
        .put(
            "otp-sender-alias",
            &hex::encode(Sha256::digest(SITE)),
            &json!({
                "origin":SITE,"sender_domains":["notices.test"],"brands":["example brand"]
            }),
        )
        .unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    for (id, (tool, extra, field)) in [
        (
            "request_credential",
            json!({"credential_id":"primary"}),
            "password",
        ),
        (
            "request_financial_fields",
            json!({"record_id":"card","field_ids":["card_number"]}),
            "card_number",
        ),
        (
            "request_totp_code",
            json!({"credential_id":"primary"}),
            "code",
        ),
        ("request_auth_code", json!({"account_id":"mail"}), "code"),
        (
            "request_auth_code_for_recipient",
            json!({"recipient":"fixture@inbox.test"}),
            "code",
        ),
        ("request_messages_auth_code", json!({}), "code"),
        (
            "request_otp",
            json!({"channels":["messages","email"]}),
            "code",
        ),
        ("request_otp", json!({}), "code"),
    ]
    .into_iter()
    .enumerate()
    {
        b.set_memory_emails(
            "mail",
            vec![EmailMessage {
                sender: "sender@notices.test".into(),
                subject: "Verification".into(),
                body: "Your code is 123456".into(),
                message_id: id.to_string(),
                account_id: "mail".into(),
                received_at: Some(now.clone()),
            }],
        );
        b.set_memory_texts(vec![TextMessage {
            message_id: id.to_string(),
            conversation_id: "test".into(),
            sender: "Example Brand".into(),
            body: "Your code is 234567".into(),
            sent_at: Some(now.clone()),
        }]);
        let mut args =
            json!({"target_origin":SITE,"purpose":"login","delivery":"fmu","wait_seconds":0});
        args.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let issued = run(&b, tool, args);
        assert_eq!(issued.as_object().unwrap().len(), 3);
        let key = issued["handle"].as_str().unwrap();
        assert!(key.starts_with("afh_v1_"));
        assert_eq!(
            handles::redeem(key, SITE, "http://care.test").err(),
            Some("origin_mismatch")
        );
        assert_eq!(
            handles::redeem(key, "https://sub.care.test", SITE).err(),
            Some("origin_mismatch")
        );
        let bytes = handles::redeem(key, SITE, SITE).unwrap();
        let data: Value = serde_json::from_slice(&bytes).unwrap();
        let secret = data[field].as_str().unwrap();
        assert!(!secret.is_empty() && !issued.to_string().contains(secret));
        if id == 6 {
            assert!(secret == "234567")
        }
        let audit = json!(b.store().audits().unwrap()).to_string();
        assert!(!audit.contains(key) && !audit.contains(uri));
        assert_eq!(
            handles::redeem(key, SITE, SITE).err(),
            Some("handle_consumed")
        );
    }
}

#[test]
fn stale_sms_does_not_hide_authorized_email() {
    let mut b = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
    b.create_agent(SERVICE).unwrap();
    b.enable_trusted_local(SERVICE).unwrap();
    b.add_source("mail", "email", "Fixture").unwrap();
    let now = chrono::Utc::now();
    b.set_memory_texts(vec![TextMessage {
        message_id: "old".into(),
        conversation_id: "thread".into(),
        sender: "Care".into(),
        body: format!("Care verification code is {}", "71".repeat(3)),
        sent_at: Some((now - chrono::Duration::seconds(400)).to_rfc3339()),
    }]);
    b.set_memory_emails(
        "mail",
        vec![EmailMessage {
            message_id: "fresh".into(),
            account_id: "mail".into(),
            sender: "notice@care.test".into(),
            subject: "Verification".into(),
            body: format!("Your code is {}", "72".repeat(3)),
            received_at: Some(now.to_rfc3339()),
        }],
    );
    let request = |channels: Value| {
        let args =
            json!({"target_origin":SITE,"purpose":"login","wait_seconds":0,"channels":channels});
        b.request_otp(SERVICE, args.as_object().unwrap())
    };
    assert!(matches!(request(json!(["messages"])),
        Err(agent_autofill_rs::error::BrokerError::AuthCode { reason, .. }) if reason == "otp_stale"));
    let delivered = request(json!(["messages", "email"])).unwrap();
    assert_eq!(delivered["provenance"]["source"], "email");
}

#[derive(Default)]
struct CountingKeychain(MemoryKeychain, AtomicUsize);
impl KeychainBackend for CountingKeychain {
    fn get_password(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
        assert_eq!(account, VAULT_ACCOUNT);
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.get_password(service, account)
    }
    fn set_password(
        &self,
        service: &str,
        account: &str,
        password: &str,
    ) -> Result<(), CredentialStoreError> {
        self.0.set_password(service, account, password)
    }
}

#[test]
fn ten_warm_sessions_open_the_vault_once() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.db").to_str().unwrap().to_owned();
    let backend = Arc::new(CountingKeychain::default());
    let provider = || Arc::new(KeyringProvider::with_backend("synthetic", backend.clone()));
    let setup = provider();
    for name in ["left", "right"] {
        connect_service(name, Some(&db), Some(setup.clone())).unwrap();
    }
    backend.1.store(0, Ordering::SeqCst);
    let keyring = provider();
    let pool = Arc::new(SharedVaults::default());
    thread::scope(|scope| {
        for i in 0..10 {
            let service = if i % 2 == 0 { "left" } else { "right" };
            let mut target = ServerTarget::lazy(
                Profile::Core,
                Some(db.clone()),
                None,
                Some(service.into()),
                Some(keyring.clone()),
            );
            if let ServerTarget::Lazy { shared, .. } = &mut target {
                *shared = Some(pool.clone())
            }
            scope.spawn(move ||{
                let req=json!({"id":1,"method":"tools/call","params":{"name":"write_records","arguments":{
                    "confirmed":true,"purpose":"fixture","target_origin":SITE,"entries":[
                        {"record_type":"profile","record_id":format!("field-{i}"),"category":"contact","display_name":"Field","value":"Test"}]}}});
                let out=handle_jsonrpc_line(&req.to_string(),&mut target).unwrap();
                assert!(out.get("result").is_some(),"{out}");
                let ServerTarget::Lazy{opened_conn:Some(conn),..}=target else{panic!()};
                assert_eq!(conn.agent_id,format!("service:{service}"));
            });
        }
    });
    assert_eq!(backend.1.load(Ordering::SeqCst), 1);
}

#[test]
fn shared_daemon_redeems_python_handles_and_reloads_in_place() {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    let binary = home.path().join("broker");
    fs::copy(env!("CARGO_BIN_EXE_agent-autofill-rs"), &binary).unwrap();
    let command = || {
        let mut c = Command::new(&binary);
        c.env("HOME", home.path()).env_remove("AGENT_AUTOFILL_METRICS_PATH");
        c
    };
    let mut children: Vec<_> = (0..10)
        .map(|_| {
            command()
                .args(["serve", "--service", "fixture"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let ping = |child: &mut std::process::Child| {
        writeln!(
            child.stdin.as_mut().unwrap(),
            "{}",
            json!({"id":1,"method":"ping"})
        )
        .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(serde_json::from_str::<Value>(&line).unwrap()["result"].is_object());
    };
    for child in &mut children {
        ping(child)
    }
    let health = || {
        let out = command().args(["daemon", "health"]).output().unwrap();
        assert!(out.status.success());
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let pid = health()["pid"].as_i64().unwrap() as i32;
    struct Cleanup(i32);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            unsafe {
                libc::kill(self.0, libc::SIGTERM);
            }
        }
    }
    let _cleanup = Cleanup(pid);
    for child in &mut children {
        writeln!(child.stdin.as_mut().unwrap(), "{}", json!({"id": 2, "method":"tools/list"})).unwrap();
    }
    for child in &mut children {
        let mut line = String::new();
        BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["result"]["tools"].as_array().unwrap().len(), 15);
    }
    let metrics = home.path().join(".local/state/agent-autofill/metrics.jsonl");
    assert_eq!(metrics.metadata().unwrap().mode() & 0o777, 0o600);
    let lines = fs::read_to_string(&metrics).unwrap();
    assert_eq!(lines.lines().count(), 10);
    for line in lines.lines() {
        let event: Value = serde_json::from_str(line).unwrap();
        assert_eq!(event.as_object().unwrap().len(), 10);
        assert_eq!(event["op"], "tools/list");
        assert_eq!(event["outcome"], "ok");
        assert!(!line.contains("fixture"));
    }
    let sock = home.path().join(".local/state/agent-autofill/broker.sock");
    assert_eq!(sock.metadata().unwrap().mode() & 0o777, 0o600);
    let py=Command::new("python3").arg("-c").arg(r#"
import http.client, json, socket
from pathlib import Path
from agent_autofill.handles import Handles
origin="https://care.test"
result=Handles(shared=True).issue(origin, {"password":"synthetic-password"})
assert "synthetic-password" not in json.dumps(result)
def request(doc):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(str(Path.home()/".local/state/agent-autofill/broker.sock"))
        body=json.dumps(dict(handle=result["handle"],target_origin=origin,document_origin=doc)).encode()
        s.sendall(f"POST /v1/redeem-local HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n".encode()+body)
        r=http.client.HTTPResponse(s)
        r.begin()
        return json.loads(r.read())
assert request("https://wrong.test")["error"]=="origin_mismatch"
assert request(origin)=={"password":"synthetic-password"}
assert request(origin)["error"]=="handle_consumed"
"#).env("HOME",home.path()).current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()).output().unwrap();
    assert!(
        py.status.success(),
        "{}",
        String::from_utf8_lossy(&py.stderr)
    );
    let socket_inode = sock.metadata().unwrap().ino();
    let next = home.path().join("next");
    fs::copy(&binary, &next).unwrap();
    fs::rename(next, &binary).unwrap();
    for mut child in children {
        ping(&mut child);
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }
    assert_eq!(health()["pid"], pid);
    assert_eq!(sock.metadata().unwrap().ino(), socket_inode);
}
