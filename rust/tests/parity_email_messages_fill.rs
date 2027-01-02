// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Parity tests for 32/32 MCP tool schemas, adversarial OTP extraction,
//! macOS Messages AX Unix socket / SQLite chat.db, and loopback HTTP fill-server.

use agent_autofill_rs::broker::Broker;
use agent_autofill_rs::email_adapter::EmailAdapter;
use agent_autofill_rs::email_mime::EmailMessage;
use agent_autofill_rs::error::BrokerError;
use agent_autofill_rs::fill_server::{pair_browser, start_background};
use agent_autofill_rs::keychain::{KeyringProvider, MemoryKeychain};
use agent_autofill_rs::mcp::{Profile, ServerTarget, handle_jsonrpc_line, tools_catalog};
use agent_autofill_rs::messages_adapter::{MacMessagesAdapter, TextMessage};
use agent_autofill_rs::storage::Store;
use chrono::{Duration, Local, Utc};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn rpc(target: &mut ServerTarget, req: Value) -> Value {
    handle_jsonrpc_line(&req.to_string(), target).expect("expected jsonrpc response")
}

fn call_tool(target: &mut ServerTarget, id: i64, name: &str, args: Value) -> Value {
    let resp = rpc(
        target,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args}
        }),
    );
    assert!(resp.get("error").is_none(), "tool {name} failed: {resp}");
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[test]
fn mcp_tools_list_matches_python_catalog_32_of_32_exactly() {
    let py_out = Command::new("python3")
        .arg("-c")
        .arg("import json; from agent_autofill.catalog import TOOLS; print(json.dumps(TOOLS))")
        .current_dir(repo_root())
        .output()
        .expect("failed to query Python catalog");
    assert!(
        py_out.status.success(),
        "python catalog failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    let py_tools: Vec<Value> = serde_json::from_slice(&py_out.stdout).unwrap();
    assert_eq!(py_tools.len(), 32, "expected 32 Python MCP tools");

    let rs_tools = tools_catalog().as_array().unwrap().clone();
    assert_eq!(rs_tools.len(), 32, "expected 32 Rust MCP tools");

    for (idx, (py_tool, rs_tool)) in py_tools.iter().zip(rs_tools.iter()).enumerate() {
        assert_eq!(
            rs_tool["name"], py_tool["name"],
            "tool name mismatch at index {idx}"
        );
        assert_eq!(
            rs_tool["description"], py_tool["description"],
            "tool description mismatch for {}",
            py_tool["name"]
        );
        assert_eq!(
            rs_tool["inputSchema"], py_tool["inputSchema"],
            "tool inputSchema mismatch for {}",
            py_tool["name"]
        );
        assert_eq!(
            rs_tool.get("annotations"),
            py_tool.get("annotations"),
            "tool annotations mismatch for {}",
            py_tool["name"]
        );
    }

    let core = Command::new("python3")
        .arg("-c")
        .arg("import json; from agent_autofill.catalog import core_tools; print(json.dumps(core_tools()))")
        .current_dir(repo_root())
        .output()
        .unwrap();
    assert!(core.status.success());
    let mut target = ServerTarget::lazy(Profile::Core, None, None, None, None);
    let frame = rpc(&mut target, json!({"id": 2, "method": "tools/list"}));
    assert_eq!(frame["result"]["tools"], serde_json::from_slice::<Value>(&core.stdout).unwrap());
    let full = json!({"jsonrpc": "2.0", "id": 2, "result": {"tools": py_tools}});
    assert!(frame.to_string().len() <= full.to_string().len() * 38 / 100);

    // Also verify compiled binary stdio `tools/list` matches Python `agent_autofill.server` live.
    let bin = env!("CARGO_BIN_EXE_agent-autofill-rs");
    let mut rs_child = Command::new(bin)
        .args(["serve", "--profile", "full"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn agent-autofill-rs");
    {
        let mut stdin = rs_child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        )
        .unwrap();
    }
    let rs_out = rs_child.wait_with_output().unwrap();
    assert!(rs_out.status.success());
    let rs_rpc: Value = serde_json::from_slice(&rs_out.stdout).unwrap();
    assert_eq!(rs_rpc["result"]["tools"], Value::Array(py_tools));
}

struct TestInbox {
    lookbacks: Mutex<Vec<i64>>,
    delivery: fn(usize) -> Result<Vec<EmailMessage>, BrokerError>,
}

impl EmailAdapter for TestInbox {
    fn recent(&self, lookback: i64) -> Result<Vec<EmailMessage>, BrokerError> {
        let mut reads = self.lookbacks.lock().unwrap();
        reads.push(lookback);
        (self.delivery)(reads.len())
    }

    fn check_connection(&self) -> Result<(), BrokerError> {
        unreachable!()
    }

    fn search(&self, _: &str, _: usize) -> Result<Vec<EmailMessage>, BrokerError> {
        unreachable!()
    }

    fn get(&self, _: &str) -> Result<EmailMessage, BrokerError> {
        unreachable!()
    }
}

fn otp_target(
    delivery: fn(usize) -> Result<Vec<EmailMessage>, BrokerError>,
) -> (ServerTarget, Arc<TestInbox>) {
    let inbox = Arc::new(TestInbox {
        lookbacks: Mutex::new(Vec::new()),
        delivery,
    });
    let mut broker = Broker::new(Store::open_in_memory(Some(&[b'a'; 32])).unwrap()).unwrap();
    let token = broker.create_agent("reader").unwrap();
    broker
        .register_email_adapter("mail", inbox.clone(), None)
        .unwrap();
    broker
        .store()
        .put(
            "connection",
            "mail",
            &json!({
                "kind":"gmail", "username":"user@example.test"
            }),
        )
        .unwrap();
    broker
        .grant(
            "reader",
            "email.otp",
            "mail",
            Some("https://example.test"),
            Some("login"),
            60,
        )
        .unwrap();
    let target = ServerTarget::direct(broker, Some(("reader".into(), token.expose().into())));
    (target, inbox)
}

fn otp_message() -> EmailMessage {
    EmailMessage {
        message_id: "delayed".into(),
        account_id: "mail".into(),
        sender: "otp@example.test".into(),
        subject: "Verification".into(),
        body: "Your code is 123456".into(),
        received_at: Some(Utc::now().to_rfc3339()),
    }
}

fn email_otp(target: &mut ServerTarget, mut args: Value) -> Value {
    let name = if args.get("recipient").is_some() {
        "request_auth_code_for_recipient"
    } else {
        "request_auth_code"
    };
    args["target_origin"] = json!("https://example.test");
    args["purpose"] = json!("login");
    args["max_age_seconds"] = json!(600);
    rpc(
        target,
        json!({"id":1, "method":"tools/call", "params":{"name":name,"arguments":args}}),
    )
}

#[test]
fn email_otp_single_retry_delivers_once() {
    let (mut target, inbox) = otp_target(|n| Ok(if n == 1 { vec![] } else { vec![otp_message()] }));
    let args = json!({"recipient":"user@example.test"});
    let reply = email_otp(&mut target, args.clone());
    let result: Value =
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(result["code"] == "123456");
    assert_eq!(result["provenance"]["account_id"], "mail");
    assert_eq!(result["provenance"]["message_id"], "delayed");
    assert_eq!(*inbox.lookbacks.lock().unwrap(), [1200, 1200]);
    let replay = email_otp(&mut target, args);
    assert_eq!(replay["error"]["reason"], "otp_consumed");
    assert!(!replay.to_string().contains("123456"));
    assert_eq!(*inbox.lookbacks.lock().unwrap(), [1200, 1200, 1200]);
    let ServerTarget::Direct { broker, .. } = target else {
        unreachable!()
    };
    assert_eq!(broker.store().count("otp-consumed").unwrap(), 1);
    assert!(
        !json!(broker.store().audits().unwrap())
            .to_string()
            .contains("123456")
    );
}

#[test]
fn email_otp_single_retry_stops_after_two_misses() {
    let (mut target, inbox) = otp_target(|_| Ok(vec![]));
    let reply = email_otp(&mut target, json!({"account_id":"mail","wait_seconds":1}));
    assert_eq!(reply["error"]["reason"], "otp_not_found");
    assert_eq!(*inbox.lookbacks.lock().unwrap(), [1200, 1200]);
    assert!(
        reply["error"]["next_action"]
            .as_str()
            .unwrap()
            .starts_with("Stop")
    );
}

#[test]
fn email_otp_does_not_retry_scope_or_adapter_errors() {
    let (mut target, inbox) = otp_target(|_| Err(BrokerError::EmailAdapter("offline".into())));
    let unknown = email_otp(&mut target, json!({"recipient":"other@example.test"}));
    assert_eq!(unknown["error"]["type"], "BrokerError");
    let denied = email_otp(&mut target, json!({"account_id":"other"}));
    assert_eq!(denied["error"]["type"], "AuthorizationError");
    let failed = email_otp(&mut target, json!({"account_id":"mail"}));
    assert_eq!(failed["error"]["type"], "IMAPAdapterError");
    assert_eq!(*inbox.lookbacks.lock().unwrap(), [1200]);

    let (mut target, inbox) = otp_target(|_| {
        Ok(vec![EmailMessage {
            sender: "otp@other.test".into(),
            ..otp_message()
        }])
    });
    let mismatch = email_otp(&mut target, json!({"account_id":"mail"}));
    assert_eq!(mismatch["error"]["reason"], "otp_service_mismatch");
    assert!(!mismatch.to_string().contains("123456"));
    assert_eq!(*inbox.lookbacks.lock().unwrap(), [1200]);
}

#[test]
fn email_otp_retry_enforces_freshness() {
    let (mut target, inbox) = otp_target(|n| {
        if n == 1 {
            return Ok(vec![]);
        }
        Ok(vec![EmailMessage {
            received_at: Some((Utc::now() - Duration::seconds(610)).to_rfc3339()),
            ..otp_message()
        }])
    });
    let reply = email_otp(&mut target, json!({"recipient":"user@example.test"}));
    assert_eq!(reply["error"]["reason"], "otp_stale");
    assert_eq!(*inbox.lookbacks.lock().unwrap(), [1200, 1200]);
}

#[test]
fn email_otp_retry_rejects_other_mailboxes_and_senders() {
    let (mut target, inbox) = otp_target(|n| {
        Ok(match n {
            1 | 3 => vec![],
            2 => vec![EmailMessage {
                account_id: "other".into(),
                ..otp_message()
            }],
            _ => vec![EmailMessage {
                sender: "otp@other.test".into(),
                ..otp_message()
            }],
        })
    });
    let args = json!({"recipient":"user@example.test"});
    let wrong_mailbox = email_otp(&mut target, args.clone());
    assert_eq!(wrong_mailbox["error"]["type"], "BrokerError");
    assert_eq!(*inbox.lookbacks.lock().unwrap(), [1200, 1200]);
    let wrong_origin = email_otp(&mut target, args);
    assert_eq!(wrong_origin["error"]["reason"], "otp_service_mismatch");
    assert_eq!(*inbox.lookbacks.lock().unwrap(), [1200; 4]);
    let ServerTarget::Direct { broker, .. } = target else {
        unreachable!()
    };
    assert_eq!(broker.store().count("otp-consumed").unwrap(), 0);
}

#[test]
fn adversarial_otp_corpus_matches_python_100_percent() {
    let corpus_path = repo_root().join("tests/agent_autofill/fixtures/adversarial_otp_corpus.json");
    let corpus: Value =
        serde_json::from_str(&std::fs::read_to_string(&corpus_path).unwrap()).unwrap();

    // 1. Email OTP cases
    for case in corpus["email_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let store = Store::open_in_memory(Some(&[b'a'; 32])).unwrap();
        let mut broker = Broker::new(store).unwrap();
        let token = broker.create_agent("service:local").unwrap();
        broker.enable_trusted_local("service:local").unwrap();
        broker.add_source("mail", "email", "Synthetic Mail").unwrap();
        let received_at = (Utc::now() - Duration::seconds(case["age_seconds"].as_i64().unwrap()))
            .format("%Y-%m-%dT%H:%M:%S%.6f+00:00")
            .to_string();
        broker.set_memory_emails(
            "mail",
            vec![EmailMessage {
                message_id: id.into(),
                account_id: "mail".into(),
                sender: case["sender"].as_str().unwrap().into(),
                subject: case["subject"].as_str().unwrap().into(),
                body: case["body"].as_str().unwrap().into(),
                received_at: Some(received_at),
            }],
        );

        let mut target =
            ServerTarget::direct(broker, Some(("service:local".into(), token.expose().into())));
        let resp = rpc(
            &mut target,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "request_auth_code",
                    "arguments": {
                        "account_id": "mail",
                        "target_origin": case["target_origin"],
                        "purpose": "login",
                        "wait_seconds": 0, "origin_policy": case["origin_policy"]
                    }
                }
            }),
        );

        if case["expected_outcome"] == "code" {
            assert!(resp.get("error").is_none(), "email case {id} failed: {resp}");
            let parsed: Value =
                serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(
                parsed["code"], case["expected_code"],
                "email case {id}: {}",
                case["description"]
            );
            assert_eq!(parsed["provenance"]["message_id"], id);
        } else {
            assert_eq!(
                resp["error"]["type"], "AuthCodeError",
                "email case {id} expected AuthCodeError: {resp}"
            );
            assert_eq!(
                resp["error"]["reason"], case["expected_error_reason"],
                "email case {id}: {}",
                case["description"]
            );
            assert!(resp["error"]["next_action"].as_str().is_some_and(|s| !s.is_empty()));
        }
    }

    // 2. Messages OTP cases
    for case in corpus["messages_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let store = Store::open_in_memory(Some(&[b'b'; 32])).unwrap();
        let mut broker = Broker::new(store).unwrap();
        let token = broker.create_agent("service:local").unwrap();
        broker.enable_trusted_local("service:local").unwrap();
        broker
            .add_source("messages", "messages", "Mac Messages")
            .unwrap();
        let sent_at = (Utc::now() - Duration::seconds(case["age_seconds"].as_i64().unwrap()))
            .format("%Y-%m-%dT%H:%M:%S%.6f+00:00")
            .to_string();
        let sender = case["sender"].as_str().unwrap();
        broker.set_memory_texts(vec![TextMessage {
            message_id: id.into(),
            conversation_id: format!("SMS;-;{sender}"),
            sender: sender.into(),
            body: case["body"].as_str().unwrap().into(),
            sent_at: Some(sent_at),
        }]);

        let mut target =
            ServerTarget::direct(broker, Some(("service:local".into(), token.expose().into())));
        let resp = rpc(
            &mut target,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "request_messages_auth_code",
                    "arguments": {
                        "target_origin": case["target_origin"],
                        "purpose": "login",
                        "wait_seconds": 0, "origin_policy": case["origin_policy"]
                    }
                }
            }),
        );

        if case["expected_outcome"] == "code" {
            assert!(
                resp.get("error").is_none(),
                "messages case {id} failed: {resp}"
            );
            let parsed: Value =
                serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(
                parsed["code"], case["expected_code"],
                "messages case {id}: {}",
                case["description"]
            );
            assert_eq!(parsed["provenance"]["message_id"], id);
        } else {
            assert_eq!(
                resp["error"]["type"], "AuthCodeError",
                "messages case {id} expected AuthCodeError: {resp}"
            );
            assert_eq!(
                resp["error"]["reason"], case["expected_error_reason"],
                "messages case {id}: {}",
                case["description"]
            );
        }
    }

    // 3. AX snapshot corpus cases
    let now_local = Local::now();
    let now_12h = now_local
        .format("%I:%M %p")
        .to_string()
        .trim_start_matches('0')
        .to_string();
    let one_min_12h = (now_local - Duration::minutes(1))
        .format("%I:%M %p")
        .to_string()
        .trim_start_matches('0')
        .to_string();

    for case in corpus["ax_snapshot_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let snapshot: String = case["snapshot_lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                l.as_str()
                    .unwrap()
                    .replace("{NOW_12H}", &now_12h)
                    .replace("{ONE_MIN_AGO_12H}", &one_min_12h)
            })
            .collect::<Vec<_>>()
            .join("\n");

        let adapter = MacMessagesAdapter::new(None, Some("ax"), None, None)
            .unwrap()
            .with_snapshot_override(Arc::new(move || Ok(snapshot.clone())));
        let store = Store::open_in_memory(Some(&[b'c'; 32])).unwrap();
        let mut broker = Broker::new(store).unwrap();
        let token = broker.create_agent("service:local").unwrap();
        broker.enable_trusted_local("service:local").unwrap();
        broker
            .register_message_adapter("messages", Arc::new(adapter), Some("Mac Messages"))
            .unwrap();

        let mut target =
            ServerTarget::direct(broker, Some(("service:local".into(), token.expose().into())));
        let resp = rpc(
            &mut target,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "request_messages_auth_code",
                    "arguments": {
                        "target_origin": case["target_origin"],
                        "purpose": "login",
                        "wait_seconds": 0, "origin_policy": case["origin_policy"]
                    }
                }
            }),
        );

        if case["expected_outcome"] == "code" {
            assert!(resp.get("error").is_none(), "ax case {id} failed: {resp}");
            let parsed: Value =
                serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(
                parsed["code"], case["expected_code"],
                "ax case {id}: {}",
                case["description"]
            );
            assert!(
                parsed["provenance"]["message_id"]
                    .as_str()
                    .unwrap()
                    .starts_with("ax:")
            );
        } else {
            assert_eq!(
                resp["error"]["type"], "AuthCodeError",
                "ax case {id} expected AuthCodeError: {resp}"
            );
            assert_eq!(
                resp["error"]["reason"], case["expected_error_reason"],
                "ax case {id}: {}",
                case["description"]
            );
        }
    }
}

#[test]
fn sms_challenge_start_is_independent_of_message_age() {
    let broker = Broker::new(Store::open_in_memory(None).unwrap()).unwrap();
    let agent = "service:fixture";
    let token = broker.create_agent(agent).unwrap();
    broker.enable_trusted_local(agent).unwrap();
    let start = Utc::now() - Duration::seconds(5);
    let mut target = ServerTarget::direct(broker, Some((agent.into(), token.expose().into())));
    let mut request = json!({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"request_messages_auth_code","arguments":{
            "target_origin":"https://care.test","purpose":"login","delivery":"fmu",
            "wait_seconds":0,"max_age_seconds":105,
            "challenge_started_at":start.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        }}
    });
    for (id, brand, offset, reason) in [
        ("old", "Care", -1, "otp_stale"),
        ("foreign", "Other", 1, "otp_service_mismatch"),
        ("ax:relative", "Care", 1, "otp_timestamp_unavailable"),
        ("future", "Care", 60, "otp_not_found"),
        ("fresh", "Care", 1, ""),
    ] {
        let ServerTarget::Direct { broker, .. } = &mut target else { unreachable!() };
        broker.set_memory_texts(vec![TextMessage {
            message_id: id.into(),
            conversation_id: "thread".into(),
            sender: brand.into(),
            body: format!("{brand} verification code is {}", "71".repeat(3)),
            sent_at: Some((start + Duration::seconds(offset)).to_rfc3339()),
        }]);
        let reply = rpc(&mut target, request.clone());
        if !reason.is_empty() {
            assert_eq!(reply["error"]["reason"], reason);
            continue;
        }
        let envelope: Value =
            serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(envelope["fields"], json!(["code"]));
        assert!(envelope.get("code").is_none());
        assert_eq!(rpc(&mut target, request.clone())["error"]["reason"], "otp_consumed");
    }
    for invalid in [
        "invalid".to_owned(),
        "2026-01-01T00:00:00.0000001Z".to_owned(),
        (Utc::now() + Duration::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    ] {
        request["params"]["arguments"]["challenge_started_at"] = json!(invalid);
        assert_eq!(rpc(&mut target, request.clone())["error"]["type"], "BrokerError");
    }
}

#[test]
fn email_and_messages_mcp_tools_end_to_end_including_fmu_socket_and_chat_db() {
    let dir = tempfile::tempdir().unwrap();

    // Seed a real Unix socket mocking fmu-ax (verified via peer_auth getpeereid/LOCAL_PEERPID)
    let sock_path = dir.path().join("fmu-ax.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let ax_thread = thread::spawn(move || {
        // List, OTP, search and get all consult the AX adapter before the database.
        for _ in 0..4 {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req = String::new();
            let _ = conn.read_to_string(&mut req);
            let snap = "# Messages\n@n1 statictext \"729725, Your GitHub verification code is 847291, Now\"\n";
            let _ = conn.write_all(snap.as_bytes());
        }
    });

    // Also create a read-only chat.db SQLite file
    let chat_db = dir.path().join("chat.db");
    {
        let conn = Connection::open(&chat_db).unwrap();
        conn.execute_batch(
            "create table handle (ROWID integer primary key, id text);
             create table chat (ROWID integer primary key, guid text, display_name text, chat_identifier text);
             create table message (ROWID integer primary key, text text, attributedBody blob, handle_id integer, date integer, is_from_me integer, associated_message_type integer);
             create table chat_message_join (chat_id integer, message_id integer);",
        )
        .unwrap();
        let now_apple_ns = (Utc::now().timestamp() - 978_307_200) * 1_000_000_000;
        conn.execute("insert into handle values (1, '+14155550199')", [])
            .unwrap();
        conn.execute(
            "insert into chat values (1, 'SMS;-;+14155550199', 'Bank', '+14155550199')",
            [],
        )
        .unwrap();
        conn.execute(
            "insert into message values (7, 'Your Chase code is 192837', NULL, 1, ?1, 0, 0)",
            [now_apple_ns],
        )
        .unwrap();
        conn.execute("insert into chat_message_join values (1, 7)", [])
            .unwrap();
    }

    let store = Store::open_in_memory(Some(&[b'd'; 32])).unwrap();
    let mut broker = Broker::new(store).unwrap();
    let token = broker.create_agent("service:codex").unwrap();
    broker.enable_trusted_local("service:codex").unwrap();

    // Configure email connection metadata + in-memory emails
    broker.add_source("work-gmail", "email", "Work Gmail").unwrap();
    broker
        .store()
        .put(
            "connection",
            "work-gmail",
            &json!({
                "source_id": "work-gmail",
                "kind": "gmail",
                "auth_kind": "google_oauth",
                "label": "Work Gmail",
                "host": "gmail.googleapis.com",
                "username": "alice@example.test",
                "mailbox": "INBOX",
                "secret_name": "imap:v1:dummy"
            }),
        )
        .unwrap();
    let now_str = Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string();
    broker.set_memory_emails(
        "work-gmail",
        vec![
            EmailMessage {
                message_id: "m-otp".into(),
                account_id: "work-gmail".into(),
                sender: "OpenAI <noreply@tm.openai.com>".into(),
                subject: "Your ChatGPT code is 551234".into(),
                body: "Enter 551234 to verify your sign-in.".into(),
                received_at: Some(now_str.clone()),
            },
            EmailMessage {
                message_id: "m-link".into(),
                account_id: "work-gmail".into(),
                sender: "Acme <no-reply@acme.example>".into(),
                subject: "Verify your email".into(),
                body: "Confirm here: https://acme.example/verify?token=tok9988.".into(),
                received_at: Some(now_str),
            },
        ],
    );

    // Register AX socket adapter AND DB adapter
    // A missing fixture response must fail the test without invoking an installed FMU.
    let ax_adapter = MacMessagesAdapter::new(
        None,
        Some("ax"),
        Some(sock_path),
        Some(dir.path().join("no-fmu")),
    )
    .unwrap();
    let db_adapter =
        MacMessagesAdapter::new(Some(chat_db.to_str().unwrap()), Some("db"), None, None).unwrap();
    broker
        .register_message_adapter("mac-ax", Arc::new(ax_adapter), Some("Messages AX"))
        .unwrap();
    broker
        .register_message_adapter("mac-db", Arc::new(db_adapter), Some("Messages DB"))
        .unwrap();

    // Refuse ambiguous direction and coarse timestamps before consuming the fixture.
    let db = Connection::open(&chat_db).unwrap();
    let args = json!({
        "source_id":"mac-db", "target_origin":"https://chase.com", "purpose":"login",
        "sender":"+14155550199", "conversation_scope":"SMS;-;+14155550199", "wait_seconds":0
    });
    let sec = Utc::now().timestamp() - 978_307_200 - 2;
    let precise = sec * 1_000_000_000 + 500_000_000;
    let request = || broker.request_messages_auth_code("service:codex", args.as_object().unwrap());
    for (direction, stamp, reason) in [
        (None, precise, "otp_not_found"),
        (Some(1), precise, "otp_not_found"),
        (Some(0), sec, "otp_timestamp_unavailable"),
        (Some(0), sec * 1_000_000_000, "otp_timestamp_unavailable"),
        (Some(0), precise - 400_000_000_000, "otp_stale"),
    ] {
        db.execute("update message set is_from_me=?1, date=?2", (direction, stamp)).unwrap();
        assert!(matches!(request(), Err(BrokerError::AuthCode { reason: r, .. }) if r == reason));
    }
    db.execute("update message set date=?1", [precise]).unwrap();
    db.execute_batch("alter table message rename column is_from_me to unknown_direction").unwrap();
    assert!(matches!(request(), Err(BrokerError::AuthCode { reason, .. }) if reason == "otp_not_found"));
    assert_eq!(broker.store().count("otp-consumed").unwrap(), 0);
    assert!(broker.store().audits().unwrap().is_empty());
    db.execute_batch("alter table message rename column unknown_direction to is_from_me").unwrap();
    drop(db);

    // Unauthenticated `match_email_sources` succeeds without agent token
    let mut unauth_target = ServerTarget::direct(broker, None);
    let matched = call_tool(
        &mut unauth_target,
        1,
        "match_email_sources",
        json!({"recipient": "ALICE@example.test"}),
    );
    assert_eq!(matched.as_array().unwrap().len(), 1);
    assert_eq!(matched[0]["source_id"], "work-gmail");
    assert_eq!(matched[0]["provider"], "Work Gmail");

    // Authenticated email tools
    let search_res = call_tool(
        &mut unauth_target,
        2,
        "search_email",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "account_id": "work-gmail",
            "query": "ChatGPT"
        }),
    );
    assert_eq!(search_res.as_array().unwrap().len(), 1);
    assert_eq!(search_res[0]["message_id"], "m-otp");

    let msg_res = call_tool(
        &mut unauth_target,
        3,
        "get_email_message",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "account_id": "work-gmail",
            "message_id": "m-otp"
        }),
    );
    assert_eq!(msg_res["provenance"]["account_id"], "work-gmail");

    let otp_res = call_tool(
        &mut unauth_target,
        4,
        "request_auth_code_for_recipient",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "recipient": "alice@example.test",
            "target_origin": "https://chatgpt.com",
            "purpose": "login"
        }),
    );
    assert_eq!(otp_res["code"], "551234");

    // Replaying same email OTP returns AuthCodeError with reason=otp_consumed
    let replay = rpc(
        &mut unauth_target,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "request_auth_code_for_recipient",
                "arguments": {
                    "agent_id": "service:codex",
                    "agent_token": token.expose(),
                    "recipient": "alice@example.test",
                    "target_origin": "https://chatgpt.com",
                    "purpose": "login"
                }
            }
        }),
    );
    assert_eq!(replay["error"]["type"], "AuthCodeError");
    assert_eq!(replay["error"]["reason"], "otp_consumed");

    let link_res = call_tool(
        &mut unauth_target,
        6,
        "request_verification_link_for_recipient",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "recipient": "alice@example.test",
            "target_origin": "https://acme.example",
            "purpose": "signup"
        }),
    );
    assert_eq!(link_res["url"], "https://acme.example/verify?token=tok9988");

    // Messages tools over live verified fmu-ax Unix socket
    let convs = call_tool(
        &mut unauth_target,
        7,
        "list_conversations",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "source_id": "mac-ax"
        }),
    );
    assert_eq!(convs[0]["conversation_id"], "ax:729725");
    assert_eq!(convs[0]["source"], "mac-messages-ax");

    let sms_code = call_tool(
        &mut unauth_target,
        8,
        "request_messages_auth_code",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "source_id": "mac-ax",
            "target_origin": "https://github.com",
            "purpose": "login"
        }),
    );
    assert_eq!(sms_code["code"], "847291");

    let searched = call_tool(
        &mut unauth_target,
        9,
        "search_messages",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "conversation_scope": "*",
            "query": "Chase"
        }),
    );
    assert_eq!(searched.as_array().unwrap().len(), 1);
    assert_eq!(searched[0]["message_id"], "7");

    let single = call_tool(
        &mut unauth_target,
        10,
        "get_message",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "message_id": "7"
        }),
    );
    assert_eq!(single["body"], "Your Chase code is 192837");

    // A previous whole-second code cannot hide the newest precise message.
    let db = Connection::open(&chat_db).unwrap();
    db.execute(
        "insert into message select 8, text, NULL, 1, ?1, 0, 0 from message where ROWID=7",
        [(sec - 1) * 1_000_000_000],
    ).unwrap();
    db.execute("insert into chat_message_join values (1, 8)", []).unwrap();
    drop(db);

    // Also test `request_auth_code` delegating when account_id is a messages source
    let db_code = call_tool(
        &mut unauth_target,
        11,
        "request_auth_code",
        json!({
            "agent_id": "service:codex",
            "agent_token": token.expose(),
            "account_id": "mac-db",
            "target_origin": "https://chase.com",
            "purpose": "login"
        }),
    );
    assert_eq!(db_code["code"], "192837");

    ax_thread.join().unwrap();
}

fn send_http(port: u16, raw_request: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.write_all(raw_request.as_bytes()).unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head.to_string(), body.to_string())
}

#[test]
fn loopback_fill_server_enforces_pairing_cors_and_one_time_consume_with_python_compat() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fill_bridge.sqlite3");
    let raw_key = b"0123456789abcdef0123456789abcdef";
    let ext_id = "abcdefghijklmnopabcdefghijklmnop";
    let pairing_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Seed credential + pairing + handle from Python, then serve & consume from Rust fill_server!
    let py_seed = r#"
import json, sys
from agent_autofill.storage import Store
from agent_autofill.service import Broker
from agent_autofill.fill_server import pair_browser

db_path, ext_id, pair_tok = sys.argv[1], sys.argv[2], sys.argv[3]
store = Store(db_path, key=b"0123456789abcdef0123456789abcdef")
broker = Broker(store)
broker.create_agent("service:antigravity")
broker.enable_trusted_local("service:antigravity")
broker.put_credential(
    "site-login",
    "Example Login",
    "https://example.com/login",
    "grace@example.com",
    "SuperSecret!99",
)
pair_browser(broker, "service:antigravity", ext_id, pair_tok)
h1 = broker.request_credential_use(
    "service:antigravity",
    "site-login",
    "https://example.com",
    "login",
    120,
)
print(json.dumps({"handle": h1["handle"]}))
store.db.close()
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(py_seed)
        .args([db_path.to_str().unwrap(), ext_id, pairing_token])
        .current_dir(repo_root())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "python seed failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let seeded: Value = serde_json::from_slice(&out.stdout).unwrap();
    let handle = seeded["handle"].as_str().unwrap().to_string();

    // Open in Rust and also test Rust `pair_browser` validation + `generate_and_store_password` dual-save handle
    let store = Store::open_with_key(&db_path, raw_key).unwrap();
    let broker = Broker::new(store).unwrap();
    assert!(pair_browser(&broker, "service:antigravity", "bad-ext", pairing_token).is_err());

    let shared = Arc::new(Mutex::new(broker));
    let server = start_background(Arc::clone(&shared), "127.0.0.1", 0, 5.0).unwrap();
    let port = server.port();

    // 1. Spoofed Host header rejected (403)
    let (status, _, _) = send_http(
        port,
        "POST /v1/pending HTTP/1.1\r\nHost: evil.example:8766\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(status, 403);

    // 2. OPTIONS CORS preflight
    let (status, head, _) = send_http(
        port,
        &format!(
            "OPTIONS /v1/pending HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: chrome-extension://{ext_id}\r\n\r\n"
        ),
    );
    assert_eq!(status, 204);
    assert!(head.contains(&format!("Access-Control-Allow-Origin: chrome-extension://{ext_id}")));

    // 3. Wrong Content-Type rejected (415)
    let (status, _, _) = send_http(
        port,
        &format!(
            "POST /v1/pending HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: chrome-extension://{ext_id}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(status, 415);

    // 4. POST /v1/pending returns the Python-created handle
    let pending_body = json!({
        "pairing_token": pairing_token,
        "target_origin": "https://example.com"
    })
    .to_string();
    let (status, _, body) = send_http(
        port,
        &format!(
            "POST /v1/pending HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: chrome-extension://{ext_id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{pending_body}",
            pending_body.len()
        ),
    );
    assert_eq!(status, 200);
    let pending_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pending_json["requests"].as_array().unwrap().len(), 1);
    assert_eq!(pending_json["requests"][0]["handle"], handle);
    assert_eq!(pending_json["requests"][0]["username"], "grace@example.com");

    // 5. POST /v1/consume returns password once
    let consume_body = json!({
        "pairing_token": pairing_token,
        "handle": handle,
        "target_origin": "https://example.com"
    })
    .to_string();
    let (status, _, body) = send_http(
        port,
        &format!(
            "POST /v1/consume HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: chrome-extension://{ext_id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{consume_body}",
            consume_body.len()
        ),
    );
    assert_eq!(status, 200);
    let consumed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(consumed["username"], "grace@example.com");
    assert_eq!(consumed["password"], "SuperSecret!99");

    // 6. Replay consume fails with 403
    let (status, _, _) = send_http(
        port,
        &format!(
            "POST /v1/consume HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: chrome-extension://{ext_id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{consume_body}",
            consume_body.len()
        ),
    );
    assert_eq!(status, 403);

    server.shutdown();
}

#[test]
fn lazy_server_target_dynamically_syncs_gmail_oauth_and_messages_connections() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("dynamic_sync.sqlite3");
    let chat_db = dir.path().join("chat.db");
    {
        let conn = Connection::open(&chat_db).unwrap();
        conn.execute_batch(
            "create table handle (ROWID integer primary key, id text);
             create table chat (ROWID integer primary key, guid text, display_name text, chat_identifier text);
             create table message (ROWID integer primary key, text text, attributedBody blob, handle_id integer, date integer, is_from_me integer, associated_message_type integer);
             create table chat_message_join (chat_id integer, message_id integer);",
        )
        .unwrap();
        conn.execute(
            "insert into chat values (1, 'SMS;-;+15551234567', 'Alice', '+15551234567')",
            [],
        )
        .unwrap();
    }

    let mem = Arc::new(MemoryKeychain::new());
    let keyring = Arc::new(KeyringProvider::with_backend("agent-autofill", mem));

    // Persist a gmail connection + OAuth secret in Keychain and a messages connection
    {
        let key_name = db_path.to_string_lossy().into_owned();
        let store = Store::open_with_provider(&db_path, &keyring, &key_name).unwrap();
        let mut broker = Broker::new(store).unwrap();
        broker.add_source("personal-gmail", "email", "Personal Gmail").unwrap();
        let secret_name = "imap:v1:test:1234";
        keyring
            .set_secret(
                secret_name,
                json!({
                    "version": 1,
                    "provider": "google",
                    "client_id": "test-client.apps.googleusercontent.com",
                    "client_secret": "test-secret",
                    "refresh_token": "test-rt"
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap();
        broker
            .store()
            .put(
                "connection",
                "personal-gmail",
                &json!({
                    "source_id": "personal-gmail",
                    "kind": "gmail",
                    "auth_kind": "google_oauth",
                    "label": "Personal Gmail",
                    "host": "gmail.googleapis.com",
                    "username": "user@gmail.com",
                    "mailbox": "INBOX",
                    "secret_name": secret_name
                }),
            )
            .unwrap();
        broker
            .store()
            .put(
                "connection",
                "mac-messages",
                &json!({
                    "source_id": "mac-messages",
                    "kind": "messages",
                    "label": "Mac Messages",
                    "backend": "db",
                    "database": chat_db.to_str().unwrap()
                }),
            )
            .unwrap();
    }

    let mut target = ServerTarget::lazy(
        Profile::Core,
        Some(db_path.to_string_lossy().into_owned()),
        None,
        Some("antigravity".into()),
        Some(keyring),
    );
    let matched = call_tool(
        &mut target,
        1,
        "match_email_sources",
        json!({"recipient": "user@gmail.com"}),
    );
    assert_eq!(matched[0]["source_id"], "personal-gmail");

    let convs = call_tool(&mut target, 2, "list_conversations", json!({}));
    assert_eq!(convs[0]["conversation_id"], "SMS;-;+15551234567");
    assert_eq!(convs[0]["source"], "mac-messages");
}
