// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use super::*;
use crate::fill_server::{pair_browser, route_payload};
use crate::keychain::{KeyringProvider, MemoryKeychain};
use crate::local::LocalConnection;
use crate::mcp::{Profile, ServerTarget, serve_io};
use crate::storage::Store;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};

const ORIGIN: &str = "https://id.example.test";
const AGENT: &str = "service:codex";
const EXT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PAIR: &str = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ACCOUNT: &str = "user@example.test";

fn random() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}
fn target() -> Value {
    json!({"tab":7,"document":"challenge-doc","challenge":"challenge1","origin":ORIGIN})
}

struct Fixture {
    dir: tempfile::TempDir,
    key: [u8; 32],
    service: ServerTarget,
    bridge: Broker,
    token: String,
    session: String,
    transaction: String,
    handle: String,
    code: String,
    login: Value,
}

fn service(broker: Broker, token: String) -> ServerTarget {
    let mut target = ServerTarget::lazy(Profile::Core, None, None, Some("codex".into()), None);
    let ServerTarget::Lazy { opened_conn, .. } = &mut target else {
        unreachable!()
    };
    *opened_conn = Some(Box::new(LocalConnection {
        service_name: "codex".into(),
        agent_id: AGENT.into(),
        token: crate::secrets::SecretString::new(token),
        database_path: broker.store.db_path().unwrap().into(),
        broker,
        keyring: Arc::new(KeyringProvider::with_backend(
            "fixture",
            Arc::new(MemoryKeychain::new()),
        )),
    }));
    target
}

fn rpc(service: &mut ServerTarget, args: Value) -> Value {
    let input =
        json!({"id":1,"method":"tools/call","params":{"name":"saved_sign_in_status","arguments":args}});
    let mut output = Vec::new();
    serve_io(input.to_string().as_bytes(), &mut output, service).unwrap();
    let response: Value = serde_json::from_slice(&output).unwrap();
    status_response(response)
}

fn status_response(response: Value) -> Value {
    let result: Value =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(result.as_object().unwrap().len() == 1 && result["status"].is_string());
    assert!(
        response
            == json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":result.to_string()}],"isError":false}})
    );
    result["status"].clone()
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sqlite");
        let key = rand::random::<[u8; 32]>();
        let broker = Broker::new(Store::open_with_key(&path, &key).unwrap()).unwrap();
        let token = broker.create_agent(AGENT).unwrap().expose().to_string();
        broker.enable_trusted_local(AGENT).unwrap();
        let session = random();
        pair_browser(&broker, AGENT, EXT, &session).unwrap();
        let credential = json!({"credential_id":"saved","username":ACCOUNT,"password":random(),"origin":ORIGIN,"allowed_purposes":["login"]});
        broker.store.put("credential", "saved", &credential).unwrap();
        // The already authorized login is broker-private. The test observer
        // and MCP status caller never receive this prior credential handle.
        let issued = broker
            .request_credential_use(AGENT, "saved", ORIGIN, "login", 60)
            .unwrap();
        let handle = issued["handle"].as_str().unwrap().to_string();
        let transaction = hex::encode(Sha256::digest(&handle));
        let login = json!({"transaction":transaction,"agent":AGENT,"credential":"saved","account":ACCOUNT,
            "identity":fingerprint(&broker.store.get("agent",AGENT).unwrap().unwrap()),
            "revision":fingerprint(&credential),"purpose":"login","origin":ORIGIN,"extension":EXT,
            "pairing":fingerprint(&broker.store.get("browser-pairing",EXT).unwrap().unwrap()),
            "tab":7,"login_document":"original-doc"});
        let mut bridge = Broker::new(Store::open_with_key(&path, &key).unwrap()).unwrap();
        let now = Utc::now().timestamp_millis();
        let approval = json!({"login":login,"issued":now,"expires":now+WINDOW_MS});
        let authorization_key = FernetCipher::from_raw_key(&rand::random::<[u8; 32]>());
        let provider_key = FernetCipher::from_raw_key(&rand::random::<[u8; 32]>());
        bridge.sign_in.authorization = Some(
            authorization_key
                .encrypt(approval.to_string().as_bytes())
                .unwrap(),
        );
        bridge.sign_in.issuers = Some(Issuers {
            origin: ORIGIN.into(),
            authorization_key,
            provider_key,
        });
        Self {
            dir,
            key,
            service: service(broker, token.clone()),
            bridge,
            session,
            token,
            transaction,
            handle,
            code: format!("{:06}", rand::random::<u32>() % 1_000_000),
            login,
        }
    }

    fn reopen(&self) -> Broker {
        Broker::new(Store::open_with_key(&self.dir.path().join("test.sqlite"), &self.key).unwrap()).unwrap()
    }
    fn consume(&self) -> bool {
        let body = json!({"agent_id":AGENT,"pairing_token":self.session,"target_origin":ORIGIN,"handle":self.handle,
            "login":{"tab":7,"document":"original-doc"}});
        let (status, response) = route_payload(
            &self.bridge,
            "/v1/consume",
            body.to_string().as_bytes(),
            Some(PAIR),
        );
        assert_eq!(status, 200);
        response["sign_in"] == self.transaction
    }

    fn attest(&mut self, edit: impl FnOnce(&mut Value)) {
        let Some(issuers) = self.bridge.sign_in.issuers.as_ref() else {
            return;
        };
        let now = Utc::now().timestamp_millis();
        let mut proof = json!({"login":self.login,"destination":target(),"kind":"saved_login_code",
            "issued":now,"expires":now+WINDOW_MS,"code":self.code});
        edit(&mut proof);
        self.bridge.sign_in.challenge = Some(
            issuers
                .provider_key
                .encrypt(proof.to_string().as_bytes())
                .unwrap(),
        );
    }
    fn request(&self, op: Value) -> Vec<u8> {
        let message = json!({"nonce":random(),"transaction":self.transaction,"operation":op}).to_string();
        let mut mac = Hmac::<Sha256>::new_from_slice(&channel_key(&self.session, &self.transaction)).unwrap();
        mac.update(b"sign-in-request/v1:");
        mac.update(message.as_bytes());
        json!({"message":message,"mac":hex::encode(mac.finalize().into_bytes())})
            .to_string()
            .into_bytes()
    }
    fn claim(&self) -> Vec<u8> {
        self.request(json!({"action":"claim","destination":target()}))
    }
    fn status(&mut self) -> Value {
        rpc(&mut self.service, json!({}))
    }
    fn next_login(&self, generated: bool) {
        let ServerTarget::Lazy {
            opened_conn: Some(conn),
            ..
        } = &self.service
        else {
            unreachable!()
        };
        let (tool, args) = if generated {
            (
                "generate_and_store_password",
                json!({
                    "confirmed":true, "credential_id":"other", "username":"other@example.test",
                    "origin":ORIGIN, "purpose":"login", "fill_mode":"login",
                    "issue_fill_handle":true, "dual_save_chrome":false
                }),
            )
        } else {
            (
                "request_credential",
                json!({
                    "delivery":"direct", "credential_id":"saved", "target_origin":ORIGIN,
                    "purpose":"login", "field_ids":["username"]
                }),
            )
        };
        let result = crate::mcp::dispatch_tool(
            &conn.broker,
            tool,
            args.as_object().unwrap().clone(),
            Some((AGENT, &self.token)),
        )
        .unwrap();
        if generated {
            assert!(result["fill_handoff"]["handle"].is_string());
        }
    }
    fn check_privacy(&self) {
        let log = self.bridge.store.audits().unwrap();
        let row = self
            .bridge
            .store
            .get(HANDLES, &self.transaction)
            .unwrap()
            .unwrap();
        assert!(row["credential_handle"].is_null());
        let audit = json!(log).to_string();
        for secret in [&self.session, &self.token, &self.handle, &self.transaction] {
            assert!(!audit.contains(secret));
        }
        assert!(!audit.contains(&format!("\"{}\"", self.code)));
        assert!(!row.to_string().contains(&format!("\"{}\"", self.code)));
    }
}

fn browser(mode: &str, expected: &str, writes: u64) {
    let mut f = Fixture::new();
    if mode == "unsupported" {
        f.bridge.sign_in.issuers = None;
    }
    let mut node = Command::new("node")
        .arg("src/saved_sign_in/browser.cjs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = node.stdin.take().unwrap();
    writeln!(
        input,
        "{}",
        json!({"mode":mode,"token":f.session,"origin":ORIGIN,
        "challenge":"challenge1","expected":f.code})
    )
    .unwrap();
    let mut finished = false;
    let mut last_request = None;
    let mut releases = 0;
    let mut cancellations = 0;
    for line in BufReader::new(node.stdout.take().unwrap()).lines() {
        let req: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if req["done"] == true {
            assert_eq!(req["writes"], writes, "{mode}");
            assert_eq!(
                req["confirmed"],
                matches!(
                    mode,
                    "confirmed" | "stale" | "reinitialize-after-confirmation" | "superseded" | "next-generated"
                ),
                "{mode}"
            );
            assert!(req["claims"].as_u64().unwrap() <= 1 && req["acks"].as_u64().unwrap() <= 1);
            if mode == "reconnect-before-claim" {
                assert_eq!(req["claims"], 1);
                assert_eq!(releases, 0);
                assert_eq!(req["acks"], 0);
            }
            if mode.starts_with("pre-") || mode == "forget-racing" {
                assert_eq!(req["claims"], u64::from(mode == "forget-racing"));
                assert_eq!((releases, cancellations), (0, 1));
            }
            if mode.starts_with("late-") {
                assert_eq!(releases, 1);
                assert_eq!(req["acks"], 1);
            }
            if mode.starts_with("forget-") && mode != "forget-racing" {
                assert_eq!((releases, cancellations), (1, 1));
            }
            assert_eq!(req["reads"], 0);
            assert_eq!(req["submits"], 0);
            assert_eq!(req["logs"], 0);
            finished = true;
            break;
        }
        let path = req["path"].as_str().unwrap();
        let payload = req["payload"].to_string();
        if path == "/v1/sign-in" {
            assert!(!payload.contains(&f.session));
            last_request = Some(payload.clone());
            if mode == "reconnect-before-claim" {
                // End the issuing stream while the extension's claim is in flight.
                let ping = br#"{"id":1,"method":"ping"}"#;
                serve_io(ping.as_slice(), std::io::sink(), &mut f.service).unwrap();
                f.service = service(f.reopen(), f.token.clone());
            }
        }
        let (status, body) = route_payload(&f.bridge, path, payload.as_bytes(), Some(PAIR));
        if path == "/v1/consume" {
            f.attest(|_| {});
        }
        if path == "/v1/sign-in" {
            let message: Value = serde_json::from_str(req["payload"]["message"].as_str().unwrap()).unwrap();
            if mode == "reconnect-before-claim" {
                assert_eq!(message["operation"]["action"], "claim");
                assert_eq!(status, 403);
            }
            match message["operation"]["action"].as_str() {
                Some("claim") if status == 200 => {
                    let row = f.bridge.store.get(HANDLES, &f.transaction).unwrap().unwrap();
                    releases += u32::from(row["verification"]["state"] == "released");
                }
                Some("cancel") if status == 200 => cancellations += 1,
                _ => {}
            }
            assert!(!body.to_string().contains(&format!("\"{}\"", f.code)));
        }
        writeln!(input, "{}", json!({"status":status,"body":body})).unwrap();
    }
    let output = node.wait_with_output().unwrap();
    assert!(
        finished && output.status.success() && output.stderr.is_empty(),
        "{mode}: extension failed"
    );
    if let Some(message) = last_request {
        assert_eq!(paired_request(&f.bridge, message.as_bytes(), Some(PAIR)).0, 403);
    }
    assert_eq!(
        rpc(&mut service(f.reopen(), f.token.clone()), json!({})),
        "unavailable"
    );
    // The forged request is one frame before the real observation. Ending
    // the stream here would retire the attempt before the genuine request.
    let forged = json!({"id":1,"method":"tools/call","params":{
        "name":"saved_sign_in_status","arguments":{"status":"filled","agent_id":AGENT}
    }});
    let response = crate::mcp::handle_jsonrpc_line(&forged.to_string(), &mut f.service).unwrap();
    assert_eq!(status_response(response), "refused");
    match mode {
        "next-generated" => f.next_login(true),
        "stale" => {
            assert!(
                f.bridge
                    .store
                    .update_if(
                        HANDLES,
                        &f.transaction,
                        |row| row["verification"]["result"] == "filled",
                        |mut row| {
                            row["verification"]["until"] = json!(Utc::now().timestamp_millis() - 1);
                            row
                        }
                    )
                    .unwrap()
            );
        }
        "reinitialize-after-confirmation" => {
            crate::mcp::handle_jsonrpc_line(r#"{"id":2,"method":"initialize"}"#, &mut f.service).unwrap();
        }
        "superseded" => {
            let ServerTarget::Lazy {
                opened_conn: Some(conn),
                ..
            } = &f.service
            else {
                unreachable!()
            };
            conn.broker
                .request_credential_use(AGENT, "saved", ORIGIN, "login", 60)
                .unwrap();
        }
        _ => {}
    }
    assert_eq!(f.status(), expected, "{mode}");
    assert_eq!(f.status(), "unavailable");
    assert_eq!(paired_request(&f.reopen(), &f.claim(), Some(PAIR)).0, 403);
    f.check_privacy();
    println!(
        "{}",
        json!({"case":mode,"status":expected,"writes":writes,"retry":false,
        "consumed":"unavailable","other_session":"unavailable"})
    );
}

#[test]
fn reconnect_before_claim_cannot_release_or_write() {
    browser("reconnect-before-claim", "unavailable", 0);
}

#[test]
fn end_issuer_on_eof_errors_or_drop() {
    for mode in ["eof", "read", "write", "drop"] {
        let mut f = Fixture::new();
        assert!(f.consume());
        f.attest(|_| {});
        let path = Attempt::path(&f.bridge, &f.transaction).unwrap();
        assert!(path.exists());
        match mode {
            "eof" => serve_io(std::io::empty(), std::io::sink(), &mut f.service).unwrap(),
            "read" => assert!(serve_io(&[0xff][..], std::io::sink(), &mut f.service).is_err()),
            "write" => {
                let ping = br#"{"id":1,"method":"ping"}"#;
                assert!(serve_io(ping.as_slice(), &mut [][..], &mut f.service).is_err());
            }
            _ => f.service = service(f.reopen(), f.token.clone()),
        }
        assert!(!path.exists());
        // An abandoned file without the issuing lock cannot revive the row.
        File::create(&path).unwrap();
        assert_eq!(paired_request(&f.bridge, &f.claim(), Some(PAIR)).0, 403);
        assert_eq!(f.status(), "unavailable");
    }
}

#[test]
fn subsequent_login_retires_claim_and_observation() {
    for generated in [true, false] {
        let mut f = Fixture::new();
        assert!(f.consume());
        f.attest(|_| {});
        f.next_login(generated);
        assert_eq!(paired_request(&f.bridge, &f.claim(), Some(PAIR)).0, 403);
        assert_eq!(f.status(), "unavailable");
    }
    browser("next-generated", "unavailable", 1);
}

#[test]
fn forget_before_and_after_release() {
    browser("forget-racing", "refused", 0);
    browser("forget-in-transit", "indeterminate", 0);
    browser("forget-dispatched", "indeterminate", 1);
    browser("forget-ack", "indeterminate", 1);
}

#[test]
fn protected_layout_before_claim_and_at_write() {
    for layout in ["native", "aria", "shadow", "closed"] {
        for stage in ["pre", "late"] {
            browser(&format!("{stage}-{layout}"), "owner_action_required", 0);
        }
    }
}

#[test]
fn offline_status_fixture() {
    for (mode, expected, writes) in [
        ("confirmed", "filled", 1),
        ("lost", "indeterminate", 1),
        ("unsupported", "unavailable", 0),
        ("forged-ack", "indeterminate", 1),
        ("forge", "indeterminate", 0),
        ("stale", "expired", 1),
        ("reinitialize-after-confirmation", "unavailable", 1),
        ("superseded", "unavailable", 1),
    ] {
        browser(mode, expected, writes);
    }
}

#[test]
fn changes_before_verification_confirmation_never_acknowledge_or_repeat() {
    for mode in [
        "reset-after-write",
        "replace-after-write",
        "expired-after-write",
        "lost-review",
    ] {
        browser(mode, "indeterminate", 1);
    }
    // The single acknowledgement was already sent. Only the popup can
    // reflect a reset while the authenticated response is in transit.
    browser("reset-during-ack", "filled", 1);
}

#[test]
fn revalidate_destination() {
    for (mode, expected) in [
        ("captcha", "owner_action_required"),
        ("populated", "owner_action_required"),
        ("conflict", "owner_action_required"),
        ("redirect", "owner_action_required"),
        ("navigate", "owner_action_required"),
        ("new-doc", "indeterminate"),
        ("hidden", "refused"),
        ("switched-tab", "refused"),
        ("replace", "refused"),
        ("overlay", "refused"),
        ("cancelled", "refused"),
        ("unpair", "refused"),
        ("expired-at-write", "expired"),
    ] {
        browser(mode, expected, 0);
    }
}

#[test]
fn signed_proof_must_match_every_binding() {
    for (field, value) in [
        ("transaction", json!(random())),
        ("origin", json!("https://other.example.test")),
        ("origin", json!("http://id.example.test")),
        ("origin", json!("https://id.example.test:8443")),
        ("agent", json!("service:other")),
        ("credential", json!("other")),
        ("account", json!("alias@example.test")),
        ("purpose", json!("payment")),
        ("pairing", json!(random())),
        ("extension", json!("b".repeat(32))),
        ("identity", json!(random())),
        ("revision", json!(random())),
        ("tab", json!(8)),
        ("login_document", json!("other")),
    ] {
        let mut f = Fixture::new();
        assert!(f.consume());
        f.attest(|v| v["login"][field] = value);
        let claim = f.claim();
        assert_eq!(paired_request(&f.bridge, &claim, Some(PAIR)).0, 200);
        assert_eq!(f.status(), "refused", "{field}");
    }
    for field in ["tab", "origin", "document", "challenge"] {
        let mut f = Fixture::new();
        assert!(f.consume());
        f.attest(|v| v["destination"][field] = if field == "tab" { json!(8) } else { json!("other") });
        paired_request(&f.bridge, &f.claim(), Some(PAIR));
        assert_eq!(f.status(), "refused");
    }
    for kind in [
        "payment",
        "consent",
        "account_change",
        "captcha",
        "owner_only",
        "recovery",
    ] {
        let mut f = Fixture::new();
        assert!(f.consume());
        f.attest(|v| v["kind"] = json!(kind));
        paired_request(&f.bridge, &f.claim(), Some(PAIR));
        assert_eq!(f.status(), "owner_action_required");
    }
}

#[test]
fn missing_forged_or_expired_proofs() {
    for mode in [
        "absent",
        "untrusted",
        "header",
        "missing",
        "revoked",
        "repaired",
        "cancel",
        "tamper",
        "expired",
        "wrong-key",
    ] {
        let mut f = Fixture::new();
        match mode {
            "absent" => f.bridge.sign_in.issuers = None,
            "untrusted" => f.bridge.sign_in.authorization = Some(random()),
            _ => {}
        }
        let bound = f.consume();
        if !bound {
            assert_eq!(
                f.status(),
                if mode == "absent" {
                    "unavailable"
                } else {
                    "refused"
                }
            );
            continue;
        }
        if mode != "missing" {
            f.attest(|proof| {
                if mode == "expired" {
                    proof["expires"] = json!(proof["issued"].as_i64().unwrap() + 1);
                }
            });
        }
        match mode {
            "header" => {
                f.bridge.sign_in.challenge =
                    Some(json!({"From":ACCOUNT,"Authentication-Results":"pass"}).to_string())
            }
            "wrong-key" => {
                f.bridge.sign_in.issuers.as_mut().unwrap().provider_key =
                    FernetCipher::from_raw_key(&rand::random::<[u8; 32]>())
            }
            "expired" => std::thread::sleep(std::time::Duration::from_millis(4)),
            "revoked" => f.bridge.revoke_agent(AGENT).unwrap(),
            "repaired" => pair_browser(&f.bridge, AGENT, EXT, &random()).unwrap(),
            "cancel" => {
                paired_request(
                    &f.bridge,
                    &f.request(json!({"action":"cancel","reason":"refused"})),
                    Some(PAIR),
                );
            }
            "tamper" => {
                f.bridge.store.delete("credential", "saved").unwrap();
            }
            _ => {}
        }
        let claim = f.claim();
        assert_eq!(paired_request(&f.bridge, &claim, None).0, 403);
        assert_eq!(
            paired_request(
                &f.bridge,
                &claim,
                Some("chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            )
            .0,
            403
        );
        paired_request(&f.bridge, &claim, Some(PAIR));
        assert_eq!(
            f.status(),
            match mode {
                "expired" => "expired",
                "missing" => "unavailable",
                _ => "refused",
            },
            "{mode}"
        );
    }
}

#[test]
fn forged_or_misdirected_ack_never_confirms() {
    let mut f = Fixture::new();
    assert!(f.consume());
    f.attest(|_| {});
    let forged =
        f.request(json!({"action":"ack","receipt":random(),"destination":target(),"result":"filled"}));
    assert_eq!(paired_request(&f.bridge, &forged, Some(PAIR)).0, 403);
    let claim = f.claim();
    let mut altered: Value = serde_json::from_slice(&claim).unwrap();
    altered["mac"] = json!(random());
    assert_eq!(
        paired_request(&f.bridge, altered.to_string().as_bytes(), Some(PAIR)).0,
        403
    );
    let (status, body) = paired_request(&f.bridge, &claim, Some(PAIR));
    assert_eq!(status, 200);
    assert_eq!(paired_request(&f.bridge, &forged, Some(PAIR)).0, 403);
    let mut derive = Hmac::<Sha256>::new_from_slice(&channel_key(&f.session, &f.transaction)).unwrap();
    derive.update(b"sign-in-reply/v1:");
    derive.update(altered["message"].as_str().unwrap().as_bytes());
    let cipher = FernetCipher::from_raw_key(&derive.finalize().into_bytes());
    let reply: Value =
        serde_json::from_slice(&cipher.decrypt(body["envelope"].as_str().unwrap()).unwrap()).unwrap();
    let mut wrong = target();
    wrong["document"] = json!("other");
    let ack =
        f.request(json!({"action":"ack","receipt":reply["receipt"],"destination":wrong,"result":"filled"}));
    assert_eq!(paired_request(&f.bridge, &ack, Some(PAIR)).0, 403);
    assert_eq!(f.status(), "indeterminate");
    let late = f
        .request(json!({"action":"ack","receipt":reply["receipt"],"destination":target(),"result":"filled"}));
    assert_eq!(paired_request(&f.bridge, &late, Some(PAIR)).0, 403);
    assert_eq!(f.status(), "unavailable");
}

#[test]
fn authority_is_separate_from_challenge_and_request() {
    for field in [
        "account",
        "transaction",
        "agent",
        "extension",
        "purpose",
        "login_document",
        "origin",
        "pairing",
        "revision",
    ] {
        let mut f = Fixture::new();
        let now = Utc::now().timestamp_millis();
        let mut auth = json!({"login":f.login,"issued":now,"expires":now+WINDOW_MS});
        auth["login"][field] = json!("other");
        let issuer = f.bridge.sign_in.issuers.as_ref().unwrap();
        f.bridge.sign_in.authorization = Some(
            issuer
                .authorization_key
                .encrypt(auth.to_string().as_bytes())
                .unwrap(),
        );
        assert!(!f.consume());
        f.attest(|_| {});
        assert_eq!(paired_request(&f.bridge, &f.claim(), Some(PAIR)).0, 403);
        assert_eq!(f.status(), "refused");
    }
    let mut f = Fixture::new();
    f.bridge.sign_in.issuers.as_mut().unwrap().origin = "https://other.example.test".into();
    assert!(!f.consume());
    assert_eq!(f.status(), "refused");
    let mut f = Fixture::new();
    f.bridge.sign_in.authorization = None;
    assert!(!f.consume());
    assert_eq!(f.status(), "unavailable");
}

#[test]
fn concurrent_claims_and_restart() {
    let mut f = Fixture::new();
    assert!(f.consume());
    f.attest(|_| {});
    let claim = f.claim();
    let mut other = f.reopen();
    let evidence = f.bridge.sign_in.issuers.as_ref().unwrap();
    let authorization_key = FernetCipher::from_raw_key(&rand::random::<[u8; 32]>());
    let provider_key = FernetCipher::from_raw_key(&rand::random::<[u8; 32]>());
    other.sign_in.authorization = Some(
        authorization_key
            .encrypt(
                &evidence
                    .authorization_key
                    .decrypt(f.bridge.sign_in.authorization.as_ref().unwrap())
                    .unwrap(),
            )
            .unwrap(),
    );
    other.sign_in.challenge = Some(
        provider_key
            .encrypt(
                &evidence
                    .provider_key
                    .decrypt(f.bridge.sign_in.challenge.as_ref().unwrap())
                    .unwrap(),
            )
            .unwrap(),
    );
    other.sign_in.issuers = Some(Issuers {
        origin: ORIGIN.into(),
        authorization_key,
        provider_key,
    });
    let barrier = Arc::new(Barrier::new(2));
    let race = Arc::clone(&barrier);
    let copy = claim.clone();
    let worker = std::thread::spawn(move || {
        race.wait();
        paired_request(&other, &copy, Some(PAIR)).0
    });
    barrier.wait();
    let here = paired_request(&f.bridge, &claim, Some(PAIR)).0;
    assert_eq!(
        [here, worker.join().unwrap()]
            .iter()
            .filter(|s| **s == 200)
            .count(),
        1
    );
    assert_eq!(paired_request(&f.reopen(), &claim, Some(PAIR)).0, 403);
    assert_eq!(f.status(), "indeterminate");
    println!(
        "{}",
        json!({"case":"concurrent","claims":2,"releases":1,"restart_releases":0,"status":"indeterminate"})
    );
}
