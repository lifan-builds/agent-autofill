// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use agent_autofill_rs::broker::{Broker, generate_strong_password};
use agent_autofill_rs::cli::build_status_snapshot;
use agent_autofill_rs::keychain::{DEFAULT_SERVICE, KeyringProvider, MemoryKeychain};
use agent_autofill_rs::local::connect_service;
use agent_autofill_rs::mcp::{Profile, ServerTarget, handle_jsonrpc_line, serve_io, tools_catalog};
use agent_autofill_rs::storage::Store;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

fn rpc(target: &mut ServerTarget, req: Value) -> Value {
    handle_jsonrpc_line(&req.to_string(), target).expect("expected jsonrpc response")
}

#[test]
fn null_request_members_are_distinct_from_omitted_members() {
    let mut target = ServerTarget::lazy(Profile::Core, None, None, None, None);
    for (req, message) in [
        (json!({"id": "p", "method": "ping", "params": null}), "params must be an object"),
        (json!({"id": "a", "method": "tools/call", "params": {
            "name": "autofill_tools", "arguments": null
        }}), "tool arguments must be an object"),
    ] {
        let reply = rpc(&mut target, req.clone());
        assert_eq!(reply["id"], req["id"]);
        assert_eq!(reply["error"]["message"], message);
    }
    assert!(handle_jsonrpc_line(r#"{"id":null,"method":"ping"}"#, &mut target).is_none());
    assert!(rpc(&mut target, json!({"id": true, "method": "ping"}))["error"].is_object());
    assert_eq!(rpc(&mut target, json!({"id": 0, "method": "ping"}))["result"], json!({}));
}

#[test]
fn ambiguity_uses_all_groups_and_equal_sort_keys_stay_in_input_order() {
    use agent_autofill_rs::form_memory::match_form_fields;

    let input = serde_json::from_value(json!({"label": "Email address"})).unwrap();
    let saved: Vec<_> = (0..26)
        .map(|i| {
            serde_json::from_value(json!({
                "field_id": "contact",
                "display_name": if i == 25 { "Email" } else { "Email address" },
                "category": format!("item-{i}"),
                "provenance": {
                    "source": "chrome-structured-address",
                    "source_profile_id": "test",
                    "source_guid": if i == 25 { "second" } else { "first" }
                }
            })).unwrap()
        })
        .collect();
    let rows = match_form_fields(
        &[input], &saved, &Default::default(), None, None, &Default::default(), None,
    ).unwrap();
    let row = &rows[0];
    assert_eq!(row["status"], "ambiguous");
    assert!(row["reason"].as_str().unwrap().contains("multiple Chrome profile groups"));
    assert_eq!(row["candidates"], row["candidate_rows"]);
    let candidates = row["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 25);
    for (i, entry) in candidates.iter().enumerate() {
        assert_eq!(entry["category"], format!("item-{i}"));
    }
}

#[test]
fn replaced_server_finishes_the_request_and_exits_for_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let server = dir.path().join("server");
    let next = dir.path().join("next");
    std::fs::copy(env!("CARGO_BIN_EXE_agent-autofill-rs"), &server).unwrap();
    let mut child = Command::new(&server)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut replies = BufReader::new(child.stdout.take().unwrap()).lines();
    for id in 1..=2 {
        if id == 2 {
            std::fs::write(&next, b"replacement").unwrap();
            std::fs::rename(&next, &server).unwrap();
        }
        writeln!(input, "{}", json!({"id": id, "method": "ping"})).unwrap();
        let reply: Value = serde_json::from_str(&replies.next().unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"], id);
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Restart the MCP server"));
}

fn call_tool(target: &mut ServerTarget, id: i64, name: &str, args: Value) -> Value {
    let resp = rpc(
        target,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": args,
            }
        }),
    );
    assert!(resp.get("error").is_none(), "tool {name} failed: {resp}");
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[test]
fn mcp_protocol_lifecycle_and_error_handling() {
    let store = Store::open_in_memory(Some(&[b'm'; 32])).unwrap();
    let broker = Broker::new(store).unwrap();
    let mut target = ServerTarget::direct(broker, None);

    let init = rpc(
        &mut target,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "agent-autofill");
    assert!(
        init["result"]["serverInfo"]["title"]
            .as_str()
            .unwrap()
            .contains("Based on Agent Autofill by lifan-builds")
    );

    let ping = rpc(&mut target, json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}));
    assert_eq!(ping["result"], json!({}));

    // Notifications produce no response.
    assert!(
        handle_jsonrpc_line(
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
            &mut target
        )
        .is_none()
    );

    let tools = rpc(
        &mut target,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    );
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 15);
    for expected in [
        "list_sources",
        "match_form_fields",
        "request_auth_code",
        "report_issue",
        "autofill_tools",
    ] {
        assert!(names.contains(&expected), "missing MCP tool: {expected}");
    }

    // Unknown method returns -32601.
    let unknown = rpc(
        &mut target,
        json!({"jsonrpc": "2.0", "id": 4, "method": "does/not_exist"}),
    );
    assert_eq!(unknown["error"]["code"], -32601);

    // Malformed JSON returns -32000 without panicking.
    let bad = handle_jsonrpc_line("not-json", &mut target).unwrap();
    assert_eq!(bad["error"]["code"], -32000);

    // Unauthenticated call to protected tool fails cleanly.
    let unauth = rpc(
        &mut target,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "list_credentials", "arguments": {}}
        }),
    );
    assert_eq!(unauth["error"]["message"], "agent authentication failed");
}

#[test]
fn full_broker_and_mcp_tool_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.sqlite3");
    let backend = Arc::new(MemoryKeychain::new());
    let keyring = Arc::new(KeyringProvider::with_backend(DEFAULT_SERVICE, backend.clone()));

    let mut conn = connect_service("antigravity", Some(db_path.to_str().unwrap()), Some(keyring.clone())).unwrap();
    conn.broker.add_source("work-mail", "email", "Work Mail").unwrap();
    let agent_id = conn.agent_id.clone();
    let token = conn.token.expose().to_string();

    let mut target = ServerTarget::direct(conn.broker, Some((agent_id.clone(), token.clone())));

    let sources = call_tool(&mut target, 1, "list_sources", json!({"kind": "email"}));
    assert_eq!(sources.as_array().unwrap().len(), 1);
    assert_eq!(sources[0]["source_id"], "work-mail");

    // 2. write_records: profile (Chrome structured address group), credential, financial card
    let write_res = call_tool(
        &mut target,
        2,
        "autofill_tools",
        json!({"action": "call", "name": "write_records", "arguments": {
            "target_origin": "https://shop.example.test",
            "purpose": "checkout",
            "confirmed": true,
            "entries": [
                {
                    "record_type": "profile",
                    "field_id": "home_first_name",
                    "category": "identity",
                    "display_name": "First name",
                    "value": "Ada",
                    "provenance": {
                        "source": "chrome-structured-address",
                        "source_profile_id": "Default",
                        "source_guid": "guid-home-1",
                        "field_type": "first_name"
                    }
                },
                {
                    "record_type": "profile",
                    "field_id": "home_last_name",
                    "category": "identity",
                    "display_name": "Last name",
                    "value": "Lovelace",
                    "provenance": {
                        "source": "chrome-structured-address",
                        "source_profile_id": "Default",
                        "source_guid": "guid-home-1",
                        "field_type": "last_name"
                    }
                },
                {
                    "record_type": "profile",
                    "field_id": "home_street",
                    "category": "address",
                    "display_name": "Street address",
                    "value": "42 Analytical Engine Way",
                    "provenance": {
                        "source": "chrome-structured-address",
                        "source_profile_id": "Default",
                        "source_guid": "guid-home-1",
                        "field_type": "street"
                    }
                },
                {
                    "record_type": "profile",
                    "field_id": "home_city",
                    "category": "address",
                    "display_name": "City",
                    "value": "San Francisco",
                    "provenance": {
                        "source": "chrome-structured-address",
                        "source_profile_id": "Default",
                        "source_guid": "guid-home-1",
                        "field_type": "city"
                    }
                },
                {
                    "record_type": "profile",
                    "field_id": "home_state",
                    "category": "address",
                    "display_name": "State",
                    "value": "California",
                    "provenance": {
                        "source": "chrome-structured-address",
                        "source_profile_id": "Default",
                        "source_guid": "guid-home-1",
                        "field_type": "state"
                    }
                },
                {
                    "record_type": "profile",
                    "field_id": "home_country",
                    "category": "address",
                    "display_name": "Country",
                    "value": "United States",
                    "provenance": {
                        "source": "chrome-structured-address",
                        "source_profile_id": "Default",
                        "source_guid": "guid-home-1",
                        "field_type": "country"
                    }
                },
                {
                    "record_type": "credential",
                    "credential_id": "shop-sso",
                    "name": "Shop SSO",
                    "origin": "https://auth.example.test/login",
                    "username": "ada@example.test",
                    "password": "fixture-sso-password-!1"
                },
                {
                    "record_type": "financial",
                    "record_id": "visa-main",
                    "kind": "payment_card",
                    "display_name": "Main Travel Visa",
                    "is_default": true,
                    "values": {
                        "card_number": "41111111111198765",
                        "expiration_month": "7",
                        "expiration_year": "2029",
                        "security_code": "321"
                    },
                    "matching_hints": {
                        "network": "Visa",
                        "hint": "travel"
                    }
                }
            ]
        }}),
    );
    assert_eq!(write_res["records"].as_array().unwrap().len(), 8);

    let pfields = call_tool(&mut target, 3, "list_profile_fields", json!({}));
    assert_eq!(pfields.as_array().unwrap().len(), 6);
    assert!(!pfields.to_string().contains("Lovelace")); // values never exposed

    let groups = call_tool(&mut target, 4, "list_profile_groups", json!({}));
    assert_eq!(groups.as_array().unwrap().len(), 1);
    let gid = groups[0]["group_id"].as_str().unwrap().to_string();
    assert_eq!(groups[0]["recipient_initials"], "A. L.");
    assert_eq!(groups[0]["state"], "CA");
    assert_eq!(groups[0]["country"], "US");

    // 4. update_record_scope on profile group (sets group_label & is_primary without touching values)
    let scope_res = call_tool(
        &mut target,
        5,
        "update_record_scope",
        json!({
            "confirmed": true,
            "record_type": "profile",
            "group_id": gid,
            "group_label": "Home",
            "is_primary": true
        }),
    );
    assert_eq!(scope_res["status"], "updated");
    assert_eq!(scope_res["updated_count"], 6);

    // 5. request_profile_fields using group_id semantic resolution ("street", "city")
    let read_prof = call_tool(
        &mut target,
        6,
        "request_profile_fields",
        json!({
            "group_id": gid,
            "field_ids": ["street", "city"]
        }),
    );
    assert_eq!(read_prof["home_street"]["value"], "42 Analytical Engine Way");
    assert_eq!(read_prof["home_city"]["value"], "San Francisco");

    // 6. match_form_fields: routes credential/financial/consent, matches address fields
    let matched_form = call_tool(
        &mut target,
        7,
        "match_form_fields",
        json!({
            "target_origin": "https://shop.example.test",
            "purpose": "checkout",
            "fields": [
                {"label": "Street Address", "autocomplete": "shipping street-address"},
                {"label": "City", "autocomplete": "shipping address-level2"},
                {"label": "Card Number", "autocomplete": "cc-number"},
                {"label": "Password", "type": "password"},
                {"label": "I agree to Terms of Service", "consent": true}
            ]
        }),
    );
    assert_eq!(matched_form[0]["status"], "matched");
    assert_eq!(matched_form[0]["matched_field_ids"][0], "home_street");
    assert_eq!(matched_form[1]["status"], "matched");
    assert_eq!(matched_form[1]["matched_field_ids"][0], "home_city");
    assert_eq!(matched_form[2]["status"], "financial");
    assert_eq!(matched_form[3]["status"], "credential");
    assert_eq!(matched_form[4]["status"], "consent");

    // 7. match_credentials (eTLD+1 SSO subdomain match) & request_credential (direct + extension)
    let matched_creds = call_tool(
        &mut target,
        8,
        "match_credentials",
        json!({"target_origin": "https://app.example.test/dashboard"}),
    );
    assert_eq!(matched_creds.as_array().unwrap().len(), 1);
    assert_eq!(matched_creds[0]["credential_id"], "shop-sso");
    assert_eq!(matched_creds[0]["match"], "registrable-domain");
    assert!(!matched_creds.to_string().contains("fixture-sso-password"));

    let cred_direct = call_tool(
        &mut target,
        9,
        "request_credential",
        json!({
            "delivery": "direct",
            "credential_id": "shop-sso",
            "field_ids": ["username", "password"]
        }),
    );
    assert_eq!(cred_direct["username"], "ada@example.test");
    assert_eq!(cred_direct["password"], "fixture-sso-password-!1");

    let cred_ext = call_tool(
        &mut target,
        10,
        "request_credential",
        json!({
            "delivery": "extension",
            "credential_id": "shop-sso",
            "target_origin": "https://auth.example.test",
            "purpose": "login",
            "expires_in": 60
        }),
    );
    assert!(cred_ext["handle"].as_str().unwrap().len() >= 32);
    assert!(!cred_ext.to_string().contains("fixture-sso-password"));

    // 8. generate_and_store_password (never returns plaintext password)
    let pw_gen = call_tool(
        &mut target,
        11,
        "generate_and_store_password",
        json!({
            "origin": "https://cloud.example.test/signup",
            "username": "ada@example.test",
            "confirmed": true,
            "length": 24
        }),
    );
    assert_eq!(pw_gen["status"], "created");
    assert_eq!(pw_gen["credential_id"], "cloud.example.test");
    assert_eq!(pw_gen["password_generated"], true);
    assert_eq!(pw_gen["password_policy"]["length"], 24);
    assert!(pw_gen["fill_handoff"]["handle"].as_str().is_some());

    // 9. list_financial_records, match_financial_records (5-digit card_suffix), request_financial_fields
    let fin_list = call_tool(&mut target, 12, "list_financial_records", json!({}));
    assert_eq!(fin_list.as_array().unwrap().len(), 1);
    assert_eq!(fin_list[0]["matching_hints"]["last4"], "8765");
    assert_eq!(fin_list[0]["matching_hints"]["expiration_month"], "07");
    assert!(!fin_list.to_string().contains("41111111111198765"));

    let fin_match = call_tool(
        &mut target,
        13,
        "match_financial_records",
        json!({"card_suffix": "98765", "kind": "payment_card"}),
    );
    assert_eq!(fin_match.as_array().unwrap().len(), 1);
    assert_eq!(fin_match[0]["record_id"], "visa-main");

    let fin_read = call_tool(
        &mut target,
        14,
        "request_financial_fields",
        json!({"record_id": "visa-main", "field_ids": ["card_number", "security_code"]}),
    );
    assert_eq!(fin_read["card_number"], "41111111111198765");
    assert_eq!(fin_read["security_code"], "321");

    // 10. write_context & get_task_context (requires explicit profile.write grant for bundle)
    if let ServerTarget::Direct { ref broker, .. } = target {
        broker
            .grant(
                &agent_id,
                "profile.write",
                "*",
                Some("https://shop.example.test"),
                Some("checkout"),
                600,
            )
            .unwrap();
    }
    let ctx_w = call_tool(
        &mut target,
        15,
        "write_context",
        json!({
            "kind": "bundle",
            "record_id": "home-shipping",
            "expected_revision": 0,
            "target_origin": "https://shop.example.test",
            "purpose": "checkout",
            "confirmed": true,
            "data": {
                "fields": {"street": "home_street", "city": "home_city"},
                "subject": "self",
                "role": "shipping",
                "currentness": "current",
                "title": "Home Shipping"
            }
        }),
    );
    assert_eq!(ctx_w["status"], "stored");
    assert_eq!(ctx_w["revision"], 1);

    let ctx_r = call_tool(
        &mut target,
        16,
        "get_task_context",
        json!({
            "target_origin": "https://shop.example.test",
            "purpose": "checkout",
            "requested_fields": ["street", "city"],
            "subject": "self",
            "role": "shipping"
        }),
    );
    assert_eq!(ctx_r["status"], "ready");
    assert_eq!(ctx_r["selected_bundle_id"], "home-shipping");

    // Verify status snapshot via CLI module with the same KeyringProvider.
    let snap = build_status_snapshot(Some(db_path.to_str().unwrap()), "profile", Some(keyring)).unwrap();
    assert_eq!(snap["status"], "ready");
    assert_eq!(snap["stored"]["profile_fields"], 6);
    assert_eq!(snap["stored"]["credentials"], 2);
    assert_eq!(snap["stored"]["financial_records"], 1);
}

#[test]
fn password_generator_enforces_chrome_compatibility() {
    let (pw, classes) = generate_strong_password(20, true, true, true, true, None, true).unwrap();
    assert_eq!(pw.len(), 20);
    assert_eq!(classes, vec!["uppercase", "lowercase", "digits", "symbols"]);
    assert!(pw.expose().chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.expose().chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.expose().chars().any(|c| c.is_ascii_digit()));
    assert!(!pw.expose().chars().any(|c| "O0Il1|".contains(c)));
    assert!(generate_strong_password(7, true, true, true, true, None, false).is_err());
    assert!(generate_strong_password(20, false, false, false, false, None, false).is_err());
}

#[test]
fn stdio_loop_and_compiled_binary_smoke() {
    let store = Store::open_in_memory(Some(&[b's'; 32])).unwrap();
    let broker = Broker::new(store).unwrap();
    let mut target = ServerTarget::direct(broker, None);
    let input = format!(
        "{}\n{}\n",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "list_profile_fields", "params": {}}),
    );
    let mut out = Vec::new();
    serve_io(Cursor::new(input.as_bytes()), &mut out, &mut target).unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[1]["result"], json!([]));

    // Exercise the actual compiled binary: --version, --help, peer-check, serve.
    let bin = env!("CARGO_BIN_EXE_agent-autofill-rs");
    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let ver_str = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_str.contains(concat!("agent-autofill-rs ", env!("CARGO_PKG_VERSION"))));
    assert!(ver_str.contains("Based on Agent Autofill by lifan-builds"));

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("fmu-peer-check.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let t = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 16];
        let _ = s.read(&mut buf);
    });
    let peer = Command::new(bin)
        .args(["peer-check", "--socket", sock_path.to_str().unwrap()])
        .output()
        .unwrap();
    t.join().unwrap();
    assert!(peer.status.success(), "peer-check failed: {}", String::from_utf8_lossy(&peer.stdout));
    let peer_json: Value = serde_json::from_slice(&peer.stdout).unwrap();
    assert_eq!(peer_json["same_user"], true);
    assert!(peer_json["peer_pid"].as_i64().unwrap() > 0);

    // Real stdio MCP server subprocess check.
    let mut child = Command::new(bin)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
        )
        .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 15);
}

#[cfg(target_os = "macos")]
#[test]
fn status_under_empty_home_reports_missing_keychain() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_agent-autofill-rs"))
        .env("HOME", home)
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .arg("--db")
        .arg(dir.path().join("vault.db"))
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let snapshot: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(snapshot["broker"]["status"], "unavailable");
    assert_eq!(snapshot["keychain"]["code"], "keychain_not_found");
    assert_eq!(snapshot["keychain"]["os_status"], -25307);
}

#[test]
fn router_discovery_and_dispatch_match_every_operation() {
    let store = Store::open_in_memory(Some(&[b'm'; 32])).unwrap();
    let broker = Broker::new(store).unwrap();
    let token = broker.create_agent("service:test").unwrap();
    broker.enable_trusted_local("service:test").unwrap();
    let mut target = ServerTarget::direct(broker, Some(("service:test".into(), token.expose().into())));
    let tools = tools_catalog();
    let names = call_tool(&mut target, 1, "autofill_tools", json!({"action": "list"}));
    assert_eq!(names.as_array().unwrap().len(), 32);
    for (i, tool) in tools.as_array().unwrap().iter().enumerate() {
        let name = tool["name"].as_str().unwrap();
        assert_eq!(names[i], name);
        let described = call_tool(
            &mut target,
            2,
            "autofill_tools",
            json!({"action": "describe", "name": name}),
        );
        assert_eq!(described, *tool);
        let direct = rpc(&mut target, json!({
            "id": 3, "method": "tools/call", "params": {"name": name}
        }));
        let routed = rpc(&mut target, json!({
            "id": 3, "method": "tools/call", "params": {"name": "autofill_tools",
                "arguments": {"action": "call", "name": name, "arguments": {}}}
        }));
        assert_eq!(routed, direct, "{name}");
        assert!(!routed.to_string().contains("unknown method"));
        if name == "write_records" {
            assert_eq!(routed["error"]["message"], "confirmed must be true");
        }
    }
}

#[test]
fn router_rejects_invalid_envelopes_and_unauthorized_writes() {
    let store = Store::open_in_memory(Some(&[b'm'; 32])).unwrap();
    let mut target = ServerTarget::direct(Broker::new(store).unwrap(), None);
    for args in [
        json!({}),
        json!({"action": "list", "name": "write_records"}),
        json!({"action": "call", "name": "private-sentinel"}),
        json!({"action": "call", "name": "autofill_tools"}),
        json!({"action": "call", "name": "list_sources", "arguments": []}),
        json!({"action": "call", "name": "write_records", "confirmed": true}),
        json!({"action": "describe", "name": "list_sources", "arguments": {}}),
        json!({"action": "invalid", "name": "list_sources"}),
    ] {
        let reply = rpc(&mut target, json!({
            "id": 1, "method": "tools/call",
            "params": {"name": "autofill_tools", "arguments": args}
        }));
        assert_eq!(reply["error"]["code"], -32000);
        assert!(!reply.to_string().contains("private-sentinel"));
    }
    let denied = rpc(&mut target, json!({
        "id": 2, "method": "tools/call", "params": {"name": "autofill_tools",
            "arguments": {"action": "call", "name": "write_records",
                "arguments": {"confirmed": true, "agent_token": "private-sentinel"}}}
    }));
    assert_eq!(denied["error"]["message"], "agent authentication failed");
    assert!(!denied.to_string().contains("private-sentinel"));
}

#[test]
fn consent_help_and_invalid_options_never_open_a_database_or_echo_inputs() {
    let dir = tempfile::tempdir().unwrap();
    for (args, code) in [
        (vec!["authorize-keychain", "--help"], 0),
        (vec!["--db", "private-sentinel", "authorize-keychain"], 2),
        (vec!["authorize-keychain", "--db", "private-sentinel"], 2),
        (vec!["authorize-keychain", "private-sentinel"], 2),
        (vec!["check-keychain", "--help"], 0),
        (vec!["--db", "private-sentinel", "check-keychain"], 2),
        (vec!["check-keychain", "--db", "private-sentinel"], 2),
        (vec!["check-keychain", "private-sentinel"], 2),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_agent-autofill-rs"))
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("XDG_DATA_HOME", dir.path())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(output.stderr.is_empty(), code == 0);
        assert_eq!(output.stdout.is_empty(), code != 0);
        for stream in [output.stdout, output.stderr] {
            assert!(!String::from_utf8_lossy(&stream).contains("private-sentinel"));
        }
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }
}
