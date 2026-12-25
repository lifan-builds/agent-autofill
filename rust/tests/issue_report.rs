// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Comprehensive tests for native Option A `report_issue` (schema, boundary sanitizer,
//! two-step confirmation, URL cap/fallback, MCP annotations/vault-free dispatch, and CLI).

use agent_autofill_rs::cli::run_report_issue_cli;
use agent_autofill_rs::error::{BrokerError, CredentialStoreError};
use agent_autofill_rs::issue_report::{
    AGENT_REPORT_LABEL, DESCRIPTION_MAX_CHARS, DIAGNOSTICS_MAX_CHARS, GITHUB_ISSUES_NEW_BASE,
    GITHUB_REPO, GhRunner, GhSubmitReceipt, ISSUE_CATEGORIES, MAX_GITHUB_ISSUE_URL_CHARS,
    MAX_PAYLOAD_BYTES, TITLE_MAX_CHARS, default_redacted_diagnostics, detect_sensitive_data,
    execute_report_issue, parse_issue_report_input, sanitize_home_dirs,
};
use agent_autofill_rs::keychain::{DEFAULT_SERVICE, KeychainBackend, KeyringProvider};
use agent_autofill_rs::mcp::{
    PACKAGE_VERSION, Profile, ServerTarget, handle_jsonrpc_line, tools_catalog,
};
use serde_json::{Map, Value, json};
use std::process::Command;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

struct MockGh {
    authed: bool,
    submit_result: Result<GhSubmitReceipt, String>,
    calls: Mutex<Vec<(String, String, Vec<String>)>>,
}

impl MockGh {
    fn authed_ok(url: &str, number: Option<u64>) -> Self {
        Self {
            authed: true,
            submit_result: Ok(GhSubmitReceipt {
                issue_url: url.to_string(),
                issue_number: number,
            }),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn unauthed() -> Self {
        Self {
            authed: false,
            submit_result: Err("should not be invoked".into()),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn authed_err(msg: &str) -> Self {
        Self {
            authed: true,
            submit_result: Err(msg.to_string()),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl GhRunner for MockGh {
    fn is_authenticated(&self) -> bool {
        self.authed
    }

    fn create_issue(
        &self,
        repo: &str,
        title: &str,
        _body: &str,
        labels: &[&str],
    ) -> Result<GhSubmitReceipt, String> {
        self.calls.lock().unwrap().push((
            repo.to_string(),
            title.to_string(),
            labels.iter().map(|s| (*s).to_string()).collect(),
        ));
        self.submit_result.clone()
    }
}

struct PanicKeychain;

impl KeychainBackend for PanicKeychain {
    fn get_password(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
        panic!("report_issue must never read Keychain")
    }

    fn set_password(&self, _: &str, _: &str, _: &str) -> Result<(), CredentialStoreError> {
        panic!("report_issue must never write Keychain")
    }
}

fn map_from(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

#[test]
fn accepts_all_categories_auto_populates_version_and_diagnostics() {
    for category in ISSUE_CATEGORIES {
        let params = map_from(json!({
            "category": category,
            "title": format!("Valid {category} issue report"),
            "description": "request_otp timed out waiting for a 6-digit code on 2026-12-24 after Keychain returned OSStatus -25293.",
            "toolName": "request_otp"
        }));
        let parsed = parse_issue_report_input(&params).unwrap();
        assert_eq!(parsed.category, *category);
        assert_eq!(parsed.version, PACKAGE_VERSION);
        assert_eq!(parsed.tool_name.as_deref(), Some("request_otp"));
        assert!(!parsed.confirmed_by_user);
        assert!(parsed.redacted_diagnostics.contains(PACKAGE_VERSION));
        assert!(
            detect_sensitive_data(&parsed.redacted_diagnostics).is_none(),
            "auto diagnostics must pass sanitizer: {}",
            parsed.redacted_diagnostics
        );
    }
}

#[test]
fn enforces_schema_limits_control_chars_unknown_fields_and_16kib_cap() {
    let invalid_cases = vec![
        json!({"title": "Missing cat", "description": "Valid description text here."}),
        json!({"category": "invalid_cat", "title": "Bad cat", "description": "Valid description text here."}),
        json!({"category": "bug", "title": "ab", "description": "Valid description text here."}),
        json!({"category": "bug", "title": "a".repeat(TITLE_MAX_CHARS + 1), "description": "Valid description text here."}),
        json!({"category": "bug", "title": "Line one\nLine two", "description": "Valid description text here."}),
        json!({"category": "bug", "title": "Short desc", "description": "too short"}),
        json!({"category": "bug", "title": "Huge desc", "description": "x".repeat(DESCRIPTION_MAX_CHARS + 1)}),
        json!({"category": "bug", "title": "Bad tool", "description": "Valid description text here.", "toolName": "bad tool name!"}),
        json!({"category": "bug", "title": "Long version", "description": "Valid description text here.", "version": "1".repeat(41)}),
        json!({"category": "bug", "title": "Long diag", "description": "Valid description text here.", "redactedDiagnostics": "d".repeat(DIAGNOSTICS_MAX_CHARS + 1)}),
        json!({"category": "bug", "title": "Bad bool", "description": "Valid description text here.", "confirmedByUser": "true"}),
        json!({"category": "bug", "title": "Extra key", "description": "Valid description text here.", "extraField": "nope"}),
    ];

    for case in invalid_cases {
        let err = parse_issue_report_input(&map_from(case.clone())).unwrap_err();
        assert!(
            matches!(err, BrokerError::Validation { .. }),
            "expected ValidationError for {case}, got {err:?}"
        );
    }

    // Payload exceeding 16 KiB must fail fast.
    let huge = map_from(json!({
        "category": "bug",
        "title": "Payload limit test",
        "description": "a".repeat(MAX_PAYLOAD_BYTES + 100),
    }));
    let err = parse_issue_report_input(&huge).unwrap_err();
    match err {
        BrokerError::Validation { reason, .. } => assert_eq!(reason, "payload_too_large"),
        other => panic!("expected payload_too_large, got {other:?}"),
    }
}

#[test]
fn sanitizer_hard_rejects_secrets_pii_paths_vault_otp_and_keychain_without_echoing() {
    let cases: &[(&str, &str, &str)] = &[
        ("private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...", "MIIE"),
        ("private_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn...", "b3Blbn"),
        ("credentialed_uri", "Failed connecting to postgres://admin:s3cr3tpass@db.example.internal:5432/app", "s3cr3tpass"),
        ("credentialed_uri", "Cache error redis://default:myredispwd@127.0.0.1:6379/0", "myredispwd"),
        ("auth_header", "Request sent Authorization: Bearer tok_super_secret_123456789", "tok_super_secret_123456789"),
        ("auth_header", "Header Cookie: sessionid=deadbeefcafebabe1234", "deadbeefcafebabe1234"),
        ("api_key_or_token", "Key sk-proj-abcdefghijklmnopqrstuvwxyz123456 failed", "sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
        ("api_key_or_token", "PAT ghp_1234567890abcdefghij1234567890abcdef rejected", "ghp_1234567890abcdefghij1234567890abcdef"),
        ("api_key_or_token", "AWS AKIAIOSFODNN7EXAMPLE leaked", "AKIAIOSFODNN7EXAMPLE"),
        ("api_key_or_token", "Slack xoxb-123456789012-abcdefghij leaked", "xoxb-123456789012-abcdefghij"),
        ("api_key_or_token", "JWT eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc12345 failed", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
        ("email_address", "Contact alice.smith@example.com for repro", "alice.smith@example.com"),
        ("ssn", "Form contained SSN 123-45-6789 unexpectedly", "123-45-6789"),
        ("card_or_account_number", "Card 4111-1111-1111-1111 failed to match", "4111-1111-1111-1111"),
        ("card_or_account_number", "Amex 3782 822463 10005 showed wrong hint", "3782 822463 10005"),
        ("card_or_account_number", "Account 5425233430109903 rejected", "5425233430109903"),
        ("phone_number", "SMS arrived from +1-415-555-0199 today", "415-555-0199"),
        ("phone_number", "Call (415) 555-0199 to verify", "555-0199"),
        ("phone_number", "International +44 20 7946 0958 failed", "7946 0958"),
        ("raw_home_path", "Database at /Users/alice/.agent-autofill.sqlite3 failed", "/Users/alice"),
        ("raw_home_path", "Config in /home/bob/.config/agent-autofill failed", "/home/bob"),
        ("raw_home_path", r"Vault C:\Users\carol\.agent-autofill.sqlite3 locked", r"C:\Users\carol"),
        // Domain-specific: Vault values
        ("vault_value", "Ciphertext gAAAAABnFakeFernetPayload0123456789abcdefghijklmnopqrstuvwxyz== leaked", "gAAAAABnFakeFernetPayload"),
        ("vault_value", "Secret name local-agent:v1:0123456789abcdef01234567 appeared", "local-agent:v1:0123456789abcdef01234567"),
        ("vault_value", "Field had password=MyVaultPassword99! during fill", "MyVaultPassword99!"),
        ("vault_value", r#"Dump: {"values": {"cvv": "999"}}"#, "999"),
        ("vault_value", "Token aa_tok_supersecret123456 failed", "aa_tok_supersecret123456"),
        // Domain-specific: OTPs / verification codes
        ("otp_or_verification_code", "Extracted OTP: 482910 from wrong email", "482910"),
        ("otp_or_verification_code", "Your verification code is 123-456 for login", "123-456"),
        ("otp_or_verification_code", "2FA code 839201 expired too fast", "839201"),
        ("otp_or_verification_code", "WebOTP @bank.example #948271 failed", "948271"),
        ("otp_or_verification_code", "URI otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP failed", "JBSWY3DPEHPK3PXP"),
        // Domain-specific: Keychain labels / passwords
        ("keychain_secret_or_label", "Keychain account vault:v1 returned error", "vault:v1"),
        ("keychain_secret_or_label", "Ran security find-generic-password -s agent-autofill -w", "find-generic-password"),
        ("keychain_secret_or_label", "Keychain item Chrome Safe Storage prompt loop", "Chrome Safe Storage"),
        ("keychain_secret_or_label", "keychain password=hunter2_secret", "hunter2_secret"),
        ("keychain_secret_or_label", r#"dump showed "acct"<blob>="my-vault-account""#, "my-vault-account"),
    ];

    for (expected_code, sample, secret_needle) in cases {
        let params = map_from(json!({
            "category": "bug",
            "title": "Sanitizer boundary check",
            "description": sample,
        }));
        let err = parse_issue_report_input(&params).unwrap_err();
        match err {
            BrokerError::Validation {
                reason,
                field,
                message,
            } => {
                assert_eq!(
                    reason, *expected_code,
                    "wrong reason for sample {sample:?}: got {reason}, message={message}"
                );
                assert_eq!(field.as_deref(), Some("description"));
                assert!(
                    !message.contains(secret_needle),
                    "error message leaked sensitive needle {secret_needle:?}: {message}"
                );
            }
            other => panic!("expected ValidationError for {sample:?}, got {other:?}"),
        }
    }

    // Raw home paths in caller-supplied redactedDiagnostics must also hard-reject.
    let bad_diag = map_from(json!({
        "category": "bug",
        "title": "Diagnostics path check",
        "description": "Valid description without any sensitive data.",
        "redactedDiagnostics": "db=/Users/alice/.agent-autofill.sqlite3"
    }));
    let err = parse_issue_report_input(&bad_diag).unwrap_err();
    match err {
        BrokerError::Validation { reason, field, .. } => {
            assert_eq!(reason, "raw_home_path");
            assert_eq!(field.as_deref(), Some("redactedDiagnostics"));
        }
        other => panic!("expected raw_home_path on redactedDiagnostics, got {other:?}"),
    }
}

#[test]
fn sanitize_home_dirs_and_default_diagnostics_replace_home_with_tilde() {
    assert_eq!(
        sanitize_home_dirs("/Users/alice/.agent-autofill.sqlite3"),
        "~/.agent-autofill.sqlite3"
    );
    assert_eq!(
        sanitize_home_dirs("/home/bob/.config/agent-autofill"),
        "~/.config/agent-autofill"
    );
    assert_eq!(
        sanitize_home_dirs(r"C:\Users\carol\.agent-autofill.sqlite3"),
        r"~\.agent-autofill.sqlite3"
    );
    let diag = default_redacted_diagnostics();
    assert!(diag.contains(&format!("version={PACKAGE_VERSION}")));
    assert!(detect_sensitive_data(&diag).is_none());
}

#[test]
fn two_step_confirmation_draft_gh_submit_and_fallback() {
    let base_params = json!({
        "category": "wrong_behavior",
        "title": "match_form_fields misclassifies postal code label",
        "description": "A German checkout form with label PLZ was not mapped to postal_code.",
        "toolName": "match_form_fields",
        "redactedDiagnostics": "runtime=rust version=0.3.5 os=macos arch=aarch64 db=~/.agent-autofill.sqlite3"
    });

    // Step 1: confirmedByUser omitted (defaults to false) -> draft_ready, never invokes gh create_issue.
    let gh_draft = MockGh::authed_ok("https://github.com/lifan-builds/agent-autofill/issues/99", Some(99));
    let draft_res = execute_report_issue(&map_from(base_params.clone()), &gh_draft).unwrap();
    assert_eq!(draft_res["status"], "draft_ready");
    assert_eq!(draft_res["canSubmitViaGh"], true);
    assert_eq!(draft_res["urlTruncated"], false);
    assert_eq!(draft_res["draft"]["repository"], GITHUB_REPO);
    assert_eq!(
        draft_res["draft"]["labels"],
        json!([AGENT_REPORT_LABEL, "wrong_behavior"])
    );
    let url = draft_res["githubIssueUrl"].as_str().unwrap();
    assert!(url.starts_with(GITHUB_ISSUES_NEW_BASE));
    assert!(url.contains("labels=agent-report%2Cwrong_behavior"));
    assert!(url.len() <= MAX_GITHUB_ISSUE_URL_CHARS);
    assert!(gh_draft.calls.lock().unwrap().is_empty());

    // Step 2a: confirmedByUser=true + authenticated gh -> submitted with issueUrl & issueNumber.
    let mut confirmed = map_from(base_params.clone());
    confirmed.insert("confirmedByUser".into(), Value::Bool(true));
    let gh_ok = MockGh::authed_ok(
        "https://github.com/lifan-builds/agent-autofill/issues/42",
        Some(42),
    );
    let sub_res = execute_report_issue(&confirmed, &gh_ok).unwrap();
    assert_eq!(sub_res["status"], "submitted");
    assert_eq!(sub_res["submittedVia"], "gh");
    assert_eq!(
        sub_res["issueUrl"],
        "https://github.com/lifan-builds/agent-autofill/issues/42"
    );
    assert_eq!(sub_res["issueNumber"], 42);
    assert_eq!(gh_ok.calls.lock().unwrap().len(), 1);

    // Step 2b: confirmedByUser=true + unauthenticated gh -> manual_submission_required with githubIssueUrl.
    let gh_none = MockGh::unauthed();
    let fallback_res = execute_report_issue(&confirmed, &gh_none).unwrap();
    assert_eq!(fallback_res["status"], "manual_submission_required");
    assert_eq!(fallback_res["reason"], "gh_unavailable_or_unauthenticated");
    assert_eq!(fallback_res["canSubmitViaGh"], false);
    assert!(
        fallback_res["githubIssueUrl"]
            .as_str()
            .unwrap()
            .starts_with(GITHUB_ISSUES_NEW_BASE)
    );

    // Step 2c: confirmedByUser=true + gh submit failure -> manual_submission_required with explicit reason.
    let gh_fail = MockGh::authed_err("HTTP 503 service unavailable");
    let fail_res = execute_report_issue(&confirmed, &gh_fail).unwrap();
    assert_eq!(fail_res["status"], "manual_submission_required");
    assert_eq!(fail_res["reason"], "gh_submit_failed");
    assert!(
        fail_res["message"]
            .as_str()
            .unwrap()
            .contains("HTTP 503 service unavailable")
    );
}

#[test]
fn caps_github_issue_url_at_6000_chars_with_markdown_fallback() {
    // Use percent-encoded characters (spaces + punctuation) in description & diagnostics so the
    // encoded URL exceeds 6000 chars while staying well within field & 16 KiB limits.
    let long_desc = "Expected form classifier to match shipping address fields cleanly! ".repeat(58);
    let long_diag = "step=check_field status=unmatched reason=unknown_label\n".repeat(32);
    let params = map_from(json!({
        "category": "compatibility",
        "title": "Long compatibility report testing URL cap and markdown fallback",
        "description": long_desc,
        "redactedDiagnostics": long_diag,
    }));
    let gh = MockGh::unauthed();
    let res = execute_report_issue(&params, &gh).unwrap();
    assert_eq!(res["status"], "draft_ready");
    assert_eq!(res["urlTruncated"], true);
    let url = res["githubIssueUrl"].as_str().unwrap();
    assert!(
        url.len() <= MAX_GITHUB_ISSUE_URL_CHARS,
        "URL exceeded 6000 chars: {}",
        url.len()
    );
    let fallback = res["markdownFallback"].as_str().unwrap();
    assert_eq!(fallback, res["draft"]["body"].as_str().unwrap());
    assert!(fallback.contains("step=check_field"));
}

#[test]
fn mcp_exposes_annotations_and_dispatches_vault_free() {
    // Verify annotations in both tools_catalog() and Core tools/list.
    let catalog = tools_catalog();
    let full_entry = catalog
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "report_issue")
        .expect("report_issue missing from tools_catalog");
    assert_eq!(
        full_entry["annotations"],
        json!({
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": true
        })
    );

    let provider = Arc::new(KeyringProvider::with_backend(
        DEFAULT_SERVICE,
        Arc::new(PanicKeychain),
    ));
    let mut target = ServerTarget::lazy(Profile::Core, None, None, None, Some(provider));

    let list_resp = handle_jsonrpc_line(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
        &mut target,
    )
    .unwrap();
    let core_entry = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "report_issue")
        .expect("report_issue missing from core_tools");
    assert_eq!(core_entry["annotations"], full_entry["annotations"]);

    // Direct tools/call works without ever touching Keychain or opening a vault DB.
    let call_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "report_issue",
                "arguments": {
                    "category": "docs",
                    "title": "Clarify zero-FDA setup note",
                    "description": "Please document that Messages 2FA works without Full Disk Access."
                }
            }
        })
        .to_string(),
        &mut target,
    )
    .unwrap();
    assert!(call_resp.get("error").is_none(), "unexpected error: {call_resp}");
    let payload: Value =
        serde_json::from_str(call_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["status"], "draft_ready");

    // Validation rejection returns structured JSON-RPC error with reason & field.
    let err_resp = handle_jsonrpc_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "report_issue",
                "arguments": {
                    "category": "bug",
                    "title": "Leaked secret test",
                    "description": "Leaked OTP: 482910 during verification."
                }
            }
        })
        .to_string(),
        &mut target,
    )
    .unwrap();
    assert_eq!(err_resp["error"]["type"], "ValidationError");
    assert_eq!(err_resp["error"]["reason"], "otp_or_verification_code");
    assert_eq!(err_resp["error"]["field"], "description");
    assert!(!err_resp["error"]["message"].as_str().unwrap().contains("482910"));
}

#[test]
fn cli_report_issue_json_draft_and_validation_error() {
    let gh = MockGh::unauthed();
    let ok_code = run_report_issue_cli(
        &[
            "--category".into(),
            "missing_feature".into(),
            "--title".into(),
            "Support custom IMAP folder list".into(),
            "--description".into(),
            "Allow selecting a secondary IMAP folder for verification codes.".into(),
            "--json".into(),
        ],
        &gh,
    );
    assert_eq!(ok_code, 0);

    let bad_code = run_report_issue_cli(
        &[
            "--category=bug".into(),
            "--title=Leak test".into(),
            "--description=User email alice@example.com failed".into(),
            "--json".into(),
        ],
        &gh,
    );
    assert_eq!(bad_code, 1);

    // End-to-end compiled binary CLI smoke test (draft mode only, zero network/Keychain).
    let bin = env!("CARGO_BIN_EXE_agent-autofill-rs");
    let out = Command::new(bin)
        .args([
            "report-issue",
            "--category",
            "bug",
            "--title",
            "CLI binary smoke test",
            "--description",
            "Verify agent-autofill-rs report-issue emits draft_ready JSON cleanly.",
            "--tool-name",
            "report_issue",
            "--json",
        ])
        .output()
        .expect("failed to execute agent-autofill-rs");
    assert!(
        out.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["status"], "draft_ready");
    assert_eq!(parsed["draft"]["category"], "bug");
    assert_eq!(parsed["draft"]["toolName"], "report_issue");
    assert!(
        parsed["githubIssueUrl"]
            .as_str()
            .unwrap()
            .starts_with(GITHUB_ISSUES_NEW_BASE)
    );
}
