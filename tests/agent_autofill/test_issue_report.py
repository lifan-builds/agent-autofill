# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Tests for Option A `report_issue` Python parity (sanitizer, two-step confirmation, MCP, CLI, skill)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from agent_autofill import __version__, cli, server
from agent_autofill.catalog import TOOLS, core_tools
from agent_autofill.issue_report import (
    GITHUB_ISSUES_NEW_BASE,
    GITHUB_REPO,
    MAX_GITHUB_ISSUE_URL_CHARS,
    MAX_PAYLOAD_BYTES,
    GhSubmitError,
    GhSubmitReceipt,
    ValidationError,
    default_redacted_diagnostics,
    detect_sensitive_data,
    execute_report_issue,
    parse_issue_report_input,
    sanitize_home_dirs,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class _MockGh:
    def __init__(
        self,
        *,
        authed: bool = False,
        receipt: GhSubmitReceipt | None = None,
        error: str | None = None,
    ) -> None:
        self._authed = authed
        self._receipt = receipt
        self._error = error
        self.calls: list[tuple[str, str, tuple[str, ...]]] = []

    def is_authenticated(self) -> bool:
        return self._authed

    def create_issue(
        self, repo: str, title: str, _body: str, labels: tuple[str, ...]
    ) -> GhSubmitReceipt:
        self.calls.append((repo, title, labels))
        if self._error is not None:
            raise GhSubmitError(self._error)
        assert self._receipt is not None
        return self._receipt


def test_catalog_and_core_tools_expose_report_issue_with_annotations() -> None:
    expected_annotations = {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    }
    full = next(t for t in TOOLS if t["name"] == "report_issue")
    core = next(t for t in core_tools() if t["name"] == "report_issue")
    assert full["annotations"] == expected_annotations
    assert core["annotations"] == expected_annotations
    assert full["inputSchema"]["additionalProperties"] is False


def test_sanitizer_rejects_all_forbidden_classes_without_echoing_secret() -> None:
    samples = [
        ("private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE1234", "MIIE1234"),
        ("credentialed_uri", "redis://:supersecret@127.0.0.1:6379/0", "supersecret"),
        ("auth_header", "Authorization: Bearer tok_secret_1234567890", "tok_secret_1234567890"),
        ("auth_header", "Cookie: session=abcd1234efgh5678", "abcd1234efgh5678"),
        ("api_key_or_token", "sk-proj-abcdefghijklmnopqrstuvwxyz1234", "sk-proj-abcdefghijklmnopqrstuvwxyz1234"),
        ("api_key_or_token", "ghp_1234567890abcdefghij1234567890abcdef", "ghp_1234567890abcdefghij1234567890abcdef"),
        ("api_key_or_token", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("api_key_or_token", "xoxb-123456789012-abcdefghij", "xoxb-123456789012-abcdefghij"),
        ("api_key_or_token", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc12345", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
        ("email_address", "Reach out to user@example.com for logs", "user@example.com"),
        ("ssn", "SSN 123-45-6789 appeared in form", "123-45-6789"),
        ("card_or_account_number", "Card 4111-1111-1111-1111 failed", "4111-1111-1111-1111"),
        ("phone_number", "SMS from +1-415-555-0199 missed", "415-555-0199"),
        ("raw_home_path", "DB at /Users/alice/.agent-autofill.sqlite3", "/Users/alice"),
        ("raw_home_path", "Path /home/bob/.config/agent-autofill", "/home/bob"),
        ("raw_home_path", r"Path C:\Users\carol\.agent-autofill.sqlite3", r"C:\Users\carol"),
        ("vault_value", "Token gAAAAABnFakeFernetPayload0123456789abcdefghijklmnopqrstuvwxyz==", "gAAAAABnFakeFernetPayload"),
        ("vault_value", "password=MyVaultSecret99!", "MyVaultSecret99!"),
        ("otp_or_verification_code", "Verification code: 482910 failed", "482910"),
        ("otp_or_verification_code", "otpauth://totp/Example:u?secret=JBSWY3DPEHPK3PXP", "JBSWY3DPEHPK3PXP"),
        ("keychain_secret_or_label", "Keychain account vault:v1 failed", "vault:v1"),
        ("keychain_secret_or_label", "security find-generic-password -s agent-autofill -w", "find-generic-password"),
        ("keychain_secret_or_label", "keychain password=topsecretpass", "topsecretpass"),
    ]
    for expected_reason, text, secret in samples:
        with pytest.raises(ValidationError) as exc_info:
            parse_issue_report_input(
                {
                    "category": "bug",
                    "title": "Sanitizer test",
                    "description": text,
                }
            )
        assert exc_info.value.reason == expected_reason
        assert exc_info.value.field == "description"
        assert secret not in str(exc_info.value)


def test_payload_cap_and_home_redaction_and_two_step_flow() -> None:
    with pytest.raises(ValidationError) as exc_info:
        parse_issue_report_input(
            {
                "category": "bug",
                "title": "Too large",
                "description": "a" * (MAX_PAYLOAD_BYTES + 10),
            }
        )
    assert exc_info.value.reason == "payload_too_large"

    assert sanitize_home_dirs("/Users/alice/.agent-autofill.sqlite3") == "~/.agent-autofill.sqlite3"
    diag = default_redacted_diagnostics()
    assert __version__ in diag
    assert detect_sensitive_data(diag) is None

    base = {
        "category": "bug",
        "title": "Doctor reports stale socket path",
        "description": "When fmu-ax restarts, doctor still prints the previous socket status.",
        "toolName": "report_issue",
    }
    gh_ok = _MockGh(
        authed=True,
        receipt=GhSubmitReceipt(
            issue_url="https://github.com/lifan-builds/agent-autofill/issues/17",
            issue_number=17,
        ),
    )
    draft = execute_report_issue(base, gh=gh_ok)
    assert draft["status"] == "draft_ready"
    assert draft["canSubmitViaGh"] is True
    assert draft["draft"]["repository"] == GITHUB_REPO
    assert draft["githubIssueUrl"].startswith(GITHUB_ISSUES_NEW_BASE)
    assert gh_ok.calls == []

    submitted = execute_report_issue({**base, "confirmedByUser": True}, gh=gh_ok)
    assert submitted["status"] == "submitted"
    assert submitted["issueNumber"] == 17
    assert len(gh_ok.calls) == 1

    fallback = execute_report_issue({**base, "confirmedByUser": True}, gh=_MockGh(authed=False))
    assert fallback["status"] == "manual_submission_required"
    assert fallback["reason"] == "gh_unavailable_or_unauthenticated"

    long_res = execute_report_issue(
        {
            "category": "compatibility",
            "title": "Long URL cap check",
            "description": "Unmatched international address field in checkout form! " * 65,
            "redactedDiagnostics": "field=postal status=unmatched reason=locale\n" * 35,
        },
        gh=_MockGh(authed=False),
    )
    assert long_res["urlTruncated"] is True
    assert len(long_res["githubIssueUrl"]) <= MAX_GITHUB_ISSUE_URL_CHARS
    assert long_res["markdownFallback"] == long_res["draft"]["body"]


def test_python_mcp_server_and_cli_report_issue_are_vault_free(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(server, "KeyringProvider", lambda: pytest.fail("unexpected vault access"))
    req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "report_issue",
            "arguments": {
                "category": "docs",
                "title": "Document report_issue workflow",
                "description": "Add examples for report_issue two-step confirmation.",
            },
        },
    }
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(req) + "\n"))
    server.main([])
    reply = json.loads(capsys.readouterr().out.strip())
    assert "error" not in reply
    payload = json.loads(reply["result"]["content"][0]["text"])
    assert payload["status"] == "draft_ready"

    rc = cli.main(
        [
            "report-issue",
            "--category",
            "bug",
            "--title",
            "CLI JSON draft check",
            "--description",
            "Verify Python CLI report-issue --json returns a clean draft.",
            "--json",
        ]
    )
    assert rc == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["status"] == "draft_ready"

    bad_rc = cli.main(
        [
            "report-issue",
            "--category",
            "bug",
            "--title",
            "CLI leak check",
            "--description",
            "Leaked key sk-proj-abcdefghijklmnopqrstuvwxyz1234",
            "--json",
        ]
    )
    assert bad_rc == 1
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload["error"]["type"] == "ValidationError"
    assert err_payload["error"]["reason"] == "api_key_or_token"


def test_skill_md_documents_report_issue_guardrails() -> None:
    for rel in (
        "agent_autofill/bundle/skills/agent-autofill/SKILL.md",
        ".agents/skills/agent-autofill/SKILL.md",
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "report_issue" in text
        assert "confirmedByUser" in text
        assert "Keychain" in text
        assert "OTP" in text
