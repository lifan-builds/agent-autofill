# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Offline mocked tests for Item 209 Phase 0 + Phase 1 permission onboarding (AF-T1..AF-T7)."""

from __future__ import annotations

import io
import json
import socket
import subprocess
import sys
import tempfile
import threading
from http.client import HTTPConnection
from pathlib import Path
from queue import Queue
from types import SimpleNamespace

import pytest

from agent_autofill import chrome, cli, messages_adapter, permissions, server, storage
from agent_autofill.inbox import make_server
from agent_autofill.permissions import (
    DIAGNOSTIC_KEYCHAIN_COMMAND,
    PERMISSION_STATES,
    build_setup_tasks_snapshot,
    classify_keychain_error,
    inspect_mcp_clients,
    probe_keychain_non_interactive,
)
from agent_autofill.service import Broker
from agent_autofill.status import _local_source_snapshot, _startup_failure_snapshot, _status_snapshot
from agent_autofill.storage import CredentialStoreError, Store


# ---------------------------------------------------------------------------
# AF-T1: start / onboard / demo zero Keychain / SQLite touch before selection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("argv", [["demo"], ["start", "--mode", "demo"], ["onboard", "--mode", "demo"]])
def test_af_t1_demo_and_mode_demo_never_touch_keychain_or_broker(monkeypatch, capsys, argv):
    keychain_calls = 0

    def fail_broker(_path):
        nonlocal keychain_calls
        keychain_calls += 1
        pytest.fail("broker/Keychain must not be opened in demo mode")

    def fail_sec(*_args, **_kwargs):
        nonlocal keychain_calls
        keychain_calls += 1
        pytest.fail("SecKeychain must not be touched in demo mode")

    monkeypatch.setattr(cli, "_broker", fail_broker)
    monkeypatch.setattr(storage, "_macos_default_keychain_status", fail_sec)
    monkeypatch.setattr(storage, "_macos_get_keychain_user_interaction", fail_sec)

    assert cli.main(argv) == 0
    assert keychain_calls == 0
    out = capsys.readouterr().out
    assert "Synthetic" in out or "demo" in out.lower()


@pytest.mark.parametrize("command", ["start", "onboard"])
@pytest.mark.parametrize("choice", ["q", "1", ""])
def test_af_t1_start_and_onboard_present_welcome_and_mode_choice_before_keychain(
    monkeypatch, capsys, command, choice
):
    keychain_calls = 0

    def fail_broker(_path):
        nonlocal keychain_calls
        keychain_calls += 1
        pytest.fail("start/onboard must not touch Keychain before vault mode is chosen")

    monkeypatch.setattr(cli, "_broker", fail_broker)
    monkeypatch.setattr("builtins.input", lambda _prompt: choice)

    assert cli.main([command]) == 0
    assert keychain_calls == 0
    out = capsys.readouterr().out
    assert "Task-first local setup" in out
    assert "Keychain and SQLite are not opened yet" in out


def test_af_t1_start_eof_exits_cleanly_without_touching_keychain(monkeypatch):
    monkeypatch.setattr(
        cli, "_broker", lambda _path: pytest.fail("EOF on start must not touch Keychain")
    )

    def raise_eof(_prompt):
        raise EOFError

    monkeypatch.setattr("builtins.input", raise_eof)
    assert cli.main(["start"]) == 0


# ---------------------------------------------------------------------------
# AF-T2: Non-interactive Keychain probe, blocked_os_auth, and no re-authorize
# ---------------------------------------------------------------------------


def test_af_t2_blocked_os_auth_on_25293_and_failed_fresh_process_verification(monkeypatch):
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    err_25293 = CredentialStoreError(OSError(-25293, "synthetic-private"))
    res_25293 = classify_keychain_error(err_25293)
    assert res_25293["state"] == "blocked_os_auth"
    assert res_25293["allow_retry"] is False
    assert DIAGNOSTIC_KEYCHAIN_COMMAND in res_25293["next_action"]
    assert "authorize-keychain" not in res_25293["next_action"]
    assert "synthetic-private" not in json.dumps(res_25293)

    res_always = classify_keychain_error(
        CredentialStoreError(OSError(-25308, "synthetic-private")),
        always_allow_already_selected=True,
    )
    assert res_always["state"] == "blocked_os_auth"
    assert res_always["allow_retry"] is False
    assert "authorize-keychain" not in res_always["next_action"]

    res_fresh = probe_keychain_non_interactive(fresh_process_verified=False)
    assert res_fresh["state"] == "blocked_os_auth"
    assert res_fresh["allow_retry"] is False
    assert DIAGNOSTIC_KEYCHAIN_COMMAND in res_fresh["next_action"]
    assert "authorize-keychain" not in res_fresh["next_action"]


def test_af_t2_macos_keychain_non_interactive_restores_previous_state(monkeypatch):
    events: list[tuple[str, bool]] = []
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    monkeypatch.setattr(storage, "_macos_get_keychain_user_interaction", lambda: (0, True))
    monkeypatch.setattr(
        storage,
        "_macos_set_keychain_user_interaction",
        lambda allowed: (events.append(("set", allowed)) or 0),
    )

    with storage.macos_keychain_non_interactive():
        assert events == [("set", False)]
    assert events == [("set", False), ("set", True)]

    # If already restricted, exit must not re-enable user interaction.
    events.clear()
    monkeypatch.setattr(storage, "_macos_get_keychain_user_interaction", lambda: (0, False))
    with storage.macos_keychain_non_interactive():
        assert events == []
    assert events == []


def test_af_t2_python_stdio_mcp_enforces_non_interactive_and_fails_closed(
    monkeypatch, capsys, tmp_path
):
    guard_entered = 0

    from contextlib import contextmanager

    @contextmanager
    def spy_guard():
        nonlocal guard_entered
        guard_entered += 1
        yield

    class BlockedKeyring:
        def load_or_create(self, _name):
            raise CredentialStoreError(OSError(-25293, "synthetic-secret"))

    monkeypatch.setattr(storage.sys, "platform", "darwin")
    monkeypatch.setattr(server, "macos_keychain_non_interactive", spy_guard)
    monkeypatch.setattr(server, "KeyringProvider", lambda: BlockedKeyring())
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "autofill_tools", "arguments": {"action": "list"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "list_sources", "arguments": {}},
        },
    ]
    monkeypatch.setattr(
        server.sys,
        "stdin",
        io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n"),
    )
    server.main(["--db", str(tmp_path / "vault.sqlite3")])
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(lines) == 4
    # initialize, tools/list, and router list must never open broker or enter Keychain
    assert "error" not in lines[0]
    assert "error" not in lines[1]
    assert "error" not in lines[2]
    assert guard_entered == 1
    err = lines[3]["error"]
    assert err["type"] == "CredentialStoreError"
    assert err["reason"] == "keychain_auth_failed"
    assert err["os_status"] == -25293
    assert err["permission_state"] == "blocked_os_auth"
    assert "synthetic-secret" not in json.dumps(err)


# ---------------------------------------------------------------------------
# AF-T3: Host mismatch detection (Python vs agent-autofill-rs in MCP configs)
# ---------------------------------------------------------------------------


def test_af_t3_host_mismatch_detects_rust_codex_config_from_python_doctor(
    tmp_path, monkeypatch, capsys
):
    codex_dir = tmp_path / ".codex"
    codex_dir.mkdir()
    rust_bin = str(tmp_path / "bin" / "agent-autofill-rs")
    (codex_dir / "config.toml").write_text(
        f"[mcp_servers.agent-autofill]\ncommand = {json.dumps(rust_bin)}\nargs = [\"serve\", \"--service\", \"codex\"]\n",
        encoding="utf-8",
    )
    claude_cfg = tmp_path / ".claude.json"
    claude_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "agent-autofill": {
                        "command": "agent-autofill-server",
                        "args": ["--service", "claude"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    dsh_dir = tmp_path / ".dsh" / "profiles" / "desktop"
    dsh_dir.mkdir(parents=True)
    (dsh_dir / "cordis.patch.yml").write_text(
        '- insert:\n    - id: mcp-agent-autofill\n      config:\n'
        '        serverName: "agent-autofill"\n'
        '        command: "/usr/local/bin/agent-autofill-rs"\n'
        '        args: [ "serve", "--service", "dsh" ]\n',
        encoding="utf-8",
    )

    result = inspect_mcp_clients(home=tmp_path, active_runtime="python")
    assert result["state"] == "host_mismatch"
    assert result["active_resolved_executable"] in result["summary"]
    assert rust_bin in result["summary"]
    mismatched_clients = {item["client"] for item in result["mismatches"]}
    assert mismatched_clients == {"codex", "dsh"}

    # Verify doctor --json surfaces host_mismatch with both paths side by side
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(messages_adapter, "probe_messages_ax_status", lambda *_a, **_k: {
        "state": "needs_action",
        "messages_status": "unavailable",
        "backend": "ax",
        "fmu_socket_present": False,
        "ax_trusted": None,
        "fmu_stopped": False,
        "messages_app_running": False,
        "fda_required": False,
        "summary": "mocked",
        "next_action": "",
    })
    broker = Broker(Store(":memory:", key=b"m" * 32))
    broker.put_profile("name", "identity", "Name", "Synthetic Person")
    broker.create_agent("codex")
    snap = _status_snapshot(broker, "profile", home=tmp_path)
    assert snap["permissions"]["mcp_clients"]["state"] == "host_mismatch"
    assert rust_bin in snap["permissions"]["mcp_clients"]["next_action"]
    assert snap["permissions"]["mcp_clients"]["active_resolved_executable"] in snap["permissions"]["mcp_clients"]["next_action"]


# ---------------------------------------------------------------------------
# AF-T4: Honest unknown inventory + null counts + --strict non-zero exit code
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("os_status", "expected_state"),
    [
        (-25308, "needs_action"),
        (-25293, "blocked_os_auth"),
        (-128, "denied"),
        (-25307, "unknown"),
    ],
)
def test_af_t4_startup_failure_preserves_unknown_null_counts_and_doctor_strict_exits_nonzero(
    monkeypatch, capsys, os_status, expected_state
):
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    err = CredentialStoreError(OSError(os_status, "synthetic-private-value"))
    snap = _startup_failure_snapshot(err)
    assert snap["inventory_status"] == "unknown"
    assert all(val is None for val in snap["stored"].values())
    assert snap["keychain"]["permission_state"] == expected_state
    assert snap["keychain"]["os_status"] == os_status
    assert "synthetic-private-value" not in json.dumps(snap)

    monkeypatch.setattr(cli, "_broker", lambda _path: (_ for _ in ()).throw(err))
    # Default doctor preserves backward-compatible exit 0
    assert cli.main(["doctor", "--json"]) == 0
    default_out = json.loads(capsys.readouterr().out)
    assert default_out["inventory_status"] == "unknown"
    assert default_out["stored"]["profile_fields"] is None
    # doctor --strict exits non-zero when blocked
    assert cli.main(["doctor", "--strict", "--json"]) == 1
    strict_out = json.loads(capsys.readouterr().out)
    assert strict_out["keychain"]["permission_state"] == expected_state


# ---------------------------------------------------------------------------
# AF-T5: Side-effect-free Messages probe (statusBar only, no snapshot/fmu/chat.db)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('# fmu-menubar state="idle" axTrusted=true stopped=false', True),
        ('# fmu-menubar state="idle" axTrusted=false stopped=false', False),
        ('# fmu-menubar state="idle" title="axTrusted=true" axTrusted=false', False),
        ('# fmu-menubar state="idle" title="axTrusted=true"', None),
        ('# fmu-menubar state="idle" axTrusted="true"', None),
        ("Error: axTrusted=true", None),
        ("", None),
    ],
)
def test_af_t5_parse_menubar_ax_trusted_strict_unquoted_b4a4bc0(line, expected):
    assert messages_adapter.parse_menubar_ax_trusted(line) is expected


@pytest.mark.skipif(sys.platform == "win32", reason="Unix domain sockets require POSIX")
def test_af_t5_messages_probe_sends_status_bar_only_never_snapshot_or_chat_db(
    monkeypatch,
):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="af-sock-") as sock_dir:
        sock_path = Path(sock_dir) / "fmu-ax.sock"
        received_payloads: list[str] = []

        def run_fake_socket(reply: str):
            if sock_path.exists():
                sock_path.unlink()
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(1)

            def accept_once():
                conn, _ = srv.accept()
                with conn:
                    data = conn.recv(4096).decode("utf-8", errors="replace")
                    received_payloads.append(data)
                    conn.sendall(reply.encode("utf-8"))
                srv.close()

            t = threading.Thread(target=accept_once, daemon=True)
            t.start()
            return t

        monkeypatch.setattr(messages_adapter.sys, "platform", "darwin")
        monkeypatch.setattr(
            messages_adapter.MacMessagesAdapter,
            "check_connection",
            lambda *_a, **_k: pytest.fail("doctor must not call MacMessagesAdapter.check_connection"),
        )
        monkeypatch.setattr(
            messages_adapter.MacMessagesAdapter,
            "_query_fmu_cli",
            lambda *_a, **_k: pytest.fail("doctor must not cold-start fmu CLI"),
        )
        monkeypatch.setattr(
            messages_adapter.MacMessagesAdapter,
            "_open_readonly",
            lambda *_a, **_k: pytest.fail("doctor must not open chat.db"),
        )
        monkeypatch.setenv("FMU_AX_SOCK", str(sock_path))

        # Case 1: axTrusted=false (with spoofed title="axTrusted=true") -> denied + b4a4bc0 guidance, no FDA nudge
        t1 = run_fake_socket('# fmu-menubar state="idle" title="axTrusted=true" axTrusted=false stopped=false\n')
        monkeypatch.setattr(messages_adapter, "_is_messages_app_running", lambda: True)
        snap = _local_source_snapshot()
        t1.join(timeout=5)
        assert snap["messages_status"] == "accessibility-denied"
        assert snap["messages_permission_state"] == "denied"
        next_act = snap["messages_probe"]["next_action"]
        assert "System & App Protection Overrides" in next_act
        assert "allow it only if trusted" in next_act
        assert "27.3" not in next_act
        assert "Full Disk Access" not in next_act

        # Case 2: axTrusted=true + Messages.app running -> ready
        t2 = run_fake_socket('# fmu-menubar state="idle" axTrusted=true stopped=false\n')
        monkeypatch.setattr(messages_adapter, "_is_messages_app_running", lambda: True)
        snap2 = _local_source_snapshot()
        t2.join(timeout=5)
        assert snap2["messages_status"] == "available"
        assert snap2["messages_permission_state"] == "ready"

        # Case 3: axTrusted=true + Messages.app closed -> needs_action / app-not-running
        t3 = run_fake_socket('# fmu-menubar state="idle" axTrusted=true stopped=false\n')
        monkeypatch.setattr(messages_adapter, "_is_messages_app_running", lambda: False)
        snap3 = _local_source_snapshot()
        t3.join(timeout=5)
        assert snap3["messages_status"] == "app-not-running"
        assert snap3["messages_permission_state"] == "needs_action"

        assert len(received_payloads) == 3
        for payload in received_payloads:
            assert "statusBar" in payload
            assert "snapshot" not in payload


# ---------------------------------------------------------------------------
# AF-T6: Chrome Safe Storage 60s timeout, cancel (-128), and v20 fail-closed
# ---------------------------------------------------------------------------


def test_af_t6_chrome_safe_storage_timeout_cancel_and_v20_fail_closed(monkeypatch):
    seen_timeouts: list[float] = []

    def fake_run(cmd, **kwargs):
        seen_timeouts.append(kwargs["timeout"])
        return SimpleNamespace(returncode=0, stdout="synthetic-safe-key\n", stderr="")

    monkeypatch.setattr(chrome.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(chrome.subprocess, "run", fake_run)
    assert chrome._macos_safe_storage_password() == "synthetic-safe-key"
    assert seen_timeouts == [60.0]

    # Timeout distinguishes timeout clearly
    def slow_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

    monkeypatch.setattr(chrome.subprocess, "run", slow_run)
    with pytest.raises(chrome.ChromeImportError) as timeout_exc:
        chrome._macos_safe_storage_password()
    assert timeout_exc.value.reason == "keychain_timeout"
    assert "60s" in str(timeout_exc.value)

    # User cancel (-128 / returncode 128) distinguishes cancellation clearly
    monkeypatch.setattr(
        chrome.subprocess,
        "run",
        lambda *_a, **_k: SimpleNamespace(
            returncode=128, stdout="", stderr="security: SecKeychainSearchCopyNext: User canceled the operation."
        ),
    )
    with pytest.raises(chrome.ChromeImportError) as cancel_exc:
        chrome._macos_safe_storage_password()
    assert cancel_exc.value.reason == "keychain_cancelled"
    assert "cancelled" in str(cancel_exc.value).lower()

    # v20 / Passkey ciphertext fails closed without plaintext
    with pytest.raises(chrome.ChromeImportError) as v20_exc:
        chrome._decrypt_macos_password(b"v20" + b"\x00" * 32, b"k" * 16)
    assert v20_exc.value.reason == "unsupported_encryption"
    assert "v20" in str(v20_exc.value)
    assert "fail-closed" in str(v20_exc.value)


# ---------------------------------------------------------------------------
# AF-T7: Explicit rejections (No Apple Mail, No Contacts, FDA folded only)
# ---------------------------------------------------------------------------


def test_af_t7_explicit_exclusions_and_no_default_fda_apple_mail_contacts():
    snapshot = build_setup_tasks_snapshot(
        db_path="/tmp/nonexistent-test-vault.sqlite3",
        keychain_probe={
            "state": "needs_action",
            "code": "vault_item_missing",
            "os_status": 0,
            "allow_retry": True,
            "executable": "/usr/local/bin/python3",
            "resolved_executable": "/usr/local/bin/python3",
            "runtime": "python",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": permissions.TOUCH_ID_NOTE,
            "summary": "Ready to initialize",
            "next_action": "Initialize vault",
        },
        messages_probe={
            "state": "needs_action",
            "messages_status": "app-not-running",
            "backend": "ax",
            "fmu_socket_present": True,
            "ax_trusted": True,
            "fmu_stopped": False,
            "messages_app_running": False,
            "fda_required": False,
            "summary": "Messages.app is not running",
            "next_action": "Open Messages.app in background",
        },
        browser_probe={
            "state": "ready",
            "chrome_default_found": True,
            "profile_path": "/tmp/Chrome/Default",
            "web_data_present": True,
            "login_data_present": True,
            "contacts_supported": False,
            "summary": "Chrome Default detected",
            "next_action": "",
        },
        mcp_probe={
            "state": "needs_action",
            "active_runtime": "python",
            "active_executable": "/usr/local/bin/python3",
            "active_resolved_executable": "/usr/local/bin/python3",
            "configured_clients": [],
            "mismatches": [],
            "summary": "No MCP clients configured",
            "next_action": "Run plugin-setup",
        },
    )

    task_ids = [t["id"] for t in snapshot["tasks"]]
    assert task_ids == ["demo", "vault", "browser", "messages", "mail", "mcp"]
    assert set(snapshot["states"]) == set(PERMISSION_STATES)
    assert len(snapshot["states"]) == 10

    titles = " ".join(t["title"] for t in snapshot["tasks"])
    assert "Apple Mail" not in titles
    assert "Contacts" not in titles
    assert "Full Disk Access" not in titles

    excluded = snapshot["explicitly_excluded"]
    assert excluded["full_disk_access"]["policy"] == "advanced_only"
    assert excluded["apple_mail"]["state"] == "unsupported"
    assert excluded["contacts"]["state"] == "unsupported"
    assert excluded["touch_id_default_unlock"]["state"] == "unsupported"

    messages_task = next(t for t in snapshot["tasks"] if t["id"] == "messages")
    assert messages_task["details"]["advanced_fda"]["collapsed_by_default"] is True


def test_mac_three_step_onboarding_is_concise_and_actionable():
    from agent_autofill.fill_server import pair_browser
    from agent_autofill.service import Broker
    from agent_autofill.storage import Store

    snapshot = build_setup_tasks_snapshot(
        db_path="/tmp/nonexistent-test-vault.sqlite3",
        keychain_probe={
            "state": "needs_action",
            "summary": "Login Keychain is locked",
            "next_action": "Unlock the login Keychain and rerun `agent-autofill doctor`",
        },
        messages_probe={
            "state": "needs_action",
            "messages_status": "app-not-running",
            "summary": "Messages.app is not running",
            "next_action": "Open Messages.app",
        },
        browser_probe={
            "state": "needs_action",
            "summary": "Chrome profile not found",
            "next_action": "Install Chrome",
        },
        mcp_probe={"state": "ready"},
    )
    steps = snapshot["onboarding"]
    assert [(step["step"], step["title"]) for step in steps] == [
        ("1", "Local Keychain Vault"),
        ("2", "Chrome Extension Pairing"),
        ("3", "2FA Sources"),
    ]
    assert steps[0]["state"] == "needs-action"
    assert "Unlock" in steps[0]["action"]
    assert steps[1]["state"] == "not-paired"
    assert steps[1]["paired"] is False
    assert (
        "https://github.com/lifan-builds/agent-autofill/releases/latest/download/"
        "agent-autofill-chrome-extension.zip"
    ) in steps[1]["action"]
    assert "chrome://extensions" in steps[1]["action"]
    assert "pair-browser" in steps[1]["action"]
    assert steps[2]["state"] == "needs-action"
    assert steps[2]["sources"] == {
        "messages_accessibility": "needs-action",
        "gmail": "not-connected",
        "full_disk_access_required": False,
    }
    assert "no Full Disk Access required" in steps[2]["action"]
    assert "granted, but Messages.app is not running" in steps[2]["action"]
    assert "Open Messages.app" in steps[2]["action"]
    assert "email-add-gmail" in steps[2]["action"]
    assert "--client-secrets" in steps[2]["action"]

    # When Accessibility is denied (no next_action override), fallback names faster-mac-use, not Messages.app.
    denied_snapshot = build_setup_tasks_snapshot(
        db_path="/tmp/nonexistent-test-vault.sqlite3",
        keychain_probe={"state": "ready", "summary": "Keychain ready", "next_action": ""},
        messages_probe={
            "state": "denied",
            "messages_status": "accessibility-denied",
            "summary": "Accessibility denied",
            "next_action": "",
        },
        browser_probe={"state": "ready", "summary": "Chrome detected", "next_action": ""},
        mcp_probe={"state": "ready"},
    )
    denied_action = denied_snapshot["onboarding"][2]["action"]
    assert "faster-mac-use (fmu-ax)" in denied_action
    assert "allow Messages.app access" not in denied_action

    # When vault, pairing, Messages Accessibility (real probe payload: messages_status="available"), and Gmail are ready:
    broker = Broker(Store(":memory:", key=b"k" * 32))
    broker.create_agent("codex")
    pair_browser(broker, "codex", "a" * 32, "f" * 64)
    broker.store.put("connection", "personal", {"source_id": "personal", "kind": "gmail"})
    broker.add_source("personal", "email", "Personal Gmail")

    ready_snapshot = build_setup_tasks_snapshot(
        db_path="/tmp/nonexistent-test-vault.sqlite3",
        broker=broker,
        keychain_probe={"state": "ready", "summary": "Keychain ready", "next_action": ""},
        messages_probe={
            "state": "ready",
            "messages_status": "available",
            "summary": "Messages.app and zero-FDA faster-mac-use Accessibility are ready",
            "next_action": "",
        },
        browser_probe={"state": "ready", "summary": "Chrome detected", "next_action": ""},
        mcp_probe={"state": "ready"},
    )
    ready_steps = ready_snapshot["onboarding"]
    assert ready_steps[0]["state"] == "ready"
    assert ready_steps[1]["state"] == "paired"
    assert ready_steps[1]["paired"] is True
    assert "codex" in ready_steps[1]["action"]
    assert ready_steps[2]["state"] == "ready"
    assert ready_steps[2]["sources"] == {
        "messages_accessibility": "ready",
        "gmail": "connected",
        "full_disk_access_required": False,
    }

    # On non-macOS (Messages unsupported), Gmail alone marks Step 3 ready.
    non_mac_snapshot = build_setup_tasks_snapshot(
        db_path="/tmp/nonexistent-test-vault.sqlite3",
        broker=broker,
        keychain_probe={"state": "ready", "summary": "Keychain ready", "next_action": ""},
        messages_probe={
            "state": "unsupported",
            "messages_status": "unsupported",
            "summary": "Mac Messages 2FA requires macOS",
            "next_action": "",
        },
        browser_probe={"state": "ready", "summary": "Chrome detected", "next_action": ""},
        mcp_probe={"state": "ready"},
    )
    assert non_mac_snapshot["onboarding"][2]["state"] == "ready"
    assert non_mac_snapshot["onboarding"][2]["sources"] == {
        "messages_accessibility": "unsupported",
        "gmail": "connected",
        "full_disk_access_required": False,
    }

    # Revoking the paired agent drops pairing status back to not-paired.
    broker.revoke_agent("codex")
    revoked_snapshot = build_setup_tasks_snapshot(
        db_path="/tmp/nonexistent-test-vault.sqlite3",
        broker=broker,
        keychain_probe={"state": "ready", "summary": "Keychain ready", "next_action": ""},
        messages_probe={"state": "ready", "messages_status": "available", "summary": "Ready", "next_action": ""},
        browser_probe={"state": "ready", "summary": "Chrome detected", "next_action": ""},
        mcp_probe={"state": "ready"},
    )
    assert revoked_snapshot["onboarding"][1]["state"] == "not-paired"
    assert revoked_snapshot["onboarding"][1]["paired"] is False


# ---------------------------------------------------------------------------
# /setup HTTP route, CSRF, state machine, Light/Dark, blocked_os_auth guard
# ---------------------------------------------------------------------------


def _fixture_setup_snapshot(skipped: set[str], pending: set[str], demo_result):
    return build_setup_tasks_snapshot(
        db_path="/tmp/fixture-vault.sqlite3",
        skipped_tasks=skipped,
        pending_tasks=pending,
        demo_result=demo_result,
        keychain_probe={
            "state": "blocked_os_auth",
            "code": "keychain_auth_failed",
            "os_status": -25293,
            "allow_retry": False,
            "executable": "/opt/venv/bin/python3",
            "resolved_executable": "/opt/venv/bin/python3",
            "runtime": "python",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": permissions.TOUCH_ID_NOTE,
            "summary": "macOS Keychain authentication failed (OSStatus -25293)",
            "next_action": "Do not repeat authorization. Run security show-keychain-info ~/Library/Keychains/login.keychain-db.",
        },
        messages_probe={
            "state": "needs_action",
            "messages_status": "app-not-running",
            "backend": "ax",
            "fmu_socket_present": True,
            "ax_trusted": True,
            "fmu_stopped": False,
            "messages_app_running": False,
            "fda_required": False,
            "summary": "Accessibility ready; Messages.app is not running",
            "next_action": "Open Messages.app in background",
        },
        browser_probe={
            "state": "ready",
            "chrome_default_found": True,
            "profile_path": "/tmp/Fixture/Chrome/Default",
            "web_data_present": True,
            "login_data_present": True,
            "contacts_supported": False,
            "summary": "Chrome Default detected",
            "next_action": "",
        },
        mcp_probe={
            "state": "host_mismatch",
            "active_runtime": "python",
            "active_executable": "/opt/venv/bin/python3",
            "active_resolved_executable": "/opt/venv/bin/python3",
            "configured_clients": [
                {
                    "client": "codex",
                    "config_path": "/tmp/.codex/config.toml",
                    "command": "/opt/homebrew/bin/agent-autofill-rs",
                    "args": ["serve", "--service", "codex"],
                    "resolved_executable": "/opt/homebrew/bin/agent-autofill-rs",
                    "runtime": "rust",
                    "matches_active": False,
                    "mismatch_reason": "runtime mismatch",
                }
            ],
            "mismatches": [
                {
                    "client": "codex",
                    "config_path": "/tmp/.codex/config.toml",
                    "command": "/opt/homebrew/bin/agent-autofill-rs",
                    "resolved_executable": "/opt/homebrew/bin/agent-autofill-rs",
                    "runtime": "rust",
                    "matches_active": False,
                }
            ],
            "summary": "Active python differs from codex agent-autofill-rs",
            "next_action": "Authorize /opt/homebrew/bin/agent-autofill-rs or align MCP configs.",
        },
    )


def test_setup_routes_csrf_blocked_os_auth_and_state_transitions():
    ready: Queue = Queue()

    def run():
        srv, cap = make_server(
            None,
            port=0,
            setup_provider=_fixture_setup_snapshot,
        )
        with srv:
            ready.put((srv, cap))
            srv.serve_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    srv, cap = ready.get(timeout=5)
    port = srv.server_port

    def req(method: str, path: str, headers=None, body: bytes | None = None):
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            with conn.getresponse() as resp:
                return resp.status, resp.read(), dict(resp.getheaders())
        finally:
            conn.close()

    try:
        # Unauthenticated / wrong Host rejected
        assert req("GET", "/setup")[0] == 403
        assert req("GET", "/setup/status")[0] == 403
        assert req("GET", f"/setup?token={cap}", {"Host": f"evil.test:{port}"})[0] == 403

        # GET /setup renders all 6 cards, Light/Dark theme switcher, collapsed FDA, disabled auth on blocked_os_auth
        st, body, hdrs = req("GET", f"/setup?token={cap}&theme=dark")
        assert st == 200
        html = body.decode("utf-8")
        assert 'data-theme="dark"' in html
        assert "script-src 'nonce-" in hdrs["Content-Security-Policy"]
        assert "Safe Sandbox Demo" in html
        assert "Local Vault &amp; Keychain" in html
        assert "Profile &amp; Chrome Import" in html
        assert "Messages 2FA" in html
        assert "Mail (Gmail / IMAP / Thunderbird)" in html
        assert "AI Agent MCP &amp; Browser Fill Bridge" in html
        assert "Authorization Disabled (Blocked)" in html
        assert 'data-action="authorize_keychain" data-task="vault" disabled' in html
        assert '<details class="advanced-disclosure" data-advanced-fda="true">' in html
        assert '<details class="advanced-disclosure" data-advanced-fda="true" open' not in html
        assert "visibilitychange" in html
        assert "BACKOFF_MS" in html

        # GET /setup/status returns structured JSON
        st, raw_json, _ = req("GET", "/setup/status", {"X-Inbox-Token": cap})
        assert st == 200
        data = json.loads(raw_json)
        assert data["non_interactive"] is True
        assert len(data["tasks"]) == 6

        # POST /setup/action CSRF & token checks
        # Query token alone rejected on POST
        assert req(
            "POST",
            f"/setup/action?token={cap}",
            {"Content-Type": "application/json"},
            b'{"action":"recheck"}',
        )[0] == 403
        # Foreign Origin rejected
        assert req(
            "POST",
            "/setup/action",
            {
                "X-Inbox-Token": cap,
                "Origin": "https://evil.example",
                "Content-Type": "application/json",
            },
            b'{"action":"recheck"}',
        )[0] == 403
        # Cross-site Sec-Fetch-Site rejected
        assert req(
            "POST",
            "/setup/action",
            {
                "X-Inbox-Token": cap,
                "Sec-Fetch-Site": "cross-site",
                "Content-Type": "application/json",
            },
            b'{"action":"recheck"}',
        )[0] == 403

        valid_post_headers = {
            "X-Inbox-Token": cap,
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        }

        # authorize_keychain MUST return 409 Conflict when blocked_os_auth
        st, resp_raw, _ = req(
            "POST",
            "/setup/action",
            valid_post_headers,
            b'{"action":"authorize_keychain","task":"vault"}',
        )
        assert st == 409
        assert "blocked_os_auth" in resp_raw.decode("utf-8")

        # run_demo succeeds in memory without Keychain
        st, resp_raw, _ = req(
            "POST",
            "/setup/action",
            valid_post_headers,
            b'{"action":"run_demo","task":"demo"}',
        )
        assert st == 200
        demo_resp = json.loads(resp_raw)
        demo_task = next(t for t in demo_resp["snapshot"]["tasks"] if t["id"] == "demo")
        assert demo_task["state"] == "ready"
        assert len(demo_task["details"]["walkthrough"]) == 3

        # skip_task / unskip_task transitions
        st, resp_raw, _ = req(
            "POST",
            "/setup/action",
            valid_post_headers,
            b'{"action":"skip_task","task":"messages"}',
        )
        assert st == 200
        msg_task = next(
            t for t in json.loads(resp_raw)["snapshot"]["tasks"] if t["id"] == "messages"
        )
        assert msg_task["state"] == "not_needed"
        assert msg_task["skipped"] is True

        st, resp_raw, _ = req(
            "POST",
            "/setup/action",
            valid_post_headers,
            b'{"action":"unskip_task","task":"messages"}',
        )
        assert st == 200
        msg_task = next(
            t for t in json.loads(resp_raw)["snapshot"]["tasks"] if t["id"] == "messages"
        )
        assert msg_task["state"] == "needs_action"

        # mark_pending enters requested_pending for non-blocked task
        st, resp_raw, _ = req(
            "POST",
            "/setup/action",
            valid_post_headers,
            b'{"action":"mark_pending","task":"messages"}',
        )
        assert st == 200
        pending_snap = json.loads(resp_raw)["snapshot"]
        assert pending_snap["has_pending"] is True
        msg_task = next(t for t in pending_snap["tasks"] if t["id"] == "messages")
        assert msg_task["state"] == "requested_pending"
    finally:
        srv.shutdown()
        thread.join(timeout=5)


def test_start_web_rejects_non_loopback_host(monkeypatch):
    monkeypatch.setattr(
        cli, "_broker", lambda _path: pytest.fail("start --web must not open broker upfront")
    )
    with pytest.raises(SystemExit, match="loopback"):
        cli.main(["start", "--web", "--host", "0.0.0.0"])
