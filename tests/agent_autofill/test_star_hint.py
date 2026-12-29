# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
from __future__ import annotations

import base64
import io
import os

import pytest

from agent_autofill import star_hint
from evals.autofill.probes import ORIGIN, rpc, seed_surface, vault

TOTP_URI = "otpauth://totp/Test?secret=" + base64.b32encode(b"12345678901234567890").decode().rstrip("=")
HINT = f"Star Agent Autofill on GitHub: {star_hint.STAR_URL}\n"


class TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_first_verified_success_hints_once_on_interactive_stderr(tmp_path, monkeypatch, capsys):
    marker = tmp_path / "state" / star_hint.MARKER_NAME
    monkeypatch.setattr(star_hint, "marker_path", lambda: marker)
    stderr = TTY()
    monkeypatch.setattr(star_hint.sys, "stderr", stderr)

    assert star_hint.note_verified_success("login") is True
    assert stderr.getvalue() == HINT
    if os.name != "nt":
        assert marker.stat().st_mode & 0o777 == 0o600

    assert star_hint.note_verified_success("otp") is False
    assert star_hint.note_verified_success("login") is False
    assert stderr.getvalue() == HINT
    assert capsys.readouterr().out == ""


def test_non_interactive_success_is_silent_and_keeps_marker_unused():
    stream = io.StringIO()

    assert star_hint.note_verified_success("otp", stream) is False
    assert stream.getvalue() == ""
    assert not star_hint.marker_path().exists()


def test_unknown_success_kind_fails_fast_without_marker():
    with pytest.raises(ValueError):
        star_hint.note_verified_success("demo")
    assert not star_hint.marker_path().exists()


def test_verified_otp_handle_hints_once_and_never_touches_the_wire(monkeypatch, capsys):
    stderr = TTY()
    monkeypatch.setattr(star_hint.sys, "stderr", stderr)
    monkeypatch.setattr("agent_autofill.totp.time.time", lambda: 30)
    connection = vault()
    seed_surface(connection.broker, "request_totp_code")
    connection.broker.add_totp("primary", TOTP_URI)

    wires = []
    for _ in range(3):
        result, wire = rpc(
            connection, "request_totp_code", delivery="fmu", target_origin=ORIGIN,
            purpose="login", credential_id="primary",
        )
        assert result["handle"].startswith("afh_v1_")
        wires.append(wire)

    assert stderr.getvalue() == HINT
    assert capsys.readouterr().out == ""
    assert all("Star Agent Autofill" not in wire for wire in wires)


def test_detached_or_closed_stderr_does_not_fail_verified_success(monkeypatch):
    monkeypatch.setattr(star_hint.sys, "stderr", None)
    assert star_hint.note_verified_success("login") is False
    assert not star_hint.marker_path().exists()

    closed = TTY()
    closed.close()
    assert star_hint.note_verified_success("otp", closed) is False
    assert not star_hint.marker_path().exists()


def test_unwritable_or_symlinked_marker_parent_does_not_fail_verified_success(tmp_path, monkeypatch):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file", encoding="utf-8")
    monkeypatch.setattr(star_hint, "marker_path", lambda: blocker / star_hint.MARKER_NAME)
    stderr = TTY()
    assert star_hint.note_verified_success("otp", stderr) is False
    assert stderr.getvalue() == ""

    if os.name != "nt":
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        link_dir = tmp_path / "link"
        link_dir.symlink_to(real_dir, target_is_directory=True)
        monkeypatch.setattr(star_hint, "marker_path", lambda: link_dir / star_hint.MARKER_NAME)
        assert star_hint.note_verified_success("login", stderr) is False
        assert not (real_dir / star_hint.MARKER_NAME).exists()
        assert stderr.getvalue() == ""


def test_failed_handle_issue_does_not_emit_star_hint_or_consume_marker(monkeypatch):
    stderr = TTY()
    monkeypatch.setattr(star_hint.sys, "stderr", stderr)
    monkeypatch.setattr("agent_autofill.totp.time.time", lambda: 30)
    connection = vault()
    seed_surface(connection.broker, "request_totp_code")
    connection.broker.add_totp("primary", TOTP_URI)

    def fail_issue(_origin, _values):
        raise RuntimeError("handle store unavailable")

    monkeypatch.setattr(connection.broker.handles, "issue", fail_issue)
    with pytest.raises(RuntimeError, match="handle store unavailable"):
        connection.broker.request_totp_code(
            connection.agent_id, "primary", ORIGIN, "login", delivery="fmu"
        )
    assert stderr.getvalue() == ""
    assert not star_hint.marker_path().exists()


def test_verified_login_fill_handle_consumption_hints_once(monkeypatch):
    stderr = TTY()
    monkeypatch.setattr(star_hint.sys, "stderr", stderr)
    connection = vault()
    broker = connection.broker
    broker.put_credential("acct", "Example", ORIGIN, "user@example.test", "synthetic-pass")
    broker.grant(connection.agent_id, "credential.use", "acct", ORIGIN, "login")

    first = broker.request_credential(
        connection.agent_id,
        "extension",
        "acct",
        target_origin=ORIGIN,
        purpose="login",
    )
    assert stderr.getvalue() == ""
    consumed = broker.consume_credential_handle(first["handle"], connection.agent_id, ORIGIN)
    assert consumed["username"] == "user@example.test"
    assert stderr.getvalue() == HINT

    second = broker.request_credential(
        connection.agent_id,
        "extension",
        "acct",
        target_origin=ORIGIN,
        purpose="login",
    )
    broker.consume_credential_handle(second["handle"], connection.agent_id, ORIGIN)
    assert stderr.getvalue() == HINT
