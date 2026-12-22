# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Six end-to-end failure classes, using local synthetic inputs only."""

import json
import os
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from agent_autofill import service_otp, totp
from agent_autofill.service import BrokerError
from evals.autofill.probes import CODE, ORIGIN, PASSWORD, Inbox, rpc, vault

CONTEXT = {"target_origin": ORIGIN, "purpose": "login"}
SCHEMA = {
    "ts",
    "version",
    "op",
    "latency_ms",
    "outcome",
    "error_code",
    "otp_channel",
    "otp_retries",
    "handle_mode",
    "persona_used",
}


@pytest.fixture
def session(monkeypatch, tmp_path):
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    connection = vault()
    connection.metrics = tmp_path / "metrics.jsonl"
    monkeypatch.setenv("AGENT_AUTOFILL_METRICS_PATH", str(connection.metrics))
    return connection


def test_portal_redirect_to_proxy(session):
    provider = "https://provider.test"
    session.broker.put_credential(
        "idp",
        "Portal",
        provider,
        "guardian",
        PASSWORD,
        linked_origins=[ORIGIN],
        proxy_profiles=["dependent_1"],
    )
    rows, _ = rpc(
        session, "match_credentials", target_origin=ORIGIN, auth_state="login_username"
    )
    assert rows[0]["match"] == "linked-origin"
    for state, action in (
        ("login_password", "fill_password"),
        ("proxy_select", "select_proxy"),
    ):
        rows, wire = rpc(
            session,
            "match_credentials",
            target_origin=provider,
            credential_id=rows[0]["credential_id"],
            auth_state=state,
            proxy_profile="dependent_1",
        )
        assert rows[0]["next_action"] == action and PASSWORD not in wire
        assert rows[0]["proxy_profiles"] == ["dependent_1"]


@pytest.mark.parametrize("fastest", ["email", "messages"])
def test_delayed_email_sms_cascade(session, monkeypatch, fastest):
    sms = Inbox(
        session.broker, {"channel": "sms", "delay": 6 if fastest == "messages" else 8}
    )
    email = Inbox(
        session.broker, {"channel": "email", "delay": 6 if fastest == "email" else 8}
    )

    def advance(seconds):
        for inbox in (sms, email):
            inbox.sleep(seconds)

    monkeypatch.setattr(service_otp, "sleep", advance)
    monkeypatch.setattr(service_otp, "datetime", sms)
    monkeypatch.setattr(service_otp, "monotonic", lambda: sms.seconds)
    result, _ = rpc(session, "request_otp", channels=["email", "messages"], **CONTEXT)
    assert result["code"] == CODE
    assert email.reads[0] == sms.reads[0] == 0 and 6 <= sms.seconds < 8
    event = json.loads(session.metrics.read_text())
    assert event["otp_channel"] == fastest and event["otp_retries"] > 0
    assert CODE not in str(event)


def test_rfc6238_opaque_redemption(session, monkeypatch):
    uri = "otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
    session.broker.put_credential(
        "fixture", "Test", ORIGIN, "primary", PASSWORD, totp_uri=uri
    )
    monkeypatch.setattr(totp.time, "time", lambda: 30)
    result, wire = rpc(session, "request_otp", delivery="fmu", **CONTEXT)
    handle = result["handle"]
    assert session.broker.handles.redeem(handle, ORIGIN, ORIGIN) == {"code": "94287082"}
    with pytest.raises(BrokerError, match="handle_consumed"):
        session.broker.handles.redeem(handle, ORIGIN, ORIGIN)
    event = json.loads(session.metrics.read_text())
    assert event["handle_mode"] and event["otp_channel"] == "totp"
    assert "94287082" not in wire + str(event) and handle not in str(event)


def test_pediatric_vision_personas(session):
    roles = ("patient", "guardian", "subscriber")
    for role in roles:
        for field, label in (("email", "Email"), ("rx_od_sphere", "OD Sphere")):
            session.broker.put_profile(
                f"{role}.{field}", "contact", label, f"synthetic-{role}", persona=role
            )
    fields = [{"label": "Email", "group_legend": role.title()} for role in roles]
    fields.append({"label": "OD Sphere", "group_legend": "Patient"})
    rows, wire = rpc(session, "match_form_fields", fields=fields, **CONTEXT)
    assert [r["matched_field_ids"] for r in rows] == [[f"{r}.email"] for r in roles] + [
        ["patient.rx_od_sphere"]
    ]
    assert all(len(r["candidates"]) == 1 for r in rows)
    assert "synthetic-" not in wire
    profile, _ = rpc(
        session,
        "request_profile_fields",
        field_ids=["email"],
        persona="guardian",
        **CONTEXT,
    )
    assert profile["guardian.email"]["value"] == "synthetic-guardian"
    assert json.loads(session.metrics.read_text().splitlines()[-1])["persona_used"]


def test_combobox_and_hosted_payment_descriptors(session):
    rows, wire = rpc(
        session,
        "match_form_fields",
        fields=[
            {"label": "State", "role": "combobox", "aria_autocomplete": "list"},
            {"tag": "iframe", "src": "https://js.stripe.com/v3/?private=fixture"},
        ],
        **CONTEXT,
    )
    assert rows[0]["fill_strategy"] == "combobox" and rows[0]["searchable"]
    assert rows[1]["provider"] == "stripe" and rows[1]["requires_confirmation"]
    assert "private=fixture" not in wire


def test_ten_clients_shared_daemon():
    binary = (
        Path(os.environ.get("CARGO_TARGET_DIR", "rust/target"))
        / "debug/agent-autofill-rs"
    )
    native = os.name == "posix" and binary.is_file()
    with tempfile.TemporaryDirectory(dir="/tmp" if native else None) as home:
        path = Path(home) / "metrics.jsonl"
        env = dict(
            os.environ,
            HOME=home,
            USERPROFILE=home,
            AGENT_AUTOFILL_METRICS_PATH=str(path),
        )

        def run(*args, request=""):
            return subprocess.check_output(
                args, env=env, input=request, text=True, timeout=30
            )

        # Python-only platforms exercise concurrent writers to the same metrics file.
        # Cargo always exercises the real daemon, even on a clean build after pytest.
        pid = None
        if native:
            run(binary, "daemon", "ensure")
            pid = json.loads(run(binary, "daemon", "health"))["pid"]
            command = [binary, "serve", "--service", "synthetic-private"]
        else:
            command = [
                sys.executable,
                "-c",
                "from agent_autofill.server import main; main([])",
            ]
        ready = Barrier(10)

        def client(index):
            ready.wait(timeout=10)
            request = json.dumps({"id": index, "method": "tools/list"}) + "\n"
            result = json.loads(run(*command, request=request))
            assert result["id"] == index and len(result["result"]["tools"]) == (
                15 if native else 14
            )

        try:
            with ThreadPoolExecutor(max_workers=10) as pool:
                list(pool.map(client, range(10)))
            if pid:
                assert json.loads(run(binary, "daemon", "health"))["pid"] == pid
            lines = path.read_text().splitlines()
            assert len(lines) == 10
            if os.name == "posix":
                assert path.stat().st_mode & 0o777 == 0o600
            for line in lines:
                event = json.loads(line)
                assert set(event) == SCHEMA and event["op"] == "tools/list"
                assert event["outcome"] == "ok" and "synthetic-private" not in line
        finally:
            if pid:
                os.kill(pid, signal.SIGTERM)
