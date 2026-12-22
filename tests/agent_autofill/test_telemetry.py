# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json
import os
import random
import string
import subprocess

import pytest

from agent_autofill import __version__, cli, cli_parser, telemetry
from agent_autofill.service import AuthCodeError
from evals.autofill.probes import ORIGIN, PASSWORD, RECIPIENT, rpc, vault


@pytest.fixture
def metrics(tmp_path, monkeypatch):
    for key in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(key, str(tmp_path))
    monkeypatch.delenv("AGENT_AUTOFILL_METRICS_PATH", raising=False)
    return tmp_path / ".local/state/agent-autofill/metrics.jsonl"


def test_metrics_redaction_fuzzer(metrics):
    rng = random.Random(508)
    for i in range(128):
        text = "".join(rng.choices(string.printable + "测试", k=50))
        secret = f"private_{i}_{text}"
        args = {
            "persona": secret,
            "delivery": secret,
            "username": RECIPIENT,
            "password": PASSWORD,
            "target_origin": ORIGIN,
            "code": "93614725",
        }
        with pytest.raises(AuthCodeError), telemetry.measure(secret, args):
            telemetry.otp_attempt(secret)
            raise AuthCodeError(secret, PASSWORD, RECIPIENT)
    connection = vault()
    result, _ = rpc(connection, "request_otp", channels=[PASSWORD], **args)
    assert result is None
    raw = metrics.read_text()
    assert all(
        value not in raw
        for value in ("private_", ORIGIN, PASSWORD, RECIPIENT, "93614725")
    )
    rows = [json.loads(row) for row in raw.splitlines()]
    assert len(rows) == 129
    for event in rows:
        assert set(event) == {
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
        assert event["op"] in ("unknown", "request_otp")
        assert event["error_code"] in ("AuthCodeError", "BrokerError")
        assert event["otp_channel"] is None
        assert event["handle_mode"] is False
        assert event["persona_used"] is True
        assert event["outcome"] == "error"


def test_private_rotation_and_unwritable_path(metrics, monkeypatch):
    with telemetry.measure("tools/list", {}):
        pass
    if os.name != "nt":
        assert metrics.stat().st_mode & 0o777 == 0o600
    with metrics.open("ab") as stream:
        stream.truncate(5 * 1024 * 1024 - 1)
    with telemetry.measure("tools/list", {}):
        pass
    assert metrics.with_name("metrics.jsonl.1").stat().st_size == 5 * 1024 * 1024 - 1
    assert json.loads(metrics.read_text())["outcome"] == "ok"
    monkeypatch.setenv("AGENT_AUTOFILL_METRICS_PATH", str(metrics.parent))
    tools, _ = rpc(vault())
    assert "request_otp" in tools


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink check")
def test_symlink_is_not_followed(metrics):
    metrics.parent.mkdir(parents=True)
    other = metrics.parent / "other"
    other.write_text("untouched")
    metrics.symlink_to(other)
    with telemetry.measure("tools/list", {}):
        pass
    assert other.read_text() == "untouched"


@pytest.mark.parametrize(
    "version,status",
    [(__version__, "ok"), ("0.0.1", "mismatch"), (None, "unavailable")],
)
def test_doctor_version_only(monkeypatch, capsys, version, status):
    def check(args, **kwargs):
        assert args[1:] == ["--version"]
        if not version:
            raise FileNotFoundError
        return subprocess.CompletedProcess(
            args, 0, f"agent-autofill-rs {version}\n{PASSWORD}"
        )

    monkeypatch.setattr(subprocess, "run", check)
    monkeypatch.setattr(
        cli, "_broker", lambda _: pytest.fail("unexpected vault access")
    )
    flags = ["doctor", "--check-binary-drift"]
    assert cli_parser.main([*flags, "--json", "--strict"]) == int(status != "ok")
    assert json.loads(capsys.readouterr().out) == {
        "binary_drift": status,
        "python_version": __version__,
        "rust_version": version,
    }
    assert cli_parser.main(flags) == 0
    output = capsys.readouterr().out
    assert PASSWORD not in output and ("Warning" in output) == (status != "ok")
