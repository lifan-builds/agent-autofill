# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from evals.autofill import probes
from evals.autofill.pages import fields
from scripts import run_autofill_eval as runner

ROOT = Path(__file__).resolve().parents[2]
DIMENSIONS = {
    "credential_sso_matching": (18, {"target", "records", "want"}),
    "otp_2fa_and_totp": (22, {"channel"}),
    "form_classification_and_personas": (25, {"html", "want"}),
    "secret_isolation": (10, {"secret", "delivery"}),
    "mcp_trigger_and_surface": (15, {"prompt", "args", "tool", "turns"}),
    "multistep_login_and_session": (10, {"steps"}),
    "vault_import_and_dedup": (10, {"format", "want"}),
}


def test_dataset_schema_and_synthetic_values():
    data = runner.dataset()
    assert data.keys() == DIMENSIONS.keys()
    seen = set()
    for name, (count, required) in DIMENSIONS.items():
        assert len(data[name]) == count
        for case in data[name]:
            assert required <= case.keys()
            assert case["expectation"] in {"baseline_expected_pass", "tracked_gap"}
            assert re.fullmatch(r"[a-z0-9_-]+", case["id"])
            assert case["id"] not in seen
            seen.add(case["id"])
    for case in data["form_classification_and_personas"]:
        assert len(fields(case["html"])) == len(case["want"]) > 0
    for channel in ("email", "sms"):
        assert {
            case["delay"]
            for case in data["otp_2fa_and_totp"]
            if case["channel"] == channel and "delay" in case
        } == {0, 1, 4, 10}

    text = json.dumps(data)
    assert set(re.findall(r"[\w.+-]+@[\w.-]+", text)) == {"fixture@inbox.test"}
    hosts = re.findall(r"(?:https?://|@|\"(?:host|target|sender)\": \")([\w.-]+\.[a-z]+)", text)
    assert hosts and all(host.endswith((".test", ".example")) for host in hosts)
    assert set(re.findall(r'"password": "([^"]+)"', text)) == {"{password}", "{old}"}
    assert set(re.findall(r"\b\d{6,}\b", text)) == {"94287082", "46119246", "90693936"}
    assert not re.search(
        r"\b\d{3}[- ]\d{2}[- ]\d{4}\b|(?:\d[ .()-]*){10,}|/Users/|Bearer |otpauth://", text
    )


@pytest.fixture
def card(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("offline evaluation attempted an external connection or a real sleep")

    monkeypatch.setattr(socket.socket, "connect", unexpected)
    monkeypatch.setattr(probes.service_otp, "sleep", unexpected)
    return runner.evaluate()


def test_baseline_and_measurements(card):
    rows = {row["id"]: row for row in card["results"]}
    required = [r for r in rows.values() if r["expectation"] == "baseline_expected_pass"]
    assert required and not [r["id"] for r in required if not r["passed"]]
    assert card["summary"]["regressions"] == 0
    assert card["summary"]["total"] == len(rows) == 110
    assert rows["email-0s"]["metrics"]["read_at_s"] == [0]
    assert rows["email-1s"]["metrics"]["read_at_s"][0] == 0
    assert rows["email-1s"]["metrics"]["read_at_s"][-1] >= 1
    for row in rows.values():
        if row["dimension"] == "secret_isolation":
            m = row["metrics"]
            assert row["passed"] == (m["delivered"] and not sum(m["bytes"].values()))
        if row["metrics"].get("foreign_candidates") or row["metrics"].get("foreign_selections"):
            assert not row["passed"]
    assert rows["extension-password"]["metrics"]["bytes"]["mcp"] == 0
    assert rows["extension-password"]["metrics"]["trusted_local_bytes"] == len(probes.PASSWORD)
    assert rows["portal-login"]["metrics"]["turns"] == 1
    for key, marker in (
        ("password", probes.PASSWORD),
        ("email", probes.CODE),
        ("sms", probes.CODE),
        ("card", probes.CARD),
    ):
        metrics = rows["direct-" + key]["metrics"]
        if metrics["delivered"] and metrics["bytes"]["mcp"]:
            assert metrics["bytes"]["mcp"] == len(marker)
            assert metrics["bytes"]["fill"] == len(marker)
    content = json.dumps(card) + runner.markdown(card)
    for value in (
        probes.CODE,
        probes.CARD,
        probes.PASSWORD,
        probes.RECIPIENT,
        probes.LINK,
        "https://",
        "otpauth://",
        "pairing_token",
        "fixture_active",
    ):
        assert value not in content


def test_deterministic_cli_and_compare(tmp_path, card):
    output, report = tmp_path / "eval.json", tmp_path / "eval.md"
    command = [
        sys.executable,
        str(ROOT / "scripts" / "run_autofill_eval.py"),
        "--out",
        str(output),
        "--md",
        str(report),
    ]
    subprocess.run(command, cwd=tmp_path, check=True, timeout=15)
    assert json.loads(output.read_text(encoding="utf-8")) == card
    assert report.read_text(encoding="utf-8") == runner.markdown(card)
    previous = tmp_path / "previous.json"
    winner = next(row for row in card["results"] if row["passed"])
    winner["passed"] = False
    previous.write_text(json.dumps(card), encoding="utf-8")
    subprocess.run([*command, "--compare", str(previous)], cwd=tmp_path, check=True, timeout=15)
    delta = json.loads(output.read_text(encoding="utf-8"))["comparison"]
    assert delta["improved"] == [winner["id"]]
    assert delta["passed_delta"] == 1
    assert delta["regressed"] == []
    assert "## Comparison" in report.read_text(encoding="utf-8")
    assert runner.compare(json.loads(output.read_text(encoding="utf-8")), card)["regressed"] == [
        winner["id"]
    ]


def test_regression_fails_cli(tmp_path, monkeypatch):
    original = runner.PROBES["credential_sso_matching"]

    def broken(connection, case):
        if case["id"] == "exact":
            return "rank_or_count", {}
        return original(connection, case)

    monkeypatch.setitem(runner.PROBES, "credential_sso_matching", broken)
    output = tmp_path / "failed.json"
    monkeypatch.setattr(sys, "argv", ["run_autofill_eval.py", "--out", str(output)])
    assert runner.main() == 1
    assert json.loads(output.read_text(encoding="utf-8"))["summary"]["regressions"] == 1
