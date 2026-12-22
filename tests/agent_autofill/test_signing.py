# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from agent_autofill import cli, signing, status, update
from scripts.verify_macos_signing import verify_isolation

PIN = "ab" * 20
OTHER = "cd" * 20
DEVELOPER = "Developer ID Application: Test Publisher (1234567890)"
LISTING = f'  1) {PIN.upper()} "{DEVELOPER}"\n  2) {OTHER} "Unrelated Development"\n'
DISPLAY = (f"Identifier={signing.IDENTIFIER}\nSignature size=1320\n"
           f"designated => {signing.requirement(PIN)}\n")


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("AGENT_AUTOFILL_BIN_DIR", str(tmp_path / "bin"))
    monkeypatch.delenv(signing.IDENTITY_ENV, raising=False)
    monkeypatch.delenv("AGENT_AUTOFILL_CODESIGN_KEYCHAIN", raising=False)


def test_exact_requirement_and_verification(monkeypatch):
    path = Path("test") / signing.BINARY
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=DISPLAY))
    monkeypatch.setattr(signing.subprocess, "run", run)
    assert signing.inspect(path)["certificate"] == PIN
    assert "-R=" + signing.requirement(PIN) in run.call_args.args[0]
    run.side_effect = [run.return_value, subprocess.CalledProcessError(1, "codesign")]
    assert signing.inspect(path)["state"] == "unverified"
    for display in (DISPLAY.replace(signing.IDENTIFIER, "unrelated"),
                    DISPLAY.strip() + " or true", DISPLAY.replace(PIN, "short"),
                    DISPLAY.replace("Signature size=1320", "Signature=adhoc")):
        assert signing.signature_info(display)["state"] != "certificate"


def test_ad_hoc_on_failed_startup_includes_migration(monkeypatch):
    binary = signing.install_path()
    binary.parent.mkdir()
    binary.touch()
    monkeypatch.setattr(signing.sys, "platform", "darwin")
    adhoc = signing.signature_info(f'# designated => cdhash H"{PIN}"')
    monkeypatch.setattr(signing, "inspect", lambda _: adhoc)
    snapshot = status._startup_failure_snapshot(RuntimeError("unavailable"))
    info = snapshot["installation"]["native_signing"]
    assert info["state"] == "ad-hoc"
    assert "agent-autofill setup-signing" in info["summary"]
    assert info["path"] == str(binary)


@pytest.mark.parametrize("requested", ["", "-", "Test Publisher", OTHER, "Unrelated Development"])
def test_no_implicit_or_unrelated_signing_identities(requested):
    with pytest.raises(ValueError):
        signing.developer_pin(requested, LISTING)


def test_explicit_developer_id_persists_and_refuses_drift(monkeypatch):
    assert signing.developer_pin(DEVELOPER, LISTING) == PIN
    with pytest.raises(ValueError):
        signing.developer_pin(DEVELOPER, LISTING + f'  3) {OTHER} "{DEVELOPER}"\n')
    identities = Mock(return_value=LISTING)
    monkeypatch.setattr(signing.subprocess, "check_output", identities)
    monkeypatch.setenv(signing.IDENTITY_ENV, PIN)
    assert signing.identity(setup=True) == PIN
    monkeypatch.delenv(signing.IDENTITY_ENV)
    assert signing.identity(setup=False) == PIN
    identities.assert_called_once()
    identities.return_value = f'  1) {OTHER} "{DEVELOPER}"\n'
    with pytest.raises(ValueError):
        signing.identity(setup=False, requested=OTHER)


def test_signing_commands_do_not_open_vault(monkeypatch, tmp_path):
    run = Mock(return_value=0)
    monkeypatch.setattr(signing, "run", run)
    monkeypatch.setattr(cli, "_broker", Mock(side_effect=AssertionError))
    binary = tmp_path / signing.BINARY
    assert cli.main(["setup-signing", "--binary", str(binary), "--identity", PIN]) == 0
    run.assert_called_once_with(binary, setup=True, requested=PIN)
    assert cli.main(["sign-binary"]) == 0
    run.assert_called_with(None, setup=False, requested=None)


def test_atomic_upgrade_keeps_old_binary_on_failure_or_pin_change(monkeypatch, tmp_path):
    source = tmp_path / signing.BINARY
    source.write_bytes(b"new")
    installed = signing.install_path()
    installed.parent.mkdir()
    installed.write_bytes(b"old")
    monkeypatch.setattr(signing, "inspect", lambda _: signing.signature_info(DISPLAY))
    sign = Mock(side_effect=OSError("unavailable"))
    monkeypatch.setattr(signing, "sign", sign)
    for wrong in (None, OTHER):
        with pytest.raises(ValueError):
            signing.install(source, installed, wrong)
    sign.assert_not_called()
    with pytest.raises(OSError):
        signing.install(source, installed, PIN)
    assert installed.read_bytes() == b"old"
    sign.side_effect = None
    signing.install(source, installed, PIN)
    assert installed.read_bytes() == b"new"
    assert sign.call_args.args[1] == PIN
    assert list(installed.parent.iterdir()) == [installed]


def test_git_update_only_rebuilds_configured_installs(monkeypatch, tmp_path):
    monkeypatch.setattr(update, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(update.sys, "platform", "darwin")
    binary = signing.install_path()
    binary.parent.mkdir()
    binary.touch()
    assert "native_install" not in dict(update._upgrade_steps("git"))
    signing.profile().mkdir(parents=True)
    steps = dict(update._upgrade_steps("git"))
    assert steps["native_install"] == [str(tmp_path / "scripts/build-rust.sh"), "--install"]
    for manager in ("pip", "uv_tool", "uvx", "pipx"):
        assert "native_install" not in dict(update._upgrade_steps(manager))
    binary.unlink()
    assert "native_install" not in dict(update._upgrade_steps("git"))


def test_synthetic_probe_refuses_nonisolated_keychain(monkeypatch, tmp_path):
    keychain = tmp_path / "synthetic.keychain-db"
    output = f'    "{keychain}"\n'
    check = Mock(return_value=output)
    monkeypatch.setattr(subprocess, "check_output", check)
    verify_isolation({}, keychain)
    for responses in (["other"], [output, output + '    "other"\n']):
        check.side_effect = responses
        with pytest.raises(RuntimeError, match="disposable"):
            verify_isolation({}, keychain)
