# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Explicit release checks and upgrades, with isolated install locations."""

import io
import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from agent_autofill import __version__, cli, server, update
from agent_autofill.service import Broker
from agent_autofill.status import _startup_failure_snapshot, _status_snapshot
from agent_autofill.storage import Store


@pytest.fixture(autouse=True)
def isolate_install(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("AGENT_AUTOFILL_VERSION_CHECK_URL", raising=False)
    monkeypatch.setattr(update, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(
        update.urllib.request, "urlopen", Mock(side_effect=AssertionError("unexpected fetch"))
    )
    monkeypatch.setattr(update, "run", Mock(side_effect=AssertionError("unexpected upgrade")))


def test_startup_and_status_only_show_local_information(monkeypatch, tmp_path, capsys):
    skill = tmp_path / ".agents/skills/agent-autofill/SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("local copy")
    cache = tmp_path / ".agent-autofill/update-check.json"
    cache.parent.mkdir()
    cache.write_text('{"latest_version":"9.9.9"}')

    broker = Broker(Store())
    for snapshot in (
        _status_snapshot(broker),
        _startup_failure_snapshot(RuntimeError("unavailable")),
    ):
        assert snapshot["update"]["current_version"] == __version__
        assert snapshot["update"]["check_command"] == "agent-autofill update --check"
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    assert cli.main(["doctor"]) == 0
    assert "agent-autofill update --check" in capsys.readouterr().out
    monkeypatch.setattr(server.sys, "stdin", io.StringIO('{"id":1,"method":"initialize"}\n'))
    server.main([])
    response = json.loads(capsys.readouterr().out)["result"]
    assert response["serverInfo"]["version"] == __version__
    assert "instructions" not in response
    assert skill.read_text() == "local copy"
    assert cache.read_text() == '{"latest_version":"9.9.9"}'


@pytest.mark.parametrize(
    ("latest", "available"), [("0.3.10", True), ("0.3.9", False), ("0.2.11", False)]
)
def test_check_reports_numeric_release_order(monkeypatch, tmp_path, capsys, latest, available):
    monkeypatch.setattr(update, "__version__", "0.3.9")
    data = json.dumps({"info": {"version": latest}}).encode()
    fetch = Mock(return_value=io.BytesIO(data))
    monkeypatch.setattr(update.urllib.request, "urlopen", fetch)
    assert cli.main(["update", "--check", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] and payload["check_only"]
    assert payload["latest_version"] == latest
    assert payload["update_available"] is available
    assert payload["steps"] == []
    fetch.assert_called_once_with(update.PYPI_JSON_URL, timeout=1.5)
    assert not (tmp_path / ".agent-autofill").exists()


def test_check_falls_back_to_project_and_reports_unavailable_metadata(monkeypatch, capsys):
    monkeypatch.setattr(update, "__version__", "0.3.3")
    fetch = Mock(side_effect=[TimeoutError(), io.BytesIO(b'[project]\nversion = "1.0.0"')])
    monkeypatch.setattr(update.urllib.request, "urlopen", fetch)
    assert cli.main(["update", "--check"]) == 0
    assert "0.3.3 -> 1.0.0" in capsys.readouterr().out
    assert fetch.call_args.args[0] == update.GITHUB_PYPROJECT_URL

    monkeypatch.setenv("AGENT_AUTOFILL_VERSION_CHECK_URL", "https://example.test/version")
    fetch.side_effect = [io.BytesIO(b'{"info":{"version":"invalid"}}')]
    assert cli.main(["update", "--check", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert not payload["ok"] and payload["latest_version"] is None
    assert fetch.call_args.args[0] == "https://example.test/version"


@pytest.mark.parametrize(
    ("executable", "kind", "command"),
    [
        (
            "/home/u/.cache/uv/archive-v0/a/bin/python",
            "uvx",
            [
                "uvx",
                "--refresh-package",
                "agent-autofill",
                "--from",
                "agent-autofill",
                "agent-autofill",
                "--version",
            ],
        ),
        (
            r"C:\Users\u\AppData\Roaming\uv\tools\agent-autofill\Scripts\python.exe",
            "uv_tool",
            ["uv", "tool", "upgrade", "agent-autofill"],
        ),
        (
            "/home/u/.local/pipx/venvs/agent-autofill/bin/python",
            "pipx",
            ["pipx", "upgrade", "agent-autofill"],
        ),
        (
            "/venv/bin/python",
            "pip",
            ["/venv/bin/python", "-m", "pip", "install", "-U", "agent-autofill"],
        ),
    ],
)
def test_explicit_update_uses_install_manager(monkeypatch, capsys, executable, kind, command):
    monkeypatch.setattr(update.sys, "executable", executable)
    run = Mock()
    monkeypatch.setattr(update, "run", run)
    monkeypatch.setattr(update, "_resync_installed_integrations", Mock(side_effect=AssertionError))
    assert cli.main(["update", "--no-setup"]) == 0
    assert f"updated ({kind})" in capsys.readouterr().out
    run.assert_called_once_with(
        command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300
    )


def test_homebrew_prints_manual_command(monkeypatch, capsys):
    monkeypatch.setattr(update.sys, "executable", "/opt/homebrew/bin/python")
    assert cli.main(["update"]) == 0
    assert "brew upgrade agent-autofill" in capsys.readouterr().out


def test_git_fast_forward_and_resync_existing_integrations(monkeypatch, tmp_path, capsys):
    (tmp_path / ".git").mkdir()
    (tmp_path / "uv.lock").touch()
    assert (
        cli.main(
            [
                "plugin-setup",
                "--antigravity",
                "--dsh",
                "--use-installed-bin",
                "--home",
                str(tmp_path),
            ]
        )
        == 0
    )
    capsys.readouterr()
    plugin = tmp_path / ".gemini/config/plugins/agent-autofill"
    skill = tmp_path / ".agents/skills/agent-autofill/SKILL.md"
    skill.write_text("old")
    (plugin / "plugin.json").write_text("old")
    run = Mock()
    monkeypatch.setattr(update, "run", run)
    monkeypatch.setattr(update.shutil, "which", lambda name: name)
    assert cli.main(["update", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert [call.args[0] for call in run.call_args_list] == [
        ["git", "-C", str(tmp_path), "pull", "--ff-only"],
        ["uv", "--directory", str(tmp_path), "sync"],
    ]
    assert set(result["steps"][-1]["targets"]) == {"antigravity", "dsh", "shared_skills"}
    config = json.loads((plugin / "mcp_config.json").read_text(encoding="utf-8"))
    assert config["mcpServers"]["agent-autofill"]["command"] == "agent-autofill-server"
    assert (plugin / "plugin.json").read_text(encoding="utf-8") != "old"
    assert skill.read_text(encoding="utf-8") != "old"
    assert not (tmp_path / ".claude").exists()


def test_git_without_uv_uses_current_python(monkeypatch, tmp_path):
    (tmp_path / ".git").touch()
    run = Mock()
    monkeypatch.setattr(update, "run", run)
    result = update.run_update()
    assert result["ok"] and result["steps"][-1]["skipped"]
    assert run.call_args.args[0] == [
        update.sys.executable,
        "-m",
        "pip",
        "install",
        "-e",
        str(tmp_path),
    ]


@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError(),
        subprocess.TimeoutExpired("git", 300),
        subprocess.CalledProcessError(1, "git", stderr="private-output-sentinel"),
    ],
)
def test_failed_pull_stops_before_install_and_setup(monkeypatch, tmp_path, capsys, error):
    (tmp_path / ".git").touch()
    run = Mock(side_effect=error)
    monkeypatch.setattr(update, "run", run)
    assert cli.main(["update", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert not payload["ok"]
    assert "git pull --ff-only" in payload["error"]
    assert len(payload["steps"]) == run.call_count == 1
    assert "private-output-sentinel" not in json.dumps(payload)


def test_claude_plugin_marketplace_manifests_consistent_and_offline_safe():
    repo_root = Path(__file__).resolve().parents[2]
    ag_plugin = json.loads(
        (repo_root / "agent_autofill" / "bundle" / "antigravity" / "plugin.json").read_text(
            encoding="utf-8"
        )
    )
    claude_plugin = json.loads(
        (repo_root / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
    )
    marketplace = json.loads(
        (repo_root / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8")
    )

    assert claude_plugin["name"] == "agent-autofill"
    assert claude_plugin["version"] == ag_plugin["version"]
    assert claude_plugin["author"] == ag_plugin["author"]
    assert claude_plugin["homepage"] == ag_plugin["homepage"]
    assert claude_plugin["repository"] == ag_plugin["repository"]

    for skill_rel in claude_plugin["skills"]:
        assert (repo_root / skill_rel / "SKILL.md").is_file()

    mcp_entry = claude_plugin["mcpServers"]["agent-autofill"]
    assert mcp_entry["command"] == "uvx"
    assert mcp_entry["args"][:3] == ["--from", "agent-autofill", "agent-autofill-server"]
    assert all("@latest" not in arg for arg in mcp_entry["args"])

    assert marketplace["name"] == "agent-autofill"
    assert marketplace["plugins"][0]["name"] == "agent-autofill"
    assert marketplace["plugins"][0]["version"] == ag_plugin["version"]
    assert marketplace["plugins"][0]["mcpServers"] == claude_plugin["mcpServers"]
    assert marketplace["plugins"][0]["skills"] == claude_plugin["skills"]
