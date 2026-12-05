# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Cross-platform tests for cached release checks, self-update, CLI notices, and MCP hints."""

from __future__ import annotations

import io
import json
import os
import subprocess
from pathlib import Path

from agent_autofill import cli, server, update
from agent_autofill.service import Broker
from agent_autofill.status import _print_status, _startup_failure_snapshot, _status_snapshot
from agent_autofill.storage import Store


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


def _set_home(monkeypatch, home: Path) -> None:
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for var in (
        "AGENT_AUTOFILL_NO_UPDATE_CHECK",
        "AGENT_AUTOFILL_NO_AUTO_UPDATE",
        "DISABLE_AUTOUPDATER",
        "NO_UPDATE_NOTIFIER",
        "CI",
        "AGENT_AUTOFILL_VERSION_CHECK_URL",
    ):
        monkeypatch.delenv(var, raising=False)


def _write_cache(home: Path, payload: dict) -> Path:
    cache_path = home / ".agent-autofill" / "update-check.json"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return cache_path


def test_parse_version_tuple_orders_numeric_versions():
    assert update.parse_version_tuple("0.2.1") < update.parse_version_tuple("0.2.10")
    assert update.parse_version_tuple("0.2") == (0, 2, 0)
    assert update.parse_version_tuple(None) == (0, 0, 0)
    assert update.parse_version_tuple("1.0.0") > update.parse_version_tuple("0.9.9")


def test_update_check_auto_disabled_by_env_vars(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    # Disabled by default under pytest unless allow_in_tests=True
    assert update.is_update_check_disabled() is True
    assert update.is_update_check_disabled(allow_in_tests=True) is False

    for var, value in (
        ("AGENT_AUTOFILL_NO_UPDATE_CHECK", "1"),
        ("NO_UPDATE_NOTIFIER", "true"),
        ("CI", "true"),
    ):
        monkeypatch.setenv(var, value)
        assert update.is_update_check_disabled(allow_in_tests=True) is True
        monkeypatch.setenv(var, "0")
        assert update.is_update_check_disabled(allow_in_tests=True) is False
        monkeypatch.delenv(var, raising=False)


def test_cached_version_check_ttl_fallback_backoff_and_snooze(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    now = [1_700_000_000.0]
    seen_urls: list[str] = []

    def fetch_pypi(url: str, timeout: float) -> str | None:
        assert timeout == update.UPDATE_HTTP_TIMEOUT_SECONDS
        seen_urls.append(url)
        if url == update.PYPI_JSON_URL:
            return json.dumps({"info": {"version": "9.9.0"}})
        return None

    status = update.get_update_status(
        repo_dir=tmp_path,
        executable="/usr/bin/python3",
        current_version="0.2.1",
        allow_in_tests=True,
        fetch_fn=fetch_pypi,
        now_fn=lambda: now[0],
    )
    assert seen_urls == [update.PYPI_JSON_URL]
    assert status.latest_version == "9.9.0"
    assert status.update_available is True
    assert status.should_notify is True
    assert status.install_kind == "pip"
    assert status.upgrade_command == "pip install -U agent-autofill"

    cache_path = update.get_update_check_cache_path()
    assert cache_path == tmp_path / ".agent-autofill" / "update-check.json"
    assert cache_path.is_file()

    # Fresh 12h cache avoids hitting network again
    now[0] += 3600.0
    cached_status = update.get_update_status(
        repo_dir=tmp_path,
        executable="/usr/bin/python3",
        current_version="0.2.1",
        allow_in_tests=True,
        fetch_fn=lambda *_args: (_ for _ in ()).throw(AssertionError("should use cache")),
        now_fn=lambda: now[0],
    )
    assert cached_status.latest_version == "9.9.0"
    assert cached_status.should_notify is True

    # 24h per-version notification snooze
    update.mark_update_notified("9.9.0", now_fn=lambda: now[0])
    snoozed = update.get_update_status(
        repo_dir=tmp_path,
        executable="/usr/bin/python3",
        current_version="0.2.1",
        cached_only=True,
        now_fn=lambda: now[0] + 60.0,
    )
    assert snoozed.update_available is True
    assert snoozed.should_notify is False

    # After 24h, notification re-enables
    unsnoozed = update.get_update_status(
        repo_dir=tmp_path,
        executable="/usr/bin/python3",
        current_version="0.2.1",
        cached_only=True,
        now_fn=lambda: now[0] + update.UPDATE_NOTIFY_SNOOZE_SECONDS + 1.0,
    )
    assert unsnoozed.should_notify is True

    # After 12h TTL expires, falls back to GitHub pyproject.toml if PyPI fails
    now[0] += update.UPDATE_CHECK_TTL_SECONDS + 10.0
    fallback_urls: list[str] = []

    def fetch_github_fallback(url: str, _timeout: float) -> str | None:
        fallback_urls.append(url)
        if url == update.GITHUB_PYPROJECT_URL:
            return '[project]\nname = "agent-autofill"\nversion = "9.10.0"\n'
        return None

    refreshed = update.get_update_status(
        repo_dir=tmp_path,
        executable="/usr/bin/python3",
        current_version="0.2.1",
        allow_in_tests=True,
        fetch_fn=fetch_github_fallback,
        now_fn=lambda: now[0],
    )
    assert fallback_urls == [update.PYPI_JSON_URL, update.GITHUB_PYPROJECT_URL]
    assert refreshed.latest_version == "9.10.0"
    # New version immediately notifies even if previous version was snoozed
    assert refreshed.should_notify is True

    # Failure backoff avoids repeated network hits
    now[0] += update.UPDATE_CHECK_TTL_SECONDS + 10.0
    attempts = [0]

    def fail_fetch(_url: str, _timeout: float) -> str | None:
        attempts[0] += 1
        return None

    update.get_update_status(
        repo_dir=tmp_path,
        executable="/usr/bin/python3",
        current_version="0.2.1",
        allow_in_tests=True,
        fetch_fn=fail_fetch,
        now_fn=lambda: now[0],
    )
    assert attempts[0] == 2

    now[0] += 60.0
    update.get_update_status(
        repo_dir=tmp_path,
        executable="/usr/bin/python3",
        current_version="0.2.1",
        allow_in_tests=True,
        fetch_fn=lambda *_args: (_ for _ in ()).throw(AssertionError("should be in backoff")),
        now_fn=lambda: now[0],
    )


def test_version_check_url_override_and_cache_sanitization(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENT_AUTOFILL_VERSION_CHECK_URL", "https://mirror.example.test/version.json")
    seen: list[str] = []

    def fake_fetch(url: str, _timeout: float) -> str | None:
        seen.append(url)
        return json.dumps({"latest_version": "1.2.3"})

    status = update.get_update_status(
        repo_dir=tmp_path,
        executable="/usr/bin/python3",
        current_version="0.2.1",
        allow_in_tests=True,
        fetch_fn=fake_fetch,
    )
    assert seen == ["https://mirror.example.test/version.json"]
    assert status.latest_version == "1.2.3"

    # Cache never retains unexpected/secret fields
    cache_path = update.get_update_check_cache_path()
    update._write_update_cache_file(
        cache_path,
        {"latest_version": "1.2.3", "secret_token": "should-never-persist"},
    )
    saved = json.loads(cache_path.read_text(encoding="utf-8"))
    assert "secret_token" not in saved
    assert saved == {"latest_version": "1.2.3"}

    # Corrupt cache file degrades cleanly without crashing
    cache_path.write_text("{corrupt json", encoding="utf-8")
    corrupt_status = update.get_update_status(
        repo_dir=tmp_path, executable="/usr/bin/python3", cached_only=True
    )
    assert corrupt_status.latest_version is None
    assert corrupt_status.update_available is False


def test_install_kind_detection_and_upgrade_commands(tmp_path: Path):
    git_repo = tmp_path / "repo"
    (git_repo / ".git").mkdir(parents=True)
    assert update.detect_install_kind(repo_dir=git_repo) == "git"
    assert update.format_upgrade_command(repo_dir=git_repo) == "agent-autofill update"

    plain_dir = tmp_path / "plain"
    plain_dir.mkdir()
    cases = [
        ("/Users/u/.cache/uv/archive-v0/abc/bin/python", "uvx", "uvx --refresh agent-autofill@latest"),
        (r"C:\Users\u\AppData\Local\uv\cache\archive-v0\abc\Scripts\python.exe", "uvx", "uvx --refresh agent-autofill@latest"),
        ("/Users/u/.local/share/uv/tools/agent-autofill/bin/python", "uv_tool", "uv tool upgrade agent-autofill"),
        (r"C:\Users\u\AppData\Roaming\uv\tools\agent-autofill\Scripts\python.exe", "uv_tool", "uv tool upgrade agent-autofill"),
        ("/Users/u/.local/pipx/venvs/agent-autofill/bin/python", "pipx", "pipx upgrade agent-autofill"),
        ("/usr/bin/python3", "pip", "pip install -U agent-autofill"),
        (r"C:\Python312\python.exe", "pip", "pip install -U agent-autofill"),
    ]
    for exe, expected_kind, expected_cmd in cases:
        kind = update.detect_install_kind(repo_dir=plain_dir, executable=exe)
        assert kind == expected_kind
        assert update.format_upgrade_command(kind) == expected_cmd


def test_run_update_uvx_runs_refresh_package_and_resyncs(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    cache_path = _write_cache(tmp_path, {"latest_version": "9.9.0"})
    assert cli.main(["plugin-setup", "--skill-only", "--home", str(tmp_path)]) == 0
    skill_md = tmp_path / ".agents" / "skills" / "agent-autofill" / "SKILL.md"
    skill_md.write_text("stale", encoding="utf-8")

    commands: list[tuple[list[str], dict]] = []

    def fake_run(cmd, **kwargs):
        commands.append((list(cmd), dict(kwargs)))
        return subprocess.CompletedProcess(cmd, 0, stdout="agent-autofill 9.9.0", stderr="")

    result = update.run_update(
        repo_dir=tmp_path,
        home=tmp_path,
        executable="/Users/u/.cache/uv/archive-v0/xyz/bin/python",
        run_cmd=fake_run,
        which_fn=lambda name: "/usr/bin/uvx" if name == "uvx" else None,
    )
    assert result["ok"] is True
    assert "action_required" not in result
    assert result["install_kind"] == "uvx"
    assert len(commands) == 1
    cmd, kwargs = commands[0]
    assert cmd == [
        "/usr/bin/uvx",
        "--refresh-package",
        "agent-autofill",
        "--from",
        "agent-autofill",
        "agent-autofill",
        "--version",
    ]
    assert kwargs["env"]["AGENT_AUTOFILL_NO_AUTO_UPDATE"] == "1"
    assert kwargs["env"]["AGENT_AUTOFILL_NO_UPDATE_CHECK"] == "1"
    assert kwargs["env"]["DISABLE_AUTOUPDATER"] == "1"
    assert "stale" not in skill_md.read_text(encoding="utf-8")
    assert result["mcp_reload_hint"] == update.MCP_RELOAD_HINT
    assert result["chrome_extension_hint"] == update.CHROME_EXTENSION_HINT
    assert not cache_path.exists()

    # Missing uvx fails cleanly
    missing = update.run_update(
        repo_dir=tmp_path,
        home=tmp_path,
        executable="/Users/u/.cache/uv/archive-v0/xyz/bin/python",
        which_fn=lambda _name: None,
    )
    assert missing["ok"] is False
    assert "uvx" in missing["error"]


def test_run_update_git_and_resync_existing_integrations(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    repo = tmp_path / "checkout"
    (repo / ".git").mkdir(parents=True)
    (repo / "uv.lock").write_text("", encoding="utf-8")
    _write_cache(tmp_path, {"latest_version": "9.9.0"})

    # Pre-install Antigravity plugin (with --use-installed-bin), DSH patch, and shared skills
    assert cli.main(
        ["plugin-setup", "--antigravity", "--dsh", "--use-installed-bin", "--home", str(tmp_path)]
    ) == 0
    ag_plugin_json = (
        tmp_path / ".gemini" / "config" / "plugins" / "agent-autofill" / "plugin.json"
    )
    ag_plugin_json.write_text("stale", encoding="utf-8")

    commands: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        commands.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    result = update.run_update(
        repo_dir=repo,
        home=tmp_path,
        run_cmd=fake_run,
        which_fn=lambda name: f"/usr/bin/{name}",
    )
    assert result["ok"] is True
    assert result["install_kind"] == "git"
    assert commands == [
        ["/usr/bin/git", "-C", str(repo.resolve()), "pull", "--ff-only"],
        ["/usr/bin/uv", "--directory", str(repo.resolve()), "sync"],
    ]
    resync = next(s for s in result["steps"] if s["step"] == "resync_setup")
    assert resync["skipped"] is False
    assert set(resync["targets"]) == {"antigravity", "dsh", "shared_skills"}
    assert "stale" not in ag_plugin_json.read_text(encoding="utf-8")
    # Preserves --use-installed-bin preference on Antigravity mcp_config.json
    mcp_cfg = json.loads(
        (
            tmp_path
            / ".gemini"
            / "config"
            / "plugins"
            / "agent-autofill"
            / "mcp_config.json"
        ).read_text(encoding="utf-8")
    )
    assert mcp_cfg["mcpServers"]["agent-autofill"]["command"] == "agent-autofill-server"
    # Does not create untouched integrations
    assert not (tmp_path / ".claude").exists()
    assert not update.get_update_check_cache_path(tmp_path).exists()


def test_run_update_uv_tool_pipx_pip_and_no_setup(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)

    for kind, expected_cmd in (
        ("uv_tool", ["/usr/bin/uv", "tool", "upgrade", "agent-autofill"]),
        ("pipx", ["/usr/bin/pipx", "upgrade", "agent-autofill"]),
        ("pip", ["/fake/python", "-m", "pip", "install", "-U", "agent-autofill"]),
    ):
        ran: list[list[str]] = []

        def fake_run(cmd, _ran=ran, **_kwargs):
            _ran.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="updated", stderr="")

        res = update.run_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable="/fake/python",
            install_kind=kind,
            resync_setup=False,
            run_cmd=fake_run,
            which_fn=lambda name: f"/usr/bin/{name}",
        )
        assert res["ok"] is True
        assert ran == [expected_cmd]
        assert not any(s["step"] == "resync_setup" for s in res["steps"])


def test_run_update_git_pip_fallback_failure_and_empty_resync(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    repo = tmp_path / "checkout"
    (repo / ".git").mkdir(parents=True)

    # git pull failure stops before sync and preserves cache
    cache_path = _write_cache(tmp_path, {"latest_version": "9.9.0"})
    ran_fail: list[list[str]] = []

    def fail_pull(cmd, **_kwargs):
        ran_fail.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not fast-forward")

    failed = update.run_update(
        repo_dir=repo,
        home=tmp_path,
        executable="/fake/python",
        run_cmd=fail_pull,
        which_fn=lambda name: "/usr/bin/git" if name == "git" else None,
    )
    assert failed["ok"] is False
    assert len(ran_fail) == 1
    assert cache_path.is_file()

    # Without uv, git checkout syncs via pip install -e and skips resync when no integrations installed
    ran_ok: list[list[str]] = []

    def ok_run(cmd, **_kwargs):
        ran_ok.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    succeeded = update.run_update(
        repo_dir=repo,
        home=tmp_path,
        executable="/fake/python",
        run_cmd=ok_run,
        which_fn=lambda name: "/usr/bin/git" if name == "git" else None,
    )
    assert succeeded["ok"] is True
    assert ran_ok == [
        ["/usr/bin/git", "-C", str(repo.resolve()), "pull", "--ff-only"],
        ["/fake/python", "-m", "pip", "install", "-e", str(repo.resolve())],
    ]
    resync = next(s for s in succeeded["steps"] if s["step"] == "resync_setup")
    assert resync["skipped"] is True
    assert resync["targets"] == []
    assert not (tmp_path / ".agents").exists()
    assert not (tmp_path / ".gemini").exists()


def test_cli_update_human_and_no_setup_flags(monkeypatch, tmp_path: Path, capsys):
    _set_home(monkeypatch, tmp_path)
    calls: list[dict] = []

    def fake_run_update(*, check_only=False, resync_setup=True):
        calls.append({"check_only": check_only, "resync_setup": resync_setup})
        return {
            "ok": True,
            "check_only": check_only,
            "install_kind": "pip",
            "current_version": "0.2.1",
            "latest_version": "9.9.0",
            "update_available": True,
            "upgrade_command": "pip install -U agent-autofill",
            "mcp_reload_hint": update.MCP_RELOAD_HINT,
            "chrome_extension_hint": update.CHROME_EXTENSION_HINT,
            "steps": [{"step": "pip_upgrade", "ok": True}],
        }

    monkeypatch.setattr(update, "run_update", fake_run_update)
    assert cli.main(["update", "--check"]) == 0
    out = capsys.readouterr().out
    assert "Update available: agent-autofill 0.2.1 -> 9.9.0" in out

    assert cli.main(["update", "--no-setup"]) == 0
    out = capsys.readouterr().out
    assert "agent-autofill updated (pip)." in out
    assert update.MCP_RELOAD_HINT in out
    assert update.CHROME_EXTENSION_HINT in out
    assert calls == [
        {"check_only": True, "resync_setup": True},
        {"check_only": False, "resync_setup": False},
    ]


def test_cli_update_check_json_and_tty_stderr_notice(monkeypatch, tmp_path: Path, capsys):
    _set_home(monkeypatch, tmp_path)
    monkeypatch.setattr(
        update,
        "_fetch_url_text",
        lambda url, _timeout=1.5: json.dumps({"info": {"version": "9.9.0"}})
        if url == update.PYPI_JSON_URL
        else None,
    )

    rc = cli.main(["update", "--check", "--json"])
    assert rc == 0
    captured = capsys.readouterr()
    assert not captured.err
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["check_only"] is True
    assert payload["latest_version"] == "9.9.0"
    assert payload["update_available"] is True
    assert payload["mcp_reload_hint"] == update.MCP_RELOAD_HINT
    assert payload["chrome_extension_hint"] == update.CHROME_EXTENSION_HINT

    # Non-TTY stderr (default capsys) emits no notice on demo
    assert cli.main(["demo"]) == 0
    assert not capsys.readouterr().err

    # --json never emits stderr notice even on a TTY stderr
    fake_tty = _FakeTTY()
    monkeypatch.setattr(cli.sys, "stderr", fake_tty)
    assert cli.main(["demo", "--json"]) == 0
    assert fake_tty.getvalue() == ""
    _ = capsys.readouterr()

    # Interactive TTY stderr prints concise notice once and snoozes subsequent run
    fake_tty = _FakeTTY()
    monkeypatch.setattr(cli.sys, "stderr", fake_tty)
    assert cli.main(["demo"]) == 0
    first_err = fake_tty.getvalue()
    assert "Update available: agent-autofill" in first_err
    assert "9.9.0" in first_err
    _ = capsys.readouterr()

    fake_tty_2 = _FakeTTY()
    monkeypatch.setattr(cli.sys, "stderr", fake_tty_2)
    assert cli.main(["demo"]) == 0
    assert fake_tty_2.getvalue() == ""
    _ = capsys.readouterr()


def test_status_and_doctor_include_update_info(monkeypatch, tmp_path: Path, capsys):
    _set_home(monkeypatch, tmp_path)
    _write_cache(
        tmp_path,
        {
            "checked_ts": 1_700_000_000.0,
            "checked_at": "2026-01-01T00:00:00Z",
            "latest_version": "9.9.0",
        },
    )

    broker = Broker(Store(":memory:", key=b"k" * 32))
    snap = _status_snapshot(broker)
    assert snap["update"]["latest_version"] == "9.9.0"
    assert snap["update"]["update_available"] is True

    fail_snap = _startup_failure_snapshot(RuntimeError("keychain locked"))
    assert fail_snap["update"]["latest_version"] == "9.9.0"
    assert fail_snap["update"]["update_available"] is True

    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    assert cli.main(["doctor", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["update"]["update_available"] is True
    assert out["update"]["latest_version"] == "9.9.0"


def test_mcp_initialize_includes_update_instructions_only_when_cached_update_available(
    monkeypatch, tmp_path: Path, capsys
):
    _set_home(monkeypatch, tmp_path)

    # Empty cache -> no instructions field
    monkeypatch.setattr(
        server.sys,
        "stdin",
        io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n"),
    )
    server.main([])
    captured = capsys.readouterr()
    assert not captured.err
    reply = json.loads(captured.out.strip())
    assert "instructions" not in reply["result"]

    # Cached newer version -> concise instructions with upgrade_command and reload hint
    _write_cache(
        tmp_path,
        {
            "checked_ts": 1_700_000_000.0,
            "checked_at": "2026-01-01T00:00:00Z",
            "latest_version": "9.9.0",
        },
    )
    monkeypatch.setattr(
        server.sys,
        "stdin",
        io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "initialize"}) + "\n"),
    )
    server.main([])
    captured = capsys.readouterr()
    assert not captured.err
    reply = json.loads(captured.out.strip())
    instructions = reply["result"]["instructions"]
    assert "9.9.0" in instructions
    assert update.MCP_RELOAD_HINT in instructions
    assert update.format_upgrade_command() in instructions


def test_auto_update_opt_outs_and_env_vars(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    assert update.is_auto_update_disabled() is True
    assert update.is_auto_update_disabled(allow_in_tests=True) is False

    for var, value in (
        ("AGENT_AUTOFILL_NO_AUTO_UPDATE", "1"),
        ("DISABLE_AUTOUPDATER", "true"),
        ("AGENT_AUTOFILL_NO_UPDATE_CHECK", "1"),
        ("NO_UPDATE_NOTIFIER", "yes"),
        ("CI", "1"),
    ):
        monkeypatch.setenv(var, value)
        assert update.is_auto_update_disabled(allow_in_tests=True) is True
        monkeypatch.setenv(var, "0")
        assert update.is_auto_update_disabled(allow_in_tests=True) is False
        monkeypatch.delenv(var, raising=False)


def test_install_kind_homebrew_and_auto_updatable_guards(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    plain_dir = tmp_path / "plain"
    plain_dir.mkdir()

    for exe in (
        "/opt/homebrew/bin/python3",
        "/usr/local/Cellar/agent-autofill/0.2.4/libexec/bin/python",
        "/home/linuxbrew/.linuxbrew/Cellar/python@3.12/bin/python3",
    ):
        kind = update.detect_install_kind(repo_dir=plain_dir, executable=exe)
        assert kind == "homebrew"
        assert update.format_upgrade_command(kind) == "brew upgrade agent-autofill"
        assert update.is_auto_updatable_install_kind(kind, executable=exe) is False

    # Git checkout stays "git" even if Python is under /opt/homebrew
    git_repo = tmp_path / "repo"
    (git_repo / ".git").mkdir(parents=True)
    assert (
        update.detect_install_kind(repo_dir=git_repo, executable="/opt/homebrew/bin/python3")
        == "git"
    )
    assert update.is_auto_updatable_install_kind("git") is False

    # uvx, uv_tool, pipx are auto-updatable
    for kind in ("uvx", "uv_tool", "pipx"):
        assert update.is_auto_updatable_install_kind(kind) is True

    # Writable pip venv is auto-updatable; non-writable pip prefix is not
    writable_venv = tmp_path / "writable_venv"
    (writable_venv / "bin").mkdir(parents=True)
    writable_py = str(writable_venv / "bin" / "python")
    assert update.is_auto_updatable_install_kind("pip", executable=writable_py) is True

    missing_prefix_py = str(tmp_path / "nonexistent_venv" / "bin" / "python")
    assert update.is_auto_updatable_install_kind("pip", executable=missing_prefix_py) is False

    if os.name != "nt" and getattr(os, "geteuid", lambda: 1)() != 0:
        ro_venv = tmp_path / "ro_venv"
        (ro_venv / "bin").mkdir(parents=True)
        ro_py = str(ro_venv / "bin" / "python")
        ro_venv.chmod(0o555)
        try:
            assert update.is_auto_updatable_install_kind("pip", executable=ro_py) is False
        finally:
            ro_venv.chmod(0o755)

    # Manual run_update on homebrew does not shell out
    hb_result = update.run_update(
        repo_dir=plain_dir,
        home=tmp_path,
        executable="/opt/homebrew/bin/python3",
        run_cmd=lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("homebrew should not shell out")),
    )
    assert hb_result["ok"] is True
    assert hb_result["action_required"] is True
    assert hb_result["install_kind"] == "homebrew"
    assert hb_result["upgrade_command"] == "brew upgrade agent-autofill"


def test_maybe_trigger_auto_update_detached_spawn_cooldown_and_guards(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    now = [1_700_000_000.0]
    _write_cache(
        tmp_path,
        {
            "checked_ts": now[0],
            "checked_at": "2026-01-01T00:00:00Z",
            "latest_version": "9.9.0",
        },
    )

    spawned: list[tuple[list[str], dict]] = []

    def fake_popen(cmd, **kwargs):
        spawned.append((list(cmd), dict(kwargs)))
        return object()

    uvx_py = "/Users/u/.cache/uv/archive-v0/abc/bin/python"

    # Disabled by default in tests unless allow_in_tests=True
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=uvx_py,
            current_version="0.2.4",
            popen_fn=fake_popen,
            now_fn=lambda: now[0],
        )
        is False
    )
    assert not spawned

    # Respects opt-out env vars
    monkeypatch.setenv("DISABLE_AUTOUPDATER", "1")
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=uvx_py,
            current_version="0.2.4",
            allow_in_tests=True,
            popen_fn=fake_popen,
            now_fn=lambda: now[0],
        )
        is False
    )
    monkeypatch.delenv("DISABLE_AUTOUPDATER")

    # Never spawns for git, homebrew, or non-writable pip
    for kind, exe in (
        ("git", "/fake/python"),
        ("homebrew", "/opt/homebrew/bin/python3"),
        ("pip", str(tmp_path / "missing_venv" / "bin" / "python")),
    ):
        assert (
            update.maybe_trigger_auto_update(
                repo_dir=tmp_path,
                home=tmp_path,
                executable=exe,
                install_kind=kind,
                current_version="0.2.4",
                allow_in_tests=True,
                popen_fn=fake_popen,
                now_fn=lambda: now[0],
            )
            is False
        )
    assert not spawned

    # POSIX detached spawn succeeds
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=uvx_py,
            current_version="0.2.4",
            allow_in_tests=True,
            popen_fn=fake_popen,
            now_fn=lambda: now[0],
            platform_name="posix",
        )
        is True
    )
    assert len(spawned) == 1
    cmd, kwargs = spawned[0]
    assert cmd == [uvx_py, "-m", "agent_autofill.update", "--background-apply"]
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["stdout"] is subprocess.DEVNULL
    assert kwargs["stderr"] is subprocess.DEVNULL
    assert kwargs["start_new_session"] is True
    assert "creationflags" not in kwargs
    assert kwargs["env"]["AGENT_AUTOFILL_NO_AUTO_UPDATE"] == "1"
    assert kwargs["env"]["AGENT_AUTOFILL_NO_UPDATE_CHECK"] == "1"
    assert kwargs["env"]["DISABLE_AUTOUPDATER"] == "1"

    # 6-hour per-version retry cooldown blocks immediate re-spawn
    now[0] += 3600.0
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=uvx_py,
            current_version="0.2.4",
            allow_in_tests=True,
            popen_fn=fake_popen,
            now_fn=lambda: now[0],
            platform_name="nt",
        )
        is False
    )
    assert len(spawned) == 1

    # After 6-hour cooldown expires, retries (verify Windows detach flags)
    now[0] += update.AUTO_UPDATE_RETRY_COOLDOWN_SECONDS + 1.0
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=uvx_py,
            current_version="0.2.4",
            allow_in_tests=True,
            popen_fn=fake_popen,
            now_fn=lambda: now[0],
            platform_name="nt",
        )
        is True
    )
    assert len(spawned) == 2
    _, win_kwargs = spawned[1]
    expected_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
        subprocess, "DETACHED_PROCESS", 0x00000008
    )
    assert win_kwargs["creationflags"] == expected_flags
    assert "start_new_session" not in win_kwargs

    # Newer version bypasses previous version's cooldown
    _write_cache(
        tmp_path,
        {
            "checked_ts": now[0],
            "latest_version": "9.10.0",
            "auto_update_attempted_version": "9.9.0",
            "auto_update_attempted_ts": now[0],
        },
    )
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=uvx_py,
            current_version="0.2.4",
            allow_in_tests=True,
            popen_fn=fake_popen,
            now_fn=lambda: now[0],
        )
        is True
    )
    assert len(spawned) == 3

    # Active lockfile blocks spawning; stale lock (>15m) allows spawning
    now[0] += update.AUTO_UPDATE_RETRY_COOLDOWN_SECONDS + 1.0
    lock_path = update.get_auto_update_lock_path(tmp_path)
    lock_path.write_text(json.dumps({"pid": 99999, "ts": now[0] - 60.0}), encoding="utf-8")
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=uvx_py,
            current_version="0.2.4",
            allow_in_tests=True,
            popen_fn=fake_popen,
            now_fn=lambda: now[0],
        )
        is False
    )
    lock_path.write_text(
        json.dumps({"pid": 99999, "ts": now[0] - update.AUTO_UPDATE_LOCK_STALE_SECONDS - 10.0}),
        encoding="utf-8",
    )
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=uvx_py,
            current_version="0.2.4",
            allow_in_tests=True,
            popen_fn=fake_popen,
            now_fn=lambda: now[0],
        )
        is True
    )
    assert len(spawned) == 4


def test_run_background_auto_update_lockfile_stale_recovery_and_outcomes(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    now = [1_700_000_000.0]
    writable_venv = tmp_path / "venv"
    (writable_venv / "bin").mkdir(parents=True)
    writable_py = str(writable_venv / "bin" / "python")

    # 1. Active lockfile skips without running any command
    _write_cache(tmp_path, {"latest_version": "9.9.0"})
    lock_path = update.get_auto_update_lock_path(tmp_path)
    lock_path.write_text(json.dumps({"pid": 12345, "ts": now[0] - 30.0}), encoding="utf-8")
    locked = update.run_background_auto_update(
        repo_dir=tmp_path,
        home=tmp_path,
        executable="/Users/u/.cache/uv/archive-v0/abc/bin/python",
        current_version="0.2.4",
        run_cmd=lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("should not run while locked")),
        now_fn=lambda: now[0],
    )
    assert locked["skipped"] is True
    assert locked["reason"] == "locked"
    assert lock_path.exists()

    # 2. Stale lockfile (>15 minutes) is recovered and cleaned up after upgrade
    stale_ts = now[0] - update.AUTO_UPDATE_LOCK_STALE_SECONDS - 5.0
    lock_path.write_text("stale-non-json", encoding="utf-8")
    os.utime(lock_path, (stale_ts, stale_ts))

    # Test all 4 install kinds
    cases = [
        (
            "uvx",
            "/Users/u/.cache/uv/archive-v0/abc/bin/python",
            [
                "/usr/bin/uvx",
                "--refresh-package",
                "agent-autofill",
                "--from",
                "agent-autofill",
                "agent-autofill",
                "--version",
            ],
        ),
        (
            "uv_tool",
            "/Users/u/.local/share/uv/tools/agent-autofill/bin/python",
            ["/usr/bin/uv", "tool", "upgrade", "agent-autofill"],
        ),
        (
            "pipx",
            "/Users/u/.local/pipx/venvs/agent-autofill/bin/python",
            ["/usr/bin/pipx", "upgrade", "agent-autofill"],
        ),
        (
            "pip",
            writable_py,
            [writable_py, "-m", "pip", "install", "--upgrade", "--quiet", "agent-autofill"],
        ),
    ]
    for kind, exe, expected_cmd in cases:
        _write_cache(
            tmp_path,
            {
                "latest_version": "9.9.0",
                "auto_update_error": "previous transient error",
                "last_notified_version": "9.9.0",
                "last_notified_ts": now[0],
            },
        )
        ran: list[list[str]] = []

        def fake_ok(cmd, _ran=ran, **_kwargs):
            _ran.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        res = update.run_background_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            executable=exe,
            install_kind=kind,
            current_version="0.2.4",
            run_cmd=fake_ok,
            which_fn=lambda name: f"/usr/bin/{name}",
            now_fn=lambda: now[0],
        )
        assert res["ok"] is True
        assert res["auto_updated_to"] == "9.9.0"
        assert ran == [expected_cmd]
        assert not lock_path.exists()
        saved = json.loads(update.get_update_check_cache_path(tmp_path).read_text(encoding="utf-8"))
        assert saved["auto_updated_to"] == "9.9.0"
        assert "auto_update_error" not in saved
        assert "last_notified_version" not in saved

    # 3. Failure writes sanitized short error and backs off for 6 hours
    _write_cache(tmp_path, {"latest_version": "9.9.0"})
    long_err = "network\nerror   " + ("x" * 300)
    failed = update.run_background_auto_update(
        repo_dir=tmp_path,
        home=tmp_path,
        install_kind="uvx",
        current_version="0.2.4",
        run_cmd=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr=long_err),
        which_fn=lambda name: f"/usr/bin/{name}",
        now_fn=lambda: now[0],
    )
    assert failed["ok"] is False
    assert not lock_path.exists()
    saved = json.loads(update.get_update_check_cache_path(tmp_path).read_text(encoding="utf-8"))
    assert "auto_updated_to" not in saved
    assert saved["auto_update_attempted_version"] == "9.9.0"
    assert saved["auto_update_attempted_ts"] == now[0]
    assert "\n" not in saved["auto_update_error"]
    assert len(saved["auto_update_error"]) <= 200

    # Immediate re-trigger is suppressed by 6h cooldown
    assert (
        update.maybe_trigger_auto_update(
            repo_dir=tmp_path,
            home=tmp_path,
            install_kind="uvx",
            current_version="0.2.4",
            allow_in_tests=True,
            popen_fn=lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("should be in 6h cooldown")),
            now_fn=lambda: now[0] + 60.0,
        )
        is False
    )

    # __main__ entrypoint forwards --background-apply
    called = []
    monkeypatch.setattr(
        update,
        "run_background_auto_update",
        lambda: called.append(True) or {"ok": True, "skipped": False},
    )
    assert update._main(["--background-apply"]) == 0
    assert called == [True]


def test_version_stamped_integration_auto_sync(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    # Pre-install Antigravity plugin and shared skills (not Claude)
    assert cli.main(["plugin-setup", "--antigravity", "--home", str(tmp_path)]) == 0
    assert cli.main(["plugin-setup", "--skill-only", "--home", str(tmp_path)]) == 0
    ag_plugin = tmp_path / ".gemini" / "config" / "plugins" / "agent-autofill" / "plugin.json"
    shared_skill = tmp_path / ".agents" / "skills" / "agent-autofill" / "SKILL.md"
    ag_plugin.write_text("stale-plugin", encoding="utf-8")
    shared_skill.write_text("stale-skill", encoding="utf-8")

    # Skips when disabled
    monkeypatch.setenv("DISABLE_AUTOUPDATER", "1")
    disabled = update.maybe_sync_installed_integrations_on_version_change(
        repo_dir=tmp_path,
        home=tmp_path,
        install_kind="uvx",
        current_version="0.2.5",
        allow_in_tests=True,
    )
    assert disabled["skipped"] is True
    assert disabled["reason"] == "disabled"
    assert ag_plugin.read_text(encoding="utf-8") == "stale-plugin"
    monkeypatch.delenv("DISABLE_AUTOUPDATER")

    # Skips on git checkouts
    git_repo = tmp_path / "repo"
    (git_repo / ".git").mkdir(parents=True)
    git_res = update.maybe_sync_installed_integrations_on_version_change(
        repo_dir=git_repo,
        home=tmp_path,
        current_version="0.2.5",
        allow_in_tests=True,
    )
    assert git_res["skipped"] is True
    assert git_res["reason"] == "git_checkout"
    assert ag_plugin.read_text(encoding="utf-8") == "stale-plugin"

    # Syncs once when version changes and stamps synced_setup_version
    synced = update.maybe_sync_installed_integrations_on_version_change(
        repo_dir=tmp_path,
        home=tmp_path,
        install_kind="uvx",
        current_version="0.2.5",
        allow_in_tests=True,
    )
    assert synced["synced"] is True
    assert set(synced["targets"]) == {"antigravity", "shared_skills"}
    assert synced["synced_setup_version"] == "0.2.5"
    assert "stale-plugin" not in ag_plugin.read_text(encoding="utf-8")
    assert "stale-skill" not in shared_skill.read_text(encoding="utf-8")
    assert not (tmp_path / ".claude").exists()

    # Subsequent startup with same version is a fast no-op
    ag_plugin.write_text("sentinel-unchanged", encoding="utf-8")
    noop = update.maybe_sync_installed_integrations_on_version_change(
        repo_dir=tmp_path,
        home=tmp_path,
        install_kind="uvx",
        current_version="0.2.5",
        allow_in_tests=True,
    )
    assert noop["skipped"] is True
    assert noop["reason"] == "already_synced"
    assert ag_plugin.read_text(encoding="utf-8") == "sentinel-unchanged"

    # Next version triggers fresh sync
    resynced = update.maybe_sync_installed_integrations_on_version_change(
        repo_dir=tmp_path,
        home=tmp_path,
        install_kind="uvx",
        current_version="0.2.6",
        allow_in_tests=True,
    )
    assert resynced["synced"] is True
    assert resynced["synced_setup_version"] == "0.2.6"
    assert "sentinel-unchanged" not in ag_plugin.read_text(encoding="utf-8")


def test_cache_sanitization_new_keys_and_update_status_dict(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    cache_path = update.get_update_check_cache_path(tmp_path)
    update._write_update_cache_file(
        cache_path,
        {
            "latest_version": "9.9.0",
            "auto_update_attempted_version": "9.9.0",
            "auto_update_attempted_ts": 1_700_000_000.0,
            "auto_updated_to": "9.9.0",
            "auto_update_error": "transient\nfailure",
            "synced_setup_version": "0.2.4",
            "password": "never-persist-password",
            "api_key": "never-persist-secret",
        },
    )
    saved = json.loads(cache_path.read_text(encoding="utf-8"))
    assert "password" not in saved
    assert "api_key" not in saved
    assert saved["auto_updated_to"] == "9.9.0"
    assert saved["synced_setup_version"] == "0.2.4"
    assert saved["auto_update_error"] == "transient failure"

    status = update.get_update_status(
        repo_dir=tmp_path,
        home=tmp_path,
        executable="/Users/u/.cache/uv/archive-v0/abc/bin/python",
        current_version="0.2.4",
        cached_only=True,
        allow_in_tests=True,
    )
    as_dict = status.to_dict()
    assert as_dict["auto_update_enabled"] is True
    assert as_dict["auto_updated_to"] == "9.9.0"
    assert as_dict["synced_setup_version"] == "0.2.4"


def test_cli_status_and_mcp_initialize_report_background_auto_update(
    monkeypatch, tmp_path: Path, capsys
):
    _set_home(monkeypatch, tmp_path)
    _write_cache(
        tmp_path,
        {
            "checked_ts": 1_700_000_000.0,
            "checked_at": "2026-01-01T00:00:00Z",
            "latest_version": "9.9.0",
            "auto_updated_to": "9.9.0",
            "synced_setup_version": "0.2.4",
        },
    )

    # MCP initialize reports background auto-update without touching stderr
    monkeypatch.setattr(
        server.sys,
        "stdin",
        io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "initialize"}) + "\n"),
    )
    server.main([])
    captured = capsys.readouterr()
    assert not captured.err
    reply = json.loads(captured.out.strip())
    instructions = reply["result"]["instructions"]
    assert "auto-updated to v9.9.0 in the background" in instructions
    assert update.MCP_RELOAD_HINT in instructions

    # Status output reflects auto-updated version
    broker = Broker(Store(":memory:", key=b"k" * 32))
    snap = _status_snapshot(broker)
    assert snap["update"]["auto_updated_to"] == "9.9.0"
    assert snap["update"]["synced_setup_version"] == "0.2.4"
    _print_status(snap, "Agent Autofill status")
    status_out = capsys.readouterr().out
    assert "auto-updated to v9.9.0 in the background" in status_out

    # CLI TTY stderr prints auto-updated notice once then snoozes
    fake_tty = _FakeTTY()
    monkeypatch.setattr(cli.sys, "stderr", fake_tty)
    assert cli.main(["demo"]) == 0
    assert "auto-updated to v9.9.0 in the background" in fake_tty.getvalue()
    assert update.MCP_RELOAD_HINT in fake_tty.getvalue()
    _ = capsys.readouterr()

    fake_tty_2 = _FakeTTY()
    monkeypatch.setattr(cli.sys, "stderr", fake_tty_2)
    assert cli.main(["demo"]) == 0
    assert fake_tty_2.getvalue() == ""
    _ = capsys.readouterr()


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
