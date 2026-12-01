# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Cross-platform tests for cached release checks, self-update, CLI notices, and MCP hints."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

from agent_autofill import cli, server, update
from agent_autofill.service import Broker
from agent_autofill.status import _startup_failure_snapshot, _status_snapshot
from agent_autofill.storage import Store


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


def _set_home(monkeypatch, home: Path) -> None:
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for var in (
        "AGENT_AUTOFILL_NO_UPDATE_CHECK",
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


def test_run_update_uvx_returns_refresh_command_cleanly(monkeypatch, tmp_path: Path):
    _set_home(monkeypatch, tmp_path)
    cache_path = _write_cache(tmp_path, {"latest_version": "9.9.0"})

    result = update.run_update(
        repo_dir=tmp_path,
        executable="/Users/u/.cache/uv/archive-v0/xyz/bin/python",
        run_cmd=lambda *_args, **_kw: (_ for _ in ()).throw(AssertionError("uvx should not shell out")),
    )
    assert result["ok"] is True
    assert result["action_required"] is True
    assert result["install_kind"] == "uvx"
    assert result["upgrade_command"] == "uvx --refresh agent-autofill@latest"
    assert result["mcp_reload_hint"] == update.MCP_RELOAD_HINT
    assert result["chrome_extension_hint"] == update.CHROME_EXTENSION_HINT
    assert not cache_path.exists()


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
