# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Non-blocking cached release checks and cross-platform self-update helpers."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from .plugin_setup import (
    SKILL_NAMES,
    install_antigravity_plugin,
    install_dsh_config,
    install_skills,
)

PACKAGE_NAME = "agent-autofill"
PYPI_JSON_URL = "https://pypi.org/pypi/agent-autofill/json"
GITHUB_PYPROJECT_URL = (
    "https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/pyproject.toml"
)

UPDATE_CHECK_TTL_SECONDS: float = 43200.0
UPDATE_FAILURE_BACKOFF_SECONDS: float = 1800.0
UPDATE_NOTIFY_SNOOZE_SECONDS: float = 86400.0
UPDATE_HTTP_TIMEOUT_SECONDS: float = 1.5

MCP_RELOAD_HINT = (
    "Restart or reload the agent-autofill MCP server in your AI client "
    "so the updated version loads."
)
CHROME_EXTENSION_HINT = (
    "If you use the optional browser_extension/, reload it on chrome://extensions "
    "after updating."
)

REPO_ROOT = Path(__file__).resolve().parent.parent

_CACHE_ALLOWED_KEYS = frozenset(
    {
        "checked_ts",
        "checked_at",
        "failed_ts",
        "latest_version",
        "last_notified_version",
        "last_notified_ts",
    }
)


@dataclass(frozen=True)
class UpdateStatus:
    current_version: str
    checked_at: str | None
    latest_version: str | None
    update_available: bool
    should_notify: bool
    install_kind: str
    upgrade_command: str
    mcp_reload_hint: str = MCP_RELOAD_HINT
    chrome_extension_hint: str = CHROME_EXTENSION_HINT

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_version": self.current_version,
            "checked_at": self.checked_at,
            "latest_version": self.latest_version,
            "update_available": self.update_available,
            "should_notify": self.should_notify,
            "install_kind": self.install_kind,
            "upgrade_command": self.upgrade_command,
            "mcp_reload_hint": self.mcp_reload_hint,
            "chrome_extension_hint": self.chrome_extension_hint,
        }


def get_current_version() -> str:
    try:
        return version(PACKAGE_NAME)
    except PackageNotFoundError:
        pyproject = REPO_ROOT / "pyproject.toml"
        if pyproject.is_file():
            try:
                parsed = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                project = parsed.get("project")
                if isinstance(project, dict):
                    raw = str(project.get("version") or "").strip()
                    if raw:
                        return raw
            except (OSError, ValueError):
                pass
        return "0.0.0"


def parse_version_tuple(raw: str | None) -> tuple[int, ...]:
    if not raw:
        return (0, 0, 0)
    nums = [int(part) for part in re.findall(r"\d+", raw)]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def get_update_check_cache_path(home: Path | None = None) -> Path:
    base = (home or Path.home()).expanduser()
    return base / ".agent-autofill" / "update-check.json"


def _env_enabled(name: str) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return False
    return raw.strip().lower() not in {"", "0", "false", "no", "off"}


def is_update_check_disabled(*, allow_in_tests: bool = False) -> bool:
    if (
        _env_enabled("AGENT_AUTOFILL_NO_UPDATE_CHECK")
        or _env_enabled("NO_UPDATE_NOTIFIER")
        or _env_enabled("CI")
    ):
        return True
    return not allow_in_tests and bool(os.environ.get("PYTEST_CURRENT_TEST"))


def _candidate_version_urls() -> list[str]:
    override = os.environ.get("AGENT_AUTOFILL_VERSION_CHECK_URL", "").strip()
    if override:
        return [override]
    return [PYPI_JSON_URL, GITHUB_PYPROJECT_URL]


def _normalize_path_str(value: str | Path) -> str:
    return str(value).replace("\\", "/").lower()


def _detect_env_install_kind(path_str: str) -> str | None:
    if (
        "/uv/cache/" in path_str
        or "/uv/ephemeral/" in path_str
        or ("uv" in path_str and "/archive-v" in path_str)
    ):
        return "uvx"
    if "/uv/tools/" in path_str:
        return "uv_tool"
    if "/pipx/venvs/" in path_str:
        return "pipx"
    return None


def detect_install_kind(
    repo_dir: Path | None = None,
    *,
    executable: str | None = None,
) -> str:
    if repo_dir is not None and (repo_dir.resolve() / ".git").exists():
        return "git"

    exe_str = _normalize_path_str(executable if executable is not None else sys.executable)
    exe_kind = _detect_env_install_kind(exe_str)
    if exe_kind is not None:
        return exe_kind

    if repo_dir is None:
        pkg_str = _normalize_path_str(Path(__file__).resolve())
        pkg_kind = _detect_env_install_kind(pkg_str)
        if pkg_kind is not None:
            return pkg_kind
        if (REPO_ROOT / ".git").exists() and (REPO_ROOT / "pyproject.toml").is_file():
            return "git"

    return "pip"


def format_upgrade_command(
    install_kind: str | None = None,
    *,
    repo_dir: Path | None = None,
    executable: str | None = None,
) -> str:
    kind = install_kind or detect_install_kind(repo_dir, executable=executable)
    if kind == "uvx":
        return f"uvx --refresh {PACKAGE_NAME}@latest"
    if kind == "uv_tool":
        return f"uv tool upgrade {PACKAGE_NAME}"
    if kind == "pipx":
        return f"pipx upgrade {PACKAGE_NAME}"
    if kind == "git":
        return f"{PACKAGE_NAME} update"
    return f"pip install -U {PACKAGE_NAME}"


def _parse_remote_version_payload(text: str) -> str | None:
    stripped = text.strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except ValueError:
            data = None
        if isinstance(data, dict):
            info = data.get("info")
            if isinstance(info, dict):
                pypi_ver = str(info.get("version") or "").strip()
                if pypi_ver:
                    return pypi_ver
            direct = str(
                data.get("latest_version") or data.get("version") or ""
            ).strip()
            if direct:
                return direct
    try:
        parsed_toml = tomllib.loads(stripped)
    except ValueError:
        return None
    project = parsed_toml.get("project") if isinstance(parsed_toml, dict) else None
    if not isinstance(project, dict):
        return None
    toml_ver = str(project.get("version") or "").strip()
    return toml_ver or None


def _fetch_url_text(url: str, timeout: float = UPDATE_HTTP_TIMEOUT_SECONDS) -> str | None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return None
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"{PACKAGE_NAME}/{get_current_version()}",
            "Accept": "application/json, text/plain;q=0.9",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if isinstance(status, int) and status >= 400:
                return None
            raw = response.read(524288)
            return raw.decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


def _safe_float(value: object) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return 0.0
    return 0.0


def _sanitize_cache_payload(data: dict[str, Any]) -> dict[str, Any]:
    return {key: data[key] for key in _CACHE_ALLOWED_KEYS if key in data}


def _read_update_cache_file(cache_path: Path) -> dict[str, Any]:
    try:
        if cache_path.is_symlink() or not cache_path.is_file():
            return {}
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        return _sanitize_cache_payload(raw) if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_update_cache_file(cache_path: Path, data: dict[str, Any]) -> None:
    sanitized = _sanitize_cache_payload(data)
    tmp_path: Path | None = None
    try:
        if cache_path.is_symlink():
            return
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(cache_path.parent, 0o700)
            except OSError:
                pass
        with tempfile.NamedTemporaryFile(
            mode="w",
            dir=cache_path.parent,
            delete=False,
            encoding="utf-8",
            prefix=".update-check.",
            suffix=".tmp",
        ) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(sanitized, tmp, indent=2, sort_keys=True, ensure_ascii=False)
            tmp.write("\n")
        if os.name != "nt":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        tmp_path.replace(cache_path)
    except OSError:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _build_update_status_from_cache(
    cache_data: dict[str, Any],
    *,
    repo_dir: Path | None,
    executable: str | None,
    install_kind: str | None,
    current_version: str | None,
    now_ts: float,
) -> UpdateStatus:
    current = current_version or get_current_version()
    kind = install_kind or detect_install_kind(repo_dir, executable=executable)
    upgrade_cmd = format_upgrade_command(kind, repo_dir=repo_dir, executable=executable)
    latest_ver = str(cache_data.get("latest_version") or "").strip() or None
    checked_at = str(cache_data.get("checked_at") or "").strip() or None

    update_available = bool(
        latest_ver and parse_version_tuple(latest_ver) > parse_version_tuple(current)
    )

    last_notified_ver = str(cache_data.get("last_notified_version") or "").strip()
    last_notified_ts = _safe_float(cache_data.get("last_notified_ts"))
    if update_available and latest_ver:
        should_notify = (
            last_notified_ver != latest_ver
            or (now_ts - last_notified_ts) >= UPDATE_NOTIFY_SNOOZE_SECONDS
        )
    else:
        should_notify = False

    return UpdateStatus(
        current_version=current,
        checked_at=checked_at,
        latest_version=latest_ver,
        update_available=update_available,
        should_notify=should_notify,
        install_kind=kind,
        upgrade_command=upgrade_cmd,
    )


def get_update_status(
    *,
    repo_dir: Path | None = None,
    home: Path | None = None,
    executable: str | None = None,
    install_kind: str | None = None,
    current_version: str | None = None,
    cached_only: bool = False,
    force_refresh: bool = False,
    allow_in_tests: bool = False,
    fetch_fn: Callable[[str, float], str | None] | None = None,
    now_fn: Callable[[], float] = time.time,
) -> UpdateStatus:
    """Return cached or freshly checked release status without leaking secrets."""
    now_ts = now_fn()
    cache_path = get_update_check_cache_path(home)
    cached = _read_update_cache_file(cache_path)

    checked_ts = _safe_float(cached.get("checked_ts"))
    failed_ts = _safe_float(cached.get("failed_ts"))
    cache_fresh = checked_ts > 0 and (now_ts - checked_ts) < UPDATE_CHECK_TTL_SECONDS
    in_backoff = failed_ts > 0 and (now_ts - failed_ts) < UPDATE_FAILURE_BACKOFF_SECONDS

    if not force_refresh and (
        cached_only
        or is_update_check_disabled(allow_in_tests=allow_in_tests)
        or cache_fresh
        or in_backoff
    ):
        return _build_update_status_from_cache(
            cached,
            repo_dir=repo_dir,
            executable=executable,
            install_kind=install_kind,
            current_version=current_version,
            now_ts=now_ts,
        )

    fetcher = fetch_fn or _fetch_url_text
    fetched_version: str | None = None
    for url in _candidate_version_urls():
        try:
            body = fetcher(url, UPDATE_HTTP_TIMEOUT_SECONDS)
        except Exception:  # noqa: BLE001 - network/callback errors degrade silently to cache
            body = None
        if not body:
            continue
        parsed = _parse_remote_version_payload(body)
        if parsed is not None:
            fetched_version = parsed
            break

    if fetched_version is not None:
        iso_now = datetime.fromtimestamp(now_ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        updated_cache = {
            **cached,
            "checked_ts": now_ts,
            "checked_at": iso_now,
            "failed_ts": 0.0,
            "latest_version": fetched_version,
        }
        _write_update_cache_file(cache_path, updated_cache)
        return _build_update_status_from_cache(
            updated_cache,
            repo_dir=repo_dir,
            executable=executable,
            install_kind=install_kind,
            current_version=current_version,
            now_ts=now_ts,
        )

    _write_update_cache_file(cache_path, {**cached, "failed_ts": now_ts})
    return _build_update_status_from_cache(
        cached,
        repo_dir=repo_dir,
        executable=executable,
        install_kind=install_kind,
        current_version=current_version,
        now_ts=now_ts,
    )


def mark_update_notified(
    latest_version: str,
    *,
    home: Path | None = None,
    now_fn: Callable[[], float] = time.time,
) -> None:
    cache_path = get_update_check_cache_path(home)
    cached = _read_update_cache_file(cache_path)
    cached["last_notified_version"] = latest_version
    cached["last_notified_ts"] = now_fn()
    _write_update_cache_file(cache_path, cached)


def clear_update_check_cache(*, home: Path | None = None) -> None:
    cache_path = get_update_check_cache_path(home)
    try:
        cache_path.unlink(missing_ok=True)
    except OSError:
        return


def _antigravity_uses_installed_bin(plugin_dir: Path) -> bool:
    mcp_file = plugin_dir / "mcp_config.json"
    if not mcp_file.is_file():
        return False
    try:
        data = json.loads(mcp_file.read_text(encoding="utf-8"))
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        entry = servers.get(PACKAGE_NAME) if isinstance(servers, dict) else None
        return isinstance(entry, dict) and entry.get("command") == "agent-autofill-server"
    except (OSError, ValueError):
        return False


def _has_installed_skills(skills_root: Path) -> bool:
    return any((skills_root / name).is_dir() for name in SKILL_NAMES)


def _resync_installed_integrations(home: Path) -> dict[str, Any]:
    resolved_home = home.expanduser().resolve()
    targets: list[str] = []
    written: list[str] = []

    antigravity_dir = resolved_home / ".gemini" / "config" / "plugins" / PACKAGE_NAME
    if antigravity_dir.is_dir():
        use_bin = _antigravity_uses_installed_bin(antigravity_dir)
        written.extend(
            install_antigravity_plugin(resolved_home, dry_run=False, use_installed_bin=use_bin)
        )
        targets.append("antigravity")

    dsh_patch = resolved_home / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml"
    if dsh_patch.is_file():
        try:
            dsh_text = dsh_patch.read_text(encoding="utf-8")
        except OSError:
            dsh_text = ""
        if "mcp-agent-autofill" in dsh_text or PACKAGE_NAME in dsh_text:
            use_bin = 'command: "agent-autofill-server"' in dsh_text
            written.append(
                install_dsh_config(resolved_home, dry_run=False, use_installed_bin=use_bin)
            )
            targets.append("dsh")

    for target_name, rel_parts in (
        ("shared_skills", (".agents", "skills")),
        ("claude_skills", (".claude", "skills")),
        ("codex_skills", (".codex", "skills")),
        ("cursor_skills", (".cursor", "skills")),
    ):
        skills_root = resolved_home.joinpath(*rel_parts)
        if _has_installed_skills(skills_root):
            written.extend(install_skills(skills_root, dry_run=False))
            targets.append(target_name)

    return {
        "step": "resync_setup",
        "ok": True,
        "skipped": not targets,
        "targets": targets,
        "files_updated": len(written),
    }


def _run_step(
    step_name: str,
    cmd: list[str],
    *,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]],
    timeout: int = 300,
) -> dict[str, Any]:
    try:
        proc = run_cmd(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "step": step_name,
            "ok": False,
            "command": cmd,
            "stdout": "",
            "stderr": str(exc)[-400:],
        }
    return {
        "step": step_name,
        "ok": proc.returncode == 0,
        "command": cmd,
        "stdout": (proc.stdout or "").strip()[-400:],
        "stderr": (proc.stderr or "").strip()[-400:],
    }


def run_update(
    *,
    check_only: bool = False,
    resync_setup: bool = True,
    repo_dir: Path | None = None,
    home: Path | None = None,
    executable: str | None = None,
    install_kind: str | None = None,
    fetch_fn: Callable[[str, float], str | None] | None = None,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> dict[str, Any]:
    """Check for updates or upgrade Agent Autofill and resync installed integrations."""
    kind = install_kind or detect_install_kind(repo_dir, executable=executable)
    upgrade_cmd = format_upgrade_command(kind, repo_dir=repo_dir, executable=executable)

    if check_only:
        status = get_update_status(
            repo_dir=repo_dir,
            home=home,
            executable=executable,
            install_kind=kind,
            force_refresh=True,
            fetch_fn=fetch_fn,
        )
        return {
            "ok": True,
            "check_only": True,
            "install_kind": status.install_kind,
            "current_version": status.current_version,
            "latest_version": status.latest_version,
            "update_available": status.update_available,
            "upgrade_command": status.upgrade_command,
            "mcp_reload_hint": MCP_RELOAD_HINT,
            "chrome_extension_hint": CHROME_EXTENSION_HINT,
            "update": status.to_dict(),
            "steps": [],
        }

    if kind == "uvx":
        clear_update_check_cache(home=home)
        return {
            "ok": True,
            "check_only": False,
            "action_required": True,
            "install_kind": "uvx",
            "current_version": get_current_version(),
            "upgrade_command": upgrade_cmd,
            "message": (
                "Ephemeral uvx install detected; run "
                f"`{upgrade_cmd}` to refresh to the latest release."
            ),
            "mcp_reload_hint": MCP_RELOAD_HINT,
            "chrome_extension_hint": CHROME_EXTENSION_HINT,
            "steps": [
                {
                    "step": "uvx_refresh",
                    "ok": True,
                    "skipped": True,
                    "command": upgrade_cmd,
                }
            ],
        }

    steps: list[dict[str, Any]] = []
    if kind == "git":
        root = (repo_dir or REPO_ROOT).resolve()
        git_exe = which_fn("git")
        if not git_exe:
            return {
                "ok": False,
                "check_only": False,
                "install_kind": "git",
                "current_version": get_current_version(),
                "upgrade_command": upgrade_cmd,
                "error": "git executable not found on PATH.",
                "mcp_reload_hint": MCP_RELOAD_HINT,
                "chrome_extension_hint": CHROME_EXTENSION_HINT,
                "steps": steps,
            }
        pull_step = _run_step(
            "git_pull",
            [git_exe, "-C", str(root), "pull", "--ff-only"],
            run_cmd=run_cmd,
            timeout=120,
        )
        steps.append(pull_step)
        if not pull_step["ok"]:
            return {
                "ok": False,
                "check_only": False,
                "install_kind": "git",
                "current_version": get_current_version(),
                "upgrade_command": upgrade_cmd,
                "error": "git pull --ff-only failed; commit or stash local changes and retry.",
                "mcp_reload_hint": MCP_RELOAD_HINT,
                "chrome_extension_hint": CHROME_EXTENSION_HINT,
                "steps": steps,
            }

        uv_exe = which_fn("uv")
        if uv_exe and (root / "uv.lock").is_file():
            sync_step = _run_step(
                "uv_sync",
                [uv_exe, "--directory", str(root), "sync"],
                run_cmd=run_cmd,
                timeout=300,
            )
        else:
            py_exe = executable or sys.executable
            sync_step = _run_step(
                "pip_sync",
                [py_exe, "-m", "pip", "install", "-e", str(root)],
                run_cmd=run_cmd,
                timeout=300,
            )
        steps.append(sync_step)
        if not sync_step["ok"]:
            return {
                "ok": False,
                "check_only": False,
                "install_kind": "git",
                "current_version": get_current_version(),
                "upgrade_command": upgrade_cmd,
                "error": f"{sync_step['step']} failed.",
                "mcp_reload_hint": MCP_RELOAD_HINT,
                "chrome_extension_hint": CHROME_EXTENSION_HINT,
                "steps": steps,
            }
    elif kind == "uv_tool":
        uv_exe = which_fn("uv") or "uv"
        upgrade_step = _run_step(
            "uv_tool_upgrade",
            [uv_exe, "tool", "upgrade", PACKAGE_NAME],
            run_cmd=run_cmd,
            timeout=300,
        )
        steps.append(upgrade_step)
        if not upgrade_step["ok"]:
            return {
                "ok": False,
                "check_only": False,
                "install_kind": "uv_tool",
                "current_version": get_current_version(),
                "upgrade_command": upgrade_cmd,
                "error": f"uv tool upgrade {PACKAGE_NAME} failed.",
                "mcp_reload_hint": MCP_RELOAD_HINT,
                "chrome_extension_hint": CHROME_EXTENSION_HINT,
                "steps": steps,
            }
    elif kind == "pipx":
        pipx_exe = which_fn("pipx") or "pipx"
        upgrade_step = _run_step(
            "pipx_upgrade",
            [pipx_exe, "upgrade", PACKAGE_NAME],
            run_cmd=run_cmd,
            timeout=300,
        )
        steps.append(upgrade_step)
        if not upgrade_step["ok"]:
            return {
                "ok": False,
                "check_only": False,
                "install_kind": "pipx",
                "current_version": get_current_version(),
                "upgrade_command": upgrade_cmd,
                "error": f"pipx upgrade {PACKAGE_NAME} failed.",
                "mcp_reload_hint": MCP_RELOAD_HINT,
                "chrome_extension_hint": CHROME_EXTENSION_HINT,
                "steps": steps,
            }
    else:
        py_exe = executable or sys.executable
        upgrade_step = _run_step(
            "pip_upgrade",
            [py_exe, "-m", "pip", "install", "-U", PACKAGE_NAME],
            run_cmd=run_cmd,
            timeout=300,
        )
        steps.append(upgrade_step)
        if not upgrade_step["ok"]:
            return {
                "ok": False,
                "check_only": False,
                "install_kind": kind,
                "current_version": get_current_version(),
                "upgrade_command": upgrade_cmd,
                "error": f"pip install -U {PACKAGE_NAME} failed.",
                "mcp_reload_hint": MCP_RELOAD_HINT,
                "chrome_extension_hint": CHROME_EXTENSION_HINT,
                "steps": steps,
            }

    if resync_setup:
        steps.append(_resync_installed_integrations(home or Path.home()))

    clear_update_check_cache(home=home)
    return {
        "ok": True,
        "check_only": False,
        "install_kind": kind,
        "current_version": get_current_version(),
        "upgrade_command": upgrade_cmd,
        "resync_setup": resync_setup,
        "mcp_reload_hint": MCP_RELOAD_HINT,
        "chrome_extension_hint": CHROME_EXTENSION_HINT,
        "steps": steps,
    }
