# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Non-blocking cached release checks, background auto-update, and self-update helpers."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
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
AUTO_UPDATE_RETRY_COOLDOWN_SECONDS: float = 21600.0
AUTO_UPDATE_LOCK_STALE_SECONDS: float = 900.0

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
        "auto_update_attempted_version",
        "auto_update_attempted_ts",
        "auto_updated_to",
        "auto_update_error",
        "synced_setup_version",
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
    auto_update_enabled: bool = False
    auto_updated_to: str | None = None
    synced_setup_version: str | None = None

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
            "auto_update_enabled": self.auto_update_enabled,
            "auto_updated_to": self.auto_updated_to,
            "synced_setup_version": self.synced_setup_version,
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


def get_auto_update_lock_path(home: Path | None = None) -> Path:
    return get_update_check_cache_path(home).with_name("auto-update.lock")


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


def is_auto_update_disabled(*, allow_in_tests: bool = False) -> bool:
    if (
        is_update_check_disabled(allow_in_tests=allow_in_tests)
        or _env_enabled("AGENT_AUTOFILL_NO_AUTO_UPDATE")
        or _env_enabled("DISABLE_AUTOUPDATER")
    ):
        return True
    return False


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
    if (
        "/opt/homebrew/" in path_str
        or "/usr/local/cellar/" in path_str
        or "linuxbrew" in path_str
    ):
        return "homebrew"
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
    if exe_kind in {"uvx", "uv_tool", "pipx"}:
        return exe_kind

    if repo_dir is None:
        pkg_str = _normalize_path_str(Path(__file__).resolve())
        pkg_kind = _detect_env_install_kind(pkg_str)
        if pkg_kind is not None:
            return pkg_kind
        if (REPO_ROOT / ".git").exists() and (REPO_ROOT / "pyproject.toml").is_file():
            return "git"

    if exe_kind is not None:
        return exe_kind

    return "pip"


def _pip_prefix_for_executable(executable: str | None = None) -> Path:
    if executable is None:
        return Path(sys.prefix)
    exe_path = Path(executable)
    parent = exe_path.parent
    if parent.name.lower() in {"bin", "scripts"}:
        return parent.parent
    return parent


def _is_writable_dir(path: Path) -> bool:
    try:
        return path.is_dir() and os.access(path, os.W_OK)
    except OSError:
        return False


def is_pip_prefix_writable(executable: str | None = None) -> bool:
    prefix = _pip_prefix_for_executable(executable)
    if not _is_writable_dir(prefix):
        return False
    if executable is None:
        pkg_parent = Path(__file__).resolve().parent.parent
        if pkg_parent.exists() and not _is_writable_dir(pkg_parent):
            return False
    return True


def is_auto_updatable_install_kind(
    install_kind: str,
    *,
    executable: str | None = None,
) -> bool:
    if install_kind in {"uvx", "uv_tool", "pipx"}:
        return True
    if install_kind == "pip":
        return is_pip_prefix_writable(executable=executable)
    return False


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
    if kind == "homebrew":
        return f"brew upgrade {PACKAGE_NAME}"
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


def _sanitize_error_message(message: str, max_len: int = 200) -> str:
    collapsed = " ".join(str(message).split()).strip()
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


def _sanitize_cache_payload(data: dict[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key in _CACHE_ALLOWED_KEYS:
        if key not in data:
            continue
        value = data[key]
        if key == "auto_update_error" and isinstance(value, str):
            sanitized[key] = _sanitize_error_message(value)
        else:
            sanitized[key] = value
    return sanitized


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
    allow_in_tests: bool = False,
) -> UpdateStatus:
    current = current_version or get_current_version()
    kind = install_kind or detect_install_kind(repo_dir, executable=executable)
    upgrade_cmd = format_upgrade_command(kind, repo_dir=repo_dir, executable=executable)
    latest_ver = str(cache_data.get("latest_version") or "").strip() or None
    checked_at = str(cache_data.get("checked_at") or "").strip() or None
    auto_updated_to = str(cache_data.get("auto_updated_to") or "").strip() or None
    synced_setup_version = str(cache_data.get("synced_setup_version") or "").strip() or None
    auto_update_enabled = (
        not is_auto_update_disabled(allow_in_tests=allow_in_tests)
        and is_auto_updatable_install_kind(kind, executable=executable)
    )

    update_available = bool(
        latest_ver and parse_version_tuple(latest_ver) > parse_version_tuple(current)
    )
    auto_updated_newer = bool(
        auto_updated_to and parse_version_tuple(auto_updated_to) > parse_version_tuple(current)
    )

    last_notified_ver = str(cache_data.get("last_notified_version") or "").strip()
    last_notified_ts = _safe_float(cache_data.get("last_notified_ts"))
    notify_target = (
        auto_updated_to
        if auto_updated_newer
        else (latest_ver if update_available else None)
    )
    if notify_target:
        should_notify = (
            last_notified_ver != notify_target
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
        auto_update_enabled=auto_update_enabled,
        auto_updated_to=auto_updated_to,
        synced_setup_version=synced_setup_version,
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
            allow_in_tests=allow_in_tests,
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
            allow_in_tests=allow_in_tests,
        )

    _write_update_cache_file(cache_path, {**cached, "failed_ts": now_ts})
    return _build_update_status_from_cache(
        cached,
        repo_dir=repo_dir,
        executable=executable,
        install_kind=install_kind,
        current_version=current_version,
        now_ts=now_ts,
        allow_in_tests=allow_in_tests,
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


def _background_child_env() -> dict[str, str]:
    env = dict(os.environ)
    env["AGENT_AUTOFILL_NO_AUTO_UPDATE"] = "1"
    env["AGENT_AUTOFILL_NO_UPDATE_CHECK"] = "1"
    env["DISABLE_AUTOUPDATER"] = "1"
    return env


def _detached_popen_kwargs(*, platform_name: str | None = None) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    target_os = os.name if platform_name is None else platform_name
    if target_os == "nt":
        create_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        detached = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
        kwargs["creationflags"] = create_group | detached
    else:
        kwargs["start_new_session"] = True
    return kwargs


def _lock_file_timestamp(lock_path: Path) -> float:
    try:
        raw = lock_path.read_text(encoding="utf-8").strip()
        if raw.startswith("{"):
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                ts = _safe_float(parsed.get("ts"))
                if ts > 0:
                    return ts
    except (OSError, ValueError):
        pass
    try:
        return lock_path.stat().st_mtime
    except OSError:
        return 0.0


def _is_auto_update_lock_active(lock_path: Path, now_ts: float) -> bool:
    try:
        if lock_path.is_symlink() or not lock_path.exists():
            return False
    except OSError:
        return False
    lock_ts = _lock_file_timestamp(lock_path)
    if lock_ts <= 0:
        return False
    return (now_ts - lock_ts) < AUTO_UPDATE_LOCK_STALE_SECONDS


def _acquire_auto_update_lock(lock_path: Path, now_ts: float) -> bool:
    try:
        if lock_path.is_symlink():
            return False
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(lock_path.parent, 0o700)
            except OSError:
                pass
    except OSError:
        return False

    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    payload = (json.dumps({"pid": os.getpid(), "ts": now_ts}) + "\n").encode("utf-8")

    for attempt in range(2):
        try:
            fd = os.open(str(lock_path), flags, 0o600)
        except FileExistsError:
            if attempt == 0 and not _is_auto_update_lock_active(lock_path, now_ts):
                try:
                    lock_path.unlink(missing_ok=True)
                except OSError:
                    return False
                continue
            return False
        except OSError:
            return False
        try:
            os.write(fd, payload)
        except OSError:
            pass
        finally:
            os.close(fd)
        return True
    return False


def _release_auto_update_lock(lock_path: Path) -> None:
    try:
        lock_path.unlink(missing_ok=True)
    except OSError:
        return


def _build_background_upgrade_command(
    install_kind: str,
    *,
    executable: str | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> tuple[list[str] | None, str | None]:
    if install_kind == "uvx":
        uvx_exe = which_fn("uvx")
        if not uvx_exe:
            return None, "uvx executable not found on PATH."
        return [
            uvx_exe,
            "--refresh-package",
            PACKAGE_NAME,
            "--from",
            PACKAGE_NAME,
            PACKAGE_NAME,
            "--version",
        ], None
    if install_kind == "uv_tool":
        uv_exe = which_fn("uv")
        if not uv_exe:
            return None, "uv executable not found on PATH."
        return [uv_exe, "tool", "upgrade", PACKAGE_NAME], None
    if install_kind == "pipx":
        pipx_exe = which_fn("pipx")
        if not pipx_exe:
            return None, "pipx executable not found on PATH."
        return [pipx_exe, "upgrade", PACKAGE_NAME], None
    if install_kind == "pip":
        py_exe = executable or sys.executable
        return [py_exe, "-m", "pip", "install", "--upgrade", "--quiet", PACKAGE_NAME], None
    return None, f"auto-update is not supported for install kind {install_kind!r}."


def maybe_trigger_auto_update(
    *,
    status: UpdateStatus | None = None,
    repo_dir: Path | None = None,
    home: Path | None = None,
    executable: str | None = None,
    install_kind: str | None = None,
    current_version: str | None = None,
    allow_in_tests: bool = False,
    popen_fn: Callable[..., Any] = subprocess.Popen,
    now_fn: Callable[[], float] = time.time,
    platform_name: str | None = None,
) -> bool:
    """Spawn a detached background updater when an eligible newer release is cached."""
    if is_auto_update_disabled(allow_in_tests=allow_in_tests):
        return False

    now_ts = now_fn()
    upd = status or get_update_status(
        repo_dir=repo_dir,
        home=home,
        executable=executable,
        install_kind=install_kind,
        current_version=current_version,
        cached_only=True,
        allow_in_tests=allow_in_tests,
        now_fn=lambda: now_ts,
    )
    if not (upd.update_available and upd.latest_version):
        return False
    if not is_auto_updatable_install_kind(upd.install_kind, executable=executable):
        return False

    cache_path = get_update_check_cache_path(home)
    cached = _read_update_cache_file(cache_path)

    already_updated = str(cached.get("auto_updated_to") or "").strip()
    if already_updated and parse_version_tuple(already_updated) >= parse_version_tuple(
        upd.latest_version
    ):
        return False

    attempted_ver = str(cached.get("auto_update_attempted_version") or "").strip()
    attempted_ts = _safe_float(cached.get("auto_update_attempted_ts"))
    if (
        attempted_ver == upd.latest_version
        and attempted_ts > 0
        and (now_ts - attempted_ts) < AUTO_UPDATE_RETRY_COOLDOWN_SECONDS
    ):
        return False

    lock_path = get_auto_update_lock_path(home)
    if _is_auto_update_lock_active(lock_path, now_ts):
        return False

    cached["auto_update_attempted_version"] = upd.latest_version
    cached["auto_update_attempted_ts"] = now_ts
    _write_update_cache_file(cache_path, cached)

    py_exe = executable or sys.executable
    cmd = [py_exe, "-m", "agent_autofill.update", "--background-apply"]
    try:
        popen_fn(
            cmd,
            env=_background_child_env(),
            **_detached_popen_kwargs(platform_name=platform_name),
        )
    except OSError as exc:
        cached = _read_update_cache_file(cache_path)
        cached["auto_update_attempted_version"] = upd.latest_version
        cached["auto_update_attempted_ts"] = now_ts
        cached["auto_update_error"] = _sanitize_error_message(str(exc))
        _write_update_cache_file(cache_path, cached)
        return False
    return True


def run_background_auto_update(
    *,
    repo_dir: Path | None = None,
    home: Path | None = None,
    executable: str | None = None,
    install_kind: str | None = None,
    current_version: str | None = None,
    target_version: str | None = None,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    which_fn: Callable[[str], str | None] = shutil.which,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Apply a cached update in the background under an atomic lockfile."""
    kind = install_kind or detect_install_kind(repo_dir, executable=executable)
    if not is_auto_updatable_install_kind(kind, executable=executable):
        return {
            "ok": False,
            "skipped": True,
            "reason": "unsupported_install_kind",
            "install_kind": kind,
        }

    now_ts = now_fn()
    lock_path = get_auto_update_lock_path(home)
    if not _acquire_auto_update_lock(lock_path, now_ts):
        return {
            "ok": False,
            "skipped": True,
            "reason": "locked",
            "install_kind": kind,
        }

    try:
        cache_path = get_update_check_cache_path(home)
        cached = _read_update_cache_file(cache_path)
        current = current_version or get_current_version()
        latest = target_version or str(cached.get("latest_version") or "").strip() or None
        if not latest or parse_version_tuple(latest) <= parse_version_tuple(current):
            return {
                "ok": True,
                "skipped": True,
                "reason": "up_to_date",
                "install_kind": kind,
            }

        already_updated = str(cached.get("auto_updated_to") or "").strip()
        if already_updated and parse_version_tuple(already_updated) >= parse_version_tuple(latest):
            return {
                "ok": True,
                "skipped": True,
                "reason": "already_updated",
                "install_kind": kind,
                "auto_updated_to": already_updated,
            }

        cmd, cmd_error = _build_background_upgrade_command(
            kind, executable=executable, which_fn=which_fn
        )
        if cmd is None:
            err_msg = _sanitize_error_message(cmd_error or f"{kind} upgrade unavailable")
            cached = _read_update_cache_file(cache_path)
            cached["auto_update_attempted_version"] = latest
            cached["auto_update_attempted_ts"] = now_fn()
            cached["auto_update_error"] = err_msg
            _write_update_cache_file(cache_path, cached)
            return {
                "ok": False,
                "skipped": False,
                "install_kind": kind,
                "error": err_msg,
            }

        step = _run_step(
            f"auto_update_{kind}",
            cmd,
            run_cmd=run_cmd,
            timeout=300,
            env=_background_child_env(),
        )
        cached = _read_update_cache_file(cache_path)
        cached["auto_update_attempted_version"] = latest
        cached["auto_update_attempted_ts"] = now_fn()
        if step["ok"]:
            cached["auto_updated_to"] = latest
            cached.pop("auto_update_error", None)
            cached.pop("last_notified_version", None)
            cached.pop("last_notified_ts", None)
            _write_update_cache_file(cache_path, cached)
            return {
                "ok": True,
                "skipped": False,
                "install_kind": kind,
                "auto_updated_to": latest,
                "command": cmd,
                "step": step,
            }

        err_msg = _sanitize_error_message(
            step.get("stderr") or step.get("stdout") or f"{kind} upgrade failed"
        )
        cached["auto_update_error"] = err_msg
        _write_update_cache_file(cache_path, cached)
        return {
            "ok": False,
            "skipped": False,
            "install_kind": kind,
            "error": err_msg,
            "command": cmd,
            "step": step,
        }
    finally:
        _release_auto_update_lock(lock_path)


def _needs_update_check_refresh(home: Path | None, now_ts: float) -> bool:
    cached = _read_update_cache_file(get_update_check_cache_path(home))
    checked_ts = _safe_float(cached.get("checked_ts"))
    failed_ts = _safe_float(cached.get("failed_ts"))
    cache_fresh = checked_ts > 0 and (now_ts - checked_ts) < UPDATE_CHECK_TTL_SECONDS
    in_backoff = failed_ts > 0 and (now_ts - failed_ts) < UPDATE_FAILURE_BACKOFF_SECONDS
    return not (cache_fresh or in_backoff)


def start_background_update_check(
    *,
    repo_dir: Path | None = None,
    home: Path | None = None,
    executable: str | None = None,
    install_kind: str | None = None,
    allow_in_tests: bool = False,
) -> bool:
    """Trigger detached auto-update for cached updates and refresh stale cache asynchronously."""
    if is_update_check_disabled(allow_in_tests=allow_in_tests):
        return False

    now_ts = time.time()
    cached_status = get_update_status(
        repo_dir=repo_dir,
        home=home,
        executable=executable,
        install_kind=install_kind,
        cached_only=True,
        allow_in_tests=allow_in_tests,
        now_fn=lambda: now_ts,
    )
    if cached_status.update_available:
        maybe_trigger_auto_update(
            status=cached_status,
            repo_dir=repo_dir,
            home=home,
            executable=executable,
            install_kind=install_kind,
            allow_in_tests=allow_in_tests,
            now_fn=lambda: now_ts,
        )

    if not _needs_update_check_refresh(home, now_ts):
        return False

    def _worker() -> None:
        refreshed = get_update_status(
            repo_dir=repo_dir,
            home=home,
            executable=executable,
            install_kind=install_kind,
            allow_in_tests=allow_in_tests,
        )
        if refreshed.update_available:
            maybe_trigger_auto_update(
                status=refreshed,
                repo_dir=repo_dir,
                home=home,
                executable=executable,
                install_kind=install_kind,
                allow_in_tests=allow_in_tests,
            )

    threading.Thread(target=_worker, daemon=True).start()
    return True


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


def maybe_sync_installed_integrations_on_version_change(
    *,
    repo_dir: Path | None = None,
    home: Path | None = None,
    executable: str | None = None,
    install_kind: str | None = None,
    current_version: str | None = None,
    allow_in_tests: bool = False,
) -> dict[str, Any]:
    """Fast (<1ms steady-state) version-stamped resync of already-installed integrations."""
    if is_auto_update_disabled(allow_in_tests=allow_in_tests):
        return {"synced": False, "skipped": True, "reason": "disabled"}

    kind = install_kind or detect_install_kind(repo_dir, executable=executable)
    if kind == "git":
        return {"synced": False, "skipped": True, "reason": "git_checkout"}

    current = current_version or get_current_version()
    cache_path = get_update_check_cache_path(home)
    cached = _read_update_cache_file(cache_path)
    if str(cached.get("synced_setup_version") or "").strip() == current:
        return {
            "synced": False,
            "skipped": True,
            "reason": "already_synced",
            "synced_setup_version": current,
        }

    try:
        resync = _resync_installed_integrations(home or Path.home())
    except OSError:
        return {"synced": False, "skipped": True, "reason": "io_error"}

    cached = _read_update_cache_file(cache_path)
    cached["synced_setup_version"] = current
    _write_update_cache_file(cache_path, cached)
    return {
        "synced": not bool(resync.get("skipped")),
        "skipped": bool(resync.get("skipped")),
        "synced_setup_version": current,
        "targets": resync.get("targets", []),
        "files_updated": resync.get("files_updated", 0),
    }


def _run_step(
    step_name: str,
    cmd: list[str],
    *,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]],
    timeout: int = 300,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    run_kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "check": False,
        "timeout": timeout,
    }
    if env is not None:
        run_kwargs["env"] = env
    try:
        proc = run_cmd(cmd, **run_kwargs)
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

    if kind == "homebrew":
        clear_update_check_cache(home=home)
        return {
            "ok": True,
            "check_only": False,
            "action_required": True,
            "install_kind": "homebrew",
            "current_version": get_current_version(),
            "upgrade_command": upgrade_cmd,
            "message": (
                "Homebrew install detected; run "
                f"`{upgrade_cmd}` to upgrade to the latest release."
            ),
            "mcp_reload_hint": MCP_RELOAD_HINT,
            "chrome_extension_hint": CHROME_EXTENSION_HINT,
            "steps": [
                {
                    "step": "homebrew_upgrade",
                    "ok": True,
                    "skipped": True,
                    "command": upgrade_cmd,
                }
            ],
        }

    steps: list[dict[str, Any]] = []
    if kind == "uvx":
        uvx_exe = which_fn("uvx")
        if not uvx_exe:
            return {
                "ok": False,
                "check_only": False,
                "install_kind": "uvx",
                "current_version": get_current_version(),
                "upgrade_command": upgrade_cmd,
                "error": "uvx executable not found on PATH.",
                "mcp_reload_hint": MCP_RELOAD_HINT,
                "chrome_extension_hint": CHROME_EXTENSION_HINT,
                "steps": steps,
            }
        refresh_step = _run_step(
            "uvx_refresh",
            [
                uvx_exe,
                "--refresh-package",
                PACKAGE_NAME,
                "--from",
                PACKAGE_NAME,
                PACKAGE_NAME,
                "--version",
            ],
            run_cmd=run_cmd,
            timeout=300,
            env=_background_child_env(),
        )
        steps.append(refresh_step)
        if not refresh_step["ok"]:
            return {
                "ok": False,
                "check_only": False,
                "install_kind": "uvx",
                "current_version": get_current_version(),
                "upgrade_command": upgrade_cmd,
                "error": f"uvx --refresh-package {PACKAGE_NAME} failed.",
                "mcp_reload_hint": MCP_RELOAD_HINT,
                "chrome_extension_hint": CHROME_EXTENSION_HINT,
                "steps": steps,
            }
    elif kind == "git":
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


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent_autofill.update")
    parser.add_argument(
        "--background-apply",
        action="store_true",
        help="Apply a cached update in the background under an atomic lockfile.",
    )
    args = parser.parse_args(argv)
    if args.background_apply:
        result = run_background_auto_update()
        return 0 if result.get("ok") or result.get("skipped") else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
