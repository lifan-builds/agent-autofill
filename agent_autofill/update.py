# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Release checks and upgrades requested by the owner."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tomllib
import urllib.request
from http.client import HTTPException
from pathlib import Path
from subprocess import DEVNULL, SubprocessError, run
from typing import Any

from . import __version__, signing
from .plugin_setup import (
    SKILL_NAMES,
    install_antigravity_plugin,
    install_dsh_config,
    install_skills,
)

PACKAGE_NAME = "agent-autofill"
REPO_ROOT = Path(__file__).resolve().parent.parent
PYPI_JSON_URL = "https://pypi.org/pypi/agent-autofill/json"
GITHUB_PYPROJECT_URL = (
    "https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/pyproject.toml"
)
MCP_RELOAD_HINT = "Restart the Agent Autofill MCP server in your AI client."
CHROME_EXTENSION_HINT = "If you loaded the extension unpacked, reload it on chrome://extensions."


def detect_install_kind() -> str:
    if (REPO_ROOT / ".git").exists():
        return "git"
    for location in (sys.executable, REPO_ROOT):
        path = str(location).replace("\\", "/").lower()
        if "/uv/tools/" in path:
            return "uv_tool"
        if "/uv/cache/" in path or "/uv/ephemeral/" in path or "/uv/archive-v" in path:
            return "uvx"
        if "/pipx/venvs/" in path:
            return "pipx"
        if "/opt/homebrew/" in path or "/usr/local/cellar/" in path or "linuxbrew" in path:
            return "homebrew"
    return "pip"


def get_update_status() -> dict[str, str]:
    """Show how to check or upgrade without contacting a release server."""
    kind = detect_install_kind()
    return {
        "current_version": __version__,
        "install_kind": kind,
        "check_command": "agent-autofill update --check",
        "upgrade_command": "brew upgrade agent-autofill"
        if kind == "homebrew"
        else "agent-autofill update",
    }


def _latest_version() -> str | None:
    override = os.environ.get("AGENT_AUTOFILL_VERSION_CHECK_URL")
    urls = [override] if override else [PYPI_JSON_URL, GITHUB_PYPROJECT_URL]
    for url in urls:
        if not url.startswith(("https://", "http://")):
            continue
        try:
            with urllib.request.urlopen(url, timeout=1.5) as response:
                text = response.read(524288).decode("utf-8").strip()
            if text.startswith("{"):
                data = json.loads(text)
                version = data.get("info", data).get("version") or data.get("latest_version")
            else:
                version = tomllib.loads(text)["project"]["version"]
            if isinstance(version, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
                return version
        except (OSError, HTTPException, ValueError, AttributeError, TypeError, KeyError):
            continue
    return None


def _upgrade_steps(kind: str) -> list[tuple[str, list[str]]]:
    if kind == "git":
        root = str(REPO_ROOT)
        steps = [("git_pull", ["git", "-C", root, "pull", "--ff-only"])]
        if (REPO_ROOT / "uv.lock").is_file() and shutil.which("uv"):
            steps.append(("uv_sync", ["uv", "--directory", root, "sync"]))
        else:
            steps.append(("pip_sync", [sys.executable, "-m", "pip", "install", "-e", root]))
        if (sys.platform == "darwin" and signing.configured()
                and signing.install_path().is_file() and not signing.install_path().is_symlink()):
            steps.append(("native_install", [str(REPO_ROOT / "scripts/build-rust.sh"), "--install"]))
        return steps
    if kind == "uvx":
        return [
            (
                "uvx_refresh",
                [
                    "uvx",
                    "--refresh-package",
                    PACKAGE_NAME,
                    "--from",
                    PACKAGE_NAME,
                    PACKAGE_NAME,
                    "--version",
                ],
            )
        ]
    if kind == "uv_tool":
        return [("uv_tool_upgrade", ["uv", "tool", "upgrade", PACKAGE_NAME])]
    if kind == "pipx":
        return [("pipx_upgrade", ["pipx", "upgrade", PACKAGE_NAME])]
    return [("pip_upgrade", [sys.executable, "-m", "pip", "install", "-U", PACKAGE_NAME])]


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
        if any((skills_root / name).is_dir() for name in SKILL_NAMES):
            written.extend(install_skills(skills_root, dry_run=False))
            targets.append(target_name)

    return {
        "step": "resync_setup",
        "ok": True,
        "skipped": not targets,
        "targets": targets,
        "files_updated": len(written),
    }


def run_update(*, check_only: bool = False, resync_setup: bool = True) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        **get_update_status(),
        "ok": True,
        "check_only": check_only,
        "steps": steps,
        "mcp_reload_hint": MCP_RELOAD_HINT,
        "chrome_extension_hint": CHROME_EXTENSION_HINT,
    }
    if check_only:
        latest = _latest_version()
        if latest is None:
            return {
                **result,
                "ok": False,
                "error": "Could not fetch release metadata.",
                "latest_version": None,
                "update_available": False,
            }
        available = __version__ != "uninstalled" and (
            tuple(map(int, latest.split("."))) > tuple(map(int, __version__.split(".")))
        )
        return {**result, "latest_version": latest, "update_available": available}

    kind = result["install_kind"]
    if kind == "homebrew":
        return {**result, "action_required": True}

    for name, command in _upgrade_steps(kind):
        step = {"step": name, "command": command, "ok": False}
        steps.append(step)
        try:
            run(command, check=True, stdout=DEVNULL, stderr=DEVNULL, timeout=300)
        except (OSError, SubprocessError):
            message = (
                "git pull --ff-only failed. Check the working tree and upstream branch."
                if name == "git_pull"
                else f"Could not run {name.replace('_', ' ')}."
            )
            return {**result, "ok": False, "error": message}
        step["ok"] = True

    if resync_setup:
        try:
            steps.append(_resync_installed_integrations(Path.home()))
        except OSError:
            return {
                **result,
                "ok": False,
                "error": "Upgraded, but could not refresh installed integrations.",
            }
    return result
