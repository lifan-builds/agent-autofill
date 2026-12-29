# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Unified 10-state macOS permission protocol and non-interactive probes.

Every probe in this module is strictly value-free and non-interactive:
- Never opens Keychain with UI dialogs enabled.
- Never automates consent clicks or retries after Always Allow / -25293.
- Never sends ``snapshot`` to ``fmu-ax``, cold-starts ``fmu``, or reads ``chat.db``.
- Never requests Apple Mail, macOS Contacts, or default Full Disk Access.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .chrome import ChromeImportError, default_profile
from .local import default_database_path
from .messages_adapter import (
    _AX_SETTINGS_HINT,
    probe_messages_ax_status,
)
from .storage import (
    CredentialStoreError,
    KeyringProvider,
    macos_keychain_non_interactive,
)

_posix_getuid: Callable[[], int] | None
if sys.platform != "win32":
    _posix_getuid = os.getuid
else:  # pragma: no cover - Windows lacks os.getuid.
    _posix_getuid = None

PERMISSION_STATES: tuple[str, ...] = (
    "not_needed",
    "ready",
    "needs_action",
    "requested_pending",
    "denied",
    "restart_required",
    "host_mismatch",
    "unknown",
    "blocked_os_auth",
    "unsupported",
)

DIAGNOSTIC_KEYCHAIN_COMMAND = (
    "security show-keychain-info ~/Library/Keychains/login.keychain-db"
)
TOUCH_ID_NOTE = (
    "Unsigned CLI binaries do not support Touch ID vault unlock; optional step-up "
    "Touch ID with Data Protection Keychain belongs to a future signed native helper."
)
NO_FDA_MESSAGES_NOTE = (
    "Default Messages 2FA uses Messages.app in the background + faster-mac-use "
    "Accessibility (zero Full Disk Access). Direct chat.db reading stays under "
    "Advanced options only."
)
NO_APPLE_MAIL_NOTE = (
    "Mail supports Gmail read-only OAuth, IMAP, and Thunderbird. "
    "Apple Mail (Mail.app) is not used and never requested."
)
NO_CONTACTS_NOTE = (
    "macOS Contacts (CNContactStore) is not used and never requested. "
    "Profile fields come from manual entry or reviewed Chrome address import."
)

EXPLICITLY_EXCLUDED_PERMISSIONS: dict[str, dict[str, str]] = {
    "full_disk_access": {
        "state": "not_needed",
        "policy": "advanced_only",
        "note": NO_FDA_MESSAGES_NOTE,
    },
    "apple_mail": {
        "state": "unsupported",
        "policy": "excluded",
        "note": NO_APPLE_MAIL_NOTE,
    },
    "contacts": {
        "state": "unsupported",
        "policy": "excluded",
        "note": NO_CONTACTS_NOTE,
    },
    "touch_id_default_unlock": {
        "state": "unsupported",
        "policy": "phase_2_native_only",
        "note": TOUCH_ID_NOTE,
    },
}

_DSH_COMMAND_RE = re.compile(r'^\s*command:\s*["\']?([^"\'#\n]+?)["\']?\s*$')
_DSH_ARGS_RE = re.compile(r"^\s*args:\s*\[(.*)\]\s*$")


def _active_python_paths() -> tuple[str, str]:
    executable = sys.executable
    try:
        resolved = str(Path(executable).resolve())
    except OSError:
        resolved = executable
    return executable, resolved


def _blocked_os_auth_next_action(resolved_executable: str) -> str:
    return (
        "Automatic re-authorization is disabled to prevent prompt loops. "
        f"Do not repeat authorization. Verify the MCP client executable matches {resolved_executable}, "
        "check whether the binary was rebuilt, and run the read-only diagnostic "
        f"`{DIAGNOSTIC_KEYCHAIN_COMMAND}`."
    )


def classify_keychain_error(
    error: CredentialStoreError | None,
    *,
    always_allow_already_selected: bool = False,
    fresh_process_verified: bool | None = None,
    executable: str | None = None,
    resolved_executable: str | None = None,
    runtime: str = "python",
) -> dict[str, Any]:
    """Map a Keychain failure or verification outcome into the 10-state protocol."""

    default_exe, default_resolved = _active_python_paths()
    exe = executable or default_exe
    resolved = resolved_executable or default_resolved
    code = error.code if error is not None else "keychain_auth_failed"
    os_status = error.os_status if error is not None else None

    if (
        always_allow_already_selected
        or fresh_process_verified is False
        or os_status == -25293
        or code == "keychain_auth_failed"
    ):
        reason = (
            "A fresh process still could not read vault:v1 without prompting after Always Allow"
            if (always_allow_already_selected or fresh_process_verified is False)
            else "macOS Keychain authentication failed (OSStatus -25293) for this executable"
        )
        return {
            "state": "blocked_os_auth",
            "code": "keychain_auth_failed" if os_status == -25293 else code,
            "os_status": os_status,
            "allow_retry": False,
            "executable": exe,
            "resolved_executable": resolved,
            "runtime": runtime,
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": reason,
            "next_action": _blocked_os_auth_next_action(resolved),
        }

    if os_status == -128 or code == "keychain_request_cancelled":
        return {
            "state": "denied",
            "code": "keychain_request_cancelled",
            "os_status": -128,
            "allow_retry": True,
            "executable": exe,
            "resolved_executable": resolved,
            "runtime": runtime,
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": "The macOS Keychain request was cancelled (OSStatus -128); no data was modified",
            "next_action": "Retry when ready to respond to the macOS Keychain prompt.",
        }

    if os_status == -25308 or code == "keychain_interaction_unavailable":
        return {
            "state": "needs_action",
            "code": "keychain_interaction_unavailable",
            "os_status": -25308,
            "allow_retry": True,
            "executable": exe,
            "resolved_executable": resolved,
            "runtime": runtime,
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": "macOS Keychain requires one interactive approval for this executable (OSStatus -25308)",
            "next_action": (
                f"Approve vault:v1 once for {resolved} from an interactive macOS session "
                "and choose Always Allow, then verify in a fresh non-interactive check."
            ),
        }

    if os_status in {-25307, -25294} or code == "keychain_not_found":
        return {
            "state": "unknown",
            "code": "keychain_not_found",
            "os_status": os_status,
            "allow_retry": False,
            "executable": exe,
            "resolved_executable": resolved,
            "runtime": runtime,
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": (
                f"No default macOS login Keychain was found (OSStatus {os_status})"
                if os_status is not None
                else "No default macOS login Keychain was found"
            ),
            "next_action": (
                error.next_action
                if error is not None
                else "Run Agent Autofill with the logged-in user's HOME and login Keychain available."
            ),
        }

    return {
        "state": "unknown",
        "code": code,
        "os_status": os_status,
        "allow_retry": False,
        "executable": exe,
        "resolved_executable": resolved,
        "runtime": runtime,
        "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
        "touch_id_supported": False,
        "touch_id_note": TOUCH_ID_NOTE,
        "summary": (
            str(error)
            if error is not None
            else "The operating-system credential store could not be verified"
        ),
        "next_action": (
            error.next_action
            if error is not None
            else f"Run `{DIAGNOSTIC_KEYCHAIN_COMMAND}` to inspect the login Keychain state."
        ),
    }


def probe_rust_keychain_non_interactive(
    rust_binary: str | Path,
    *,
    always_allow_already_selected: bool = False,
) -> dict[str, Any]:
    """Run ``agent-autofill-rs check-keychain`` without prompting and map to 10-state."""

    binary_path = Path(rust_binary).expanduser()
    resolved = str(binary_path.resolve()) if binary_path.exists() else str(binary_path)
    if sys.platform != "darwin":
        return {
            "state": "unsupported",
            "code": "macos_required",
            "os_status": None,
            "allow_retry": False,
            "executable": str(binary_path),
            "resolved_executable": resolved,
            "runtime": "rust",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": "macOS Keychain checks require macOS",
            "next_action": "",
        }
    clean_env: dict[str, str] = {}
    if "HOME" in os.environ:
        clean_env["HOME"] = os.environ["HOME"]
    try:
        proc = subprocess.run(
            [str(binary_path), "check-keychain"],
            env=clean_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {
            "state": "unknown",
            "code": "helper_unavailable",
            "os_status": None,
            "allow_retry": False,
            "executable": str(binary_path),
            "resolved_executable": resolved,
            "runtime": "rust",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": f"Could not run non-interactive check-keychain with {resolved}",
            "next_action": f"Verify {resolved} exists and is executable, then recheck.",
        }
    if proc.returncode == 0:
        return {
            "state": "ready",
            "code": "ok",
            "os_status": 0,
            "allow_retry": False,
            "executable": str(binary_path),
            "resolved_executable": resolved,
            "runtime": "rust",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": "vault:v1 is readable without prompting in a fresh Rust process",
            "next_action": "",
        }
    combined = f"{proc.stdout}\n{proc.stderr}".lower()
    if "denied" in combined or "-25293" in combined or always_allow_already_selected:
        err = CredentialStoreError(OSError(-25293, "keychain access denied"))
        return classify_keychain_error(
            err,
            always_allow_already_selected=always_allow_already_selected,
            executable=str(binary_path),
            resolved_executable=resolved,
            runtime="rust",
        )
    if "cancelled" in combined or "-128" in combined:
        err = CredentialStoreError(OSError(-128, "keychain cancelled"))
        return classify_keychain_error(
            err,
            executable=str(binary_path),
            resolved_executable=resolved,
            runtime="rust",
        )
    if "interaction unavailable" in combined or "-25308" in combined:
        err = CredentialStoreError(OSError(-25308, "interaction unavailable"))
        return classify_keychain_error(
            err,
            always_allow_already_selected=always_allow_already_selected,
            executable=str(binary_path),
            resolved_executable=resolved,
            runtime="rust",
        )
    if "missing" in combined or "empty" in combined:
        return {
            "state": "needs_action",
            "code": "vault_item_missing",
            "os_status": None,
            "allow_retry": True,
            "executable": str(binary_path),
            "resolved_executable": resolved,
            "runtime": "rust",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": "No existing vault:v1 Keychain item was found yet",
            "next_action": "Initialize your local encrypted vault to create vault:v1 in macOS Login Keychain.",
        }
    return {
        "state": "unknown",
        "code": "credential_store_unavailable",
        "os_status": None,
        "allow_retry": False,
        "executable": str(binary_path),
        "resolved_executable": resolved,
        "runtime": "rust",
        "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
        "touch_id_supported": False,
        "touch_id_note": TOUCH_ID_NOTE,
        "summary": "Non-interactive Keychain check did not succeed",
        "next_action": f"Run `{DIAGNOSTIC_KEYCHAIN_COMMAND}` to inspect the login Keychain state.",
    }


def probe_keychain_non_interactive(
    *,
    service: str = "agent-autofill",
    backend: Any | None = None,
    rust_binary: str | Path | None = None,
    always_allow_already_selected: bool = False,
    fresh_process_verified: bool | None = None,
) -> dict[str, Any]:
    """Check OS Keychain readiness without triggering interactive macOS dialogs.

    Never returns secret material. When ``rust_binary`` is supplied, delegates
    to ``agent-autofill-rs check-keychain``; otherwise uses Python's
    ``macos_keychain_non_interactive()`` guard around a read-only vault lookup.
    """

    if rust_binary is not None:
        return probe_rust_keychain_non_interactive(
            rust_binary,
            always_allow_already_selected=always_allow_already_selected,
        )
    executable, resolved = _active_python_paths()
    if always_allow_already_selected or fresh_process_verified is False:
        return classify_keychain_error(
            None,
            always_allow_already_selected=always_allow_already_selected,
            fresh_process_verified=fresh_process_verified,
            executable=executable,
            resolved_executable=resolved,
            runtime="python",
        )
    provider = KeyringProvider(service=service, backend=backend)
    try:
        if backend is None:
            with macos_keychain_non_interactive():
                raw = provider._keyring().get_password(service, KeyringProvider._VAULT_ACCOUNT)
        else:
            raw = provider._keyring().get_password(service, KeyringProvider._VAULT_ACCOUNT)
    except CredentialStoreError as error:
        return classify_keychain_error(
            error,
            always_allow_already_selected=always_allow_already_selected,
            fresh_process_verified=fresh_process_verified,
            executable=executable,
            resolved_executable=resolved,
            runtime="python",
        )
    except Exception as exc:  # noqa: BLE001 - redact arbitrary keyring backend errors
        return classify_keychain_error(
            CredentialStoreError(exc),
            always_allow_already_selected=always_allow_already_selected,
            fresh_process_verified=fresh_process_verified,
            executable=executable,
            resolved_executable=resolved,
            runtime="python",
        )
    if raw is None:
        return {
            "state": "needs_action",
            "code": "vault_item_missing",
            "os_status": 0 if sys.platform == "darwin" else None,
            "item_present": False,
            "allow_retry": True,
            "executable": executable,
            "resolved_executable": resolved,
            "runtime": "python",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": "Login Keychain is accessible, and vault:v1 has not been created yet",
            "next_action": "Initialize your local encrypted vault when ready (or start with the safe sandbox demo).",
        }
    return {
        "state": "ready",
        "code": "ok",
        "os_status": 0 if sys.platform == "darwin" else None,
        "item_present": True,
        "allow_retry": False,
        "executable": executable,
        "resolved_executable": resolved,
        "runtime": "python",
        "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
        "touch_id_supported": False,
        "touch_id_note": TOUCH_ID_NOTE,
        "summary": "vault:v1 is readable without prompting in this process",
        "next_action": "",
    }


def _classify_mcp_command(
    command: str,
    args: list[str],
) -> tuple[str, str]:
    """Return ``(runtime, resolved_executable)`` for a configured MCP server entry."""

    cmd = command.strip()
    lowered_args = [str(item).lower() for item in args]
    basename = Path(cmd).name.lower() if cmd else ""

    if "agent-autofill-rs" in basename or any("agent-autofill-rs" in a for a in lowered_args):
        runtime = "rust"
    elif (
        "agent-autofill" in basename
        or basename.startswith("python")
        or basename in {"uv", "uvx", "pipx"}
        or any("agent-autofill-server" in a or "agent_autofill" in a for a in lowered_args)
    ):
        runtime = "python"
    else:
        runtime = "unknown"

    resolved = cmd
    if cmd:
        expanded = Path(cmd).expanduser()
        if expanded.is_absolute() or os.sep in cmd or (os.altsep and os.altsep in cmd):
            try:
                resolved = str(expanded.resolve()) if expanded.exists() else str(expanded)
            except OSError:
                resolved = str(expanded)
        else:
            located = shutil.which(cmd)
            if located:
                try:
                    resolved = str(Path(located).resolve())
                except OSError:
                    resolved = located
    return runtime, resolved


def _read_json_mcp_entry(path: Path) -> tuple[str, list[str]] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return None
    entry = servers.get("agent-autofill")
    if not isinstance(entry, dict):
        return None
    command = entry.get("command")
    raw_args = entry.get("args", [])
    if not isinstance(command, str) or not command.strip():
        return None
    args = [str(item) for item in raw_args] if isinstance(raw_args, list) else []
    return command.strip(), args


def _read_codex_mcp_entry(path: Path) -> tuple[str, list[str]] | None:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    servers = data.get("mcp_servers")
    if not isinstance(servers, dict):
        return None
    entry = servers.get("agent-autofill")
    if not isinstance(entry, dict):
        return None
    command = entry.get("command")
    raw_args = entry.get("args", [])
    if not isinstance(command, str) or not command.strip():
        return None
    args = [str(item) for item in raw_args] if isinstance(raw_args, list) else []
    return command.strip(), args


def _read_dsh_mcp_entry(path: Path) -> tuple[str, list[str]] | None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    in_block = False
    command: str | None = None
    args: list[str] = []
    for line in lines:
        stripped = line.strip()
        if "mcp-agent-autofill" in stripped or 'serverName: "agent-autofill"' in stripped or "serverName: agent-autofill" in stripped:
            in_block = True
            continue
        if not in_block:
            continue
        if stripped.startswith("- id:") or stripped.startswith("- insert:"):
            break
        cmd_match = _DSH_COMMAND_RE.match(line)
        if cmd_match:
            command = cmd_match.group(1).strip()
            continue
        args_match = _DSH_ARGS_RE.match(line)
        if args_match:
            inner = args_match.group(1).strip()
            if inner:
                args = [
                    part.strip().strip('"').strip("'")
                    for part in inner.split(",")
                    if part.strip()
                ]
    if command:
        return command, args
    return None


def inspect_mcp_clients(
    *,
    home: Path | None = None,
    active_runtime: str = "python",
    active_executable: str | None = None,
    active_resolved_executable: str | None = None,
) -> dict[str, Any]:
    """Compare active executable/runtime against registered MCP client configs."""

    root = (home or Path.home()).expanduser()
    default_exe, default_resolved = _active_python_paths()
    active_exe = active_executable or default_exe
    active_resolved = active_resolved_executable or default_resolved

    candidates: list[tuple[str, Path, Any]] = [
        ("claude", root / ".claude.json", _read_json_mcp_entry),
        ("codex", root / ".codex" / "config.toml", _read_codex_mcp_entry),
        ("cursor", root / ".cursor" / "mcp.json", _read_json_mcp_entry),
        (
            "antigravity",
            root / ".gemini" / "config" / "plugins" / "agent-autofill" / "mcp_config.json",
            _read_json_mcp_entry,
        ),
        ("antigravity", root / ".gemini" / "config" / "mcp_config.json", _read_json_mcp_entry),
        (
            "dsh",
            root / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml",
            _read_dsh_mcp_entry,
        ),
    ]

    configured: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    seen_clients: set[tuple[str, str]] = set()
    active_server_bin = shutil.which("agent-autofill-server")
    active_server_resolved = (
        str(Path(active_server_bin).resolve()) if active_server_bin else None
    )

    for client, cfg_path, reader in candidates:
        if not cfg_path.is_file():
            continue
        parsed = reader(cfg_path)
        if parsed is None:
            continue
        command, args = parsed
        key = (client, str(cfg_path))
        if key in seen_clients:
            continue
        seen_clients.add(key)
        runtime, resolved_cmd = _classify_mcp_command(command, args)

        matches_active = True
        mismatch_reason = ""
        if runtime != "unknown" and runtime != active_runtime:
            matches_active = False
            mismatch_reason = (
                f"{client} MCP is configured for {runtime} ({resolved_cmd}), "
                f"while this process is {active_runtime} ({active_resolved})"
            )
        elif (
            runtime == active_runtime
            and Path(command).expanduser().is_absolute()
            and resolved_cmd not in {active_exe, active_resolved, active_server_bin, active_server_resolved}
        ):
            # Different absolute executable path for the same runtime can carry a different Keychain ACL.
            matches_active = False
            mismatch_reason = (
                f"{client} MCP points to {resolved_cmd}, which differs from "
                f"the active executable {active_resolved}"
            )

        item = {
            "client": client,
            "config_path": str(cfg_path),
            "command": command,
            "args": args,
            "resolved_executable": resolved_cmd,
            "runtime": runtime,
            "matches_active": matches_active,
            "mismatch_reason": mismatch_reason,
        }
        configured.append(item)
        if not matches_active:
            mismatches.append(item)

    if mismatches:
        first = mismatches[0]
        return {
            "state": "host_mismatch",
            "active_runtime": active_runtime,
            "active_executable": active_exe,
            "active_resolved_executable": active_resolved,
            "configured_clients": configured,
            "mismatches": mismatches,
            "summary": (
                f"Executable mismatch: active {active_runtime} ({active_resolved}) "
                f"differs from {first['client']} MCP ({first['resolved_executable']})"
            ),
            "next_action": (
                "macOS Login Keychain ACLs bind per executable path. "
                f"Active executable: {active_resolved}. "
                f"Configured {first['client']} MCP executable: {first['resolved_executable']}. "
                "Authorize the exact MCP executable or align client configs with `agent-autofill plugin-setup`."
            ),
        }

    if configured:
        names = ", ".join(sorted({item["client"] for item in configured}))
        return {
            "state": "ready",
            "active_runtime": active_runtime,
            "active_executable": active_exe,
            "active_resolved_executable": active_resolved,
            "configured_clients": configured,
            "mismatches": [],
            "summary": f"MCP registered for: {names} (matches active {active_runtime} runtime)",
            "next_action": "",
        }

    return {
        "state": "needs_action",
        "active_runtime": active_runtime,
        "active_executable": active_exe,
        "active_resolved_executable": active_resolved,
        "configured_clients": [],
        "mismatches": [],
        "summary": "No AI agent MCP client configuration detected yet (0 macOS TCC permissions required)",
        "next_action": "Run `agent-autofill plugin-setup` (or `--dry-run` first) to register Claude Code, Codex, Cursor, Antigravity, or DSH.",
    }


def probe_vault_file(db_path: str | Path | None = None) -> dict[str, Any]:
    """Inspect local encrypted SQLite path metadata without opening SQLite or Keychain."""

    resolved_path = default_database_path(str(db_path) if db_path is not None else None)
    try:
        st = os.lstat(resolved_path)
    except FileNotFoundError:
        return {
            "state": "needs_action",
            "path": str(resolved_path),
            "exists": False,
            "summary": "Encrypted local vault has not been initialized yet",
            "next_action": "Initialize your local encrypted vault when ready, or explore with Safe Sandbox Demo first.",
        }
    except OSError:
        return {
            "state": "unknown",
            "path": str(resolved_path),
            "exists": None,
            "summary": f"Could not inspect vault path {resolved_path}",
            "next_action": "Check parent directory permissions before opening the vault.",
        }
    if stat.S_ISLNK(st.st_mode):
        return {
            "state": "denied",
            "path": str(resolved_path),
            "exists": True,
            "summary": "Refusing symlinked vault database path (fail-closed)",
            "next_action": f"Replace {resolved_path} with a regular user-owned 0600 database file.",
        }
    if not stat.S_ISREG(st.st_mode):
        return {
            "state": "denied",
            "path": str(resolved_path),
            "exists": True,
            "summary": "Vault database path is not a regular file",
            "next_action": f"Point --db to a regular user-owned 0600 file instead of {resolved_path}.",
        }
    if os.name != "nt":
        if _posix_getuid is not None and st.st_uid != _posix_getuid():
            return {
                "state": "denied",
                "path": str(resolved_path),
                "exists": True,
                "summary": "Vault database file is not owned by the current user",
                "next_action": f"Fix ownership on {resolved_path} before opening.",
            }
        if stat.S_IMODE(st.st_mode) & 0o077:
            return {
                "state": "needs_action",
                "path": str(resolved_path),
                "exists": True,
                "summary": "Vault database permissions are wider than 0600",
                "next_action": f"Tighten permissions with `chmod 600 {resolved_path}`.",
            }
    return {
        "state": "ready",
        "path": str(resolved_path),
        "exists": True,
        "summary": "Encrypted local vault file exists with private 0600 permissions",
        "next_action": "",
    }


def probe_browser_import(profile_dir: str | Path | None = None) -> dict[str, Any]:
    """Check Chrome Default profile file presence without reading data or calling security."""

    try:
        profile = default_profile(str(profile_dir) if profile_dir is not None else None)
    except (ChromeImportError, OSError):
        return {
            "state": "needs_action",
            "chrome_default_found": False,
            "profile_path": None,
            "web_data_present": False,
            "login_data_present": False,
            "contacts_supported": False,
            "summary": "Chrome Default profile was not detected; manual profile entry is available",
            "next_action": "Add profile fields manually with `agent-autofill profile add` or pass `--profile-dir`.",
        }
    web_data = (profile / "Web Data").is_file()
    login_data = (profile / "Login Data").is_file()
    return {
        "state": "ready" if (web_data or login_data) else "needs_action",
        "chrome_default_found": True,
        "profile_path": str(profile),
        "web_data_present": web_data,
        "login_data_present": login_data,
        "contacts_supported": False,
        "summary": (
            "Chrome Default profile detected (Web Data address/card metadata requires 0 Keychain prompts)"
            if web_data
            else "Chrome Default profile detected"
        ),
        "next_action": (
            "Run `agent-autofill chrome import` for row-by-row reviewed address import "
            "(password sync is optional and requires closing Chrome + Chrome Safe Storage approval)."
        ),
    }


def build_mac_onboarding_steps(
    *,
    keychain_ready: bool,
    keychain_next_action: str = "",
    browser_pairings: list[dict[str, str]] | None = None,
    messages_ready: bool = False,
    messages_status: str = "",
    messages_unsupported: bool = False,
    messages_next_action: str = "",
    gmail_connected: bool = False,
    other_mail_connected: bool = False,
    extension_hint: str | None = None,
) -> list[dict[str, Any]]:
    """Build the concise 3-step first-time guided onboarding checklist."""

    from .cli_parser import extension_install_hint

    pairings = browser_pairings or []
    paired = bool(pairings)
    is_macos = not messages_unsupported and sys.platform == "darwin"

    if keychain_ready:
        vault_state = "ready"
        vault_action = (
            "Vault is encrypted with the macOS Login Keychain."
            if is_macos
            else "Vault is encrypted with the OS credential store."
        )
    else:
        vault_state = "needs-action"
        vault_action = (
            keychain_next_action.strip()
            or (
                "Unlock the macOS Login Keychain, then rerun `agent-autofill doctor`."
                if is_macos
                else "Unlock the OS credential store, then rerun `agent-autofill doctor`."
            )
        )

    if paired:
        first = pairings[0]
        if len(pairings) == 1:
            pairing_action = (
                f"Paired and verified for agent '{first['agent_id']}' "
                f"(expires {first['expires_at']})."
            )
        else:
            pairing_action = (
                f"Paired and verified ({len(pairings)} active sessions, "
                f"including agent '{first['agent_id']}')."
            )
        pairing_state = "paired"
    else:
        install_hint = (extension_hint or extension_install_hint()).rstrip(".")
        pairing_state = "not-paired"
        pairing_action = (
            f"{install_hint}; start `agent-autofill fill-server`, then pair from the popup "
            "with `agent-autofill pair-browser --agent-id <agent> --extension-id <id>`."
        )

    status_norm = messages_status.strip().lower()
    if messages_unsupported or status_norm == "unsupported":
        messages_state = "unsupported"
        messages_summary = (
            "Messages.app Accessibility: macOS only (not required on this OS)."
        )
    elif messages_ready:
        messages_state = "ready"
        messages_summary = (
            "Messages.app Accessibility: granted (no Full Disk Access required)."
        )
    else:
        messages_state = "needs-action"
        msg_fix = (
            messages_next_action.strip()
            or (
                "open System Settings > Privacy & Security > Accessibility, "
                "allow faster-mac-use (fmu-ax) or your trusted terminal/IDE host, "
                "keep Messages.app open, and run `agent-autofill messages-test`"
            )
        ).rstrip(".")
        if status_norm == "app-not-running":
            messages_summary = (
                "Messages.app Accessibility: granted, but Messages.app is not running "
                f"(no Full Disk Access required) — {msg_fix}."
            )
        elif status_norm == "paused":
            messages_summary = (
                "Messages.app Accessibility: faster-mac-use is paused "
                f"(no Full Disk Access required) — {msg_fix}."
            )
        elif status_norm == "unavailable":
            messages_summary = (
                "Messages.app Accessibility: faster-mac-use helper not running "
                f"(no Full Disk Access required) — {msg_fix}."
            )
        else:
            messages_summary = (
                "Messages.app Accessibility: not granted "
                f"(no Full Disk Access required) — {msg_fix}."
            )

    if gmail_connected:
        gmail_summary = "Gmail: connected."
    elif other_mail_connected:
        gmail_summary = (
            "Gmail: not connected (another read-only mail source is connected; "
            "run `agent-autofill email-add-gmail <account-id> <email> --client-secrets <path>` to add Gmail)."
        )
    else:
        gmail_summary = (
            "Gmail: not connected — run "
            "`agent-autofill email-add-gmail <account-id> <email> --client-secrets <path>`."
        )

    mail_ready = gmail_connected or other_mail_connected
    two_factor_ready = (
        mail_ready if messages_state == "unsupported" else (messages_ready and mail_ready)
    )
    return [
        {
            "id": "vault",
            "step": "1",
            "title": "Local Keychain Vault",
            "state": vault_state,
            "action": vault_action,
        },
        {
            "id": "browser",
            "step": "2",
            "title": "Chrome Extension Pairing",
            "state": pairing_state,
            "paired": paired,
            "action": pairing_action,
        },
        {
            "id": "two_factor",
            "step": "3",
            "title": "2FA Sources",
            "state": "ready" if two_factor_ready else "needs-action",
            "sources": {
                "messages_accessibility": messages_state,
                "gmail": "connected" if gmail_connected else "not-connected",
                "full_disk_access_required": False,
            },
            "action": f"{messages_summary} {gmail_summary}",
        },
    ]


def build_setup_tasks_snapshot(
    *,
    db_path: str | Path | None = None,
    broker: Any | None = None,
    home: Path | None = None,
    skipped_tasks: set[str] | None = None,
    pending_tasks: set[str] | None = None,
    keychain_probe: dict[str, Any] | None = None,
    messages_probe: dict[str, Any] | None = None,
    browser_probe: dict[str, Any] | None = None,
    mcp_probe: dict[str, Any] | None = None,
    demo_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the complete value-free 6-task snapshot for ``/setup`` and ``/setup/status``."""

    skipped = set(skipped_tasks or ())
    pending = set(pending_tasks or ())

    vault = probe_vault_file(db_path)
    keychain = (
        dict(keychain_probe)
        if keychain_probe is not None
        else probe_keychain_non_interactive()
    )
    browser = (
        dict(browser_probe)
        if browser_probe is not None
        else probe_browser_import()
    )
    messages = (
        dict(messages_probe)
        if messages_probe is not None
        else probe_messages_ax_status()
    )
    mcp = (
        dict(mcp_probe)
        if mcp_probe is not None
        else inspect_mcp_clients(home=home)
    )

    mail_configured = 0
    mail_ready = 0
    if broker is not None:
        sources = list(getattr(broker, "sources", {}).values())
        email_sources = [s for s in sources if s.get("kind") == "email"]
        mail_configured = len(email_sources)
        unavailable: set[str] = getattr(broker, "unavailable_email_sources", set())
        mail_ready = sum(
            str(s.get("source_id", "")) not in unavailable for s in email_sources
        )
    mail_state = "ready" if mail_ready > 0 else "needs_action"

    # Surface host_mismatch on keychain card when MCP client runtime diverges from active runtime
    keychain_state = str(keychain.get("state", "unknown"))
    if keychain_state == "ready" and mcp.get("state") == "host_mismatch":
        keychain_effective_state = "host_mismatch"
    else:
        keychain_effective_state = keychain_state

    def resolve_state(task_id: str, computed: str) -> str:
        if task_id in skipped:
            return "not_needed"
        if task_id in pending and computed not in {"ready", "blocked_os_auth", "unsupported"}:
            return "requested_pending"
        return computed if computed in PERMISSION_STATES else "unknown"

    demo_state = "ready" if demo_result else "not_needed"
    if "demo" in skipped:
        demo_state = "not_needed"

    vault_task_state = resolve_state("vault", keychain_effective_state)
    browser_task_state = resolve_state("browser", str(browser.get("state", "needs_action")))
    messages_task_state = resolve_state("messages", str(messages.get("state", "unknown")))
    mail_task_state = resolve_state("mail", mail_state)
    mcp_task_state = resolve_state("mcp", str(mcp.get("state", "needs_action")))

    auth_disabled = vault_task_state in {"blocked_os_auth", "ready", "unsupported"} or (
        keychain.get("allow_retry") is False and vault_task_state == "blocked_os_auth"
    )

    tasks: list[dict[str, Any]] = [
        {
            "id": "demo",
            "index": 0,
            "title": "Safe Sandbox Demo",
            "category": "zero-permission",
            "permission_summary": "0 permissions · memory-only",
            "estimated_time": "~10 sec",
            "state": demo_state,
            "skipped": "demo" in skipped,
            "why": (
                "Walk through scoped grants, one-time field delivery, and instant revocation "
                "using synthetic data in memory — without touching Keychain, SQLite, Chrome, "
                "mailboxes, or Messages."
            ),
            "summary": (
                "Sandbox walkthrough passed (3/3 checks verified in memory)"
                if demo_result
                else "Ready to preview Agent Autofill with zero OS permissions"
            ),
            "next_action": "Run the 10-second sandbox walkthrough or skip straight to your local vault.",
            "primary_action": {"id": "run_demo", "label": "Run Sandbox Demo", "disabled": False},
            "secondary_action": None,
            "cli_command": "agent-autofill demo",
            "details": {
                "walkthrough": (
                    demo_result.get("demo", {}).get("walkthrough", [])
                    if isinstance(demo_result, dict)
                    else []
                ),
            },
        },
        {
            "id": "vault",
            "index": 1,
            "title": "Local Vault & Keychain",
            "category": "vault",
            "permission_summary": "macOS Login Keychain (vault:v1)",
            "estimated_time": "~30 sec",
            "state": vault_task_state,
            "skipped": "vault" in skipped,
            "why": (
                "Your profile fields and connector tokens stay encrypted locally in SQLite (0600). "
                "The database key lives in one macOS Login Keychain item (agent-autofill / vault:v1) "
                "so secrets never sit in plaintext files or environment variables."
            ),
            "summary": str(keychain.get("summary", "")),
            "next_action": str(keychain.get("next_action", "")),
            "primary_action": {
                "id": "authorize_keychain",
                "label": (
                    "Authorization Disabled (Blocked)"
                    if vault_task_state == "blocked_os_auth"
                    else "Authorize Once & Verify"
                ),
                "disabled": auth_disabled,
            },
            "secondary_action": {"id": "recheck", "label": "Check Without Prompt"},
            "cli_command": (
                DIAGNOSTIC_KEYCHAIN_COMMAND
                if vault_task_state == "blocked_os_auth"
                else "agent-autofill keychain check"
            ),
            "details": {
                "vault_path": vault.get("path"),
                "vault_state": vault.get("state"),
                "executable": keychain.get("executable"),
                "resolved_executable": keychain.get("resolved_executable"),
                "runtime": keychain.get("runtime", "python"),
                "os_status": keychain.get("os_status"),
                "code": keychain.get("code"),
                "allow_retry": bool(keychain.get("allow_retry", False)),
                "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
                "touch_id_supported": False,
                "touch_id_note": TOUCH_ID_NOTE,
                "mismatches": mcp.get("mismatches", []),
            },
        },
        {
            "id": "browser",
            "index": 2,
            "title": "Profile & Chrome Import",
            "category": "vault",
            "permission_summary": "0 TCC for addresses · Safe Storage opt-in for passwords",
            "estimated_time": "~1 min",
            "state": browser_task_state,
            "skipped": "browser" in skipped,
            "why": (
                "Reuse structured Home/Work addresses and card metadata with row-by-row review. "
                "Chrome Web Data import triggers zero Keychain or TCC prompts. Optional Chrome "
                "v10/v11 password sync asks once for Chrome Safe Storage (60s window; v20/Passkeys fail closed)."
            ),
            "summary": str(browser.get("summary", "")),
            "next_action": str(browser.get("next_action", "")),
            "primary_action": {
                "id": "preview_chrome",
                "label": "Check Chrome Default Profile",
                "disabled": False,
            },
            "secondary_action": None,
            "cli_command": "agent-autofill chrome import",
            "details": {
                "profile_path": browser.get("profile_path"),
                "web_data_present": bool(browser.get("web_data_present", False)),
                "login_data_present": bool(browser.get("login_data_present", False)),
                "contacts_note": NO_CONTACTS_NOTE,
                "password_notice": (
                    "Optional password sync requires closing Chrome and approving one "
                    "Chrome Safe Storage prompt (60s timeout). Plaintext CSV is never required; "
                    "v20 and Passkeys fail closed."
                ),
            },
        },
        {
            "id": "messages",
            "index": 3,
            "title": "Messages 2FA",
            "category": "messaging",
            "permission_summary": "Zero-FDA: Messages.app + FMU Accessibility",
            "estimated_time": "~45 sec",
            "state": messages_task_state,
            "skipped": "messages" in skipped,
            "why": (
                "Extract recent target-matched SMS 2FA codes read-only without granting broad "
                "Full Disk Access. Keep Messages.app running in the background with iPhone Text "
                "Message Forwarding enabled and faster-mac-use Accessibility trusted."
            ),
            "summary": str(messages.get("summary", "")),
            "next_action": str(messages.get("next_action", "")),
            "primary_action": {
                "id": "test_messages",
                "label": "Recheck Messages AX",
                "disabled": messages_task_state == "unsupported",
            },
            "secondary_action": None,
            "cli_command": "agent-autofill messages-test",
            "details": {
                "backend": "ax",
                "fmu_socket_present": bool(messages.get("fmu_socket_present", False)),
                "ax_trusted": messages.get("ax_trusted"),
                "messages_app_running": bool(messages.get("messages_app_running", False)),
                "settings_hint": _AX_SETTINGS_HINT,
                "host_verification_note": (
                    "Verify the app macOS identifies (possibly your terminal, IDE, or fmu-ax) "
                    "and allow it only if trusted."
                ),
                "advanced_fda": {
                    "collapsed_by_default": True,
                    "title": "Advanced: Read-only chat.db mode (not recommended)",
                    "warning": (
                        "Direct ~/Library/Messages/chat.db access requires granting broad Full Disk "
                        "Access to your terminal or MCP host and restarting it. The default zero-FDA "
                        "Messages.app + faster-mac-use Accessibility path is strongly recommended instead."
                    ),
                    "cli_command": "agent-autofill messages-add --backend db",
                },
            },
        },
        {
            "id": "mail",
            "index": 4,
            "title": "Mail (Gmail / IMAP / Thunderbird)",
            "category": "messaging",
            "permission_summary": "0 macOS TCC permissions",
            "estimated_time": "~1–2 min",
            "state": mail_task_state,
            "skipped": "mail" in skipped,
            "why": (
                "Retrieve target-bound email verification codes and links read-only via "
                "Gmail OAuth (gmail.readonly), generic IMAP app passwords in Keychain, or "
                "reviewed Thunderbird profile import."
            ),
            "summary": (
                f"{mail_ready} of {mail_configured} configured email source(s) ready"
                if mail_configured
                else "No mailbox connected yet (0 macOS TCC permissions required)"
            ),
            "next_action": (
                ""
                if mail_ready > 0
                else "Connect Gmail (`email-add-gmail`), IMAP (`email-add`), or Thunderbird (`email-import-thunderbird --confirm-import`)."
            ),
            "primary_action": {
                "id": "test_mail",
                "label": "Check Configured Mailboxes",
                "disabled": False,
            },
            "secondary_action": None,
            "cli_command": "agent-autofill email-add-gmail personal <email> --client-secrets <path>",
            "details": {
                "configured_count": mail_configured,
                "ready_count": mail_ready,
                "apple_mail_supported": False,
                "apple_mail_note": NO_APPLE_MAIL_NOTE,
            },
        },
        {
            "id": "mcp",
            "index": 5,
            "title": "AI Agent MCP & Browser Fill Bridge",
            "category": "mcp",
            "permission_summary": "0 macOS TCC · Loopback 127.0.0.1:8766",
            "estimated_time": "~30 sec",
            "state": mcp_task_state,
            "skipped": "mcp" in skipped,
            "why": (
                "Register the stdio MCP server in Claude Code, Codex, Cursor, Antigravity, or DSH, "
                "and optionally pair the loopback extension bridge (8-hour one-time code) so "
                "passwords fill without entering model context."
            ),
            "summary": str(mcp.get("summary", "")),
            "next_action": str(mcp.get("next_action", "")),
            "primary_action": {
                "id": "recheck",
                "label": "Recheck MCP Configs",
                "disabled": False,
            },
            "secondary_action": None,
            "cli_command": "agent-autofill plugin-setup --dry-run",
            "details": {
                "active_runtime": mcp.get("active_runtime"),
                "active_executable": mcp.get("active_executable"),
                "active_resolved_executable": mcp.get("active_resolved_executable"),
                "configured_clients": mcp.get("configured_clients", []),
                "mismatches": mcp.get("mismatches", []),
                "fill_bridge_url": "http://127.0.0.1:8766",
            },
        },
    ]

    counts = {
        "total": len(tasks),
        "ready": sum(t["state"] == "ready" for t in tasks),
        "needs_action": sum(
            t["state"] in {"needs_action", "requested_pending", "denied", "restart_required"}
            for t in tasks
        ),
        "blocked": sum(t["state"] in {"blocked_os_auth", "host_mismatch"} for t in tasks),
        "skipped": sum(t["skipped"] for t in tasks),
    }

    gmail_connected = False
    other_mail_connected = False
    pairings: list[dict[str, str]] = []
    if broker is not None:
        from .fill_server import active_browser_pairings

        pairings = active_browser_pairings(broker)
        unavailable_mail: set[str] = getattr(broker, "unavailable_email_sources", set())
        for source in getattr(broker, "sources", {}).values():
            if source.get("kind") != "email":
                continue
            source_key = str(source.get("source_id", ""))
            if source_key in unavailable_mail:
                continue
            conn = broker.store.get("connection", source_key)
            if isinstance(conn, dict) and conn.get("kind") == "gmail":
                gmail_connected = True
            else:
                other_mail_connected = True

    onboarding = build_mac_onboarding_steps(
        keychain_ready=keychain_effective_state == "ready",
        keychain_next_action=str(keychain.get("next_action", "")),
        browser_pairings=pairings,
        messages_ready=messages_task_state == "ready",
        messages_status=str(messages.get("messages_status", "")),
        messages_unsupported=messages_task_state == "unsupported",
        messages_next_action=str(messages.get("next_action", "")),
        gmail_connected=gmail_connected,
        other_mail_connected=other_mail_connected,
    )

    return {
        "protocol_version": 1,
        "states": list(PERMISSION_STATES),
        "non_interactive": True,
        "counts": counts,
        "has_pending": any(t["state"] == "requested_pending" for t in tasks),
        "active_runtime": mcp.get("active_runtime", "python"),
        "active_executable": mcp.get("active_resolved_executable", ""),
        "tasks": tasks,
        "explicitly_excluded": EXPLICITLY_EXCLUDED_PERMISSIONS,
        "onboarding": onboarding,
    }
