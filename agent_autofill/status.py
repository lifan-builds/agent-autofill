# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Value-free readiness and dashboard projections for the local broker.

This module owns presentation-facing status calculations.  It deliberately
depends only on metadata APIs and read-only source presence checks; sensitive
record values never enter a status snapshot.
"""

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from . import __version__
from .chrome import ChromeImportError, default_profile
from .fill_server import active_browser_pairings
from .form_policy import get_form_submission_policy
from .messages_adapter import (
    MacMessagesAdapter,
    MessagesUnavailable,
    probe_messages_ax_status,
)
from .permissions import (
    DIAGNOSTIC_KEYCHAIN_COMMAND,
    EXPLICITLY_EXCLUDED_PERMISSIONS,
    PERMISSION_STATES,
    TOUCH_ID_NOTE,
    build_mac_onboarding_steps,
    classify_keychain_error,
    inspect_mcp_clients,
    probe_browser_import,
    probe_vault_file,
)
from .service import Broker
from .storage import CredentialStoreError, macos_keychain_non_interactive
from .update import get_update_status


def _installation_status() -> dict[str, Any]:
    installation: dict[str, Any] = {
        "version": __version__,
        "package_path": str(Path(__file__).resolve().parent),
        "python_executable": sys.executable,
        "resolved_python": str(Path(sys.executable).resolve()),
    }
    if sys.platform == "darwin":
        from . import signing

        binary = signing.installed_binary()
        if binary.is_file():
            installation["native_signing"] = {"path": str(binary), **signing.inspect(binary)}
    return installation


def _keychain_status(broker: Broker) -> dict[str, Any]:
    """Return a value-free, non-interactive check of the OS credential-store boundary."""

    provider = getattr(broker, "_keyring_provider", None)
    executable = sys.executable
    resolved_executable = str(Path(sys.executable).resolve())
    if provider is None:
        return {
            "status": "not-configured",
            "permission_state": "not_needed",
            "allow_retry": False,
            "executable": executable,
            "resolved_executable": resolved_executable,
            "runtime": "python",
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": "This broker was opened with an explicit test key",
            "next_action": "Use the normal encrypted database path for Keychain-backed operation",
        }
    loader = getattr(provider, "_load_vault", None)
    if not callable(loader):
        return {
            "status": "unknown",
            "permission_state": "unknown",
            "allow_retry": False,
            "executable": executable,
            "resolved_executable": resolved_executable,
            "runtime": "python",
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": "The configured credential-store provider cannot be checked",
            "next_action": "Check the operating-system credential store before saving connector data",
        }
    try:
        if getattr(provider, "_backend", None) is None:
            with macos_keychain_non_interactive():
                loader()
        else:
            loader()
    except CredentialStoreError as error:
        classified = classify_keychain_error(
            error,
            executable=executable,
            resolved_executable=resolved_executable,
            runtime="python",
        )
        return {
            "status": "needs-attention",
            "permission_state": classified["state"],
            "allow_retry": classified["allow_retry"],
            "executable": executable,
            "resolved_executable": resolved_executable,
            "runtime": "python",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": str(error),
            "code": error.code,
            "os_status": error.os_status,
            "next_action": (
                classified["next_action"]
                if classified["state"] == "blocked_os_auth"
                else error.next_action
            ),
        }
    except Exception:  # noqa: BLE001 - provider errors must remain value-free
        return {
            "status": "needs-attention",
            "permission_state": "unknown",
            "allow_retry": False,
            "executable": executable,
            "resolved_executable": resolved_executable,
            "runtime": "python",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": (
                "The operating-system credential store is unavailable or "
                "blocked for this process"
            ),
            "next_action": (
                "Unlock the login Keychain and rerun Agent Autofill in a host "
                "process with Keychain access"
            ),
        }
    return {
        "status": "ready",
        "permission_state": "ready",
        "allow_retry": False,
        "executable": executable,
        "resolved_executable": resolved_executable,
        "runtime": "python",
        "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
        "touch_id_supported": False,
        "touch_id_note": TOUCH_ID_NOTE,
        "summary": "The operating-system credential store is available",
        "next_action": "",
    }


def _startup_failure_snapshot(
    error: RuntimeError,
    *,
    home: Path | None = None,
    db_path: str | Path | None = None,
    always_allow_already_selected: bool = False,
) -> dict[str, object]:
    """Render a safe status response when the encrypted broker cannot open."""

    message = str(error).strip() or "The encrypted broker could not be opened"
    executable = sys.executable
    resolved_executable = str(Path(sys.executable).resolve())
    next_action = (
        "Unlock the login Keychain and rerun this command in a host process "
        "with Keychain access"
    )
    if isinstance(error, CredentialStoreError):
        classified = classify_keychain_error(
            error,
            always_allow_already_selected=always_allow_already_selected,
            executable=executable,
            resolved_executable=resolved_executable,
            runtime="python",
        )
        next_action = error.next_action
        if always_allow_already_selected:
            next_action = classified["next_action"]
    else:
        classified = {
            "state": "blocked_os_auth" if always_allow_already_selected else "unknown",
            "allow_retry": False,
            "executable": executable,
            "resolved_executable": resolved_executable,
            "runtime": "python",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": message,
            "next_action": next_action,
        }
    mcp_clients = inspect_mcp_clients(
        home=home,
        active_runtime="python",
        active_executable=executable,
        active_resolved_executable=resolved_executable,
    )
    keychain_payload: dict[str, Any] = {
        "status": "needs-attention",
        "permission_state": classified["state"],
        "allow_retry": classified["allow_retry"],
        "executable": executable,
        "resolved_executable": resolved_executable,
        "runtime": "python",
        "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
        "touch_id_supported": False,
        "touch_id_note": TOUCH_ID_NOTE,
        "summary": message,
        "next_action": next_action,
        **(
            {"code": error.code, "os_status": error.os_status}
            if isinstance(error, CredentialStoreError)
            else {}
        ),
    }
    return {
        "status": "needs-attention",
        "installation": _installation_status(),
        "update": get_update_status(),
        "broker": {
            "status": "unavailable",
            "summary": "The encrypted local broker could not be opened",
        },
        "inventory_status": "unknown",
        "keychain": keychain_payload,
        "next_action": next_action,
        "stored": {
            "sources": None,
            "profile_fields": None,
            "profile_groups": None,
            "credentials": None,
            "financial_records": None,
            "agents": None,
            "active_grants": None,
            "recent_activity": None,
        },
        "sources": {
            "configured": None,
            "ready": None,
            "needs_attention": None,
            "items": [],
        },
        "agents": {"configured": None, "revoked": None},
        "grants": {
            "active": None,
            "expired": None,
            "expiring_24h": None,
            "invalid_expiry": None,
            "revoked": None,
        },
        "form_submission": {
            "confirmation": "always",
            "financial_confirmation": "always",
        },
        "attention": [next_action],
        "local_sources": {
            "chrome_profiles": None,
            "chrome_status": "unknown",
            "messages_status": "unknown",
        },
        "permissions": {
            "protocol_version": 1,
            "states": list(PERMISSION_STATES),
            "vault": probe_vault_file(db_path),
            "keychain": {
                **classified,
                "summary": message,
                "next_action": next_action,
            },
            "mcp_clients": mcp_clients,
            "explicitly_excluded": EXPLICITLY_EXCLUDED_PERMISSIONS,
        },
        "onboarding": _onboarding_steps(
            None,
            keychain=keychain_payload,
            local_sources={"messages_status": "unknown"},
        ),
    }


def _source_statuses(broker: Broker) -> list[dict[str, str]]:
    """Describe configured sources without exposing connector metadata."""

    statuses: list[dict[str, str]] = []
    unavailable: set[str] = getattr(broker, "unavailable_email_sources", set())
    email_adapters = getattr(broker, "email_adapters", {})
    message_adapters = getattr(broker, "message_adapters", {})
    for source in broker.sources.values():
        source_id = source.get("source_id")
        source_key = str(source_id) if source_id is not None else ""
        kind = source.get("kind", "unknown")
        status = "configured"
        summary = "Configured; run its read-only check before use"
        next_action = ""
        if kind == "email":
            if source_key in unavailable:
                status = "needs-attention"
                summary = "The saved email source is unavailable"
                next_action = "Run email-test for the configured source"
            elif source_key in email_adapters:
                status = "ready"
                summary = "A read-only email adapter is connected"
            elif broker.store.get("connection", source_key):
                next_action = "Run email-test for the configured source"
            else:
                status = "needs-attention"
                summary = "The email source has no saved connector configuration"
                next_action = "Reconnect the source with setup or email-add"
        elif kind == "messages":
            adapter = message_adapters.get(source_key)
            if adapter is not None:
                checker = getattr(adapter, "check_connection", None)
                if callable(checker):
                    try:
                        check = checker()
                        status = "ready"
                        backend = check.get("backend") if isinstance(check, dict) else None
                        summary = (
                            "A read-only Messages adapter is connected (via faster-mac-use AX)"
                            if backend == "ax"
                            else "A read-only Messages adapter is connected"
                        )
                    except MessagesUnavailable as exc:
                        status = "needs-attention"
                        summary = str(exc)
                        next_action = exc.next_action
                else:
                    status = "ready"
                    summary = "A read-only Messages adapter is connected"
            else:
                conn = broker.store.get("connection", source_key)
                if isinstance(conn, dict) and conn.get("kind") == "messages":
                    explicit_db = conn.get("database")
                    configured_backend = str(conn.get("backend", "auto") or "auto").strip().lower()
                    if explicit_db or configured_backend == "db":
                        try:
                            check = MacMessagesAdapter(
                                explicit_db,
                                backend=configured_backend,
                            ).check_connection()
                            status = "ready"
                            backend = check.get("backend") if isinstance(check, dict) else None
                            summary = (
                                "Read-only Mac Messages access is ready (via faster-mac-use AX)"
                                if backend == "ax"
                                else "Read-only Mac Messages database is accessible"
                            )
                        except MessagesUnavailable as exc:
                            status = "needs-attention"
                            summary = str(exc)
                            next_action = exc.next_action
                    else:
                        probe = probe_messages_ax_status()
                        if probe["state"] == "ready":
                            status = "ready"
                            summary = "Read-only Mac Messages access is ready (via faster-mac-use AX)"
                            next_action = ""
                        else:
                            status = "needs-attention"
                            summary = str(probe["summary"])
                            next_action = str(probe["next_action"])
                else:
                    next_action = "Run messages-test to check local Messages access"
        statuses.append(
            {
                "kind": str(kind),
                "status": status,
                "summary": summary,
                "next_action": next_action,
            }
        )
    return statuses


def _mail_connection_flags(broker: Broker | None) -> tuple[bool, bool]:
    """Return ``(gmail_connected, other_mail_connected)`` from metadata only."""

    if broker is None:
        return False, False
    unavailable: set[str] = getattr(broker, "unavailable_email_sources", set())
    email_adapters = getattr(broker, "email_adapters", {})
    gmail_connected = False
    other_connected = False
    for source in broker.sources.values():
        if source.get("kind") != "email":
            continue
        source_id = source.get("source_id")
        source_key = str(source_id) if source_id is not None else ""
        if source_key in unavailable:
            continue
        conn = broker.store.get("connection", source_key)
        if isinstance(conn, dict) and conn.get("kind") == "gmail":
            gmail_connected = True
        elif isinstance(conn, dict) or source_key in email_adapters:
            other_connected = True
    return gmail_connected, other_connected


def _onboarding_steps(
    broker: Broker | None,
    *,
    keychain: dict[str, Any],
    local_sources: dict[str, Any],
    mail_ready: int = 0,
) -> list[dict[str, Any]]:
    """Return the three concise first-run checks shown by ``init`` and ``doctor``."""

    gmail_connected, other_mail_connected = _mail_connection_flags(broker)
    if mail_ready > 0 and not gmail_connected:
        other_mail_connected = True
    messages_probe = local_sources.get("messages_probe")
    probe_state = (
        str(messages_probe.get("state", ""))
        if isinstance(messages_probe, dict)
        else str(local_sources.get("messages_permission_state", ""))
    )
    messages_status = (
        str(messages_probe.get("messages_status", ""))
        if isinstance(messages_probe, dict)
        else str(local_sources.get("messages_status", ""))
    )
    messages_next_action = (
        str(messages_probe.get("next_action", ""))
        if isinstance(messages_probe, dict)
        else ""
    )
    messages_ready = probe_state == "ready" or messages_status in {"available", "ready"}
    messages_unsupported = probe_state == "unsupported" or messages_status == "unsupported"
    return build_mac_onboarding_steps(
        keychain_ready=keychain.get("status") == "ready",
        keychain_next_action=str(keychain.get("next_action", "")),
        browser_pairings=active_browser_pairings(broker) if broker is not None else [],
        messages_ready=messages_ready,
        messages_status=messages_status,
        messages_unsupported=messages_unsupported,
        messages_next_action=messages_next_action,
        gmail_connected=gmail_connected,
        other_mail_connected=other_mail_connected,
    )


def _print_onboarding_checklist(steps: list[dict[str, Any]]) -> None:
    """Render the 3-step Mac guided onboarding checklist for TTY output."""

    print("3-step Mac setup checklist:")
    for step in steps:
        print(f"  {step['step']}. {step['title']} [{step['state']}] — {step['action']}")


def _safe_email_match_metadata(matches: object) -> list[dict[str, object]]:
    """Project recipient matches to the documented metadata-only fields."""

    if not isinstance(matches, list):
        raise SystemExit("Email metadata matcher returned an invalid result")
    allowed = ("source_id", "provider", "label", "kind")
    safe: list[dict[str, object]] = []
    for item in matches:
        if not isinstance(item, dict):
            raise SystemExit("Email metadata matcher returned an invalid result")
        safe.append({key: item[key] for key in allowed if key in item})
    return safe


def _grant_attention(grants: list[dict]) -> dict[str, int]:
    """Count revoked and soon-to-expire grants using only safe metadata."""

    now = datetime.now(UTC)
    revoked = 0
    expired = 0
    expiring = 0
    invalid_expiry = 0
    for grant in grants:
        if grant.get("revoked"):
            revoked += 1
            continue
        raw_expiry = grant.get("expires_at")
        try:
            expiry = datetime.fromisoformat(str(raw_expiry))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
        except (TypeError, ValueError):
            invalid_expiry += 1
            continue
        if expiry <= now:
            expired += 1
        elif expiry - now <= timedelta(hours=24):
            expiring += 1
    return {
        "revoked": revoked,
        "expired": expired,
        "expiring_24h": expiring,
        "invalid_expiry": invalid_expiry,
    }


def _local_source_snapshot() -> dict[str, object]:
    """Probe optional local source presence without opening provider data.

    Messages readiness uses the side-effect-free AX statusBar + process probe
    ONLY — never sending ``snapshot``, never cold-starting ``fmu``, and never
    touching ``~/Library/Messages/chat.db``.
    """

    try:
        default_profile()
        chrome_count = 1
        chrome_status = "available"
    except ChromeImportError:
        chrome_count = 0
        chrome_status = "not-found"
    except OSError:
        chrome_count = 0
        chrome_status = "unavailable"
    messages_probe = probe_messages_ax_status()
    return {
        "chrome_profiles": chrome_count,
        "chrome_status": chrome_status,
        "messages_status": messages_probe["messages_status"],
        "messages_permission_state": messages_probe["state"],
        "messages_probe": messages_probe,
    }


def _status_snapshot(
    broker: Broker,
    task: str = "profile",
    *,
    home: Path | None = None,
) -> dict[str, object]:
    """Build the shared value-free status projection for CLI commands."""

    if task not in {"profile", "login", "email", "messages"}:
        raise ValueError("unknown readiness task")
    source_statuses = _source_statuses(broker)
    agents = broker.list_agents()
    grants = broker.list_grants()
    grant_summary = _grant_attention(grants)
    stored = {
        "sources": len(source_statuses),
        "profile_fields": broker.store.count("profile"),
        "profile_groups": len(broker.list_profile_groups()),
        "credentials": broker.store.count("credential"),
        "financial_records": broker.store.count("financial"),
        "agents": len(agents),
        "active_grants": sum(bool(item.get("active")) for item in grants),
        "recent_activity": len(broker.store.audits()[-20:]),
    }
    submission_policy = get_form_submission_policy(broker)
    attention: list[str] = []
    keychain = _keychain_status(broker)
    local_sources = _local_source_snapshot()
    messages_probe = cast(dict[str, Any], local_sources["messages_probe"])
    browser_probe = probe_browser_import()
    mcp_clients = inspect_mcp_clients(
        home=home,
        active_runtime="python",
        active_executable=str(keychain.get("executable", sys.executable)),
        active_resolved_executable=str(
            keychain.get("resolved_executable", Path(sys.executable).resolve())
        ),
    )
    if keychain["status"] in {"needs-attention", "unknown"}:
        attention.append(str(keychain["next_action"]))
    if (
        mcp_clients["state"] == "host_mismatch"
        and (getattr(broker, "_keyring_provider", None) is not None or home is not None)
    ):
        attention.append(str(mcp_clients["next_action"]))
    attention.extend(
        item["next_action"]
        for item in source_statuses
        if item["status"] != "ready" and item["next_action"]
        and item["kind"] == task
    )
    if task in {"email", "messages"} and not any(
        item["kind"] == task for item in source_statuses
    ):
        attention.append(
            f"Run setup to connect the {task} source needed for this task"
        )
    if not any(not item.get("revoked") for item in agents):
        attention.append(
            "Create an agent identity with agent-create before connecting a consumer"
        )
    if task == "profile" and not stored["profile_fields"]:
        attention.append("Add a profile field with profile add when a local value is needed")
    if task == "login" and not stored["credentials"]:
        attention.append("Add one website credential through the approved local import flow")
    status = "needs-attention" if attention else "ready"
    email_items = [item for item in source_statuses if item["kind"] == "email"]
    mail_ready_count = sum(item["status"] == "ready" for item in email_items)
    onboarding = _onboarding_steps(
        broker,
        keychain=keychain,
        local_sources=local_sources,
        mail_ready=mail_ready_count,
    )
    keychain_perm_state = str(keychain.get("permission_state", "unknown"))
    if keychain_perm_state == "ready" and mcp_clients["state"] == "host_mismatch":
        keychain_perm_state = "host_mismatch"
    permissions_block: dict[str, Any] = {
        "protocol_version": 1,
        "states": list(PERMISSION_STATES),
        "vault": {
            "state": "ready",
            "summary": "Encrypted local broker opened successfully",
            "next_action": "",
        },
        "keychain": {
            "state": keychain_perm_state,
            "code": keychain.get("code", "ok" if keychain["status"] == "ready" else "unknown"),
            "os_status": keychain.get("os_status"),
            "allow_retry": bool(keychain.get("allow_retry", False)),
            "executable": keychain.get("executable"),
            "resolved_executable": keychain.get("resolved_executable"),
            "runtime": "python",
            "diagnostic_command": DIAGNOSTIC_KEYCHAIN_COMMAND,
            "touch_id_supported": False,
            "touch_id_note": TOUCH_ID_NOTE,
            "summary": keychain["summary"],
            "next_action": (
                mcp_clients["next_action"]
                if keychain_perm_state == "host_mismatch"
                else keychain["next_action"]
            ),
        },
        "browser_import": browser_probe,
        "messages": messages_probe,
        "mail": {
            "state": "ready" if mail_ready_count > 0 else "needs_action",
            "configured_count": len(email_items),
            "ready_count": mail_ready_count,
            "apple_mail_supported": False,
            "summary": (
                f"{mail_ready_count} of {len(email_items)} email source(s) ready"
                if email_items
                else "No email source configured (Gmail / IMAP / Thunderbird supported; no Apple Mail)"
            ),
            "next_action": (
                ""
                if mail_ready_count > 0
                else "Connect Gmail, IMAP, or Thunderbird when email 2FA is needed"
            ),
        },
        "mcp_clients": mcp_clients,
        "explicitly_excluded": EXPLICITLY_EXCLUDED_PERMISSIONS,
    }
    return {
        "task": task,
        "installation": _installation_status(),
        "update": get_update_status(),
        "readiness_scope": "Local prerequisites only; the task still needs authorized access",
        "status": status,
        "next_action": attention[0]
        if attention
        else "The local broker is ready for reviewed reads",
        "broker": {
            "status": "ready",
            "summary": "Encrypted local broker opened successfully",
        },
        "keychain": keychain,
        "sources": {
            "configured": len(source_statuses),
            "ready": sum(item["status"] == "ready" for item in source_statuses),
            "needs_attention": sum(
                item["status"] == "needs-attention" for item in source_statuses
            ),
            "items": source_statuses,
        },
        "stored": stored,
        "agents": {
            "configured": len(agents),
            "revoked": sum(bool(item.get("revoked")) for item in agents),
        },
        "grants": {
            **grant_summary,
            "active": stored["active_grants"],
        },
        "form_submission": submission_policy.to_dict(),
        "attention": attention,
        "local_sources": local_sources,
        "permissions": permissions_block,
        "onboarding": onboarding,
    }


def _print_status(
    snapshot: dict[str, object], title: str, *, as_json: bool = False
) -> None:
    """Render a concise operator summary, or its machine-readable projection."""

    if as_json:
        import json

        print(json.dumps(snapshot, indent=2, sort_keys=True))
        return
    print(f"{title}: {snapshot['status']}")
    installation = snapshot.get("installation")
    if isinstance(installation, dict):
        print(f"Installation: {installation['version']}")
        print(f"Package: {installation['package_path']}")
        print(f"Python: {installation['python_executable']} -> {installation['resolved_python']}")
        if signing := installation.get("native_signing"):
            print(f"Native broker {signing['path']}: {signing['summary']}")
    update = snapshot.get("update")
    if isinstance(update, dict):
        print(f"Check for updates with {update['check_command']}")
    print(f"Next action: {snapshot['next_action']}")
    onboarding = snapshot.get("onboarding")
    if isinstance(onboarding, list):
        _print_onboarding_checklist(onboarding)
    print("Summary is metadata-only; stored values and secrets are omitted.")
    broker = cast(dict[str, Any], snapshot["broker"])
    keychain = cast(dict[str, Any], snapshot["keychain"])
    sources = cast(dict[str, Any], snapshot["sources"])
    stored = cast(dict[str, Any], snapshot["stored"])
    print(f"Broker: {broker['summary']}")
    print(f"Keychain: {keychain['summary']}")
    if broker["status"] == "unavailable":
        print("Inventory: unknown because the broker could not open; saved data was not counted.")
        return
    print(
        "Sources: "
        f"{sources['configured']} configured, {sources['ready']} ready, "
        f"{sources['needs_attention']} need attention"
    )
    print(
        "Stored: "
        f"{stored['profile_fields']} profile fields, "
        f"{stored['credentials']} credentials, "
        f"{stored['financial_records']} financial records, "
        f"{stored['agents']} agents, {stored['active_grants']} active grants"
    )
    policy = cast(dict[str, Any], snapshot.get("form_submission", {}))
    if policy:
        print(
            "Form submission: "
            f"{policy.get('confirmation', 'always')} confirmation; "
            "financial confirmation always required"
        )
    local_sources = cast(dict[str, Any], snapshot["local_sources"])
    print(
        "Local sources: "
        f"{local_sources['chrome_profiles']} Chrome profile(s) ({local_sources['chrome_status']}), "
        f"Messages AX ({local_sources['messages_status']})"
    )
    permissions = snapshot.get("permissions")
    if isinstance(permissions, dict):
        mcp_clients = permissions.get("mcp_clients")
        if isinstance(mcp_clients, dict) and mcp_clients.get("state") == "host_mismatch":
            print(f"Host mismatch: {mcp_clients.get('summary', '')}")
    grants = cast(dict[str, Any], snapshot["grants"])
    print(
        "Grants: "
        f"{grants['expiring_24h']} expiring within 24h, "
        f"{grants['expired']} expired, {grants['revoked']} revoked"
    )
    attention = cast(list[str], snapshot["attention"])
    if attention:
        print("Needs attention:")
        for item in attention:
            print(f"- {item}")
    else:
        print("Needs attention: none")
