# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Command-line setup and administration for the local broker."""

from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from . import cli_connectors as _connector_flows
from .chrome import (
    ChromeImportError,
    chrome_password_sync_status,
    cold_start,
    default_profile,
    discover_profiles,
    export_chrome_password_csv,
    preview_chrome_password_manager,
    preview_chrome_payment_cards,
    sync_chrome_password_manager,
    sync_chrome_payment_cards,
)
from .cli_cards import (
    _configure_payment_card as _configure_payment_card,  # noqa: PLC0414 - legacy re-export
)
from .cli_cards import (
    _edit_payment_card_metadata as _edit_payment_card_metadata,  # noqa: PLC0414 - legacy re-export
)
from .cli_cards import (
    _payment_card_digits as _payment_card_digits,  # noqa: PLC0414 - legacy re-export
)
from .cli_cards import (
    _payment_card_expiration as _payment_card_expiration,  # noqa: PLC0414 - legacy re-export
)
from .cli_cards import (
    _reject_raw_card_metadata as _reject_raw_card_metadata,  # noqa: PLC0414 - legacy re-export
)
from .cli_connectors import IMAPEmailAdapter
from .cli_connectors import (
    _configure_gmail as _configure_gmail_impl,
)
from .cli_connectors import (
    _configure_imap as _configure_imap_impl,
)
from .cli_connectors import (
    _import_thunderbird as _import_thunderbird_impl,
)
from .cli_connectors import (
    _oauth_keychain_secret as _oauth_keychain_secret,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _SETUP_GRANT_EXPIRES_IN as _SETUP_GRANT_EXPIRES_IN,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _SITE_DELIVERY_OPERATIONS as _SITE_DELIVERY_OPERATIONS,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _SITE_OPERATION_DELIVERIES as _SITE_OPERATION_DELIVERIES,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _UNSET as _UNSET,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _configure_setup_grants as _configure_setup_grants,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _configure_site_grants as _configure_site_grants,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _setup_grant_proposal as _setup_grant_proposal,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _setup_parse_selection as _setup_parse_selection,  # noqa: PLC0414 - legacy re-export
)
from .cli_grants import (
    _setup_validate_agent as _setup_validate_agent,  # noqa: PLC0414 - legacy re-export
)
from .cli_parser import (
    _MarkExplicitAction as _MarkExplicitAction,  # noqa: PLC0414 - legacy re-export
)
from .cli_parser import (
    _parser as _parser,  # noqa: PLC0414 - legacy re-export
)
from .cli_parser import main as main
from .cli_parser import extension_install_hint
from .form_policy import (
    get_form_submission_policy,
    set_form_submission_policy,
)
from .local import default_database_path
from .service import Broker
from .status import (
    _print_status,
    _safe_email_match_metadata,
    _startup_failure_snapshot,
    _status_snapshot,
)
from .storage import KeyringProvider, Store
from .thunderbird import (
    ThunderbirdError,
    discover_profile,
    test_profile,
)


def _print_box(title: str, *lines: str) -> None:
    """Render a small dependency-free panel for interactive CLI guidance."""

    content = [title, *lines]
    width = max(len(line) for line in content) + 2
    print(f"╭{'─' * width}╮")
    for line in content:
        print(f"│ {line.ljust(width - 2)} │")
    print(f"╰{'─' * width}╯")


def _print_next(message: str) -> None:
    """Print the one next action users can take after a CLI operation."""

    print(f"Next: {message}")


def _print_tty_star_hint(stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    if getattr(target, "isatty", lambda: False)():
        print("Star on GitHub: https://github.com/lifan-builds/agent-autofill", file=target)


def _print_update_result(result: dict[str, Any]) -> None:
    if result.get("check_only"):
        current = result.get("current_version", "unknown")
        latest = result.get("latest_version")
        kind = result.get("install_kind", "unknown")
        if result.get("update_available") and latest:
            print(f"Update available: agent-autofill {current} -> {latest} ({kind})")
            print(f"Upgrade: {result['upgrade_command']}")
        elif latest:
            print(f"agent-autofill {current} is up to date (latest: {latest}, install: {kind}).")
        else:
            print(f"Could not check for updates. Installed version is {current} ({kind}).")
        return

    if result.get("action_required"):
        print(f"Upgrade with {result['upgrade_command']}")
        return
    elif result.get("ok"):
        print(f"agent-autofill updated ({result.get('install_kind', 'unknown')}).")
    else:
        print(f"Update failed: {result.get('error', 'unknown error')}")

    for step in result.get("steps", []):
        if step.get("skipped"):
            state = "SKIPPED"
        elif step.get("ok"):
            state = "OK"
        else:
            state = "FAILED"
        print(f"- {step.get('step', 'step')}: {state}")

    if result.get("ok"):
        if result.get("mcp_reload_hint"):
            print(f"Next: {result['mcp_reload_hint']}")
        if result.get("chrome_extension_hint"):
            print(f"Extension: {result['chrome_extension_hint']}")


def _print_fix(message: str) -> None:
    """Print a concrete recovery action without exposing exception details."""

    print(f"Fix: {message}")


def _print_onboarding_banner() -> None:
    _print_box(
        "Agent Autofill · first run",
        "Task-first local setup — no permissions requested upfront.",
        "0. Safe sandbox demo (0 permissions, memory-only)",
        "1. Local encrypted vault & macOS Login Keychain (vault:v1)",
        "2. Optional Chrome address import (0 TCC; password sync opt-in)",
        "3. Optional Messages 2FA (zero-FDA Messages.app + FMU Accessibility)",
        "4. Optional Mail (Gmail / IMAP / Thunderbird — no Apple Mail or Contacts)",
        "5. Optional AI Agent MCP & loopback fill bridge",
        "Press Ctrl-C at any prompt to cancel safely.",
    )


def _select_setup_profile(explicit_profile: str | None) -> str:
    """Choose a Chrome profile without silently selecting the first one."""

    if explicit_profile:
        return explicit_profile
    profiles = discover_profiles()
    if profiles:
        print("Detected Chrome profiles (choose one explicitly; values are not read yet):")
        for index, profile in enumerate(profiles, start=1):
            print(f"  {index}. {profile}")
        choice = input("Chrome profile number or path (blank to skip): ").strip()
        if not choice:
            return ""
        if choice.isdigit():
            selected = int(choice)
            if 1 <= selected <= len(profiles):
                return str(profiles[selected - 1])
            raise SystemExit("Choose one of the listed Chrome profile numbers")
        return choice
    return input("Chrome profile directory (blank to skip): ").strip()


def _default_setup_profile(explicit_profile: str | None) -> str:
    """Return Chrome's Default profile, with no secondary-profile fallback."""

    try:
        if explicit_profile is None and not discover_profiles():
            return ""
        if explicit_profile is not None:
            candidate = Path(explicit_profile).expanduser()
            if re.fullmatch(r"Profile \d+", candidate.name):
                if not candidate.is_dir():
                    raise ChromeImportError(
                        f"Chrome Default profile directory not found: {candidate}"
                    )
                return str(candidate)
        return str(default_profile(explicit_profile))
    except ChromeImportError as exc:
        if explicit_profile:
            raise SystemExit(str(exc)) from exc
        print(f"Chrome seed skipped: {exc}")
        return ""


def _demo_snapshot() -> dict[str, object]:
    """Build a synthetic, memory-only status projection for first-run tours.

    The demo deliberately uses the real broker and metadata projections while
    keeping its store in SQLite memory.  It never opens the user's database,
    Keychain, browser profile, mailbox, or Messages database.
    """

    demo_store = Store(":memory:", key=b"d" * 32)
    try:
        demo_broker = Broker(demo_store)
        demo_broker.put_profile(
            "display_name",
            "identity",
            "Display name",
            "Synthetic Demo User",
            provenance={"source": "synthetic-demo"},
        )
        demo_broker.put_credential(
            "example-login",
            "Example account",
            "https://example.test",
            "demo@example.test",
            "synthetic-password",
            provenance={"source": "synthetic-demo"},
        )
        demo_token = demo_broker.create_agent("demo-agent")
        demo_broker.grant(
            "demo-agent",
            "profile.read",
            "display_name",
            "https://example.test",
            "demo walkthrough",
            600,
        )
        grants = demo_broker.list_grants()
        agents = demo_broker.list_agents()
        snapshot: dict[str, object] = {
            "status": "ready",
            "next_action": "Exit demo and run `agent-autofill start` for your local vault",
            "broker": {
                "status": "ready",
                "summary": "Synthetic encrypted broker opened in memory",
            },
            "keychain": {
                "status": "demo",
                "summary": "Skipped in demo; no operating-system credential store was opened",
            },
            "stored": {
                "sources": 0,
                "profile_fields": len(demo_broker.list_profile_fields()),
                "profile_groups": len(demo_broker.list_profile_groups()),
                "credentials": len(demo_broker.list_credentials()),
                "financial_records": len(demo_broker.list_financial_records()),
                "agents": len(agents),
                "active_grants": sum(bool(item.get("active")) for item in grants),
                "recent_activity": 0,
            },
            "sources": {"configured": 0, "ready": 0, "needs_attention": 0, "items": []},
            "agents": {
                "configured": len(agents),
                "revoked": sum(bool(item.get("revoked")) for item in agents),
            },
            "grants": {
                "active": sum(bool(item.get("active")) for item in grants),
                "expired": 0,
                "expiring_24h": 0,
                "invalid_expiry": 0,
                "revoked": 0,
            },
            "attention": [],
            "local_sources": {
                "chrome_profiles": 0,
                "chrome_status": "skipped",
                "messages_status": "skipped",
            },
        }
        demo: dict[str, Any] = {
            "synthetic": True,
            "database": "memory-only",
            "next_action": "Exit demo and run `agent-autofill start` for your local vault",
        }
        snapshot["demo"] = demo
        from .server import _call
        from .service import BrokerError

        request = {
            "agent_id": "demo-agent", "agent_token": demo_token,
            "field_ids": ["display_name"], "target_origin": "https://example.test",
            "purpose": "demo walkthrough",
        }
        _call(demo_broker, "request_profile_fields", dict(request))
        demo_broker.grant(
            "demo-agent", "credential.use", "example-login",
            "https://example.test", "demo walkthrough", 600,
        )
        handoff = _call(demo_broker, "request_credential", {
            "agent_id": "demo-agent", "agent_token": demo_token,
            "delivery": "extension", "credential_id": "example-login",
            "target_origin": "https://example.test", "purpose": "demo walkthrough",
        })
        demo_broker.consume_credential_handle(
            handoff["handle"], "demo-agent", "https://example.test"
        )
        demo_broker.revoke_agent("demo-agent")
        try:
            _call(demo_broker, "request_profile_fields", dict(request))
        except BrokerError:
            revoked = True
        else:
            raise RuntimeError("Synthetic revocation check failed")
        demo["walkthrough"] = [
            {"step": "Read an approved profile field through the agent tool", "passed": True},
            {"step": "Deliver a login through a one-time browser handoff", "passed": True},
            {"step": "Revoke the agent and verify the next read is denied", "passed": revoked},
        ]
        demo["scope"] = "Synthetic broker/tool checks; no browser was filled"
        demo["status_snapshot"] = "Before walkthrough; the demo agent is revoked at the end"
        return snapshot
    finally:
        demo_store.db.close()


def _sync_connector_test_seams() -> None:
    """Keep legacy CLI monkeypatch/import seams working after extraction."""

    setattr(_connector_flows, "IMAPEmailAdapter", IMAPEmailAdapter)  # noqa: B010 - replaceable test seam


def _configure_imap(*args: Any, **kwargs: Any) -> dict:
    _sync_connector_test_seams()
    return _configure_imap_impl(*args, **kwargs)


def _configure_gmail(*args: Any, **kwargs: Any) -> dict:
    _sync_connector_test_seams()
    return _configure_gmail_impl(*args, **kwargs)


def _test_saved_imap(*args: Any, **kwargs: Any) -> dict:
    _sync_connector_test_seams()
    return _connector_flows._test_saved_imap(*args, **kwargs)


def _import_thunderbird(*args: Any, **kwargs: Any) -> list[dict]:
    return _import_thunderbird_impl(*args, **kwargs)


def _store(path: str, keyring: KeyringProvider | None = None) -> Store:
    if keyring is None:
        keyring = KeyringProvider()
    return Store(
        path,
        key_provider=keyring,
        key_name=Path(path).expanduser().absolute().as_posix(),
    )


def _broker(path: str) -> Broker:
    effective_path = default_database_path(
        None if path == "agent-autofill.sqlite3" else path
    )
    keyring = KeyringProvider()
    broker = Broker(_store(str(effective_path), keyring))
    setattr(broker, "_keyring_provider", keyring)  # noqa: B010 - CLI-only diagnostic hook
    return broker


def _keyring_for(broker: Broker) -> KeyringProvider:
    provider = getattr(broker, "_keyring_provider", None)
    return provider if provider is not None else KeyringProvider()


def _interactive_profile(broker: Broker, args: argparse.Namespace) -> bool:
    """Collect one profile value without placing it in shell arguments."""

    existing = broker.store.get("profile", args.field_id)
    metadata = next(
        (
            item
            for item in broker._iter_profile_fields()
            if item.get("field_id") == args.field_id
        ),
        None,
    )
    if args.profile_command == "edit" and existing is None:
        raise SystemExit(f"No saved profile field named {args.field_id}")
    if args.profile_command == "add" and existing is not None:
        raise SystemExit(
            f"Profile field {args.field_id} already exists; use profile edit to replace it"
        )
    current = metadata or {}
    category = (args.category if args.category is not None else "") or str(
        current.get("category", "custom")
    )
    supplied_display_name = args.display_name
    if supplied_display_name is None:
        supplied_display_name = getattr(args, "display_name_arg", None)
    display_name = (supplied_display_name if supplied_display_name is not None else "") or str(
        current.get("display_name", args.field_id)
    )
    sensitivity = (args.sensitivity if args.sensitivity is not None else "") or str(
        current.get("sensitivity", "normal")
    )
    category = input(f"Category [{category}]: ").strip() or category
    display_name = input(f"Display name [{display_name}]: ").strip() or display_name
    sensitivity = input(f"Sensitivity [{sensitivity}]: ").strip() or sensitivity
    origins = list(args.origin or current.get("allowed_origins", []))
    purposes = list(args.purpose or current.get("allowed_purposes", []))
    if not args.origin:
        raw_origins = input(
            "Allowed origins (comma-separated, blank for none) "
            f"[{', '.join(origins)}]: "
        ).strip()
        if raw_origins:
            origins = [item.strip() for item in raw_origins.split(",") if item.strip()]
    if not args.purpose:
        raw_purposes = input(
            "Allowed purposes (comma-separated, blank for none) "
            f"[{', '.join(purposes)}]: "
        ).strip()
        if raw_purposes:
            purposes = [item.strip() for item in raw_purposes.split(",") if item.strip()]

    if args.profile_command == "edit":
        value = getpass.getpass(
            "New profile value (leave blank to keep the encrypted value; not echoed): "
        )
        has_new_value = bool(value)
    else:
        value = getpass.getpass("Profile value (not echoed): ")
        has_new_value = True
    proposal = {
        "action": "replace" if existing is not None else "store",
        "field_id": args.field_id,
        "category": category,
        "display_name": display_name,
        "sensitivity": sensitivity,
        "allowed_origins": origins,
        "allowed_purposes": purposes,
        "value": "new value supplied" if has_new_value else "existing value retained",
    }
    print("Proposed encrypted local profile field (value omitted):")
    print(json.dumps(proposal, indent=2))
    if input("Store this profile field locally? [y/N] ").strip().lower() != "y":
        print("Profile storage cancelled; no record was written.")
        return False
    if not has_new_value:
        assert isinstance(existing, dict)
        value = str(existing.get("value") or "")
    broker.put_profile(
        args.field_id,
        category,
        display_name,
        value,
        sensitivity,
        origins,
        purposes,
        provenance={"source": "local-cli"},
    )
    print(f"Stored profile field {args.field_id} (value remains encrypted and omitted from listings).")
    return True


def _cmd_signing(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from . import signing

    return signing.run(
        Path(args.binary) if args.binary else None,
        setup=args.command == "setup-signing",
        requested=args.identity,
    )


def _cmd_update(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .update import run_update

    result = run_update(
        check_only=args.check,
        resync_setup=not args.no_setup,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_update_result(result)
    return 0 if result.get("ok") else 1


def _cmd_plugin_setup(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .plugin_setup import run_plugin_setup_args

    return run_plugin_setup_args(args, db_path=args.db, error_fn=parser.error)


def _cmd_review_agent(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .agent_onboarding import run

    return run(args)


def _cmd_review(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .review import (
        ReviewSession,
        create_trial,
        make_server,
        resume_trial,
        sample_trial,
    )

    try:
        trial_path = None
        if args.resume:
            trial_path = args.resume.resolve()
            store = resume_trial(trial_path)
        elif args.profile_snapshot:
            source = None if args.db == "agent-autofill.sqlite3" else args.db
            store, trial_path = create_trial(source)
        else:
            store = sample_trial()
        server, url = make_server(ReviewSession(store), port=args.port)
    except Exception:  # noqa: BLE001 - setup errors may include private provider details
        raise SystemExit(
            "Could not start the isolated review. Check Keychain access and the selected trial/source. Your live vault is unchanged."
        ) from None
    print(json.dumps({"url": url, "trial_path": str(trial_path) if trial_path else None, "mode": "isolated trial"}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.db.close()
    return 0


def _cmd_serve(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .server import main as serve_main

    server_args = ["--profile", args.profile]
    if args.service:
        server_args.extend(["--service", args.service])
        if args.db != "agent-autofill.sqlite3":
            server_args.extend(["--db", args.db])
    else:
        server_args.extend(
            [
                "--db",
                args.db,
                "--key-name",
                Path(args.db).expanduser().absolute().as_posix(),
            ]
        )
    try:
        serve_main(server_args)
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    return 0


def _cmd_connect(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .local import connect_service

    path = None if args.db == "agent-autofill.sqlite3" else args.db
    try:
        connection = connect_service(args.service, path)
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    try:
        print(
            json.dumps(
                {
                    "service": connection.service_name,
                    "agent_id": connection.agent_id,
                    "database": str(connection.database_path),
                    "paired": True,
                },
                indent=2,
            )
        )
    finally:
        connection.close()
    return 0


def _cmd_mcp_install(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .local import connect_service
    from .mcp_config import MCP_CONFIG_PATHS, mcp_command, write_mcp_config

    service_name = (args.service or args.client).strip()
    target_path = (args.config_path or Path.home() / MCP_CONFIG_PATHS[args.client]).expanduser()
    db_arg = None if args.db == "agent-autofill.sqlite3" else args.db
    server_command, server_args = mcp_command(service_name, use_installed_bin=True, db_path=db_arg)
    entry = {
        "command": server_command,
        "args": server_args,
    }
    server_key = "mcp_servers" if args.client == "codex" else "mcpServers"
    result = {
        "client": args.client,
        "service": service_name,
        "config_path": str(target_path),
        "written": args.write,
        server_key: {"agent-autofill": entry},
    }
    if not args.write:
        print(json.dumps(result, indent=2))
        return 0
    try:
        connection = connect_service(service_name, db_arg)
        connection.close()
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    try:
        write_mcp_config(args.client, target_path, server_command, server_args)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Could not merge MCP config: {target_path}") from exc
    print(json.dumps(result, indent=2))
    _print_tty_star_hint(sys.stderr)
    return 0


def _cmd_pair_browser(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .fill_server import pair_browser

    print("This extension session may discover approved login requests for this agent for eight hours.")
    code = getpass.getpass("Pairing code from the extension (not echoed): ")
    try:
        pair_browser(_broker(args.db), args.agent_id, args.extension_id, code)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    print("Browser session paired. Refresh requests in the extension.")
    return 0


def _cmd_fill_server(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .fill_server import serve as fill_serve

    print(extension_install_hint(), file=sys.stderr)
    try:
        fill_serve(_broker(args.db), args.host, args.port)
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    return 0


def _cmd_demo(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    snapshot = _demo_snapshot()
    if args.json:
        print(json.dumps(snapshot, indent=2, sort_keys=True))
    else:
        _print_box(
            "✦ Agent Autofill · safe demo",
            "Synthetic values only; this run is memory-only.",
            "No user database, Keychain, browser, mailbox, or Messages data was opened.",
        )
        _print_status(snapshot, "Agent Autofill demo")
        demo = cast(dict[str, Any], snapshot["demo"])
        for step in demo["walkthrough"]:
            print(f"Passed: {step['step']}")
        print(demo["scope"])
        _print_next("agent-autofill start")
        _print_tty_star_hint()
    return 0


def _cmd_email_test_thunderbird(_parser_obj: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    try:
        profile = Path(args.profile).expanduser() if args.profile else discover_profile()
        test_run = test_profile(profile, account_ids=args.account_id)
    except ThunderbirdError as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(test_run.public_dict(), indent=2))
    return 0


def _cmd_init(_broker_obj: Broker, args: argparse.Namespace) -> int:
    print(f"Initialized encrypted broker database at {Path(args.db).absolute()}")
    return 0


def _cmd_policy(broker: Broker, args: argparse.Namespace) -> int:
    if args.policy_command != "form-submission":
        raise SystemExit("Unknown policy command")
    policy = (
        set_form_submission_policy(broker, args.confirmation)
        if args.confirmation
        else get_form_submission_policy(broker)
    )
    result = {
        **policy.to_dict(),
        "requires_confirmation_for_financial": policy.requires_confirmation(
            financial=True
        ),
        "requires_confirmation_for_ordinary": policy.requires_confirmation(
            financial=False
        ),
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            "Form submission policy: "
            f"{policy.confirmation}; financial confirmation is always required."
        )
    return 0


def _cmd_profile(broker: Broker, args: argparse.Namespace) -> int:
    if args.profile_command == "set":
        broker.put_profile(
            args.field_id,
            args.category,
            args.display_name,
            args.value,
            args.sensitivity,
            args.origin,
            args.purpose,
        )
        print(f"Stored profile field {args.field_id}")
    elif args.profile_command in {"add", "edit"}:
        _interactive_profile(broker, args)
    else:
        print(
            json.dumps(
                broker.list_profile_fields(
                    category=args.category,
                    query=args.query,
                    limit=args.limit,
                    offset=args.offset,
                ),
                indent=2,
            )
        )
    return 0


def _cmd_grant(broker: Broker, args: argparse.Namespace) -> int:
    g = broker.grant(
        args.agent_id,
        args.operation,
        args.resource_scope,
        args.origin,
        args.purpose,
        args.expires_in,
    )
    print(json.dumps(g.__dict__, indent=2))
    return 0


def _cmd_grant_email(broker: Broker, args: argparse.Namespace) -> int:
    positional_all = args.recipient == "all"
    if args.all and positional_all:
        raise SystemExit("grant-email cannot combine RECIPIENT=all with --all")
    if not args.all and not positional_all and not args.recipient:
        raise SystemExit("grant-email requires exactly one of RECIPIENT or --all")
    if args.all or positional_all:
        g = broker.grant_email_all(
            args.agent_id,
            args.operation,
            args.origin,
            args.purpose,
            args.expires_in,
        )
    else:
        g = broker.grant_email_recipient(
            args.agent_id,
            args.operation,
            args.recipient,
            args.origin,
            args.purpose,
            args.expires_in,
        )
    print(json.dumps(g.__dict__, indent=2))
    if args.operation in {"email.otp", "email.verification_link"}:
        response_name = (
            "an authentication code"
            if args.operation == "email.otp"
            else "a verification link"
        )
        prompt = f"Consent required before requesting {response_name}: confirm "
        if args.operation == "email.verification_link":
            print(prompt + "the exact recipient, mailbox, target origin, purpose, and freshness window.")
            print(
                "Next step (authenticated MCP): "
                "request_verification_link_for_recipient(recipient, target_origin, "
                "purpose, max_age_seconds=300)."
            )
        else:
            print(prompt + "the exact recipient, mailbox, and freshness window.")
            print(
                "Next step (authenticated MCP): request_auth_code_for_recipient("
                "recipient, max_age_seconds=300, "
                "target_origin='https://service.example', origin_policy='target-origin')."
            )
            print(
                "Verification-link flows use the separate "
                "request_verification_link_for_recipient operation and "
                "email.verification_link grant."
            )
        print(
            "The scoped response is transient; this CLI does not print or store "
            + ("the authentication code." if args.operation == "email.otp" else "the verification URL.")
        )
    return 0


def _cmd_email_match(broker: Broker, args: argparse.Namespace) -> int:
    matches = _safe_email_match_metadata(
        broker.match_email_sources(args.recipient)
    )
    print(json.dumps(matches, indent=2))
    if matches:
        print(
            "Matched mailbox metadata only. Continue with explicit recipient, "
            "origin, and purpose consent before requesting a verification link."
        )
    else:
        print("No configured mailbox metadata matched; no verification link requested.")
    return 0


def _cmd_grant_site(broker: Broker, args: argparse.Namespace) -> int:
    legacy_operation = (
        args.operation if getattr(args, "_operation_explicit", False) else None
    )
    _configure_site_grants(
        broker,
        args.agent_id,
        args.target_origin,
        args.purpose,
        legacy_operation,
        args.username,
        args.expires_in,
        delivery=args.delivery,
    )
    return 0


def _cmd_revoke_agent(broker: Broker, args: argparse.Namespace) -> int:
    broker.revoke_agent(args.agent_id)
    print(f"Revoked grants for {args.agent_id}")
    return 0


def _cmd_agent_create(broker: Broker, args: argparse.Namespace) -> int:
    token = broker.create_agent(args.agent_id)
    print(
        f"Agent {args.agent_id} created. Save this token; it will not be shown again:\n{token}"
    )
    return 0


def _cmd_agents(broker: Broker, _args: argparse.Namespace) -> int:
    print(json.dumps(broker.list_agents(), indent=2))
    return 0


def _cmd_otp_alias(broker: Broker, args: argparse.Namespace) -> int:
    from .service import BrokerError

    if args.action == "add":
        try:
            broker.add_otp_alias(args.origin, args.sender_domain, args.brand)
        except BrokerError as exc:
            raise SystemExit(str(exc)) from None
    else:
        print(json.dumps(broker.list_otp_aliases(), indent=2))
    return 0


def _cmd_credentials(broker: Broker, args: argparse.Namespace) -> int:
    if args.action == "add-totp":
        from .service import BrokerError

        if not args.credential_id:
            raise SystemExit("--credential-id is required")
        uri = getpass.getpass("Authenticator URI or Base32 key (hidden): ").strip()
        if "://" not in uri:
            uri = "otpauth://totp/Local?secret=" + uri.replace(" ", "")
        try:
            broker.add_totp(args.credential_id, uri)
        except BrokerError as exc:
            raise SystemExit(str(exc)) from None
        print("Authenticator saved")
        return 0
    print(
        json.dumps(
            broker.list_credentials(
                query=args.query,
                target_origin=args.target_origin,
                username_hint=args.username_hint,
                limit=args.limit,
                offset=args.offset,
            ),
            indent=2,
        )
    )
    return 0


def _cmd_password_generate(broker: Broker, args: argparse.Namespace) -> int:
    from .service import BrokerError

    issue_handle = bool(args.agent_id)
    if args.agent_id:
        _setup_validate_agent(broker, args.agent_id)
    try:
        generated = broker.generate_credential_local(
            args.origin,
            args.username,
            agent_id=args.agent_id or "local-admin",
            name=args.name,
            record_id=args.record_id,
            target_origin=args.target_origin,
            purpose=args.purpose,
            allowed_origins=args.allowed_origins or None,
            allowed_purposes=args.allowed_purposes or None,
            note=args.note,
            overwrite=args.overwrite,
            length=args.length,
            include_uppercase=not args.no_uppercase,
            include_lowercase=not args.no_lowercase,
            include_digits=not args.no_digits,
            include_symbols=not args.no_symbols,
            symbols=args.symbols,
            exclude_ambiguous=args.exclude_ambiguous,
            issue_fill_handle=issue_handle,
            expires_in=args.expires_in,
            fill_mode=args.fill_mode,
            dual_save_chrome=not args.no_chrome_dual_save,
        )
    except BrokerError as exc:
        raise SystemExit(str(exc)) from exc
    if args.agent_id and not broker._is_trusted_local(args.agent_id):
        handoff = generated.get("fill_handoff") or {}
        broker.grant(
            args.agent_id,
            "credential.use",
            generated["credential_id"],
            handoff.get("target_origin") or generated["origin"],
            handoff.get("purpose") or args.purpose,
            args.expires_in,
        )
    print(json.dumps(generated, indent=2))
    return 0


def _cmd_financial_records(broker: Broker, args: argparse.Namespace) -> int:
    hints = {
        key: value
        for key, value in {
            "network": args.network,
            "last4": args.last4,
            "expiration_month": args.expiration_month,
            "expiration_year": args.expiration_year,
        }.items()
        if value is not None
    }
    is_default_filter = True if args.default else None
    records = (
        broker.match_financial_records(
            kind=args.kind, matching_hints=hints,
            card_suffix=args.card_suffix, query=args.query,
            is_default=is_default_filter,
        )
        if args.kind or hints or args.card_suffix
        else broker.list_financial_records(
            query=args.query,
            limit=args.limit,
            offset=args.offset,
            is_default=is_default_filter,
        )
    )
    if args.kind or hints or args.card_suffix:
        if args.offset < 0:
            raise SystemExit("offset must be nonnegative")
        records = records[args.offset: args.offset + max(1, min(args.limit, 100))]
    print(json.dumps(records, indent=2))
    return 0


def _cmd_payment_card_add(broker: Broker, args: argparse.Namespace) -> int:
    _configure_payment_card(
        broker,
        args.record_id,
        args.display_name,
        network=args.network,
        hint=args.hint,
        institution=args.institution,
        is_default=args.default,
        expiration_month=args.expiration_month,
        expiration_year=args.expiration_year,
        cardholder_name=args.cardholder_name,
        billing_postal_code=args.billing_postal_code,
        allowed_origins=args.origin,
        allowed_purposes=args.purpose,
    )
    return 0


def _cmd_payment_card_edit(broker: Broker, args: argparse.Namespace) -> int:
    _edit_payment_card_metadata(broker, args)
    return 0


def _cmd_record_delete(broker: Broker, args: argparse.Namespace) -> int:
    broker.delete_record(args.record_type, args.record_id)
    print(f"Deleted {args.record_type} record {args.record_id}")
    return 0


def _cmd_sources(broker: Broker, args: argparse.Namespace) -> int:
    print(
        json.dumps(
            broker.list_sources(
                kind=args.kind,
                query=args.query,
                limit=args.limit,
            ),
            indent=2,
        )
    )
    return 0


def _cmd_source_remove(broker: Broker, args: argparse.Namespace) -> int:
    config = broker.store.get("connection", args.source_id)
    if config and config.get("secret_name"):
        try:
            _keyring_for(broker).delete_secret(config["secret_name"])
        except Exception as exc:
            raise SystemExit(
                "Could not remove Keychain secret; source remains configured"
            ) from exc
    broker.remove_source(args.source_id)
    print(f"Removed source {args.source_id}")
    return 0


def _cmd_email_add(broker: Broker, args: argparse.Namespace) -> int:
    keyring = _keyring_for(broker)
    secret = getpass.getpass(
        f"IMAP {'OAuth2 token' if args.oauth2 else 'password'} for {args.username}@{args.host} (stored in Keychain): "
    )
    config = _configure_imap(
        broker,
        args.db,
        args.account_id,
        args.host,
        args.username,
        args.port,
        args.mailbox,
        secret,
        args.oauth2,
        args.label,
        keyring,
    )
    print(
        "Configured read-only IMAP source "
        f"{config['source_id']} ({config['host']}:{config['port']}/"
        f"{config['mailbox']}, {config['username']}, {config['auth_kind']})"
    )
    return 0


def _cmd_email_add_gmail(broker: Broker, args: argparse.Namespace) -> int:
    config = _configure_gmail(
        broker,
        args.db,
        args.account_id,
        args.username,
        args.client_secrets,
        args.mailbox,
        args.label,
        _keyring_for(broker),
        client_from=getattr(args, "client_from", None),
    )
    print(
        "Configured read-only Gmail API source "
        f"{config['source_id']} ({config['host']}/"
        f"{config['mailbox']}, {config['username']}, {config['auth_kind']})"
    )
    return 0


def _cmd_email_reconnect_gmail(broker: Broker, args: argparse.Namespace) -> int:
    config = _connector_flows._reconnect_gmail(
        broker, args.db, args.account_id, _keyring_for(broker),
    )
    print(f"Reconnected read-only Gmail source {config['source_id']}")
    return 0


def _cmd_email_test(broker: Broker, args: argparse.Namespace) -> int:
    config = _test_saved_imap(broker, args.account_id, _keyring_for(broker))
    provider = "Gmail API" if config.get("kind") == "gmail" else "IMAP"
    endpoint = config["host"]
    if config.get("kind") != "gmail":
        endpoint += f":{config.get('port', 993)}"
    print(
        f"Read-only {provider} source is reachable "
        f"{config['source_id']} ({endpoint}/"
        f"{config.get('mailbox', 'INBOX')}, {config['username']}, "
        f"{config.get('auth_kind', 'password')})"
    )
    return 0


def _cmd_email_import_thunderbird(broker: Broker, args: argparse.Namespace) -> int:
    try:
        profile = Path(args.profile).expanduser() if args.profile else discover_profile()
        imported = _import_thunderbird(
            broker,
            args.db,
            profile,
            args.account_id,
            _keyring_for(broker),
            confirm_import=args.confirm_import,
        )
    except ThunderbirdError as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps({"accounts": imported}, indent=2))
    return 0


def _cmd_messages_add(broker: Broker, args: argparse.Namespace) -> int:
    from .messages_adapter import MacMessagesAdapter, MessagesUnavailable

    broker.store.put(
        "connection",
        args.source_id,
        {
            "source_id": args.source_id,
            "kind": "messages",
            "label": args.label,
            "database": args.database,
            "backend": args.backend,
        },
    )
    broker.add_source(args.source_id, "messages", args.label)
    print(f"Configured read-only Messages source {args.source_id}")
    try:
        check = MacMessagesAdapter(
            args.database, backend=args.backend
        ).check_connection()
        print(
            f"Messages read-only check passed (backend: {check.get('backend', args.backend)})."
        )
    except MessagesUnavailable as exc:
        print(f"Warning: {exc}")
        print(f"Fix: {exc.next_action}")
    return 0


def _cmd_messages_test(broker: Broker, args: argparse.Namespace) -> int:
    from .messages_adapter import MacMessagesAdapter, MessagesUnavailable

    config = broker.store.get("connection", args.source_id)
    if not isinstance(config, dict) or config.get("kind") != "messages":
        raise SystemExit(
            f"No saved Messages source named {args.source_id}; run 'agent-autofill messages-add' first"
        )
    try:
        check = MacMessagesAdapter(
            config.get("database"),
            backend=config.get("backend", "auto"),
        ).check_connection()
    except MessagesUnavailable as exc:
        raise SystemExit(f"{exc}\nFix: {exc.next_action}") from exc
    print(
        json.dumps(
            {
                "source_id": config.get("source_id", args.source_id),
                "kind": "messages",
                "label": config.get("label") or args.source_id,
                "backend": check.get("backend", config.get("backend", "auto")),
                "status": "ready",
            },
            indent=2,
        )
    )
    return 0


def _cmd_audit(broker: Broker, _args: argparse.Namespace) -> int:
    print(json.dumps(broker.store.audits(), indent=2))
    return 0


def _cmd_grants(broker: Broker, _args: argparse.Namespace) -> int:
    print(json.dumps(broker.list_grants(), indent=2))
    return 0


def _cmd_quickstart(broker: Broker, args: argparse.Namespace) -> int:
    _print_status(_status_snapshot(broker, args.task), "Agent Autofill quickstart", as_json=args.json)
    if not args.json:
        _print_next("agent-autofill start (or `profile add` for one field)")
    return 0


def _cmd_import(broker: Broker, args: argparse.Namespace) -> int:
    from .importers import import_exports

    try:
        report = import_exports(args.source, args.files, broker, confirmed=args.confirm)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    print(json.dumps(report, sort_keys=True))
    return 0


def _check_binary_drift(args: argparse.Namespace) -> int:
    import shutil
    import subprocess

    from . import __version__

    binary = shutil.which("agent-autofill-rs") or str(Path.home() / ".local/bin/agent-autofill-rs")
    try:
        output = subprocess.run([binary, "--version"], capture_output=True, text=True,
                                timeout=5, check=True).stdout
        match = re.match(r"agent-autofill-rs (\d+\.\d+\.\d+(?:[-+][\w.-]+)?)\s*$",
                         output, re.MULTILINE)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        match = None
    version = match.group(1) if match else None
    status = "ok" if version == __version__ else "mismatch" if version else "unavailable"
    if args.json:
        print(json.dumps({"binary_drift": status, "python_version": __version__,
                          "rust_version": version}))
    else:
        prefix = "" if status == "ok" else f"Warning: binary {status}. "
        print(f"{prefix}Python {__version__}, agent-autofill-rs {version or 'unavailable'}")
    return int(args.strict and status != "ok")


def _cmd_doctor(broker: Broker, args: argparse.Namespace) -> int:
    snapshot = _status_snapshot(broker, args.task)
    _print_status(snapshot, "Agent Autofill doctor", as_json=args.json)
    if getattr(args, "strict", False) and snapshot.get("status") != "ready":
        return 1
    return 0


def _cmd_inbox(broker: Broker, _args: argparse.Namespace) -> int:
    print(
        json.dumps(
            {
                "sources": broker.list_sources(),
                "profile_fields": broker.list_profile_fields(),
                "profile_groups": broker.list_profile_groups(),
                "credentials": broker.list_credentials(),
                "financial_records": broker.list_financial_records(),
                "grants": broker.list_grants(),
                "recent_audit": broker.store.audits()[-20:],
            },
            indent=2,
        )
    )
    return 0


def _cmd_data(broker: Broker, args: argparse.Namespace) -> int:
    snapshot = _status_snapshot(broker)
    if args.json:
        print(
            json.dumps(
                {
                    "stored": snapshot["stored"],
                    "sources": snapshot["sources"],
                    "profile_fields": broker.list_profile_fields(),
                    "credentials": broker.list_credentials(),
                    "financial_records": broker.list_financial_records(),
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _print_status(snapshot, "Agent Autofill data")
        _print_next("agent-autofill inbox-web for the local review dashboard")
    return 0


def _cmd_access(broker: Broker, args: argparse.Namespace) -> int:
    grants = broker.list_grants()
    agents = broker.list_agents()
    if args.json:
        print(
            json.dumps(
                {"agents": agents, "grants": grants},
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _print_box(
            "✦ Access review",
            f"{len(agents)} agent identities · "
            f"{sum(bool(item.get('active')) for item in grants)} active grants",
            "Values, tokens, and secrets are omitted.",
        )
        print(json.dumps({"agents": agents, "grants": grants}, indent=2))
        print("trusted-local-read: ongoing reads until the agent is revoked; not limited to one task.")
        print("grant-required: only operations covered by an active matching grant.")
        print("Revocation stops future broker reads; existing website sessions and delivered values remain.")
        _print_next("agent-autofill revoke-agent AGENT_ID to stop an agent's access")
    return 0


def _cmd_inbox_web(broker: Broker, args: argparse.Namespace) -> int:
    from .inbox import serve

    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("inbox-web only permits loopback hosts")
    serve(broker, args.host, args.port)
    return 0


def _cmd_chrome(broker: Broker, args: argparse.Namespace) -> int:
    profile_dir = _default_setup_profile(args.profile_dir)
    if not profile_dir:
        raise SystemExit("Chrome Default profile is required for this command")
    if args.chrome_command == "password-manager":
        if args.preview:
            print(
                json.dumps(
                    preview_chrome_password_manager(profile_dir, broker),
                    indent=2,
                )
            )
            return 0
        if not args.confirm_import:
            raise SystemExit(
                "Refusing Chrome Password Manager sync: re-run with --confirm-import"
            )
        print(
            json.dumps(
                sync_chrome_password_manager(
                    profile_dir,
                    broker,
                    approved=True,
                    remove_stale=args.remove_stale,
                ),
                indent=2,
            )
        )
        return 0
    if args.chrome_command == "passwords-status":
        try:
            print(
                json.dumps(
                    chrome_password_sync_status(
                        profile_dir,
                        broker,
                        update_vault=not args.no_update,
                    ),
                    indent=2,
                )
            )
        except ChromeImportError as exc:
            raise SystemExit(str(exc)) from exc
        return 0
    if args.chrome_command == "passwords-export":
        if not args.confirm_export:
            raise SystemExit(
                "Refusing Chrome password export: re-run with --confirm-export"
            )
        try:
            print(
                json.dumps(
                    export_chrome_password_csv(
                        profile_dir,
                        broker,
                        output_path=args.output,
                        credential_ids=args.credential_id,
                        pending_only=not args.all,
                        approved=True,
                    ),
                    indent=2,
                )
            )
        except ChromeImportError as exc:
            raise SystemExit(str(exc)) from exc
        return 0
    if args.chrome_command == "payment-cards":
        try:
            if args.preview:
                print(
                    json.dumps(
                        preview_chrome_payment_cards(profile_dir, broker),
                        indent=2,
                    )
                )
                return 0
            if not args.confirm_import:
                raise SystemExit(
                    "Refusing Chrome payment card sync: re-run with --confirm-import"
                )
            print(
                json.dumps(
                    sync_chrome_payment_cards(
                        profile_dir,
                        broker,
                        approved=True,
                        record_ids=args.record_id,
                        default_record_id=args.default_card,
                        set_default=args.default,
                        hint=args.hint,
                        institution=args.institution,
                        display_name=args.display_name,
                    ),
                    indent=2,
                )
            )
        except ChromeImportError as exc:
            raise SystemExit(str(exc)) from exc
        return 0
    if args.password_csv and not args.allow_password_import:
        raise SystemExit(
            "Refusing password import: re-run with --allow-password-import after confirming the CSV is user-exported"
        )
    result = cold_start(profile_dir, broker, args.password_csv, review=_review_chrome_rows)
    print(json.dumps(result, indent=2))
    return 0


def _review_chrome_rows(labels: list[str]) -> list[int]:
    if not labels:
        print("No Chrome rows to import.")
        return []
    print("Review the Chrome rows available to import into your local vault.")
    print("Matching records will be replaced. Field values and passwords stay hidden.")
    numbers = tuple(str(index) for index in range(1, len(labels) + 1))
    for number, label in zip(numbers, labels):
        print(f"  {number}. {label}")
    choice = input(
        "Enter reviewed row numbers to import (comma-separated), "
        "type IMPORT ALL for every listed row, or press Enter to skip: "
    ).strip()
    if choice == "IMPORT ALL":
        return list(range(len(labels)))
    return [
        int(number) - 1
        for number in _setup_parse_selection(choice, "Chrome row numbers", numbers)
    ]


def _cmd_setup(broker: Broker, args: argparse.Namespace) -> int:
    if args.command in {"start", "onboard"}:
        _print_onboarding_banner()
    agent_id = input(
        "Agent identity to authorize (blank to configure later): "
    ).strip()
    if agent_id and broker.store.get("agent", agent_id) is None:
        token = broker.create_agent(agent_id)
        print(
            f"Agent {agent_id} token (save once; it will not be shown again):\n{token}"
        )
    profile_dir = _default_setup_profile(args.profile_dir)
    result = {"autofill_fields": 0, "login_metadata": 0, "passwords": 0}
    if profile_dir:
        print(f"Chrome profile for review: {profile_dir}")
        csv_path = (
            args.password_csv
            or input("Path to Chrome password CSV (blank to skip): ").strip()
            or None
        )
        if csv_path:
            answer = input(
                "Type IMPORT to include CSV passwords in the local import review, "
                "or press Enter to skip passwords: "
            )
            if answer != "IMPORT":
                csv_path = None
        result = cold_start(profile_dir, broker, csv_path, review=_review_chrome_rows)
    if (
        input("Configure a read-only IMAP mailbox now? [y/N] ").strip().lower()
        == "y"
    ):
        account_id = input("Account id: ").strip()
        host = input("IMAP host: ").strip()
        username = input("Username: ").strip()
        password = getpass.getpass("IMAP password (stored in Keychain): ")
        _configure_imap(
            broker,
            args.db,
            account_id,
            host,
            username,
            993,
            "INBOX",
            password,
            keyring=_keyring_for(broker),
        )
    if input("Configure local Mac Messages 2FA access? [y/N] ").strip().lower() == "y":
        print(
            "Recommended: zero-FDA Messages.app + faster-mac-use Accessibility "
            "(keep Messages.app open in the background and enable iPhone Text Message Forwarding)."
        )
        print(
            "If macOS requests Accessibility, check System Settings > Privacy & Security > "
            "Accessibility (or System & App Protection Overrides if macOS routes there), "
            "verify the app macOS identifies, and allow it only if trusted."
        )
        use_zero_fda = (
            input(
                "Use default zero-FDA Messages.app + faster-mac-use Accessibility mode? [Y/n] "
            )
            .strip()
            .lower()
        )
        database: str | None = None
        backend = "auto"
        if use_zero_fda == "n":
            print(
                "Advanced: direct chat.db mode requires broad Full Disk Access on your host app. "
                "Zero-FDA Messages.app + faster-mac-use Accessibility is recommended instead."
            )
            database = (
                input("Advanced chat.db path (blank to keep default zero-FDA AX): ").strip()
                or None
            )
            if database:
                backend = "db"
        broker.store.put(
            "connection",
            "messages",
            {
                "source_id": "messages",
                "kind": "messages",
                "label": "Mac Messages",
                "database": database,
                "backend": backend,
            },
        )
        broker.add_source("messages", "messages", "Mac Messages")
    if agent_id:
        _configure_setup_grants(broker, agent_id)
    print(json.dumps(result, indent=2))
    if args.command in {"start", "onboard"}:
        _print_next(
            f"agent-autofill --db {args.db} status; open `inbox-web` for a visual inventory"
        )
    _print_tty_star_hint()
    return 0


def _cmd_start_or_onboard(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> int:
    """Task-first start/onboard entry that delays Keychain/SQLite open until chosen."""

    if getattr(args, "web", False):
        from .inbox import serve_setup

        host = getattr(args, "host", "127.0.0.1")
        port = getattr(args, "port", 8765)
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise SystemExit("setup web guide only permits loopback hosts")
        serve_setup(db_path=args.db, host=host, port=port)
        return 0

    mode = getattr(args, "mode", None)
    if mode == "demo":
        return _cmd_demo(parser, argparse.Namespace(json=False))

    scripted_vault = bool(args.profile_dir or args.password_csv or mode == "vault")
    if not scripted_vault:
        _print_onboarding_banner()
        print("Choose how to begin (Keychain and SQLite are not opened yet):")
        print("  1. Safe sandbox demo (recommended first — 0 permissions, memory-only)")
        print("  2. Configure local encrypted vault (macOS Login Keychain vault:v1)")
        print("  3. Launch local loopback /setup web guide (http://127.0.0.1:8765/setup)")
        print("  q. Exit without opening Keychain")
        try:
            choice = input("Mode [1/2/3/q] (default: 1): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return 0
        if choice in {"", "1", "demo"}:
            return _cmd_demo(parser, argparse.Namespace(json=False))
        if choice in {"3", "web"}:
            from .inbox import serve_setup

            host = getattr(args, "host", "127.0.0.1")
            port = getattr(args, "port", 8765)
            if host not in {"127.0.0.1", "localhost", "::1"}:
                raise SystemExit("setup web guide only permits loopback hosts")
            serve_setup(db_path=args.db, host=host, port=port)
            return 0
        if choice in {"q", "quit", "exit"}:
            return 0
        if choice not in {"2", "vault"}:
            raise SystemExit("Choose 1 (demo), 2 (vault), 3 (web), or q (exit)")

    try:
        broker = _broker(args.db)
    except RuntimeError as exc:
        snapshot = _startup_failure_snapshot(exc, db_path=args.db)
        _print_status(
            snapshot,
            "Agent Autofill start",
            as_json=getattr(args, "json", False),
        )
        if not getattr(args, "json", False):
            _print_fix(str(snapshot["next_action"]))
        return 0
    return _cmd_setup(broker, args)


def _cmd_report_issue(_parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    from .issue_report import ValidationError, execute_report_issue

    payload: dict[str, Any] = {
        "category": args.category,
        "title": args.title,
        "description": args.description,
        "confirmedByUser": bool(args.confirmed_by_user),
    }
    if args.tool_name is not None:
        payload["toolName"] = args.tool_name
    if args.report_version is not None:
        payload["version"] = args.report_version
    if args.diagnostics is not None:
        payload["redactedDiagnostics"] = args.diagnostics
    try:
        result = execute_report_issue(payload)
    except ValidationError as exc:
        if args.json:
            err_body: dict[str, Any] = {
                "type": type(exc).__name__,
                "reason": exc.reason,
                "message": str(exc),
            }
            if exc.field is not None:
                err_body["field"] = exc.field
            print(json.dumps({"error": err_body}, indent=2), file=sys.stderr)
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Issue report status: {result['status']}")
        if "issueUrl" in result:
            print(f"Issue URL: {result['issueUrl']}")
        if "githubIssueUrl" in result:
            print(f"Prefilled GitHub URL: {result['githubIssueUrl']}")
        if "message" in result:
            print(result["message"])
    return 0


_NO_BROKER_HANDLERS: dict[str, Callable[[argparse.ArgumentParser, argparse.Namespace], int]] = {
    "report-issue": _cmd_report_issue,
    "setup-signing": _cmd_signing,
    "sign-binary": _cmd_signing,
    "update": _cmd_update,
    "plugin-setup": _cmd_plugin_setup,
    "review-agent": _cmd_review_agent,
    "review": _cmd_review,
    "serve": _cmd_serve,
    "connect": _cmd_connect,
    "mcp-install": _cmd_mcp_install,
    "pair-browser": _cmd_pair_browser,
    "fill-server": _cmd_fill_server,
    "demo": _cmd_demo,
    "email-test-thunderbird": _cmd_email_test_thunderbird,
    "start": _cmd_start_or_onboard,
    "onboard": _cmd_start_or_onboard,
}

_BROKER_HANDLERS: dict[str, Callable[[Broker, argparse.Namespace], int]] = {
    "init": _cmd_init,
    "policy": _cmd_policy,
    "profile": _cmd_profile,
    "grant": _cmd_grant,
    "grant-email": _cmd_grant_email,
    "email-match": _cmd_email_match,
    "grant-site": _cmd_grant_site,
    "revoke-agent": _cmd_revoke_agent,
    "agent-create": _cmd_agent_create,
    "agents": _cmd_agents,
    "credentials": _cmd_credentials,
    "otp-alias": _cmd_otp_alias,
    "password-generate": _cmd_password_generate,
    "generate-password": _cmd_password_generate,
    "financial-records": _cmd_financial_records,
    "financial": _cmd_financial_records,
    "payment-card-add": _cmd_payment_card_add,
    "payment-card-edit": _cmd_payment_card_edit,
    "record-delete": _cmd_record_delete,
    "sources": _cmd_sources,
    "source-remove": _cmd_source_remove,
    "email-add": _cmd_email_add,
    "email-add-gmail": _cmd_email_add_gmail,
    "email-reconnect-gmail": _cmd_email_reconnect_gmail,
    "email-test": _cmd_email_test,
    "email-import-thunderbird": _cmd_email_import_thunderbird,
    "messages-add": _cmd_messages_add,
    "messages-test": _cmd_messages_test,
    "audit": _cmd_audit,
    "grants": _cmd_grants,
    "quickstart": _cmd_quickstart,
    "status": _cmd_quickstart,
    "doctor": _cmd_doctor,
    "import": _cmd_import,
    "inbox": _cmd_inbox,
    "data": _cmd_data,
    "inventory": _cmd_data,
    "access": _cmd_access,
    "permissions": _cmd_access,
    "inbox-web": _cmd_inbox_web,
    "chrome": _cmd_chrome,
    "setup": _cmd_setup,
}


def _dispatch(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.command == "doctor" and args.check_binary_drift:
        return _check_binary_drift(args)
    no_broker_handler = _NO_BROKER_HANDLERS.get(args.command)
    if no_broker_handler is not None:
        return no_broker_handler(parser, args)
    if args.command == "keychain":
        from .permissions import probe_keychain_non_interactive

        probe = probe_keychain_non_interactive()
        if getattr(args, "json", False):
            print(json.dumps(probe, indent=2, sort_keys=True))
        else:
            print(f"Keychain state: {probe['state']}")
            print(f"Executable: {probe['resolved_executable']} ({probe['runtime']})")
            print(f"Summary: {probe['summary']}")
            if probe.get("next_action"):
                print(f"Next action: {probe['next_action']}")
        return 0 if probe.get("state") == "ready" else 1
    if args.command == "setup" and getattr(args, "web", False):
        return _cmd_start_or_onboard(parser, args)
    if args.command == "chrome" and args.chrome_command == "profiles":
        try:
            print(default_profile(args.root))
        except ChromeImportError as exc:
            raise SystemExit(str(exc)) from exc
        return 0
    try:
        broker = _broker(args.db)
    except RuntimeError as exc:
        if args.command in {"quickstart", "status", "doctor"}:
            snapshot = _startup_failure_snapshot(exc, db_path=args.db)
            _print_status(
                snapshot,
                "Agent Autofill doctor" if args.command == "doctor" else "Agent Autofill quickstart",
                as_json=getattr(args, "json", False),
            )
            if args.command in {"quickstart", "status"} and not getattr(args, "json", False):
                print(
                    "The summary is read-only. Resolve the credential-store "
                    "block before continuing with setup or data access."
                )
            if args.command == "doctor" and getattr(args, "strict", False):
                return 1
            return 0
        raise SystemExit(str(exc)) from exc
    handler = _BROKER_HANDLERS.get(args.command)
    if handler is not None:
        return handler(broker, args)
    return 0
