# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Minimal JSON-lines MCP-style transport for local clients."""

import argparse
import inspect
import json
import os
import sys
from collections.abc import Callable
from importlib.metadata import version
from typing import Any

from . import ATTRIBUTION
from .catalog import TOOLS
from .cli_connectors import _build_saved_email_adapter
from .context_memory import ContextMemory
from .google_oauth import GoogleOAuthError
from .imap_adapter import IMAPAuthenticationError, IMAPEmailAdapter
from .local import LocalConnection, connect_service, default_database_path
from .messages_adapter import MacMessagesAdapter, MessagesUnavailable
from .service import AuthCodeError, Broker, BrokerError
from .storage import KeyringProvider, Store
from .update import (
    get_update_status,
    maybe_sync_installed_integrations_on_version_change,
    parse_version_tuple,
    start_background_update_check,
)


def _initialize_update_instructions() -> str | None:
    upd = get_update_status(cached_only=True)
    start_background_update_check()
    if (
        upd.auto_updated_to
        and parse_version_tuple(upd.auto_updated_to) > parse_version_tuple(upd.current_version)
    ):
        return (
            f"agent-autofill auto-updated to v{upd.auto_updated_to} in the background. "
            f"{upd.mcp_reload_hint}"
        )
    if upd.update_available and upd.latest_version:
        return (
            f"Update available for agent-autofill: {upd.current_version} -> {upd.latest_version}. "
            f"Upgrade with `{upd.upgrade_command}`. {upd.mcp_reload_hint}"
        )
    return None


def _invoke_bound(
    name: str,
    fn: Callable[..., Any],
    leading_args: tuple[Any, ...],
    params: dict[str, Any],
) -> Any:
    try:
        inspect.signature(fn).bind(*leading_args, **params)
    except TypeError as exc:
        raise BrokerError(f"invalid arguments for {name}: {exc}") from None
    return fn(*leading_args, **params)


def _call(
    broker: Broker,
    name: str,
    params: dict,
    connection: LocalConnection | None = None,
):
    requested_agent = params.pop("agent_id", None)
    agent: str
    token: str | None
    if connection is not None:
        # A bound service cannot impersonate another local identity through
        # request arguments.  Its token never enters JSON-RPC or the process
        # environment.
        agent = connection.agent_id
        token = connection.token
    else:
        agent = requested_agent or "local-agent"
        token = params.pop("agent_token", None) or os.environ.get(
            "AGENT_AUTOFILL_AGENT_TOKEN"
        )
    if name not in {
        "list_sources",
        "list_profile_fields",
        "list_profile_groups",
        "match_email_sources",
    } and not broker.authenticate_agent(agent, token):
        raise BrokerError("agent authentication failed")
    dispatch: dict[str, tuple[Callable[..., Any], tuple[Any, ...]]] = {
        "write_context": (ContextMemory(broker).write, (agent,)),
        "get_task_context": (ContextMemory(broker).retrieve, (agent,)),
        "list_sources": (broker.list_sources, ()),
        "list_profile_fields": (broker.list_profile_fields, ()),
        "list_profile_groups": (broker.list_profile_groups, ()),
        "match_form_fields": (broker.match_form_fields, ()),
        "record_form_mapping_feedback": (broker.record_form_mapping_feedback, (agent,)),
        "list_credentials": (broker.list_credentials, ()),
        "match_credentials": (broker.match_credentials, ()),
        "list_financial_records": (broker.list_financial_records, ()),
        "match_financial_records": (broker.match_financial_records, ()),
        "write_records": (broker.write_records, (agent,)),
        "update_record_scope": (broker.update_record_scope, (agent,)),
        "request_credential_fields": (broker.request_credential_fields, (agent,)),
        "request_credential": (broker.request_credential, (agent,)),
        "request_financial_fields": (broker.request_financial_fields, (agent,)),
        "request_profile_fields": (broker.request_profile_fields, (agent,)),
        "search_email": (broker.search_email, (agent,)),
        "get_email_message": (broker.get_email_message, (agent,)),
        "request_auth_code": (broker.request_auth_code, (agent,)),
        "request_auth_code_for_recipient": (broker.request_auth_code_for_recipient, (agent,)),
        "request_messages_auth_code": (broker.request_messages_auth_code, (agent,)),
        "match_email_sources": (broker.match_email_sources, ()),
        "request_verification_link_for_recipient": (
            broker.request_verification_link_for_recipient,
            (agent,),
        ),
        "search_messages": (broker.search_messages, (agent,)),
        "list_conversations": (broker.list_conversations, (agent,)),
        "get_message": (broker.get_message, (agent,)),
        "generate_and_store_password": (broker.generate_and_store_password, (agent,)),
        "request_credential_use": (broker.request_credential_use, (agent,)),
    }
    if name not in dispatch:
        raise BrokerError(f"unknown method: {name}")
    fn, leading_args = dispatch[name]
    return _invoke_bound(name, fn, leading_args, params)


def _connection_fingerprint(broker: Broker) -> tuple[tuple[str, str], ...]:
    return tuple(
        (str(row["key"]), str(row["value"]))
        for row in broker.store.db.execute(
            "select key, value from kv where namespace='connection' order by key"
        ).fetchall()
    )


def _register_connections(broker: Broker, keyring: KeyringProvider | None) -> None:
    rows = broker.store.db.execute(
        "select key from kv where namespace='connection'"
    ).fetchall()
    for row in rows:
        config = broker.store.get("connection", row["key"])
        if not isinstance(config, dict):
            continue
        raw_source_id = config.get("source_id")
        source_id = (
            raw_source_id
            if isinstance(raw_source_id, str) and raw_source_id
            else row["key"]
        )
        raw_label = config.get("label")
        label = raw_label if isinstance(raw_label, str) and raw_label else None
        if config.get("kind") in {"imap", "gmail"}:
            if source_id not in broker.sources:
                broker.add_source(source_id, "email", label or source_id)
            secret_name = config.get("secret_name")
            if not isinstance(secret_name, str) or not secret_name or keyring is None:
                broker.mark_email_unavailable(source_id)
                continue
            try:
                secret = keyring.get_secret(secret_name)
            except Exception:  # noqa: BLE001 - provider errors must remain value-free
                broker.mark_email_unavailable(source_id)
                continue
            if not secret:
                broker.mark_email_unavailable(source_id)
                continue
            try:
                adapter = _build_saved_email_adapter(
                    source_id, config, secret, keyring, imap_cls=IMAPEmailAdapter
                )
            except (
                GoogleOAuthError,
                KeyError,
                UnicodeDecodeError,
                TypeError,
                ValueError,
            ):
                broker.mark_email_unavailable(source_id)
                continue
            broker.register_email_adapter(source_id, adapter, label)
        elif config.get("kind") == "messages":
            raw_database = config.get("database")
            database = raw_database if isinstance(raw_database, str) else None
            raw_backend = config.get("backend")
            backend = (
                raw_backend
                if isinstance(raw_backend, str) and raw_backend.strip()
                else "auto"
            )
            try:
                msg_adapter = MacMessagesAdapter(
                    database,
                    backend=backend,
                )
            except ValueError:
                msg_adapter = MacMessagesAdapter(database, backend="auto")
            broker.register_message_adapter(
                source_id,
                msg_adapter,
                label,
            )


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agent-autofill-server")
    parser.add_argument("--db", default=None)
    parser.add_argument("--key-name", default=None)
    parser.add_argument(
        "--service",
        help="bind this process to a stable local service identity and recover its token from Keychain",
    )
    args = parser.parse_args(argv)
    maybe_sync_installed_integrations_on_version_change()
    connection = None
    broker = None
    keyring_provider: KeyringProvider | None = None
    connection_fingerprint: tuple[tuple[str, str], ...] | None = None
    managed_connection_ids: dict[str, set[str]] = {"email": set(), "messages": set()}

    def _connection_ids_in_store(active_broker: Broker) -> dict[str, set[str]]:
        ids: dict[str, set[str]] = {"email": set(), "messages": set()}
        for row in active_broker.store.db.execute(
            "select key from kv where namespace='connection'"
        ).fetchall():
            config = active_broker.store.get("connection", row["key"])
            if not isinstance(config, dict):
                continue
            raw_source_id = config.get("source_id")
            source_id = (
                raw_source_id
                if isinstance(raw_source_id, str) and raw_source_id
                else row["key"]
            )
            if config.get("kind") in {"imap", "gmail"}:
                ids["email"].add(source_id)
            elif config.get("kind") == "messages":
                ids["messages"].add(source_id)
        return ids

    def _sync_connections(active_broker: Broker) -> None:
        nonlocal connection_fingerprint, managed_connection_ids
        current_fp = _connection_fingerprint(active_broker)
        if (
            connection_fingerprint is not None
            and current_fp == connection_fingerprint
            and not active_broker.unavailable_email_sources
        ):
            return
        next_ids = _connection_ids_in_store(active_broker)
        for stale_email in managed_connection_ids["email"] - next_ids["email"]:
            active_broker.email_adapters.pop(stale_email, None)
            active_broker.unavailable_email_sources.discard(stale_email)
        for stale_msg in managed_connection_ids["messages"] - next_ids["messages"]:
            active_broker.message_adapters.pop(stale_msg, None)
        _register_connections(active_broker, keyring_provider)
        managed_connection_ids = next_ids
        connection_fingerprint = current_fp

    def _ensure_broker() -> tuple[Broker, LocalConnection | None]:
        nonlocal connection, broker, keyring_provider
        if broker is not None:
            _sync_connections(broker)
            return broker, connection
        try:
            if args.service:
                connection = connect_service(args.service, args.db)
                keyring_provider = connection.keyring
                broker = connection.broker
            else:
                keyring_provider = KeyringProvider()
                db_path = default_database_path(args.db)
                key_name = args.key_name or db_path.expanduser().absolute().as_posix()
                broker = Broker(
                    Store(db_path, key_provider=keyring_provider, key_name=key_name)
                )
        except (RuntimeError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        _sync_connections(broker)
        return broker, connection

    try:
        for line in sys.stdin:
            req = {}
            req_id = None
            try:
                parsed = json.loads(line)
                if not isinstance(parsed, dict):
                    raise BrokerError("request must be an object")
                req = parsed
                if req.get("id") is not None and type(req["id"]) not in {str, int}:
                    raise BrokerError("request id must be a string or integer")
                req_id = req.get("id")
                name = req.get("method")
                if not isinstance(name, str):
                    raise BrokerError("method must be a string")
                if not isinstance(req.get("params", {}), dict):
                    raise BrokerError("params must be an object")
                p = dict(req.get("params", {}))
                if name.startswith("notifications/"):
                    continue
                if name == "initialize":
                    init_result = {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"listChanged": False},
                            "prompts": {"listChanged": False},
                        },
                        "serverInfo": {
                            "name": "agent-autofill",
                            "title": ATTRIBUTION,
                            "version": version("agent-autofill"),
                        },
                    }
                    update_instructions = _initialize_update_instructions()
                    if update_instructions:
                        init_result["instructions"] = update_instructions
                    result = init_result
                elif name == "ping":
                    result = {}
                elif name == "tools/list":
                    result = {"tools": TOOLS}
                elif name == "resources/list":
                    result = {"resources": []}
                elif name == "resources/templates/list":
                    result = {"resourceTemplates": []}
                elif name == "prompts/list":
                    result = {"prompts": []}
                elif name == "tools/call":
                    tool_name = p.get("name")
                    if not isinstance(tool_name, str):
                        raise BrokerError("tool name must be a string")
                    if not isinstance(p.get("arguments", {}), dict):
                        raise BrokerError("tool arguments must be an object")
                    arguments = dict(p.get("arguments", {}))
                    active_broker, active_conn = _ensure_broker()
                    result = {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    _call(
                                        active_broker,
                                        tool_name,
                                        arguments,
                                        active_conn,
                                    )
                                ),
                            }
                        ],
                        "isError": False,
                    }
                elif any(tool["name"] == name for tool in TOOLS):
                    active_broker, active_conn = _ensure_broker()
                    result = _call(active_broker, name, p, connection=active_conn)
                else:
                    if req_id is not None:
                        print(json.dumps({
                            "jsonrpc": "2.0", "id": req_id,
                            "error": {"code": -32601, "message": "Method not found"},
                        }), flush=True)
                    continue
                if req_id is not None:
                    print(
                        json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}),
                        flush=True,
                    )
            except Exception as e:  # noqa: BLE001 - isolate requests and redact unexpected backend errors
                print(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "type": type(e).__name__,
                                "message": (
                                    str(e)
                                    if isinstance(e, (BrokerError, MessagesUnavailable))
                                    else "Email authentication failed; run email-test for this source and reconnect its authorization"
                                    if isinstance(e, IMAPAuthenticationError)
                                    else "Request failed; backend details were withheld"
                                ),
                                **(
                                    {"reason": e.reason, "next_action": e.next_action}
                                    if isinstance(e, (AuthCodeError, MessagesUnavailable))
                                    else {}
                                ),
                            },
                        }
                    ),
                    flush=True,
                )
    finally:
        if connection is not None:
            connection.close()
        elif broker is not None:
            broker.store.db.close()
