# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Minimal JSON-lines MCP-style transport for local clients."""

import argparse
import json
import os
import sys
import threading
from importlib.metadata import version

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
from .update import get_update_status, is_update_check_disabled


def _initialize_update_instructions() -> str | None:
    upd = get_update_status(cached_only=True)
    if not is_update_check_disabled():
        threading.Thread(target=get_update_status, daemon=True).start()
    if upd.update_available and upd.latest_version:
        return (
            f"Update available for agent-autofill: {upd.current_version} -> {upd.latest_version}. "
            f"Upgrade with `{upd.upgrade_command}`. {upd.mcp_reload_hint}"
        )
    return None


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
    dispatch = {
        "write_context": lambda: ContextMemory(broker).write(agent, **params),
        "get_task_context": lambda: ContextMemory(broker).retrieve(agent, **params),
        "list_sources": lambda: broker.list_sources(**params),
        "list_profile_fields": lambda: broker.list_profile_fields(**params),
        "list_profile_groups": lambda: broker.list_profile_groups(),
        "match_form_fields": lambda: broker.match_form_fields(**params),
        "record_form_mapping_feedback": lambda: broker.record_form_mapping_feedback(
            agent, **params
        ),
        "list_credentials": lambda: broker.list_credentials(**params),
        "match_credentials": lambda: broker.match_credentials(**params),
        "list_financial_records": lambda: broker.list_financial_records(**params),
        "match_financial_records": lambda: broker.match_financial_records(**params),
        "write_records": lambda: broker.write_records(agent, **params),
        "update_record_scope": lambda: broker.update_record_scope(agent, **params),
        "request_credential_fields": lambda: broker.request_credential_fields(
            agent, **params
        ),
        "request_credential": lambda: broker.request_credential(agent, **params),
        "request_financial_fields": lambda: broker.request_financial_fields(
            agent, **params
        ),
        "request_profile_fields": lambda: broker.request_profile_fields(
            agent, **params
        ),
        "search_email": lambda: broker.search_email(agent, **params),
        "get_email_message": lambda: broker.get_email_message(agent, **params),
        "request_auth_code": lambda: broker.request_auth_code(agent, **params),
        "request_auth_code_for_recipient": lambda: broker.request_auth_code_for_recipient(
            agent, **params
        ),
        "request_messages_auth_code": lambda: broker.request_messages_auth_code(
            agent, **params
        ),
        "match_email_sources": lambda: broker.match_email_sources(**params),
        "request_verification_link_for_recipient": lambda: broker.request_verification_link_for_recipient(
            agent, **params
        ),
        "search_messages": lambda: broker.search_messages(agent, **params),
        "list_conversations": lambda: broker.list_conversations(agent, **params),
        "get_message": lambda: broker.get_message(agent, **params),
        "request_credential_use": lambda: broker.request_credential_use(
            agent, **params
        ),
    }
    if name not in dispatch:
        raise BrokerError(f"unknown method: {name}")
    return dispatch[name]()


def _register_connections(broker: Broker, keyring: KeyringProvider) -> None:
    for row in broker.store.db.execute(
        "select key from kv where namespace='connection'"
    ):
        config = broker.store.get("connection", row["key"])
        if not config:
            continue
        if config.get("kind") in {"imap", "gmail"}:
            source_id = config.get("source_id", row["key"])
            if source_id not in broker.sources:
                broker.add_source(
                    source_id, "email", config.get("label") or source_id
                )
            secret_name = config.get("secret_name")
            if not secret_name:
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
            broker.register_email_adapter(
                source_id, adapter, config.get("label")
            )
        elif config.get("kind") == "messages":
            broker.register_message_adapter(
                config["source_id"],
                MacMessagesAdapter(
                    config.get("database"),
                    backend=config.get("backend", "auto"),
                ),
                config.get("label"),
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
    connection = None
    broker = None

    def _ensure_broker() -> tuple[Broker, LocalConnection | None]:
        nonlocal connection, broker
        if broker is not None:
            return broker, connection
        try:
            if args.service:
                connection = connect_service(args.service, args.db)
                keyring = connection.keyring
                broker = connection.broker
            else:
                keyring = KeyringProvider()
                db_path = default_database_path(args.db)
                key_name = args.key_name or db_path.expanduser().absolute().as_posix()
                broker = Broker(
                    Store(db_path, key_provider=keyring, key_name=key_name)
                )
        except RuntimeError as exc:
            raise SystemExit(str(exc)) from exc
        _register_connections(broker, keyring)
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
