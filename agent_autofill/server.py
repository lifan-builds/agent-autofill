# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Minimal JSON-lines MCP-style transport for local clients."""

import argparse
import inspect
import json
import os
import sys
from collections.abc import Callable
from importlib import import_module
from typing import Any

from . import ATTRIBUTION, __version__
from .telemetry import measure
from .catalog import ROUTER, TOOLS, TOOLS_BY_NAME, core_tools
from .local import LocalConnection, connect_service, default_database_path
from .service import AuthCodeError, Broker, BrokerError
from .storage import (
    CredentialStoreError,
    KeyringProvider,
    Store,
    macos_keychain_non_interactive,
)

_LAZY_ATTRS: dict[str, tuple[str, str]] = {
    "ContextMemory": (".context_memory", "ContextMemory"),
    "GoogleOAuthError": (".google_oauth", "GoogleOAuthError"),
    "IMAPAuthenticationError": (".imap_adapter", "IMAPAuthenticationError"),
    "IMAPEmailAdapter": (".imap_adapter", "IMAPEmailAdapter"),
    "IssueValidationError": (".issue_report", "ValidationError"),
    "MacMessagesAdapter": (".messages_adapter", "MacMessagesAdapter"),
    "MessagesUnavailable": (".messages_adapter", "MessagesUnavailable"),
    "_build_saved_email_adapter": (".cli_connectors", "_build_saved_email_adapter"),
    "execute_report_issue": (".issue_report", "execute_report_issue"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_ATTRS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(import_module(module_name, __package__), attr_name)
    globals()[name] = value
    return value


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
    if name == "report_issue":
        report_fn = globals().get("execute_report_issue") or __getattr__("execute_report_issue")
        return report_fn(params)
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
    if name in {"write_context", "get_task_context"}:
        ctx_cls = globals().get("ContextMemory") or __getattr__("ContextMemory")
        ctx = ctx_cls(broker)
        ctx_fn = ctx.write if name == "write_context" else ctx.retrieve
        return _invoke_bound(name, ctx_fn, (agent,), params)
    if name == "match_form_fields":
        params["agent_id"] = agent
    dispatch: dict[str, tuple[Callable[..., Any], tuple[Any, ...]]] = {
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
        "request_otp": (broker.request_otp, (agent,)),
        "request_totp_code": (broker.request_totp_code, (agent,)),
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
            build_email_adapter = globals().get("_build_saved_email_adapter") or __getattr__(
                "_build_saved_email_adapter"
            )
            google_oauth_err = globals().get("GoogleOAuthError") or __getattr__("GoogleOAuthError")
            imap_cls = globals().get("IMAPEmailAdapter") or __getattr__("IMAPEmailAdapter")

            try:
                adapter = build_email_adapter(
                    source_id, config, secret, keyring, imap_cls=imap_cls
                )
            except (
                google_oauth_err,
                KeyError,
                UnicodeDecodeError,
                TypeError,
                ValueError,
            ):
                broker.mark_email_unavailable(source_id)
                continue
            broker.register_email_adapter(source_id, adapter, label)
        elif config.get("kind") == "messages":
            messages_cls = globals().get("MacMessagesAdapter") or __getattr__("MacMessagesAdapter")

            raw_database = config.get("database")
            database = raw_database if isinstance(raw_database, str) else None
            raw_backend = config.get("backend")
            backend = (
                raw_backend
                if isinstance(raw_backend, str) and raw_backend.strip()
                else "auto"
            )
            try:
                msg_adapter = messages_cls(
                    database,
                    backend=backend,
                )
            except ValueError:
                msg_adapter = messages_cls(database, backend="auto")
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
    parser.add_argument("--profile", choices=("core", "full"), default="core")
    args = parser.parse_args(argv)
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
        except CredentialStoreError:
            raise
        except (RuntimeError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        broker.handles.shared = bool(broker.store.db.execute("pragma database_list").fetchone()[2])
        _sync_connections(broker)
        return broker, connection

    def _invoke(tool: str, arguments: dict[str, Any]) -> Any:
        if tool == ROUTER:
            action = arguments.get("action")
            if action == "list" and arguments.keys() == {"action"}:
                with measure(ROUTER, {}):
                    return list(TOOLS_BY_NAME)
            name = arguments.get("name")
            if not isinstance(name, str) or name not in TOOLS_BY_NAME:
                raise BrokerError("unknown operation")
            if action == "describe" and arguments.keys() == {"action", "name"}:
                with measure(ROUTER, {}):
                    return TOOLS_BY_NAME[name]
            if action != "call" or arguments.keys() - {"action", "name", "arguments"}:
                raise BrokerError("invalid router arguments")
            tool = name
            arguments = arguments.get("arguments", {})
            if not isinstance(arguments, dict):
                raise BrokerError("tool arguments must be an object")
        if tool == "report_issue":
            with measure("report_issue", arguments):
                report_fn = globals().get("execute_report_issue") or __getattr__(
                    "execute_report_issue"
                )
                return report_fn(arguments)
        with measure(tool, arguments), macos_keychain_non_interactive():
            active_broker, active_conn = _ensure_broker()
            return _call(active_broker, tool, arguments, active_conn)

    advertised_tools = TOOLS if args.profile == "full" else None
    try:
        for line in sys.stdin:
            req_id = None
            try:
                req = json.loads(line)
                if not isinstance(req, dict):
                    raise BrokerError("request must be an object")
                if req.get("id") is not None and type(req["id"]) not in {str, int}:
                    raise BrokerError("request id must be a string or integer")
                req_id = req.get("id")
                name = req.get("method")
                if not isinstance(name, str):
                    raise BrokerError("method must be a string")
                p = req.get("params", {})
                if not isinstance(p, dict):
                    raise BrokerError("params must be an object")
                if name.startswith("notifications/"):
                    continue
                if name == "initialize":
                    result = {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"listChanged": False},
                            "prompts": {"listChanged": False},
                        },
                        "serverInfo": {
                            "name": "agent-autofill",
                            "title": ATTRIBUTION,
                            "version": __version__,
                        },
                    }
                elif name == "ping":
                    result = {}
                elif name == "tools/list":
                    with measure("tools/list", {}):
                        if advertised_tools is None:
                            advertised_tools = core_tools()
                        result = {"tools": advertised_tools}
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
                    arguments = p.get("arguments", {})
                    if not isinstance(arguments, dict):
                        raise BrokerError("tool arguments must be an object")
                    payload = _invoke(tool_name, arguments)
                    result = {
                        "content": [{"type": "text", "text": json.dumps(payload)}],
                        "isError": False,
                    }
                elif name in TOOLS_BY_NAME or name == ROUTER:
                    result = _invoke(name, p)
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
                imap_auth_err = globals().get("IMAPAuthenticationError") or __getattr__(
                    "IMAPAuthenticationError"
                )
                messages_unavail = globals().get("MessagesUnavailable") or __getattr__(
                    "MessagesUnavailable"
                )

                error_extra: dict[str, Any] = {}
                issue_val_err = globals().get("IssueValidationError") or __getattr__(
                    "IssueValidationError"
                )
                if isinstance(e, issue_val_err):
                    error_extra = {
                        "reason": e.reason,
                        **({"field": e.field} if e.field is not None else {}),
                    }
                elif isinstance(e, (AuthCodeError, messages_unavail)):
                    error_extra = {"reason": e.reason, "next_action": e.next_action}
                elif isinstance(e, CredentialStoreError):
                    from .permissions import classify_keychain_error

                    classified = classify_keychain_error(e, runtime="python")
                    error_extra = {
                        "reason": e.code,
                        "next_action": (
                            classified["next_action"]
                            if classified["state"] == "blocked_os_auth"
                            else e.next_action
                        ),
                        "permission_state": classified["state"],
                        **({"os_status": e.os_status} if e.os_status is not None else {}),
                    }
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
                                    if isinstance(
                                        e,
                                        (BrokerError, messages_unavail, CredentialStoreError),
                                    )
                                    else "Email authentication failed; run email-test for this source and reconnect its authorization"
                                    if isinstance(e, imap_auth_err)
                                    else "Request failed; backend details were withheld"
                                ),
                                **error_extra,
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
