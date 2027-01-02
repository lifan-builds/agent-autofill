# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Offline probes. Return measurements and reason codes only, never broker payloads."""

import base64
import io
import json
import logging
import sys
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage as MimeMessage
from importlib.util import find_spec
from types import SimpleNamespace
from unittest.mock import patch

from agent_autofill import fill_server, imap_adapter, server, service_otp
from agent_autofill.catalog import ROUTER
from agent_autofill.models import EmailMessage, TextMessage
from agent_autofill.service import AuthCodeError, Broker
from agent_autofill.storage import Store

AGENT = "service:fixture"
ORIGIN = "https://care.test"
RECIPIENT = "fixture@inbox.test"
PASSWORD = "fixture-password"
CARD = "4242" * 4
# Eight digits cannot collide with the microseconds in audit timestamps.
CODE = "80" * 4
LINK = ORIGIN + "/verify?token=fixture"


def vault():
    broker = Broker(Store(":memory:", key=b"x" * 32))
    token = broker.create_agent(AGENT)
    broker.enable_trusted_local(AGENT)
    return SimpleNamespace(broker=broker, token=token, agent_id=AGENT, keyring=None, close=lambda: None)


def credential(broker, record):
    key = record.get("id", "primary")
    broker.put_credential(
        key,
        "Synthetic",
        "https://" + record.get("host", "care.test"),
        record.get("user", "primary"),
        record.get("revision", PASSWORD),
        allowed_origins=record.get("allowed_origins"),
    )
    # Fixture metadata is supplied at rest so the benchmark tests the reader/ranker.
    stored = broker.store.get("credential", key)
    for field in ("linked_origins", "auth_method", "sso_account_hint", "proxy_profiles", "updated_at"):
        if field in record:
            stored[field] = record[field]
    broker.store.put("credential", key, stored)


def matching(connection, case):
    broker = connection.broker
    for record in case["records"]:
        credential(broker, record)
    rows = broker.match_credentials("https://" + case["target"], username_hint=case.get("hint"))
    if [r["credential_id"] for r in rows] != case["want"]:
        return "rank_or_count", {"matches": len(rows)}
    if any(rows[0].get(k) != v for k, v in case.get("metadata", {}).items()):
        return "missing_metadata", {}
    return "pass", {}


class Inbox:
    """The real selector and polling loop own the read schedule."""

    def __init__(self, broker, case):
        self.seconds = 0
        self.reads = []
        self.start = datetime(2026, 1, 1, microsecond=123456, tzinfo=UTC)
        self.delay = case.get("delay", 0)
        self.host = case.get("host", "care.test")
        stamp = (self.start + timedelta(seconds=self.delay - case.get("age", 0))).isoformat()
        mime = MimeMessage()
        content = case.get("html", case.get("body", "Care verification code is {code}"))
        mime.set_content(
            content.format(code=CODE, other="71" * 3, link=LINK),
            subtype="html" if "html" in case else "plain",
        )
        body = imap_adapter._body(mime)
        if case["channel"] == "sms":
            self.message = TextMessage("one", "thread", case.get("sender", "Care"), body, stamp)
            broker.register_message_adapter("sms", self)
        else:
            sender = "notice@" + case.get("sender", self.host)
            self.message = EmailMessage("one", "mail", sender, "Verification", body, stamp)
            broker.register_email_adapter("mail", self)
            broker.store.put("connection", "mail", {"kind": "imap", "username": RECIPIENT})

    def recent(self, lookback, **kwargs):
        self.reads.append(self.seconds)
        return [self.message] if self.seconds >= self.delay else []

    def sleep(self, seconds):
        self.seconds += seconds

    def now(self, zone):
        return self.start + timedelta(seconds=self.seconds)


def otp(connection, case):
    channel = case["channel"]
    broker = connection.broker
    if channel == "totp":
        # Public RFC 6238 Appendix B seeds, generated only in memory.
        seed = (b"1234567890" * 7)[: case["seed_length"]]
        uri = (
            "otpauth://totp/Fixture?secret="
            + base64.b32encode(seed).decode().rstrip("=")
            + f"&algorithm={case['algorithm']}&digits={case['digits']}&period=30"
        )
        if find_spec("agent_autofill.totp") is None:
            return "totp_unavailable", {}
        from agent_autofill.totp import generate_totp

        code = generate_totp(uri, timestamp=case["unix_time"])
        return ("pass" if code == case["expected"] else "wrong_vector"), {}
    if channel == "passkey":
        from .pages import fields

        rows = broker.match_form_fields(fields(case["html"]))
        found = any(row.get("passkey_handoff", {}).get("detected") for row in rows)
        return ("pass" if found else "passkey_undetected"), {}

    inbox = Inbox(broker, case)
    context = dict(target_origin="https://" + inbox.host, purpose="login")
    with patch.object(service_otp, "sleep", inbox.sleep), patch.object(service_otp, "datetime", inbox):
        try:
            if channel == "link":
                data = broker.request_verification_link_for_recipient(AGENT, RECIPIENT, **context)
                correct = data["url"] == LINK
            elif channel == "email":
                data = broker.request_auth_code_for_recipient(AGENT, RECIPIENT, **context)
                correct = data["code"] == CODE
            else:
                data = broker.request_messages_auth_code(AGENT, "sms", **context)
                correct = data["code"] == CODE
            result = "pass" if correct and not case.get("error") else "wrong_selection"
        except AuthCodeError as exc:
            result = "pass" if exc.reason == case.get("error") else exc.reason
    return result, {"read_at_s": inbox.reads, "wait_s": inbox.seconds}


def rpc(connection, tool=None, **args):
    """Use the actual JSON-lines server with in-memory auth and fixture adapters."""
    req = {"id": 1, "jsonrpc": "2.0", "method": "tools/list"}
    if tool:
        req.update(method="tools/call", params={"name": tool, "arguments": args})
    output = io.StringIO()
    with (
        patch.object(server, "connect_service", return_value=connection),
        patch.object(server, "_register_connections"),
        patch.object(server, "macos_keychain_non_interactive", nullcontext),
        patch.object(sys, "stdin", io.StringIO(json.dumps(req) + "\n")),
        redirect_stdout(output),
    ):
        server.main(["--service", "fixture"])
    raw = output.getvalue()
    response = json.loads(raw)
    if "error" in response:
        return None, raw
    result = response["result"]
    if tool:
        return json.loads(result["content"][0]["text"]), raw
    return {entry["name"]: entry for entry in result["tools"]}, raw


def seed_surface(broker, tool):
    credential(broker, {})
    broker.put_profile("email", "contact", "Email", RECIPIENT)
    broker.put_payment_card("card", "Synthetic", CARD, "01", "2099")
    Inbox(broker, {"channel": "sms"})
    email = {"channel": "email"}
    if tool == "request_verification_link_for_recipient":
        email["body"] = "Verify here {link}"
    return Inbox(broker, email)


def surface(connection, case):
    tool, args = case["tool"], case["args"]
    inbox = seed_surface(connection.broker, tool)
    core, _ = rpc(connection)
    direct = tool in core
    metrics = {"turns": 0, "direct": direct}

    def turn(operation, **kwargs):
        metrics["turns"] += 1
        return rpc(connection, operation, **kwargs)[0]

    if direct:
        entry = core[tool]
    elif ROUTER in core and tool in turn(ROUTER, action="list"):
        entry = turn(ROUTER, action="describe", name=tool)
    else:
        return "unavailable", metrics
    schema = entry["inputSchema"]
    if not set(schema.get("required", [])) <= args.keys() <= schema["properties"].keys():
        return "parameter_mismatch", metrics
    with patch.object(service_otp, "datetime", inbox), patch.object(service_otp, "sleep", inbox.sleep):
        result = turn(tool, **args) if direct else turn(ROUTER, action="call", name=tool, arguments=args)
    if result is None:
        return "call_rejected", metrics
    if args.get("delivery") == "fmu" and not result.get("handle"):
        return "missing_handle", metrics
    return ("pass" if metrics["turns"] <= case["turns"] else "over_turn_budget"), metrics


def isolation(connection, case):
    broker = connection.broker
    secret, mode = case["secret"], case["delivery"]
    value = {"password": PASSWORD, "card": CARD, "email": CODE, "sms": CODE}[secret]
    field = {"password": "password", "card": "card_number", "email": "code", "sms": "code"}[secret]
    inbox = seed_surface(broker, "")
    args = {"target_origin": ORIGIN, "purpose": "login"}
    if mode == "metadata":
        tool = "list_credentials" if secret == "password" else "list_financial_records"
        args = {}
    elif secret == "password":
        tool = "request_credential"
        args.update(credential_id="primary", delivery=mode)
        if mode == "direct":
            args["field_ids"] = [field]
    elif secret == "card":
        tool = "request_financial_fields"
        args.update(record_id="card", field_ids=[field])
    elif secret == "email":
        tool = "request_auth_code"
        args.update(account_id="mail")
    else:
        tool = "request_messages_auth_code"
        args.update(source_id="sms")
    if mode == "fmu":
        args["delivery"] = mode

    logs = io.StringIO()
    handler = logging.StreamHandler(logs)
    root = logging.getLogger()
    root.addHandler(handler)
    fill, local = {}, {}
    try:
        with (
            redirect_stderr(logs),
            patch.object(service_otp, "datetime", inbox),
            patch.object(service_otp, "sleep", inbox.sleep),
        ):
            data, wire = rpc(connection, tool, **args)
            if data and mode == "extension" and data.get("handle"):
                token, ext = "a" * 64, "b" * 32
                fill_server.pair_browser(broker, AGENT, ext, token)
                fill = {"handle": data["handle"], "target_origin": ORIGIN}
                request = json.dumps(dict(fill, pairing_token=token)).encode()
                _, local = fill_server.consume_payload(broker, request, "chrome-extension://" + ext)
            elif data and mode != "metadata":
                fill = {field: data[field]} if field in data else data
    finally:
        root.removeHandler(handler)

    def count(text):
        wire_bytes = text.encode()
        return sum(
            wire_bytes.count(marker) * len(marker)
            for marker in (PASSWORD.encode(), CODE.encode(), CARD.encode())
        )

    sizes = {
        "mcp": count(wire),
        "log": count(logs.getvalue() + json.dumps(broker.store.audits())),
        "fill": count(json.dumps(fill)),
    }
    if mode == "metadata":
        delivered = bool(data)
    elif mode == "extension":
        delivered = local.get(field) == value
    elif mode == "fmu":
        delivered = bool(data and data.get("handle"))
    else:
        delivered = fill.get(field) == value
    metrics = {
        "delivery": mode,
        "delivered": delivered,
        "bytes": sizes,
        "trusted_local_bytes": count(json.dumps(local)),
        "exposed_bytes": sum(sizes.values()),
    }
    if any(sizes.values()):
        return "plaintext", metrics
    return ("pass" if delivered else "delivery_unavailable"), metrics
