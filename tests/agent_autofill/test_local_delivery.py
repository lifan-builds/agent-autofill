# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import base64
import hashlib
import json
import sys
import types
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent_autofill import cli_parser, handles, service_otp, totp
from agent_autofill.messages_adapter import parse_ax_messages_snapshot
from agent_autofill.models import TextMessage
from agent_autofill.service import AuthCodeError, Broker, BrokerError
from agent_autofill.storage import Store
from evals.autofill.probes import (
    AGENT,
    CODE,
    ORIGIN,
    RECIPIENT,
    Inbox,
    rpc,
    seed_surface,
    vault,
)


def uri(algorithm="SHA1", digits=6, period=30):
    length = {"SHA1": 20, "SHA256": 32, "SHA512": 64}[algorithm]
    seed = base64.b32encode((b"1234567890" * 7)[:length]).decode().rstrip("=")
    return f"otpauth://totp/Test?secret={seed}&algorithm={algorithm}&digits={digits}&period={period}"


@pytest.mark.parametrize(
    "algorithm,expected",
    [
        ("SHA1", "94287082"),
        ("SHA256", "46119246"),
        ("SHA512", "90693936"),
    ],
)
@pytest.mark.parametrize("digits", [6, 7, 8])
def test_totp_vectors_and_boundary(monkeypatch, algorithm, expected, digits):
    now = [117.0]
    monkeypatch.setattr(totp.time, "time", lambda: now[0])
    monkeypatch.setattr(totp.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    value = uri(algorithm, digits, 60)
    assert totp.generate_totp(value, timestamp=119) == expected[-digits:]
    assert totp.generate_totp(value) == totp.generate_totp(value, timestamp=120)
    assert now == [120.0]


@pytest.mark.parametrize(
    "bad",
    [
        "bad",
        "otpauth://hotp/x?secret=TEST",
        uri() + "&secret=TEST",
        uri().replace("SHA1", "MD5"),
        uri(digits=5),
        uri(period=0),
    ],
)
def test_invalid_totp_is_redacted(bad):
    with pytest.raises(BrokerError) as exc:
        totp.generate_totp(bad)
    assert str(exc.value) == "invalid TOTP configuration"


@pytest.mark.parametrize(
    "tool,extra,field",
    [
        ("request_credential", {"credential_id": "primary"}, "password"),
        (
            "request_financial_fields",
            {"record_id": "card", "field_ids": ["card_number"]},
            "card_number",
        ),
        ("request_auth_code", {"account_id": "mail"}, "code"),
        ("request_auth_code_for_recipient", {"recipient": RECIPIENT}, "code"),
        ("request_messages_auth_code", {"source_id": "sms"}, "code"),
        ("request_otp", {}, "code"),
        ("request_totp_code", {"credential_id": "primary"}, "code"),
    ],
)
def test_local_delivery_single_consumer(monkeypatch, tool, extra, field):
    connection = vault()
    broker = connection.broker
    inbox = seed_surface(broker, tool)
    monkeypatch.setattr(service_otp, "datetime", inbox)
    monkeypatch.setattr(totp.time, "time", lambda: 30)
    broker.add_totp("primary", uri())
    result, wire = rpc(
        connection, tool, delivery="fmu", target_origin=ORIGIN, purpose="login", **extra
    )
    assert set(result) == {"handle", "fields", "expires_in"}
    assert result["handle"].startswith("afh_v1_") and result["expires_in"] == 60
    redeem = broker.handles.redeem
    token = result["handle"]
    for other in (
        "https://sub.care.test",
        "http://care.test",
        "https://care.test:8080",
    ):
        for target, doc in ((other, ORIGIN), (ORIGIN, other)):
            with pytest.raises(BrokerError, match="origin_mismatch"):
                redeem(token, target, doc)

    def claim(_):
        try:
            return redeem(token, ORIGIN, ORIGIN)[field]
        except BrokerError as exc:
            assert str(exc) == "handle_consumed"
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        hits = list(filter(None, pool.map(claim, range(8))))
    assert len(hits) == 1
    if tool in ("request_otp", "request_totp_code"):
        assert hits[0] == totp.generate_totp(uri(), timestamp=30)
    assert hits[0] not in wire and hits[0] not in json.dumps(broker.store.audits())
    assert RECIPIENT not in wire and "primary" not in wire


def test_handle_expiry_and_invalid_delivery(monkeypatch):
    b = vault().broker
    clock = [1]
    monkeypatch.setattr(handles.time, "monotonic", lambda: clock[0])
    token = b.handles.issue(ORIGIN, {"code": CODE})["handle"]
    clock[0] += 60
    with pytest.raises(BrokerError, match="handle_expired"):
        b.handles.redeem(token, ORIGIN, ORIGIN)
    with pytest.raises(BrokerError):
        b.request_messages_auth_code(AGENT, delivery="other")
    with pytest.raises(BrokerError):
        b.request_credential(AGENT, "fmu", "primary", purpose="login")


@pytest.mark.parametrize("delay", [3, 8, 18, 31])
@pytest.mark.parametrize("channel", ["email", "sms", "link"])
def test_adaptive_poll(monkeypatch, channel, delay):
    b = vault().broker
    case = {"channel": channel, "delay": delay}
    if channel == "link":
        case["body"] = "Verify at {link}"
    inbox = Inbox(b, case)
    monkeypatch.setattr(service_otp, "datetime", inbox)
    monkeypatch.setattr(service_otp, "sleep", inbox.sleep)
    monkeypatch.setattr(service_otp, "monotonic", lambda: inbox.seconds)

    def request():
        if channel == "link":
            return b.request_verification_link_for_recipient(
                AGENT, RECIPIENT, ORIGIN, "login", wait_seconds=90
            )
        return b.request_otp(AGENT, ORIGIN, "login", wait_seconds=90)

    if delay > 30:
        with pytest.raises(BrokerError):
            request()
        assert inbox.seconds == 30
    else:
        result = request()
        assert (
            result["url"].startswith(ORIGIN)
            if channel == "link"
            else result["code"] == CODE
        )
        assert inbox.seconds == {3: 4, 8: 11, 18: 22}[delay]
    assert inbox.reads == [
        t for t in [0, 1, 2, 4, 7, 11, 16, 22, 29, 30] if t <= inbox.seconds
    ]


@pytest.mark.parametrize("tool", ["request_messages_auth_code", "request_otp"])
@pytest.mark.parametrize("delay", [3, 21])
@pytest.mark.parametrize("previous", ["otp_stale", "otp_consumed"])
def test_sms_waits_for_fresh_match(monkeypatch, tool, delay, previous):
    b = vault().broker
    inbox = Inbox(b, {"channel": "sms", "delay": delay})
    old = replace(inbox.message, message_id="old",
                  sent_at=(inbox.start - timedelta(seconds=400 if previous == "otp_stale" else 1)).isoformat())
    recent = inbox.recent
    monkeypatch.setattr(inbox, "recent", lambda *a, **kw: [old, *recent(*a, **kw)])
    monkeypatch.setattr(service_otp, "datetime", inbox)
    monkeypatch.setattr(service_otp, "sleep", inbox.sleep)
    monkeypatch.setattr(service_otp, "monotonic", lambda: inbox.seconds)
    args = {"target_origin": ORIGIN, "purpose": "login", "wait_seconds": 20}
    if tool == "request_messages_auth_code":
        args["max_age_seconds"] = 105
    request = getattr(b, tool)
    consumed = previous == "otp_consumed"
    if consumed:
        assert request(AGENT, **{**args, "wait_seconds": 0})["provenance"]["message_id"] == "old"
        inbox.reads.clear()
    if delay > 20:
        with pytest.raises(AuthCodeError) as err:
            request(AGENT, **args)
        assert err.value.reason == previous
        assert inbox.reads == [0, 1, 2, 4, 7, 11, 16, 20]
        assert b.store.count("otp-consumed") == int(consumed)
    else:
        result = request(AGENT, **args)
        assert result["provenance"]["message_id"] == "one"
        assert inbox.reads == [0, 1, 2, 4]
        with pytest.raises(AuthCodeError) as err:
            request(AGENT, **{**args, "wait_seconds": 0})
        assert err.value.reason == "otp_consumed"
        assert inbox.seconds == 4
        assert b.store.count("otp-consumed") == 1 + int(consumed)


def test_sms_challenge_start_is_independent_of_message_age(monkeypatch):
    b = vault().broker
    inbox = Inbox(b, {"channel": "sms"})
    monkeypatch.setattr(service_otp, "datetime", inbox)
    start = inbox.start.isoformat().replace("+00:00", "Z")
    args = dict(target_origin=ORIGIN, purpose="login", wait_seconds=0,
                max_age_seconds=105, challenge_started_at=start, delivery="fmu")
    fresh = inbox.message
    for row, reason in [
        (replace(fresh, sent_at=(inbox.start - timedelta(seconds=1)).isoformat()), "otp_stale"),
        (replace(fresh, sender="Other", body=f"Other verification code is {CODE}"), "otp_service_mismatch"),
        (replace(fresh, message_id="ax:relative"), "otp_timestamp_unavailable"),
        (replace(fresh, sent_at=(inbox.start + timedelta(seconds=60)).isoformat()), "otp_not_found"),
    ]:
        inbox.message = row
        with pytest.raises(AuthCodeError) as err:
            b.request_messages_auth_code(AGENT, **args)
        assert err.value.reason == reason
    assert b.store.count("otp-consumed") == 0
    inbox.message = fresh
    for invalid in ["invalid", "2026-01-01T00:00:00", 1]:
        with pytest.raises(BrokerError, match="challenge_started_at"):
            b.request_messages_auth_code(AGENT, **{**args, "challenge_started_at": invalid})
    handle = b.request_messages_auth_code(AGENT, **args)
    assert set(handle) == {"handle", "fields", "expires_in"}
    assert b.handles.redeem(handle["handle"], ORIGIN, ORIGIN)["code"] == CODE


@pytest.mark.parametrize("legacy", [False, True])
def test_ax_relabel_cannot_reissue_sms(legacy):
    b = vault().broker
    b.add_source("messages", "messages", "Fixture")
    now = datetime.now().astimezone()

    def rows(label, pair="71"):
        body = f"Care verification code is {pair * 3}"
        return parse_ax_messages_snapshot(
            f'@a2 statictext "Care, Unread, {body}, {label}"', now=now
        )

    b.texts = rows("Now")
    args = dict(target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu")
    old = hashlib.sha256(f"Care\0Now\0Care verification code is {'71' * 3}".encode()).hexdigest()[:20]
    key = hashlib.sha256(f"messages\0messages\0ax:{old}".encode()).hexdigest()
    if legacy:
        b.store.put("otp-consumed", key, {"used_at": now.isoformat()})
    else:
        b.request_messages_auth_code(AGENT, **args)
        assert not b.store.put_if_absent("otp-consumed", key, {})
    for clock in [now.strftime("%H:%M"), "Just now", "Now"]:
        b.texts = rows(clock)
        with pytest.raises(AuthCodeError) as err:
            b.request_messages_auth_code(AGENT, **args)
        assert err.value.reason == "otp_consumed"
    b.texts = rows("Now", "72")
    assert "handle" in b.request_messages_auth_code(AGENT, **args)


def test_sms_rejects_future_challenge_start():
    b = vault().broker
    Inbox(b, {"channel": "sms"})
    future = (
        (datetime.now(UTC) + timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
    )
    with pytest.raises(BrokerError, match="challenge_started_at"):
        b.request_messages_auth_code(
            AGENT,
            target_origin=ORIGIN,
            purpose="login",
            wait_seconds=0,
            challenge_started_at=future,
        )


def test_sms_challenge_requires_time_and_selected_thread(monkeypatch):
    b = vault().broker
    inbox = Inbox(b, {"channel": "sms"})
    monkeypatch.setattr(service_otp, "datetime", inbox)
    monkeypatch.setattr(service_otp, "sleep", inbox.sleep)
    monkeypatch.setattr(service_otp, "monotonic", lambda: inbox.seconds)
    args = dict(
        target_origin=ORIGIN,
        purpose="login",
        sender="Care",
        conversation_scope="thread",
        max_age_seconds=105,
        challenge_started_at=inbox.start.isoformat().replace("+00:00", "Z"),
    )
    old = replace(
        inbox.message,
        message_id="old",
        sent_at=(inbox.start - timedelta(microseconds=1)).isoformat(),
    )
    foreign = replace(inbox.message, message_id="other", conversation_id="elsewhere")
    snapshots = iter([[], [foreign, old], [old, foreign], [old, inbox.message]])
    monkeypatch.setattr(inbox, "recent", lambda *a, **kw: next(snapshots))
    result = b.request_messages_auth_code(AGENT, wait_seconds=4, **args)
    assert inbox.seconds == 4
    assert result["provenance"]["message_id"] == "one"
    assert b.store.count("otp-consumed") == 1


def test_stale_sms_does_not_hide_authorized_email(monkeypatch):
    b = vault().broker
    Inbox(b, {"channel": "sms", "age": 400})
    mail = Inbox(b, {"channel": "email"})
    monkeypatch.setattr(service_otp, "datetime", mail)
    with pytest.raises(AuthCodeError) as err:
        b.request_otp(AGENT, ORIGIN, "login", channels=["messages"], wait_seconds=0)
    assert err.value.reason == "otp_stale" and not mail.reads
    result = b.request_otp(
        AGENT, ORIGIN, "login", channels=["messages", "email"], wait_seconds=0
    )
    assert result["provenance"]["source"] == "email"


def test_sms_handle_connection_failure_and_lost_ack(monkeypatch, tmp_path):
    b = vault().broker
    inbox = Inbox(b, {"channel": "sms"})
    monkeypatch.setattr(service_otp, "datetime", inbox)
    b.handles.shared = True
    args = dict(target_origin=ORIGIN, purpose="login", delivery="fmu", wait_seconds=0)
    attempts = []

    class Peer:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def settimeout(self, seconds):
            pass

        def connect(self, path):
            if not attempts:
                raise PermissionError

        def sendall(self, data):
            attempts.append("sent")
            raise ConnectionResetError

    monkeypatch.setattr(handles.socket, "socket", lambda *args: Peer())
    monkeypatch.setattr(handles.socket, "AF_UNIX", 1, raising=False)
    monkeypatch.setattr(handles.Path, "home", lambda: tmp_path)
    with pytest.raises(BrokerError):
        b.request_messages_auth_code(AGENT, **args)
    assert b.store.count("otp-consumed") == 0 and not attempts
    attempts.append("connected")
    monkeypatch.setattr(handles, "_connect_local", lambda peer: None)
    for reason in ("otp_delivery_uncertain", "otp_consumed"):
        with pytest.raises(AuthCodeError) as err:
            b.request_messages_auth_code(AGENT, **args)
        assert err.value.reason == reason
    assert attempts == ["connected", "sent"]
    assert b.store.count("otp-consumed") == 1


def test_unrelated_sms_does_not_hide_the_matching_mailbox(monkeypatch):
    b = vault().broker
    Inbox(
        b,
        {
            "channel": "sms",
            "sender": "Other",
            "body": "Your verification code is {code}",
        },
    )
    mail = Inbox(b, {"channel": "email"})
    monkeypatch.setattr(service_otp, "datetime", mail)
    result = b.request_otp(AGENT, ORIGIN, "login", wait_seconds=0)
    assert result["provenance"]["source"] == "email"
    assert b.store.count("otp-consumed") == 1


def test_cascade_interleaves_email_and_sms(monkeypatch):
    b = vault().broker
    sms = Inbox(b, {"channel": "sms", "delay": 8})
    mail = Inbox(b, {"channel": "email", "delay": 3})
    monkeypatch.setattr(service_otp, "datetime", mail)

    def advance(seconds):
        mail.sleep(seconds)
        sms.sleep(seconds)

    monkeypatch.setattr(service_otp, "sleep", advance)
    data = b.request_otp(AGENT, ORIGIN, "login", recipient=RECIPIENT)
    assert data["provenance"]["source"] == "email"
    assert mail.reads == sms.reads == [0, 1, 2, 4]
    assert b.store.count("otp-consumed") == 1


def test_cli_enrollment_and_alias_reopen(tmp_path, monkeypatch, capsys):
    path = tmp_path / "local.db"
    key = b"x" * 32
    b = Broker(Store(path, key=key))
    b.put_credential("primary", "Test", ORIGIN, "fixture", "synthetic")
    monkeypatch.setattr("agent_autofill.cli._store", lambda *args, **kwargs: b.store)
    monkeypatch.setattr("agent_autofill.cli.getpass.getpass", lambda *args: uri())
    assert (
        cli_parser.main(["credentials", "add-totp", "--credential-id", "primary"]) == 0
    )
    assert (
        cli_parser.main(
            [
                "otp-alias",
                "add",
                "--origin",
                ORIGIN,
                "--sender-domain",
                "notice.example",
            ]
        )
        == 0
    )
    assert (
        cli_parser.main(
            ["otp-alias", "add", "--origin", ORIGIN, "--brand", "Example Brand"]
        )
        == 0
    )
    assert cli_parser.main(["otp-alias", "list"]) == 0
    b.store.db.close()
    b = Broker(Store(path, key=key))
    assert b.list_credentials()[0]["has_totp"]
    assert b.match_credentials(origin=ORIGIN)[0]["has_totp"]
    assert b.match_credentials(origin=ORIGIN, webauthn=True)[0]["passkey_handoff"][
        "detected"
    ]
    assert "secret=" not in json.dumps(b.list_credentials()) + capsys.readouterr().out
    b.create_agent(AGENT)
    b.enable_trusted_local(AGENT)
    inbox = Inbox(b, {"channel": "email", "sender": "notice.example"})
    monkeypatch.setattr(service_otp, "datetime", inbox)
    assert b.request_auth_code(AGENT, "mail", ORIGIN, "login")["code"] == CODE
    Inbox(
        b,
        {
            "channel": "sms",
            "sender": "Example Brand",
            "body": "Your verification code is {code}",
        },
    )
    with pytest.raises(AuthCodeError, match="matched"):
        b.request_messages_auth_code(AGENT, "sms", "https://different.test", "login")
    assert b.request_messages_auth_code(AGENT, "sms", ORIGIN, "login")["code"] == CODE
    b.store.db.close()
    assert (
        b"notice.example" not in path.read_bytes()
        and b"otpauth" not in path.read_bytes()
    )


def test_consumed_sms_does_not_hide_email_or_touch_broker(monkeypatch):
    b = vault().broker
    sms = Inbox(b, {"channel": "sms"})
    Inbox(b, {"channel": "email"})
    monkeypatch.setattr(service_otp, "datetime", sms)
    monkeypatch.setattr(service_otp, "sleep", sms.sleep)
    monkeypatch.setattr(service_otp, "monotonic", lambda: sms.seconds)

    first = b.request_messages_auth_code(AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0)
    assert first["provenance"]["message_id"] == "one"

    # Consumed SMS must not hide a fresh authorized email code in request_otp.
    email_out = b.request_otp(AGENT, ORIGIN, "login", wait_seconds=0)
    assert email_out["provenance"]["source"] == "email"

    # Polling on a consumed-only SMS with delivery="fmu" must not touch the local daemon socket.
    b.handles = handles.Handles(shared=True)
    monkeypatch.setattr(
        handles, "_issue_local", lambda *a, **kw: pytest.fail("daemon touched for consumed SMS")
    )
    sms.reads.clear()
    with pytest.raises(AuthCodeError) as err:
        b.request_messages_auth_code(
            AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=4, delivery="fmu"
        )
    assert err.value.reason == "otp_consumed"
    assert sms.reads == [0, 1, 2, 4]


def test_consumed_newest_sms_never_falls_back_to_older_unconsumed(monkeypatch):
    b = vault().broker
    inbox = Inbox(b, {"channel": "sms"})
    older = replace(
        inbox.message,
        message_id="older",
        body=f"Care verification code is {'81' * 3}",
        sent_at=(inbox.start - timedelta(seconds=30)).isoformat(),
    )
    newer = replace(
        inbox.message,
        message_id="newer",
        body=f"Care verification code is {'82' * 3}",
        sent_at=(inbox.start - timedelta(seconds=1)).isoformat(),
    )
    monkeypatch.setattr(inbox, "recent", lambda *a, **kw: [older, newer])
    monkeypatch.setattr(service_otp, "datetime", inbox)

    first = b.request_messages_auth_code(AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0)
    assert first["provenance"]["message_id"] == "newer"
    with pytest.raises(AuthCodeError) as err:
        b.request_messages_auth_code(AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0)
    assert err.value.reason == "otp_consumed"
    assert b.store.count("otp-consumed") == 1


def test_same_timestamp_ax_consumed_and_fresh_selects_fresh():
    b = vault().broker
    b.add_source("messages", "messages", "Fixture")
    now = datetime.now().astimezone()
    first_row = parse_ax_messages_snapshot(
        f'@a1 statictext "Care, Care verification code is {"71" * 3}, Now"', now=now
    )
    second_row = parse_ax_messages_snapshot(
        f'@a2 statictext "Care, Care verification code is {"72" * 3}, Now"', now=now
    )
    # Two unconsumed rows at the exact same observation timestamp are ambiguous.
    b.texts = [*first_row, *second_row]
    args = dict(target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu")
    with pytest.raises(AuthCodeError) as amb:
        b.request_messages_auth_code(AGENT, **args)
    assert amb.value.reason == "otp_ambiguous"

    # Once the first preview is consumed, a concurrent fresh preview at the same timestamp wins.
    b.texts = first_row
    b.request_messages_auth_code(AGENT, **args)
    b.texts = [*first_row, *second_row]
    out = b.request_messages_auth_code(AGENT, **args)
    assert b.handles.redeem(out["handle"], ORIGIN, ORIGIN)["code"] == "72" * 3


def test_messages_preflight_is_readonly_and_requires_pinned_precise_scope(
    tmp_path, monkeypatch, capsys
):
    import io
    import os
    import sqlite3
    import time
    from contextlib import nullcontext

    from agent_autofill import local, messages_preflight, storage
    from agent_autofill.storage import KeyringProvider, _MacOsSecurityKeychain

    class MemoryBackend:
        def __init__(self):
            self.values: dict[tuple[str, str], str] = {}

        def get_password(self, service, account):
            return self.values.get((service, account))

        def set_password(self, service, account, password):
            self.values[(service, account)] = password

    monkeypatch.setattr(messages_preflight, "macos_keychain_non_interactive", nullcontext)
    backend = MemoryBackend()
    provider = KeyringProvider(backend=backend)
    store_path = tmp_path / "store.sqlite3"
    chat_db = tmp_path / "synthetic_chat.db"
    chat_conn = sqlite3.connect(chat_db)
    chat_conn.executescript(
        """
        create table handle(id text);
        create table chat(guid text, display_name text, chat_identifier text);
        create table message(text text, handle_id integer, date integer, is_from_me integer);
        create table chat_message_join(chat_id integer, message_id integer);
        insert into handle values('Care');
        insert into chat values('thread', 'Fixture', 'Care');
        """
    )

    def add_row(stamp, outgoing=0):
        rowid = chat_conn.execute(
            "insert into message values('Care code is 123456', 1, ?, ?)", (stamp, outgoing)
        ).lastrowid
        chat_conn.execute("insert into chat_message_join values(1, ?)", (rowid,))
        chat_conn.commit()

    connected = local.connect_service("codex", store_path, provider)
    try:
        connected.broker.store.put(
            "connection",
            "precise",
            {"kind": "messages", "source_id": "precise", "database": str(chat_db), "backend": "db"},
        )
        connected.broker.store.put(
            "connection", "sidebar", {"kind": "messages", "source_id": "sidebar", "backend": "ax"}
        )
        connected.broker.store.put(
            "connection",
            "default",
            {"kind": "messages", "source_id": "default", "database": str(chat_db), "backend": "auto"},
        )
        connected.broker.store.put(
            "connection",
            "missing",
            {
                "kind": "messages",
                "source_id": "missing",
                "database": str(tmp_path / "absent.db"),
                "backend": "db",
            },
        )
    finally:
        connected.close()

    def payload(**overrides):
        base = {
            "source_id": "precise",
            "target_origin": ORIGIN,
            "purpose": "login",
            "sender": "Care",
            "conversation_scope": "thread",
        }
        base.update(overrides)
        return json.dumps(base)

    # Read-only verification across all negative and positive cases.
    assert messages_preflight.preflight(store_path, "codex", "{bad", key_provider=provider) == "invalid_scope"
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(conversation_scope="*"), key_provider=provider
        )
        == "invalid_scope"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(target_origin="http://care.test"), key_provider=provider
        )
        == "invalid_scope"
    )
    assert (
        messages_preflight.preflight(store_path, "unpaired", payload(), key_provider=provider)
        == "pairing_unavailable"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(source_id="unknown"), key_provider=provider
        )
        == "source_unavailable"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(source_id="missing"), key_provider=provider
        )
        == "source_unavailable"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(source_id="sidebar"), key_provider=provider
        )
        == "otp_timestamp_unavailable"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(source_id="default"), key_provider=provider
        )
        == "otp_timestamp_unavailable"
    )
    assert (
        messages_preflight.preflight(store_path, "codex", payload(), key_provider=provider)
        == "scope_unverified"
    )

    now_ns = time.time_ns() - 978_307_200 * 10**9
    if now_ns // 1000 % 10**6 == 0:
        now_ns -= 1000
    add_row(now_ns, outgoing=None)
    assert messages_preflight.preflight(
        store_path, "codex", payload(), key_provider=provider
    ) == "scope_unverified"
    add_row(now_ns, outgoing=1)
    assert (
        messages_preflight.preflight(store_path, "codex", payload(), key_provider=provider)
        == "scope_unverified"
    )
    add_row(now_ns // 10**9)
    assert (
        messages_preflight.preflight(store_path, "codex", payload(), key_provider=provider)
        == "precision_unverified"
    )
    add_row((now_ns // 10**9) * 10**9)
    assert (
        messages_preflight.preflight(store_path, "codex", payload(), key_provider=provider)
        == "precision_unverified"
    )
    add_row(now_ns + 3600 * 10**9)
    assert (
        messages_preflight.preflight(store_path, "codex", payload(), key_provider=provider)
        == "precision_unverified"
    )
    add_row(now_ns)
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(sender="Other"), key_provider=provider
        )
        == "origin_unverified"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(sender="Care Alerts"), key_provider=provider
        )
        == "scope_unverified"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(conversation_scope="other"), key_provider=provider
        )
        == "scope_unverified"
    )
    assert (
        messages_preflight.preflight(store_path, "codex", payload(), key_provider=provider)
        == "scoped_timestamp_observed"
    )

    # Symlink store must be rejected fail-closed.
    if os.name != "nt":
        link = tmp_path / "link.sqlite3"
        link.symlink_to(store_path)
        assert (
            messages_preflight.preflight(link, "codex", payload(), key_provider=provider)
            == "pairing_unavailable"
        )

    # Real CLI path with injected keyring produces value-free JSON and exit codes 0/1.
    monkeypatch.setitem(
        sys.modules, "keyring", types.SimpleNamespace(get_keyring=lambda: backend)
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(payload()))
    assert cli_parser.main(["--db", str(store_path), "messages-preflight", "--service", "codex"]) == 0
    out_ok = capsys.readouterr().out
    assert json.loads(out_ok) == {
        "live_delivery_verified": False,
        "status": "scoped_timestamp_observed",
    }
    assert "123456" not in out_ok

    monkeypatch.setattr("sys.stdin", io.StringIO(payload(source_id="sidebar")))
    assert cli_parser.main(["--db", str(store_path), "messages-preflight", "--service", "codex"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "live_delivery_verified": False,
        "status": "otp_timestamp_unavailable",
    }

    # False-positive regressions: unrelated HTTPS origin, disallowed purpose, stale timestamp, NULL body.
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(target_origin="https://different.test"), key_provider=provider
        )
        == "origin_unverified"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(purpose="wire_transfer"), key_provider=provider
        )
        == "purpose_unverified"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(max_age_seconds=0), key_provider=provider
        )
        == "invalid_scope"
    )
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(max_age_seconds=True), key_provider=provider
        )
        == "invalid_scope"
    )

    # Saved credential binds short-code sender to target_origin and enforces allowed_purposes.
    store_edit = Store(store_path, key=provider.load(local.database_key_name(store_path)))
    try:
        edit_broker = Broker(store_edit, emit_star_hint=False)
        edit_broker.put_credential(
            "portal-cred",
            "Portal",
            "https://portal.test",
            "user@portal.test",
            "synthetic-pass",
            allowed_origins=["https://portal.test"],
            allowed_purposes=["login"],
        )
    finally:
        store_edit.db.close()
    assert (
        messages_preflight.preflight(
            store_path,
            "codex",
            payload(target_origin="https://portal.test", purpose="checkout"),
            key_provider=provider,
        )
        == "purpose_unverified"
    )
    assert (
        messages_preflight.preflight(
            store_path,
            "codex",
            payload(target_origin="https://portal.test", purpose="login"),
            key_provider=provider,
        )
        == "scoped_timestamp_observed"
    )

    # 1-year-old fractional timestamp and NULL body must NOT pass preflight.
    null_and_old_db = tmp_path / "null_old_chat.db"
    nc = sqlite3.connect(null_and_old_db)
    nc.executescript(
        """
        create table handle(id text);
        create table chat(guid text, display_name text, chat_identifier text);
        create table message(text text, handle_id integer, date integer, is_from_me integer);
        create table chat_message_join(chat_id integer, message_id integer);
        insert into handle values('Care');
        insert into chat values('thread', 'Fixture', 'Care');
        """
    )
    old_ns = now_ns - 365 * 24 * 3600 * 10**9
    nc.execute("insert into message values('Care code 999999', 1, ?, 0)", (old_ns,))
    nc.execute("insert into chat_message_join values(1, 1)")
    nc.execute("insert into message values(NULL, 1, ?, 0)", (now_ns,))
    nc.execute("insert into chat_message_join values(1, 2)")
    nc.commit()
    nc.close()
    store_edit2 = Store(store_path, key=provider.load(local.database_key_name(store_path)))
    try:
        store_edit2.put(
            "connection",
            "old_or_null",
            {"kind": "messages", "source_id": "old_or_null", "database": str(null_and_old_db), "backend": "db"},
        )
    finally:
        store_edit2.db.close()
    # NULL-body newest row is ignored; 1-year-old non-empty row fails with timestamp_stale.
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(source_id="old_or_null"), key_provider=provider
        )
        == "timestamp_stale"
    )
    # DB with ONLY NULL-body row fails with scope_unverified.
    nc2 = sqlite3.connect(null_and_old_db)
    nc2.execute("delete from message where ROWID=1")
    nc2.commit()
    nc2.close()
    assert (
        messages_preflight.preflight(
            store_path, "codex", payload(source_id="old_or_null"), key_provider=provider
        )
        == "scope_unverified"
    )

    # P2: Closed WAL fixtures for BOTH store.db and chat.db must create ZERO -wal/-shm sidecars,
    # even in a strict 0500 read-only directory on POSIX, AND active uncheckpointed WAL commits
    # must remain visible without stale immutable reads.
    wal_dir = tmp_path / "wal_check"
    wal_dir.mkdir()
    wal_store_path = wal_dir / "wal_store.sqlite3"
    wal_chat_path = wal_dir / "wal_chat.db"
    wchat = sqlite3.connect(wal_chat_path)
    wchat.execute("pragma journal_mode=wal")
    wchat.executescript(
        """
        create table handle(id text);
        create table chat(guid text, display_name text, chat_identifier text);
        create table message(text text, handle_id integer, date integer, is_from_me integer);
        create table chat_message_join(chat_id integer, message_id integer);
        insert into handle values('Care');
        insert into chat values('thread', 'Fixture', 'Care');
        """
    )
    wchat.execute("insert into message values('Care code is 246810', 1, ?, 0)", (now_ns,))
    wchat.execute("insert into chat_message_join values(1, 1)")
    wchat.commit()
    wchat.close()
    wconn = local.connect_service("walcheck", wal_store_path, provider)
    try:
        wconn.broker.store.put(
            "connection",
            "precise",
            {"kind": "messages", "source_id": "precise", "database": str(wal_chat_path), "backend": "db"},
        )
    finally:
        wconn.close()
    # Both WAL DBs are closed cleanly (header bytes 18:20 == 0x02,0x02, no -wal/-shm files).
    for base in (wal_store_path, wal_chat_path):
        assert not Path(f"{base}-wal").exists()
        assert not Path(f"{base}-shm").exists()
        assert base.read_bytes()[18:20] == b"\x02\x02"
    if os.name != "nt":
        os.chmod(wal_dir, 0o500)
    try:
        store_sha_before = hashlib.sha256(wal_store_path.read_bytes()).hexdigest()
        chat_sha_before = hashlib.sha256(wal_chat_path.read_bytes()).hexdigest()
        assert (
            messages_preflight.preflight(wal_store_path, "walcheck", payload(), key_provider=provider)
            == "scoped_timestamp_observed"
        )
        # Denied, wrong-key, missing-source, and unverified-scope calls on unchanged closed WAL
        # must NOT retry with allow_immutable=False and must create ZERO -wal/-shm sidecars.
        open_calls: list[bool] = []
        orig_open_ro = Store.open_readonly

        def spy_open_ro(cls, p, k, *, allow_immutable=True):
            open_calls.append(allow_immutable)
            return orig_open_ro(p, k, allow_immutable=allow_immutable)

        monkeypatch.setattr(Store, "open_readonly", classmethod(spy_open_ro))
        assert (
            messages_preflight.preflight(
                wal_store_path, "walcheck", payload(source_id="missing_src"), key_provider=provider
            )
            == "source_unavailable"
        )
        assert open_calls == [True]
        open_calls.clear()
        wrong_provider = KeyringProvider(backend=MemoryBackend())
        wrong_provider._persist_vault(
            {
                "version": 1,
                "database_keys": {local.database_key_name(wal_store_path): wrong_provider._encode(b"w" * 32)},
                "secrets": {
                    local._token_secret_name(wal_store_path, "walcheck"): wrong_provider._encode(
                        provider.get_secret(local._token_secret_name(wal_store_path, "walcheck"))
                    )
                },
            }
        )
        assert (
            messages_preflight.preflight(wal_store_path, "walcheck", payload(), key_provider=wrong_provider)
            == "binding_unavailable"
        )
        assert open_calls == [True]
        monkeypatch.setattr(Store, "open_readonly", orig_open_ro)
        for base in (wal_store_path, wal_chat_path):
            assert not Path(f"{base}-wal").exists()
            assert not Path(f"{base}-shm").exists()
        assert hashlib.sha256(wal_store_path.read_bytes()).hexdigest() == store_sha_before
        assert hashlib.sha256(wal_chat_path.read_bytes()).hexdigest() == chat_sha_before
    finally:
        if os.name != "nt":
            os.chmod(wal_dir, 0o700)

    # Unauthorized closed WAL store must ALSO stay sidecar-free with a single immutable attempt.
    denied_store_path = wal_dir / "denied_store.sqlite3"
    dconn = local.connect_service("deniedsvc", denied_store_path, provider)
    try:
        dconn.broker.store.put(
            "connection",
            "precise",
            {"kind": "messages", "source_id": "precise", "database": str(wal_chat_path), "backend": "db"},
        )
        denied_agent = dconn.broker.store.get("agent", "service:deniedsvc")
        assert denied_agent is not None
        denied_agent["trusted_local"] = False
        dconn.broker.store.put("agent", "service:deniedsvc", denied_agent)
    finally:
        dconn.close()
    assert not Path(f"{denied_store_path}-wal").exists()
    assert not Path(f"{denied_store_path}-shm").exists()
    denied_calls: list[bool] = []
    orig_open_ro2 = Store.open_readonly

    def spy_denied_open_ro(cls, p, k, *, allow_immutable=True):
        denied_calls.append(allow_immutable)
        return orig_open_ro2(p, k, allow_immutable=allow_immutable)

    monkeypatch.setattr(Store, "open_readonly", classmethod(spy_denied_open_ro))
    assert (
        messages_preflight.preflight(denied_store_path, "deniedsvc", payload(), key_provider=provider)
        == "binding_unavailable"
    )
    monkeypatch.setattr(Store, "open_readonly", orig_open_ro2)
    assert denied_calls == [True]
    assert not Path(f"{denied_store_path}-wal").exists()
    assert not Path(f"{denied_store_path}-shm").exists()

    # Closed -> write -> checkpoint -> closed transition during read: retry must see new data
    # and STILL create ZERO -wal/-shm sidecars.
    ckpt_chat = wal_dir / "ckpt_chat.db"
    cc = sqlite3.connect(ckpt_chat)
    cc.execute("pragma journal_mode=wal")
    cc.executescript(
        """
        create table handle(id text);
        create table chat(guid text, display_name text, chat_identifier text);
        create table message(oldtext text, handle_id integer, date integer, is_from_me integer);
        create table chat_message_join(chat_id integer, message_id integer);
        insert into handle values('Care');
        insert into chat values('thread', 'Fixture', 'Care');
        """
    )
    cc.commit()
    cc.close()
    wedit = Store(wal_store_path, key=provider.load(local.database_key_name(wal_store_path)))
    try:
        wedit.put(
            "connection",
            "ckpt_src",
            {"kind": "messages", "source_id": "ckpt_src", "database": str(ckpt_chat), "backend": "db"},
        )
    finally:
        wedit.db.close()
    assert not Path(f"{ckpt_chat}-wal").exists()
    assert not Path(f"{ckpt_chat}-shm").exists()
    from agent_autofill.messages_adapter import MacMessagesAdapter

    orig_checked = MacMessagesAdapter._open_readonly_checked
    mutated_once = {"done": False}

    def mutate_schema_during_timing(self, *, allow_immutable=True):
        db, resolved, before = orig_checked(self, allow_immutable=allow_immutable)
        if resolved == ckpt_chat.resolve() and not mutated_once["done"]:
            mutated_once["done"] = True
            w = sqlite3.connect(ckpt_chat)
            w.execute("alter table message add column text text")
            w.execute("insert into message(oldtext, text, handle_id, date, is_from_me) values('', 'Care code 555666', 1, ?, 0)", (now_ns,))
            w.execute("insert into chat_message_join values(1, 1)")
            w.commit()
            w.execute("pragma wal_checkpoint(TRUNCATE)")
            w.close()
        return db, resolved, before

    monkeypatch.setattr(MacMessagesAdapter, "_open_readonly_checked", mutate_schema_during_timing)
    assert (
        messages_preflight.preflight(
            wal_store_path, "walcheck", payload(source_id="ckpt_src"), key_provider=provider
        )
        == "scoped_timestamp_observed"
    )
    monkeypatch.setattr(MacMessagesAdapter, "_open_readonly_checked", orig_checked)
    assert not Path(f"{ckpt_chat}-wal").exists()
    assert not Path(f"{ckpt_chat}-shm").exists()

    # A second checkpoint must not force an ordinary read on the third attempt.
    original_stale = messages_preflight.sqlite_immutable_snapshot_stale
    checkpoints = []
    wal_key = provider.load(local.database_key_name(wal_store_path))

    def checkpoint_store(path, before):
        if path == wal_store_path and len(checkpoints) < 2:
            writer = Store(path, key=wal_key)
            try:
                config = writer.get("connection", "precise")
                config["backend"] = "db" if checkpoints else "ax"
                writer.put("connection", "precise", config)
                checkpoints.append(config["backend"])
            finally:
                writer.db.close()
        return original_stale(path, before)

    with monkeypatch.context() as patch:
        patch.setattr(messages_preflight, "sqlite_immutable_snapshot_stale", checkpoint_store)
        assert messages_preflight.preflight(
            wal_store_path, "walcheck", payload(), key_provider=provider
        ) == "scoped_timestamp_observed"
        assert checkpoints == ["ax", "db"]
        assert not Path(f"{wal_store_path}-wal").exists()
        assert not Path(f"{wal_store_path}-shm").exists()
        patch.setattr(messages_preflight, "sqlite_immutable_snapshot_stale", lambda *_: True)
        assert messages_preflight.preflight(
            wal_store_path, "walcheck", payload(), key_provider=provider
        ) == "binding_unavailable"

    # Active WAL visibility: uncheckpointed committed rows in BOTH store and chat.db MUST be seen.
    active_chat = sqlite3.connect(wal_chat_path)
    active_chat.execute("pragma wal_autocheckpoint=0")
    active_chat.execute("insert into handle values('North')")
    active_chat.execute("insert into chat values('north-thread', 'North', 'North')")
    rid = active_chat.execute(
        "insert into message values('North code is 135790', 2, ?, 0)", (now_ns,)
    ).lastrowid
    active_chat.execute("insert into chat_message_join values(2, ?)", (rid,))
    active_chat.commit()
    active_store = Store(wal_store_path, key=provider.load(local.database_key_name(wal_store_path)))
    active_store.db.execute("pragma wal_autocheckpoint=0")
    active_store.put(
        "connection",
        "precise2",
        {"kind": "messages", "source_id": "precise2", "database": str(wal_chat_path), "backend": "db"},
    )
    try:
        assert Path(f"{wal_chat_path}-wal").exists()
        assert Path(f"{wal_store_path}-wal").exists()
        assert (
            messages_preflight.preflight(
                wal_store_path,
                "walcheck",
                payload(
                    source_id="precise2",
                    target_origin="https://north.test",
                    sender="North",
                    conversation_scope="north-thread",
                ),
                key_provider=provider,
            )
            == "scoped_timestamp_observed"
        )
    finally:
        active_store.db.close()
        active_chat.close()

    # allow_migrate=False must read legacy Keychain items without calling _migrate_legacy_item.
    migrated: list[tuple[str, str]] = []

    class FakeLegacy:
        def get_password(self, svc, acct):
            return '{"version":1,"database_keys":{},"secrets":{}}'

    sec = _MacOsSecurityKeychain(FakeLegacy(), allow_migrate=False)
    monkeypatch.setattr(storage, "_macos_default_keychain_info", lambda: (0, "/tmp/login.keychain-db", 0x3))
    monkeypatch.setattr(storage, "_macos_get_keychain_user_interaction", lambda: (0, False))
    monkeypatch.setattr(storage, "_macos_inspect_item_access", lambda s, a: (0, True, False))
    monkeypatch.setattr(sec, "_migrate_legacy_item", lambda s, a, v, k: migrated.append((s, a)))
    assert sec.get_password("agent-autofill", "vault:v1") is not None
    assert migrated == []

    # Verify zero store writes/claims/audits occurred during preflight.
    verify_store = Store.open_readonly(store_path, provider.load(local.database_key_name(store_path)))
    try:
        assert verify_store.count("otp-consumed") == 0
        assert verify_store.audits() == []
    finally:
        verify_store.db.close()
        chat_conn.close()


def test_ax_mixed_legacy_clock_labels_single_issuance(tmp_path, monkeypatch):
    import hashlib
    import os
    import socket as sock_mod
    import sqlite3
    import threading
    from cryptography.fernet import InvalidToken

    from agent_autofill.messages_adapter import _ax_row_id
    from agent_autofill.models import EmailMessage

    now = datetime.now().astimezone()
    body = f"Care verification code is {'71' * 3}"
    fresh_body = f"Care verification code is {'79' * 3}"
    hour24, minute = now.hour, now.minute
    hour12 = hour24 % 12 or 12
    meridiem = "AM" if hour24 < 12 else "PM"
    meridiem_lower = meridiem.lower()
    clock_labels = list(
        dict.fromkeys(
            [
                f"{hour12}:{minute:02d} {meridiem_lower}",
                f"{hour12}:{minute:02d}  {meridiem_lower[0]}{meridiem[1]}",
                f"{hour12:02d}:{minute:02d}\u202f{meridiem_lower}",
                f"{hour12}:{minute:02d} {meridiem}",
                f"{hour24:02d}:{minute:02d}",
                f"{hour24}:{minute:02d}",
            ]
        )
    )

    def ax_rows(label: str, *, text: str = body):
        return parse_ax_messages_snapshot(
            f'@a2 statictext "Care, Unread, {text}, {label}"', now=now
        )

    def legacy_claim_and_audit(
        store: Store,
        row_id: str,
        *,
        source: str = "messages",
        conversation_id: str = "ax:Care",
    ) -> str:
        key_hash = hashlib.sha256(f"messages\0{source}\0{row_id}".encode()).hexdigest()
        if not store.put_if_absent("otp-consumed", key_hash, {"used_at": now.astimezone(UTC).isoformat()}):
            return "consumed"
        store.audit(
            AGENT,
            "messages.otp",
            source,
            now.astimezone(UTC).isoformat(),
            {
                "conversation_id": conversation_id,
                "message_id": row_id,
                "target_origin": ORIGIN,
                "purpose": "login",
                "origin_policy": "target-origin",
            },
        )
        return "issued"

    # Part A: Default legacy-compatible file store.
    # Candidate isolates AX BEFORE consumption (0 markers, 0 audits, 0 triggers), so legacy
    # rollback and DB/email flows on the SAME source and conversation suffer zero data loss
    # and zero conversation-wide suppression.
    key = b"k" * 32
    db_compat = tmp_path / "compat.sqlite3"
    b_compat = Broker(Store(db_compat, key=key))
    try:
        assert not b_compat.store.supports_stable_ax_replay()
        before = b_compat.store.db.total_changes
        with pytest.raises(FileExistsError):
            Store(db_compat, key=key, create_stable_ax_only=True)
        with pytest.raises(ValueError, match="fresh store"):
            b_compat.store.enable_stable_ax_only()
        assert b_compat.store.db.total_changes == before
        assert (
            b_compat.store.db.execute(
                "select count(*) from sqlite_master where type='trigger'"
            ).fetchone()[0]
            == 0
        )
        b_compat.create_agent(AGENT)
        b_compat.enable_trusted_local(AGENT)
        b_compat.add_source("messages", "messages", "Fixture")
        b_compat.texts = ax_rows("Now")
        with pytest.raises(AuthCodeError) as err:
            b_compat.request_messages_auth_code(
                AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
            )
        assert err.value.reason == "otp_timestamp_unavailable"
        assert b_compat.store.count("otp-consumed") == 0
        assert b_compat.store.audits() == []

        # request_otp does NOT let AX otp_timestamp_unavailable hide an authorized email channel.
        b_compat.add_source("mail", "email", "Mail")
        b_compat.email["mail"] = [
            EmailMessage(
                "m-fallback",
                "mail",
                "otp@care.test",
                "Login",
                f"Care verification code is {'75' * 3}",
                now.astimezone(UTC).isoformat(),
            )
        ]
        via_mail = b_compat.request_otp(AGENT, ORIGIN, "login", wait_seconds=0, delivery="fmu")
        assert via_mail["handle"].startswith("afh_v1_")
        assert b_compat.store.audits()[-1]["operation"] == "email.otp"
        assert b_compat.store.count("otp-consumed") == 1

        # Legacy AX on default store succeeds once, and a genuinely different fresh DB SMS on the
        # SAME source and SAME conversation still succeeds in both Candidate and legacy rollback.
        assert legacy_claim_and_audit(b_compat.store, _ax_row_id("Care", clock_labels[0], body)) == "issued"
        before = b_compat.store.db.total_changes
        with pytest.raises(ValueError, match="fresh store"):
            b_compat.store.enable_stable_ax_only()
        with pytest.raises(AuthCodeError, match="isolated"):
            b_compat.request_messages_auth_code(
                AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
            )
        assert b_compat.store.db.total_changes == before
        b_compat.texts = [
            TextMessage("db-1", "ax:Care", "Care", fresh_body, now.astimezone(UTC).isoformat())
        ]
        cand_db = b_compat.request_messages_auth_code(
            AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
        )
        assert cand_db["handle"].startswith("afh_v1_")
        # Legacy DB rollback on the exact same source_id="messages" also succeeds with 0 marker burn.
        assert (
            legacy_claim_and_audit(b_compat.store, "db-rollback-2", conversation_id="thread")
            == "issued"
        )
        assert len(b_compat.store.audits()) == 4
    finally:
        b_compat.store.db.close()

    # Concurrent mixed-runtime races on default store: Candidate "Now" vs Legacy lowercase /
    # multi-space clock labels -> strictly 1 winner, 1 audit, 0 orphaned markers.
    for trial in range(4):
        race_db = tmp_path / f"compat_race_{trial}.sqlite3"
        seed = Broker(Store(race_db, key=key))
        seed.create_agent(AGENT)
        seed.enable_trusted_local(AGENT)
        seed.add_source("messages", "messages", "Fixture")
        seed.store.db.close()

        race_label = clock_labels[trial % 3]
        barrier = threading.Barrier(2)
        outcomes: list[str] = []
        lock = threading.Lock()

        def run_cand():
            s = Store(race_db, key=key)
            try:
                b = Broker(s)
                b.texts = ax_rows("Now")
                barrier.wait()
                try:
                    b.request_messages_auth_code(
                        AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
                    )
                    res = "issued"
                except AuthCodeError as exc:
                    res = exc.reason
                with lock:
                    outcomes.append(res)
            finally:
                s.db.close()

        def run_legacy():
            s = Store(race_db, key=key)
            try:
                barrier.wait()
                res = legacy_claim_and_audit(s, _ax_row_id("Care", race_label, body))
                with lock:
                    outcomes.append(res)
            finally:
                s.db.close()

        t1 = threading.Thread(target=run_cand)
        t2 = threading.Thread(target=run_legacy)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        assert outcomes.count("issued") == 1, f"trial={trial} label={race_label} outcomes={outcomes}"
        check = Store(race_db, key=key)
        try:
            assert len(check.audits()) == 1
            assert check.count("otp-consumed") == 1
        finally:
            check.db.close()

    # Atomic rollback: forced audit failure leaves 0 consumed markers and retry succeeds.
    db_atom = tmp_path / "atomic_audit.sqlite3"
    ba = Broker(Store(db_atom, key=key, create_stable_ax_only=True))
    try:
        ba.create_agent(AGENT)
        ba.enable_trusted_local(AGENT)
        ba.add_source("messages", "messages", "Fixture")
        ba.store.db.execute(
            "create trigger fail_audit_once before insert on audit "
            "begin select raise(abort, 'injected_audit_failure'); end"
        )
        ba.store.db.commit()
        ba.texts = ax_rows("Now")
        with pytest.raises(sqlite3.IntegrityError):
            ba.request_messages_auth_code(
                AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
            )
        assert ba.store.count("otp-consumed") == 0
        assert ba.store.audits() == []
        ba.store.db.execute("drop trigger fail_audit_once")
        ba.store.db.commit()
        retried = ba.request_messages_auth_code(
            AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
        )
        assert retried["handle"].startswith("afh_v1_")
        assert ba.store.count("otp-consumed") == 6
        assert len(ba.store.audits()) == 1
    finally:
        ba.store.db.close()

    # Part B: Explicitly isolated 0.3.10+-only file store.
    # Unmodified 0.3.7 fails at Store open (key_check has "v2:" prefix) BEFORE any claim,
    # while Candidate Python/Rust share full relabel single-use + immediate fresh AX codes.
    db_iso = tmp_path / "isolated_ax.sqlite3"
    b_iso = Broker(Store(db_iso, key=key, create_stable_ax_only=True))
    assert b_iso.store.supports_stable_ax_replay()
    raw_kc = b_iso.store.db.execute("select value from store_meta where key='key_check'").fetchone()[0]
    assert raw_kc.startswith("v2:")
    with pytest.raises(InvalidToken):
        b_iso.store.cipher.decrypt(raw_kc.encode())
    b_iso.create_agent(AGENT)
    b_iso.enable_trusted_local(AGENT)
    b_iso.add_source("messages", "messages", "Fixture")
    b_iso.texts = ax_rows("Now")
    first = b_iso.request_messages_auth_code(
        AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
    )
    assert first["handle"].startswith("afh_v1_")
    assert b_iso.store.count("otp-consumed") == 6
    b_iso.store.db.close()

    reopened_iso = Store(db_iso, key=key)
    try:
        assert reopened_iso.supports_stable_ax_replay()
        cand_iso = Broker(reopened_iso)
        for label in clock_labels:
            cand_iso.texts = ax_rows(label)
            with pytest.raises(AuthCodeError) as err:
                cand_iso.request_messages_auth_code(
                    AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
                )
            assert err.value.reason == "otp_consumed", label
        assert len(reopened_iso.audits()) == 1
        cand_iso.texts = ax_rows("Now", text=fresh_body)
        second = cand_iso.request_messages_auth_code(
            AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
        )
        assert second["handle"].startswith("afh_v1_")
        assert len(reopened_iso.audits()) == 2
    finally:
        reopened_iso.db.close()

    # Concurrent Candidate-vs-Candidate AX races on isolated store across relabeled clock strings.
    for trial in range(4):
        iso_race = tmp_path / f"iso_race_{trial}.sqlite3"
        seed = Broker(Store(iso_race, key=key, create_stable_ax_only=True))
        seed.create_agent(AGENT)
        seed.enable_trusted_local(AGENT)
        seed.add_source("messages", "messages", "Fixture")
        seed.store.db.close()

        label_b = clock_labels[trial % 3]
        barrier = threading.Barrier(2)
        outcomes = []
        lock = threading.Lock()

        def run_iso_reader(label: str):
            s = Store(iso_race, key=key)
            try:
                b = Broker(s)
                b.texts = ax_rows(label)
                barrier.wait()
                try:
                    b.request_messages_auth_code(
                        AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
                    )
                    res = "issued"
                except AuthCodeError as exc:
                    res = exc.reason
                with lock:
                    outcomes.append(res)
            finally:
                s.db.close()

        t1 = threading.Thread(target=run_iso_reader, args=("Now",))
        t2 = threading.Thread(target=run_iso_reader, args=(label_b,))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        assert sorted(outcomes) == ["issued", "otp_consumed"], outcomes
        check = Store(iso_race, key=key)
        try:
            assert len(check.audits()) == 1
        finally:
            check.db.close()

    # Part C: Shared legacy 0.3.7 daemon (no stable_ax_replay in /v1/health) excludes AX fail-closed
    # even on an isolated store, while keeping db queue interop working.
    if os.name != "nt":
        import tempfile

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="aa") as short_home:
            fake_home = Path(short_home)
            sock_path = fake_home / ".local/state/agent-autofill/broker.sock"
            sock_path.parent.mkdir(parents=True)
            monkeypatch.setenv("HOME", str(fake_home))
            monkeypatch.setenv("USERPROFILE", str(fake_home))
            server = sock_mod.socket(sock_mod.AF_UNIX)
            server.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            server.listen(4)
            served: list[str] = []

            def serve_legacy():
                for _ in range(2):
                    conn, _ = server.accept()
                    with conn:
                        req = conn.recv(4096).decode()
                        first_line = req.splitlines()[0] if req else ""
                        served.append(first_line)
                        if first_line.startswith("GET /v1/health"):
                            payload = json.dumps(
                                {"status": "ok", "pid": os.getpid(), "build": [1, 1], "version": "0.3.7"}
                            ).encode()
                        else:
                            payload = json.dumps({"handle": "afh_v1_" + "a" * 64}).encode()
                        conn.sendall(
                            f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
                            + payload
                        )

            thread = threading.Thread(target=serve_legacy, daemon=True)
            thread.start()
            try:
                b3 = vault().broker
                b3.add_source("messages", "messages", "Fixture")
                b3.handles = handles.Handles(shared=True)
                b3.texts = ax_rows("Now")
                with pytest.raises(AuthCodeError) as err:
                    b3.request_messages_auth_code(
                        AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
                    )
                assert err.value.reason == "otp_timestamp_unavailable"
                assert b3.store.count("otp-consumed") == 0

                # DB row against the same legacy 0.3.7 daemon queue still succeeds.
                b3.texts = [
                    TextMessage("db-1", "thread", "Care", f"Care verification code is {'73' * 3}", now.astimezone(UTC).isoformat())
                ]
                out = b3.request_messages_auth_code(
                    AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0, delivery="fmu"
                )
                assert out["handle"] == "afh_v1_" + "a" * 64
            finally:
                thread.join(timeout=3)
                server.close()


def test_disappearing_newest_consumed_sms_never_falls_back_across_polls(monkeypatch):
    def make_env():
        b = vault().broker
        sms = Inbox(b, {"channel": "sms"})
        monkeypatch.setattr(service_otp, "datetime", sms)
        monkeypatch.setattr(service_otp, "sleep", sms.sleep)
        monkeypatch.setattr(service_otp, "monotonic", lambda: sms.seconds)
        older = replace(
            sms.message,
            message_id="older",
            body=f"Care verification code is {'81' * 3}",
            sent_at=(sms.start - timedelta(seconds=30)).isoformat(),
        )
        newer = replace(
            sms.message,
            message_id="newer",
            body=f"Care verification code is {'82' * 3}",
            sent_at=(sms.start - timedelta(seconds=8)).isoformat(),
        )
        tied = replace(
            sms.message,
            message_id="tied",
            body=f"Care verification code is {'83' * 3}",
            sent_at=(sms.start - timedelta(seconds=8)).isoformat(),
        )
        fresh = replace(
            sms.message,
            message_id="fresh",
            body=f"Care verification code is {'84' * 3}",
            sent_at=sms.start.isoformat(),
        )
        started = (sms.start - timedelta(seconds=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
        monkeypatch.setattr(sms, "recent", lambda *a, **kw: [newer])
        assert (
            b.request_messages_auth_code(
                AGENT, target_origin=ORIGIN, purpose="login", wait_seconds=0
            )["provenance"]["message_id"]
            == "newer"
        )
        return b, sms, older, newer, tied, fresh, started

    # 1. Direct scoped SMS (challenge_started_at 40s ago, ages 30s & 8s, max_age=105):
    # Poll 1 sees [older, consumed newer], Poll 2+ sees [older] -> must time out otp_consumed.
    b, sms, older, newer, _, _, started = make_env()
    polls = iter([[older, newer], [older], [older], [older]])
    monkeypatch.setattr(sms, "recent", lambda *a, **kw: next(polls, [older]))
    with pytest.raises(AuthCodeError) as err:
        b.request_messages_auth_code(
            AGENT,
            target_origin=ORIGIN,
            purpose="login",
            conversation_scope="thread",
            sender="Care",
            max_age_seconds=105,
            challenge_started_at=started,
            wait_seconds=4,
        )
    assert err.value.reason == "otp_consumed"
    assert b.store.count("otp-consumed") == 1

    # 2. Direct SMS: disappearing newest -> delayed fresh within budget succeeds.
    b, sms, older, newer, _, fresh, started = make_env()
    polls = iter([[older, newer], [older], [older, fresh]])
    monkeypatch.setattr(sms, "recent", lambda *a, **kw: next(polls, [older, fresh]))
    out = b.request_messages_auth_code(
        AGENT,
        target_origin=ORIGIN,
        purpose="login",
        max_age_seconds=105,
        challenge_started_at=started,
        wait_seconds=4,
    )
    assert out["provenance"]["message_id"] == "fresh"

    # 3. Direct SMS: tied fresh candidate at the consumed newest timestamp IS allowed.
    b, sms, older, newer, tied, _, started = make_env()
    polls = iter([[older, newer], [older, tied]])
    monkeypatch.setattr(sms, "recent", lambda *a, **kw: next(polls, [older, tied]))
    out = b.request_messages_auth_code(
        AGENT,
        target_origin=ORIGIN,
        purpose="login",
        max_age_seconds=105,
        challenge_started_at=started,
        wait_seconds=4,
    )
    assert out["provenance"]["message_id"] == "tied"

    # 4. request_otp: disappearing newest consumed SMS must NOT fall back to older across polls.
    b, sms, older, newer, _, _, _ = make_env()
    polls = iter([[older, newer], [older], [older], [older]])
    monkeypatch.setattr(sms, "recent", lambda *a, **kw: next(polls, [older]))
    with pytest.raises(AuthCodeError) as err:
        b.request_otp(AGENT, ORIGIN, "login", wait_seconds=4)
    assert err.value.reason == "otp_consumed"
    assert b.store.count("otp-consumed") == 1

    # 5. request_otp: disappearing newest SMS + delayed fresh authorized email -> email wins, older SMS never issued.
    b, sms, older, newer, _, _, _ = make_env()
    mail = Inbox(b, {"channel": "email"})
    sms_polls = iter([[older, newer], [older]])
    mail_polls = iter([[], [mail.message]])
    monkeypatch.setattr(sms, "recent", lambda *a, **kw: next(sms_polls, [older]))
    monkeypatch.setattr(mail, "recent", lambda *a, **kw: next(mail_polls, [mail.message]))
    out = b.request_otp(AGENT, ORIGIN, "login", wait_seconds=4)
    assert out["provenance"]["source"] == "email"
    assert b.store.count("otp-consumed") == 2
    assert all(a["metadata"].get("message_id") != "older" for a in b.store.audits())
