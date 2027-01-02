# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import base64
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from agent_autofill import cli_parser, handles, service_otp, totp
from agent_autofill.messages_adapter import parse_ax_messages_snapshot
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

    from agent_autofill import local, messages_preflight, storage
    from agent_autofill.storage import KeyringProvider, _MacOsSecurityKeychain

    class MemoryBackend:
        def __init__(self):
            self.values: dict[tuple[str, str], str] = {}

        def get_password(self, service, account):
            return self.values.get((service, account))

        def set_password(self, service, account, password):
            self.values[(service, account)] = password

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
    if now_ns % 10**9 == 0:
        now_ns += 123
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
    import keyring

    monkeypatch.setattr(keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr("sys.stdin", io.StringIO(payload()))
    assert cli_parser.main(["--db", str(store_path), "messages-preflight", "--service", "codex"]) == 0
    out_ok = capsys.readouterr().out
    assert json.loads(out_ok) == {"status": "scoped_timestamp_observed"}
    assert "123456" not in out_ok

    monkeypatch.setattr("sys.stdin", io.StringIO(payload(source_id="sidebar")))
    assert cli_parser.main(["--db", str(store_path), "messages-preflight", "--service", "codex"]) == 1
    assert json.loads(capsys.readouterr().out) == {"status": "otp_timestamp_unavailable"}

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
