# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from agent_autofill.messages_adapter import (
    _APPLE_EPOCH,
    MacMessagesAdapter,
    MessagesUnavailable,
    _sender_matches_filter,
    parse_ax_messages_snapshot,
)


def test_integer_apple_time_never_rounds_up_across_challenge_start():
    ns = 800_000_000_000_000_000
    start = datetime.fromisoformat(MacMessagesAdapter._date(ns))
    assert start - datetime.fromisoformat(MacMessagesAdapter._date(ns - 1)) == timedelta(microseconds=1)
    assert start == datetime.fromisoformat(MacMessagesAdapter._date(ns + 1))


@pytest.mark.parametrize(("candidate", "wanted", "matches"), [
    ("alice12345@example.com", "other12345@example.net", False),
    ("Alice12345", "12345", False),
    ("12345", "名12345", False),
    ("123@45", "12345", False),
    ("12-34", "1234", False),
    ("ALICE12345@EXAMPLE.COM", "alice12345@example.com", True),
    ("12-345", "12345", True),
    ("(800) 555-1234", "+18005551234", True),
])
def test_sender_filter_only_normalizes_phone_numbers(candidate, wanted, matches):
    assert _sender_matches_filter(candidate, wanted) is matches


def test_messages_adapter_reads_only_requested_scope(tmp_path):
    path = tmp_path / "chat.db"
    db = sqlite3.connect(path)
    db.executescript("""
      create table message (ROWID integer primary key, text text, handle_id integer, date integer);
      create table handle (ROWID integer primary key, id text);
      create table chat_message_join (chat_id integer, message_id integer);
      create table chat (ROWID integer primary key, guid text, display_name text);
    """)
    db.execute("insert into chat values (1,'iMessage;-;+1555','Test')")
    db.execute("insert into handle values (1,'+1555')")
    db.execute("insert into message values (1,'hello',1,0)")
    db.execute("insert into chat_message_join values (1,1)")
    db.commit()
    db.close()
    adapter = MacMessagesAdapter(path)
    assert adapter.search("hello", "iMessage;-;+1555")[0].body == "hello"
    assert adapter.search("hello", "other") == []


@pytest.mark.parametrize("raw", [None, "invalid", float("nan"), float("inf"), 10**40])
def test_malformed_messages_dates_remain_unknown(raw):
    assert MacMessagesAdapter._date(raw) is None


def test_messages_date_preserves_apple_epoch():
    assert MacMessagesAdapter._date(0) == "2001-01-01T00:00:00+00:00"


def test_messages_adapter_decodes_attributed_body_when_text_is_null(tmp_path):
    path = tmp_path / "chat.db"
    db = sqlite3.connect(path)
    db.executescript("""
      create table message (ROWID integer primary key, text text, attributedBody blob, handle_id integer, date integer);
      create table handle (ROWID integer primary key, id text);
      create table chat_message_join (chat_id integer, message_id integer);
      create table chat (ROWID integer primary key, guid text, display_name text);
    """)
    payload = b"Your verification token is 482910"
    typedstream_blob = (
        b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00"
        b"\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+"
        + bytes([len(payload)])
        + payload
        + b"\x86\x84\x02iI\x01\x1c\x92"
    )
    db.execute("insert into chat values (1,'iMessage;-;+1555','Test')")
    db.execute("insert into handle values (1,'+1555')")
    db.execute("insert into message values (1,null,?,1,0)", (typedstream_blob,))
    db.execute("insert into chat_message_join values (1,1)")
    db.commit()
    db.close()
    adapter = MacMessagesAdapter(path)
    results = adapter.search("verification", "iMessage;-;+1555")
    assert len(results) == 1
    assert results[0].body == "Your verification token is 482910"
    assert adapter.get("1").body == "Your verification token is 482910"


def _apple_ns(dt: datetime) -> int:
    return int((dt - _APPLE_EPOCH).total_seconds() * 1_000_000_000)


def _create_full_messages_db(path):
    db = sqlite3.connect(path)
    db.executescript("""
      create table message (
        ROWID integer primary key,
        text text,
        attributedBody blob,
        handle_id integer,
        date integer,
        is_from_me integer default 0,
        associated_message_type integer default 0
      );
      create table handle (ROWID integer primary key, id text);
      create table chat_message_join (chat_id integer, message_id integer);
      create table chat (ROWID integer primary key, guid text, display_name text, chat_identifier text);
    """)
    return db


def test_messages_adapter_recent_filters_outbound_reactions_and_old_messages(tmp_path):
    path = tmp_path / "chat.db"
    db = _create_full_messages_db(path)
    now = datetime.now(UTC)
    db.execute("insert into chat values (1,'SMS;-;22395','','22395')")
    db.execute("insert into chat values (2,'SMS;-;+18005551234','','+18005551234')")
    db.execute("insert into handle values (1,'22395')")
    # 1: recent incoming short-code SMS with handle_id=0 (sender recovered from chat_identifier)
    db.execute(
        "insert into message values (1,'Your GitHub verification code is 482910',null,0,?,0,0)",
        (_apple_ns(now - timedelta(seconds=20)),),
    )
    # 2: recent outbound message (must be excluded)
    db.execute(
        "insert into message values (2,'My code is 999999',null,1,?,1,0)",
        (_apple_ns(now - timedelta(seconds=10)),),
    )
    # 3: tapback reaction (must be excluded)
    db.execute(
        "insert into message values (3,'Liked \"Your GitHub verification code is 482910\"',null,1,?,0,2000)",
        (_apple_ns(now - timedelta(seconds=5)),),
    )
    # 4: old message outside lookback
    db.execute(
        "insert into message values (4,'Your GitHub verification code is 111111',null,1,?,0,0)",
        (_apple_ns(now - timedelta(seconds=3600)),),
    )
    # 5: recent SMS in second chat with E.164 handle
    db.execute("insert into handle values (2,'+18005551234')")
    db.execute(
        "insert into message values (5,'G-654321 is your Google verification code.',null,2,?,0,0)",
        (_apple_ns(now - timedelta(seconds=15)),),
    )
    for mid, cid in [(1, 1), (2, 1), (3, 1), (4, 1), (5, 2)]:
        db.execute("insert into chat_message_join values (?,?)", (cid, mid))
    db.commit()
    db.close()

    adapter = MacMessagesAdapter(path)
    assert adapter.check_connection() == {"status": "ready", "backend": "db"}
    recent = adapter.recent(max_age_seconds=300)
    assert [m.message_id for m in recent] == ["5", "1"]
    assert recent[1].sender == "22395"
    # Sender filter supports both 10-digit US/CA numbers and short codes.
    filtered = adapter.recent(max_age_seconds=300, sender="800-555-1234")
    assert [m.message_id for m in filtered] == ["5"]
    scoped = adapter.recent(max_age_seconds=300, conversation_scope="SMS;-;22395")
    assert [m.message_id for m in scoped] == ["1"]


def test_sms_issuance_requires_precise_incoming_database_row(tmp_path):
    from agent_autofill.messages_preflight import _timing
    from agent_autofill.service import AuthCodeError, Broker
    from agent_autofill.storage import Store

    path = tmp_path / "chat.db"
    db = _create_full_messages_db(path)
    db.executescript("""
        insert into handle values(1,'Care');
        insert into chat values(1,'thread','','Care');
        insert into chat_message_join values(1,1);
    """)
    seconds = int((datetime.now(UTC) - _APPLE_EPOCH).total_seconds()) - 1
    precise = seconds * 10**9 + 500_000_000
    db.execute("insert into message values(1,?,null,1,?,0,0)", ("Care code is " + "71"*3, precise))
    adapter = MacMessagesAdapter(path, backend="db")
    broker = Broker(Store())
    broker.register_message_adapter("messages", adapter, "Fixture")
    agent = "service:fixture"
    broker.create_agent(agent)
    broker.enable_trusted_local(agent)

    def issue():
        return broker.request_messages_auth_code(
            agent, target_origin="https://care.test", purpose="login", sender="Care",
            conversation_scope="thread", wait_seconds=0, delivery="fmu",
        )

    for direction, stamp, status in [
        (None, precise, "scope_unverified"),
        (1, precise, "scope_unverified"),
        (0, seconds, "precision_unverified"),
        (0, seconds * 10**9, "precision_unverified"),
        (0, precise + 60 * 10**9, "precision_unverified"),
        (0, precise - 400 * 10**9, "timestamp_stale"),
    ]:
        db.execute("update message set is_from_me=?, date=?", (direction, stamp))
        db.commit()
        assert _timing(adapter, "Care", "thread", 300) == status
        with pytest.raises(AuthCodeError):
            issue()
    db.execute("update message set date=?", (precise,))
    db.execute("alter table message rename column is_from_me to unknown_direction")
    db.commit()
    assert _timing(adapter, "Care", "thread", 300) == "scope_unverified"
    with pytest.raises(AuthCodeError):
        issue()
    assert broker.store.count("otp-consumed") == 0
    assert broker.store.audits() == []
    db.execute("alter table message rename column unknown_direction to is_from_me")
    # A newer coarse row bars fallback. An older one cannot hide a fresh precise row.
    db.execute("insert into message select 2,text,null,1,?,0,0 from message", ((seconds + 1) * 10**9,))
    db.execute("insert into chat_message_join values(1,2)")
    db.commit()
    with pytest.raises(AuthCodeError) as coarse:
        issue()
    assert coarse.value.reason == "otp_timestamp_unavailable"
    assert broker.store.count("otp-consumed") == len(broker.store.audits()) == 0
    db.execute("update message set date=? where ROWID=2", ((seconds - 1) * 10**9,))
    db.commit()
    db.close()
    assert "handle" in issue()
    with pytest.raises(AuthCodeError) as err:
        issue()
    assert err.value.reason == "otp_consumed"
    assert broker.store.count("otp-consumed") == len(broker.store.audits()) == 1


@pytest.mark.parametrize("timing", [False, True])
def test_closed_wal_repeated_checkpoints(tmp_path, monkeypatch, timing):
    from agent_autofill.messages_preflight import _timing

    path = tmp_path / "chat.db"
    db = _create_full_messages_db(path)
    db.executescript("""
        pragma journal_mode=wal;
        insert into handle values(1,'Care');
        insert into chat values(1,'thread','','Care');
        insert into chat_message_join values(1,1);
        insert into message values(1,'Fixture',null,1,0,0,0);
    """)
    db.close()
    adapter = MacMessagesAdapter(path, backend="db")
    select = adapter._select_clause
    calls = 0

    def checkpoint(reader):
        nonlocal calls
        cols = select(reader)
        calls += 1
        if calls <= 2:
            writer = sqlite3.connect(path)
            stamp = _apple_ns(datetime.now(UTC).replace(microsecond=500000) - timedelta(seconds=3 - calls))
            writer.execute("update message set date=?, is_from_me=?", (stamp, 2 - calls))
            writer.commit()
            writer.close()
        return cols

    monkeypatch.setattr(adapter, "_select_clause", checkpoint)
    if timing:
        assert _timing(adapter, "Care", "thread", 300) == "scoped_timestamp_observed"
    else:
        assert len(adapter.recent()) == 1
    assert calls == 3
    assert list(tmp_path.iterdir()) == [path]


def test_messages_adapter_handles_legacy_second_timestamps(tmp_path):
    path = tmp_path / "chat.db"
    db = _create_full_messages_db(path)
    now = datetime.now(UTC)
    sec_ts = int((now - timedelta(seconds=30) - _APPLE_EPOCH).total_seconds())
    db.execute("insert into chat values (1,'SMS;-;22395','','22395')")
    db.execute("insert into handle values (1,'22395')")
    db.execute(
        "insert into message values (1,'Your Example code is 246810',null,1,?,0,0)",
        (sec_ts,),
    )
    db.execute("insert into chat_message_join values (1,1)")
    db.commit()
    db.close()

    adapter = MacMessagesAdapter(path)
    recent = adapter.recent(max_age_seconds=300)
    assert [m.message_id for m in recent] == ["1"]
    assert recent[0].sent_at is not None


def test_messages_adapter_check_connection_reports_missing_and_permission_denied(
    tmp_path, monkeypatch
):
    missing = MacMessagesAdapter(tmp_path / "missing.db")
    with pytest.raises(MessagesUnavailable) as missing_exc:
        missing.check_connection()
    assert missing_exc.value.reason == "messages_not_found"
    assert "Text Message Forwarding" in missing_exc.value.next_action

    existing = tmp_path / "chat.db"
    existing.write_bytes(b"")

    def deny(*_args, **_kwargs):
        raise sqlite3.OperationalError("unable to open database file")

    monkeypatch.setattr("agent_autofill.messages_adapter.sqlite3.connect", deny)
    denied = MacMessagesAdapter(existing)
    with pytest.raises(MessagesUnavailable) as denied_exc:
        denied.check_connection()
    assert denied_exc.value.reason == "messages_permission_denied"
    assert "faster-mac-use" in denied_exc.value.next_action


def test_parse_ax_messages_snapshot_extracts_sender_body_and_timestamps():
    now_local = datetime.now().astimezone().replace(second=30, microsecond=0)
    one_min_ago = now_local - timedelta(minutes=1)
    ts_str = one_min_ago.strftime("%I:%M %p").lstrip("0")
    snapshot = "\n".join(
        [
            '# app="Messages" pid=1488 win="Messages" els=6 ms=15.0',
            '@a1 button "Compose"',
            f'@a2 statictext "22395, Unread, Your GitHub verification code is 482910. Valid for 10 min., {ts_str}"',
            f'@a3 statictext "72166, Chase: Use 123-456 to sign in., {ts_str}"',
            '@a4 statictext "22395, Unread, Liked \\"Your GitHub verification code is 482910\\", Now"',
            '@a5 statictext "55555, Unread, Old code is 111111, Yesterday"',
            '@a6 statictext "Today 3:00 PM"',
        ]
    )
    rows = parse_ax_messages_snapshot(snapshot, now=now_local)
    assert len(rows) == 4
    assert rows[0].sender == "22395"
    assert "482910" in rows[0].body
    assert rows[0].message_id.startswith("ax:")
    assert rows[0].conversation_id == "ax:22395"
    assert rows[1].sender == "72166"
    assert rows[1].body == "Chase: Use 123-456 to sign in."


def test_messages_adapter_ax_backend_works_without_chat_db_and_enforces_one_time_otp(
    tmp_path, monkeypatch
):
    from agent_autofill.service import AuthCodeError, Broker
    from agent_autofill.storage import Store

    now_local = datetime.now().astimezone().replace(second=20, microsecond=0)
    ts_str = now_local.strftime("%I:%M %p").lstrip("0")
    fake_snapshot = "\n".join(
        [
            '# app="Messages" pid=1488 win="Messages" els=4 ms=12.0',
            f'@a2 statictext "22395, Unread, Your GitHub verification code is 482910., {ts_str}"',
            f'@a3 statictext "22395, Unread, Liked \\"Your GitHub verification code is 999999\\", {ts_str}"',
            '@a4 statictext "55555, Unread, Old GitHub code is 111111, Yesterday"',
        ]
    )

    # Point default DB to a nonexistent path to prove AX mode never needs chat.db or FDA.
    adapter = MacMessagesAdapter(backend="auto", fmu_socket=tmp_path / "missing.sock")
    adapter.database = tmp_path / "nonexistent-chat.db"
    monkeypatch.setattr(adapter, "_query_fmu_cli", lambda _req: fake_snapshot)

    assert adapter.check_connection() == {"status": "ready", "backend": "ax"}
    recent = adapter.recent(max_age_seconds=300)
    assert len(recent) == 1
    assert recent[0].sender == "22395"
    assert adapter.list_conversations()[0]["source"] == "mac-messages-ax"

    broker = Broker(Store(":memory:", key=b"a" * 32))
    broker.register_message_adapter("messages", adapter, "Mac Messages")
    broker.create_agent("service:local")
    broker.enable_trusted_local("service:local")

    out = broker.request_messages_auth_code(
        "service:local", target_origin="https://github.com", purpose="login"
    )
    assert out["code"] == "482910"
    assert out["provenance"]["message_id"].startswith("ax:")
    with pytest.raises(AuthCodeError) as replay:
        broker.request_messages_auth_code(
            "service:local",
            target_origin="https://github.com",
            purpose="login",
            wait_seconds=0,
        )
    assert replay.value.reason == "otp_consumed"


def test_messages_adapter_ax_errors_surface_actionable_reasons(tmp_path, monkeypatch):
    adapter = MacMessagesAdapter(backend="ax", fmu_socket=tmp_path / "missing.sock")

    monkeypatch.setattr(
        adapter, "_query_fmu_cli", lambda _req: "Error: AXIsProcessTrusted=false"
    )
    with pytest.raises(MessagesUnavailable) as ax_denied:
        adapter.check_connection()
    assert ax_denied.value.reason == "messages_accessibility_denied"
    assert "Accessibility" in ax_denied.value.next_action

    monkeypatch.setattr(
        adapter, "_query_fmu_cli", lambda _req: "Error: app 'Messages' is not running"
    )
    with pytest.raises(MessagesUnavailable) as not_running:
        adapter.check_connection()
    assert not_running.value.reason == "messages_app_not_running"
    assert "Messages app" in not_running.value.next_action


def test_messages_adapter_db_query_errors_translate_to_messages_unavailable(tmp_path):
    # Database file exists and opens, but lacks Messages tables -> OperationalError on query.
    bad_db = tmp_path / "broken #1.db"
    conn = sqlite3.connect(bad_db)
    conn.execute("create table unrelated (id integer)")
    conn.commit()
    conn.close()

    adapter = MacMessagesAdapter(bad_db, backend="db")
    for call in (
        lambda: adapter.list_conversations(),
        lambda: adapter.search("hello"),
        lambda: adapter.recent(300),
        lambda: adapter.get("1"),
    ):
        with pytest.raises(MessagesUnavailable) as exc_info:
            call()
        assert exc_info.value.reason == "messages_unavailable"
        assert "unrelated" not in str(exc_info.value)

    # Non-integer message_id on db backend raises KeyError (not raw ValueError).
    with pytest.raises(KeyError):
        adapter.get("not-a-rowid")


def test_messages_adapter_db_busy_and_permission_errors_during_query(tmp_path, monkeypatch):
    db_path = tmp_path / "chat.db"
    db_path.write_bytes(b"")

    class FailingConn:
        def __init__(self, err):
            self._err = err

        def execute(self, sql, *_args, **_kwargs):
            if sql.startswith("PRAGMA"):
                return
            raise self._err

        def close(self):
            return None

    adapter = MacMessagesAdapter(db_path, backend="db")

    monkeypatch.setattr(
        "agent_autofill.messages_adapter.sqlite3.connect",
        lambda *_a, **_kw: FailingConn(sqlite3.OperationalError("database is locked")),
    )
    with pytest.raises(MessagesUnavailable) as busy_exc:
        adapter.list_conversations()
    assert busy_exc.value.reason == "messages_busy"

    monkeypatch.setattr(
        "agent_autofill.messages_adapter.sqlite3.connect",
        lambda *_a, **_kw: FailingConn(sqlite3.OperationalError("authorization denied")),
    )
    with pytest.raises(MessagesUnavailable) as perm_exc:
        adapter.search("code")
    assert perm_exc.value.reason == "messages_permission_denied"


def test_messages_adapter_empty_socket_falls_back_to_cli_and_discovers_user_bin(
    tmp_path, monkeypatch
):
    from agent_autofill.messages_adapter import _default_fmu_command

    # Cross-platform home override (HOME + USERPROFILE).
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("AGENT_AUTOFILL_FMU_COMMAND", raising=False)
    monkeypatch.setattr("agent_autofill.messages_adapter.shutil.which", lambda _cmd: None)
    monkeypatch.setattr("agent_autofill.messages_adapter.Path.home", lambda: tmp_path)

    bin_dir = tmp_path / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    fake_bin = bin_dir / "agy-cua"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    assert _default_fmu_command() == str(fake_bin)

    # Empty socket response must fall back to CLI instead of aborting.
    adapter = MacMessagesAdapter(backend="ax", fmu_socket=tmp_path / "missing.sock")
    monkeypatch.setattr(adapter, "_query_fmu_socket", lambda _payload: None)
    monkeypatch.setattr(
        adapter,
        "_query_fmu_cli",
        lambda _req: '@a2 statictext "22395, Your code is 123456, Now"',
    )
    convs = adapter.list_conversations()
    assert convs == [
        {"conversation_id": "ax:22395", "title": "22395", "source": "mac-messages-ax"}
    ]


def test_messages_adapter_fmu_cli_checks_returncode_and_ignores_body_error_phrases(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    adapter = MacMessagesAdapter(
        backend="ax",
        fmu_socket=tmp_path / "missing.sock",
        fmu_command="fake-fmu",
    )

    # Non-zero exit code with stdout snapshot text must fail rather than return empty/partial data.
    monkeypatch.setattr(
        "agent_autofill.messages_adapter.subprocess.run",
        lambda *_a, **_kw: SimpleNamespace(
            returncode=1,
            stdout='# app="Messages" pid=1 win="Messages" els=1 ms=1.0\n@a1 statictext "22395, Your code is 123456, Now"',
            stderr="",
        ),
    )
    with pytest.raises(MessagesUnavailable) as rc_exc:
        adapter.check_connection()
    assert rc_exc.value.reason == "messages_unavailable"

    # Non-zero exit code with unprefixed stderr still classifies actionable AX permission errors.
    monkeypatch.setattr(
        "agent_autofill.messages_adapter.subprocess.run",
        lambda *_a, **_kw: SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="AXIsProcessTrusted=false",
        ),
    )
    with pytest.raises(MessagesUnavailable) as denied_exc:
        adapter.check_connection()
    assert denied_exc.value.reason == "messages_accessibility_denied"

    # Non-zero exit code with generic stderr must not pass as an empty snapshot.
    monkeypatch.setattr(
        "agent_autofill.messages_adapter.subprocess.run",
        lambda *_a, **_kw: SimpleNamespace(
            returncode=2,
            stdout="",
            stderr="socket transport crashed",
        ),
    )
    with pytest.raises(MessagesUnavailable) as crash_exc:
        adapter.list_conversations()
    assert crash_exc.value.reason == "messages_unavailable"
    assert "socket transport crashed" not in str(crash_exc.value)

    # Message bodies containing error-like phrases must NOT trigger false-positive AX failures.
    snapshot = (
        '# app="Messages" pid=1488 win="Messages" els=4 ms=8.0\n'
        '@a1 statictext "Alice, My car is not running and the office has no window, Now"\n'
        '@a2 statictext "Bob, Check accessibility permission and AXIsProcessTrusted=false and user_stopped, Now"\n'
        '@a3 statictext "22395, Error: use 482910 to verify your GitHub login, Now"'
    )
    monkeypatch.setattr(
        "agent_autofill.messages_adapter.subprocess.run",
        lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout=snapshot, stderr=""),
    )
    assert adapter.check_connection() == {"status": "ready", "backend": "ax"}
    recent = adapter.recent(max_age_seconds=300)
    assert len(recent) == 3
    assert any("482910" in m.body for m in recent)


def test_messages_adapter_db_backend_does_not_bypass_to_ax_for_ax_message_id(
    tmp_path, monkeypatch
):
    path = tmp_path / "chat.db"
    db = sqlite3.connect(path)
    db.executescript("""
      create table message (ROWID integer primary key, text text, handle_id integer, date integer);
      create table handle (ROWID integer primary key, id text);
      create table chat_message_join (chat_id integer, message_id integer);
      create table chat (ROWID integer primary key, guid text, display_name text);
    """)
    db.commit()
    db.close()

    adapter = MacMessagesAdapter(path, backend="db")

    def fail_ax(_message_id):
        raise AssertionError("db backend must never bypass to AX")

    monkeypatch.setattr(adapter, "_ax_get", fail_ax)
    with pytest.raises(KeyError):
        adapter.get("ax:deadbeef1234567890ab")
