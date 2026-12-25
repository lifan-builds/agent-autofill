# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import hashlib
import io
import json
from datetime import UTC
from types import SimpleNamespace

import pytest

from agent_autofill import server
from agent_autofill.server import TOOLS, _call
from agent_autofill.service import Broker, BrokerError
from agent_autofill.storage import Store


@pytest.mark.parametrize("bad_request", [
    "not json",
    "null",
    "[]",
    '{"id": [], "method": "tools/list"}',
    '{"id": 1, "method": []}',
    '{"id": 1, "method": "tools/list", "params": []}',
    '{"id": 1, "method": "tools/call", "params": {"name": []}}',
    '{"id": 1, "method": "tools/call", "params": {"name": "list_sources", "arguments": []}}',
])
def test_server_recovers_after_malformed_requests(bad_request, monkeypatch, capsys):
    broker = Broker(Store(":memory:", key=b"j" * 32))
    connection = SimpleNamespace(broker=broker, keyring=None, close=broker.store.db.close)
    monkeypatch.setattr(server, "connect_service", lambda *_args: connection)
    monkeypatch.setattr(server.sys, "stdin", io.StringIO(
        bad_request + '\n{"id": 2, "method": "tools/list"}\n'
    ))

    server.main(["--service", "synthetic-test"])

    captured = capsys.readouterr()
    replies = [json.loads(line) for line in captured.out.splitlines()]
    assert len(replies) == 2
    assert "error" in replies[0]
    assert replies[1]["id"] == 2
    assert replies[1]["result"]["tools"]
    assert not captured.err


@pytest.mark.parametrize("auth_failure", [False, True])
def test_server_redacts_unexpected_backend_errors_and_continues(monkeypatch, capsys, auth_failure):
    broker = Broker(Store(":memory:", key=b"j" * 32))
    connection = SimpleNamespace(broker=broker, keyring=None, close=broker.store.db.close)

    def fail():
        error_type = server.IMAPAuthenticationError if auth_failure else RuntimeError
        raise error_type("synthetic-password-and-provider-response")

    monkeypatch.setattr(broker, "list_sources", fail)
    monkeypatch.setattr(server, "connect_service", lambda *_args: connection)
    monkeypatch.setattr(server.sys, "stdin", io.StringIO(
        '{"id": 1, "method": "list_sources"}\n'
        '{"id": 2, "method": "tools/list"}\n'
        '{"id": 3, "method": "tools/call", "params": {"name": "autofill_tools",'
        ' "arguments": {"action": "call", "name": "list_sources"}}}\n'
    ))
    connection.agent_id = "synthetic-test"
    connection.token = None

    server.main(["--service", "synthetic-test"])

    captured = capsys.readouterr()
    replies = [json.loads(line) for line in captured.out.splitlines()]
    assert replies[2]["error"] == replies[0]["error"]
    message = replies[0]["error"]["message"]
    if auth_failure:
        assert "Email authentication failed" in message
        assert "email-test" in message
    else:
        assert message == "Request failed; backend details were withheld"
    assert "synthetic-password" not in captured.out + captured.err
    assert replies[1]["result"]["tools"]
    assert not captured.err


def test_mcp_tool_catalog_has_information_only_surface():
    names = {tool["name"] for tool in TOOLS}
    assert {
        "request_profile_fields",
        "match_form_fields",
        "list_profile_groups",
        "match_credentials",
        "search_email",
        "request_auth_code",
        "request_auth_code_for_recipient",
        "request_messages_auth_code",
        "match_email_sources",
        "request_verification_link_for_recipient",
        "search_messages",
        "list_financial_records",
        "match_financial_records",
        "write_records",
        "request_credential_fields",
        "request_credential",
        "request_financial_fields",
        "record_form_mapping_feedback",
        "generate_and_store_password",
    } <= names
    assert not {"get_password", "send_message", "submit_form"} & names
    for name in ("request_credential_fields", "request_financial_fields"):
        schema = next(tool["inputSchema"] for tool in TOOLS if tool["name"] == name)
        assert "confirmed" not in schema["properties"]
    unified = next(tool["inputSchema"] for tool in TOOLS if tool["name"] == "request_credential")
    assert unified["required"] == ["delivery", "credential_id"]
    assert unified["properties"]["delivery"]["enum"] == ["direct", "extension", "fmu"]
    link_schema = next(
        tool["inputSchema"]
        for tool in TOOLS
        if tool["name"] == "request_verification_link_for_recipient"
    )
    assert link_schema["required"] == ["recipient", "target_origin", "purpose"]
    otp_schema = next(
        tool["inputSchema"] for tool in TOOLS if tool["name"] == "request_auth_code"
    )
    assert otp_schema["properties"]["origin_policy"] == {
        "type": "string",
        "enum": ["target-origin", "mailbox-read"],
        "default": "target-origin",
    }
    feedback_schema = next(
        tool["inputSchema"]
        for tool in TOOLS
        if tool["name"] == "record_form_mapping_feedback"
    )
    assert feedback_schema["properties"]["confirmed"] == {
        "type": "boolean",
        "const": True,
    }


def test_transport_requires_agent_token_for_data_tools():
    broker = Broker(Store(":memory:", key=b"x" * 32))
    broker.put_profile("name", "identity", "Name", "Ada")
    broker.grant("codex", "profile.read", "name", "example.com", "form")
    token = broker.create_agent("codex")
    assert (
        _call(
            broker,
            "request_profile_fields",
            {
                "agent_id": "codex",
                "agent_token": token,
                "field_ids": ["name"],
                "target_origin": "example.com",
                "purpose": "form",
            },
        )["name"]["value"]
        == "Ada"
    )
    with pytest.raises(BrokerError):
        _call(
            broker,
            "request_profile_fields",
            {
                "agent_id": "codex",
                "agent_token": "wrong",
                "field_ids": ["name"],
                "target_origin": "example.com",
                "purpose": "form",
            },
        )


def test_bound_local_service_uses_its_keychain_identity_without_request_credentials():
    from types import SimpleNamespace

    broker = Broker(Store(":memory:", key=b"l" * 32))
    broker.put_profile("name", "identity", "Name", "Ada")
    broker.grant("service:cpa-phoenix", "profile.read", "name", "example.com", "form")
    token = broker.create_agent("service:cpa-phoenix")

    result = _call(
        broker,
        "request_profile_fields",
        {
            "field_ids": ["name"],
            "target_origin": "example.com",
            "purpose": "form",
        },
        SimpleNamespace(agent_id="service:cpa-phoenix", token=token),
    )

    assert result["name"]["value"] == "Ada"


def test_transport_records_confirmed_value_free_mapping_feedback():
    broker = Broker(Store(":memory:", key=b"b" * 32))
    broker.put_profile("email", "contact", "Email", "ada@example.test")
    token = broker.create_agent("codex")
    result = _call(
        broker,
        "record_form_mapping_feedback",
        {
            "agent_id": "codex",
            "agent_token": token,
            "target_origin": "https://example.test",
            "purpose": "signup",
            "field_label": "Email",
            "selected_field_ids": ["email"],
            "confirmed": True,
        },
    )
    assert result["status"] == "stored"
    assert "ada@example.test" not in str(result)


def test_transport_matches_credentials_with_auth_and_never_returns_password():
    broker = Broker(Store(":memory:", key=b"m" * 32))
    token = broker.create_agent("codex")
    broker.put_credential(
        "example-login",
        "Example",
        "https://example.test/login",
        "ada@example.test",
        "synthetic-password",
    )

    result = _call(
        broker,
        "match_credentials",
        {
            "agent_id": "codex",
            "agent_token": token,
            "target_origin": "https://example.test/checkout",
            "username_hint": "ADA",
        },
    )

    assert result[0]["credential_id"] == "example-login"
    assert "password" not in result[0]
    assert "synthetic-password" not in str(result)
    with pytest.raises(BrokerError, match="authentication"):
        _call(
            broker,
            "match_credentials",
            {
                "agent_id": "codex",
                "target_origin": "https://example.test",
            },
        )


def test_transport_dispatches_unified_direct_and_extension_with_authentication():
    broker = Broker(Store(":memory:", key=b"z" * 32))
    token = broker.create_agent("codex")
    broker.put_credential(
        "example-login",
        "Example",
        "https://example.test/login",
        "ada@example.test",
        "synthetic-password",
    )
    broker.grant("codex", "credential.read", "example-login", "example.test", "form")
    direct = _call(
        broker,
        "request_credential",
        {
            "agent_id": "codex",
            "agent_token": token,
            "delivery": "direct",
            "credential_id": "example-login",
            "field_ids": ["username"],
            "target_origin": "https://example.test",
            "purpose": "form",
        },
    )
    assert direct["username"] == "ada@example.test"
    assert "password" not in direct

    broker.grant("codex", "credential.use", "example-login", "example.test", "form")
    extension = _call(
        broker,
        "request_credential",
        {
            "agent_id": "codex",
            "agent_token": token,
            "delivery": "extension",
            "credential_id": "example-login",
            "target_origin": "https://example.test",
            "purpose": "form",
            "expires_in": 45,
        },
    )
    assert extension["expires_in"] == 45
    assert "password" not in extension

    with pytest.raises(BrokerError, match="authentication"):
        _call(
            broker,
            "request_credential",
            {
                "agent_id": "codex",
                "delivery": "direct",
                "credential_id": "example-login",
                "field_ids": ["username"],
                "target_origin": "https://example.test",
                "purpose": "form",
            },
        )


def test_transport_dispatches_email_matching_and_scoped_verification_link():
    from datetime import datetime

    from agent_autofill.models import EmailMessage

    broker = Broker(Store(":memory:", key=b"v" * 32))
    broker.add_source("mail", "email", "Owner")
    broker.store.put(
        "connection",
        "mail",
        {"source_id": "mail", "kind": "imap", "username": "owner@example.test"},
    )
    broker.email["mail"] = [
        EmailMessage(
            "link-1",
            "mail",
            "no-reply@auth.example.test",
            "Verify",
            "https://auth.example.test/verify?token=synthetic-link-token",
            datetime.now(UTC).isoformat(),
        )
    ]
    token = broker.create_agent("codex")
    assert _call(
        broker,
        "match_email_sources",
        {"recipient": "owner@example.test"},
    )[0]["source_id"] == "mail"
    broker.grant(
        "codex",
        "email.verification_link",
        "mail",
        "auth.example.test",
        "verify",
    )
    result = _call(
        broker,
        "request_verification_link_for_recipient",
        {
            "agent_id": "codex",
            "agent_token": token,
            "recipient": "owner@example.test",
            "target_origin": "https://auth.example.test/finish",
            "purpose": "verify",
        },
    )
    assert result["url"].startswith("https://auth.example.test/")
    assert "synthetic-link-token" in result["url"]
    assert "Verify" not in str(result)
    with pytest.raises(BrokerError, match="authentication"):
        _call(
            broker,
            "request_verification_link_for_recipient",
            {
                "agent_id": "codex",
                "recipient": "owner@example.test",
                "target_origin": "auth.example.test",
                "purpose": "verify",
            },
        )


def test_profile_groups_are_available_without_token_but_values_are_not():
    broker = Broker(Store(":memory:", key=b"p" * 32))
    broker.put_profile("first_name", "identity", "First name", "Ada")

    result = _call(broker, "list_profile_groups", {"agent_id": "unknown"})

    assert result[0]["field_ids"] == ["first_name"]
    assert "Ada" not in str(result)


def test_transport_reads_agent_autofill_token_environment_variable(monkeypatch):
    broker = Broker(Store(":memory:", key=b"e" * 32))
    broker.put_profile("name", "identity", "Name", "Ada")
    broker.grant("codex", "profile.read", "name", "example.com", "form")
    monkeypatch.setenv("AGENT_AUTOFILL_AGENT_TOKEN", broker.create_agent("codex"))

    result = _call(
        broker,
        "request_profile_fields",
        {
            "agent_id": "codex",
            "field_ids": ["name"],
            "target_origin": "example.com",
            "purpose": "form",
        },
    )

    assert result["name"]["value"] == "Ada"


def test_transport_authenticates_record_write_and_scoped_financial_read():
    broker = Broker(Store(":memory:", key=b"t" * 32))
    token = broker.create_agent("codex")
    broker.grant("codex", "financial.write", "primary-card", "example.com", "form")
    broker.grant("codex", "financial.read", "primary-card", "example.com", "form")
    with pytest.raises(BrokerError, match="authentication"):
        _call(
            broker,
            "write_records",
            {
                "agent_id": "codex",
                "target_origin": "example.com",
                "purpose": "form",
                "confirmed": True,
                "entries": [],
            },
        )
    _call(
        broker,
        "write_records",
        {
            "agent_id": "codex",
            "agent_token": token,
            "target_origin": "example.com",
            "purpose": "form",
            "confirmed": True,
            "entries": [
                {
                    "record_type": "financial",
                    "record_id": "primary-card",
                    "kind": "payment_card",
                    "display_name": "Primary card",
                    "values": {"card_number": "4111111111111111"},
                }
            ],
        },
    )
    result = _call(
        broker,
        "request_financial_fields",
        {
            "agent_id": "codex",
            "agent_token": token,
            "record_id": "primary-card",
            "field_ids": ["card_number"],
            "target_origin": "example.com",
            "purpose": "form",
        },
    )
    assert result["card_number"] == "4111111111111111"


@pytest.mark.parametrize(
    ("name", "params"),
    [
        ("list_financial_records", {}),
        (
            "request_credential_fields",
            {
                "credential_id": "login",
                "field_ids": ["password"],
                "target_origin": "example.com",
                "purpose": "form",
            },
        ),
        (
            "request_financial_fields",
            {
                "record_id": "card",
                "field_ids": ["card_number"],
                "target_origin": "example.com",
                "purpose": "form",
            },
        ),
    ],
)
def test_new_sensitive_tools_reject_unauthenticated_requests(name, params):
    broker = Broker(Store(":memory:", key=b"u" * 32))
    with pytest.raises(BrokerError, match="authentication"):
        _call(broker, name, {"agent_id": "codex", **params})


def test_mcp_introspection_succeeds_without_touching_os_credential_store(
    monkeypatch, capsys
):
    def fail_keyring(*_args, **_kwargs):
        raise RuntimeError("OS credential store unavailable")

    monkeypatch.setattr(server, "KeyringProvider", fail_keyring)
    monkeypatch.setattr(server, "connect_service", fail_keyring)
    monkeypatch.setattr(
        server.sys,
        "stdin",
        io.StringIO(
            "\n".join(
                json.dumps(req)
                for req in [
                    {"jsonrpc": "2.0", "id": 0, "method": "server/discover"},
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 4, "method": "resources/list"},
                    {"jsonrpc": "2.0", "id": 5, "method": "resources/templates/list"},
                    {"jsonrpc": "2.0", "id": 6, "method": "prompts/list"},
                ]
            )
            + "\n"
        ),
    )

    server.main([])

    captured = capsys.readouterr()
    replies = [json.loads(line) for line in captured.out.splitlines()]
    assert replies.pop(0) == {
        "jsonrpc": "2.0", "id": 0, "error": {"code": -32601, "message": "Method not found"},
    }
    assert [r["id"] for r in replies] == [1, 2, 3, 4, 5, 6]
    assert replies[0]["result"]["serverInfo"]["name"] == "agent-autofill"
    assert replies[1]["result"] == {}
    assert len(replies[2]["result"]["tools"]) == 15
    assert replies[3]["result"] == {"resources": []}
    assert replies[4]["result"] == {"resourceTemplates": []}
    assert replies[5]["result"] == {"prompts": []}
    assert not captured.err


def test_transport_dispatches_messages_auth_code_and_surfaces_fda_errors(
    monkeypatch, capsys
):
    from datetime import datetime

    from agent_autofill.messages_adapter import MessagesUnavailable
    from agent_autofill.models import TextMessage

    broker = Broker(Store(":memory:", key=b"m" * 32))
    broker.add_source("messages", "messages", "Mac Messages")
    broker.texts = [
        TextMessage(
            "sms-1",
            "SMS;-;22395",
            "22395",
            "Your GitHub verification code is 778899",
            datetime.now(UTC).isoformat(),
        )
    ]
    token = broker.create_agent("service:local")
    broker.enable_trusted_local("service:local")

    result = _call(
        broker,
        "request_messages_auth_code",
        {"target_origin": "https://github.com", "purpose": "login"},
        SimpleNamespace(agent_id="service:local", token=token),
    )
    assert result["code"] == "778899"
    assert result["provenance"]["source"] == "messages"

    class DeniedAdapter:
        def recent(self, *_args, **_kwargs):
            raise MessagesUnavailable(
                "macOS denied read access to the Messages database (Full Disk Access required)",
                reason="messages_permission_denied",
                next_action="Grant Full Disk Access and run messages-test",
            )

    broker.register_message_adapter("messages", DeniedAdapter(), "Mac Messages")
    connection = SimpleNamespace(
        broker=broker,
        keyring=None,
        agent_id="service:local",
        token=token,
        close=broker.store.db.close,
    )
    monkeypatch.setattr(server, "connect_service", lambda *_args: connection)
    monkeypatch.setattr(
        server.sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "id": 1,
                    "method": "request_messages_auth_code",
                    "params": {"target_origin": "https://github.com", "purpose": "login"},
                }
            )
            + "\n"
        ),
    )
    server.main(["--service", "local"])
    reply = json.loads(capsys.readouterr().out.splitlines()[0])
    assert reply["error"]["reason"] == "messages_permission_denied"
    assert "Full Disk Access" in reply["error"]["message"]
    assert "messages-test" in reply["error"]["next_action"]


def test_server_surfaces_messages_list_and_search_errors_and_reloads_connections(
    tmp_path, monkeypatch, capsys
):
    import sqlite3

    from agent_autofill.messages_adapter import MacMessagesAdapter

    bad_db = tmp_path / "broken-chat.db"
    conn = sqlite3.connect(bad_db)
    conn.execute("create table dummy (id integer)")
    conn.commit()
    conn.close()

    good_db = tmp_path / "good-chat.db"
    gconn = sqlite3.connect(good_db)
    gconn.executescript(
        """
        create table message (ROWID integer primary key, text text, handle_id integer, date integer);
        create table handle (ROWID integer primary key, id text);
        create table chat_message_join (chat_id integer, message_id integer);
        create table chat (ROWID integer primary key, guid text, display_name text);
        insert into chat values (1, 'SMS;-;22395', 'Alerts');
        insert into handle values (1, '22395');
        insert into message values (1, 'Synthetic status ping', 1, 0);
        insert into chat_message_join values (1, 1);
        """
    )
    gconn.commit()
    gconn.close()

    broker = Broker(Store(":memory:", key=b"m" * 32))
    token = broker.create_agent("service:local")
    broker.enable_trusted_local("service:local")
    broker.store.put(
        "connection",
        "messages",
        {
            "source_id": "messages",
            "kind": "messages",
            "label": "Mac Messages",
            "database": str(bad_db),
            "backend": "db",
        },
    )

    class _DynamicStdin:
        def __init__(self):
            self._step = 0

        def __iter__(self):
            return self

        def __next__(self):
            self._step += 1
            if self._step == 1:
                return json.dumps({"id": 1, "method": "list_conversations", "params": {}}) + "\n"
            if self._step == 2:
                return (
                    json.dumps(
                        {
                            "id": 2,
                            "method": "search_messages",
                            "params": {"conversation_scope": "*", "query": "ping"},
                        }
                    )
                    + "\n"
                )
            if self._step == 3:
                # Update stored messages connection mid-process; server must hot-reload it.
                broker.store.put(
                    "connection",
                    "messages",
                    {
                        "source_id": "messages",
                        "kind": "messages",
                        "label": "Mac Messages",
                        "database": str(good_db),
                        "backend": "db",
                    },
                )
                return json.dumps({"id": 3, "method": "list_conversations", "params": {}}) + "\n"
            if self._step == 4:
                return (
                    json.dumps(
                        {
                            "id": 4,
                            "method": "list_conversations",
                            "params": {"unexpected_flag": True},
                        }
                    )
                    + "\n"
                )
            raise StopIteration

    connection = SimpleNamespace(
        broker=broker,
        keyring=None,
        agent_id="service:local",
        token=token,
        close=broker.store.db.close,
    )
    monkeypatch.setattr(server, "connect_service", lambda *_args: connection)
    monkeypatch.setattr(server.sys, "stdin", _DynamicStdin())
    assert isinstance(MacMessagesAdapter(good_db, backend="db"), MacMessagesAdapter)

    server.main(["--service", "local"])
    replies = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(replies) == 4
    # Broken SQLite query returns actionable MessagesUnavailable (NOT "backend details were withheld").
    assert replies[0]["error"]["reason"] == "messages_unavailable"
    assert "backend details were withheld" not in replies[0]["error"]["message"]
    assert replies[1]["error"]["reason"] == "messages_unavailable"
    # After hot-reloading connection, list_conversations succeeds in the same server process.
    assert replies[2]["result"] == [
        {"conversation_id": "SMS;-;22395", "title": "Alerts", "source": "mac-messages"}
    ]
    # Unexpected tool kwarg returns clean BrokerError, never generic withheld error.
    assert replies[3]["error"]["type"] == "BrokerError"
    assert "invalid arguments for list_conversations" in replies[3]["error"]["message"]


def test_transport_dispatches_generate_and_store_password_without_plaintext():
    broker = Broker(Store(":memory:", key=b"p" * 32))
    token = broker.create_agent("service:antigravity")
    broker.enable_trusted_local("service:antigravity")

    with pytest.raises(BrokerError, match="authentication"):
        _call(
            broker,
            "generate_and_store_password",
            {
                "agent_id": "service:antigravity",
                "origin": "https://signup.example.test",
                "username": "ada@example.test",
                "confirmed": True,
            },
        )

    out = _call(
        broker,
        "generate_and_store_password",
        {
            "origin": "https://signup.example.test",
            "username": "ada@example.test",
            "confirmed": True,
            "length": 18,
        },
        SimpleNamespace(agent_id="service:antigravity", token=token),
    )
    assert out["status"] == "created"
    assert out["password_policy"]["length"] == 18
    assert out["fill_handoff"]["fill_mode"] == "signup"
    assert out["fill_handoff"]["dual_save_chrome"] is True

    consumed = broker.consume_credential_handle(
        out["fill_handoff"]["handle"],
        "service:antigravity",
        "https://signup.example.test",
    )
    assert len(consumed["password"]) == 18
    assert consumed["password"] not in json.dumps(out)


def _tool_request(tool, **arguments):
    return {"method": "tools/call", "params": {"name": tool, "arguments": arguments}}


def _exchange(monkeypatch, capsys, requests, *options):
    lines = (json.dumps({"id": 2, "jsonrpc": "2.0", **req}) for req in requests)
    monkeypatch.setattr(server.sys, "stdin", io.StringIO("\n".join(lines)))
    server.main(list(options))
    captured = capsys.readouterr()
    assert not captured.err
    return [json.loads(line) for line in captured.out.splitlines()]


def _payload(reply):
    return json.loads(reply["result"]["content"][0]["text"])


def test_core_budget_and_full_compatibility(monkeypatch, capsys):
    request = [{"method": "tools/list"}]
    core, = _exchange(monkeypatch, capsys, request)
    full, = _exchange(monkeypatch, capsys, request, "--profile", "full")
    assert full["result"]["tools"] == TOOLS
    assert len(TOOLS) == 32
    assert {t["name"] for t in core["result"]["tools"]} == {
        "request_otp", "get_task_context", "write_records",
        "match_credentials", "request_credential", "request_profile_fields", "match_form_fields",
        "list_sources", "search_email", "match_email_sources", "request_auth_code",
        "request_auth_code_for_recipient", "request_messages_auth_code", "report_issue",
        "autofill_tools",
    }

    def wire(reply):
        return json.dumps(reply, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()

    assert len(wire(core)) <= 0.38 * len(wire(full))
    # Pin o200k_base measurements to exact frames so offline CI needs no tokenizer download.
    # Remeasure via len(tiktoken.get_encoding("o200k_base").encode(wire(reply).decode())).
    measured = {
        "4d349dc1bf07ef2d96b5f4abd8d341018b035981526b785e399ddf8dd31042b6": 1991,
        "a9dda9b7ad5870a967dbe0e6f08d4ce56055108f03f2da1a94af37a028765b59": 5242,
    }
    assert measured[hashlib.sha256(wire(core)).hexdigest()] <= (
        0.38 * measured[hashlib.sha256(wire(full)).hexdigest()]
    )


def test_router_discovery_and_rejection_are_vault_free(monkeypatch, capsys):
    monkeypatch.setattr(server, "KeyringProvider", lambda: pytest.fail("unexpected vault access"))
    invalid = [
        {}, {"action": "list", "arguments": {}}, {"action": "bad", "name": "list_sources"},
        {"action": "describe", "name": "private-sentinel"},
        {"action": "call", "name": "autofill_tools"}, {"action": "call", "name": []},
        {"action": "call", "name": "list_sources", "arguments": []},
        {"action": "call", "name": "write_records", "confirmed": True},
        {"action": "describe", "name": "list_sources", "arguments": {}},
    ]
    requests = [_tool_request("autofill_tools", action="list")]
    requests.extend(_tool_request("autofill_tools", action="describe", name=t["name"]) for t in TOOLS)
    requests.extend(_tool_request("autofill_tools", **args) for args in invalid)
    listing, *rest = _exchange(monkeypatch, capsys, requests)
    assert _payload(listing) == [t["name"] for t in TOOLS]
    assert [_payload(r) for r in rest[:len(TOOLS)]] == TOOLS
    assert len(rest) == len(TOOLS) + len(invalid)
    assert all(r["error"]["code"] == -32000 for r in rest[len(TOOLS):])
    assert "private-sentinel" not in str(rest)


def test_router_matches_every_direct_dispatch_and_denies_unconfirmed_writes(monkeypatch, capsys):
    broker = Broker(Store(":memory:", key=b"j" * 32))
    connection = SimpleNamespace(
        broker=broker, agent_id="service:test", token=broker.create_agent("service:test"),
        keyring=None, close=broker.store.db.close,
    )
    broker.enable_trusted_local(connection.agent_id)
    monkeypatch.setattr(server, "connect_service", lambda *_: connection)
    requests = []
    for tool in TOOLS:
        name = tool["name"]
        requests.append(_tool_request(name))
        requests.append(_tool_request("autofill_tools", action="call", name=name, arguments={}))
    replies = _exchange(monkeypatch, capsys, requests, "--service", "test")
    assert len(replies) == 2 * len(TOOLS)
    assert replies[::2] == replies[1::2]
    for tool, reply in zip(TOOLS, replies[1::2]):
        if tool["name"] == "write_records":
            assert "confirmed" in reply["error"]["message"]
        assert "unknown method" not in str(reply)


def test_router_cannot_replace_bound_identity_or_grant_write_access(monkeypatch, capsys):
    broker = Broker(Store(":memory:", key=b"j" * 32))
    connection = SimpleNamespace(
        broker=broker, agent_id="limited", token=broker.create_agent("limited"),
        keyring=None, close=broker.store.db.close,
    )
    broker.create_agent("service:privileged")
    broker.enable_trusted_local("service:privileged")
    monkeypatch.setattr(server, "connect_service", lambda *_: connection)
    arguments = {
        "agent_id": "service:privileged", "confirmed": True,
        "target_origin": "https://example.test", "purpose": "checkout",
        "entries": [{"record_type": "profile", "field_id": "city",
                     "display_name": "City", "category": "address", "value": "private-sentinel"}],
    }
    requests = [
        _tool_request("write_records", **arguments),
        _tool_request("autofill_tools", action="call", name="write_records", arguments=arguments),
    ]
    direct, routed = _exchange(monkeypatch, capsys, requests, "--service", "limited")
    assert direct == routed
    assert routed["error"]["type"] == "AuthorizationError"
    assert "private-sentinel" not in str(routed)
