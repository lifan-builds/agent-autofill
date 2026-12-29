# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json
import tomllib
from datetime import datetime
from typing import ClassVar
from unittest.mock import Mock

import pytest

from agent_autofill import cli, cli_connectors
from agent_autofill.imap_adapter import IMAPAuthenticationError
from agent_autofill.service import Broker
from agent_autofill.storage import CredentialStoreError, Store


class MemoryKeyring:
    def __init__(self):
        self.values = {}
        self.deleted = []

    def set_secret(self, name, value):
        self.values[name] = value

    def get_secret(self, name):
        return self.values.get(name)

    def delete_secret(self, name):
        self.deleted.append(name)
        self.values.pop(name, None)


class FakeAdapter:
    instances: ClassVar[list["FakeAdapter"]] = []
    check_error = None

    def __init__(self, *args):
        self.args = args
        self.__class__.instances.append(self)

    def check_connection(self):
        if self.__class__.check_error:
            raise self.__class__.check_error


class FakeOAuthProvider:
    def __init__(self):
        self.access_token = "access-token-fixture"

    def get_access_token(self):
        return self.access_token

    def to_keychain_secret(self):
        return (
            b'{"version":1,"provider":"google","client_id":"client-id",'
            b'"refresh_token":"refresh-token-fixture"}'
        )


class ExtraFieldOAuthProvider(FakeOAuthProvider):
    def to_keychain_secret(self):
        return (
            b'{"version":1,"provider":"google","client_id":"client-id",'
            b'"refresh_token":"refresh-token-fixture",'
            b'"access_token":"access-token-fixture"}'
        )


def _broker():
    return Broker(Store(":memory:", key=b"c" * 32))


def test_cli_uses_agent_autofill_name_and_database_default():
    parser = cli._parser()

    assert parser.prog == "agent-autofill"
    assert parser.parse_args(["init"]).db == "agent-autofill.sqlite3"


def test_cli_version_prints_agpl_attribution(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill)" in out
    assert "AGPL-3.0-only" in out


def test_cli_view_and_edit_commands():
    parser = cli._parser()
    assert parser.parse_args(["quickstart"]).command == "quickstart"
    assert parser.parse_args(["profile", "edit", "legal_name"]).profile_command == "edit"
    assert parser.parse_args(["data", "--json"]).command == "data"
    assert parser.parse_args(["access", "--json"]).command == "access"


def test_demo_is_memory_only_and_does_not_open_the_user_broker(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "_broker",
        lambda _path: pytest.fail("demo must not open the user's broker"),
    )

    assert cli.main(["demo", "--json"]) == 0

    output = capsys.readouterr().out
    assert '"synthetic": true' in output
    assert '"database": "memory-only"' in output
    assert "synthetic-password" not in output
    assert "demo@example.test" not in output


def test_start_keychain_block_has_a_fix_without_traceback(monkeypatch, capsys):
    monkeypatch.setattr(
        cli,
        "_broker",
        lambda _path: (_ for _ in ()).throw(
            RuntimeError("OS credential store unavailable")
        ),
    )

    assert cli.main(["start", "--mode", "vault"]) == 0

    output = capsys.readouterr().out
    assert "Agent Autofill start: needs-attention" in output
    assert "Fix: Unlock the login Keychain" in output


def test_doctor_reports_keychain_startup_block_without_traceback(monkeypatch, capsys):
    def fail_open(_path):
        raise RuntimeError(
            "OS credential store unavailable: unlock the macOS login Keychain "
            "and run Agent Autofill in a host process with Keychain access"
        )

    monkeypatch.setattr(cli, "_broker", fail_open)

    assert cli.main(["doctor", "--json"]) == 0

    output = capsys.readouterr().out
    assert "needs-attention" in output
    assert "host process with Keychain access" in output
    assert "Traceback" not in output


def test_interactive_profile_add_hides_value_and_writes_after_metadata_confirmation(
    monkeypatch, capsys
):
    broker = _broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    answers = iter(["", "", "", "", "", "y"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: "private-profile-value")

    assert cli.main(["--db", "unused.sqlite", "profile", "add", "legal_name"]) == 0

    output = capsys.readouterr().out
    assert "private-profile-value" not in output
    assert broker.store.get("profile", "legal_name")["value"] == "private-profile-value"


def test_cli_exposes_service_pairing_and_bound_server_modes():
    parser = cli._parser()
    assert parser.parse_args(["connect", "--service", "cpa-phoenix"]).service == "cpa-phoenix"
    parsed = parser.parse_args(["serve", "--service", "cpa-phoenix"])
    assert parsed.service == "cpa-phoenix"
    parsed = parser.parse_args(["grant-email", "service:cpa-phoenix", "email.otp", "--all"])
    assert parsed.all is True and parsed.recipient is None
    parsed = parser.parse_args(["grant-email", "service:cpa-phoenix", "email.otp", "all"])
    assert parsed.all is False and parsed.recipient == "all"
    parsed = parser.parse_args(
        [
            "grant-email",
            "service:cpa-phoenix",
            "email.verification_link",
            "owner@example.test",
            "--origin",
            "https://auth.example.test",
            "--purpose",
            "verify",
        ]
    )
    assert parsed.operation == "email.verification_link"
    parsed = parser.parse_args(["email-match", "owner@example.test"])
    assert parsed.command == "email-match"
    assert parsed.recipient == "owner@example.test"


def test_email_match_cli_prints_only_bounded_metadata(monkeypatch, capsys):
    broker = _broker()
    broker.match_email_sources = lambda recipient: [
        {
            "source_id": "opaque-mailbox",
            "provider": "imap",
            "label": "Personal mailbox",
            "kind": "email",
        }
    ]
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)

    assert (
        cli.main(
            ["--db", "unused.sqlite", "email-match", "owner@example.test"]
        )
        == 0
    )

    output = capsys.readouterr().out
    assert "Personal mailbox" in output
    assert "owner@example.test" not in output
    assert "verification link" in output


def test_email_otp_grant_prints_scoped_code_next_step_without_code(
    monkeypatch, capsys
):
    broker = _broker()
    broker.create_agent("mail-agent")
    broker.add_source("opaque-mailbox", "email", "Personal mailbox")
    broker.store.put(
        "connection",
        "opaque-mailbox",
        {
            "source_id": "opaque-mailbox",
            "kind": "imap",
            "username": "owner@example.test",
        },
    )
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "grant-email",
                "mail-agent",
                "email.otp",
                "owner@example.test",
                "--origin",
                "https://auth.example.test",
                "--purpose",
                "account recovery",
            ]
        )
        == 0
    )

    output = capsys.readouterr().out
    assert "Consent required before requesting an authentication code" in output
    assert "request_auth_code_for_recipient" in output
    assert "request_verification_link_for_recipient" in output
    assert "verification-url-fixture" not in output


def test_cli_accepts_safe_financial_match_hints():
    parsed = cli._parser().parse_args(
        [
            "financial-records", "list",
            "--kind",
            "payment_card",
            "--network",
            "amex",
            "--last4",
            "1007",
            "--expiration-month",
            "05",
            "--expiration-year",
            "2031",
        ]
    )
    assert parsed.kind == "payment_card"
    assert parsed.expiration_year == "2031"


def test_keychain_check_command_is_available():
    parsed = cli._parser().parse_args(["keychain", "check"])
    assert parsed.command == "keychain"
    assert parsed.action == "check"


def test_payment_card_add_command_never_accepts_secret_as_an_argument():
    parsed = cli._parser().parse_args(
        [
            "payment-card-add",
            "platinum-card",
            "Travel Platinum",
            "--network",
            "Amex",
            "--expiration-month",
            "05",
            "--expiration-year",
            "2031",
        ]
    )
    assert parsed.record_id == "platinum-card"
    assert parsed.expiration_year == "2031"
    with pytest.raises(SystemExit):
        cli._parser().parse_args(
            [
                "payment-card-add",
                "platinum-card",
                "Travel Platinum",
                "--security-code",
                "123",
            ]
        )


def test_payment_card_add_reviews_masked_metadata_before_encrypted_write(
    monkeypatch, capsys
):
    broker = _broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr(
        cli.getpass,
        "getpass",
        lambda prompt: (
            "4111 1111 1111 1111"
            if prompt.startswith("Payment card")
            else "123"
            if prompt.startswith("Security code")
            else "719"
        ),
    )
    answers = iter(["y"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "payment-card-add",
                "platinum-card",
                "Travel Platinum",
                "--network",
                "Visa",
                "--expiration-month",
                "05",
                "--expiration-year",
                "2031",
                "--origin",
                "https://www.example.test",
                "--purpose",
                "hotel booking",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    assert "4111111111111111" not in output
    assert '"last4": "1111"' in output
    assert '"security_code"' in output
    assert '"additional_security_code"' in output
    assert broker.list_financial_records()[0]["matching_hints"]["last4"] == "1111"
    stored = broker.store.get("financial", "platinum-card")
    assert stored["values"]["card_number"] == "4111111111111111"
    assert stored["values"]["security_code"] == "123"


def test_payment_card_add_surfaces_matching_existing_metadata(monkeypatch, capsys):
    broker = _broker()
    broker.put_payment_card(
        "existing-card",
        "Existing Amex",
        "371378000000007",
        "05",
        "2031",
        security_code="1234",
        network="amex",
    )
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: (
        "371378000000007"
        if prompt.startswith("Payment card")
        else "1234"
        if prompt.startswith("Security code")
        else ""
    ))
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "payment-card-add",
                "new-card",
                "Another Amex",
                "--network",
                "amex",
                "--expiration-month",
                "05",
                "--expiration-year",
                "2031",
            ]
        )
        == 0
    )

    output = capsys.readouterr().out
    assert "Matching existing card metadata found" in output
    assert '"record_id": "existing-card"' in output
    assert "371378000000007" not in output


def test_payment_card_add_decline_does_not_write_or_echo_values(monkeypatch, capsys):
    broker = _broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr(
        cli.getpass,
        "getpass",
        lambda prompt: (
            "4111111111111111"
            if prompt.startswith("Payment card")
            else "123"
            if prompt.startswith("Security code")
            else "719"
        ),
    )
    answers = iter(["n"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    cli.main(
        [
            "--db",
            "unused.sqlite",
            "payment-card-add",
            "platinum-card",
            "Travel Platinum",
            "--network",
            "Visa",
            "--expiration-month",
            "05",
            "--expiration-year",
            "2031",
        ]
    )
    output = capsys.readouterr().out
    assert "4111111111111111" not in output
    assert broker.list_financial_records() == []


def test_payment_card_add_rejects_secret_in_review_metadata_before_prompt(
    monkeypatch, capsys
):
    broker = _broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)

    with pytest.raises(SystemExit, match="raw financial number"):
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "payment-card-add",
                "platinum-card",
                "4111111111111111",
            ]
        )
    assert "4111111111111111" not in capsys.readouterr().out
    assert broker.list_financial_records() == []


def test_record_delete_command_deletes_the_exact_record(monkeypatch, capsys):
    broker = _broker()
    broker.put_financial_record(
        "primary-card",
        "payment_card",
        "Primary card",
        {"card_number": "4111111111111111"},
    )
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)

    assert (
        cli.main(
            ["--db", "unused.sqlite", "record-delete", "financial", "primary-card"]
        )
        == 0
    )
    assert broker.store.get("financial", "primary-card") is None
    assert "Deleted financial record primary-card" in capsys.readouterr().out


def test_save_imap_set_secret_failure_keeps_original_error_when_cleanup_fails():
    class LockedKeyring:
        def __init__(self):
            self.delete_calls = []

        def set_secret(self, _name, _value):
            raise CredentialStoreError(OSError(-25308, "macOS Keychain is locked"))

        def delete_secret(self, name):
            self.delete_calls.append(name)
            raise CredentialStoreError(OSError(-25308, "macOS Keychain is locked"))

    keyring = LockedKeyring()
    with pytest.raises(SystemExit, match="Could not save IMAP connector secret") as exc:
        cli_connectors._save_imap_configuration(
            _broker(),
            "personal",
            {
                "source_id": "personal",
                "kind": "imap",
                "secret_name": "imap:v1:abc",
            },
            {"source_id": "personal", "kind": "email", "label": "personal"},
            b"secret-value",
            keyring,
        )
    assert exc.value.__cause__ is None
    assert keyring.delete_calls == ["imap:v1:abc"]


def test_saved_imap_decode_error_suppresses_secret_bearing_cause():
    broker = _broker()
    broker.store.put(
        "connection",
        "personal",
        {
            "source_id": "personal",
            "kind": "imap",
            "auth_kind": "password",
            "host": "imap.example.test",
            "username": "user@example.test",
            "port": 993,
            "mailbox": "INBOX",
            "secret_name": "imap:v1:bad",
        },
    )
    keyring = MemoryKeyring()
    keyring.set_secret("imap:v1:bad", b"\xffsecret-password-bytes")
    with pytest.raises(SystemExit, match="Saved IMAP connector configuration is invalid") as exc:
        cli_connectors._test_saved_imap(broker, "personal", keyring)
    assert exc.value.__cause__ is None


def test_configure_imap_checks_before_persisting_and_uses_versioned_key(monkeypatch):
    monkeypatch.setattr(cli_connectors, "IMAPEmailAdapter", FakeAdapter)
    FakeAdapter.instances = []
    FakeAdapter.check_error = None
    broker = _broker()
    keyring = MemoryKeyring()

    config = cli_connectors._configure_imap(
        broker,
        "/tmp/agent-autofill.sqlite",
        "personal",
        "imap.example.test",
        "user@example.test",
        993,
        "INBOX",
        "fixture-password",
        keyring=keyring,
    )

    assert len(FakeAdapter.instances) == 1
    assert config["auth_kind"] == "password"
    assert config["secret_name"].startswith("imap:v1:")
    assert keyring.values[config["secret_name"]] == b"fixture-password"
    assert broker.store.get("connection", "personal") == config
    assert broker.store.get("source", "personal")["kind"] == "email"
    raw = broker.store.db.execute("select value from kv").fetchall()
    assert "fixture-password" not in str(raw)


def test_configure_imap_replacement_cleans_old_secret_after_commit(monkeypatch):
    monkeypatch.setattr(cli_connectors, "IMAPEmailAdapter", FakeAdapter)
    FakeAdapter.check_error = None
    broker = _broker()
    keyring = MemoryKeyring()
    first = cli_connectors._configure_imap(
        broker,
        "/tmp/agent-autofill.sqlite",
        "personal",
        "imap.example.test",
        "user@example.test",
        993,
        "INBOX",
        "first-fixture-password",
        keyring=keyring,
    )
    second = cli_connectors._configure_imap(
        broker,
        "/tmp/agent-autofill.sqlite",
        "personal",
        "imap.other.example.test",
        "user@example.test",
        993,
        "INBOX",
        "second-fixture-password",
        keyring=keyring,
    )

    assert first["secret_name"] != second["secret_name"]
    assert first["secret_name"] in keyring.deleted
    assert first["secret_name"] not in keyring.values
    assert keyring.values[second["secret_name"]] == b"second-fixture-password"
    assert (
        broker.store.get("connection", "personal")["host"] == "imap.other.example.test"
    )


def test_configure_imap_failed_check_does_not_touch_saved_source(monkeypatch):
    monkeypatch.setattr(cli_connectors, "IMAPEmailAdapter", FakeAdapter)
    FakeAdapter.check_error = IMAPAuthenticationError("IMAP authentication failed")
    broker = _broker()
    broker.store.put(
        "connection",
        "personal",
        {"source_id": "personal", "kind": "imap", "secret_name": "old-name"},
    )
    keyring = MemoryKeyring()
    keyring.values["old-name"] = b"old-fixture-password"

    with pytest.raises(SystemExit, match="IMAP authentication failed"):
        cli_connectors._configure_imap(
            broker,
            "/tmp/agent-autofill.sqlite",
            "personal",
            "imap.example.test",
            "user@example.test",
            993,
            "INBOX",
            "new-fixture-password",
            keyring=keyring,
        )

    assert broker.store.get("connection", "personal")["secret_name"] == "old-name"
    assert keyring.values == {"old-name": b"old-fixture-password"}


def test_email_test_reconnects_saved_secret_without_returning_it(monkeypatch):
    monkeypatch.setattr(cli_connectors, "IMAPEmailAdapter", FakeAdapter)
    FakeAdapter.check_error = None
    broker = _broker()
    keyring = MemoryKeyring()
    config = cli_connectors._configure_imap(
        broker,
        "/tmp/agent-autofill.sqlite",
        "personal",
        "imap.example.test",
        "user@example.test",
        993,
        "INBOX",
        "fixture-password",
        keyring=keyring,
    )

    tested = cli_connectors._test_saved_imap(broker, "personal", keyring)

    assert tested == config
    assert "fixture-password" not in str(tested)


def test_configure_gmail_verifies_before_saving_refresh_state(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_connectors, "GmailEmailAdapter", FakeAdapter)
    FakeAdapter.instances = []
    FakeAdapter.check_error = None
    broker = _broker()
    keyring = MemoryKeyring()
    provider = FakeOAuthProvider()

    config = cli_connectors._configure_gmail(
        broker,
        str(tmp_path / "broker.sqlite"),
        "personal",
        "user@gmail.test",
        keyring=keyring,
        oauth_provider=provider,
    )

    assert config["auth_kind"] == "google_oauth"
    assert config["host"] == "gmail.googleapis.com"
    assert config["kind"] == "gmail"
    assert len(FakeAdapter.instances) == 1
    assert FakeAdapter.instances[0].args[2] is provider
    saved = keyring.values[config["secret_name"]]
    assert b"refresh-token-fixture" in saved
    assert b"access-token-fixture" not in saved
    assert broker.store.get("connection", "personal") == config


@pytest.mark.parametrize("failure", [None, "authorization", "identity"])
def test_reconnect_gmail_preserves_old_source_until_verified(monkeypatch, tmp_path, failure):
    broker = _broker()
    keyring = MemoryKeyring()
    old = {"kind": "imap", "auth_kind": "google_oauth", "secret_name": "old",
           "username": "user@gmail.test", "mailbox": "INBOX", "label": "Personal"}
    broker.store.put("connection", "personal", old)
    keyring.set_secret("old", FakeOAuthProvider().to_keychain_secret())
    monkeypatch.setattr(cli_connectors, "GmailEmailAdapter", FakeAdapter)
    monkeypatch.setattr(FakeAdapter, "check_error",
                        IMAPAuthenticationError("different account") if failure == "identity" else None)
    def authorize(client):
        assert client.client_id == "client-id"
        assert broker.store.get("connection", "personal") == old
        if failure == "authorization":
            raise RuntimeError("synthetic-private-provider-response")
        return FakeOAuthProvider()
    if failure:
        with pytest.raises(SystemExit) as caught:
            cli_connectors._reconnect_gmail(broker, str(tmp_path / "broker.sqlite"), "personal", keyring,
                                   authorize_fn=authorize)
        assert "synthetic-private" not in str(caught.value)
        assert broker.store.get("connection", "personal") == old
        assert list(keyring.values) == ["old"]
    else:
        result = cli_connectors._reconnect_gmail(broker, str(tmp_path / "broker.sqlite"), "personal", keyring,
                                       authorize_fn=authorize)
        assert result["kind"] == "gmail"
        assert result["username"] == old["username"]
        assert result["mailbox"] == "INBOX"
        assert result["label"] == "Personal"
        assert "old" not in keyring.values


def test_reconnect_gmail_rejects_other_connectors():
    broker = _broker()
    broker.store.put("connection", "other", {"kind": "imap", "auth_kind": "microsoft_oauth"})
    with pytest.raises(SystemExit, match="not a saved Google"):
        cli_connectors._reconnect_gmail(broker, "unused", "other", MemoryKeyring())


def test_configure_gmail_authorization_failure_does_not_save(tmp_path):
    client_path = tmp_path / "desktop-client.json"
    client_path.write_text('{"installed":{"client_id":"client-id"}}')
    broker = _broker()
    keyring = MemoryKeyring()

    def fail(_client):
        from agent_autofill.google_oauth import GoogleOAuthError

        raise GoogleOAuthError("access-token-fixture leaked by provider")

    with pytest.raises(SystemExit, match="Google OAuth setup failed") as caught:
        cli_connectors._configure_gmail(
            broker,
            str(tmp_path / "broker.sqlite"),
            "personal",
            "user@gmail.test",
            client_path,
            keyring=keyring,
            authorize_fn=fail,
        )

    assert "access-token-fixture" not in str(caught.value)
    assert broker.store.get("connection", "personal") is None
    assert keyring.values == {}


def test_configure_gmail_reuses_saved_keychain_client_and_ignores_imap(monkeypatch, tmp_path):
    from agent_autofill.google_oauth import GoogleOAuthTokenProvider

    monkeypatch.setattr(cli_connectors, "GmailEmailAdapter", FakeAdapter)
    FakeAdapter.instances = []
    FakeAdapter.check_error = None
    broker = _broker()
    keyring = MemoryKeyring()

    # Saved Thunderbird Google IMAP connector must be ignored when auto-reusing Gmail API client.
    tb_provider = GoogleOAuthTokenProvider("thunderbird-imap-client", "tb-client-secret", "tb-refresh")
    broker.store.put(
        "connection",
        "thunderbird-account3",
        {"kind": "imap", "auth_kind": "google_oauth", "secret_name": "tb-secret", "username": "tb@gmail.test"},
    )
    keyring.set_secret("tb-secret", tb_provider.to_keychain_secret())

    # Saved Gmail API connector whose Google Desktop OAuth client should be reused automatically.
    broker.store.put(
        "connection",
        "personal-gmail",
        {"kind": "gmail", "auth_kind": "google_oauth", "secret_name": "gmail-secret", "username": "p1@gmail.test"},
    )
    keyring.set_secret("gmail-secret", FakeOAuthProvider().to_keychain_secret())

    seen_clients = []

    def authorize(client):
        seen_clients.append(client.client_id)
        return FakeOAuthProvider()

    config = cli_connectors._configure_gmail(
        broker,
        str(tmp_path / "broker.sqlite"),
        "second-gmail",
        "p2@gmail.test",
        None,
        keyring=keyring,
        authorize_fn=authorize,
    )

    assert seen_clients == ["client-id"]
    assert config["source_id"] == "second-gmail"
    assert config["username"] == "p2@gmail.test"
    assert config["kind"] == "gmail"


def test_configure_gmail_without_client_secrets_requires_saved_or_disambiguation(monkeypatch, tmp_path):
    from agent_autofill.google_oauth import GoogleOAuthTokenProvider

    monkeypatch.setattr(cli_connectors, "GmailEmailAdapter", FakeAdapter)
    FakeAdapter.check_error = None
    broker = _broker()
    keyring = MemoryKeyring()

    # 0 saved Gmail API sources -> actionable message
    with pytest.raises(SystemExit, match="pass --client-secrets"):
        cli_connectors._configure_gmail(
            broker,
            str(tmp_path / "broker.sqlite"),
            "first",
            "u1@gmail.test",
            None,
            keyring=keyring,
            authorize_fn=lambda _: FakeOAuthProvider(),
        )

    # 2 saved Gmail sources with distinct client_ids -> asks for --client-from
    p1 = GoogleOAuthTokenProvider("client-a", "secret-a", "refresh-a")
    p2 = GoogleOAuthTokenProvider("client-b", "secret-b", "refresh-b")
    broker.store.put(
        "connection", "gmail-a",
        {"kind": "gmail", "auth_kind": "google_oauth", "secret_name": "sec-a", "username": "a@gmail.test"},
    )
    broker.store.put(
        "connection", "gmail-b",
        {"kind": "gmail", "auth_kind": "google_oauth", "secret_name": "sec-b", "username": "b@gmail.test"},
    )
    keyring.set_secret("sec-a", p1.to_keychain_secret())
    keyring.set_secret("sec-b", p2.to_keychain_secret())

    with pytest.raises(SystemExit, match="Multiple saved Gmail OAuth clients.*gmail-a, gmail-b"):
        cli_connectors._configure_gmail(
            broker,
            str(tmp_path / "broker.sqlite"),
            "third",
            "c@gmail.test",
            None,
            keyring=keyring,
            authorize_fn=lambda _: FakeOAuthProvider(),
        )

    # Explicit --client-from picks the chosen client cleanly
    picked = []
    cli_connectors._configure_gmail(
        broker,
        str(tmp_path / "broker.sqlite"),
        "third",
        "c@gmail.test",
        None,
        keyring=keyring,
        client_from="gmail-b",
        authorize_fn=lambda c: (picked.append(c.client_id) or FakeOAuthProvider()),
    )
    assert picked == ["client-b"]


def test_email_add_gmail_parser_client_flags_optional_and_mutually_exclusive():
    parser = cli._parser()
    parsed = parser.parse_args(["email-add-gmail", "second", "u2@gmail.test"])
    assert parsed.client_secrets is None
    assert parsed.client_from is None

    parsed_from = parser.parse_args(
        ["email-add-gmail", "--client-from", "personal-gmail", "second", "u2@gmail.test"]
    )
    assert parsed_from.client_from == "personal-gmail"

    with pytest.raises(SystemExit):
        parser.parse_args([
            "email-add-gmail",
            "--client-secrets", "client.json",
            "--client-from", "personal-gmail",
            "second",
            "u2@gmail.test",
        ])


def test_oauth_keychain_serializer_is_validated_and_canonicalized():
    provider = FakeOAuthProvider()
    saved = cli_connectors._oauth_keychain_secret(provider)
    assert saved == (
        b'{"client_id":"client-id","provider":"google",'
        b'"refresh_token":"refresh-token-fixture","version":1}'
    )

    with pytest.raises(SystemExit, match="invalid refresh state"):
        cli_connectors._oauth_keychain_secret(ExtraFieldOAuthProvider())


def _setup_grant_broker():
    broker = _broker()
    broker.create_agent("setup-agent")
    broker.put_profile("first_name", "personal", "First name", "value-secret")
    broker.add_source("personal", "email", "Personal mailbox")
    return broker


def test_setup_grant_proposal_is_exact_and_value_free():
    broker = _setup_grant_broker()

    proposal = cli._setup_grant_proposal(
        broker,
        "setup-agent",
        ["first_name"],
        "personal",
        include_email_search=True,
        include_email_otp=True,
        target_origin="https://example.test",
        purpose="checkout",
    )

    assert proposal == [
        {
            "operation": "profile.read",
            "resource_scope": "first_name",
            "target_origin": "https://example.test",
            "purpose": "checkout",
            "expires_in_seconds": 600,
        },
        {
            "operation": "email.search",
            "resource_scope": "personal",
            "target_origin": None,
            "purpose": None,
            "expires_in_seconds": 600,
        },
        {
            "operation": "email.otp",
            "resource_scope": "personal",
            "target_origin": None,
            "purpose": None,
            "expires_in_seconds": 600,
        },
    ]
    assert "value-secret" not in str(proposal)
    assert all(item["resource_scope"] != "*" for item in proposal)


def test_setup_grants_preview_and_confirmation_persist_only_selected_scopes(
    monkeypatch, capsys
):
    broker = _setup_grant_broker()
    answers = iter(
        [
            "y",
            "first_name",
            "personal",
            "y",
            "y",
            "https://example.test",
            "checkout",
            "y",
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    grants = cli._configure_setup_grants(broker, "setup-agent")

    assert len(grants) == 3
    persisted = broker.list_grants()
    assert sorted(item["operation"] for item in persisted) == sorted(
        ["profile.read", "email.search", "email.otp"]
    )
    for item in persisted:
        lifetime = (
            datetime.fromisoformat(item["expires_at"])
            - datetime.fromisoformat(item["issued_at"])
        ).total_seconds()
        assert 599 < lifetime <= 600
    output = capsys.readouterr().out
    assert "value-secret" not in output
    assert "Personal mailbox" not in output
    assert "account-wide" in output
    assert '"resource_scope": "first_name"' in output
    assert '"resource_scope": "personal"' in output


@pytest.mark.parametrize(
    "answers, expected",
    [
        (["n"], "unchanged"),
        (
            [
                "y",
                "first_name",
                "personal",
                "y",
                "y",
                "https://example.test",
                "checkout",
                "n",
            ],
            "cancelled",
        ),
    ],
)
def test_setup_grants_skip_or_cancel_leave_existing_grants_untouched(
    monkeypatch, capsys, answers, expected
):
    broker = _setup_grant_broker()
    broker.grant("setup-agent", "profile.read", "first_name", "https://old.test", "old")
    before = broker.list_grants()

    if expected == "cancelled":
        answers_iter = iter(answers)
        monkeypatch.setattr("builtins.input", lambda _prompt: next(answers_iter))
    else:
        monkeypatch.setattr("builtins.input", lambda _prompt: answers[0])
    cli._configure_setup_grants(broker, "setup-agent")

    assert broker.list_grants() == before
    assert "value-secret" not in capsys.readouterr().out


def test_setup_grants_validate_every_selection_before_writing(monkeypatch):
    broker = _setup_grant_broker()
    answers = iter(["y", "unknown-field"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    with pytest.raises(SystemExit, match="Unknown profile field ID"):
        cli._configure_setup_grants(broker, "setup-agent")

    assert broker.list_grants() == []


def test_setup_grants_reject_revoked_identity_without_reactivation():
    broker = _setup_grant_broker()
    broker.revoke_agent("setup-agent")

    with pytest.raises(SystemExit, match="identity is revoked"):
        cli._setup_grant_proposal(
            broker,
            "setup-agent",
            ["first_name"],
            "personal",
            include_email_search=True,
            target_origin="https://example.test",
            purpose="checkout",
        )

    assert broker.list_grants() == []
    assert broker.store.get("agent", "setup-agent")["revoked"] is True


def test_setup_blank_identity_does_not_offer_or_create_grants(monkeypatch):
    broker = _setup_grant_broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr(cli, "discover_profiles", lambda *_args: [])
    monkeypatch.setattr(
        cli,
        "_configure_setup_grants",
        lambda *_args: pytest.fail("blank identity must skip grant setup"),
    )
    answers = iter(["", "", "n", "n"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    assert cli.main(["--db", "unused.sqlite", "setup"]) == 0
    assert broker.list_grants() == []


def test_setup_existing_identity_token_is_not_rotated(monkeypatch, capsys):
    broker = _setup_grant_broker()
    before = broker.store.get("agent", "setup-agent")
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr(cli, "discover_profiles", lambda *_args: [])
    answers = iter(["setup-agent", "", "n", "n", "n"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    assert cli.main(["--db", "unused.sqlite", "setup"]) == 0

    assert (
        broker.store.get("agent", "setup-agent")["token_hash"] == before["token_hash"]
    )
    assert broker.list_grants() == []
    assert "token (save once" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "selection, message",
    [
        ("personal,other", "exactly one email account"),
        ("missing-account", "Unknown email account"),
        ("*", "wildcard"),
    ],
)
def test_setup_rejects_multiple_or_unknown_email_accounts_before_writing(
    monkeypatch, selection, message
):
    broker = _setup_grant_broker()
    broker.add_source("other", "email", "Other mailbox")
    answers = iter(["y", "", selection])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    with pytest.raises(SystemExit, match=message):
        cli._configure_setup_grants(broker, "setup-agent")

    assert broker.list_grants() == []


@pytest.mark.parametrize(
    "answers, operation",
    [
        (["y", "", ""], None),
        (["y", "first_name", "", "example.test", "form", "y"], "profile.read"),
        (["y", "", "personal", "y", "n", "y"], "email.search"),
        (["y", "", "personal", "n", "y", "y"], "email.otp"),
    ],
)
def test_setup_grants_are_independently_optional(monkeypatch, answers, operation):
    broker = _setup_grant_broker()
    inputs = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _prompt: next(inputs))

    cli._configure_setup_grants(broker, "setup-agent")

    assert next(inputs, None) is None
    grants = broker.list_grants()
    assert [grant["operation"] for grant in grants] == (
        [operation] if operation else []
    )
    if operation == "email.search":
        assert grants[0]["target_origin"] is None
        assert grants[0]["purpose"] is None


@pytest.mark.parametrize(
    "proposal_args",
    [
        {
            "profile_field_ids": ["first_name"],
            "email_account_id": "personal",
            "target_origin": "",
            "purpose": "checkout",
        },
    ],
)
def test_setup_requires_origin_and_purpose_for_profile_scopes(proposal_args):
    broker = _setup_grant_broker()

    with pytest.raises(SystemExit, match="required"):
        cli._setup_grant_proposal(broker, "setup-agent", **proposal_args)

    assert broker.list_grants() == []


def test_site_grant_preview_is_value_free_and_decline_is_non_mutating(
    monkeypatch, capsys
):
    broker = _broker()
    broker.create_agent("site-agent")
    broker.put_credential(
        "hilton-login",
        "Hilton",
        "https://www.hilton.com/login",
        "traveler@example.test",
        "synthetic-password",
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")

    assert (
        cli._configure_site_grants(
            broker,
            "site-agent",
            "https://www.hilton.com/reservation",
            "hotel booking",
        )
        == []
    )
    assert broker.list_grants() == []
    output = capsys.readouterr().out
    assert "traveler@example.test" in output
    assert "synthetic-password" not in output
    assert "cancelled" in output


def test_site_grant_confirmation_creates_short_lived_exact_scopes(monkeypatch):
    broker = _broker()
    broker.create_agent("site-agent")
    broker.put_credential(
        "hilton-login",
        "Hilton",
        "https://www.hilton.com/login",
        "traveler@example.test",
        "synthetic-password",
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")

    grants = cli._configure_site_grants(
        broker,
        "site-agent",
        "https://www.hilton.com/reservation",
        "hotel booking",
        expires_in=90,
    )

    assert len(grants) == 1
    assert grants[0].operation == "credential.use"
    assert grants[0].resource_scope == "hilton-login"
    assert grants[0].target_origin == "https://www.hilton.com/reservation"
    assert grants[0].purpose == "hotel booking"
    assert broker.list_grants()[0]["expires_at"]


def _site_grant_broker():
    broker = _broker()
    broker.create_agent("site-agent")
    broker.put_credential(
        "site-login",
        "Example",
        "https://example.test/login",
        "traveler@example.test",
        "synthetic-password",
    )
    return broker


@pytest.mark.parametrize(
    ("delivery", "operation", "next_step"),
    [
        ("direct", "credential.read", 'request_credential(delivery="direct")'),
        ("extension", "credential.use", 'request_credential(delivery="extension")'),
    ],
)
def test_site_grant_delivery_flags_create_only_the_mapped_operation(
    monkeypatch, capsys, delivery, operation, next_step
):
    broker = _site_grant_broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "grant-site",
                "site-agent",
                "https://example.test/checkout",
                "checkout",
                "--delivery",
                delivery,
            ]
        )
        == 0
    )

    grants = broker.list_grants()
    assert len(grants) == 1
    assert grants[0]["operation"] == operation
    assert {item["operation"] for item in grants} == {operation}
    output = capsys.readouterr().out
    assert next_step in output
    assert "synthetic-password" not in output
    assert "handle" not in output or delivery == "extension"


@pytest.mark.parametrize(
    ("choice", "operation", "delivery"),
    [("1", "credential.read", "direct"), ("2", "credential.use", "extension")],
)
def test_site_grant_without_mode_prompts_before_metadata_confirmation(
    monkeypatch, capsys, choice, operation, delivery
):
    broker = _site_grant_broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    answers = iter([choice, "y"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "grant-site",
                "site-agent",
                "https://example.test/checkout",
                "checkout",
            ]
        )
        == 0
    )

    grants = broker.list_grants()
    assert len(grants) == 1
    assert grants[0]["operation"] == operation
    output = capsys.readouterr().out
    assert f'request_credential(delivery="{delivery}")' in output
    if delivery == "direct":
        assert "selected credential fields" in output
    else:
        assert "password stays outside the agent response" in output


@pytest.mark.parametrize("choice", ["", "3", "unknown"])
def test_site_grant_empty_or_invalid_delivery_choice_creates_no_grants(
    monkeypatch, capsys, choice
):
    broker = _site_grant_broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr("builtins.input", lambda _prompt: choice)

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "grant-site",
                "site-agent",
                "https://example.test/checkout",
                "checkout",
            ]
        )
        == 0
    )

    assert broker.list_grants() == []
    output = capsys.readouterr().out
    assert "cancelled" in output
    assert "Proposed site credential grants" not in output


def test_site_grant_explicit_legacy_operation_skips_delivery_prompt(monkeypatch):
    broker = _site_grant_broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    answers = iter(["y"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "grant-site",
                "site-agent",
                "https://example.test/checkout",
                "checkout",
                "--operation",
                "credential.read",
            ]
        )
        == 0
    )

    assert [item["operation"] for item in broker.list_grants()] == [
        "credential.read"
    ]


def test_site_grant_delivery_and_legacy_operation_are_mutually_exclusive():
    with pytest.raises(SystemExit):
        cli._parser().parse_args(
            [
                "grant-site",
                "site-agent",
                "https://example.test",
                "checkout",
                "--delivery",
                "direct",
                "--operation",
                "credential.read",
            ]
        )


def test_site_grant_parser_exposes_site_and_password_manager_commands():
    parsed = cli._parser().parse_args(
        ["grant-site", "site-agent", "https://example.test", "checkout"]
    )
    assert parsed.operation == "credential.use"
    assert parsed.delivery is None
    password_manager = cli._parser().parse_args(
        [
            "chrome",
            "password-manager",
            "--profile-dir",
            "/tmp/Chrome/Default",
            "--preview",
        ]
    )
    assert password_manager.preview is True


def test_mcp_install_prints_and_writes_client_config(monkeypatch, tmp_path, capsys):
    config_file = tmp_path / "mcp.json"
    assert (
        cli.main(
            [
                "mcp-install",
                "--client",
                "cursor",
                "--config-path",
                str(config_file),
            ]
        )
        == 0
    )
    preview = json.loads(capsys.readouterr().out)
    assert preview["written"] is False
    assert preview["mcpServers"]["agent-autofill"]["args"] == ["--service", "cursor"]
    assert not config_file.exists()

    class DummyConn:
        def close(self):
            pass

    monkeypatch.setattr(
        "agent_autofill.local.connect_service", lambda *_a, **_k: DummyConn()
    )
    assert (
        cli.main(
            [
                "mcp-install",
                "--client",
                "cursor",
                "--config-path",
                str(config_file),
                "--write",
            ]
        )
        == 0
    )
    written = json.loads(capsys.readouterr().out)
    assert written["written"] is True
    saved = json.loads(config_file.read_text(encoding="utf-8"))
    assert saved["mcpServers"]["agent-autofill"]["command"] == "agent-autofill-server"


def test_mcp_install_claude_targets_code_user_scope(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    connect = Mock()
    monkeypatch.setattr("agent_autofill.local.connect_service", connect)
    config = tmp_path / ".claude.json"
    existing = {"projects": {"example": {}}, "mcpServers": {"other": {"command": "keep"}}}
    config.write_text(json.dumps(existing))
    command = ["mcp-install", "--client", "claude"]

    assert cli.main(command) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["config_path"] == str(config)
    assert preview["written"] is False
    assert json.loads(config.read_text()) == existing
    connect.assert_not_called()

    assert cli.main([*command, "--write"]) == 0
    assert json.loads(capsys.readouterr().out)["written"] is True
    expected = {"command": "agent-autofill-server", "args": ["--service", "claude"]}
    existing["mcpServers"]["agent-autofill"] = expected
    assert json.loads(config.read_text()) == existing
    assert not list(tmp_path.rglob("claude_desktop_config.json"))
    connect.assert_called_once_with("claude", None)


def test_mcp_install_codex_preview_and_write(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    connect = Mock()
    monkeypatch.setattr("agent_autofill.local.connect_service", connect)
    config_file = tmp_path / ".codex/config.toml"
    command = ["mcp-install", "--client", "codex"]

    assert cli.main(command) == 0
    preview = json.loads(capsys.readouterr().out)
    entry = {"command": "agent-autofill-server", "args": ["--service", "codex"]}
    assert preview["config_path"] == str(config_file)
    assert preview["mcp_servers"]["agent-autofill"] == entry
    assert preview["written"] is False
    assert not config_file.exists()
    connect.assert_not_called()

    assert cli.main([*command, "--write"]) == 0
    assert json.loads(capsys.readouterr().out)["written"] is True
    assert tomllib.loads(config_file.read_text()) == {"mcp_servers": {"agent-autofill": entry}}


def test_mcp_install_codex_preserves_unrelated_tables(monkeypatch, tmp_path):
    monkeypatch.setattr("agent_autofill.local.connect_service", Mock())
    config_file = tmp_path / "custom.toml"
    before = (
        'model = "example"  # keep this comment\n'
        'instructions = """\n[mcp_servers.agent-autofill]\n"""\n'
        '[mcp_servers.other]\ncommand = "other-server"\n'
    )
    after = '[projects."/repo"]\ntrust_level = "trusted"\n'
    config_file.write_text(before + '[mcp_servers."agent-autofill"]\ncommand = "old"\n' + after)
    command = ["mcp-install", "--client", "codex", "--config-path", str(config_file), "--write"]

    assert cli.main(command) == 0
    installed = config_file.read_text()
    assert before in installed and after in installed
    expected = tomllib.loads(before + after)
    expected["mcp_servers"]["agent-autofill"] = {
        "command": "agent-autofill-server", "args": ["--service", "codex"]
    }
    assert tomllib.loads(installed) == expected
    assert cli.main(command) == 0
    assert config_file.read_text() == installed


@pytest.mark.parametrize("source", [
    'mcp_servers = { other = { command = "keep" }, agent-autofill = { command = "old" } }',
    'mcp_servers.other.command = "keep"\nmcp_servers.agent-autofill.command = "old"',
    '[mcp_servers]\nother = { command = "keep" }\nagent-autofill = { command = "old" }',
])
def test_mcp_install_codex_updates_inline_and_dotted_entries(source, monkeypatch, tmp_path):
    monkeypatch.setattr("agent_autofill.local.connect_service", Mock())
    config_file = tmp_path / "config.toml"
    config_file.write_text(source)
    assert cli.main(["mcp-install", "--client", "codex", "--config-path", str(config_file), "--write"]) == 0
    servers = tomllib.loads(config_file.read_text())["mcp_servers"]
    assert servers["other"] == {"command": "keep"}
    assert servers["agent-autofill"]["command"] == "agent-autofill-server"


def test_default_setup_profile_accepts_explicit_numbered_profile(tmp_path):
    profile1 = tmp_path / "Profile 1"
    profile1.mkdir()
    assert cli._default_setup_profile(str(profile1)) == str(profile1)


def test_messages_add_and_messages_test_verify_readonly_access(
    tmp_path, monkeypatch, capsys
):
    import sqlite3

    db_path = tmp_path / "chat.db"
    db = sqlite3.connect(db_path)
    db.execute("create table chat (ROWID integer primary key, guid text, display_name text)")
    db.commit()
    db.close()

    broker = _broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "messages-add",
                "--database",
                str(db_path),
            ]
        )
        == 0
    )
    add_out = capsys.readouterr().out
    assert "Configured read-only Messages source messages" in add_out
    assert "Messages read-only check passed (backend: db)." in add_out

    assert cli.main(["--db", "unused.sqlite", "messages-test"]) == 0
    test_payload = json.loads(capsys.readouterr().out)
    assert test_payload == {
        "source_id": "messages",
        "kind": "messages",
        "label": "Mac Messages",
        "backend": "db",
        "status": "ready",
    }

    db_path.unlink()
    with pytest.raises(SystemExit) as exc:
        cli.main(["--db", "unused.sqlite", "messages-test"])
    assert "Messages database not found" in str(exc.value)
    assert "Fix:" in str(exc.value)


def test_demo_does_not_emit_star_hint_before_verified_success(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False)
    monkeypatch.setattr(cli.sys.stderr, "isatty", lambda: False)
    assert cli.main(["demo"]) == 0
    captured = capsys.readouterr()
    assert "Star on GitHub:" not in captured.out
    assert "Star Agent Autofill" not in captured.out + captured.err

    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stderr, "isatty", lambda: True)
    assert cli.main(["demo"]) == 0
    captured = capsys.readouterr()
    assert "Star on GitHub:" not in captured.out + captured.err
    assert "Star Agent Autofill" not in captured.out + captured.err
    from agent_autofill import star_hint

    assert not star_hint.marker_path().exists()

    assert cli.main(["demo", "--json"]) == 0
    captured = capsys.readouterr()
    assert "Star on GitHub:" not in captured.out + captured.err
    assert "Star Agent Autofill" not in captured.out + captured.err
    assert not star_hint.marker_path().exists()


def test_cli_password_generate_stores_encrypted_credential_without_printing_plaintext(
    monkeypatch, capsys
):
    broker = Broker(Store(":memory:", key=b"p" * 32))
    broker.create_agent("codex")
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)

    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "password-generate",
                "https://edge.example.test/signup",
                "ada@example.test",
                "--name",
                "Edge Cloud",
                "--length",
                "18",
                "--agent-id",
                "codex",
            ]
        )
        == 0
    )
    raw_out = capsys.readouterr().out
    payload = json.loads(raw_out)
    assert payload["status"] == "created"
    assert payload["credential_id"] == "edge.example.test"
    assert payload["password_policy"]["length"] == 18
    assert payload["fill_handoff"]["fill_mode"] == "signup"
    assert payload["fill_handoff"]["dual_save_chrome"] is True

    consumed = broker.consume_credential_handle(
        payload["fill_handoff"]["handle"],
        "codex",
        "https://edge.example.test",
    )
    assert len(consumed["password"]) == 18
    assert consumed["password"] not in raw_out

    # Rotating with --overwrite updates in place without echoing password.
    assert (
        cli.main(
            [
                "--db",
                "unused.sqlite",
                "generate-password",
                "https://edge.example.test",
                "ada@example.test",
                "--overwrite",
                "--length",
                "22",
            ]
        )
        == 0
    )
    rotated = json.loads(capsys.readouterr().out)
    assert rotated["status"] == "updated"
    assert rotated["password_policy"]["length"] == 22
    assert rotated["fill_handoff"] is None
    stored_pw = broker.store.get("credential", "edge.example.test")["password"]
    assert len(stored_pw) == 22
    assert stored_pw != consumed["password"]
    assert stored_pw not in json.dumps(rotated)


def test_top_level_help_lists_credentials_subcommand(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--help"])
    assert excinfo.value.code == 0
    help_text = capsys.readouterr().out
    assert "credentials" in help_text
    assert "list saved credential metadata without secrets" in help_text
    assert "revoke-agent" in help_text
    assert "revoke an MCP agent identity and its active grants" in help_text


def test_init_and_doctor_show_three_step_mac_onboarding_and_pairing(monkeypatch, capsys, tmp_path):
    from agent_autofill import status as status_mod
    from agent_autofill.fill_server import pair_browser

    broker = _broker()
    broker.create_agent("codex")
    db_file = tmp_path / "vault.sqlite3"
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr(
        status_mod,
        "_local_source_snapshot",
        lambda: {
            "chrome_profiles": 1,
            "chrome_status": "available",
            "messages_status": "app-not-running",
            "messages_permission_state": "needs_action",
            "messages_probe": {
                "state": "needs_action",
                "messages_status": "app-not-running",
                "summary": "Accessibility is ready, but Messages.app is not running",
                "next_action": "Open the Messages app on this Mac and run 'agent-autofill messages-test'",
            },
        },
    )

    # 1. `init` TTY output shows all 3 steps with not-paired status and preserves probe diagnosis.
    assert cli.main(["--db", str(db_file), "init"]) == 0
    tty_out = capsys.readouterr().out
    assert "Initialized encrypted broker database at" in tty_out
    assert "3-step Mac setup checklist:" in tty_out
    assert "1. Local Keychain Vault" in tty_out
    assert "2. Chrome Extension Pairing [not-paired]" in tty_out
    assert "3. 2FA Sources [needs-action]" in tty_out
    assert "no Full Disk Access required" in tty_out
    assert "Open the Messages app on this Mac" in tty_out
    assert "email-add-gmail" in tty_out
    assert "--client-secrets" in tty_out

    # 2. `pair-browser` verifies the pairing handshake cleanly.
    ext_id = "b" * 32
    code = "a" * 64
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: code)
    assert (
        cli.main(["--db", str(db_file), "pair-browser", "--agent-id", "codex", "--extension-id", ext_id])
        == 0
    )
    pair_out = capsys.readouterr().out
    assert "paired and verified for agent 'codex'" in pair_out

    # 3. Connect Gmail + realistic probe_messages_ax_status() ready payload ("messages_status": "available").
    broker.store.put("connection", "personal", {"source_id": "personal", "kind": "gmail"})
    broker.add_source("personal", "email", "Personal Gmail")
    monkeypatch.setattr(
        status_mod,
        "_local_source_snapshot",
        lambda: {
            "chrome_profiles": 1,
            "chrome_status": "available",
            "messages_status": "available",
            "messages_permission_state": "ready",
            "messages_probe": {
                "state": "ready",
                "messages_status": "available",
                "summary": "Messages.app and zero-FDA faster-mac-use Accessibility are ready",
                "next_action": "",
            },
        },
    )
    assert cli.main(["--db", str(db_file), "init", "--json"]) == 0
    init_payload = json.loads(capsys.readouterr().out)
    assert init_payload["onboarding"][1]["state"] == "paired"
    assert init_payload["onboarding"][1]["paired"] is True
    assert init_payload["onboarding"][2]["state"] == "ready"
    assert init_payload["onboarding"][2]["sources"] == {
        "messages_accessibility": "ready",
        "gmail": "connected",
        "full_disk_access_required": False,
    }

    assert cli.main(["--db", str(db_file), "doctor", "--json"]) == 0
    doctor_payload = json.loads(capsys.readouterr().out)
    assert doctor_payload["onboarding"][1]["state"] == "paired"
    assert doctor_payload["onboarding"][2]["state"] == "ready"
    assert doctor_payload["onboarding"][2]["sources"]["messages_accessibility"] == "ready"
    assert doctor_payload["onboarding"][2]["sources"]["gmail"] == "connected"
    # Verify verifier hash / pairing secret never leaks into JSON output.
    raw_doctor = json.dumps(doctor_payload)
    assert code not in raw_doctor
    assert ext_id not in raw_doctor

    # Pair helper still works cleanly when invoked directly.
    pair_browser(broker, "codex", "c" * 32, "e" * 64)


def test_init_without_explicit_db_reports_default_home_database_path(monkeypatch, capsys, tmp_path):
    from agent_autofill import status as status_mod

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    expected_db = str((tmp_path / ".agent-autofill.sqlite3").absolute())

    broker = _broker()
    monkeypatch.setattr(cli, "_broker", lambda _path: broker)
    monkeypatch.setattr(
        status_mod,
        "_local_source_snapshot",
        lambda: {
            "chrome_profiles": 0,
            "chrome_status": "not-found",
            "messages_status": "unsupported",
            "messages_permission_state": "unsupported",
            "messages_probe": {
                "state": "unsupported",
                "messages_status": "unsupported",
                "summary": "Mac Messages 2FA requires macOS",
                "next_action": "",
            },
        },
    )

    assert cli.main(["init", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["database"] == expected_db

    def fail_open(_path):
        raise RuntimeError("Login Keychain is locked")

    monkeypatch.setattr(cli, "_broker", fail_open)
    assert cli.main(["init", "--json"]) == 1
    failed_payload = json.loads(capsys.readouterr().out)
    assert failed_payload["database"] == expected_db


def test_init_reports_actionable_keychain_fix_on_startup_failure(monkeypatch, capsys, tmp_path):
    def fail_open(_path):
        raise RuntimeError("Login Keychain is locked")

    monkeypatch.setattr(cli, "_broker", fail_open)
    db_file = tmp_path / "locked.sqlite3"

    assert cli.main(["--db", str(db_file), "init"]) == 1
    out = capsys.readouterr().out
    assert "Agent Autofill init: needs-attention" in out
    assert "Fix:" in out
    assert "1. Local Keychain Vault [needs-action]" in out

    assert cli.main(["--db", str(db_file), "init", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "needs-attention"
    assert payload["onboarding"][0]["state"] == "needs-action"
    assert "Unlock" in payload["onboarding"][0]["action"]
