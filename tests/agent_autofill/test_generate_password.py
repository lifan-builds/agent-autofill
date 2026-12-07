# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json

import pytest

from agent_autofill.service import (
    _PASSWORD_AMBIGUOUS_CHARS,
    _PASSWORD_DEFAULT_SYMBOLS,
    AuthorizationError,
    Broker,
    BrokerError,
    CredentialUseError,
    generate_strong_password,
)
from agent_autofill.storage import Store


def test_generate_strong_password_default_and_custom_policies():
    pw, classes = generate_strong_password()
    assert len(pw) == 20
    assert classes == ["uppercase", "lowercase", "digits", "symbols"]
    assert any(ch.isupper() for ch in pw)
    assert any(ch.islower() for ch in pw)
    assert any(ch.isdigit() for ch in pw)
    assert any(ch in _PASSWORD_DEFAULT_SYMBOLS for ch in pw)
    assert not any(ch.isspace() or ch in "\"'\\<>" for ch in pw)

    custom, custom_classes = generate_strong_password(
        length=16,
        include_symbols=True,
        symbols="!@#",
        exclude_ambiguous=True,
    )
    assert len(custom) == 16
    assert custom_classes == ["uppercase", "lowercase", "digits", "symbols"]
    assert not (_PASSWORD_AMBIGUOUS_CHARS & set(custom))
    assert any(ch in "!@#" for ch in custom)

    alnum, alnum_classes = generate_strong_password(length=12, include_symbols=False)
    assert len(alnum) == 12
    assert alnum_classes == ["uppercase", "lowercase", "digits"]
    assert alnum.isalnum()

    for bad_kwargs in (
        {"length": 7},
        {"length": 129},
        {"length": True},
        {
            "include_uppercase": False,
            "include_lowercase": False,
            "include_digits": False,
            "include_symbols": False,
        },
        {"symbols": ""},
        {"symbols": "bad space"},
        {"symbols": "O0", "exclude_ambiguous": True},
    ):
        with pytest.raises(BrokerError):
            generate_strong_password(**bad_kwargs)


def test_generate_and_store_password_persists_without_leaking_plaintext():
    broker = Broker(Store(":memory:", key=b"g" * 32))
    broker.create_agent("service:antigravity")
    broker.enable_trusted_local("service:antigravity")

    result = broker.generate_and_store_password(
        "service:antigravity",
        "https://console.example.test/signup",
        "ada@example.test",
        confirmed=True,
        name="Example Cloud",
        length=20,
    )

    assert result["status"] == "created"
    assert result["credential_id"] == "console.example.test"
    assert result["name"] == "Example Cloud"
    assert result["username"] == "ada@example.test"
    assert result["password_generated"] is True
    assert result["password_policy"]["length"] == 20
    assert result["password_policy"]["chrome_compatible"] is True
    assert result["chrome_dual_save"]["enabled"] is True

    handoff = result["fill_handoff"]
    assert handoff["delivery"] == "extension"
    assert handoff["fill_mode"] == "signup"
    assert handoff["dual_save_chrome"] is True
    assert handoff["target_origin"] == "https://console.example.test"

    # Consume one-time handle and verify the stored password never appeared in response or audits.
    consumed = broker.consume_credential_handle(
        handoff["handle"], "service:antigravity", "https://console.example.test"
    )
    secret_password = consumed["password"]
    assert len(secret_password) == 20
    assert consumed["username"] == "ada@example.test"
    assert consumed["fill_mode"] == "signup"
    assert consumed["dual_save_chrome"] is True
    assert consumed["label"] == "Example Cloud"

    assert secret_password not in json.dumps(result)
    audits_dump = json.dumps(broker.store.audits())
    assert secret_password not in audits_dump
    assert handoff["handle"] not in audits_dump
    assert "credential.generate" in audits_dump

    # Credential metadata is discoverable via match_credentials with zero secret leakage.
    matched = broker.match_credentials("https://console.example.test/login")
    assert matched[0]["credential_id"] == "console.example.test"
    assert secret_password not in json.dumps(matched)


def test_generate_and_store_password_overwrite_rotation_and_distinct_username_ids():
    broker = Broker(Store(":memory:", key=b"r" * 32))
    broker.create_agent("service:local")
    broker.enable_trusted_local("service:local")

    first = broker.generate_and_store_password(
        "service:local",
        "https://app.example.test",
        "alice@example.test",
        confirmed=True,
    )
    first_handle = first["fill_handoff"]["handle"]

    # Refuses accidental clobber on same credential_id when overwrite=False.
    with pytest.raises(BrokerError, match="overwrite=true"):
        broker.generate_and_store_password(
            "service:local",
            "https://app.example.test",
            "alice@example.test",
            confirmed=True,
        )

    # Second distinct user on same origin derives a non-colliding credential_id.
    second_user = broker.generate_and_store_password(
        "service:local",
        "https://app.example.test",
        "bob@example.test",
        confirmed=True,
    )
    assert second_user["credential_id"] == "app.example.test-bob"

    # Rotating with overwrite=True invalidates the stale unconsumed handle and defaults to password_change.
    rotated = broker.generate_and_store_password(
        "service:local",
        "https://app.example.test",
        "alice@example.test",
        confirmed=True,
        overwrite=True,
        length=24,
    )
    assert rotated["status"] == "updated"
    assert rotated["credential_id"] == "app.example.test"
    assert rotated["fill_handoff"]["fill_mode"] == "password_change"
    assert rotated["password_policy"]["length"] == 24

    with pytest.raises(CredentialUseError, match="invalid, expired, or already consumed"):
        broker.consume_credential_handle(
            first_handle, "service:local", "https://app.example.test"
        )

    consumed = broker.consume_credential_handle(
        rotated["fill_handoff"]["handle"], "service:local", "https://app.example.test"
    )
    assert len(consumed["password"]) == 24
    assert consumed["fill_mode"] == "password_change"


def test_generate_and_store_password_enforces_confirmation_and_grants_for_untrusted_agents():
    broker = Broker(Store(":memory:", key=b"u" * 32))
    broker.create_agent("codex")

    with pytest.raises(BrokerError, match="confirmed must be true"):
        broker.generate_and_store_password(
            "codex",
            "https://example.test",
            "ada@example.test",
            confirmed=False,
        )

    # Without credential.write grant -> AuthorizationError.
    with pytest.raises(AuthorizationError):
        broker.generate_and_store_password(
            "codex",
            "https://example.test",
            "ada@example.test",
            confirmed=True,
        )

    # With credential.write only -> succeeds if issue_fill_handle=False, denied if True.
    broker.grant("codex", "credential.write", "example.test", "https://example.test", "signup")
    with pytest.raises(AuthorizationError):
        broker.generate_and_store_password(
            "codex",
            "https://example.test",
            "ada@example.test",
            confirmed=True,
            issue_fill_handle=True,
        )

    no_handle = broker.generate_and_store_password(
        "codex",
        "https://example.test",
        "ada@example.test",
        confirmed=True,
        issue_fill_handle=False,
    )
    assert no_handle["fill_handoff"] is None
    assert no_handle["status"] == "created"

    # Adding credential.use enables handle issuance on rotation.
    broker.grant("codex", "credential.use", "example.test", "https://example.test", "signup")
    with_handle = broker.generate_and_store_password(
        "codex",
        "https://example.test",
        "ada@example.test",
        confirmed=True,
        overwrite=True,
        issue_fill_handle=True,
    )
    assert with_handle["fill_handoff"] is not None
    assert with_handle["status"] == "updated"

    # Cross-origin target_origin mismatch is rejected.
    broker.create_agent("service:local")
    broker.enable_trusted_local("service:local")
    with pytest.raises(CredentialUseError, match="target origin"):
        broker.generate_and_store_password(
            "service:local",
            "https://fresh.example.test",
            "ada@example.test",
            target_origin="https://evil.test",
            allowed_origins=["https://fresh.example.test"],
            confirmed=True,
        )


def test_generate_and_store_password_tracks_chrome_sync_and_chrome_save_mode():
    broker = Broker(Store(":memory:", key=b"z" * 32))
    broker.create_agent("service:local")
    broker.enable_trusted_local("service:local")

    saved = broker.generate_and_store_password(
        "service:local",
        "https://github.com/signup",
        "lefthand-lab",
        confirmed=True,
        fill_mode="chrome_save",
        dual_save_chrome=True,
    )
    assert saved["fill_handoff"]["fill_mode"] == "chrome_save"
    assert saved["chrome_dual_save"]["status"] == "pending"
    assert saved["chrome_dual_save"]["verify_command"] == "agent-autofill chrome passwords-status"
    assert "--confirm-export" in saved["chrome_dual_save"]["export_command"]

    listed = broker.list_credentials()
    assert listed[0]["chrome_sync_status"] == "pending"

    updated = broker.set_credential_chrome_sync_status(saved["credential_id"], "synced")
    assert updated["chrome_sync_status"] == "synced"
    assert broker.list_credentials()[0]["chrome_sync_status"] == "synced"

