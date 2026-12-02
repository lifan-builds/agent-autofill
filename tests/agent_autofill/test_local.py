# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
from pathlib import Path
from types import SimpleNamespace

from agent_autofill.local import connect_service, default_database_path
from agent_autofill.server import _call
from agent_autofill.storage import KeyringProvider


class MemoryBackend:
    def __init__(self):
        self.values = {}

    def get_password(self, service, account):
        return self.values.get((service, account))

    def set_password(self, service, account, value):
        self.values[(service, account)] = value

    def delete_password(self, service, account):
        self.values.pop((service, account), None)


def test_default_database_prefers_existing_home_database(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    expected = tmp_path / ".agent-autofill.sqlite3"
    expected.write_bytes(b"fixture")
    assert default_database_path() == expected


def test_service_pairing_is_idempotent_and_keeps_token_in_keychain(tmp_path):
    backend = MemoryBackend()
    keyring = KeyringProvider(backend=backend)
    db_path = tmp_path / "broker.sqlite3"

    first = connect_service("cpa-phoenix", db_path, keyring)
    first_token = first.token
    first.close()

    second = connect_service("cpa-phoenix", db_path, keyring)
    try:
        assert second.agent_id == "service:cpa-phoenix"
        assert second.token == first_token
        assert second.broker.list_agents() == [
            {
                "agent_id": "service:cpa-phoenix",
                "created_at": second.broker.list_agents()[0]["created_at"],
                "revoked": False,
                "access_mode": "trusted-local-read",
            }
        ]
        assert first_token not in second.broker.store.db.execute(
            "select value from kv where namespace='agent'"
        ).fetchone()[0]
        assert any("vault:v1" in key[1] for key in backend.values)
    finally:
        second.close()


def test_service_pairing_grants_read_access_without_expiring_grants(tmp_path):
    backend = MemoryBackend()
    keyring = KeyringProvider(backend=backend)
    connection = connect_service("calendar", tmp_path / "broker.sqlite3", keyring)
    try:
        connection.broker.put_profile(
            "name",
            "identity",
            "Name",
            "Ada",
            allowed_origins=["https://only.example"],
            allowed_purposes=["only-this-form"],
        )
        connection.broker.put_credential(
            "example-login",
            "Example",
            "https://only.example/login",
            "ada@example.test",
            "secret-password",
            allowed_origins=["https://only.example"],
            allowed_purposes=["only-this-form"],
        )
        connection.broker.put_financial_record(
            "example-record",
            "custom_financial",
            "Example record",
            {"private_value": "secret-value"},
            allowed_origins=["https://only.example"],
            allowed_purposes=["only-this-form"],
        )
        result = _call(
            connection.broker,
            "request_profile_fields",
            {
                "field_ids": ["name"],
            },
            SimpleNamespace(
                agent_id=connection.agent_id,
                token=connection.token,
            ),
        )
        assert result["name"]["value"] == "Ada"
        credential = _call(
            connection.broker,
            "request_credential_fields",
            {
                "credential_id": "example-login",
                "field_ids": ["password"],
            },
            SimpleNamespace(
                agent_id=connection.agent_id,
                token=connection.token,
            ),
        )
        assert credential["password"] == "secret-password"
        financial = _call(
            connection.broker,
            "request_financial_fields",
            {
                "record_id": "example-record",
                "field_ids": ["private_value"],
            },
            SimpleNamespace(
                agent_id=connection.agent_id,
                token=connection.token,
            ),
        )
        assert financial["private_value"] == "secret-value"
        assert connection.broker.list_grants() == []
    finally:
        connection.close()


def test_connect_service_handles_pairing_errors_and_closes_database(tmp_path, monkeypatch):
    import pytest

    from agent_autofill.local import _token_secret_name

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    db_path = tmp_path / "broker.sqlite3"
    backend = MemoryBackend()
    keyring = KeyringProvider(backend=backend)

    # First-run set_secret failure must roll back SQLite identity and allow a clean retry.
    class FailingOnceKeyring(KeyringProvider):
        def __init__(self, inner_backend):
            super().__init__(backend=inner_backend)
            self.fail_once = True

        def set_secret(self, name, value):
            if self.fail_once:
                self.fail_once = False
                raise RuntimeError("keychain temporarily locked")
            return super().set_secret(name, value)

    flaky = FailingOnceKeyring(backend)
    with pytest.raises(RuntimeError, match="temporarily locked"):
        connect_service("antigravity", db_path, flaky)

    # Retry succeeds because the partial SQLite identity was cleaned up.
    conn = connect_service("antigravity", db_path, flaky)
    secret_name = _token_secret_name(conn.database_path, "antigravity")
    conn.close()

    # Corrupted non-UTF-8 secret in Keychain raises a clean pairing error and closes DB.
    keyring.set_secret(secret_name, b"\xff\xfe\xfd")
    with pytest.raises(RuntimeError, match="pairing is invalid"):
        connect_service("antigravity", db_path, keyring)

    # Mismatched UTF-8 token raises "pairing is invalid" (not "missing").
    keyring.set_secret(secret_name, b"wrong-token")
    with pytest.raises(RuntimeError, match="pairing is invalid"):
        connect_service("antigravity", db_path, keyring)

    # Missing secret when SQLite identity exists raises "missing from the OS credential store".
    keyring.delete_secret(secret_name)
    with pytest.raises(RuntimeError, match="missing from the OS credential store"):
        connect_service("antigravity", db_path, keyring)

    # DB handle was properly closed on every error path (file can be removed even on Windows).
    db_path.unlink()
    assert not db_path.exists()


def test_connect_service_concurrent_first_run_pairs_consistently(tmp_path, monkeypatch):
    import threading

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    db_path = tmp_path / "concurrent.sqlite3"
    backend = MemoryBackend()
    backend_lock = threading.Lock()

    class ThreadSafeBackend:
        def get_password(self, service, account):
            with backend_lock:
                return backend.get_password(service, account)

        def set_password(self, service, account, value):
            with backend_lock:
                backend.set_password(service, account, value)

        def delete_password(self, service, account):
            with backend_lock:
                backend.delete_password(service, account)

    shared = ThreadSafeBackend()
    results = []
    errors = []
    barrier = threading.Barrier(2)

    def worker():
        try:
            barrier.wait(timeout=5)
            conn = connect_service("antigravity", db_path, KeyringProvider(backend=shared))
            try:
                assert conn.broker.authenticate_agent(conn.agent_id, conn.token)
                results.append(conn.token)
            finally:
                conn.close()
        except Exception as exc:  # noqa: BLE001 - propagate worker failure to assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)

    assert not errors
    assert len(results) == 2
    assert results[0] == results[1]
