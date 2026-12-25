# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json
import os
import subprocess
import sys

import keyring
import pytest

from agent_autofill import cli, storage
from agent_autofill.status import _keychain_status, _startup_failure_snapshot
from agent_autofill.storage import CredentialStoreError, KeyringProvider


class DeniedBackend:
    def __init__(self, status):
        self.status = status
        self.writes = []

    def get_password(self, *_):
        try:
            raise OSError(self.status, "synthetic-private-backend-content")
        except OSError as error:
            raise ValueError("synthetic-private-wrapper") from error

    def set_password(self, *args):
        self.writes.append(args)


@pytest.mark.parametrize(("status", "code", "hint"), [
    (-25293, "keychain_auth_failed", "does not mean the Keychain is locked"),
    (-25308, "keychain_interaction_unavailable", "interactive logged-in"),
    (-128, "keychain_request_cancelled", "Retry when ready"),
    (-25307, "keychain_not_found", "logged-in user"),
    (-25294, "keychain_not_found", "logged-in user"),
    (-50, "credential_store_unavailable", "host process with Keychain access"),
])
def test_keychain_failure_is_classified_without_leaking_or_replacing_key(monkeypatch, status, code, hint):
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    backend = DeniedBackend(status)
    with pytest.raises(CredentialStoreError) as caught:
        KeyringProvider(backend=backend).load_or_create("synthetic-database")
    assert caught.value.code == code
    assert hint in str(caught.value)
    snapshot = _startup_failure_snapshot(caught.value)
    assert snapshot["keychain"]["code"] == code
    assert hint in snapshot["next_action"]
    assert "synthetic-private" not in json.dumps(snapshot)
    assert backend.writes == []
    assert snapshot["inventory_status"] == "unknown"
    assert all(value is None for value in snapshot["stored"].values())
    assert snapshot["sources"]["configured"] is None
    assert snapshot["agents"]["configured"] is None
    assert snapshot["grants"]["active"] is None


def test_live_status_preserves_authentication_category(monkeypatch):
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    broker = type("Broker", (), {"_keyring_provider": KeyringProvider(backend=DeniedBackend(-25293))})()
    status = _keychain_status(broker)
    assert status["code"] == "keychain_auth_failed"
    assert "synthetic-private" not in json.dumps(status)


def test_unknown_error_text_is_not_interpreted_as_osstatus(monkeypatch):
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    error = CredentialStoreError(ValueError("-25293 synthetic-private-data"))
    assert error.code == "credential_store_unavailable"
    assert "synthetic-private" not in str(error)


@pytest.mark.parametrize("argv", [["doctor"], ["start", "--mode", "vault"]])
def test_cli_does_not_report_empty_inventory_or_generic_fix(monkeypatch, capsys, argv):
    monkeypatch.setattr(storage.sys, "platform", "darwin")

    def unavailable(_path):
        raise CredentialStoreError(OSError(-25293, "synthetic-private-data"))

    monkeypatch.setattr(cli, "_broker", unavailable)
    assert cli.main(argv) == 0
    output = capsys.readouterr().out
    assert "Inventory: unknown" in output
    assert "0 profile fields" not in output
    assert "None profile fields" not in output
    assert "Fix: Unlock" not in output
    assert "synthetic-private" not in output


@pytest.mark.parametrize(("status", "code"), [
    (-25307, "keychain_not_found"),
    (-25308, "keychain_interaction_unavailable"),
])
def test_default_keychain_failure_stops_before_password_access(monkeypatch, status, code):
    backend = type("Backend", (), {"__module__": "keyring.backends.macOS"})()
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    monkeypatch.setattr(keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr(keyring, "get_password", lambda *_: pytest.fail("unexpected password read"))
    monkeypatch.setattr(keyring, "set_password", lambda *_: pytest.fail("unexpected password write"))
    monkeypatch.setattr(storage, "_macos_default_keychain_status", lambda: status)
    with pytest.raises(CredentialStoreError) as caught:
        KeyringProvider().load_existing("synthetic-database")
    assert caught.value.code == code
    assert caught.value.os_status == status


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
@pytest.mark.parametrize("command", ["status", "doctor"])
def test_cli_under_empty_home(tmp_path, command):
    home = tmp_path / "home"
    home.mkdir()
    args = ["--db", str(tmp_path / "vault.db"), command, "--json"]
    result = subprocess.run(
        [sys.executable, "-c", f"from agent_autofill.cli import main; raise SystemExit(main({args!r}))"],
        env={**os.environ, "HOME": str(home), "XDG_DATA_HOME": str(tmp_path / "data"), "DISABLE_AUTOUPDATER": "1"},
        check=False,
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 0
    snapshot = json.loads(result.stdout)
    assert snapshot["broker"]["status"] == "unavailable"
    assert snapshot["keychain"]["code"] == "keychain_not_found"
    assert snapshot["keychain"]["os_status"] == -25307


def test_macos_security_cli_helpers_avoid_argv_secrets_and_decode_hex():
    small = '{"database_keys":{"/tmp/db":"abc=="},"secrets":{},"version":1}'
    line = storage._macos_build_security_add_line(
        update=True,
        service="agent-autofill",
        account="vault:v1",
        password=small,
        keychain_path="/Users/Jane Doe/Library/Keychains/login.keychain-db",
    )
    assert line.startswith('add-generic-password -U -s "agent-autofill" -a "vault:v1" -X ')
    assert '"/Users/Jane Doe/Library/Keychains/login.keychain-db"\n' in line
    assert len(line.encode("utf-8")) <= storage._MACOS_SECURITY_INTERACTIVE_MAX_LINE

    large = '{"database_keys":{"/tmp/db":"' + ("A" * 2800) + '"},"secrets":{},"version":1}'
    large_line = storage._macos_build_security_add_line(
        update=False,
        service="agent-autofill",
        account="vault:v1",
        password=large,
        keychain_path="/tmp/login.keychain-db",
    )
    assert large_line.startswith('add-generic-password -s "agent-autofill" -a "vault:v1" -w "')
    assert len(large_line.encode("utf-8")) <= storage._MACOS_SECURITY_INTERACTIVE_MAX_LINE

    with pytest.raises(OSError):
        storage._macos_build_security_add_line(
            update=True,
            service="agent-autofill",
            account="vault:v1",
            password="B" * 4200,
            keychain_path="/tmp/login.keychain-db",
        )
    with pytest.raises(OSError):
        storage._macos_build_security_add_line(
            update=True,
            service="bad\nsvc",
            account="vault:v1",
            password=small,
            keychain_path="/tmp/login.keychain-db",
        )

    assert storage._macos_decode_security_output(f"{small}\n".encode()) == small
    utf8_json = '{"database_keys":{"/tmp/café":"abc=="},"secrets":{},"version":1}'
    assert storage._macos_decode_security_output(f"{utf8_json.encode().hex()}\n".encode()) == utf8_json
    assert storage._macos_decode_security_output(b"deadbeef\n") == "deadbeef"

    assert storage._macos_trusted_app_matches_security(b"/usr/bin/security\x00tail")
    assert not storage._macos_trusted_app_matches_security(b"/usr/local/bin/other\x00")
    apple_plist = "<plist><dict><key>Partitions</key><array><string>apple-tool:</string></array></dict></plist>"
    cdhash_plist = "<plist><dict><key>Partitions</key><array><string>cdhash:0ff7f891b74e4f9e87da98d2bf8ce907f994892c</string></array></dict></plist>"
    assert storage._macos_partition_plist_allows_apple_tool(apple_plist.encode().hex())
    assert storage._macos_partition_plist_allows_apple_tool(apple_plist)
    assert not storage._macos_partition_plist_allows_apple_tool(cdhash_plist.encode().hex())

    # Large payload (15KB) splits cleanly under 4094 bytes and checks SHA-256 on reassembly.
    huge = '{"database_keys":{"/tmp/café":"' + ("X" * 15000) + '"},"secrets":{},"version":1}'
    manifest, chunks = storage._macos_split_payload_into_chunks(huge, "0123456789ab")
    assert manifest["chunks"] >= 5
    for idx, chunk in enumerate(chunks):
        acct = storage._macos_chunk_account("vault:v1", manifest["gen"], idx)
        chunk_line = storage._macos_build_security_add_line(
            update=True,
            service="agent-autofill",
            account=acct,
            password=chunk,
            keychain_path="/Users/Jane Doe/Library/Keychains/login.keychain-db",
        )
        assert len(chunk_line.encode("utf-8")) <= storage._MACOS_SECURITY_INTERACTIVE_MAX_LINE
    parsed = storage._macos_parse_chunk_manifest(json.dumps(manifest, separators=(",", ":"), sort_keys=True))
    assert parsed == manifest
    assert storage._macos_reassemble_chunks(parsed, chunks) == huge
    with pytest.raises(CredentialStoreError):
        storage._macos_reassemble_chunks(parsed, ["AAAA", *chunks[1:]])


def test_macos_security_backend_migrates_legacy_item_and_blocks_locked_non_interactive(monkeypatch, tmp_path):
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    calls: list[tuple[str, object]] = []

    class FakeLegacy:
        def __init__(self):
            self.value = '{"database_keys":{"/tmp/db":"' + ("A" * 44) + '"},"secrets":{},"version":1}'

        def get_password(self, svc, acct):
            calls.append(("legacy_get", (svc, acct)))
            return self.value

        def set_password(self, svc, acct, pw):
            calls.append(("legacy_set", (svc, acct, len(pw))))

    backend = storage._MacOsSecurityKeychain(FakeLegacy())

    # Locked keychain in non-interactive mode must fail fast with -25308 without calling /usr/bin/security.
    monkeypatch.setattr(storage, "_macos_default_keychain_info", lambda: (0, "/tmp/login.keychain-db", 0))
    monkeypatch.setattr(storage, "_macos_get_keychain_user_interaction", lambda: (0, False))
    with pytest.raises(CredentialStoreError) as locked_err:
        backend.get_password("agent-autofill", "vault:v1")
    assert locked_err.value.os_status == -25308
    assert calls == []

    # Unlocked legacy item readable by legacy interpreter is transparently migrated to /usr/bin/security.
    monkeypatch.setattr(
        storage,
        "_macos_default_keychain_info",
        lambda: (0, "/tmp/login.keychain-db", storage._MACOS_K_SEC_UNLOCK_STATE_STATUS | storage._MACOS_K_SEC_WRITE_PERM_STATUS),
    )
    monkeypatch.setattr(storage, "_macos_inspect_item_access", lambda _s, _a: (0, True, False))
    monkeypatch.setattr(storage, "_macos_set_keychain_user_interaction", lambda _a: 0)
    monkeypatch.setattr(
        backend,
        "_security_write",
        lambda svc, acct, pw, kc, *, replace_legacy: calls.append(("security_write", (svc, acct, kc, replace_legacy, len(pw)))),
    )
    got = backend.get_password("agent-autofill", "vault:v1")
    assert got is not None and got.startswith("{")
    assert any(kind == "legacy_get" for kind, _ in calls)
    assert any(kind == "security_write" and payload[3] is True for kind, payload in calls)


def test_keyring_provider_caches_database_key_in_memory():
    class CountingBackend:
        def __init__(self):
            self.data: dict[tuple[str, str], str] = {}
            self.reads = 0

        def get_password(self, svc, acct):
            self.reads += 1
            return self.data.get((svc, acct))

        def set_password(self, svc, acct, value):
            self.data[(svc, acct)] = value

    backend = CountingBackend()
    provider = KeyringProvider(backend=backend)
    key = provider.load_or_create("/tmp/cached.db")
    assert backend.reads == 1
    assert provider.load("/tmp/cached.db") == key
    assert provider.load_or_create("/tmp/cached.db") == key
    assert backend.reads == 1


def test_macos_keychain_non_interactive_is_reentrant(monkeypatch):
    monkeypatch.setattr(storage.sys, "platform", "darwin")
    state = {"allowed": True}
    monkeypatch.setattr(storage, "_macos_get_keychain_user_interaction", lambda: (0, state["allowed"]))

    def set_allowed(val: bool) -> int:
        state["allowed"] = val
        return 0

    monkeypatch.setattr(storage, "_macos_set_keychain_user_interaction", set_allowed)
    with storage.macos_keychain_non_interactive():
        assert state["allowed"] is False
        with storage.macos_keychain_non_interactive():
            assert state["allowed"] is False
        assert state["allowed"] is False
    assert state["allowed"] is True
