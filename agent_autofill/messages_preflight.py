# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Check a pre-existing pairing and timestamp evidence without reading message bodies."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .local import _token_secret_name, database_key_name, normalize_service_name
from .messages_adapter import (
    _APPLE_EPOCH,
    _APPLE_NANO_THRESHOLD,
    MacMessagesAdapter,
    MessagesUnavailable,
)
from .service import Broker
from .service_scope import BrokerError, _normal_text, _normalize_origin
from .storage import (
    _MACOS_SECURITY_BIN,
    CredentialStoreError,
    KeyringProvider,
    Store,
    _macos_default_keychain_status,
    _MacOsSecurityKeychain,
    macos_keychain_non_interactive,
)


def _existing_pair(
    path: Path, service: str, *, key_provider: Any | None = None
) -> tuple[bytes | None, bytes | None]:
    # Read-only lookup without pairing a missing service or migrating legacy Keychain items.
    if key_provider is not None:
        return (
            key_provider.load(database_key_name(path)),
            key_provider.get_secret(_token_secret_name(path, service)),
        )
    import keyring

    with macos_keychain_non_interactive():
        backend: Any = keyring.get_keyring()
        if sys.platform == "darwin" and type(backend).__module__.startswith("keyring.backends.macOS"):
            status = _macos_default_keychain_status()
            if status != 0:
                raise CredentialStoreError(OSError(status, "macOS default Keychain unavailable"))
            if os.path.exists(_MACOS_SECURITY_BIN):
                backend = _MacOsSecurityKeychain(keyring, allow_migrate=False)
        provider = KeyringProvider(backend=backend)
        return (
            provider.load(database_key_name(path)),
            provider.get_secret(_token_secret_name(path, service)),
        )


def _timing(adapter: MacMessagesAdapter, sender: str, scope: str) -> str:
    if adapter.backend != "db":
        return "otp_timestamp_unavailable"
    try:
        with closing(adapter._open_readonly()) as db:
            cols, message_cols, _ = adapter._select_clause(db)
            joins = """from message m join handle h on h.ROWID=m.handle_id
                       join chat_message_join cmj on cmj.message_id=m.ROWID
                       join chat c on c.ROWID=cmj.chat_id"""
            # Compile the retrieval projection without fetching any contents.
            db.execute(f"select {cols} {joins} limit 0")
            incoming = "coalesce(m.is_from_me,0)=0 and " if "is_from_me" in message_cols else ""
            reactions = (
                "and coalesce(m.associated_message_type,0)=0"
                if "associated_message_type" in message_cols
                else ""
            )
            row = db.execute(
                f"""select m.date {joins} where {incoming}h.id=? and c.guid=?
                    {reactions} order by m.ROWID desc limit 1""",
                (sender, scope),
            ).fetchone()
    except (MessagesUnavailable, sqlite3.Error):
        return "source_unavailable"
    if row is None:
        return "scope_unverified"
    raw = row[0]
    if type(raw) is not int or raw < _APPLE_NANO_THRESHOLD or raw % 1_000_000_000 == 0:
        return "precision_unverified"
    stamp = adapter._date(raw)
    if not stamp:
        return "precision_unverified"
    observed = datetime.fromisoformat(stamp)
    if not (_APPLE_EPOCH < observed <= datetime.now(UTC)):
        return "precision_unverified"
    return "scoped_timestamp_observed"


def preflight(
    path: Path, service: str, request: str, *, key_provider: Any | None = None
) -> str:
    fields = {"source_id", "target_origin", "purpose", "sender", "conversation_scope"}
    try:
        service = normalize_service_name(service)
        scope = json.loads(request)
        if not isinstance(scope, dict) or scope.keys() != fields:
            return "invalid_scope"
        if any(
            not isinstance(v, str) or _normal_text(v, k) != v or "*" in v
            for k, v in scope.items()
        ):
            return "invalid_scope"
        target = _normalize_origin(scope["target_origin"])
        if target != scope["target_origin"] or not target.startswith("https://"):
            return "invalid_scope"
    except (BrokerError, ValueError):
        return "invalid_scope"

    try:
        key, token = _existing_pair(path, service, key_provider=key_provider)
    except (CredentialStoreError, RuntimeError, OSError, ValueError):
        return "pairing_unavailable"
    if not key or not token:
        return "pairing_unavailable"

    agent = f"service:{service}"
    source = scope["source_id"]
    try:
        store = Store.open_readonly(path, key)
        with closing(store.db):
            store.db.execute("begin")
            broker = Broker(store, emit_star_hint=False)
            if not broker.authenticate_agent(agent, token.decode()) or not broker._is_trusted_local(agent):
                return "pairing_unavailable"
            broker._authorized(agent, "messages.otp", source, target, scope["purpose"])
            config = store.get("connection", source)
            if not config or config.get("kind") != "messages" or config.get("source_id", source) != source:
                return "source_unavailable"
            if config.get("backend") != "db":
                return "otp_timestamp_unavailable"
            adapter = MacMessagesAdapter(config.get("database"), backend="db")
    except (BrokerError, OSError, sqlite3.Error, ValueError, TypeError):
        return "binding_unavailable"
    return _timing(adapter, scope["sender"], scope["conversation_scope"])
