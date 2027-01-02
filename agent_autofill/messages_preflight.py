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
from .models import Grant
from .service import Broker
from .service_otp import _messages_otp_matches_target
from .service_scope import (
    AuthorizationError,
    BrokerError,
    _normal_text,
    _normalize_origin,
    _origin_matches,
)
from .storage import (
    _MACOS_SECURITY_BIN,
    CredentialStoreError,
    KeyringProvider,
    Store,
    _macos_default_keychain_status,
    _MacOsSecurityKeychain,
    macos_keychain_non_interactive,
    sqlite_immutable_snapshot_stale,
)

_AUTH_PURPOSES = frozenset(
    {
        "login",
        "signin",
        "sign-in",
        "sign_in",
        "signup",
        "sign-up",
        "sign_up",
        "verify",
        "verification",
        "mfa",
        "2fa",
        "otp",
        "auth",
        "authentication",
        "recovery",
    }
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


def _verify_target_binding(
    broker: Broker,
    agent: str,
    source: str,
    conversation_scope: str,
    sender: str,
    target: str,
    purpose: str,
) -> str | None:
    """Require explicit target-origin and purpose binding beyond broad trusted-local read access."""
    for row in broker.store.db.execute(
        "select value from kv where namespace='grant'"
    ).fetchall():
        grant_data = broker.store._open(row["value"])
        if (
            grant_data["agent_id"] == agent
            and grant_data["operation"] == "messages.otp"
            and grant_data["resource_scope"] in ("*", source, conversation_scope)
            and grant_data["target_origin"] is not None
            and _origin_matches(grant_data["target_origin"], target)
            and grant_data["purpose"] == purpose
            and Grant(**grant_data).active()
        ):
            return None

    matches = broker.match_credentials(target, limit=100)
    if matches:
        for item in matches:
            cred = broker.store.get("credential", item["credential_id"]) or {}
            purposes = list(cred.get("allowed_purposes") or [])
            if purposes:
                if purpose in purposes:
                    return None
            elif purpose.casefold() in _AUTH_PURPOSES:
                return None
        return "purpose_unverified"

    brands = broker._learned(target, "brands")
    if not _messages_otp_matches_target(sender, "", target, brands):
        return "origin_unverified"
    if purpose.casefold() not in _AUTH_PURPOSES:
        return "purpose_unverified"
    return None


def _timing(
    adapter: MacMessagesAdapter, sender: str, scope: str, max_age_seconds: int
) -> str:
    if adapter.backend != "db":
        return "otp_timestamp_unavailable"
    row = None
    timing_error: str | None = None
    for attempt in range(3):
        row = None
        timing_error = None
        resolved: Path | None = None
        before: tuple[int, int, int] | None = None
        try:
            db, resolved, before = adapter._open_readonly_checked(
                allow_immutable=(attempt < 2)
            )
            with closing(db):
                cols, message_cols, _ = adapter._select_clause(db)
                joins = """from message m join handle h on h.ROWID=m.handle_id
                           join chat_message_join cmj on cmj.message_id=m.ROWID
                           join chat c on c.ROWID=cmj.chat_id"""
                # Compile the retrieval projection without fetching any contents.
                db.execute(f"select {cols} {joins} limit 0")
                body_checks: list[str] = []
                if "text" in message_cols:
                    body_checks.append("(m.text is not null and length(trim(m.text)) > 0)")
                if "attributedBody" in message_cols:
                    body_checks.append(
                        "(m.attributedBody is not null and length(m.attributedBody) > 0)"
                    )
                if not body_checks:
                    timing_error = "source_unavailable"
                else:
                    body_present = f"and ({' or '.join(body_checks)})"
                    incoming = (
                        "coalesce(m.is_from_me,0)=0 and "
                        if "is_from_me" in message_cols
                        else ""
                    )
                    reactions = (
                        "and coalesce(m.associated_message_type,0)=0"
                        if "associated_message_type" in message_cols
                        else ""
                    )
                    row = db.execute(
                        f"""select m.date {joins} where {incoming}h.id=? and c.guid=?
                            {reactions} {body_present} order by m.ROWID desc limit 1""",
                        (sender, scope),
                    ).fetchone()
        except (MessagesUnavailable, sqlite3.Error):
            timing_error = "source_unavailable"
        if (
            before is None
            or resolved is None
            or not sqlite_immutable_snapshot_stale(resolved, before)
        ):
            break
    if timing_error is not None:
        return timing_error
    if row is None:
        return "scope_unverified"
    raw = row[0]
    if type(raw) is not int or raw < _APPLE_NANO_THRESHOLD or raw % 1_000_000_000 == 0:
        return "precision_unverified"
    stamp = adapter._date(raw)
    if not stamp:
        return "precision_unverified"
    observed = datetime.fromisoformat(stamp)
    now = datetime.now(UTC)
    if not (_APPLE_EPOCH < observed <= now):
        return "precision_unverified"
    if (now - observed).total_seconds() > max_age_seconds:
        return "timestamp_stale"
    return "scoped_timestamp_observed"


def preflight(
    path: Path, service: str, request: str, *, key_provider: Any | None = None
) -> str:
    required_fields = {"source_id", "target_origin", "purpose", "sender", "conversation_scope"}
    optional_fields = {"max_age_seconds"}
    try:
        service = normalize_service_name(service)
        scope = json.loads(request)
        if (
            not isinstance(scope, dict)
            or not required_fields.issubset(scope.keys())
            or not (scope.keys() <= (required_fields | optional_fields))
        ):
            return "invalid_scope"
        if any(
            not isinstance(scope[k], str) or _normal_text(scope[k], k) != scope[k] or "*" in scope[k]
            for k in required_fields
        ):
            return "invalid_scope"
        max_age_seconds = 3600
        if "max_age_seconds" in scope:
            raw_age = scope["max_age_seconds"]
            if type(raw_age) is not int or not (1 <= raw_age <= 3600):
                return "invalid_scope"
            max_age_seconds = raw_age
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
    conversation_scope = scope["conversation_scope"]
    sender = scope["sender"]
    purpose = scope["purpose"]
    adapter: MacMessagesAdapter | None = None
    failure: str | None = None
    for attempt in range(3):
        adapter = None
        failure = None
        resolved_path: Path | None = None
        before: tuple[int, int, int] | None = None
        try:
            store = Store.open_readonly(path, key, allow_immutable=(attempt < 2))
            resolved_path = store._path
            before = store._ro_immutable_before
            with closing(store.db):
                store.db.execute("begin")
                broker = Broker(store, emit_star_hint=False)
                if not broker.authenticate_agent(agent, token.decode()):
                    failure = "pairing_unavailable"
                else:
                    try:
                        broker._authorized(agent, "messages.otp", source, target, purpose)
                    except AuthorizationError:
                        broker._authorized(
                            agent, "messages.otp", conversation_scope, target, purpose
                        )
                    binding_err = _verify_target_binding(
                        broker, agent, source, conversation_scope, sender, target, purpose
                    )
                    if binding_err is not None:
                        failure = binding_err
                    else:
                        config = store.get("connection", source)
                        if (
                            not config
                            or config.get("kind") != "messages"
                            or config.get("source_id", source) != source
                        ):
                            failure = "source_unavailable"
                        elif config.get("backend") != "db":
                            failure = "otp_timestamp_unavailable"
                        else:
                            adapter = MacMessagesAdapter(config.get("database"), backend="db")
        except (BrokerError, OSError, sqlite3.Error, ValueError, TypeError):
            failure = "binding_unavailable"
        if (
            before is None
            or resolved_path is None
            or not sqlite_immutable_snapshot_stale(resolved_path, before)
        ):
            break
    if failure is not None:
        return failure
    if adapter is None:
        return "source_unavailable"
    return _timing(adapter, sender, conversation_scope, max_age_seconds)
