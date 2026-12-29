# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Credential storage, password generation, and one-time handle delivery mixin for Broker."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from .handles import Handles, validate_delivery
from .models import Grant, now_iso
from .service_scope import (
    _MAX_RECORD_ID_LENGTH,
    _MAX_SCOPE_ITEMS,
    AuthorizationError,
    BrokerError,
    CredentialUseError,
    _contains_raw_financial_number,
    _credential_scope_allowed,
    _entry_record_id,
    _forbidden_transient_name,
    _message_received_at,
    _metadata_page,
    _normal_identifier,
    _normal_text,
    _normalize_origin,
    _origin_hostname,
    _origin_matches,
    _record_scope_allowed,
    _registrable_domain,
    _registrable_domains_match,
    _safe_provenance,
    _scope_origins,
    _scope_purposes,
    _sso_subdomain_rank,
)
from .star_hint import note_verified_success
from .storage import Store
from .totp import generate_totp, parse_totp

_PASSWORD_UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

_PASSWORD_LOWERCASE = "abcdefghijklmnopqrstuvwxyz"

_PASSWORD_DIGITS = "0123456789"

_PASSWORD_DEFAULT_SYMBOLS = "!@#$%^&*-_+=?"

_PASSWORD_AMBIGUOUS_CHARS = set("O0Il1|")

_PASSWORD_MIN_LENGTH = 8

_PASSWORD_MAX_LENGTH = 128

_PASSWORD_DEFAULT_LENGTH = 20

_CREDENTIAL_FILL_MODES = {"signup", "password_change", "login", "chrome_save"}
_CHROME_SYNC_STATUSES = {"pending", "synced", "skipped"}

_SYSTEM_RANDOM = secrets.SystemRandom()

_CREDENTIAL_FIELDS = ("name", "origin", "username", "password", "note")
_LOGIN_METADATA = (
    "linked_origins", "auth_method", "sso_account_hint", "proxy_profiles",
    "post_login_notes", "date_last_used",
)
_AUTH_METHODS = {"password", "google_sso", "apple_sso", "passkey", "magic_link"}
_LOGIN_STATES = {
    "authenticated", "logged_out", "login_username", "login_password", "login_sso_only",
    "google_sso", "apple_sso", "otp_challenge", "proxy_select",
}


def _login_metadata(entry: dict[str, Any]) -> dict[str, Any]:
    metadata: dict[str, Any] = {}
    for key in _LOGIN_METADATA:
        value = entry.get(key)
        if value is None:
            continue
        if key == "linked_origins":
            links = _scope_origins(value, key)
            if (value and not links) or any("://" not in link or "*" in link for link in links):
                raise BrokerError("linked_origins must be explicit HTTP or HTTPS origins")
            metadata[key] = links
        elif key == "proxy_profiles":
            if not isinstance(value, list) or len(value) > _MAX_SCOPE_ITEMS:
                raise BrokerError("invalid proxy_profiles")
            metadata[key] = list(dict.fromkeys(_normal_identifier(v, "proxy profile") for v in value))
        else:
            text = _normal_text(value, key)
            if key == "auth_method" and text not in _AUTH_METHODS:
                raise BrokerError("invalid auth_method")
            if key == "date_last_used" and _message_received_at(text) is None:
                raise BrokerError("invalid date_last_used")
            if key in {"post_login_notes", "sso_account_hint"} and (
                _contains_raw_financial_number(text) or "otpauth://" in text.lower()
            ):
                raise BrokerError("login hints must not contain secrets")
            metadata[key] = text
    return metadata


def _login_rank(meta: dict[str, Any]) -> tuple[float, str]:
    instant = _message_received_at(meta.get("date_last_used") or meta["updated_at"])
    return -(instant.timestamp() if instant else 0.0), meta["credential_id"]


def _login_step(meta: dict[str, Any], state: str, proxy: str | None) -> str | None:
    method = meta.get("auth_method", "password")
    if state == "proxy_select":
        if proxy and proxy not in meta.get("proxy_profiles", []):
            return None
        return "select_proxy" if meta.get("proxy_profiles") else None
    if state == "otp_challenge":
        return "request_otp"
    if state in {"google_sso", "apple_sso", "login_sso_only"}:
        return method if method in {"google_sso", "apple_sso"} and state in {method, "login_sso_only"} else None
    if method != "password":
        return method
    return {"login_username": "fill_username", "login_password": "fill_password"}.get(state, "login")


def generate_strong_password(
    *,
    length: int = _PASSWORD_DEFAULT_LENGTH,
    include_uppercase: bool = True,
    include_lowercase: bool = True,
    include_digits: bool = True,
    include_symbols: bool = True,
    symbols: str | None = None,
    exclude_ambiguous: bool = False,
) -> tuple[str, list[str]]:
    """Generate a Chrome-compatible cryptographically strong password locally."""

    if isinstance(length, bool) or not isinstance(length, int):
        raise BrokerError("password length must be an integer")
    if length < _PASSWORD_MIN_LENGTH or length > _PASSWORD_MAX_LENGTH:
        raise BrokerError(
            f"password length must be between {_PASSWORD_MIN_LENGTH} and {_PASSWORD_MAX_LENGTH}"
        )
    for flag_name, flag_val in (
        ("include_uppercase", include_uppercase),
        ("include_lowercase", include_lowercase),
        ("include_digits", include_digits),
        ("include_symbols", include_symbols),
        ("exclude_ambiguous", exclude_ambiguous),
    ):
        if not isinstance(flag_val, bool):
            raise BrokerError(f"{flag_name} must be a boolean")

    symbol_pool = _PASSWORD_DEFAULT_SYMBOLS
    if symbols is not None:
        if not isinstance(symbols, str) or not symbols or len(symbols) > 64:
            raise BrokerError("symbols must be a non-empty string of at most 64 characters")
        if any(ord(ch) < 33 or ord(ch) > 126 for ch in symbols):
            raise BrokerError("symbols must contain only printable ASCII non-whitespace characters")
        symbol_pool = "".join(dict.fromkeys(symbols))

    pools: list[tuple[str, str]] = []
    if include_uppercase:
        pools.append(("uppercase", _PASSWORD_UPPERCASE))
    if include_lowercase:
        pools.append(("lowercase", _PASSWORD_LOWERCASE))
    if include_digits:
        pools.append(("digits", _PASSWORD_DIGITS))
    if include_symbols:
        pools.append(("symbols", symbol_pool))

    if exclude_ambiguous:
        pools = [
            (name, "".join(ch for ch in chars if ch not in _PASSWORD_AMBIGUOUS_CHARS))
            for name, chars in pools
        ]
    if not pools:
        raise BrokerError("at least one password character class must be enabled")
    for name, chars in pools:
        if not chars:
            raise BrokerError(f"password character class '{name}' has no available characters")
    if length < len(pools):
        raise BrokerError("password length is too short for the selected character classes")

    chars_out = [secrets.choice(chars) for _, chars in pools]
    combined = "".join(dict.fromkeys("".join(chars for _, chars in pools)))
    chars_out.extend(secrets.choice(combined) for _ in range(length - len(chars_out)))
    _SYSTEM_RANDOM.shuffle(chars_out)
    return "".join(chars_out), [name for name, _ in pools]


class _CredentialMixin:
    if TYPE_CHECKING:
        handles: Handles
        store: Store
        _emit_star_hint: bool

        def _authorized(
            self, agent_id, operation, resource, origin=None, purpose=None
        ) -> Grant: ...
        def _is_trusted_local(self, agent_id: str) -> bool: ...
        def _read_context(
            self,
            agent_id: str,
            target_origin: str | None,
            purpose: str | None,
        ) -> tuple[str, str]: ...
        @staticmethod
        def _read_provenance(
            item: dict[str, Any],
            default_source: str,
            record_id: str,
            target_origin: str,
            purpose: str,
            identifier_key: str = "record_id",
        ) -> dict[str, Any]: ...
        @staticmethod
        def _requested_fields(
            field_ids: Any,
            label: str,
            allowed: tuple[str, ...] | None = None,
            *,
            identifiers: bool = False,
        ) -> list[str]: ...

    def put_credential(
        self,
        credential_id: str,
        name: str,
        origin: str,
        username: str,
        password: str = "",
        note: str = "",
        allowed_origins: list[str] | None = None,
        allowed_purposes: list[str] | None = None,
        provenance: dict[str, Any] | None = None,
        totp_uri: str | None = None,
        *,
        linked_origins: list[str] | None = None,
        auth_method: str | None = None,
        sso_account_hint: str | None = None,
        proxy_profiles: list[str] | None = None,
        post_login_notes: str | None = None,
        date_last_used: str | None = None,
    ) -> None:
        record = self._prepare_credential_record(
            {
                "record_type": "credential",
                "record_id": credential_id,
                "name": name,
                "origin": origin,
                "username": username,
                "password": password,
                "totp_uri": totp_uri,
                "linked_origins": linked_origins,
                "auth_method": auth_method,
                "sso_account_hint": sso_account_hint,
                "proxy_profiles": proxy_profiles,
                "post_login_notes": post_login_notes,
                "date_last_used": date_last_used,
                "note": note,
                "allowed_origins": allowed_origins,
                "allowed_purposes": allowed_purposes,
                "provenance": provenance,
            }
        )
        existing = self.store.get("credential", record["credential_id"])
        if existing:
            existing = self._credential_defaults(record["credential_id"], existing)
            record["created_at"] = existing.get("created_at", record["created_at"])
        self.store.put("credential", record["credential_id"], record)

    def list_credentials(
        self,
        *,
        query: str | None = None,
        target_origin: str | None = None,
        username_hint: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        """List bounded credential metadata without passwords."""

        if target_origin is not None:
            return self.match_credentials(
                target_origin,
                username_hint=username_hint,
                limit=limit,
                offset=offset,
            )
        normalized_query = (
            _normal_text(query, "query").casefold() if query is not None else None
        )
        hint = (
            _normal_text(username_hint, "username_hint", required=False).casefold()
            if username_hint is not None
            else ""
        )
        result = []
        for row in self.store.db.execute(
            "select key from kv where namespace='credential' order by key"
        ):
            item = self.store.get("credential", row["key"])
            if item:
                item = self._credential_defaults(row["key"], item)
                metadata = self._credential_metadata(item)
                if normalized_query is not None:
                    searchable = " ".join(
                        [
                            *(
                                str(metadata.get(key, ""))
                                for key in ("credential_id", "name", "origin", "username")
                            ),
                            str((metadata.get("provenance") or {}).get("hint", "")),
                        ]
                    ).casefold()
                    if normalized_query not in searchable:
                        continue
                if hint and hint not in str(metadata.get("username") or "").casefold():
                    continue
                result.append(metadata)
        return _metadata_page(iter(result), limit, offset)

    def match_credentials(
        self,
        target_origin: str | None = None,
        username_hint: str | None = None,
        limit: int = 20,
        offset: int = 0,
        *,
        origin: str | None = None,
        webauthn: bool = False,
        auth_state: str | None = None,
        credential_id: str | None = None,
        proxy_profile: str | None = None,
    ) -> list[dict]:
        """Find credential metadata for one site without exposing secrets."""

        if origin is not None and target_origin is not None and origin != target_origin:
            raise BrokerError("conflicting origins")
        target = _normalize_origin(target_origin if target_origin is not None else origin, "target_origin")
        if auth_state is not None and (not isinstance(auth_state, str) or auth_state not in _LOGIN_STATES):
            raise BrokerError("invalid auth_state")
        if auth_state == "authenticated":
            return []
        if credential_id is not None:
            credential_id = _normal_identifier(credential_id, "credential_id")
        if proxy_profile is not None:
            proxy_profile = _normal_identifier(proxy_profile, "proxy_profile")
        target_host = _origin_hostname(target)
        target_reg_domain = _registrable_domain(target_host)
        hint = (
            _normal_text(username_hint, "username_hint", required=False).casefold()
            if username_hint is not None
            else ""
        )
        ranked: dict[tuple[str, str, str, str], tuple[tuple[int, int, str, str], dict[str, Any]]] = {}
        for row in self.store.db.execute(
            "select key from kv where namespace='credential'"
        ):
            if credential_id and row["key"] != credential_id:
                continue
            item = self.store.get("credential", row["key"])
            if not item:
                continue
            item = self._credential_defaults(row["key"], item)
            try:
                normalized_origin = _normalize_origin(item["origin"], "credential origin")
                host = _origin_hostname(normalized_origin)
            except BrokerError:
                continue
            allowed_origins = item.get("allowed_origins") or []
            if host == target_host:
                match_kind, tier = "exact-host", 0
                subtier = 0 if normalized_origin == target else 1
            elif target in (item.get("linked_origins") or []):
                match_kind, tier, subtier = "linked-origin", 1, 0
            elif any(_origin_matches(allowed, target) for allowed in allowed_origins):
                match_kind, tier, subtier = "registrable-domain", 1, 1
            elif (
                target_reg_domain is not None
                and _registrable_domain(host) == target_reg_domain
            ):
                if allowed_origins and not any(
                    _registrable_domain(_origin_hostname(allowed)) == target_reg_domain
                    for allowed in allowed_origins
                ):
                    continue
                match_kind = "registrable-domain"
                tier = 2
                subtier = _sso_subdomain_rank(host, target_reg_domain)
            else:
                continue
            username = item.get("username", "")
            if (hint and hint not in username.casefold()
                    and hint not in item.get("sso_account_hint", "").casefold()):
                continue
            metadata = self._credential_metadata(item)
            metadata["match"] = match_kind
            if auth_state:
                action = _login_step(metadata, auth_state, proxy_profile)
                if action is None:
                    continue
                metadata["next_action"] = action
                if action == "select_proxy" and proxy_profile:
                    metadata["proxy_profile"] = proxy_profile
            if webauthn is True:
                metadata["passkey_handoff"] = {"detected": True, "action": "Use Touch ID or the system passkey prompt"}
            sort_key = (
                tier,
                subtier,
                username.casefold(),
                metadata.get("credential_id", ""),
            )
            identity = (normalized_origin, username, item.get("auth_method", "password"),
                        item.get("sso_account_hint", ""))
            prior = ranked.get(identity)
            if prior is not None:
                previous = prior[1]
                newer = _login_rank(metadata) < _login_rank(previous)
                # Exact copies in the same import have no distinct revision or usage.
                # Compare only for a collision and never put secret material in the index.
                if all(not m.get("date_last_used") and m["created_at"] == m["updated_at"]
                       for m in (metadata, previous)):
                    saved = self.store.get("credential", previous["credential_id"])
                    if saved and all(item.get(k) == saved.get(k) for k in ("password", "totp_uri", *_LOGIN_METADATA)):
                        newer = metadata["credential_id"] < previous["credential_id"]
                if not newer:
                    continue
            ranked[identity] = (sort_key, metadata)
        matches = [metadata for _, metadata in sorted(ranked.values(), key=lambda pair: pair[0])]
        return _metadata_page(iter(matches), limit, offset)

    @staticmethod
    def _credential_metadata(item: dict[str, Any]) -> dict[str, Any]:
        return {
            **{k: item[k] for k in _LOGIN_METADATA if k in item},
            "credential_id": item["credential_id"],
            "name": item["name"],
            "origin": item["origin"],
            "username": item["username"],
            "has_totp": bool(item.get("totp_uri")),
            "field_ids": list(_CREDENTIAL_FIELDS),
            "allowed_origins": list(item["allowed_origins"]),
            "allowed_purposes": list(item["allowed_purposes"]),
            "sensitivity": "credential",
            "chrome_sync_status": item["chrome_sync_status"],
            "provenance": _safe_provenance(
                item.get("provenance"), default_source="legacy-credential"
            ),
            "created_at": item["created_at"],
            "updated_at": item["updated_at"],
        }

    def _prepare_credential_record(self, entry: dict[str, Any]) -> dict[str, Any]:
        credential_id = _entry_record_id(entry, "credential")
        name = _normal_text(entry.get("name"), "credential name")
        if _contains_raw_financial_number(name):
            raise BrokerError("credential name cannot contain a raw financial number")
        stored_origin = _normal_text(entry.get("origin"), "credential origin")
        normalized_origin = _normalize_origin(stored_origin, "credential origin")
        username = _normal_text(
            entry.get("username", ""),
            "credential username",
            required=False,
            strip=False,
        )
        current = self.store.get("credential", credential_id)
        prior = current if current and current.get("origin") == stored_origin and current.get("username") == username else {}
        metadata = _login_metadata({
            k: entry[k] if entry.get(k) is not None else prior.get(k) for k in _LOGIN_METADATA
        })
        password = _normal_text(
            entry.get("password", ""),
            "credential password",
            required=metadata.get("auth_method", "password") == "password",
            strip=False,
        )
        note = _normal_text(
            entry.get("note", ""), "credential note", required=False, strip=False
        )
        sensitivity = _normal_text(
            entry.get("sensitivity", "credential"), "sensitivity"
        ).lower()
        if sensitivity != "credential":
            raise BrokerError("credential sensitivity must be credential")
        origins = (
            _scope_origins(entry.get("allowed_origins"), "allowed_origins")
            if "allowed_origins" in entry and entry["allowed_origins"] is not None
            else [normalized_origin]
        )
        purposes = _scope_purposes(entry.get("allowed_purposes"), "allowed_purposes")
        provenance = _safe_provenance(
            entry.get("provenance"), default_source="local-credential-vault"
        )
        raw_sync = entry.get("chrome_sync_status")
        if isinstance(raw_sync, str) and raw_sync in _CHROME_SYNC_STATUSES:
            chrome_sync_status = raw_sync
        elif provenance.get("source") == "chrome-password-manager":
            chrome_sync_status = "synced"
        else:
            chrome_sync_status = "pending"
        uri = entry.get("totp_uri")
        if uri is not None:
            if not isinstance(uri, str):
                raise BrokerError("invalid TOTP configuration")
            parse_totp(uri)
        else:
            uri = prior.get("totp_uri")
        timestamp = now_iso()
        return {
            **metadata,
            **({"totp_uri": uri} if uri else {}),
            "credential_id": credential_id,
            "name": name,
            "origin": stored_origin,
            "username": username,
            "password": password,
            "note": note,
            "allowed_origins": origins,
            "allowed_purposes": purposes,
            "sensitivity": "credential",
            "chrome_sync_status": chrome_sync_status,
            "provenance": provenance,
            "created_at": timestamp,
            "updated_at": timestamp,
        }

    def _credential_defaults(self, key: str, item: dict[str, Any]) -> dict[str, Any]:
        """Apply read-time defaults to credentials written by older versions."""

        result = dict(item)
        credential_id = result.get("credential_id", key)
        result["credential_id"] = credential_id
        result.setdefault("name", credential_id)
        result.setdefault("origin", "")
        result.setdefault("username", "")
        result.setdefault("password", "")
        result.setdefault("note", "")
        if "allowed_origins" not in result or result["allowed_origins"] is None:
            result["allowed_origins"] = (
                [_normalize_origin(result["origin"], "credential origin")]
                if result.get("origin")
                else []
            )
        else:
            result["allowed_origins"] = _scope_origins(
                result["allowed_origins"], "allowed_origins"
            )
        result.setdefault("allowed_purposes", [])
        result["allowed_purposes"] = _scope_purposes(
            result["allowed_purposes"], "allowed_purposes"
        )
        result.setdefault("sensitivity", "credential")
        result["provenance"] = _safe_provenance(
            result.get("provenance"), default_source="legacy-credential"
        )
        raw_sync = result.get("chrome_sync_status")
        if not isinstance(raw_sync, str) or raw_sync not in _CHROME_SYNC_STATUSES:
            result["chrome_sync_status"] = (
                "synced"
                if result["provenance"].get("source") == "chrome-password-manager"
                else "pending"
            )
        result.setdefault("created_at", result.get("updated_at", now_iso()))
        result.setdefault("updated_at", result["created_at"])
        return result

    def set_credential_chrome_sync_status(
        self, credential_id: str, status: str
    ) -> dict[str, Any]:
        """Update only non-secret Chrome sync status metadata on an existing credential."""

        if status not in _CHROME_SYNC_STATUSES:
            raise BrokerError(
                "chrome_sync_status must be pending, synced, or skipped"
            )
        raw = self.store.get("credential", credential_id)
        if raw is None:
            raise BrokerError(f"credential not found: {credential_id}")
        updated = self._credential_defaults(credential_id, raw)
        updated["chrome_sync_status"] = status
        updated["updated_at"] = now_iso()
        self.store.put("credential", credential_id, updated)
        return self._credential_metadata(updated)

    def add_totp(self, credential_id: str, uri: str) -> None:
        parse_totp(uri)
        if not self.store.update_if(
            "credential", _normal_identifier(credential_id, "credential_id"),
            lambda row: True, lambda row: {**row, "totp_uri": uri, "updated_at": now_iso()},
        ):
            raise CredentialUseError("credential not found")

    def request_totp_code(
        self, agent_id: str, credential_id: str, target_origin: str,
        purpose: str, delivery: str = "direct",
    ) -> dict[str, Any]:
        validate_delivery(delivery, target_origin, purpose)
        target = _normalize_origin(target_origin)
        purpose = _normal_text(purpose, "purpose")
        cid = _normal_identifier(credential_id, "credential_id")
        self._authorized(agent_id, "credential.read", cid, target, purpose)
        raw = self.store.get("credential", cid)
        if not raw or not raw.get("totp_uri"):
            raise CredentialUseError("TOTP is not configured")
        item = self._credential_defaults(cid, raw)
        _credential_scope_allowed(item, target, purpose, trusted_local=self._is_trusted_local(agent_id))
        code = generate_totp(item["totp_uri"])
        self.store.audit(agent_id, "credential.totp", cid, now_iso(), {"target_origin": target})
        result = (
            self.handles.issue(target, {"code": code})
            if delivery == "fmu"
            else {"code": code, "provenance": {"source": "totp"}}
        )
        if self._emit_star_hint:
            note_verified_success("otp")
        return result

    def request_credential(
        self,
        agent_id: str,
        delivery: str,
        credential_id: str,
        field_ids: list[str] | None = None,
        target_origin: str | None = None,
        purpose: str | None = None,
        expires_in: int = 60,
    ) -> dict[str, Any]:
        """Read a credential through one explicitly selected delivery mode.

        Direct delivery is the field-selective read path. Extension delivery
        issues the existing one-time origin-bound handle. Keeping the mode
        switch here prevents callers from silently falling back to the other
        exposure boundary when one path is refused.
        """

        if not isinstance(delivery, str) or delivery not in {"direct", "extension", "fmu"}:
            raise BrokerError("delivery must be exactly direct or extension or fmu")
        normalized_id = _normal_identifier(credential_id, "credential_id")
        if isinstance(expires_in, bool) or not isinstance(expires_in, int):
            raise BrokerError("expires_in must be an integer")
        if expires_in < 1 or expires_in > 300:
            raise BrokerError(
                "credential handle lifetime must be between 1 and 300 seconds"
            )

        if delivery == "fmu":
            validate_delivery(delivery, target_origin, purpose)
            target = _normalize_origin(target_origin)
            values = self.request_credential_fields(
                agent_id, normalized_id, ["username", "password"] if field_ids is None else field_ids,
                target, purpose,
            )
            del values["provenance"]
            return self.handles.issue(target, values)
        if delivery == "direct":
            if not isinstance(field_ids, list) or not field_ids:
                raise BrokerError("field_ids must contain 1 to 5 fields")
            if len(field_ids) > 5:
                raise BrokerError("field_ids must contain 1 to 5 fields")
            requested = self._requested_fields(
                field_ids, "field_ids", tuple(_CREDENTIAL_FIELDS)
            )
            normalized_target = (
                _normalize_origin(target_origin, "target_origin")
                if target_origin is not None
                else None
            )
            normalized_purpose = (
                _normal_text(purpose, "purpose") if purpose is not None else None
            )
            return self.request_credential_fields(
                agent_id,
                normalized_id,
                requested,
                normalized_target,
                normalized_purpose,
            )

        if field_ids is not None:
            raise BrokerError("field_ids are not accepted for extension delivery")
        if target_origin is None or purpose is None:
            raise BrokerError(
                "target_origin and purpose are required for extension delivery"
            )
        normalized_target = _normalize_origin(target_origin, "target_origin")
        normalized_purpose = _normal_text(purpose, "purpose")
        return self.request_credential_use(
            agent_id,
            normalized_id,
            normalized_target,
            normalized_purpose,
            expires_in,
        )

    def request_credential_fields(
        self,
        agent_id: str,
        credential_id: str,
        field_ids: list[str],
        target_origin: str | None = None,
        purpose: str | None = None,
    ) -> dict[str, Any]:
        record_id = _normal_identifier(credential_id, "credential_id")
        target, purpose = self._read_context(agent_id, target_origin, purpose)
        requested = self._requested_fields(
            field_ids, "field_ids", tuple(_CREDENTIAL_FIELDS)
        )
        self._authorized(
            agent_id, "credential.read", record_id, target, purpose
        )
        item = self.store.get("credential", record_id)
        if item is None:
            raise CredentialUseError("credential not found")
        item = self._credential_defaults(record_id, item)
        _credential_scope_allowed(
            item,
            target,
            purpose,
            trusted_local=self._is_trusted_local(agent_id),
        )
        result = {field_id: item[field_id] for field_id in requested}
        result["provenance"] = self._read_provenance(
            item,
            "local-credential-vault",
            record_id,
            target,
            purpose,
            "credential_id",
        )
        self.store.audit(
            agent_id,
            "credential.read",
            record_id,
            now_iso(),
            {
                "field_ids": requested,
                "target_origin": target,
                "purpose": purpose,
            },
        )
        return result

    def _derive_generated_credential_id(self, origin_host: str, username: str) -> str:
        base = re.sub(r"[^a-z0-9._-]+", "-", origin_host.lower()).strip("-.") or "account"
        if re.search(r"\d{8,}", base) or _forbidden_transient_name(base):
            base = f"site-{hashlib.sha256(origin_host.lower().encode()).hexdigest()[:12]}"
        base = base[:_MAX_RECORD_ID_LENGTH]
        existing = self.store.get("credential", base)
        if existing is None or str(existing.get("username", "")).strip().lower() == username.strip().lower():
            return _normal_identifier(base, "credential_id")
        local_part = username.split("@", 1)[0].strip().lower()
        user_slug = re.sub(r"[^a-z0-9_-]+", "-", local_part).strip("-")
        if not user_slug or re.search(r"\d{8,}", user_slug) or _forbidden_transient_name(user_slug):
            user_slug = hashlib.sha256(username.strip().lower().encode()).hexdigest()[:8]
        suffix = f"-{user_slug}"
        candidate = f"{base[: _MAX_RECORD_ID_LENGTH - len(suffix)]}{suffix}"
        return _normal_identifier(candidate, "credential_id")

    def generate_and_store_password(
        self,
        agent_id: str,
        origin: str,
        username: str,
        *,
        confirmed: Any = False,
        name: str | None = None,
        record_id: str | None = None,
        credential_id: str | None = None,
        target_origin: str | None = None,
        purpose: str = "signup",
        allowed_origins: list[str] | None = None,
        allowed_purposes: list[str] | None = None,
        note: str = "",
        overwrite: bool = False,
        length: int = _PASSWORD_DEFAULT_LENGTH,
        include_uppercase: bool = True,
        include_lowercase: bool = True,
        include_digits: bool = True,
        include_symbols: bool = True,
        symbols: str | None = None,
        exclude_ambiguous: bool = False,
        issue_fill_handle: bool = True,
        expires_in: int = 120,
        fill_mode: str | None = None,
        dual_save_chrome: bool = True,
        provenance: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generate a strong password locally, persist it to the encrypted vault, and never return plaintext."""

        return self._generate_and_store_password_impl(
            agent_id,
            origin,
            username,
            confirmed=confirmed,
            name=name,
            record_id=record_id,
            credential_id=credential_id,
            target_origin=target_origin,
            purpose=purpose,
            allowed_origins=allowed_origins,
            allowed_purposes=allowed_purposes,
            note=note,
            overwrite=overwrite,
            length=length,
            include_uppercase=include_uppercase,
            include_lowercase=include_lowercase,
            include_digits=include_digits,
            include_symbols=include_symbols,
            symbols=symbols,
            exclude_ambiguous=exclude_ambiguous,
            issue_fill_handle=issue_fill_handle,
            expires_in=expires_in,
            fill_mode=fill_mode,
            dual_save_chrome=dual_save_chrome,
            provenance=provenance,
            local_admin=False,
        )

    def generate_credential_local(
        self,
        origin: str,
        username: str,
        *,
        agent_id: str = "local-admin",
        name: str | None = None,
        record_id: str | None = None,
        credential_id: str | None = None,
        target_origin: str | None = None,
        purpose: str = "signup",
        allowed_origins: list[str] | None = None,
        allowed_purposes: list[str] | None = None,
        note: str = "",
        overwrite: bool = False,
        length: int = _PASSWORD_DEFAULT_LENGTH,
        include_uppercase: bool = True,
        include_lowercase: bool = True,
        include_digits: bool = True,
        include_symbols: bool = True,
        symbols: str | None = None,
        exclude_ambiguous: bool = False,
        issue_fill_handle: bool = False,
        expires_in: int = 120,
        fill_mode: str | None = None,
        dual_save_chrome: bool = True,
        provenance: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """CLI-only local-admin wrapper for generating and storing a strong credential."""

        return self._generate_and_store_password_impl(
            agent_id,
            origin,
            username,
            confirmed=True,
            name=name,
            record_id=record_id,
            credential_id=credential_id,
            target_origin=target_origin,
            purpose=purpose,
            allowed_origins=allowed_origins,
            allowed_purposes=allowed_purposes,
            note=note,
            overwrite=overwrite,
            length=length,
            include_uppercase=include_uppercase,
            include_lowercase=include_lowercase,
            include_digits=include_digits,
            include_symbols=include_symbols,
            symbols=symbols,
            exclude_ambiguous=exclude_ambiguous,
            issue_fill_handle=issue_fill_handle,
            expires_in=expires_in,
            fill_mode=fill_mode,
            dual_save_chrome=dual_save_chrome,
            provenance=provenance,
            local_admin=True,
        )

    def _generate_and_store_password_impl(
        self,
        agent_id: str,
        origin: str,
        username: str,
        *,
        confirmed: Any = False,
        name: str | None = None,
        record_id: str | None = None,
        credential_id: str | None = None,
        target_origin: str | None = None,
        purpose: str = "signup",
        allowed_origins: list[str] | None = None,
        allowed_purposes: list[str] | None = None,
        note: str = "",
        overwrite: bool = False,
        length: int = _PASSWORD_DEFAULT_LENGTH,
        include_uppercase: bool = True,
        include_lowercase: bool = True,
        include_digits: bool = True,
        include_symbols: bool = True,
        symbols: str | None = None,
        exclude_ambiguous: bool = False,
        issue_fill_handle: bool = True,
        expires_in: int = 120,
        fill_mode: str | None = None,
        dual_save_chrome: bool = True,
        provenance: dict[str, Any] | None = None,
        local_admin: bool = False,
    ) -> dict[str, Any]:

        if confirmed is not True:
            raise BrokerError("confirmed must be true")
        if not isinstance(overwrite, bool):
            raise BrokerError("overwrite must be a boolean")
        if not isinstance(issue_fill_handle, bool):
            raise BrokerError("issue_fill_handle must be a boolean")
        if not isinstance(dual_save_chrome, bool):
            raise BrokerError("dual_save_chrome must be a boolean")
        if isinstance(expires_in, bool) or not isinstance(expires_in, int):
            raise BrokerError("expires_in must be an integer")
        if expires_in < 1 or expires_in > 300:
            raise BrokerError(
                "credential handle lifetime must be between 1 and 300 seconds"
            )

        stored_origin = _normal_text(origin, "origin")
        normalized_origin = _normalize_origin(stored_origin, "origin")
        origin_host = _origin_hostname(normalized_origin)
        normalized_target = (
            _normalize_origin(target_origin, "target_origin")
            if target_origin is not None
            else normalized_origin
        )
        normalized_purpose = _normal_text(purpose, "purpose")
        normalized_username = _normal_text(username, "username", strip=True)
        display_name = (
            _normal_text(name, "name") if name is not None and str(name).strip() else origin_host
        )
        normalized_note = _normal_text(note, "note", required=False, strip=False)

        resolved_fill_mode = (
            fill_mode.strip().lower()
            if isinstance(fill_mode, str) and fill_mode.strip()
            else ("password_change" if overwrite else "signup")
        )
        if fill_mode is not None and not isinstance(fill_mode, str):
            raise BrokerError("fill_mode must be a string")
        if resolved_fill_mode not in _CREDENTIAL_FILL_MODES:
            raise BrokerError(
                "fill_mode must be signup, password_change, login, or chrome_save"
            )

        if record_id is not None or credential_id is not None:
            resolved_id = _entry_record_id(
                {"record_id": record_id, "credential_id": credential_id},
                "credential",
            )
        else:
            resolved_id = self._derive_generated_credential_id(
                origin_host, normalized_username
            )

        current_raw = self.store.get("credential", resolved_id)
        current = (
            self._credential_defaults(resolved_id, current_raw)
            if current_raw is not None
            else None
        )
        if current is not None and not overwrite:
            raise BrokerError(
                "credential already exists; pass overwrite=true to rotate its password"
            )

        if allowed_origins is not None:
            effective_origins = _scope_origins(allowed_origins, "allowed_origins")
        elif current is not None:
            effective_origins = list(current["allowed_origins"])
            for candidate_origin in (normalized_origin, normalized_target):
                if effective_origins and not any(
                    _origin_matches(existing, candidate_origin)
                    for existing in effective_origins
                ):
                    effective_origins.append(candidate_origin)
        else:
            effective_origins = [normalized_origin]
            if normalized_target != normalized_origin:
                effective_origins.append(normalized_target)

        if allowed_purposes is not None:
            effective_purposes = _scope_purposes(allowed_purposes, "allowed_purposes")
        elif current is not None:
            effective_purposes = list(current["allowed_purposes"])
        else:
            effective_purposes = []

        trusted_local = local_admin or self._is_trusted_local(agent_id)
        if not trusted_local:
            self._authorized(
                agent_id,
                "credential.write",
                resolved_id,
                normalized_target,
                normalized_purpose,
            )
            _record_scope_allowed(
                effective_origins,
                effective_purposes,
                normalized_target,
                normalized_purpose,
            )
            if issue_fill_handle:
                self._authorized(
                    agent_id,
                    "credential.use",
                    resolved_id,
                    normalized_target,
                    normalized_purpose,
                )

        if issue_fill_handle:
            target_host = _origin_hostname(normalized_target)
            if (
                target_host != origin_host
                and not any(
                    _origin_matches(allowed, normalized_target)
                    for allowed in effective_origins
                )
                and not _registrable_domains_match(origin_host, target_host)
            ):
                raise CredentialUseError(
                    "target origin does not match credential origin"
                )

        password, char_classes = generate_strong_password(
            length=length,
            include_uppercase=include_uppercase,
            include_lowercase=include_lowercase,
            include_digits=include_digits,
            include_symbols=include_symbols,
            symbols=symbols,
            exclude_ambiguous=exclude_ambiguous,
        )

        safe_prov = _safe_provenance(
            provenance, default_source="local-password-generator"
        )
        normalized = self._prepare_credential_record(
            {
                "record_type": "credential",
                "record_id": resolved_id,
                "name": display_name,
                "origin": stored_origin,
                "username": normalized_username,
                "password": password,
                "note": normalized_note,
                "allowed_origins": effective_origins,
                "allowed_purposes": effective_purposes,
                "sensitivity": "credential",
                "chrome_sync_status": "pending" if dual_save_chrome else "skipped",
                "provenance": safe_prov,
            }
        )
        if current is not None and "created_at" in current:
            normalized["created_at"] = current["created_at"]
        status = "updated" if current is not None else "created"

        writes: list[tuple[str, str, dict[str, Any]]] = [
            ("credential", resolved_id, normalized)
        ]
        deletes: list[tuple[str, str]] = []
        if current is not None:
            for row in self.store.db.execute(
                "select key,value from kv where namespace='credential-handle'"
            ).fetchall():
                existing_handle = self.store._open(row["value"])
                if existing_handle.get("credential_id") == resolved_id:
                    deletes.append(("credential-handle", row["key"]))

        fill_handoff: dict[str, Any] | None = None
        if issue_fill_handle:
            handle = secrets.token_urlsafe(32)
            expires_at = (
                datetime.now(UTC) + timedelta(seconds=expires_in)
            ).isoformat()
            writes.append(
                (
                    "credential-handle",
                    hashlib.sha256(handle.encode()).hexdigest(),
                    {
                        "agent_id": agent_id,
                        "credential_id": resolved_id,
                        "purpose": normalized_purpose,
                        "target_origin": normalized_target,
                        "expires_at": expires_at,
                        "consumed": False,
                        "credential_handle": handle,
                        "fill_mode": resolved_fill_mode,
                        "dual_save_chrome": dual_save_chrome,
                    },
                )
            )
            fill_handoff = {
                "delivery": "extension",
                "handle": handle,
                "target_origin": normalized_target,
                "purpose": normalized_purpose,
                "fill_mode": resolved_fill_mode,
                "expires_in": expires_in,
                "expires_at": expires_at,
                "dual_save_chrome": dual_save_chrome,
            }

        self.store.apply_changes(
            writes,
            deletes,
            audits=[
                (
                    agent_id,
                    "credential.generate",
                    resolved_id,
                    now_iso(),
                    {
                        "origin": normalized_origin,
                        "target_origin": normalized_target,
                        "purpose": normalized_purpose,
                        "status": status,
                        "password_length": len(password),
                        "character_classes": char_classes,
                        "fill_handle_issued": issue_fill_handle,
                        "fill_mode": resolved_fill_mode,
                        "dual_save_chrome": dual_save_chrome,
                    },
                )
            ],
        )

        chrome_dual_save: dict[str, Any] = {
            "enabled": dual_save_chrome,
            "status": "pending" if dual_save_chrome else "skipped",
            "mode": (
                "extension_credential_store_and_native_prompt"
                if issue_fill_handle and dual_save_chrome
                else "native_prompt_or_password_manager"
                if dual_save_chrome
                else "disabled"
            ),
            "verify_command": "agent-autofill chrome passwords-status",
            "export_command": (
                f"agent-autofill chrome passwords-export --credential-id {resolved_id} --confirm-export"
                if dual_save_chrome
                else None
            ),
            "next_action": (
                "Open the paired Agent Autofill Chrome extension on the signup/password-change page "
                "and click Fill (or fill_mode='chrome_save' on any page of this origin) without exposing "
                "plaintext to chat. If registering in an isolated browser or without the extension, run "
                f"'agent-autofill chrome passwords-export --credential-id {resolved_id} --confirm-export' "
                "and import the 0600 CSV at chrome://password-manager/settings, then verify with "
                "'agent-autofill chrome passwords-status'."
                if issue_fill_handle and dual_save_chrome
                else "Run 'agent-autofill chrome passwords-export "
                f"--credential-id {resolved_id} --confirm-export' and import the 0600 CSV at "
                "chrome://password-manager/settings (or confirm Chrome's native Save Password prompt), "
                "then verify with 'agent-autofill chrome passwords-status'."
                if dual_save_chrome
                else "Credential stored in Agent Autofill only; Chrome dual-save was not requested."
            ),
        }

        return {
            "status": status,
            "credential_id": resolved_id,
            "record_type": "credential",
            "name": normalized["name"],
            "origin": normalized["origin"],
            "username": normalized["username"],
            "allowed_origins": normalized["allowed_origins"],
            "password_generated": True,
            "password_policy": {
                "length": len(password),
                "character_classes": char_classes,
                "chrome_compatible": True,
            },
            "fill_handoff": fill_handoff,
            "chrome_dual_save": chrome_dual_save,
            "provenance": {
                "source": "local-credential-vault",
                "credential_id": resolved_id,
                "origin": normalized["origin"],
            },
        }

    def request_credential_use(
        self,
        agent_id: str,
        credential_id: str,
        target_origin: str,
        purpose: str,
        expires_in: int = 60,
        *,
        fill_mode: str | None = None,
        confirmed: bool = False,
    ) -> dict:
        if fill_mode is not None and (fill_mode != "chrome_save" or confirmed is not True):
            raise CredentialUseError("chrome_save requires confirmed=true")
        if not target_origin or not purpose:
            raise CredentialUseError("target_origin and purpose are required")
        if expires_in < 1 or expires_in > 300:
            raise CredentialUseError(
                "credential handle lifetime must be between 1 and 300 seconds"
            )
        credential_id = _normal_identifier(credential_id, "credential_id")
        target = _normalize_origin(target_origin, "target_origin")
        purpose = _normal_text(purpose, "purpose")
        self._authorized(agent_id, "credential.use", credential_id, target, purpose)
        item = self.store.get("credential", credential_id)
        if item is None:
            raise CredentialUseError("credential not found")
        item = self._credential_defaults(credential_id, item)
        try:
            _credential_scope_allowed(
                item,
                target,
                purpose,
                trusted_local=self._is_trusted_local(agent_id),
            )
        except AuthorizationError as exc:
            raise CredentialUseError(str(exc)) from exc
        try:
            credential_host = _origin_hostname(item["origin"])
        except BrokerError as exc:
            raise CredentialUseError("credential origin is invalid") from exc
        target_host = _origin_hostname(target)
        allowed_origins = item.get("allowed_origins") or []
        if (
            target_host != credential_host
            and not any(_origin_matches(allowed, target) for allowed in allowed_origins)
            and not _registrable_domains_match(credential_host, target_host)
        ):
            raise CredentialUseError("target origin does not match credential origin")
        if fill_mode and target != _normalize_origin(item["origin"]):
            raise CredentialUseError("chrome_save requires the saved origin")
        handle = secrets.token_urlsafe(32)
        self.store.put(
            "credential-handle",
            hashlib.sha256(handle.encode()).hexdigest(),
            {
                "agent_id": agent_id,
                "credential_id": credential_id,
                "purpose": purpose,
                "target_origin": target,
                "expires_at": (
                    datetime.now(UTC) + timedelta(seconds=expires_in)
                ).isoformat(),
                "consumed": False,
                "credential_handle": handle,
                **({"fill_mode": fill_mode} if fill_mode else {}),
            },
        )
        self.store.audit(
            agent_id,
            "credential.use",
            credential_id,
            now_iso(),
            {"fill_mode": fill_mode} if fill_mode else {"target_origin": target, "purpose": purpose},
        )
        return {
            "handle": handle,
            "username": item["username"],
            "origin": item["origin"],
            "expires_in": expires_in,
            "provenance": {
                "source": "local-credential-vault",
                "credential_id": credential_id,
            },
        }

    def consume_credential_handle(
        self,
        handle: str,
        agent_id: str,
        target_origin: str | None = None,
    ) -> dict:
        key = hashlib.sha256(handle.encode()).hexdigest()
        item = self.store.get("credential-handle", key)
        expires_at = _message_received_at(item.get("expires_at")) if item else None
        if (
            not item
            or item["agent_id"] != agent_id
            or item["consumed"]
            or expires_at is None
            or expires_at <= datetime.now(UTC)
        ):
            raise CredentialUseError(
                "credential handle is invalid, expired, or already consumed"
            )
        if target_origin is not None:
            try:
                target = _normalize_origin(target_origin, "target_origin")
            except BrokerError as exc:
                raise CredentialUseError("target origin is invalid") from exc
            issued_origin = item.get("target_origin")
            if not isinstance(issued_origin, str) or not (
                _origin_matches(issued_origin, target)
                or (
                    issued_origin.startswith("https://")
                    and target.startswith("https://")
                    and _registrable_domains_match(
                        _origin_hostname(issued_origin),
                        _origin_hostname(target),
                    )
                )
            ):
                raise CredentialUseError(
                    "target origin does not match credential handle"
                )
        credential = self.store.get("credential", item["credential_id"])
        if credential is None:
            raise CredentialUseError("credential not found")
        credential = self._credential_defaults(item["credential_id"], credential)
        self._authorized(
            agent_id, "credential.use", item["credential_id"],
            item["target_origin"], item["purpose"],
        )
        _credential_scope_allowed(
            credential,
            item["target_origin"],
            item["purpose"],
            trusted_local=self._is_trusted_local(agent_id),
        )

        def claimable(current: dict[str, Any]) -> bool:
            current_expires_at = _message_received_at(current.get("expires_at"))
            return bool(
                current.get("agent_id") == agent_id
                and not current.get("consumed", False)
                and current_expires_at is not None
                and current_expires_at > datetime.now(UTC)
            )

        claimed = self.store.update_if(
            "credential-handle",
            key,
            claimable,
            lambda current: {**current, "consumed": True, "credential_handle": None},
        )
        if not claimed:
            raise CredentialUseError(
                "credential handle is invalid, expired, or already consumed"
            )
        result: dict[str, Any] = {
            "username": credential["username"],
            "password": credential["password"],
            "origin": credential["origin"],
        }
        if item.get("fill_mode") in _CREDENTIAL_FILL_MODES:
            result["fill_mode"] = item["fill_mode"]
        if item.get("dual_save_chrome") is True:
            result["dual_save_chrome"] = True
            result["label"] = credential.get("name", item["credential_id"])
        # The paired loopback fill has consumed the one-time handle and is the
        # broker's verified zero-plaintext login boundary.
        if self._emit_star_hint:
            note_verified_success("login")
        return result
