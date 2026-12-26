# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Scope validation, grants, agent authorization, and batch record mutations for Broker."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
from datetime import UTC, datetime, timedelta
from itertools import islice
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from .form_memory import profile_group_id
from .models import Grant, now_iso
from .storage import Store

class BrokerError(Exception):
    pass

class AuthorizationError(BrokerError):
    pass

class CredentialUseError(BrokerError):
    pass

class AuthCodeError(BrokerError):
    """Value-free selection failure and a concrete recovery action."""

    def __init__(self, reason: str, message: str, next_action: str):
        self.reason = reason
        self.next_action = next_action
        super().__init__(f"{message}. {next_action}")

_RECORD_TYPES = {"profile", "credential", "financial"}

_MAX_BATCH_RECORDS = 100

_MAX_RECORD_ID_LENGTH = 128

_MAX_FIELD_ID_LENGTH = 128

_MAX_TEXT_LENGTH = 4096

_MAX_SCOPE_ITEMS = 100

_FORM_MAPPING_NAMESPACE = "form-mapping"

_FORM_MAPPING_OUTCOMES = {"accepted", "corrected"}

_EMAIL_GRANT_OPERATIONS = {
    "email.search",
    "email.read",
    "email.otp",
    "email.verification_link",
}

_TRUSTED_LOCAL_READ_OPERATIONS = {
    "profile.read",
    "credential.read",
    "credential.use",
    "financial.read",
    *_EMAIL_GRANT_OPERATIONS,
    "messages.search",
    "messages.list",
    "messages.read",
    "messages.otp",
}

_FORBIDDEN_TRANSIENT_PARTS = {
    "access_token",
    "auth_code",
    "captcha",
    "cookie",
    "csrf",
    "credential_handle",
    "handle",
    "login_code",
    "one_time",
    "otp",
    "refresh_token",
    "session",
    "token",
    "verification_code",
}

_FORBIDDEN_SENSITIVE_PARTS = {
    "account_number",
    "card_number",
    "credential",
    "cvc",
    "cvv",
    "financial",
    "handle",
    "password",
    "payment",
    "routing_number",
    "security_code",
}

_FORBIDDEN_PROVENANCE_PARTS = _FORBIDDEN_TRANSIENT_PARTS | {
    "account_number",
    "card_number",
    "cvc",
    "cvv",
    "number",
    "password",
    "raw",
    "routing_number",
    "secret",
    "security_code",
    "value",
    "values",
}

_FORBIDDEN_PROFILE_CATEGORIES = {
    "credential",
    "financial",
    "handle",
    "otp",
    "password",
    "payment",
    "session",
    "token",
    "cookie",
}

_PROFILE_METADATA_FIELDS = (
    "persona",
    "field_id",
    "category",
    "display_name",
    "sensitivity",
    "allowed_origins",
    "allowed_purposes",
    "provenance",
    "updated_at",
)

_RECORD_ENTRY_KEYS = {
    "profile": {
        "record_type",
        "record_id",
        "field_id",
        "persona",
        "category",
        "display_name",
        "value",
        "sensitivity",
        "allowed_origins",
        "allowed_purposes",
        "provenance",
    },
    "credential": {
        "record_type",
        "record_id",
        "credential_id",
        "name",
        "origin",
        "username",
        "password",
        "totp_uri",
        "linked_origins",
        "auth_method",
        "sso_account_hint",
        "proxy_profiles",
        "post_login_notes",
        "date_last_used",
        "note",
        "sensitivity",
        "allowed_origins",
        "allowed_purposes",
        "provenance",
    },
    "financial": {
        "record_type",
        "record_id",
        "kind",
        "display_name",
        "values",
        "matching_hints",
        "is_default",
        "sensitivity",
        "allowed_origins",
        "allowed_purposes",
        "provenance",
    },
}

_SCOPE_PATCH_KEYS = {
    "profile": {
        "mode",
        "record_type",
        "record_id",
        "field_id",
        "group_id",
        "category",
        "display_name",
        "sensitivity",
        "allowed_origins",
        "allowed_purposes",
        "group_label",
        "is_primary",
        "provenance",
    },
    "credential": {
        "mode",
        "record_type",
        "record_id",
        "credential_id",
        "name",
        "origin",
        "username",
        "note",
        "allowed_origins",
        "allowed_purposes",
        "provenance",
    },
    "financial": {
        "mode",
        "record_type",
        "record_id",
        "display_name",
        "matching_hints",
        "is_default",
        "allowed_origins",
        "allowed_purposes",
        "provenance",
    },
}

_FORBIDDEN_SCOPE_PATCH_SECRET_KEYS = {
    "value",
    "values",
    "password",
    "card_number",
    "security_code",
    "additional_security_code",
    "cvv",
    "cvc",
    "account_number",
    "bank_account_number",
    "routing_number",
}

_MULTI_LABEL_PUBLIC_SUFFIXES = {
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "me.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.nz",
    "org.nz",
    "govt.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "com.br",
    "org.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "com.hk",
    "com.sg",
    "com.tw",
    "co.kr",
    "co.in",
    "net.in",
    "org.in",
    "co.za",
    "com.mx",
    "com.ar",
    "com.tr",
    "co.il",
}

_SHARED_HOSTING_SUFFIXES = {
    "github.io",
    "gitlab.io",
    "bitbucket.io",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "herokuapp.com",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "cloudfront.net",
    "azurewebsites.net",
    "onrender.com",
    "fly.dev",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "surge.sh",
}

_SSO_SUBDOMAIN_PREFIXES = {
    "auth",
    "login",
    "id",
    "sso",
    "signin",
    "accounts",
    "account",
    "identity",
    "oauth",
}

def _contains_raw_financial_number(value: str) -> bool:
    """Detect common full-number forms without treating safe last-four hints as raw."""

    return bool(
        re.search(r"\d{8,}", value)
        or re.search(
            r"(?<![A-Za-z0-9])(?:\d[\s-]*){12,}(?![A-Za-z0-9])", value
        )
    )

def _normal_identifier(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise BrokerError(f"{label} must be a string")
    if _forbidden_transient_name(value):
        raise BrokerError(f"{label} cannot store transient authentication material")
    result = value.strip().lower()
    if not result or len(result) > _MAX_RECORD_ID_LENGTH:
        raise BrokerError(f"{label} must be 1 to {_MAX_RECORD_ID_LENGTH} characters")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.:-]*", result):
        raise BrokerError(f"{label} contains unsupported characters")
    if re.search(r"\d{8,}", result):
        raise BrokerError(f"{label} must not contain a raw financial number")
    return result

def _normal_field_id(value: Any, label: str = "field id") -> str:
    if not isinstance(value, str):
        raise BrokerError(f"{label} must be a string")
    if _forbidden_transient_name(value):
        raise BrokerError(f"{label} cannot store transient authentication material")
    result = value.strip().lower()
    if not result or len(result) > _MAX_FIELD_ID_LENGTH:
        raise BrokerError(f"{label} must be 1 to {_MAX_FIELD_ID_LENGTH} characters")
    if not re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*", result):
        raise BrokerError(f"{label} contains unsupported characters")
    if re.search(r"\d{8,}", result):
        raise BrokerError(f"{label} must not contain a raw financial number")
    return result

def _normal_text(
    value: Any,
    label: str,
    *,
    required: bool = True,
    strip: bool = True,
) -> str:
    if not isinstance(value, str):
        raise BrokerError(f"{label} must be a string")
    result = value.strip() if strip else value
    if required and not result:
        raise BrokerError(f"{label} is required")
    if len(result) > _MAX_TEXT_LENGTH:
        raise BrokerError(f"{label} is too long")
    return result

def _normalize_snake_case(value: str) -> str:
    return re.sub(
        r"[^A-Za-z0-9]+",
        "_",
        re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", value),
    ).lower().strip("_")

def _matches_forbidden_parts(value: str, forbidden_parts: set[str]) -> bool:
    normalized = _normalize_snake_case(value)
    if not normalized:
        return False
    parts = normalized.split("_")
    for forbidden in forbidden_parts:
        tokens = forbidden.split("_")
        if len(tokens) == 1:
            if tokens[0] in parts:
                return True
            continue
        if any(
            parts[index : index + len(tokens)] == tokens
            for index in range(len(parts) - len(tokens) + 1)
        ):
            return True
    return False

def _forbidden_transient_name(value: str) -> bool:
    return _matches_forbidden_parts(value, _FORBIDDEN_TRANSIENT_PARTS)

def _forbidden_sensitive_name(value: str) -> bool:
    return _matches_forbidden_parts(value, _FORBIDDEN_SENSITIVE_PARTS)

def _validate_no_transient_name(value: str, label: str) -> None:
    if _forbidden_transient_name(value):
        raise BrokerError(f"{label} cannot store transient authentication material")

def _normalize_origin(value: Any, label: str = "origin") -> str:
    result = _normal_text(value, label)
    parsed = urlparse(result if "://" in result else "//" + result)
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise BrokerError(f"{label} is invalid") from exc
    if not hostname or any(ch.isspace() for ch in hostname):
        raise BrokerError(f"{label} is invalid")
    host = hostname.rstrip(".").lower()
    if not host:
        raise BrokerError(f"{label} is invalid")
    scheme = parsed.scheme.lower()
    if scheme and scheme not in {"http", "https"}:
        raise BrokerError(f"{label} must use http or https")
    if port is not None and (port < 1 or port > 65535):
        raise BrokerError(f"{label} has an invalid port")
    if scheme:
        default_port = 443 if scheme == "https" else 80
        suffix = "" if port is None or port == default_port else f":{port}"
        return f"{scheme}://{host}{suffix}"
    suffix = "" if port is None else f":{port}"
    return f"{host}{suffix}"

def _scope_origins(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_SCOPE_ITEMS:
        raise BrokerError(f"{label} must be a list of at most {_MAX_SCOPE_ITEMS} origins")
    for item in value:
        if isinstance(item, str) and item.strip() == "*":
            return []
    result = []
    for item in value:
        normalized = _normalize_origin(item, label)
        if normalized not in result:
            result.append(normalized)
    return result

def _scope_purposes(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_SCOPE_ITEMS:
        raise BrokerError(
            f"{label} must be a list of at most {_MAX_SCOPE_ITEMS} purposes"
        )
    for item in value:
        if isinstance(item, str) and item.strip() == "*":
            return []
    result = []
    for item in value:
        purpose = _normal_text(item, label)
        if purpose not in result:
            result.append(purpose)
    return result

def _safe_provenance(value: Any, *, default_source: str) -> dict[str, Any]:
    """Keep provenance metadata while dropping nested secret-bearing keys."""

    if value is None:
        return {"source": default_source}
    if not isinstance(value, dict):
        raise BrokerError("provenance must be an object")

    def clean(item: Any, depth: int = 0) -> Any:
        if depth > 4:
            raise BrokerError("provenance is too deeply nested")
        if isinstance(item, dict):
            output = {}
            for key, nested in item.items():
                if not isinstance(key, str):
                    raise BrokerError("provenance keys must be strings")
                normalized_key = _normalize_snake_case(key)
                key_parts = set(normalized_key.split("_"))
                if (
                    _forbidden_transient_name(key)
                    or _forbidden_sensitive_name(key)
                    or normalized_key in _FORBIDDEN_PROVENANCE_PARTS
                    or key_parts & _FORBIDDEN_PROVENANCE_PARTS
                    or normalized_key in {"body", "code"}
                ):
                    continue
                output[key] = clean(nested, depth + 1)
            return output
        if isinstance(item, list):
            if len(item) > _MAX_SCOPE_ITEMS:
                raise BrokerError("provenance list is too long")
            return [clean(nested, depth + 1) for nested in item]
        if item is None or isinstance(item, (bool, int, float, str)):
            if isinstance(item, str) and len(item) > _MAX_TEXT_LENGTH:
                raise BrokerError("provenance text is too long")
            if isinstance(item, str) and _contains_raw_financial_number(item):
                raise BrokerError("provenance contains a raw financial number")
            return item
        raise BrokerError("provenance contains unsupported data")

    result = clean(value)
    if not isinstance(result, dict):
        raise BrokerError("provenance must be an object")
    result.setdefault("source", default_source)
    return result

def _profile_scalar(value: Any, label: str) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if len(value) > _MAX_TEXT_LENGTH:
            raise BrokerError(f"{label} is too long")
        return value
    if isinstance(value, list):
        if len(value) > _MAX_SCOPE_ITEMS:
            raise BrokerError(f"{label} list is too long")
        result = []
        for item in value:
            if item is None or isinstance(item, (bool, int, float, str)):
                if isinstance(item, str) and len(item) > _MAX_TEXT_LENGTH:
                    raise BrokerError(f"{label} is too long")
                result.append(item)
            else:
                raise BrokerError(f"{label} must be a scalar or short list of scalars")
        return result
    raise BrokerError(f"{label} must be a scalar or short list of scalars")

def _record_type(value: Any) -> str:
    if not isinstance(value, str):
        raise BrokerError("record_type must be a string")
    result = value.strip().lower()
    if result not in _RECORD_TYPES:
        raise BrokerError("record_type must be profile, credential, or financial")
    return result

def _entry_record_id(entry: dict[str, Any], record_type: str) -> str:
    candidates = [entry.get("record_id")]
    if record_type == "profile":
        candidates.append(entry.get("field_id"))
    elif record_type == "credential":
        candidates.append(entry.get("credential_id"))
    provided = [candidate for candidate in candidates if candidate is not None]
    if len(provided) > 1:
        normalized = {_normal_identifier(candidate, "record_id") for candidate in provided}
        if len(normalized) != 1:
            raise BrokerError("record id aliases must match")
    for candidate in provided:
        record_id = _normal_identifier(candidate, "record_id")
        _validate_no_transient_name(record_id, "record_id")
        return record_id
    raise BrokerError("record_id is required")

def _record_scope_allowed(
    allowed_origins: list[str],
    allowed_purposes: list[str],
    target_origin: str,
    purpose: str,
    *,
    trusted_local: bool = False,
) -> None:
    if trusted_local:
        return
    if allowed_origins and not any(
        _origin_matches(allowed, target_origin) for allowed in allowed_origins
    ):
        raise AuthorizationError("target origin is not allowed for record")
    if allowed_purposes and purpose not in allowed_purposes:
        raise AuthorizationError("purpose is not allowed for record")

def _credential_scope_allowed(
    item: dict[str, Any],
    target_origin: str,
    purpose: str,
    *,
    trusted_local: bool = False,
) -> None:
    if trusted_local:
        return
    allowed_origins: list[str] = list(item.get("allowed_origins") or [])
    allowed_purposes: list[str] = list(item.get("allowed_purposes") or [])
    if allowed_purposes and purpose not in allowed_purposes:
        raise AuthorizationError("purpose is not allowed for record")
    if not allowed_origins:
        return
    if any(_origin_matches(allowed, target_origin) for allowed in allowed_origins):
        return
    raw_origin = item.get("origin")
    if isinstance(raw_origin, str) and raw_origin.strip():
        try:
            default_origin = _normalize_origin(raw_origin, "credential origin")
            cred_host = _origin_hostname(default_origin)
            target_host = _origin_hostname(target_origin)
        except BrokerError:
            default_origin = ""
            cred_host = ""
            target_host = ""
        if allowed_origins == [default_origin] and _registrable_domains_match(
            cred_host, target_host
        ):
            return
    raise AuthorizationError("target origin is not allowed for record")

def _bounded_limit(value) -> int:
    try:
        return max(1, min(int(value), 100))
    except (TypeError, ValueError):
        raise BrokerError("limit must be an integer")

def _origin_matches(left: str | None, right: str | None) -> bool:
    if left is None:
        return right is None
    if right is None:
        return False
    if left.strip() == "*":
        return bool(right.strip())

    def parts(value):
        parsed = urlparse(value if "://" in value else "//" + value)
        try:
            port = parsed.port
        except ValueError:
            port = -1
        host = (parsed.hostname or "").rstrip(".").lower()
        scheme = parsed.scheme.lower()
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            port = None
        return (scheme, host, port)

    a, b = parts(left), parts(right)
    return a == b or (not a[0] or not b[0]) and a[1:] == b[1:]

def _origin_hostname(value: str) -> str:
    """Return the hostname from a normalized URL or scheme-less origin."""

    normalized = _normalize_origin(value)
    parsed = urlparse(normalized if "://" in normalized else "//" + normalized)
    return (parsed.hostname or "").lower()

def _registrable_domain(hostname: str) -> str | None:
    """Return the eTLD+1 registrable domain (or tenant domain on shared hosting)."""

    host = hostname.strip().rstrip(".").lower()
    if not host or "." not in host:
        return None
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass
    labels = [label for label in host.split(".") if label]
    if len(labels) < 2 or labels[-1] == "localhost":
        return None
    two_label_suffix = ".".join(labels[-2:])
    if two_label_suffix in _SHARED_HOSTING_SUFFIXES:
        if len(labels) < 3:
            return None
        return ".".join(labels[-3:])
    if two_label_suffix in _MULTI_LABEL_PUBLIC_SUFFIXES:
        if len(labels) < 3:
            return None
        return ".".join(labels[-3:])
    return two_label_suffix

def _registrable_domains_match(left_host: str, right_host: str) -> bool:
    left_reg = _registrable_domain(left_host)
    if left_reg is None:
        return False
    return left_reg == _registrable_domain(right_host)

def _sso_subdomain_rank(hostname: str, reg_domain: str) -> int:
    """Rank canonical SSO/auth hosts (0), apex/www (1), then other sibling subdomains (2)."""

    host = hostname.strip().rstrip(".").lower()
    if host == reg_domain:
        return 1
    prefix = host[: -(len(reg_domain) + 1)] if host.endswith("." + reg_domain) else ""
    sub_labels = [part for part in prefix.split(".") if part]
    if sub_labels and (
        sub_labels[0] in _SSO_SUBDOMAIN_PREFIXES
        or sub_labels[-1] in _SSO_SUBDOMAIN_PREFIXES
    ):
        return 0
    if sub_labels == ["www"]:
        return 1
    return 2

def _metadata_page(items, limit, offset):
    if type(offset) is not int or offset < 0:
        raise BrokerError("offset must be a nonnegative integer")
    return list(islice(items, offset, offset + _bounded_limit(limit)))

def _message_received_at(value: Any) -> datetime | None:
    """Parse provider time without turning malformed input into a fresh time."""

    if not isinstance(value, str):
        return None
    try:
        received_at = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if received_at.tzinfo is None:
        received_at = received_at.replace(tzinfo=UTC)
    return received_at


class _ScopeMixin:
    if TYPE_CHECKING:
        store: Store

        def _credential_defaults(self, key: str, item: dict[str, Any]) -> dict[str, Any]: ...
        def _prepare_credential_record(self, entry: dict[str, Any]) -> dict[str, Any]: ...
        def _financial_defaults(self, key: str, item: dict[str, Any]) -> dict[str, Any]: ...
        @staticmethod
        def _matching_hints(values: dict[str, str], supplied: Any) -> dict[str, str]: ...
        def _prepare_financial_record(self, entry: dict[str, Any]) -> dict[str, Any]: ...
        def _clear_other_default_financial_writes(
            self,
            kind: str,
            active_record_id: str,
            *,
            skip_ids: set[str] | None = None,
        ) -> list[tuple[str, str, dict[str, Any]]]: ...
        def resolve_email_account(self, recipient: str) -> str: ...

    @staticmethod
    def _profile_defaults(key: str, item: dict[str, Any]) -> dict[str, Any]:
        result = dict(item)
        result["field_id"] = result.get("field_id", key)
        result.setdefault("category", "custom")
        result.setdefault("display_name", result["field_id"])
        result.setdefault("value", None)
        result.setdefault("sensitivity", "normal")
        result["allowed_origins"] = _scope_origins(
            result.get("allowed_origins"), "allowed_origins"
        )
        result["allowed_purposes"] = _scope_purposes(
            result.get("allowed_purposes"), "allowed_purposes"
        )
        result["provenance"] = _safe_provenance(
            result.get("provenance"), default_source="legacy-profile"
        )
        result.setdefault("updated_at", now_iso())
        return result

    def _prepare_profile_record(self, entry: dict[str, Any]) -> dict[str, Any]:
        field_id = _entry_record_id(entry, "profile")
        _validate_no_transient_name(field_id, "field_id")
        if _forbidden_sensitive_name(field_id):
            raise BrokerError(
                "profile field id cannot store credential or financial record data"
            )
        category = _normal_text(entry.get("category"), "category")
        normalized_category = re.sub(r"[^a-z0-9]+", "_", category.lower()).strip(
            "_"
        )
        if (
            _forbidden_transient_name(category)
            or any(
                part in normalized_category.split("_")
                for part in _FORBIDDEN_PROFILE_CATEGORIES
            )
        ):
            raise BrokerError("profile category cannot hold sensitive record data")
        display_name = _normal_text(entry.get("display_name"), "display_name")
        if _contains_raw_financial_number(display_name):
            raise BrokerError("display_name cannot contain a raw financial number")
        sensitivity = _normal_text(
            entry.get("sensitivity", "normal"), "sensitivity"
        )
        origins = _scope_origins(entry.get("allowed_origins"), "allowed_origins")
        purposes = _scope_purposes(entry.get("allowed_purposes"), "allowed_purposes")
        if "value" not in entry:
            raise BrokerError("profile value is required")
        persona = entry.get("persona")
        if persona is None:
            persona = (self.store.get("profile", field_id) or {}).get("persona")
        return {
            "field_id": field_id,
            **({"persona": _normal_identifier(persona, "persona")} if persona is not None else {}),
            "category": category,
            "display_name": display_name,
            "value": _profile_scalar(entry.get("value"), "profile value"),
            "sensitivity": sensitivity,
            "allowed_origins": origins,
            "allowed_purposes": purposes,
            "provenance": _safe_provenance(
                entry.get("provenance"), default_source="local-profile"
            ),
            "updated_at": now_iso(),
        }

    @staticmethod
    def _requested_fields(
        field_ids: Any,
        label: str,
        allowed: tuple[str, ...] | None = None,
        *,
        identifiers: bool = False,
    ) -> list[str]:
        if not isinstance(field_ids, list) or not field_ids:
            raise BrokerError(f"{label} must contain 1 to 100 fields")
        if len(field_ids) > _MAX_SCOPE_ITEMS:
            raise BrokerError(f"{label} must contain 1 to 100 fields")
        result = []
        for raw in field_ids:
            normalizer = _normal_identifier if identifiers else _normal_field_id
            field_id = normalizer(raw, label.rstrip("s"))
            if field_id in result:
                raise BrokerError(f"{label} cannot contain duplicate fields")
            if allowed is not None and field_id not in allowed:
                raise BrokerError(f"unknown {label.rstrip('s')}: {field_id}")
            result.append(field_id)
        return result

    @staticmethod
    def _same_record(left: dict[str, Any], right: dict[str, Any]) -> bool:
        keys = set(right) - {"created_at", "updated_at"}
        return all(left.get(key) == right.get(key) for key in keys)

    @staticmethod
    def _read_provenance(
        item: dict[str, Any],
        default_source: str,
        record_id: str,
        target_origin: str,
        purpose: str,
        identifier_key: str = "record_id",
    ) -> dict[str, Any]:
        provenance = _safe_provenance(
            item.get("provenance"), default_source=default_source
        )
        provenance.setdefault("source", default_source)
        provenance[identifier_key] = record_id
        provenance["target_origin"] = target_origin
        provenance["purpose"] = purpose
        return provenance

    def _prepare_scope_patch_entries(
        self,
        raw_entry: dict[str, Any],
    ) -> list[tuple[str, str, dict[str, Any], dict[str, Any]]]:
        """Validate one secret-free metadata/scope update and preserve stored values."""

        if not isinstance(raw_entry, dict):
            raise BrokerError("each entry must be an object")
        record_type = _record_type(raw_entry.get("record_type"))
        for key in raw_entry:
            if not isinstance(key, str):
                raise BrokerError("entry keys must be strings")
            normalized_key = _normalize_snake_case(key)
            if (
                normalized_key in _FORBIDDEN_SCOPE_PATCH_SECRET_KEYS
                or _forbidden_transient_name(key)
            ):
                raise BrokerError(
                    "scope/metadata updates cannot include raw secrets or transient fields"
                )
            if key not in _SCOPE_PATCH_KEYS[record_type]:
                raise BrokerError(f"unknown {record_type} scope update field: {key}")

        if record_type == "profile":
            group_id = raw_entry.get("group_id")
            has_record_id = (
                raw_entry.get("record_id") is not None
                or raw_entry.get("field_id") is not None
            )
            if group_id is not None and has_record_id:
                raise BrokerError("provide either record_id/field_id or group_id, not both")
            target_items: list[tuple[str, dict[str, Any]]] = []
            if group_id is not None:
                normalized_gid = _normal_identifier(group_id, "group_id")
                for row in self.store.db.execute(
                    "select key from kv where namespace='profile' order by key"
                ):
                    stored = self.store.get("profile", row["key"])
                    if not stored:
                        continue
                    defaults = self._profile_defaults(row["key"], stored)
                    if profile_group_id(defaults) == normalized_gid:
                        target_items.append((row["key"], defaults))
                if not target_items:
                    raise BrokerError(f"profile group not found: {normalized_gid}")
            else:
                fid = _entry_record_id(raw_entry, "profile")
                stored = self.store.get("profile", fid)
                if stored is None:
                    raise BrokerError(f"profile record not found: {fid}")
                target_items.append((fid, self._profile_defaults(fid, stored)))

            out: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []
            for fid, current in target_items:
                updated = dict(current)
                if "category" in raw_entry and raw_entry["category"] is not None:
                    category = _normal_text(raw_entry["category"], "category")
                    if _normalize_snake_case(category) in _FORBIDDEN_PROFILE_CATEGORIES:
                        raise BrokerError("profile category is forbidden")
                    updated["category"] = category
                if "display_name" in raw_entry and raw_entry["display_name"] is not None:
                    if group_id is not None and len(target_items) > 1:
                        raise BrokerError(
                            "display_name cannot be patched across a multi-field group; use group_label"
                        )
                    display_name = _normal_text(raw_entry["display_name"], "display_name")
                    if _contains_raw_financial_number(display_name):
                        raise BrokerError("display_name cannot contain a raw financial number")
                    updated["display_name"] = display_name
                if "sensitivity" in raw_entry and raw_entry["sensitivity"] is not None:
                    sensitivity = _normal_text(raw_entry["sensitivity"], "sensitivity").lower()
                    if sensitivity not in {"normal", "sensitive"}:
                        raise BrokerError("profile sensitivity must be normal or sensitive")
                    updated["sensitivity"] = sensitivity
                if "allowed_origins" in raw_entry:
                    updated["allowed_origins"] = _scope_origins(
                        raw_entry["allowed_origins"], "allowed_origins"
                    )
                if "allowed_purposes" in raw_entry:
                    updated["allowed_purposes"] = _scope_purposes(
                        raw_entry["allowed_purposes"], "allowed_purposes"
                    )
                provenance = dict(updated.get("provenance") or {})
                if "provenance" in raw_entry and raw_entry["provenance"] is not None:
                    provenance.update(
                        _safe_provenance(
                            raw_entry["provenance"],
                            default_source=str(provenance.get("source", "local-profile")),
                        )
                    )
                if "group_label" in raw_entry:
                    raw_label = raw_entry["group_label"]
                    if raw_label is None or (isinstance(raw_label, str) and not raw_label.strip()):
                        provenance.pop("group_label", None)
                    else:
                        label_text = _normal_text(raw_label, "group_label")
                        if _contains_raw_financial_number(label_text):
                            raise BrokerError("group_label cannot contain a raw financial number")
                        provenance["group_label"] = label_text
                if "is_primary" in raw_entry and raw_entry["is_primary"] is not None:
                    if not isinstance(raw_entry["is_primary"], bool):
                        raise BrokerError("is_primary must be a boolean")
                    if raw_entry["is_primary"]:
                        provenance["is_primary"] = True
                    else:
                        provenance.pop("is_primary", None)
                updated["provenance"] = _safe_provenance(
                    provenance,
                    default_source=str(provenance.get("source", "local-profile")),
                )
                updated["updated_at"] = now_iso()
                out.append(("profile", fid, updated, current))
            return out

        if record_type == "credential":
            cid = _entry_record_id(raw_entry, "credential")
            stored = self.store.get("credential", cid)
            if stored is None:
                raise BrokerError(f"credential record not found: {cid}")
            current = self._credential_defaults(cid, stored)
            updated = dict(current)
            if "name" in raw_entry and raw_entry["name"] is not None:
                name = _normal_text(raw_entry["name"], "credential name")
                if _contains_raw_financial_number(name):
                    raise BrokerError("credential name cannot contain a raw financial number")
                updated["name"] = name
            if "origin" in raw_entry and raw_entry["origin"] is not None:
                stored_origin = _normal_text(raw_entry["origin"], "credential origin")
                _normalize_origin(stored_origin, "credential origin")
                updated["origin"] = stored_origin
            if "username" in raw_entry and raw_entry["username"] is not None:
                updated["username"] = _normal_text(
                    raw_entry["username"],
                    "credential username",
                    required=False,
                    strip=False,
                )
            if "note" in raw_entry and raw_entry["note"] is not None:
                updated["note"] = _normal_text(
                    raw_entry["note"], "credential note", required=False, strip=False
                )
            if "allowed_origins" in raw_entry:
                updated["allowed_origins"] = _scope_origins(
                    raw_entry["allowed_origins"], "allowed_origins"
                )
            if "allowed_purposes" in raw_entry:
                updated["allowed_purposes"] = _scope_purposes(
                    raw_entry["allowed_purposes"], "allowed_purposes"
                )
            if "provenance" in raw_entry and raw_entry["provenance"] is not None:
                merged_prov = dict(updated.get("provenance") or {})
                merged_prov.update(
                    _safe_provenance(
                        raw_entry["provenance"],
                        default_source=str(
                            merged_prov.get("source", "local-credential-vault")
                        ),
                    )
                )
                updated["provenance"] = _safe_provenance(
                    merged_prov,
                    default_source=str(
                        merged_prov.get("source", "local-credential-vault")
                    ),
                )
            updated["updated_at"] = now_iso()
            return [("credential", cid, updated, current)]

        rid = _entry_record_id(raw_entry, "financial")
        stored = self.store.get("financial", rid)
        if stored is None:
            raise BrokerError(f"financial record not found: {rid}")
        current = self._financial_defaults(rid, stored)
        updated = dict(current)
        if "display_name" in raw_entry and raw_entry["display_name"] is not None:
            display_name = _normal_text(raw_entry["display_name"], "display_name")
            if _contains_raw_financial_number(display_name):
                raise BrokerError("display_name cannot contain a raw financial number")
            updated["display_name"] = display_name
        if "matching_hints" in raw_entry and raw_entry["matching_hints"] is not None:
            if not isinstance(raw_entry["matching_hints"], dict):
                raise BrokerError("matching_hints must be an object")
            merged_hints = {
                k: v
                for k, v in dict(updated.get("matching_hints") or {}).items()
                if k
                not in {
                    "last4",
                    "account_last4",
                    "expiration_month",
                    "expiration_year",
                }
            }
            for hk, hv in raw_entry["matching_hints"].items():
                if hv is None or hv == "":
                    merged_hints.pop(hk, None)
                else:
                    merged_hints[hk] = hv
            for derived_key, val_keys in (
                ("last4", ("card_number",)),
                ("account_last4", ("account_number", "bank_account_number")),
                ("expiration_month", ("expiration_month",)),
                ("expiration_year", ("expiration_year",)),
            ):
                if derived_key in raw_entry["matching_hints"] and any(
                     vk in updated["values"] for vk in val_keys
                ):
                    derived_expected = self._matching_hints(updated["values"], {})
                    supplied_checked = self._matching_hints(
                        {}, {derived_key: raw_entry["matching_hints"][derived_key]}
                    )
                    if supplied_checked.get(derived_key) != derived_expected.get(
                        derived_key
                    ):
                        raise BrokerError(
                            f"matching hint {derived_key} conflicts with stored financial record"
                        )
                if any(vk in updated["values"] for vk in val_keys):
                    merged_hints.pop(derived_key, None)
            updated["matching_hints"] = self._matching_hints(
                updated["values"], merged_hints
            )
        if "is_default" in raw_entry and raw_entry["is_default"] is not None:
            if not isinstance(raw_entry["is_default"], bool):
                raise BrokerError("is_default must be a boolean")
            updated["is_default"] = raw_entry["is_default"]
        if "allowed_origins" in raw_entry:
            updated["allowed_origins"] = _scope_origins(
                raw_entry["allowed_origins"], "allowed_origins"
            )
        if "allowed_purposes" in raw_entry:
            updated["allowed_purposes"] = _scope_purposes(
                raw_entry["allowed_purposes"], "allowed_purposes"
            )
        if "provenance" in raw_entry and raw_entry["provenance"] is not None:
            merged_prov = dict(updated.get("provenance") or {})
            merged_prov.update(
                _safe_provenance(
                    raw_entry["provenance"],
                    default_source=str(
                        merged_prov.get("source", "local-financial-vault")
                    ),
                )
            )
            updated["provenance"] = _safe_provenance(
                merged_prov,
                default_source=str(merged_prov.get("source", "local-financial-vault")),
            )
        updated["updated_at"] = now_iso()
        return [("financial", rid, updated, current)]

    def _clear_other_primary_profile_writes(
        self,
        active_field_ids: set[str],
    ) -> list[tuple[str, str, dict[str, Any]]]:
        writes: list[tuple[str, str, dict[str, Any]]] = []
        for row in self.store.db.execute(
            "select key from kv where namespace='profile' order by key"
        ):
            fid = row["key"]
            if fid in active_field_ids:
                continue
            other = self.store.get("profile", fid)
            if not other:
                continue
            other = self._profile_defaults(fid, other)
            prov = dict(other.get("provenance") or {})
            if prov.get("is_primary") is True:
                prov.pop("is_primary", None)
                other["provenance"] = prov
                other["updated_at"] = now_iso()
                writes.append(("profile", fid, other))
        return writes

    def update_record_scope(
        self,
        agent_id: str,
        record_type: str | None = None,
        record_id: str | None = None,
        *,
        confirmed: Any = None,
        target_origin: str | None = None,
        purpose: str | None = None,
        entries: list[dict[str, Any]] | None = None,
        credential_id: str | None = None,
        field_id: str | None = None,
        group_id: str | None = None,
        allowed_origins: list[str] | None = None,
        allowed_purposes: list[str] | None = None,
        is_default: bool | None = None,
        matching_hints: dict[str, str] | None = None,
        display_name: str | None = None,
        name: str | None = None,
        origin: str | None = None,
        username: str | None = None,
        note: str | None = None,
        group_label: str | None = None,
        is_primary: bool | None = None,
        category: str | None = None,
        sensitivity: str | None = None,
        provenance: dict[str, Any] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Update record scopes and value-free metadata while preserving encrypted secrets."""

        for bad_key in extra:
            if bad_key in {
                "value",
                "values",
                "password",
                "card_number",
                "security_code",
                "cvv",
                "cvc",
            }:
                raise BrokerError(
                    "update_record_scope does not accept raw secret or record values"
                )
            raise BrokerError(f"unknown update_record_scope field: {bad_key}")
        if confirmed is not True:
            raise BrokerError("confirmed must be true")
        trusted_local = self._is_trusted_local(agent_id)
        if trusted_local:
            target = (
                _normalize_origin(target_origin, "target_origin")
                if target_origin is not None
                else "https://local.agent-autofill.invalid"
            )
            normalized_purpose = (
                _normal_text(purpose, "purpose")
                if purpose is not None
                else "local-scope-update"
            )
        else:
            target = _normalize_origin(target_origin, "target_origin")
            normalized_purpose = _normal_text(purpose, "purpose")

        if entries is not None:
            if record_type is not None or record_id is not None or group_id is not None:
                raise BrokerError("provide either entries or single-record fields, not both")
            raw_entries = entries
        else:
            single: dict[str, Any] = {"record_type": record_type}
            for key, val in (
                ("record_id", record_id),
                ("credential_id", credential_id),
                ("field_id", field_id),
                ("group_id", group_id),
                ("allowed_origins", allowed_origins),
                ("allowed_purposes", allowed_purposes),
                ("is_default", is_default),
                ("matching_hints", matching_hints),
                ("display_name", display_name),
                ("name", name),
                ("origin", origin),
                ("username", username),
                ("note", note),
                ("group_label", group_label),
                ("is_primary", is_primary),
                ("category", category),
                ("sensitivity", sensitivity),
                ("provenance", provenance),
            ):
                if val is not None:
                    single[key] = val
            raw_entries = [single]

        if not isinstance(raw_entries, list) or not raw_entries:
            raise BrokerError("entries must contain 1 to 100 records")
        if len(raw_entries) > _MAX_BATCH_RECORDS:
            raise BrokerError("entries must contain 1 to 100 records")

        prepared: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []
        seen: set[tuple[str, str]] = set()
        for raw_entry in raw_entries:
            expanded = self._prepare_scope_patch_entries(raw_entry)
            for rtype, rid, normalized, current in expanded:
                pair = (rtype, rid)
                if pair in seen:
                    raise BrokerError("entries contain duplicate record ids")
                seen.add(pair)
                if not trusted_local:
                    self._authorized(
                        agent_id,
                        f"{rtype}.write",
                        rid,
                        target,
                        normalized_purpose,
                    )
                    _record_scope_allowed(
                        normalized["allowed_origins"],
                        normalized["allowed_purposes"],
                        target,
                        normalized_purpose,
                    )
                prepared.append((rtype, rid, normalized, current))

        results = []
        writes: list[tuple[str, str, dict[str, Any]]] = []
        default_financial_kinds: dict[str, str] = {}
        primary_profile_ids: set[str] = set()
        patched_financial_ids = {
            rid for rtype, rid, _, _ in prepared if rtype == "financial"
        }
        for rtype, rid, normalized, current in prepared:
            if self._same_record(current, normalized):
                status = "unchanged"
            else:
                status = "updated"
                writes.append((rtype, rid, normalized))
            if rtype == "financial" and normalized.get("is_default") is True:
                if normalized["kind"] in default_financial_kinds:
                    raise BrokerError(
                        "only one financial record per kind may set is_default=true"
                    )
                default_financial_kinds[normalized["kind"]] = rid
            if (
                rtype == "profile"
                and (normalized.get("provenance") or {}).get("is_primary") is True
            ):
                primary_profile_ids.add(rid)
            results.append(
                {
                    "record_type": rtype,
                    "record_id": rid,
                    "status": status,
                }
            )

        for kind, active_rid in default_financial_kinds.items():
            writes.extend(
                self._clear_other_default_financial_writes(
                    kind, active_rid, skip_ids=patched_financial_ids
                )
            )
        if primary_profile_ids:
            writes.extend(self._clear_other_primary_profile_writes(primary_profile_ids))

        self.store.apply_changes(
            writes,
            [],
            audits=[
                (
                    agent_id,
                    "records.scope_update",
                    "batch",
                    now_iso(),
                    {
                        "target_origin": target,
                        "purpose": normalized_purpose,
                        "records": results,
                    },
                )
            ],
        )
        updated_count = sum(1 for item in results if item["status"] == "updated")
        overall_status = "updated" if updated_count > 0 else "unchanged"
        response: dict[str, Any] = {
            "status": overall_status,
            "updated_count": updated_count,
            "records": results,
        }
        if len(prepared) == 1:
            single_type, single_id, single_norm, _ = prepared[0]
            response["record_type"] = single_type
            response["record_id"] = single_id
            response["allowed_origins"] = list(single_norm.get("allowed_origins", []))
            response["allowed_purposes"] = list(single_norm.get("allowed_purposes", []))
            if single_type == "financial":
                response["is_default"] = bool(single_norm.get("is_default", False))
        return response

    def write_records(
        self,
        agent_id: str,
        target_origin: Any = None,
        purpose: Any = None,
        confirmed: Any = None,
        entries: Any = None,
    ) -> dict[str, Any]:
        if confirmed is not True:
            raise BrokerError("confirmed must be true")
        trusted_local = self._is_trusted_local(agent_id)
        target = _normalize_origin(target_origin, "target_origin")
        purpose = _normal_text(purpose, "purpose")
        if not isinstance(entries, list) or not entries:
            raise BrokerError("entries must contain 1 to 100 records")
        if len(entries) > _MAX_BATCH_RECORDS:
            raise BrokerError("entries must contain 1 to 100 records")

        prepared: list[tuple[str, str, dict[str, Any], dict[str, Any] | None]] = []
        seen: set[tuple[str, str]] = set()
        for raw_entry in entries:
            if not isinstance(raw_entry, dict):
                raise BrokerError("each entry must be an object")
            if raw_entry.get("mode") in {"update_scope", "patch_metadata"}:
                for (
                    rtype,
                    rid,
                    patched_norm,
                    patched_curr,
                ) in self._prepare_scope_patch_entries(raw_entry):
                    pair = (rtype, rid)
                    if pair in seen:
                        raise BrokerError("entries contain duplicate record ids")
                    seen.add(pair)
                    if not trusted_local:
                        self._authorized(
                            agent_id,
                            f"{rtype}.write",
                            rid,
                            target,
                            purpose,
                        )
                        _record_scope_allowed(
                            patched_norm["allowed_origins"],
                            patched_norm["allowed_purposes"],
                            target,
                            purpose,
                        )
                    prepared.append((rtype, rid, patched_norm, patched_curr))
                continue
            record_type = _record_type(raw_entry.get("record_type"))
            record_id = _entry_record_id(raw_entry, record_type)
            pair = (record_type, record_id)
            if pair in seen:
                raise BrokerError("entries contain duplicate record ids")
            seen.add(pair)
            for key in raw_entry:
                if not isinstance(key, str):
                    raise BrokerError("entry keys must be strings")
                if key not in _RECORD_ENTRY_KEYS[record_type]:
                    if _forbidden_transient_name(key):
                        raise BrokerError(
                            "entries cannot store transient authentication material"
                        )
                    message = f"unknown {record_type} record field: {key}"
                    if record_type == "financial":
                        hint = {
                            "fields": " Pass record keys at the top level.",
                            "card_number": " Use values.card_number.",
                        }.get(key, "")
                        valid = ", ".join(sorted(_RECORD_ENTRY_KEYS[record_type]))
                        message += f".{hint} Valid fields: {valid}"
                    raise BrokerError(message)
            if record_type == "profile":
                normalized = self._prepare_profile_record(raw_entry)
                namespace = "profile"
                current = self.store.get(namespace, normalized["field_id"])
                if current:
                    current = self._profile_defaults(
                        normalized["field_id"], current
                    )
            elif record_type == "credential":
                normalized = self._prepare_credential_record(raw_entry)
                namespace = "credential"
                current = self.store.get(namespace, normalized["credential_id"])
                if current:
                    current = self._credential_defaults(
                        normalized["credential_id"], current
                    )
            else:
                normalized = self._prepare_financial_record(raw_entry)
                namespace = "financial"
                current = self.store.get(namespace, normalized["record_id"])
                if current:
                    current = self._financial_defaults(
                        normalized["record_id"], current
                    )
            if not trusted_local:
                self._authorized(
                    agent_id,
                    f"{record_type}.write",
                    record_id,
                    target,
                    purpose,
                )
                _record_scope_allowed(
                    normalized["allowed_origins"],
                    normalized["allowed_purposes"],
                    target,
                    purpose,
                )
            if current and "created_at" in current and "created_at" in normalized:
                normalized["created_at"] = current["created_at"]
            prepared.append((record_type, record_id, normalized, current))

        results = []
        writes: list[tuple[str, str, dict[str, Any]]] = []
        default_financial_kinds: dict[str, str] = {}
        written_financial_ids = {
            rid for rtype, rid, _, _ in prepared if rtype == "financial"
        }
        for record_type, record_id, normalized, current in prepared:
            if record_type == "financial" and normalized.get("is_default") is True:
                if normalized["kind"] in default_financial_kinds:
                    raise BrokerError(
                        "only one financial record per kind may set is_default=true"
                    )
                default_financial_kinds[normalized["kind"]] = record_id
            if current and self._same_record(current, normalized):
                status = "unchanged"
            else:
                status = "updated" if current else "created"
                namespace = record_type
                key = normalized.get(
                    "field_id", normalized.get("credential_id", record_id)
                )
                writes.append((namespace, key, normalized))
            results.append(
                {
                    "record_type": record_type,
                    "record_id": record_id,
                    "status": status,
                }
            )
        for kind, active_rid in default_financial_kinds.items():
            writes.extend(
                self._clear_other_default_financial_writes(
                    kind, active_rid, skip_ids=written_financial_ids
                )
            )
        self.store.apply_changes(
            writes,
            [],
            audits=[
                (
                    agent_id,
                    "records.write",
                    "batch",
                    now_iso(),
                    {
                        "target_origin": target,
                        "purpose": purpose,
                        "records": [
                            {
                                "record_type": record_type,
                                "record_id": record_id,
                                "status": next(
                                    item["status"]
                                    for item in results
                                    if item["record_type"] == record_type
                                    and item["record_id"] == record_id
                                ),
                            }
                            for record_type, record_id, _, _ in prepared
                        ],
                    },
                )
            ],
        )
        return {"records": results}

    def delete_record(self, record_type: str, record_id: str) -> None:
        """Delete one local record and revoke grants that name that record."""

        record_type = _record_type(record_type)
        record_id = _normal_identifier(record_id, "record_id")
        _validate_no_transient_name(record_id, "record_id")
        namespace = record_type
        existing = self.store.get(namespace, record_id)
        if existing is None:
            raise BrokerError(f"{record_type} record not found")

        deletes: list[tuple[str, str]] = [(namespace, record_id)]
        if record_type == "credential":
            for row in self.store.db.execute(
                "select key,value from kv where namespace='credential-handle'"
            ).fetchall():
                handle = self.store._open(row["value"])
                if handle.get("credential_id") == record_id:
                    deletes.append(("credential-handle", row["key"]))

        grant_writes: list[tuple[str, str, dict[str, Any]]] = []
        revoked_operations = {
            f"{record_type}.read",
            f"{record_type}.write",
        }
        if record_type == "credential":
            revoked_operations.add("credential.use")
        for row in self.store.db.execute(
            "select key,value from kv where namespace='grant'"
        ).fetchall():
            grant = self.store._open(row["value"])
            grant_scope = grant.get("resource_scope")
            if (
                isinstance(grant_scope, str)
                and grant_scope.lower() == record_id
                and grant.get("operation") in revoked_operations
                and not grant.get("revoked", False)
            ):
                grant["revoked"] = True
                grant_writes.append(("grant", row["key"], grant))

        self.store.apply_changes(
            grant_writes,
            deletes,
            cascade_field_references=True,
            audits=[
                (
                    "local-admin",
                    f"{record_type}.delete",
                    record_id,
                    now_iso(),
                    {"record_type": record_type, "record_id": record_id},
                )
            ],
        )

    def grant(
        self,
        agent_id: str,
        operation: str,
        resource_scope: str,
        target_origin: str | None,
        purpose: str | None,
        expires_in: int = 600,
    ) -> Grant:
        if expires_in < 1 or expires_in > 86400:
            raise BrokerError("expires_in must be between 1 and 86400 seconds")
        issued = datetime.now(UTC)
        g = Grant(
            agent_id,
            operation,
            resource_scope,
            target_origin,
            purpose,
            issued.isoformat(),
            (issued + timedelta(seconds=expires_in)).isoformat(),
        )
        self.store.put("grant", secrets.token_hex(12), g.__dict__)
        return g

    def _grant_email_scope(
        self,
        agent_id: str,
        operation: str,
        resource_scope: str,
        target_origin: str | None,
        purpose: str | None,
        expires_in: int = 600,
    ) -> Grant:
        if operation not in _EMAIL_GRANT_OPERATIONS:
            raise BrokerError("email grant operation is unsupported")
        return self.grant(
            agent_id,
            operation,
            resource_scope,
            target_origin,
            purpose,
            expires_in,
        )

    def grant_email_recipient(
        self,
        agent_id: str,
        operation: str,
        recipient: str,
        target_origin: str | None,
        purpose: str | None,
        expires_in: int = 600,
    ) -> Grant:
        """Create an email grant from an address without exposing source IDs."""

        return self._grant_email_scope(
            agent_id,
            operation,
            self.resolve_email_account(recipient),
            target_origin,
            purpose,
            expires_in,
        )

    def grant_email_all(
        self,
        agent_id: str,
        operation: str,
        target_origin: str | None,
        purpose: str | None,
        expires_in: int = 600,
    ) -> Grant:
        """Create an explicit wildcard email grant for a service.

        This is intentionally an owner-facing convenience. Runtime callers
        still identify one recipient, and the broker resolves that recipient
        to one configured mailbox before reading anything.
        """

        return self._grant_email_scope(
            agent_id,
            operation,
            "*",
            target_origin,
            purpose,
            expires_in,
        )

    def create_agent(self, agent_id: str) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        self.store.put(
            "agent",
            agent_id,
            {
                "agent_id": agent_id,
                "token_hash": token_hash,
                "created_at": now_iso(),
                "revoked": False,
            },
        )
        return token

    def enable_trusted_local(self, agent_id: str) -> None:
        """Mark a Keychain-paired local service as trusted for local reads and confirmed writes.

        Local services authenticate with a token recovered from the operating
        system credential store.  That pairing is the owner's installation
        decision, so requiring a second, expiring per-record grant for every
        read or user-confirmed write makes the installed skill unusable.
        Keep explicit ``confirmed=True`` checks, validation, audit logging,
        agent revocation, and non-trusted/remote grant enforcement intact.
        """

        item = self.store.get("agent", agent_id)
        if item is None:
            raise AuthorizationError("unknown agent identity")
        if item.get("revoked", False):
            raise AuthorizationError("agent identity is revoked")
        if not item.get("trusted_local", False):
            item["trusted_local"] = True
            self.store.put("agent", agent_id, item)

    def _is_trusted_local(self, agent_id: str) -> bool:
        item = self.store.get("agent", agent_id)
        return bool(
            item
            and item.get("trusted_local", False)
            and not item.get("revoked", False)
            and str(agent_id).startswith("service:")
        )

    def _read_context(
        self,
        agent_id: str,
        target_origin: str | None,
        purpose: str | None,
    ) -> tuple[str, str]:
        """Normalize optional context for trusted local reads.

        Local services already authenticated through Keychain do not need to
        manufacture a target-form scope just to read a saved value. Keep the
        context in provenance, while preserving the old required arguments for
        grant-based and remote agents.
        """

        if not target_origin or not purpose:
            if not self._is_trusted_local(agent_id):
                raise BrokerError("target_origin and purpose are required")
            return "local://agent-autofill", "local-read"
        return _normalize_origin(target_origin, "target_origin"), _normal_text(
            purpose, "purpose"
        )

    def authenticate_agent(self, agent_id: str, token: str | None) -> bool:
        if not token:
            return False
        item = self.store.get("agent", agent_id)
        return bool(
            item
            and not item.get("revoked", False)
            and hmac.compare_digest(
                item["token_hash"], hashlib.sha256(token.encode()).hexdigest()
            )
        )

    def list_agents(self) -> list[dict]:
        result = []
        for row in self.store.db.execute("select key from kv where namespace='agent'"):
            item = self.store.get("agent", row["key"])
            if item:
                result.append(
                    {
                        "agent_id": item["agent_id"],
                        "created_at": item["created_at"],
                        "revoked": item.get("revoked", False),
                        "access_mode": (
                            "trusted-local-read"
                            if item.get("trusted_local", False)
                            else "grant-required"
                        ),
                    }
                )
        return result

    def revoke_agent(self, agent_id: str) -> None:
        grant_writes: list[tuple[str, str, dict[str, Any]]] = []
        for row in self.store.db.execute(
            "select key,value from kv where namespace='grant'"
        ).fetchall():
            d = self.store._open(row["value"])
            if d["agent_id"] == agent_id:
                d["revoked"] = True
                grant_writes.append(("grant", row["key"], d))
        item = self.store.get("agent", agent_id)
        if item:
            item["revoked"] = True
            grant_writes.append(("agent", agent_id, item))
        self.store.apply_changes(grant_writes, [])

    def list_grants(self) -> list[dict]:
        result = []
        for row in self.store.db.execute(
            "select key,value from kv where namespace='grant'"
        ):
            grant = self.store._open(row["value"])
            result.append(
                {"grant_id": row["key"], **grant, "active": Grant(**grant).active()}
            )
        return result

    def _authorized(
        self, agent_id, operation, resource, origin=None, purpose=None
    ) -> Grant:
        if (
            operation in _TRUSTED_LOCAL_READ_OPERATIONS
            and self._is_trusted_local(agent_id)
        ):
            issued = datetime.now(UTC)
            return Grant(
                agent_id,
                operation,
                "*",
                None,
                None,
                issued.isoformat(),
                "9999-12-31T23:59:59+00:00",
            )
        rows = self.store.db.execute(
            "select value from kv where namespace='grant'"
        ).fetchall()
        for row in rows:
            d = self.store._open(row["value"])
            if (
                d["agent_id"] == agent_id
                and d["operation"] == operation
                and d["resource_scope"] in ("*", resource)
                and (
                    d["target_origin"] is None
                    or _origin_matches(d["target_origin"], origin)
                )
                and d["purpose"] in (None, purpose)
                and Grant(**d).active()
            ):
                return Grant(**d)
        raise AuthorizationError(f"no active grant for {operation}:{resource}")
