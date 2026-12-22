# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Financial record and payment card mixin for Broker."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from .handles import Handles, validate_delivery
from .models import Grant, now_iso
from .service_scope import (
    _MAX_SCOPE_ITEMS,
    _MAX_TEXT_LENGTH,
    BrokerError,
    _contains_raw_financial_number,
    _entry_record_id,
    _metadata_page,
    _normal_field_id,
    _normal_identifier,
    _normal_text,
    _record_scope_allowed,
    _safe_provenance,
    _scope_origins,
    _scope_purposes,
    _validate_no_transient_name,
)
from .storage import Store

_FINANCIAL_KINDS = {
    "payment_card",
    "bank_account",
    "financial_account",
    "custom_financial",
}

_SAFE_HINT_KEYS = {
    "account_last4",
    "aliases",
    "country",
    "currency",
    "expiration_month",
    "expiration_year",
    "hint",
    "institution",
    "last4",
    "network",
    "nickname",
}

_FINANCIAL_RESERVED_FIELDS = {
    "allowed_origins",
    "allowed_purposes",
    "created_at",
    "display_name",
    "is_default",
    "kind",
    "matching_hints",
    "provenance",
    "record_id",
    "sensitivity",
    "updated_at",
    "values",
}

def _normalize_payment_card_number(value: Any) -> str:
    """Normalize a payment-card number without ever including it in errors."""

    if not isinstance(value, str):
        raise BrokerError("card number must be a string")
    result = re.sub(r"[\s-]+", "", value)
    if not re.fullmatch(r"\d{12,19}", result):
        raise BrokerError("card number must contain 12 to 19 digits")
    return result

def _normalize_card_expiration_month(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"(?:0?[1-9]|1[0-2])", value):
        raise BrokerError("expiration month must be 1 to 12")
    return str(int(value)).zfill(2)

def _normalize_card_expiration_year(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}", value):
        raise BrokerError("expiration year must contain four digits")
    return value

def _normalize_card_security_code(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"\d{3,4}", value):
        raise BrokerError("security code must contain 3 or 4 digits")
    return value

def _normalize_additional_security_code(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"\d{3}", value):
        raise BrokerError("additional security code must contain 3 digits")
    return value


class _FinancialMixin:
    if TYPE_CHECKING:
        handles: Handles
        store: Store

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

    @staticmethod
    def _matching_hints(
        values: dict[str, str], supplied: Any
    ) -> dict[str, str]:
        if supplied is not None and not isinstance(supplied, dict):
            raise BrokerError("matching_hints must be an object")
        result: dict[str, str] = {}
        for raw_key, raw_value in (supplied or {}).items():
            key = _normal_field_id(raw_key, "matching hint")
            if key not in _SAFE_HINT_KEYS:
                raise BrokerError(
                    f"matching_hints contains an unsupported key: {key}"
                )
            if key in {"last4", "account_last4"}:
                if not isinstance(raw_value, str) or not re.fullmatch(
                    r"\d{4}", raw_value
                ):
                    raise BrokerError("matching hint last4 must contain four digits")
                result[key] = raw_value
            elif key == "expiration_month":
                if not isinstance(raw_value, str) or not re.fullmatch(
                    r"(?:0?[1-9]|1[0-2])", raw_value
                ):
                    raise BrokerError(
                        "matching hint expiration_month must be 1 to 12"
                    )
                result[key] = str(int(raw_value)).zfill(2)
            elif key == "expiration_year":
                if not isinstance(raw_value, str) or not re.fullmatch(
                    r"\d{4}", raw_value
                ):
                    raise BrokerError(
                        "matching hint expiration_year must contain four digits"
                    )
                result[key] = raw_value
            elif key == "aliases" and isinstance(raw_value, list):
                parts = [
                    _normal_text(item, "matching hint", required=False)
                    for item in raw_value
                ]
                hint_value = ", ".join(part for part in parts if part)
                if re.search(r"\d{8,}", hint_value):
                    raise BrokerError(
                        "matching hint cannot contain a raw financial number"
                    )
                result[key] = hint_value
            else:
                hint_value = _normal_text(
                    raw_value, "matching hint", required=False
                )
                if re.search(r"\d{8,}", hint_value):
                    raise BrokerError(
                        "matching hint cannot contain a raw financial number"
                    )
                result[key] = hint_value

        candidates = (
            ("last4", "card_number"),
            ("account_last4", "account_number"),
            ("account_last4", "bank_account_number"),
        )
        for hint_key, value_key in candidates:
            raw_value = values.get(value_key)
            if (
                hint_key not in result
                and isinstance(raw_value, str)
                and len(re.sub(r"\D", "", raw_value)) >= 4
            ):
                digits = re.sub(r"\D", "", raw_value)
                result[hint_key] = digits[-4:]
                break
        if "expiration_month" not in result:
            month = values.get("expiration_month")
            if isinstance(month, str) and re.fullmatch(r"(?:0?[1-9]|1[0-2])", month):
                result["expiration_month"] = str(int(month)).zfill(2)
        if "expiration_year" not in result:
            year = values.get("expiration_year")
            if isinstance(year, str) and re.fullmatch(r"\d{4}", year):
                result["expiration_year"] = year
        return result

    def _financial_defaults(
        self, key: str, item: dict[str, Any]
    ) -> dict[str, Any]:
        result = dict(item)
        result["record_id"] = _normal_identifier(
            result.get("record_id", key), "record_id"
        )
        _validate_no_transient_name(result["record_id"], "record_id")
        result["kind"] = _normal_text(
            result.get("kind", "custom_financial"), "financial kind"
        ).lower()
        if result["kind"] not in _FINANCIAL_KINDS:
            raise BrokerError("financial kind is unsupported")
        result.setdefault("display_name", result["record_id"])
        result.setdefault("values", {})
        if not isinstance(result["values"], dict):
            raise BrokerError("financial values must be an object")
        normalized_values: dict[str, str] = {}
        for raw_key, raw_value in result["values"].items():
            field_id = _normal_field_id(raw_key, "financial field id")
            _validate_no_transient_name(field_id, "financial field id")
            if field_id in _FINANCIAL_RESERVED_FIELDS:
                raise BrokerError("financial field id is reserved")
            if not isinstance(raw_value, str):
                raise BrokerError("financial values must contain strings")
            if len(raw_value) > _MAX_TEXT_LENGTH:
                raise BrokerError("financial value is too long")
            normalized_values[field_id] = raw_value
        result["values"] = normalized_values
        result["matching_hints"] = self._matching_hints(
            result["values"], result.get("matching_hints")
        )
        result["allowed_origins"] = _scope_origins(
            result.get("allowed_origins"), "allowed_origins"
        )
        result["allowed_purposes"] = _scope_purposes(
            result.get("allowed_purposes"), "allowed_purposes"
        )
        result["is_default"] = bool(result.get("is_default", False))
        result["sensitivity"] = "financial"
        result["provenance"] = _safe_provenance(
            result.get("provenance"), default_source="local-financial-vault"
        )
        result.setdefault("created_at", result.get("updated_at", now_iso()))
        result.setdefault("updated_at", result["created_at"])
        return result

    def _prepare_financial_record(self, entry: dict[str, Any]) -> dict[str, Any]:
        record_id = _entry_record_id(entry, "financial")
        kind = _normal_text(entry.get("kind"), "financial kind").lower()
        if kind not in _FINANCIAL_KINDS:
            raise BrokerError("financial kind is unsupported")
        display_name = _normal_text(entry.get("display_name"), "display_name")
        if _contains_raw_financial_number(display_name):
            raise BrokerError("display_name cannot contain a raw financial number")
        raw_values = entry.get("values")
        if not isinstance(raw_values, dict) or not raw_values:
            raise BrokerError("financial values must be a non-empty object")
        if len(raw_values) > _MAX_SCOPE_ITEMS:
            raise BrokerError("financial values contain too many fields")
        values: dict[str, str] = {}
        for raw_key, raw_value in raw_values.items():
            field_id = _normal_field_id(raw_key, "financial field id")
            if field_id in values:
                raise BrokerError("financial values contain duplicate fields")
            _validate_no_transient_name(field_id, "financial field id")
            if field_id in _FINANCIAL_RESERVED_FIELDS:
                raise BrokerError("financial field id is reserved")
            if not isinstance(raw_value, str):
                raise BrokerError("financial values must contain strings")
            if len(raw_value) > _MAX_TEXT_LENGTH:
                raise BrokerError("financial value is too long")
            values[field_id] = raw_value
        is_default = entry.get("is_default", False)
        if not isinstance(is_default, bool):
            raise BrokerError("is_default must be a boolean")
        sensitivity = _normal_text(
            entry.get("sensitivity", "financial"), "sensitivity"
        ).lower()
        if sensitivity != "financial":
            raise BrokerError("financial sensitivity must be financial")
        return {
            "record_id": record_id,
            "kind": kind,
            "display_name": display_name,
            "values": values,
            "matching_hints": self._matching_hints(
                values, entry.get("matching_hints")
            ),
            "is_default": is_default,
            "allowed_origins": _scope_origins(
                entry.get("allowed_origins"), "allowed_origins"
            ),
            "allowed_purposes": _scope_purposes(
                entry.get("allowed_purposes"), "allowed_purposes"
            ),
            "sensitivity": "financial",
            "provenance": _safe_provenance(
                entry.get("provenance"), default_source="local-financial-vault"
            ),
            "created_at": now_iso(),
            "updated_at": now_iso(),
        }

    def _clear_other_default_financial_writes(
        self,
        kind: str,
        active_record_id: str,
        *,
        skip_ids: set[str] | None = None,
    ) -> list[tuple[str, str, dict[str, Any]]]:
        writes: list[tuple[str, str, dict[str, Any]]] = []
        excluded = (skip_ids or set()) | {active_record_id}
        for row in self.store.db.execute(
            "select key from kv where namespace='financial' order by key"
        ):
            rid = row["key"]
            if rid in excluded:
                continue
            other = self.store.get("financial", rid)
            if not other:
                continue
            other = self._financial_defaults(rid, other)
            if other["kind"] == kind and other.get("is_default") is True:
                other["is_default"] = False
                other["updated_at"] = now_iso()
                writes.append(("financial", rid, other))
        return writes

    def put_financial_record(
        self,
        record_id: str,
        kind: str,
        display_name: str,
        values: dict[str, str],
        matching_hints: dict[str, str] | None = None,
        allowed_origins: list[str] | None = None,
        allowed_purposes: list[str] | None = None,
        provenance: dict[str, Any] | None = None,
        *,
        is_default: bool = False,
    ) -> None:
        record = self._prepare_financial_record(
            {
                "record_type": "financial",
                "record_id": record_id,
                "kind": kind,
                "display_name": display_name,
                "values": values,
                "matching_hints": matching_hints,
                "is_default": is_default,
                "allowed_origins": allowed_origins,
                "allowed_purposes": allowed_purposes,
                "provenance": provenance,
            }
        )
        existing = self.store.get("financial", record["record_id"])
        if existing:
            existing = self._financial_defaults(record["record_id"], existing)
            record["created_at"] = existing.get("created_at", record["created_at"])
        writes: list[tuple[str, str, dict[str, Any]]] = [
            ("financial", record["record_id"], record)
        ]
        if record["is_default"]:
            writes.extend(
                self._clear_other_default_financial_writes(
                    record["kind"], record["record_id"]
                )
            )
        self.store.apply_changes(writes, [])

    def put_payment_card(
        self,
        record_id: str,
        display_name: str,
        card_number: str,
        expiration_month: str,
        expiration_year: str,
        security_code: str | None = None,
        additional_security_code: str | None = None,
        cardholder_name: str | None = None,
        billing_postal_code: str | None = None,
        network: str | None = None,
        allowed_origins: list[str] | None = None,
        allowed_purposes: list[str] | None = None,
        provenance: dict[str, Any] | None = None,
        *,
        hint: str | None = None,
        institution: str | None = None,
        is_default: bool = False,
    ) -> None:
        """Store a typed payment card in the encrypted financial namespace.

        This helper gives local administration a narrow card-shaped API while
        retaining the generic financial record format used by MCP callers.
        Sensitive values are accepted only in memory and are sealed by the
        store immediately; metadata listings expose only safe matching hints.
        """

        normalized_number = _normalize_payment_card_number(card_number)
        values: dict[str, str] = {
            "card_number": normalized_number,
            "expiration_month": _normalize_card_expiration_month(expiration_month),
            "expiration_year": _normalize_card_expiration_year(expiration_year),
        }
        if security_code is not None and security_code != "":
            values["security_code"] = _normalize_card_security_code(security_code)
        if additional_security_code is not None and additional_security_code != "":
            values["additional_security_code"] = _normalize_additional_security_code(
                additional_security_code
            )
        if cardholder_name is not None and cardholder_name != "":
            values["cardholder_name"] = _normal_text(
                cardholder_name, "cardholder name"
            )
        if billing_postal_code is not None and billing_postal_code != "":
            values["billing_postal_code"] = _normal_text(
                billing_postal_code, "billing postal code"
            )

        hints_dict: dict[str, str] = {}
        if network is not None and network != "":
            hints_dict["network"] = _normal_text(network, "card network")
        if hint is not None and hint != "":
            hints_dict["hint"] = _normal_text(hint, "card hint")
        if institution is not None and institution != "":
            hints_dict["institution"] = _normal_text(institution, "card institution")
        self.put_financial_record(
            record_id=record_id,
            kind="payment_card",
            display_name=display_name,
            values=values,
            matching_hints=hints_dict or None,
            allowed_origins=allowed_origins,
            allowed_purposes=allowed_purposes,
            provenance=provenance,
            is_default=is_default,
        )

    def list_financial_records(
        self,
        *,
        kind: str | None = None,
        query: str | None = None,
        is_default: bool | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List bounded financial metadata without stored values."""

        return _metadata_page(
            self._iter_financial_records(
                kind=kind, query=query, is_default=is_default
            ),
            limit,
            offset,
        )

    def _iter_financial_records(
        self, *, kind=None, query=None, card_suffix=None, is_default=None
    ):
        if is_default is not None and not isinstance(is_default, bool):
            raise BrokerError("is_default must be a boolean")
        normalized_kind = (
            _normal_text(kind, "financial kind").casefold()
            if kind is not None
            else None
        )
        normalized_query = (
            _normal_text(query, "query").casefold() if query is not None else None
        )
        items_out: list[dict[str, Any]] = []
        for row in self.store.db.execute(
            "select key from kv where namespace='financial' order by key"
        ):
            item = self.store.get("financial", row["key"])
            if not item:
                continue
            item = self._financial_defaults(row["key"], item)
            if is_default is not None and bool(item.get("is_default", False)) is not is_default:
                continue
            if card_suffix is not None:
                number = re.sub(r"[ -]", "", item["values"].get("card_number", ""))
                if (item["kind"] != "payment_card"
                        or not re.fullmatch(r"[0-9]{12,19}", number)
                        or not number.endswith(card_suffix)):
                    continue
            metadata = {
                "record_id": item["record_id"],
                "kind": item["kind"],
                "display_name": item["display_name"],
                "field_ids": sorted(item["values"]),
                "matching_hints": dict(item["matching_hints"]),
                "is_default": bool(item.get("is_default", False)),
                "allowed_origins": list(item["allowed_origins"]),
                "allowed_purposes": list(item["allowed_purposes"]),
                "sensitivity": "financial",
                "provenance": _safe_provenance(
                    item.get("provenance"),
                    default_source="local-financial-vault",
                ),
                "created_at": item["created_at"],
                "updated_at": item["updated_at"],
            }
            if (
                normalized_kind is not None
                and metadata["kind"].casefold() != normalized_kind
            ):
                continue
            if normalized_query is not None:
                hints_map = metadata.get("matching_hints") or {}
                searchable = " ".join(
                    [
                        *(
                            str(metadata.get(key, ""))
                            for key in ("record_id", "kind", "display_name", "field_ids")
                        ),
                        *(str(val) for val in hints_map.values()),
                        str((metadata.get("provenance") or {}).get("hint", "")),
                    ]
                ).casefold()
                if normalized_query not in searchable:
                    continue
            items_out.append(metadata)
        items_out.sort(
            key=lambda entry: (
                0 if entry.get("is_default") else 1,
                entry["record_id"],
            )
        )
        yield from items_out

    def match_financial_records(
        self,
        *,
        kind: str | None = None,
        matching_hints: dict[str, str] | None = None,
        card_suffix: str | None = None,
        query: str | None = None,
        is_default: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Return metadata-only financial records matching safe card hints.

        This supports deterministic selection when a wallet contains duplicate
        cards or multiple expiration dates. An optional four- or five-digit
        suffix is compared inside the vault; stored values are never returned.
        Retrieving card fields still requires an authenticated, scoped read.
        """

        normalized_kind = None
        if kind is not None:
            normalized_kind = _normal_text(kind, "financial kind").lower()
            if normalized_kind not in _FINANCIAL_KINDS:
                raise BrokerError("financial kind is unsupported")
        if card_suffix is not None:
            if not isinstance(card_suffix, str) or not re.fullmatch(r"[0-9]{4,5}", card_suffix):
                raise BrokerError("card_suffix must contain four or five digits")
            if normalized_kind not in (None, "payment_card"):
                raise BrokerError("card_suffix is only supported for payment cards")
        requested = self._matching_hints(
            {}, matching_hints
        )
        records = self._iter_financial_records(
            kind=normalized_kind,
            query=query,
            card_suffix=card_suffix,
            is_default=is_default,
        )
        result = []
        for item in records:
            if normalized_kind and item["kind"] != normalized_kind:
                continue
            available = item.get("matching_hints", {})
            if all(
                str(available.get(key, "")).casefold() == str(value).casefold()
                for key, value in requested.items()
            ):
                result.append(item)
        return result

    def request_financial_fields(
        self,
        agent_id: str,
        record_id: str,
        field_ids: list[str],
        target_origin: str | None = None,
        purpose: str | None = None,
        delivery: str = "direct",
    ) -> dict[str, Any]:
        validate_delivery(delivery, target_origin, purpose)
        record_id = _normal_identifier(record_id, "record_id")
        target, purpose = self._read_context(agent_id, target_origin, purpose)
        self._authorized(agent_id, "financial.read", record_id, target, purpose)
        item = self.store.get("financial", record_id)
        if item is None:
            raise BrokerError("financial record not found")
        item = self._financial_defaults(record_id, item)
        requested = self._requested_fields(field_ids, "field_ids")
        for field_id in requested:
            if field_id not in item["values"]:
                raise BrokerError(f"unknown financial field: {field_id}")
        _record_scope_allowed(
            item["allowed_origins"],
            item["allowed_purposes"],
            target,
            purpose,
            trusted_local=self._is_trusted_local(agent_id),
        )
        result = {field_id: item["values"][field_id] for field_id in requested}
        result["provenance"] = self._read_provenance(
            item,
            "local-financial-vault",
            record_id,
            target,
            purpose,
        )
        self.store.audit(
            agent_id,
            "financial.read",
            record_id,
            now_iso(),
            {
                "field_ids": requested,
                "target_origin": target,
                "purpose": purpose,
            },
        )
        if delivery == "fmu":
            del result["provenance"]
            return self.handles.issue(target, result)
        return result
