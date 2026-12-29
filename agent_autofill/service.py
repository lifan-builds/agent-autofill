# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Local-first personal information broker facade."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from .form_cache import MISS, MISMATCH, FormCache, descriptor, fingerprint, store_revision
from .form_classify import _field_semantics
from .form_memory import (
    _CHROME_FIELD_SEMANTICS,
    build_group_summary,
    effective_form_field_label,
    is_ephemeral_locator_uid,
    masked_recipient_initials,
    normalize_form_label,
    profile_group_id,
    safe_country_code,
    safe_state_code,
)
from .form_memory import (
    match_form_fields as _match_form_fields,
)
from .handles import Handles
from .models import EmailMessage, TextMessage, now_iso
from .service_credentials import (
    _CREDENTIAL_FIELDS,
    _CREDENTIAL_FILL_MODES,
    _PASSWORD_AMBIGUOUS_CHARS,
    _PASSWORD_DEFAULT_LENGTH,
    _PASSWORD_DEFAULT_SYMBOLS,
    _PASSWORD_DIGITS,
    _PASSWORD_LOWERCASE,
    _PASSWORD_MAX_LENGTH,
    _PASSWORD_MIN_LENGTH,
    _PASSWORD_UPPERCASE,
    _CredentialMixin,
    generate_strong_password,
)
from .service_financial import (
    _FINANCIAL_KINDS,
    _FINANCIAL_RESERVED_FIELDS,
    _SAFE_HINT_KEYS,
    _FinancialMixin,
    _normalize_additional_security_code,
    _normalize_card_expiration_month,
    _normalize_card_expiration_year,
    _normalize_card_security_code,
    _normalize_payment_card_number,
)
from .service_otp import (
    _MESSAGES_OTP_ORIGIN_POLICIES,
    _OTP_ORIGIN_POLICIES,
    _OTP_SENDER_DOMAINS,
    _SMS_OTP_BRAND_ALIASES,
    _extract_auth_codes,
    _extract_email_auth_codes,
    _extract_labeled_auth_codes,
    _extract_unlabeled_auth_codes,
    _extract_webotp_bindings,
    _messages_otp_matches_target,
    _normalize_code_digits,
    _normalize_messages_otp_origin_policy,
    _normalize_otp_origin_policy,
    _normalize_otp_text,
    _otp_sender_matches,
    _OtpMixin,
)
from .service_scope import (
    _EMAIL_GRANT_OPERATIONS,
    _FORBIDDEN_PROFILE_CATEGORIES,
    _FORBIDDEN_PROVENANCE_PARTS,
    _FORBIDDEN_SCOPE_PATCH_SECRET_KEYS,
    _FORBIDDEN_SENSITIVE_PARTS,
    _FORBIDDEN_TRANSIENT_PARTS,
    _FORM_MAPPING_NAMESPACE,
    _FORM_MAPPING_OUTCOMES,
    _MAX_BATCH_RECORDS,
    _MAX_FIELD_ID_LENGTH,
    _MAX_RECORD_ID_LENGTH,
    _MAX_SCOPE_ITEMS,
    _MAX_TEXT_LENGTH,
    _PROFILE_METADATA_FIELDS,
    _RECORD_ENTRY_KEYS,
    _RECORD_TYPES,
    _SCOPE_PATCH_KEYS,
    _TRUSTED_LOCAL_READ_OPERATIONS,
    AuthCodeError,
    AuthorizationError,
    BrokerError,
    CredentialUseError,
    _bounded_limit,
    _contains_raw_financial_number,
    _credential_scope_allowed,
    _entry_record_id,
    _forbidden_sensitive_name,
    _forbidden_transient_name,
    _matches_forbidden_parts,
    _message_received_at,
    _metadata_page,
    _normal_field_id,
    _normal_identifier,
    _normal_text,
    _normalize_origin,
    _normalize_snake_case,
    _origin_hostname,
    _origin_matches,
    _profile_scalar,
    _record_scope_allowed,
    _record_type,
    _registrable_domain,
    _registrable_domains_match,
    _safe_provenance,
    _scope_origins,
    _scope_purposes,
    _ScopeMixin,
    _sso_subdomain_rank,
    _validate_no_transient_name,
)
from .storage import Store

__all__ = [
    "AuthCodeError",
    "AuthorizationError",
    "Broker",
    "BrokerError",
    "CredentialUseError",
    "_CREDENTIAL_FIELDS",
    "_CREDENTIAL_FILL_MODES",
    "_EMAIL_GRANT_OPERATIONS",
    "_FINANCIAL_KINDS",
    "_FINANCIAL_RESERVED_FIELDS",
    "_FORBIDDEN_PROFILE_CATEGORIES",
    "_FORBIDDEN_PROVENANCE_PARTS",
    "_FORBIDDEN_SCOPE_PATCH_SECRET_KEYS",
    "_FORBIDDEN_SENSITIVE_PARTS",
    "_FORBIDDEN_TRANSIENT_PARTS",
    "_FORM_MAPPING_NAMESPACE",
    "_FORM_MAPPING_OUTCOMES",
    "_MAX_BATCH_RECORDS",
    "_MAX_FIELD_ID_LENGTH",
    "_MAX_RECORD_ID_LENGTH",
    "_MAX_SCOPE_ITEMS",
    "_MAX_TEXT_LENGTH",
    "_MESSAGES_OTP_ORIGIN_POLICIES",
    "_OTP_ORIGIN_POLICIES",
    "_OTP_SENDER_DOMAINS",
    "_PASSWORD_AMBIGUOUS_CHARS",
    "_PASSWORD_DEFAULT_LENGTH",
    "_PASSWORD_DEFAULT_SYMBOLS",
    "_PASSWORD_DIGITS",
    "_PASSWORD_LOWERCASE",
    "_PASSWORD_MAX_LENGTH",
    "_PASSWORD_MIN_LENGTH",
    "_PASSWORD_UPPERCASE",
    "_PROFILE_METADATA_FIELDS",
    "_RECORD_ENTRY_KEYS",
    "_RECORD_TYPES",
    "_SAFE_HINT_KEYS",
    "_SCOPE_PATCH_KEYS",
    "_SMS_OTP_BRAND_ALIASES",
    "_TRUSTED_LOCAL_READ_OPERATIONS",
    "_bounded_limit",
    "_contains_raw_financial_number",
    "_credential_scope_allowed",
    "_entry_record_id",
    "_extract_auth_codes",
    "_extract_email_auth_codes",
    "_extract_labeled_auth_codes",
    "_extract_unlabeled_auth_codes",
    "_extract_webotp_bindings",
    "_forbidden_sensitive_name",
    "_forbidden_transient_name",
    "_matches_forbidden_parts",
    "_message_received_at",
    "_messages_otp_matches_target",
    "_metadata_page",
    "_normal_field_id",
    "_normal_identifier",
    "_normal_text",
    "_normalize_additional_security_code",
    "_normalize_card_expiration_month",
    "_normalize_card_expiration_year",
    "_normalize_card_security_code",
    "_normalize_code_digits",
    "_normalize_messages_otp_origin_policy",
    "_normalize_origin",
    "_normalize_otp_origin_policy",
    "_normalize_otp_text",
    "_normalize_payment_card_number",
    "_normalize_snake_case",
    "_origin_hostname",
    "_origin_matches",
    "_otp_sender_matches",
    "_profile_scalar",
    "_record_scope_allowed",
    "_record_type",
    "_registrable_domain",
    "_registrable_domains_match",
    "_safe_provenance",
    "_scope_origins",
    "_scope_purposes",
    "_sso_subdomain_rank",
    "_validate_no_transient_name",
    "generate_strong_password",
    "now_iso",
]


class Broker(_OtpMixin, _FinancialMixin, _CredentialMixin, _ScopeMixin):
    def __init__(self, store: Store | None = None, *, emit_star_hint: bool = True):
        self.store = store or Store()
        self._emit_star_hint = emit_star_hint
        self.handles = Handles()
        self._form_cache = FormCache()
        self.email: dict[str, list[EmailMessage]] = {}
        self.texts: list[TextMessage] = []
        self.email_adapters: dict[str, object] = {}
        self.unavailable_email_sources: set[str] = set()
        self.removed_email_sources: set[str] = set()
        self.message_adapters: dict[str, object] = {}
        self.sources: dict[str, dict] = {}
        for row in self.store.db.execute("select key from kv where namespace='source'"):
            item = self.store.get("source", row["key"])
            if item:
                self.sources[row["key"]] = item

    def add_source(self, source_id: str, kind: str, label: str) -> None:
        self.removed_email_sources.discard(source_id)
        self.sources[source_id] = {"source_id": source_id, "kind": kind, "label": label}
        self.store.put("source", source_id, self.sources[source_id])

    def register_email_adapter(
        self, account_id: str, adapter: object, label: str | None = None
    ) -> None:
        self.email_adapters[account_id] = adapter
        self.unavailable_email_sources.discard(account_id)
        self.removed_email_sources.discard(account_id)
        self.add_source(account_id, "email", label or account_id)

    def mark_email_unavailable(self, account_id: str) -> None:
        """Keep a saved source visible while refusing unbacked reads."""

        self.email_adapters.pop(account_id, None)
        self.unavailable_email_sources.add(account_id)

    def register_message_adapter(
        self, source_id: str, adapter: object, label: str | None = None
    ) -> None:
        self.message_adapters[source_id] = adapter
        self.add_source(source_id, "messages", label or source_id)

    def remove_source(self, source_id: str) -> None:
        grant_writes: list[tuple[str, str, dict[str, Any]]] = []
        for row in self.store.db.execute(
            "select key,value from kv where namespace='grant'"
        ).fetchall():
            grant = self.store._open(row["value"])
            if grant["resource_scope"] == source_id:
                grant["revoked"] = True
                grant_writes.append(("grant", row["key"], grant))
        self.store.apply_changes(
            grant_writes,
            [("source", source_id), ("connection", source_id)],
        )
        # Keep a tombstone even when the persisted source was unavailable and
        # no adapter was reconstructed. This prevents stale in-memory fallback
        # messages from becoming readable again after removal.
        self.removed_email_sources.add(source_id)
        self.sources.pop(source_id, None)
        self.email_adapters.pop(source_id, None)
        self.unavailable_email_sources.discard(source_id)
        self.message_adapters.pop(source_id, None)

    def put_profile(
        self,
        field_id: str,
        category: str,
        display_name: str,
        value,
        sensitivity: str = "normal",
        allowed_origins: list[str] | None = None,
        allowed_purposes: list[str] | None = None,
        provenance: dict[str, Any] | None = None,
        persona: str | None = None,
    ) -> None:
        record = self._prepare_profile_record(
            {
                "record_type": "profile",
                "persona": persona,
                "record_id": field_id,
                "category": category,
                "display_name": display_name,
                "value": value,
                "sensitivity": sensitivity,
                "allowed_origins": allowed_origins,
                "allowed_purposes": allowed_purposes,
                "provenance": provenance,
            }
        )
        self.store.put("profile", record["field_id"], record)

    def list_sources(
        self,
        *,
        kind: str | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List bounded source metadata, optionally narrowed by kind or text."""

        normalized_kind = (
            _normal_text(kind, "kind").casefold() if kind is not None else None
        )
        normalized_query = (
            _normal_text(query, "query").casefold() if query is not None else None
        )
        rows = []
        for item in self.sources.values():
            item_kind = str(item.get("kind", "")).casefold()
            searchable = " ".join(
                str(item.get(key, "")) for key in ("source_id", "kind", "label")
            ).casefold()
            if normalized_kind is not None and item_kind != normalized_kind:
                continue
            if normalized_query is not None and normalized_query not in searchable:
                continue
            rows.append(dict(item))
        return rows[: _bounded_limit(limit)]

    def list_profile_fields(
        self,
        *,
        category: str | None = None,
        query: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List bounded profile metadata without returning stored values."""

        return _metadata_page(self._iter_profile_fields(category=category, query=query), limit, offset)

    def _iter_profile_fields(self, *, category=None, query=None):
        normalized_category = (
            _normal_text(category, "category").casefold()
            if category is not None
            else None
        )
        normalized_query = (
            _normal_text(query, "query").casefold() if query is not None else None
        )
        for row in self.store.db.execute(
            "select key from kv where namespace='profile' order by key"
        ):
            item = self.store.get("profile", row["key"])
            if not item:
                continue
            item = self._profile_defaults(row["key"], item)
            metadata = {
                key: item[key]
                for key in _PROFILE_METADATA_FIELDS
                if key in item
            }
            if (
                normalized_category is not None
                and str(metadata.get("category", "")).casefold()
                != normalized_category
            ):
                continue
            if normalized_query is not None:
                prov = metadata.get("provenance") or {}
                searchable = " ".join(
                    [
                        *(
                            str(metadata.get(key, ""))
                            for key in ("field_id", "display_name", "category")
                        ),
                        str(prov.get("hint", "")),
                        str(prov.get("group_label", "")),
                    ]
                ).casefold()
                if normalized_query not in searchable:
                    continue
            yield metadata

    def list_profile_groups(self) -> list[dict[str, Any]]:
        """List metadata-only groups with bounded disambiguation summaries."""

        raw_items_by_id: dict[str, dict[str, Any]] = {}
        for row in self.store.db.execute(
            "select key from kv where namespace='profile' order by key"
        ):
            item = self.store.get("profile", row["key"])
            if item:
                raw_items_by_id[row["key"]] = self._profile_defaults(row["key"], item)

        confirmed_bundles_by_fid: dict[str, dict[str, Any]] = {}
        self_emails: set[str] = set()
        self_name_pairs: set[tuple[str, str]] = set()
        self_full_names: set[str] = set()

        for ctx_row in self.store.db.execute(
            "select key from kv where namespace='context' and key like 'bundle:%' order by key"
        ):
            bundle = self.store.get("context", ctx_row["key"])
            if (
                not isinstance(bundle, dict)
                or bundle.get("authority") != "confirmed"
                or not isinstance(bundle.get("field_versions"), dict)
            ):
                continue
            field_versions = bundle["field_versions"]
            if not field_versions or not all(
                raw_items_by_id.get(fid, {}).get("updated_at") == ver
                for fid, ver in field_versions.items()
            ):
                continue
            data = bundle.get("data", {})
            if not isinstance(data, dict):
                data = {}
            meaning = {
                "bundle_id": bundle.get("id", ctx_row["key"]),
                "subject": data.get("subject", "unknown"),
                "role": data.get("role", "unknown"),
                "currentness": data.get("currentness", "unknown"),
                "title": data.get("title", ""),
            }
            for fid in field_versions:
                if fid not in confirmed_bundles_by_fid or str(ctx_row["key"]).startswith(
                    "bundle:review_"
                ):
                    confirmed_bundles_by_fid[fid] = meaning
            if data.get("subject") == "self":
                fields_map = data.get("fields")
                if isinstance(fields_map, dict):
                    fn_id = fields_map.get("first_name")
                    ln_id = fields_map.get("last_name")
                    nm_id = fields_map.get("name") or fields_map.get("full_name")
                    em_id = fields_map.get("email")
                    fn_item = raw_items_by_id.get(fn_id, {}) if isinstance(fn_id, str) else {}
                    ln_item = raw_items_by_id.get(ln_id, {}) if isinstance(ln_id, str) else {}
                    nm_item = raw_items_by_id.get(nm_id, {}) if isinstance(nm_id, str) else {}
                    em_item = raw_items_by_id.get(em_id, {}) if isinstance(em_id, str) else {}
                    fn_val = str(fn_item.get("value") or "").strip().casefold()
                    ln_val = str(ln_item.get("value") or "").strip().casefold()
                    nm_val = normalize_form_label(nm_item.get("value") or "")
                    em_val = str(em_item.get("value") or "").strip().casefold()
                    if fn_val and ln_val:
                        self_name_pairs.add((fn_val, ln_val))
                        self_full_names.add(normalize_form_label(f"{fn_val} {ln_val}"))
                    if nm_val:
                        self_full_names.add(nm_val)
                    if em_val and "@" in em_val:
                        self_emails.add(em_val)

        # Also extract self identity signals from standalone local-profile records.
        local_fn = ""
        local_ln = ""
        for item in raw_items_by_id.values():
            raw_prov = item.get("provenance")
            item_prov: dict[str, Any] = raw_prov if isinstance(raw_prov, dict) else {}
            if item_prov.get("source") == "chrome-structured-address":
                continue
            val = item.get("value")
            if not isinstance(val, str) or not val.strip():
                continue
            label_norm = normalize_form_label(item.get("display_name") or item.get("field_id") or "")
            fid_norm = normalize_form_label(item.get("field_id") or "")
            if label_norm in {"email", "email address"} or fid_norm in {"email", "email address"}:
                if "@" in val:
                    self_emails.add(val.strip().casefold())
            elif label_norm in {"first name", "given name"} or fid_norm in {"first name", "given name"}:
                local_fn = val.strip().casefold()
            elif label_norm in {"last name", "family name", "surname"} or fid_norm in {"last name", "family name", "surname"}:
                local_ln = val.strip().casefold()
            elif label_norm in {"full name", "name"} or fid_norm in {"full name", "name"}:
                self_full_names.add(normalize_form_label(val))
        if local_fn and local_ln:
            self_name_pairs.add((local_fn, local_ln))
            self_full_names.add(normalize_form_label(f"{local_fn} {local_ln}"))

        groups: dict[str, dict[str, Any]] = {}
        group_raw_items: dict[str, list[dict[str, Any]]] = {}
        for item in raw_items_by_id.values():
            provenance = item.get("provenance")
            if not isinstance(provenance, dict):
                provenance = {}
            profile_id = provenance.get("source_profile_id")
            source_key = provenance.get("source_guid") or provenance.get(
                "source_guid_hash"
            )
            if isinstance(profile_id, str) and isinstance(source_key, str):
                source = provenance.get("source", "chrome-structured-address")
            else:
                source = provenance.get("source", "local-profile")
            group_id = profile_group_id(item)
            group = groups.setdefault(
                group_id,
                {
                    "group_id": group_id,
                    **({"persona": item["persona"]} if item.get("persona") else {}),
                    "source": source,
                    "source_profile_id": profile_id,
                    "field_ids": [],
                    "field_types": [],
                    "fields_by_type": {},
                },
            )
            group["field_ids"].append(item["field_id"])
            field_type = provenance.get("field_type") or item.get("display_name")
            if isinstance(field_type, str) and field_type not in group["field_types"]:
                group["field_types"].append(field_type)
            if isinstance(field_type, str) and field_type and field_type not in group["fields_by_type"]:
                group["fields_by_type"][field_type] = item["field_id"]
            group_raw_items.setdefault(group_id, []).append(item)

        for group_id, group in groups.items():
            group["field_ids"].sort()
            group["field_types"].sort()
            group["fields_by_type"] = dict(sorted(group["fields_by_type"].items()))
            group["field_count"] = len(group["field_ids"])
            is_chrome_group = group["source"] == "chrome-structured-address"
            group["needs_selection"] = is_chrome_group and group["field_count"] > 1
            if group["needs_selection"]:
                group["selection_reason"] = (
                    "Choose this address group by meaning (for example home, work, "
                    "origin, or destination) before filling a form."
                )
            else:
                group["selection_reason"] = None

            review_bundle = self.store.get("context", f"bundle:review_{group_id}")
            confirmed_meaning: dict[str, Any] | None = None
            if (
                isinstance(review_bundle, dict)
                and review_bundle.get("authority") == "confirmed"
                and isinstance(review_bundle.get("field_versions"), dict)
                and all(
                    raw_items_by_id.get(fid, {}).get("updated_at") == ver
                    for fid, ver in review_bundle["field_versions"].items()
                )
            ):
                data = review_bundle.get("data", {})
                confirmed_meaning = {
                    "bundle_id": review_bundle.get("id"),
                    "subject": data.get("subject", "unknown"),
                    "role": data.get("role", "unknown"),
                    "currentness": data.get("currentness", "unknown"),
                    "title": data.get("title", ""),
                }
            else:
                for fid in group["field_ids"]:
                    if fid in confirmed_bundles_by_fid:
                        confirmed_meaning = dict(confirmed_bundles_by_fid[fid])
                        break
            if confirmed_meaning is not None:
                group["confirmed_meaning"] = confirmed_meaning

            group_items = group_raw_items.get(group_id, [])
            explicit_label: str | None = None
            explicit_primary = False
            first_val: Any = None
            last_val: Any = None
            full_val: Any = None
            email_val: str = ""
            state_raw: Any = None
            country_raw: Any = None

            for g_item in group_items:
                g_raw_prov = g_item.get("provenance")
                prov: dict[str, Any] = (
                    g_raw_prov if isinstance(g_raw_prov, dict) else {}
                )
                if explicit_label is None:
                    cand_label = (
                        prov.get("group_label")
                        or prov.get("label")
                        or prov.get("hint")
                    )
                    if isinstance(cand_label, str) and cand_label.strip():
                        explicit_label = cand_label.strip()
                if prov.get("is_primary") is True:
                    explicit_primary = True
                ftype = str(prov.get("field_type") or "").strip()
                dname = normalize_form_label(g_item.get("display_name") or "")
                val = g_item.get("value")
                if ftype in {"first_name", "givenName"} or dname in {"first name", "chrome first name"}:
                    first_val = val
                elif ftype in {"last_name", "familyName"} or dname in {"last name", "chrome last name"}:
                    last_val = val
                elif ftype == "name" or dname in {"full name", "name", "chrome name"}:
                    full_val = val
                elif ftype == "email" or dname in {"email", "email address", "chrome email"}:
                    if isinstance(val, str):
                        email_val = val.strip().casefold()
                elif ftype in {"state", "addressLevel1"} or dname in {"state", "province", "chrome state"}:
                    state_raw = val
                elif ftype in {"country", "countryCode"} or dname in {"country", "chrome country"}:
                    country_raw = val

            confirmed_self_current = bool(
                confirmed_meaning
                and confirmed_meaning.get("subject") == "self"
                and confirmed_meaning.get("currentness") == "current"
            )
            is_primary = explicit_primary or confirmed_self_current
            if explicit_label is None and confirmed_meaning:
                title = str(confirmed_meaning.get("title") or "").strip()
                if title:
                    explicit_label = title

            initials: str | None = None
            state_code: str | None = None
            country_code: str | None = None
            matches_self = False
            if is_chrome_group or group["field_count"] > 1:
                initials = masked_recipient_initials(
                    first_name=first_val,
                    last_name=last_val,
                    full_name=full_val,
                )
                state_code = safe_state_code(state_raw)
                country_code = safe_country_code(country_raw)
                matches_self = bool(
                    (confirmed_meaning and confirmed_meaning.get("subject") == "self")
                    or (email_val and email_val in self_emails)
                    or (
                        isinstance(first_val, str)
                        and isinstance(last_val, str)
                        and (
                            (first_val.strip().casefold(), last_val.strip().casefold())
                            in self_name_pairs
                            or normalize_form_label(f"{first_val} {last_val}")
                            in self_full_names
                        )
                    )
                    or (
                        isinstance(full_val, str)
                        and (
                            normalize_form_label(full_val) in self_full_names
                            or (
                                len(full_val.split()) == 2
                                and (
                                    full_val.split()[0].casefold(),
                                    full_val.split()[1].casefold(),
                                )
                                in self_name_pairs
                            )
                        )
                    )
                )

            summary = build_group_summary(
                group_label=explicit_label,
                is_primary=is_primary,
                matches_self_profile=matches_self,
                confirmed_meaning=confirmed_meaning,
                recipient_initials=initials,
                state=state_code,
                country=country_code,
            )
            group["group_label"] = explicit_label
            group["is_primary"] = is_primary
            group["matches_self_profile"] = matches_self
            group["recipient_initials"] = initials
            group["state"] = state_code
            group["country"] = country_code
            group["summary"] = summary
            disambiguation: dict[str, Any] = {"is_primary": is_primary}
            if explicit_label:
                disambiguation["group_label"] = explicit_label
            if matches_self:
                disambiguation["matches_self_profile"] = True
            if initials:
                disambiguation["recipient_initials"] = initials
            if state_code:
                disambiguation["state"] = state_code
            if country_code:
                disambiguation["country"] = country_code
            group["disambiguation"] = disambiguation

        return sorted(
            groups.values(),
            key=lambda item: (
                0 if item.get("is_primary") else 1,
                0 if item.get("matches_self_profile") else 1,
                item["group_id"],
            ),
        )

    def match_form_fields(
        self,
        fields: list[dict[str, Any]] | None = None,
        limit: int = 100,
        target_origin: str | None = None,
        purpose: str | None = None,
        persona: str | None = None,
        *,
        agent_id: str | None = None,
        form_fingerprint: str | None = None,
        formFingerprint: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return value-free mapping and missing-field guidance."""

        if (target_origin is None) != (purpose is None):
            raise BrokerError("target_origin and purpose must be provided together")
        bounded = _bounded_limit(limit)
        target: str | None = None
        normalized_purpose: str | None = None
        if target_origin is not None and purpose is not None:
            target = _normalize_origin(target_origin, "target_origin")
            normalized_purpose = _normal_text(purpose, "purpose")

        if persona is not None:
            persona = _normal_identifier(persona, "persona")
        if form_fingerprint is not None and formFingerprint is not None and form_fingerprint != formFingerprint:
            raise BrokerError(MISMATCH)
        supplied = form_fingerprint if form_fingerprint is not None else formFingerprint
        if fields is not None:
            if not isinstance(fields, list) or not 1 <= len(fields) <= _MAX_SCOPE_ITEMS:
                raise BrokerError("fields must contain 1 to 100 items")
            fields = [descriptor(raw) for raw in fields]
            digest = fingerprint(target, normalized_purpose, persona, fields)
            if supplied is not None and supplied != digest:
                raise BrokerError(MISMATCH)
        elif supplied is None:
            raise BrokerError("fields must contain 1 to 100 items")
        elif isinstance(supplied, str):
            digest = supplied
        else:
            raise BrokerError(MISS)

        key = (agent_id, target, normalized_purpose, persona, bounded, digest)
        revision = store_revision(self)
        cached = self._form_cache.lookup(key, revision, self)
        if cached is not None:
            cached[0].update(form_fingerprint=digest, cache_hit=True)
            return cached
        if fields is None:
            raise BrokerError(MISS)

        # A grant may expire without a database write during a broker session.
        expiry = None
        if agent_id is not None and self.store.count("context") and not self._is_trusted_local(agent_id):
            expiry = min((datetime.fromisoformat(g["expires_at"]) for g in self.list_grants()
                          if g["agent_id"] == agent_id and g["operation"] == "profile.read"
                          and g["active"]), default=None)
        preferences: dict[str, dict[str, Any]] = {}
        if target is not None and normalized_purpose is not None:
            for raw in fields[:bounded]:
                label = effective_form_field_label(raw)
                normalized_label = normalize_form_label(label)
                if (
                    not normalized_label
                    or is_ephemeral_locator_uid(label)
                    or is_ephemeral_locator_uid(normalized_label)
                ):
                    continue
                preference = self.store.get(
                    _FORM_MAPPING_NAMESPACE,
                    self._form_mapping_key(target, normalized_purpose, normalized_label),
                )
                if isinstance(preference, dict):
                    preferences[normalized_label] = preference
        group_metadata = {
            group["group_id"]: group for group in self.list_profile_groups()
        }
        profile = list(self._iter_profile_fields())
        from .context_memory import ContextMemory

        profile = ContextMemory(self).persona_fields(
            profile, agent_id, target or "local://agent-autofill", normalized_purpose or "local-read"
        )
        try:
            rows = _match_form_fields(
                fields[:bounded],
                profile,
                preferences,
                target_origin=target,
                purpose=normalized_purpose,
                group_metadata=group_metadata,
                persona=persona,
            )
        except (TypeError, ValueError) as exc:
            raise BrokerError(str(exc)) from exc
        if revision != store_revision(self) or (expiry and expiry <= datetime.now(UTC)):
            raise BrokerError(MISS)
        self._form_cache.remember(key, revision, expiry, rows)
        rows[0].update(form_fingerprint=digest, cache_hit=False)
        return rows

    @staticmethod
    def _form_mapping_key(target_origin: str, purpose: str, label: str) -> str:
        digest = hashlib.sha256(
            f"{target_origin}\0{purpose}\0{label}".encode()
        ).hexdigest()[:24]
        return "mapping_" + digest

    def record_form_mapping_feedback(
        self,
        agent_id: str,
        target_origin: Any = None,
        purpose: Any = None,
        field_label: Any = None,
        selected_field_ids: Any = None,
        group_id: Any = None,
        outcome: Any = "accepted",
        confirmed: Any = None,
    ) -> dict[str, Any]:
        """Remember a value-free mapping choice after the user decision point."""

        if confirmed is not True:
            raise BrokerError("confirmed must be true")
        target = _normalize_origin(target_origin, "target_origin")
        normalized_purpose = _normal_text(purpose, "purpose")
        if is_ephemeral_locator_uid(field_label):
            raise BrokerError("field_label cannot be an ephemeral snapshot locator uid")
        label = normalize_form_label(field_label)
        if not label:
            raise BrokerError("field_label is required")
        if is_ephemeral_locator_uid(label):
            raise BrokerError("field_label cannot be an ephemeral snapshot locator uid")
        _validate_no_transient_name(label, "field_label")
        if any(
            term in label
            for term in (
                "card number",
                "account number",
                "routing number",
                "security code",
                "credit card",
                "payment",
                "secret",
            )
        ):
            raise BrokerError("field_label cannot identify a secret or financial field")
        if not isinstance(selected_field_ids, list) or not selected_field_ids:
            raise BrokerError("selected_field_ids must contain 1 to 100 items")
        if len(selected_field_ids) > _MAX_SCOPE_ITEMS:
            raise BrokerError("selected_field_ids must contain 1 to 100 items")
        field_ids = [_normal_identifier(item, "selected field id") for item in selected_field_ids]
        if len(set(field_ids)) != len(field_ids):
            raise BrokerError("selected_field_ids contain duplicates")
        if outcome not in _FORM_MAPPING_OUTCOMES:
            raise BrokerError("outcome must be accepted or corrected")
        if group_id is not None:
            group_id = _normal_text(group_id, "group_id")
            group_fields = self._profile_group_field_ids(group_id)
            if not set(field_ids).issubset(group_fields):
                raise BrokerError("selected fields are outside profile group")
        known_fields = {
            item["field_id"] for item in self._iter_profile_fields()
        }
        if not set(field_ids).issubset(known_fields):
            raise BrokerError("selected field is not in profile memory")
        record = {
            "target_origin": target,
            "purpose": normalized_purpose,
            "label": label,
            "field_ids": field_ids,
            "group_id": group_id,
            "outcome": outcome,
            "updated_at": now_iso(),
        }
        key = self._form_mapping_key(target, normalized_purpose, label)
        self.store.apply_changes(
            [(_FORM_MAPPING_NAMESPACE, key, record)],
            [],
            audits=[
                (
                    agent_id,
                    "form-mapping.write",
                    key,
                    record["updated_at"],
                    {
                        "target_origin": target,
                        "purpose": normalized_purpose,
                        "label": label,
                        "field_ids": field_ids,
                        "group_id": group_id,
                        "outcome": outcome,
                    },
                )
            ],
        )
        return {
            "status": "stored",
            "target_origin": target,
            "purpose": normalized_purpose,
            "label": label,
            "field_ids": field_ids,
            "group_id": group_id,
            "outcome": outcome,
        }

    def _profile_group(self, group_id: str) -> dict[str, Any]:
        if not isinstance(group_id, str) or not group_id.strip():
            raise BrokerError("group_id must be a string")
        for group in self.list_profile_groups():
            if group["group_id"] == group_id:
                return group
        raise BrokerError("unknown profile group")

    def _profile_group_field_ids(self, group_id: str) -> set[str]:
        return set(self._profile_group(group_id)["field_ids"])

    def _resolve_profile_group_fields(
        self, group_id: str, requested: list[str]
    ) -> list[str]:
        group = self._profile_group(group_id)
        group_fields = set(group["field_ids"])
        fields_by_type = group.get("fields_by_type", {})
        by_type_ci = {
            ftype.strip().lower(): fid
            for ftype, fid in fields_by_type.items()
        }
        semantics_ci = {k.lower(): v for k, v in _CHROME_FIELD_SEMANTICS.items()}
        by_semantic: dict[str, list[str]] = {}
        for ftype, fid in fields_by_type.items():
            semantic = semantics_ci.get(ftype.strip().lower())
            if semantic is not None:
                by_semantic.setdefault(semantic, []).append(fid)

        resolved: list[str] = []
        for raw_fid in requested:
            if raw_fid in group_fields:
                target_fid = raw_fid
            elif raw_fid in by_type_ci:
                target_fid = by_type_ci[raw_fid]
            else:
                semantic = semantics_ci.get(raw_fid)
                candidates = by_semantic.get(semantic, []) if semantic else []
                if len(candidates) == 1:
                    target_fid = candidates[0]
                elif semantic and semantic in by_type_ci:
                    target_fid = by_type_ci[semantic]
                else:
                    raise BrokerError("requested profile fields are outside profile group")
            if target_fid in resolved:
                raise BrokerError("field_ids cannot contain duplicate fields")
            resolved.append(target_fid)
        return resolved

    def request_profile_fields(
        self,
        agent_id,
        field_ids,
        target_origin: str | None = None,
        purpose: str | None = None,
        group_id: str | None = None,
        bundle_id: str | None = None,
        persona: str | None = None,
    ):
        target, purpose = self._read_context(agent_id, target_origin, purpose)
        requested = self._requested_fields(
            field_ids, "field_ids", identifiers=True
        )
        if group_id is not None:
            requested = self._resolve_profile_group_fields(group_id, requested)
        versions = {}
        if persona is not None:
            from .context_memory import ContextMemory

            subject = _normal_identifier(persona, "persona")
            profile = ContextMemory(self).persona_fields(
                list(self._iter_profile_fields()), agent_id, target, purpose
            )
            scoped = {field["field_id"]: field for field in profile if field.get("persona") == subject}
            resolved = []
            for key in requested:
                matches = [key] if key in scoped else [
                    fid for fid, field in scoped.items() if key in _field_semantics(field)
                ]
                if len(matches) != 1 or matches[0] in resolved:
                    raise BrokerError("field unavailable or ambiguous for persona")
                resolved.append(matches[0])
                versions[matches[0]] = scoped[matches[0]]["updated_at"]
            requested = resolved
        bundle = None
        if bundle_id is not None:
            from .context_memory import ContextMemory, scope_matches

            memory = ContextMemory(self)
            bundle = self.store.get("context", f"bundle:{_normal_identifier(bundle_id, 'bundle_id')}")
            if not bundle or not scope_matches(bundle, target, purpose):
                raise BrokerError("bundle unavailable in this context")
            memory._authorized_fields(agent_id, bundle["field_ids"], target, purpose)
            if not memory._fresh(bundle) or not set(requested).issubset(bundle["field_ids"]):
                raise BrokerError("bundle evidence changed or selected fields are outside bundle")
        out = {}
        for fid in requested:
            self._authorized(agent_id, "profile.read", fid, target, purpose)
            item = self.store.get("profile", fid)
            if item is None:
                raise BrokerError(f"unknown profile field: {fid}")
            if versions and item.get("updated_at") != versions[fid]:
                raise BrokerError("persona evidence changed during read")
            if bundle is not None and item.get("updated_at") != bundle["field_versions"].get(fid):
                raise BrokerError("bundle evidence changed during read; review the bundle")
            item = self._profile_defaults(fid, item)
            _record_scope_allowed(
                item["allowed_origins"],
                item["allowed_purposes"],
                target,
                purpose,
                trusted_local=self._is_trusted_local(agent_id),
            )
            out[fid] = {
                "value": item["value"],
                "provenance": self._read_provenance(
                    item, "local-profile", fid, target, purpose, "field_id"
                ),
            }
        if bundle is not None and not memory._fresh(bundle):
            raise BrokerError("bundle evidence changed during read; review the bundle")
        self.store.audit(
            agent_id,
            "profile.read",
            ",".join(requested),
            now_iso(),
            {"target_origin": target, "purpose": purpose, "field_ids": requested},
        )
        return out
