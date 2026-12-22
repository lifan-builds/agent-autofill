# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Normalization and single-source classification helpers for visible form fields."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from .form_dictionaries import (
    _ADDRESS_GROUP_LABELS,
    _ADDRESS_LINE2_TERMS,
    _ALIASES,
    _AUTOCOMPLETE_TO_SEMANTIC,
    _CHROME_FIELD_SEMANTICS,
    _CONSENT_TERMS,
    _COUNTRY_NAME_TO_ISO2,
    _CREDENTIAL_AUTOCOMPLETE,
    _CREDENTIAL_TERMS,
    _FINANCIAL_AUTOCOMPLETE,
    _FINANCIAL_TERMS,
    _DATE_PARTS,
    _PERSON_SECTIONS,
    _PAYMENT_PROVIDERS,
    _SITE_OVERRIDES,
    _SECTION_PREFIXES,
    _SPLIT_PHONE_AUTOCOMPLETE,
    _SPLIT_PHONE_TERMS,
    _STATE_NAME_TO_CODE,
    _STRIPPABLE_LABEL_QUALIFIERS,
    _TASK_SPECIFIC_TERMS,
    _THREE_LETTER_STATE_CODES,
    _TRANSIENT_TERMS,
)

_REQUIRED_MARKERS = re.compile(r"(?:\s*[✱*†‡]+)+\s*$")
_PARENTHETICAL_RE = re.compile(r"\([^)]*\)")
_SPACE = re.compile(r"\s+")
_PUNCTUATION = re.compile(r"[^a-z0-9]+")
_LOCATOR_UID_RE = re.compile(r"^@(?:u|a|e|ocr)\d{1,8}$", re.IGNORECASE)
_BARE_LOCATOR_UID_RE = re.compile(r"^(?:u|a|e|ocr)\d{1,8}$", re.IGNORECASE)


def normalize_form_label(label: Any) -> str:
    """Normalize visible labels, including required-marker glyphs."""

    if not isinstance(label, str):
        return ""
    text = unicodedata.normalize("NFKC", label).casefold().strip()
    text = _REQUIRED_MARKERS.sub("", text)
    text = text.replace("/", " ").replace("&", " and ")
    text = _PUNCTUATION.sub(" ", text)
    return _SPACE.sub(" ", text).strip()


_NORMALIZED_ALIAS_TO_SEMANTIC: dict[str, str] = {
    normalize_form_label(alias): semantic
    for semantic, aliases in _ALIASES.items()
    for alias in aliases
}


def _parse_autocomplete(raw: dict[str, Any]) -> tuple[str | None, str | None]:
    """Return (section, field_token) parsed from an HTML autocomplete attribute."""

    ac = raw.get("autocomplete")
    if not isinstance(ac, str) or not ac.strip():
        return (None, None)
    tokens = [tok.strip().lower() for tok in ac.split() if tok.strip()]
    if not tokens:
        return (None, None)
    section: str | None = None
    filtered: list[str] = []
    for tok in tokens:
        if tok in {"shipping", "billing"}:
            section = tok
        elif tok.startswith("section-") or tok in {
            "home",
            "work",
            "mobile",
            "fax",
            "pager",
            "webauthn",
        }:
            continue
        else:
            filtered.append(tok)
    field_token = filtered[-1] if filtered else None
    return (section, field_token)


def _contains_term(label: str, terms: set[str]) -> bool:
    normalized = normalize_form_label(label)
    if not normalized:
        return False
    padded = f" {normalized} "
    return any(f" {term} " in padded for term in terms)


def _strip_label_hints(label: str) -> str:
    without_parens = _PARENTHETICAL_RE.sub(" ", label)
    cleaned = normalize_form_label(without_parens)
    for qualifier in _STRIPPABLE_LABEL_QUALIFIERS:
        if cleaned.endswith(f" {qualifier}"):
            cleaned = cleaned[: -(len(qualifier) + 1)].strip()
    return cleaned


def _semantic_label(label: str) -> str | None:
    if _contains_term(label, _ADDRESS_LINE2_TERMS):
        return None
    candidates = [normalize_form_label(label)]
    stripped = _strip_label_hints(label)
    if stripped and stripped not in candidates:
        candidates.append(stripped)
    for cand in list(candidates):
        parts = cand.split(" ", 1)
        if len(parts) == 2 and parts[0] in _SECTION_PREFIXES:
            rest = parts[1].strip()
            if rest and cand not in _ADDRESS_GROUP_LABELS and rest not in candidates:
                candidates.append(rest)
    for cand in candidates:
        semantic = _NORMALIZED_ALIAS_TO_SEMANTIC.get(cand)
        if semantic:
            return semantic
    return None


def _person_section(raw: dict[str, Any], label: str) -> str | None:
    for value in (raw.get("section"), raw.get("group_legend"), label, raw.get("name")):
        text = normalize_form_label(value)
        roles = {role for term, role in _PERSON_SECTIONS.items()
                 if f" {term} " in f" {text} "}
        if len(roles) > 1:
            return "ambiguous"
        if roles:
            return roles.pop()
    return None


def _infer_section(raw: dict[str, Any], label: str) -> str | None:
    person = _person_section(raw, label)
    if person:
        return person
    explicit = raw.get("section")
    if isinstance(explicit, str) and explicit.strip().lower() in {"shipping", "billing"}:
        return explicit.strip().lower()
    ac_section, _ = _parse_autocomplete(raw)
    if ac_section:
        return ac_section
    normalized = normalize_form_label(label)
    first_word = normalized.split(" ", 1)[0] if normalized else ""
    if first_word in _SECTION_PREFIXES and normalized not in _ADDRESS_GROUP_LABELS:
        return _SECTION_PREFIXES[first_word]
    name_norm = normalize_form_label(raw.get("name", ""))
    name_first = name_norm.split(" ", 1)[0] if name_norm else ""
    if name_first in _SECTION_PREFIXES:
        return _SECTION_PREFIXES[name_first]
    legend = raw.get("group_legend")
    if isinstance(legend, str) and legend.strip():
        legend_norm = normalize_form_label(legend)
        has_ship = "shipping" in legend_norm or "delivery" in legend_norm
        has_bill = "billing" in legend_norm
        if has_ship and not has_bill:
            return "shipping"
        if has_bill and not has_ship:
            return "billing"
    return None


def _is_address_line2_field(raw: dict[str, Any], label: str) -> bool:
    _, ac_token = _parse_autocomplete(raw)
    if ac_token == "address-line2":
        return True
    return _contains_term(label, _ADDRESS_LINE2_TERMS)


def _is_financial_field(raw: dict[str, Any], label: str) -> bool:
    _, ac_token = _parse_autocomplete(raw)
    if ac_token in _FINANCIAL_AUTOCOMPLETE:
        return True
    if _contains_term(label, _FINANCIAL_TERMS):
        return True
    legend = raw.get("group_legend")
    return isinstance(legend, str) and _contains_term(legend, _FINANCIAL_TERMS)


def _is_split_phone_field(raw: dict[str, Any], label: str, semantic: str | None) -> bool:
    _, ac_token = _parse_autocomplete(raw)
    if ac_token in _SPLIT_PHONE_AUTOCOMPLETE:
        return True
    if _contains_term(label, _SPLIT_PHONE_TERMS):
        return True
    maxlength = raw.get("maxlength")
    if isinstance(maxlength, int) and 1 <= maxlength <= 4:
        legend = str(raw.get("group_legend") or "")
        if (
            semantic == "phone"
            or _contains_term(label, {"phone", "telephone", "mobile"})
            or _contains_term(legend, {"phone", "telephone", "mobile"})
        ):
            return True
    return False


def _fuzzy_semantic(label: str) -> str | None:
    normalized = normalize_form_label(label)
    tokens = set(normalized.split())
    if len(tokens) < 2:
        return None
    scores: dict[str, int] = {}
    for alias, semantic in _NORMALIZED_ALIAS_TO_SEMANTIC.items():
        words = set(alias.split())
        overlap = len(words & tokens)
        if overlap < 2 or semantic == "ssn_last4":
            continue
        score = 100 * overlap // len(words | tokens)
        if words <= tokens and f" {alias} " in f" {normalized} ":
            score += 15
        if score >= 65:
            scores[semantic] = max(scores.get(semantic, 0), score)
    best = max(scores.values(), default=0)
    winners = [key for key, score in scores.items() if score == best]
    return winners[0] if len(winners) == 1 else None


def _payment_provider(raw: dict[str, Any]) -> str | None:
    if str(raw.get("tag", "")).lower() != "iframe":
        return None
    try:
        parsed = urlparse(str(raw.get("src", "")))
        host = (parsed.hostname or "").rstrip(".")
    except ValueError:
        return None
    if parsed.scheme != "https":
        return None
    for provider, domains in _PAYMENT_PROVIDERS.items():
        if any(host == domain or host.endswith("." + domain) for domain in domains):
            return provider
    return None


def widget_descriptor(raw: dict[str, Any], item: FormFieldClassification) -> dict[str, Any]:
    if item.routed_status == "financial" and str(raw.get("tag", "")).lower() == "iframe":
        return {"fill_strategy": "iframe", "provider": _payment_provider(raw),
                "requires_confirmation": True}
    if item.routed_status:
        return {}
    result: dict[str, Any] = {}
    if item.semantic and item.semantic in _DATE_PARTS.values():
        result = {"fill_strategy": "date_part", "date_part": item.semantic[4:],
                  "format": {"dob_month": "MM", "dob_day": "DD", "dob_year": "YYYY"}[item.semantic]}
    if (str(raw.get("role", "")).lower() in {"combobox", "listbox"}
            or raw.get("aria-haspopup", raw.get("aria_haspopup")) == "listbox"):
        result.update(fill_strategy="combobox", select="exact_option",
                      searchable=raw.get("aria-autocomplete", raw.get("aria_autocomplete")) in ("list", "both")
                      or raw.get("tag") == "input")
    return result


def _resolve_semantic(raw: dict[str, Any], label: str, target_origin: str | None) -> str | None:
    if _is_address_line2_field(raw, label):
        return None
    normalized = normalize_form_label(label)
    override = _SITE_OVERRIDES.get(target_origin or "", {}).get(normalized)
    if override:
        return override
    semantic = _semantic_label(label)
    if semantic:
        return semantic
    if _is_split_phone_field(raw, label, None):
        return "phone"
    _, ac_token = _parse_autocomplete(raw)
    if ac_token in _AUTOCOMPLETE_TO_SEMANTIC:
        return _AUTOCOMPLETE_TO_SEMANTIC[ac_token]
    for key in ("aria_label", "aria-label", "placeholder", "name"):
        candidate = raw.get(key)
        if isinstance(candidate, str) and candidate.strip():
            fallback_sem = _semantic_label(candidate)
            if fallback_sem:
                return fallback_sem
    input_type = str(raw.get("type") or "").strip().lower()
    if input_type == "email":
        return "email"
    if input_type == "tel":
        return "phone"
    if _semantic_label(raw.get("group_legend") or "") == "date_of_birth":
        part = _DATE_PARTS.get(normalized) or {"month": "dob_month", "day": "dob_day", "year": "dob_year"}.get(normalized)
        if part:
            return part
    return _fuzzy_semantic(label)


def _field_semantics(field: dict[str, Any]) -> set[str]:
    """Return semantic types from profile metadata, including Chrome provenance."""

    semantics: set[str] = set()
    provenance = field.get("provenance")
    if isinstance(provenance, dict):
        field_type = provenance.get("field_type")
        if isinstance(field_type, str):
            semantic = _CHROME_FIELD_SEMANTICS.get(field_type)
            if semantic:
                semantics.add(semantic)
    for text in (field.get("field_id", "").rsplit(".", 1)[-1], field.get("display_name", ""),
                 *field.get("bundle_semantics", [])):
        semantic = _semantic_label(text)
        if semantic:
            semantics.add(semantic)
    return semantics


def normalize_locator_uid(raw: Any, *, allow_bare: bool = True) -> str | None:
    """Validate and normalize a bounded CUA @uid token without echoing arbitrary text."""

    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if _LOCATOR_UID_RE.fullmatch(cleaned):
        return cleaned.lower()
    if allow_bare and _BARE_LOCATOR_UID_RE.fullmatch(cleaned):
        return f"@{cleaned.lower()}"
    return None


def is_ephemeral_locator_uid(raw: Any) -> bool:
    """Return True if raw is an ephemeral DOM/CUA snapshot locator UID (e.g. @u12 or u12)."""

    return normalize_locator_uid(raw, allow_bare=True) is not None


def _extract_locator_uid(field: dict[str, Any]) -> str | None:
    explicit = normalize_locator_uid(field.get("uid"), allow_bare=True)
    if explicit is not None:
        return explicit
    return normalize_locator_uid(field.get("field_id"), allow_bare=False)


def effective_form_field_label(raw: dict[str, Any]) -> str:
    """Resolve the visible or accessible label from a structured form descriptor."""

    for key in (
        "label",
        "display_name",
        "aria_label",
        "aria-label",
        "title",
        "placeholder",
        "name",
        "autocomplete",
        "field_id",
    ):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    uid = _extract_locator_uid(raw)
    return uid or ""


def _locator_hints(field: dict[str, Any]) -> dict[str, str]:
    """Keep only stable, value-free attributes useful for browser targeting."""

    hints: dict[str, str] = {}
    uid = _extract_locator_uid(field)
    if uid is not None:
        hints["uid"] = uid
    for key in ("name", "autocomplete", "type", "role"):
        value = field.get(key)
        if isinstance(value, str) and value.strip() and len(value) <= 256:
            hints[key] = value.strip()
    return hints


@dataclass(frozen=True)
class FormFieldClassification:
    """Single-source classification for a visible form field descriptor."""

    label: str
    normalized_label: str
    routed_status: str | None = None
    reason: str | None = None
    classification_basis: str | None = None
    semantic: str | None = None
    section: str | None = None


def classify_form_field(raw: dict[str, Any], *, target_origin: str | None = None) -> FormFieldClassification:
    """Classify one visible form field descriptor consistently across matching passes."""

    label = effective_form_field_label(raw)
    if not label and _payment_provider(raw):
        label = "Payment frame"
    if not label:
        raise ValueError("each form field needs a label")
    normalized = normalize_form_label(label)
    if raw.get("obscured") or raw.get("blocked"):
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="obstructed",
            reason="page UI is obscured or blocked; do not dismiss or consent automatically",
        )
    if raw.get("validation_error"):
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="validation_error",
            reason="the site rejected the current value; ask the user before transforming or replacing it",
        )
    if raw.get("task_specific") is True:
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="task_specific",
            reason="value belongs to the current task and needs acting-agent input",
            classification_basis="explicit_hint",
        )
    if raw.get("consent") is True:
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="consent",
            reason="consent and legal controls are decisions, not profile memory",
            classification_basis="explicit_hint",
        )
    if _is_financial_field(raw, label) or _payment_provider(raw):
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="financial",
            reason="payment and financial fields use the financial workflow and are never saved as profile memory",
        )
    label_semantic = _semantic_label(label)
    _, ac_token = _parse_autocomplete(raw)
    input_type = str(raw.get("type") or "").strip().lower()
    if (
        _contains_term(label, _CREDENTIAL_TERMS)
        or input_type == "password"
        or (
            ac_token in _CREDENTIAL_AUTOCOMPLETE
            and label_semantic is None
            and not _contains_term(label, _CONSENT_TERMS)
            and not _contains_term(label, _TASK_SPECIFIC_TERMS)
            and not _contains_term(label, _TRANSIENT_TERMS)
        )
    ):
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="credential",
            reason="credential fields use the credential workflow and are not profile memory",
        )
    if _contains_term(label, _CONSENT_TERMS):
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="consent",
            reason="consent and legal controls are decisions, not profile memory",
        )
    if _contains_term(label, _TASK_SPECIFIC_TERMS):
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="task_specific",
            reason="value belongs to the current task and needs acting-agent input",
        )
    if _contains_term(label, _TRANSIENT_TERMS) or (
        ac_token == "one-time-code" and label_semantic is None
    ):
        return FormFieldClassification(
            label=label,
            normalized_label=normalized,
            routed_status="transient",
            reason="one-time or challenge values are never saved as profile memory",
        )
    return FormFieldClassification(
        label=label,
        normalized_label=normalized,
        semantic=_resolve_semantic(raw, label, target_origin),
        section=_infer_section(raw, label),
    )


def safe_country_code(raw: Any) -> str | None:
    """Return a bounded ISO-3166 alpha-2 country code without echoing arbitrary strings."""

    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if len(cleaned) == 2 and cleaned.isascii() and cleaned.isalpha():
        return cleaned.upper()
    normalized = normalize_form_label(cleaned)
    return _COUNTRY_NAME_TO_ISO2.get(normalized)


def safe_state_code(raw: Any) -> str | None:
    """Return a bounded 2-3 letter state/province code without echoing arbitrary text."""

    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if len(cleaned) == 2 and cleaned.isascii() and cleaned.isalpha():
        return cleaned.upper()
    if len(cleaned) == 3 and cleaned.isascii() and cleaned.isalpha():
        upper = cleaned.upper()
        if upper in _THREE_LETTER_STATE_CODES:
            return upper
    normalized = normalize_form_label(cleaned)
    return _STATE_NAME_TO_CODE.get(normalized)


def masked_recipient_initials(
    *,
    first_name: Any = None,
    last_name: Any = None,
    full_name: Any = None,
) -> str | None:
    """Return masked single-letter initials (e.g. 'A. L.') without exposing raw names."""

    def _clean_tokens(raw: Any) -> list[str]:
        if not isinstance(raw, str) or not raw.strip():
            return []
        tokens = [
            token
            for token in re.split(r"[\s,._-]+", raw.strip())
            if token and any(ch.isalpha() for ch in token)
        ]
        if any(token.casefold() == "synthetic" for token in tokens):
            return []
        return tokens

    first_tokens = _clean_tokens(first_name)
    last_tokens = _clean_tokens(last_name)
    if not first_tokens and not last_tokens:
        full_tokens = _clean_tokens(full_name)
        if len(full_tokens) >= 2:
            first_tokens = [full_tokens[0]]
            last_tokens = [full_tokens[-1]]
        elif len(full_tokens) == 1 and len(full_tokens[0]) >= 2:
            first_tokens = [full_tokens[0]]

    def _initial(token: str) -> str | None:
        for ch in token:
            if ch.isascii() and ch.isalpha():
                return f"{ch.upper()}."
        return None

    parts: list[str] = []
    if first_tokens and (len(first_tokens[0]) >= 2 or last_tokens):
        init = _initial(first_tokens[0])
        if init:
            parts.append(init)
    if last_tokens and (len(last_tokens[-1]) >= 2 or parts):
        init = _initial(last_tokens[-1])
        if init:
            parts.append(init)
    return " ".join(parts) if parts else None


def build_group_summary(
    *,
    group_label: str | None = None,
    is_primary: bool = False,
    matches_self_profile: bool = False,
    confirmed_meaning: dict[str, Any] | None = None,
    recipient_initials: str | None = None,
    state: str | None = None,
    country: str | None = None,
) -> str | None:
    """Build a bounded value-free disambiguation string for multi-group selection."""

    parts: list[str] = []
    if is_primary:
        parts.append("Primary")
    elif matches_self_profile:
        parts.append("Self match")
    label = (group_label or "").strip()
    if not label and isinstance(confirmed_meaning, dict):
        title = str(confirmed_meaning.get("title") or "").strip()
        role = str(confirmed_meaning.get("role") or "").strip()
        if title:
            label = title
        elif role and role != "unknown":
            label = role.title()
    if label:
        parts.append(label)
    if recipient_initials:
        parts.append(recipient_initials)
    region = ", ".join(item for item in (state, country) if item)
    if region:
        parts.append(region)
    return " · ".join(parts) if parts else None
