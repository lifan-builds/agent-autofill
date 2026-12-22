# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Metadata-only form matching helpers for acting agents.

The browser remains outside Agent Autofill.  This module only turns visible
form metadata into safe matching guidance; it never reads or returns values.
"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from typing import Any
from urllib.parse import urlparse

from .form_classify import (
    FormFieldClassification,
    _extract_locator_uid,
    _field_semantics,
    _is_address_line2_field,
    _is_split_phone_field,
    _locator_hints,
    build_group_summary,
    classify_form_field,
    effective_form_field_label,
    is_ephemeral_locator_uid,
    masked_recipient_initials,
    normalize_form_label,
    normalize_locator_uid,
    safe_country_code,
    safe_state_code,
    widget_descriptor,
)
from .form_dictionaries import (
    _ADDRESS_COMPONENT_SEMANTICS,
    _ADDRESS_GROUP_LABELS,
    _CHROME_FIELD_SEMANTICS,
    _COMPOSITE_SEMANTICS,
    _MAX_CANDIDATE_ROWS,
    _DATE_PARTS,
    _PERSON_SECTIONS,
)

__all__ = [
    "FormFieldClassification",
    "_CHROME_FIELD_SEMANTICS",
    "_field_semantics",
    "build_group_summary",
    "classify_form_field",
    "effective_form_field_label",
    "is_ephemeral_locator_uid",
    "masked_recipient_initials",
    "match_form_fields",
    "normalize_form_label",
    "normalize_locator_uid",
    "profile_group_id",
    "safe_country_code",
    "safe_state_code",
]


def profile_group_id(field: dict[str, Any]) -> str:
    """Return the stable metadata-only group id used by the broker."""

    if field.get("source_group_id"):
        return str(field["source_group_id"])
    provenance = field.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {}
    profile_id = provenance.get("source_profile_id")
    source_key = provenance.get("source_guid") or provenance.get("source_guid_hash")
    if isinstance(profile_id, str) and isinstance(source_key, str):
        grouping_key = f"{profile_id}\0{source_key}"
        if field.get("persona"):
            grouping_key += f"\0{field['persona']}"
    elif field.get("persona"):
        grouping_key = f"persona\0{field['persona']}"
    else:
        grouping_key = f"local\0{field.get('field_id', '')}"
    digest = hashlib.sha256(grouping_key.encode("utf-8")).hexdigest()[:24]
    return "profile_group_" + "_".join(
        digest[index : index + 4] for index in range(0, 24, 4)
    )


def _origin_tuple(raw: str) -> tuple[str, str, int | None] | None:
    text = raw.strip()
    if not text:
        return None
    parsed = urlparse(text if "://" in text else "//" + text)
    try:
        port = parsed.port
    except ValueError:
        return None
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return None
    scheme = parsed.scheme.lower()
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    return (scheme, host, port)


def _origins_match_for_form(allowed: str, target_origin: str) -> bool:
    if allowed.strip() == "*":
        return True
    left = _origin_tuple(allowed)
    right = _origin_tuple(target_origin)
    if left is None or right is None:
        return False
    return left == right or ((not left[0] or not right[0]) and left[1:] == right[1:])


def _scope_eligibility(
    field: dict[str, Any],
    target_origin: str | None,
    purpose: str | None,
) -> tuple[bool, int, bool]:
    """Return (eligible, specificity_bonus, scope_unverified) for one profile field."""

    raw_origins = field.get("allowed_origins") or []
    allowed_origins = [
        item for item in raw_origins if isinstance(item, str) and item.strip() and item.strip() != "*"
    ]
    raw_purposes = field.get("allowed_purposes") or []
    allowed_purposes = [
        item.strip()
        for item in raw_purposes
        if isinstance(item, str) and item.strip() and item.strip() != "*"
    ]

    bonus = 0
    scope_unverified = False
    if allowed_origins:
        if target_origin is None:
            scope_unverified = True
            bonus -= 30
        elif any(_origins_match_for_form(item, target_origin) for item in allowed_origins):
            bonus += 30
        else:
            return (False, 0, False)

    if allowed_purposes:
        if purpose is None:
            scope_unverified = True
            bonus -= 15
        elif purpose.strip().casefold() in {item.casefold() for item in allowed_purposes}:
            bonus += 15
        else:
            return (False, 0, False)

    return (True, bonus, scope_unverified)


class _MatchTerms:
    def __init__(self, field: dict[str, Any]):
        self.field_id = normalize_form_label(field.get("field_id", ""))
        self.display = normalize_form_label(field.get("display_name", ""))
        self.category = normalize_form_label(field.get("category", ""))
        self.semantics = _field_semantics(field)


def _candidate_score(terms: _MatchTerms, normalized: str, semantic: str | None) -> int:
    field_id, display = terms.field_id, terms.display
    score = 0
    if semantic and semantic in terms.semantics:
        score += 100
    elif semantic in _DATE_PARTS.values() and "date_of_birth" in terms.semantics:
        score += 30
    if normalized and normalized == display:
        score += 80
    if normalized and normalized == field_id:
        score += 70
    if semantic and semantic in (field_id, display, terms.category):
        score += 40
    if normalized and display:
        norm_pad = f" {normalized} "
        disp_pad = f" {display} "
        if (len(normalized.split()) >= 2 and norm_pad in disp_pad) or (
            len(display.split()) >= 2 and disp_pad in norm_pad
        ):
            score += 20
    return score


def _decision_fields(
    status: str,
    label: str,
    *,
    score: int | None = None,
    learned: bool = False,
    candidate_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the model-facing decision shape without exposing values."""

    if status == "ambiguous":
        confidence = "low"
        action = "choose_best_candidate_or_ask"
        question = f'Which saved record should I use for "{label}"?'
        learning = "record_after_confirmed_choice_or_correction"
    elif status == "missing":
        confidence = "none"
        action = "ask_for_missing_value"
        question = f'What should I use for "{label}"? You can save it for next time.'
        learning = "offer_save_after_user_answer"
    elif status == "matched":
        confidence = "high" if (score or 0) >= 70 else "medium" if (score or 0) >= 20 else "low"
        action = "use_top_candidate"
        question = None
        learning = (
            "already_learned" if learned else "record_after_confirmed_choice_or_correction"
        )
    else:
        confidence = "none"
        action = "route_to_dedicated_workflow"
        question = None
        learning = "not_applicable"
    guidance = {
        "strategy": "ranked_record_table",
        "action": action,
        "confidence": confidence,
        "question": question,
        "learning": learning,
        "memory_choices": ["use_once", "remember_for_site_and_purpose", "replace_saved_value"]
        if status in {"matched", "ambiguous", "missing"} else [],
        "reuse_notice": "Using your remembered choice for this site and purpose; you can change it."
        if learned else None,
    }
    out: dict[str, Any] = {
        "candidate_rows": candidate_rows or [],
        "confidence": confidence,
        "llm_guidance": guidance,
        "question": guidance["question"],
    }
    if status == "matched" and candidate_rows:
        out["group_id"] = candidate_rows[0]["group_id"]
        out["matched_field_ids"] = [candidate_rows[0]["field_id"]]
    return out


def _enrich_candidate_row(
    candidate: dict[str, Any],
    gid: str,
    *,
    rank: int,
    score: int,
    group_metadata: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        key: candidate[key]
        for key in (
            "field_id",
            "category",
            "display_name",
            "sensitivity",
            "allowed_origins",
            "allowed_purposes",
        )
        if key in candidate
    }
    row["group_id"] = gid
    info = (group_metadata or {}).get(gid)
    if isinstance(info, dict):
        if info.get("group_label"):
            row["group_label"] = info["group_label"]
        if "is_primary" in info:
            row["is_primary"] = bool(info["is_primary"])
        if info.get("matches_self_profile") is True:
            row["matches_self_profile"] = True
        if info.get("recipient_initials"):
            row["recipient_initials"] = info["recipient_initials"]
        if info.get("state"):
            row["state"] = info["state"]
        if info.get("country"):
            row["country"] = info["country"]
        if info.get("summary"):
            row["group_summary"] = info["summary"]
        if isinstance(info.get("confirmed_meaning"), dict):
            row["confirmed_meaning"] = dict(info["confirmed_meaning"])
    else:
        provenance = candidate.get("provenance")
        if isinstance(provenance, dict):
            group_label = provenance.get("group_label") or provenance.get("label") or provenance.get("hint")
            if isinstance(group_label, str) and group_label.strip():
                row["group_label"] = group_label.strip()
            if provenance.get("is_primary") is True:
                row["is_primary"] = True
    raw_origins = candidate.get("allowed_origins") or []
    if any(isinstance(o, str) and o.strip() and o.strip() != "*" for o in raw_origins):
        row["origin_restricted"] = True
    row["rank"] = rank
    row["score"] = score
    return row


class _Candidate:
    """Saved metadata prepared once for all inputs in one form."""

    def __init__(
        self,
        field: dict[str, Any],
        bonus: int,
        unverified: bool,
        group_metadata: dict[str, dict[str, Any]] | None,
    ) -> None:
        self.field = field
        self.bonus = bonus
        self.unverified = unverified
        self.terms = _MatchTerms(field)
        self.gid = profile_group_id(field)
        info = (group_metadata or {}).get(self.gid)
        provenance = field.get("provenance")
        self.chrome_group = None
        if isinstance(provenance, dict) and provenance.get("source") == "chrome-structured-address":
            self.chrome_group = (
                provenance.get("source_profile_id"),
                provenance.get("source_guid") or provenance.get("source_guid_hash"),
            )
        self.primary = (
            isinstance(info, dict) and info.get("is_primary") is True
        ) or (
            isinstance(provenance, dict) and provenance.get("is_primary") is True
        )
        self.matches_self = isinstance(info, dict) and info.get("matches_self_profile") is True


def _form_persona(
    section: str | None, requested: str | None,
    subjects: set[str], roles: dict[str, set[str]],
) -> str | None:
    """Bind a family section to one subject before scoring or applying feedback."""
    if section == "ambiguous":
        return ""
    if not section or section not in _PERSON_SECTIONS.values():
        if requested or len(subjects) < 2:
            return requested
        return ""  # A mixed family pool needs an explicit choice.
    choices = roles.get(section, set())
    if not choices and section in subjects:
        choices = {section}
    if not choices and section in {"patient", "dependent"}:
        choices = {s for s in subjects if s == "dependent" or s.startswith("dependent_")}
        if section == "patient" and requested and not roles.get(section):
            choices = {requested}
    if requested:
        return requested if requested in choices else ""
    return next(iter(choices)) if len(choices) == 1 else ""


def match_form_fields(
    fields: list[dict[str, Any]],
    profile_fields: list[dict[str, Any]],
    preferences: dict[str, dict[str, Any]] | None = None,
    *,
    target_origin: str | None = None,
    purpose: str | None = None,
    group_metadata: dict[str, dict[str, Any]] | None = None,
    persona: str | None = None,
) -> list[dict[str, Any]]:
    """Return value-free mapping guidance for visible form fields."""

    if persona is not None:
        if not isinstance(persona, str) or not persona.strip():
            raise ValueError("persona must be nonempty text")
        persona = persona.strip().lower()
    classified = [classify_form_field(raw, target_origin=target_origin) for raw in fields]
    parts = {item.normalized_label for item in classified if not item.routed_status}
    if _DATE_PARTS.keys() <= parts:
        classified = [replace(item, semantic=_DATE_PARTS[item.normalized_label])
                      if not item.routed_status and not item.semantic and item.normalized_label in _DATE_PARTS
                      else item for item in classified]
    scorable = [
        item.routed_status is None and not _is_address_line2_field(raw, item.label)
        for raw, item in zip(fields, classified, strict=True)
    ]
    group_semantics: dict[str, set[str]] = {}
    group_is_structured: set[str] = set()
    eligible_fields: list[_Candidate] = []
    excluded_fields: list[dict[str, Any]] = []
    subjects: set[str] = set()
    roles: dict[str, set[str]] = {}
    for field in (profile_fields if any(scorable) else ()):
        group = (group_metadata or {}).get(profile_group_id(field), {})
        if group.get("persona") and not field.get("persona"):
            field = {**field, "persona": group["persona"], "source_group_id": profile_group_id(field)}
        if field.get("persona"):
            subjects.add(field["persona"])
            for role in field.get("persona_roles", ()):
                roles.setdefault(role, set()).add(field["persona"])
        ok, bonus, unverified = _scope_eligibility(field, target_origin, purpose)
        if not ok:
            excluded_fields.append(field)
            continue
        candidate = _Candidate(field, bonus, unverified, group_metadata)
        eligible_fields.append(candidate)
        group_semantics.setdefault(candidate.gid, set()).update(candidate.terms.semantics)
        if candidate.chrome_group is not None:
            group_is_structured.add(candidate.gid)

    form_address_semantics: set[str] = set()
    shared_preferred_by_section: dict[str | None, str] = {}
    for item in classified:
        if item.routed_status is not None:
            continue
        if item.semantic in _ADDRESS_COMPONENT_SEMANTICS:
            form_address_semantics.add(item.semantic)
        if (
            item.semantic in _ADDRESS_COMPONENT_SEMANTICS
            or item.normalized_label in _ADDRESS_GROUP_LABELS
        ) and not is_ephemeral_locator_uid(item.normalized_label):
            pref = (preferences or {}).get(item.normalized_label, {})
            pref_gid = pref.get("group_id")
            if isinstance(pref_gid, str) and pref_gid:
                shared_preferred_by_section[item.section] = pref_gid

    multi_component_address_form = len(form_address_semantics) >= 2
    group_address_coverage: dict[str, int] = {
        gid: len(sems & form_address_semantics)
        for gid, sems in group_semantics.items()
    }
    max_address_coverage = max(group_address_coverage.values(), default=0)

    result: list[dict[str, Any]] = []
    address_rows_by_section: dict[str | None, list[tuple[int, str, bool]]] = {}

    for raw, item, can_score in zip(fields, classified, scorable, strict=True):
        label = item.label
        normalized = item.normalized_label
        uid = _extract_locator_uid(raw)
        base: dict[str, Any] = {
            "field_id": raw.get("field_id"),
            **({"uid": uid} if uid is not None else {}),
            "label": label,
            "normalized_label": normalized,
            "required": bool(raw.get("required", False)),
        }
        if ("webauthn" in str(raw.get("autocomplete", "")).lower().split()
                or raw.get("webauthn") is True or "passkey" in normalized.split()):
            base["passkey_handoff"] = {
                "detected": True, "action": "Use Touch ID or the system passkey prompt",
                **({"trigger_uid": uid} if uid else {}),
            }
        base.update(widget_descriptor(raw, item))
        locator_hints = _locator_hints(raw)
        if locator_hints:
            base["locator_hints"] = locator_hints
        if raw.get("page_default") is True or raw.get("value_state") == "page_default":
            base["value_state"] = "page_default"

        if item.routed_status is not None:
            routed_row: dict[str, Any] = (
                base
                | {
                    "status": item.routed_status,
                    "candidates": [],
                    "reason": item.reason,
                    **(
                        {"classification_basis": item.classification_basis}
                        if item.classification_basis
                        else {}
                    ),
                }
                | _decision_fields(item.routed_status, label)
            )
            result.append(routed_row)
            continue

        semantic = item.semantic
        section = item.section
        if section:
            base["section"] = section

        selected = _form_persona(section, persona, subjects, roles)
        if (semantic in {"emergency_contact_name", "emergency_contact_phone"}
                and "emergency_contact" not in subjects and "emergency_contact" not in roles):
            selected = _form_persona(None, persona, subjects, roles)
        if selected:
            base["persona"] = selected
        split_phone = _is_split_phone_field(raw, label, semantic)
        composite_semantics = _COMPOSITE_SEMANTICS.get(normalized)
        preference = (
            {}
            if is_ephemeral_locator_uid(label) or is_ephemeral_locator_uid(normalized)
            else (preferences or {}).get(normalized, {})
        )
        preferred_field_ids = set(preference.get("field_ids", []))
        preferred_group_id = preference.get("group_id") or (
            shared_preferred_by_section.get(section)
            if semantic in _ADDRESS_COMPONENT_SEMANTICS
            else None
        )
        has_learned_preference = False

        use_coverage = (
            multi_component_address_form
            and max_address_coverage >= 2
            and semantic in _ADDRESS_COMPONENT_SEMANTICS
            and not composite_semantics
        )
        scored_entries: list[tuple[int, _Candidate]] = []
        for candidate in (eligible_fields if can_score else ()):
            if selected is not None and (not selected or candidate.field.get("persona") != selected):
                continue
            terms = candidate.terms
            if use_coverage and semantic in terms.semantics:
                score = 120 + group_address_coverage[candidate.gid] * 60
            else:
                score = _candidate_score(terms, normalized, semantic)
                if composite_semantics:
                    if terms.semantics.isdisjoint(composite_semantics):
                        continue
                    score = max(score, 100)
                if score <= 0:
                    continue
            score = max(1, score + candidate.bonus)
            if candidate.primary:
                score += 50
            if candidate.field.get("field_id") in preferred_field_ids or (
                isinstance(preferred_group_id, str) and candidate.gid == preferred_group_id
            ):
                score += 1000
                has_learned_preference = True
            scored_entries.append((score, candidate))

        scored_entries.sort(
            key=lambda entry: (
                -entry[0],
                not entry[1].primary,
                not entry[1].matches_self,
                entry[1].gid,
                str(entry[1].field.get("field_id", "")),
            )
        )

        if not scored_entries:
            excluded_matches = can_score and selected is None and any(
                _candidate_score(terms, normalized, semantic) > 0
                or (composite_semantics and not terms.semantics.isdisjoint(composite_semantics))
                for terms in map(_MatchTerms, excluded_fields)
            )
            status = "missing"
            reason = (
                "choose a persona for this section" if selected == "" else
                "saved profile fields for this label are restricted to other origins or purposes"
                if excluded_matches
                else "no compatible saved profile field"
            )
        elif split_phone:
            status = "ambiguous"
            reason = (
                "split phone input requires formatting the saved phone number into parts; "
                "do not paste the full number"
            )
        elif normalized in _ADDRESS_GROUP_LABELS:
            status = "ambiguous"
            reason = (
                "whole-address fields need agent judgment: choose a complete saved "
                "address group or ask for missing components; one matching component "
                "does not establish a complete address"
            )
        elif scored_entries[0][1].unverified:
            status = "ambiguous"
            reason = (
                "saved profile field is restricted to specific origins or purposes; "
                "provide matching target_origin and purpose before reading values"
            )
        elif len(scored_entries) > 1 and scored_entries[0][0] == scored_entries[1][0]:
            status = "ambiguous"
            chrome_groups = {
                candidate.chrome_group for _, candidate in scored_entries
                if candidate.chrome_group is not None
            }
            if len(chrome_groups) > 1:
                reason = "multiple Chrome profile groups match; acting agent chooses one by meaning before reading values"
            else:
                reason = "multiple saved fields match with the same confidence"
        else:
            status = "matched"
            reason = None

        candidate_rows = [
            _enrich_candidate_row(
                candidate.field,
                candidate.gid,
                rank=rank,
                score=score,
                group_metadata=group_metadata,
            )
            for rank, (score, candidate) in enumerate(
                scored_entries[:_MAX_CANDIDATE_ROWS], start=1
            )
        ]
        row_index = len(result)
        if semantic in _ADDRESS_COMPONENT_SEMANTICS and candidate_rows:
            address_rows_by_section.setdefault(section, []).append(
                (row_index, label, has_learned_preference)
            )
        result.append(
            base
            | {
                "status": status,
                "semantic": semantic,
                "candidates": candidate_rows,
                **_decision_fields(
                    status,
                    label,
                    score=scored_entries[0][0] if scored_entries else None,
                    learned=bool(has_learned_preference and status == "matched"),
                    candidate_rows=candidate_rows,
                ),
                **({"reason": reason} if reason else {}),
                **(
                    {
                        "decision": "agent_judgment",
                        "submission_confirmation": "required_before_submit",
                        "learning": "record_mapping_feedback_after_user_correction_or_confirmed_submit",
                    }
                    if status == "ambiguous"
                    else {}
                ),
                **(
                    {"selection_basis": "learned_mapping"}
                    if has_learned_preference and status == "matched"
                    else {}
                ),
            }
        )

    if multi_component_address_form:
        for sec, rows_in_section in address_rows_by_section.items():
            if len(rows_in_section) >= 2:
                _enforce_address_group_coherence(
                    result,
                    address_row_indices=rows_in_section,
                    group_address_coverage=group_address_coverage,
                    group_is_structured=group_is_structured,
                    shared_preferred_group_id=shared_preferred_by_section.get(sec),
                    group_metadata=group_metadata,
                )
    return result


def _enforce_address_group_coherence(
    result: list[dict[str, Any]],
    *,
    address_row_indices: list[tuple[int, str, bool]],
    group_address_coverage: dict[str, int],
    group_is_structured: set[str],
    shared_preferred_group_id: str | None,
    group_metadata: dict[str, dict[str, Any]] | None,
) -> None:
    """Prevent address components on a multi-field form from splitting across groups."""

    candidate_gids: set[str] = set()
    for idx, _, _ in address_row_indices:
        for cand in result[idx].get("candidates", []):
            gid = cand.get("group_id")
            if isinstance(gid, str):
                candidate_gids.add(gid)

    multi_groups = {
        gid
        for gid in candidate_gids
        if group_address_coverage.get(gid, 0) >= 2 or gid in group_is_structured
    }
    primary_groups = {
        gid
        for gid in multi_groups
        if (
            isinstance((group_metadata or {}).get(gid), dict)
            and (group_metadata or {})[gid].get("is_primary") is True
        )
        or any(
            cand.get("group_id") == gid and cand.get("is_primary") is True
            for idx, _, _ in address_row_indices
            for cand in result[idx].get("candidates", [])
        )
    }

    chosen_group_id: str | None = None
    if shared_preferred_group_id and shared_preferred_group_id in candidate_gids:
        chosen_group_id = shared_preferred_group_id
    elif len(primary_groups) == 1:
        chosen_group_id = next(iter(primary_groups))
    elif len(multi_groups) == 1:
        chosen_group_id = next(iter(multi_groups))

    def _demote_to_ambiguous(row: dict[str, Any], label: str, reason: str) -> None:
        cands = row.get("candidates", [])
        row["status"] = "ambiguous"
        row["reason"] = reason
        row.pop("selection_basis", None)
        row.pop("group_id", None)
        row.pop("matched_field_ids", None)
        row.update(
            _decision_fields(
                "ambiguous",
                label,
                score=cands[0]["score"] if cands else None,
                learned=False,
                candidate_rows=cands,
            )
        )
        row["decision"] = "agent_judgment"
        row["submission_confirmation"] = "required_before_submit"
        row["learning"] = (
            "record_mapping_feedback_after_user_correction_or_confirmed_submit"
        )

    if chosen_group_id is not None:
        for idx, label, _ in address_row_indices:
            row = result[idx]
            if row.get("status") != "matched":
                continue
            top_gid = (row.get("candidates") or [{}])[0].get("group_id")
            if top_gid != chosen_group_id:
                _demote_to_ambiguous(
                    row,
                    label,
                    "selected address group does not include this component; avoid mixing address groups",
                )
        return

    if len(multi_groups) >= 2:
        for idx, label, has_pref in address_row_indices:
            row = result[idx]
            if row.get("status") == "matched" and not has_pref:
                _demote_to_ambiguous(
                    row,
                    label,
                    "multiple Chrome profile groups match; acting agent chooses one by meaning before reading values",
                )
