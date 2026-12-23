# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Broker-local form plans. Only structural input and ranking decisions survive a call."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from datetime import UTC, datetime
from threading import Lock
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from .form_classify import normalize_locator_uid
from .form_memory import _enrich_candidate_row
from .service_scope import BrokerError

if TYPE_CHECKING:
    from .service import Broker

_TEXT = frozenset("""
    field_id id label display_name name autocomplete type role tag title placeholder
    aria_label aria-label aria_haspopup aria-haspopup aria_autocomplete aria-autocomplete
    section group_legend inputmode
""".split())
_FLAGS = frozenset("""
    required webauthn obscured blocked validation_error task_specific consent page_default
    disabled readonly hidden multiple
""".split())
_RICH_GROUP_KEYS = (
    "group_label",
    "matches_self_profile",
    "recipient_initials",
    "state",
    "country",
    "group_summary",
    "confirmed_meaning",
)
MISS = "form_fingerprint_miss: send full field metadata"
MISMATCH = "form_fingerprint_mismatch: send full field metadata without a fingerprint"


def store_revision(broker: Broker) -> tuple[int, ...]:
    try:
        return broker.store.revision()
    except ValueError as exc:
        raise BrokerError(str(exc)) from None


def descriptor(raw: dict[str, Any]) -> dict[str, Any]:
    """Project before hashing and scoring so both see exactly the same fields."""
    if not isinstance(raw, dict):
        raise BrokerError("each form field must be an object")
    field: dict[str, Any] = {}
    for key, value in raw.items():
        if value is None:
            continue
        if key in _TEXT and isinstance(value, str):
            field[key] = value
        elif key in _FLAGS and isinstance(value, bool):
            field[key] = value
        elif key == "maxlength" and type(value) is int:
            field[key] = value
        elif key == "uid":
            if uid := normalize_locator_uid(value):
                field[key] = uid
        elif key == "value_state" and value in ("stored_profile", "page_default", "user_entered"):
            field[key] = value
        elif key == "src" and isinstance(value, str):
            # Hosted frames need only the provider origin. Paths and queries can carry tokens.
            try:
                url = urlsplit(value)
                if url.scheme in ("http", "https") and url.hostname:
                    field[key] = f"{url.scheme}://{url.hostname.rstrip('.')}"
            except ValueError:
                continue
        elif key in _TEXT or key in _FLAGS or key in ("maxlength", "src", "value_state"):
            raise BrokerError("invalid form field metadata")
    return field


def fingerprint(origin, purpose, persona, fields) -> str:
    canonical = json.dumps([origin, purpose, persona, fields], ensure_ascii=False,
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


# The fingerprint covers the entire form. The output limit and authenticated
# identity affect the plan independently of the public structure digest.
Key = tuple[str | None, str | None, str | None, str | None, int, str]
Rows = list[dict[str, Any]]


class FormCache:
    def __init__(self) -> None:
        self._lock = Lock()
        self._revision: tuple[int, ...] = ()
        self._plans: OrderedDict[Key, tuple[datetime | None, bool, str]] = OrderedDict()

    def lookup(self, key: Key, revision: tuple[int, ...], broker: Broker) -> Rows | None:
        with self._lock:
            if revision != self._revision:
                self._plans.clear()
                self._revision = revision
                return None
            plan = self._plans.get(key)
            if plan is None:
                return None
            expiry, rich_groups, encoded = plan
            if expiry and expiry <= datetime.now(UTC):
                del self._plans[key]
                return None
            self._plans.move_to_end(key)

        # Fetch display metadata only for ranked IDs. Never retain profile values,
        # free-form record labels, confirmed context, initials or address summaries.
        groups = {g["group_id"]: g for g in broker.list_profile_groups()} if rich_groups else {}
        records: dict[str, dict[str, Any]] = {}
        rows = json.loads(encoded)
        for row in rows:
            candidates = []
            for fid, gid, rank, score, primary in row["candidates"]:
                if fid not in records:
                    record = broker.store.get("profile", fid)
                    if record is None:
                        raise BrokerError(MISS)
                    records[fid] = broker._profile_defaults(fid, record)
                if not rich_groups and primary is not None:
                    groups[gid] = {"is_primary": primary}
                candidates.append(_enrich_candidate_row(
                    records[fid], gid, rank=rank, score=score, group_metadata=groups
                ))
            row["candidate_rows"] = row["candidates"] = candidates
        if revision != store_revision(broker) or (expiry and expiry <= datetime.now(UTC)):
            raise BrokerError(MISS)
        return rows

    def remember(self, key: Key, revision: tuple[int, ...], expiry: datetime | None, rows: Rows) -> None:
        plan = []
        rich_groups = False
        for row in rows:
            item = {k: v for k, v in row.items() if k not in ("candidates", "candidate_rows")}
            matches = []
            for c in row["candidates"]:
                matches.append((c["field_id"], c["group_id"], c["rank"], c["score"], c.get("is_primary")))
                rich_groups |= any(k in c for k in _RICH_GROUP_KEYS)
            item["candidates"] = matches
            plan.append(item)
        # Serialization detaches every nested object from the caller.
        encoded = json.dumps(plan, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            if revision == self._revision:
                self._plans[key] = (expiry, rich_groups, encoded)
                self._plans.move_to_end(key)
                if len(self._plans) > 32:
                    self._plans.popitem(last=False)
