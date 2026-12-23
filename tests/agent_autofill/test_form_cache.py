# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Tests for deterministic value-free form-structure fingerprint caching."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from agent_autofill.context_memory import ContextMemory
from agent_autofill.server import _call
from agent_autofill.service import Broker, BrokerError
from agent_autofill.storage import Store

SCOPE = {"target_origin": "https://checkout.example.test", "purpose": "checkout"}


def _seed_broker(store: Store | None = None) -> Broker:
    b = Broker(store or Store())
    b.put_profile("first_name", "contact", "First Name", "Avery")
    b.put_profile("email", "contact", "Email", "avery@example.test")
    b.put_profile("street", "address", "Street Address", "742 Evergreen Terrace")
    b.put_profile("city", "address", "City", "Springfield")
    return b


def _sample_fields() -> list[dict]:
    return [
        {
            "uid": "u10",
            "id": "first-name",
            "name": "given_name",
            "label": "First Name",
            "type": "text",
            "autocomplete": "given-name",
            "role": "textbox",
            "placeholder": "First name",
            "required": True,
        },
        {
            "uid": "@u11",
            "id": "email-input",
            "name": "email",
            "label": "Email",
            "type": "email",
            "autocomplete": "email",
            "role": "textbox",
            "required": True,
        },
    ]


def _strip_cache_flag(rows: list[dict]) -> list[dict]:
    return [{k: v for k, v in row.items() if k != "cache_hit"} for row in rows]


def test_cache_hit_full_and_fingerprint_only_with_camel_alias():
    b = _seed_broker()
    fields = _sample_fields()

    cold = b.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")
    assert cold[0]["cache_hit"] is False
    fp = cold[0]["form_fingerprint"]
    assert isinstance(fp, str) and len(fp) == 64

    warm_full = b.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")
    assert warm_full[0]["cache_hit"] is True
    assert warm_full[0]["form_fingerprint"] == fp
    assert _strip_cache_flag(warm_full) == _strip_cache_flag(cold)

    warm_fp = b.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="agent-a")
    assert warm_fp[0]["cache_hit"] is True
    assert warm_fp[0]["form_fingerprint"] == fp
    assert _strip_cache_flag(warm_fp) == _strip_cache_flag(cold)

    warm_alias = b.match_form_fields(formFingerprint=fp, **SCOPE, agent_id="agent-a")
    assert warm_alias[0]["cache_hit"] is True
    assert _strip_cache_flag(warm_alias) == _strip_cache_flag(cold)

    warm_both = b.match_form_fields(fields=fields, form_fingerprint=fp, **SCOPE, agent_id="agent-a")
    assert warm_both[0]["cache_hit"] is True
    assert _strip_cache_flag(warm_both) == _strip_cache_flag(cold)


def test_fail_fast_on_miss_mismatch_and_invalid_inputs():
    b = _seed_broker()
    fields = _sample_fields()

    with pytest.raises(BrokerError, match="form_fingerprint_miss"):
        b.match_form_fields(form_fingerprint="0" * 64, **SCOPE, agent_id="agent-a")

    with pytest.raises(BrokerError, match="form_fingerprint_miss"):
        b.match_form_fields(form_fingerprint=123, **SCOPE, agent_id="agent-a")  # type: ignore[arg-type]

    with pytest.raises(BrokerError, match="fields must contain 1 to 100 items"):
        b.match_form_fields(**SCOPE, agent_id="agent-a")

    cold = b.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")
    fp = cold[0]["form_fingerprint"]

    with pytest.raises(BrokerError, match="form_fingerprint_mismatch"):
        b.match_form_fields(fields=fields, form_fingerprint="f" * 64, **SCOPE, agent_id="agent-a")

    with pytest.raises(BrokerError, match="form_fingerprint_mismatch"):
        b.match_form_fields(
            form_fingerprint=fp,
            formFingerprint="a" * 64,
            **SCOPE,
            agent_id="agent-a",
        )


def test_invalidation_on_field_mutation_and_scope_changes():
    b = _seed_broker()
    fields = _sample_fields()
    cold = b.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")
    fp = cold[0]["form_fingerprint"]

    # Origin normalization matches the same cache entry.
    norm_hit = b.match_form_fields(
        form_fingerprint=fp,
        target_origin="HTTPS://CHECKOUT.EXAMPLE.TEST:443/",
        purpose="checkout",
        agent_id="agent-a",
    )
    assert norm_hit[0]["cache_hit"] is True

    # Different origin, purpose, persona, limit, or agent_id must miss.
    for kwargs in [
        {"target_origin": "https://other.example.test", "purpose": "checkout", "agent_id": "agent-a"},
        {"target_origin": SCOPE["target_origin"], "purpose": "signup", "agent_id": "agent-a"},
        {**SCOPE, "persona": "self", "agent_id": "agent-a"},
        {**SCOPE, "limit": 1, "agent_id": "agent-a"},
        {**SCOPE, "agent_id": "agent-b"},
    ]:
        with pytest.raises(BrokerError, match="form_fingerprint_miss"):
            b.match_form_fields(form_fingerprint=fp, **kwargs)

    # Any structural mutation changes the fingerprint and misses cache.
    mutated = _sample_fields()
    mutated[0]["required"] = False
    after_mut = b.match_form_fields(fields=mutated, **SCOPE, agent_id="agent-a")
    assert after_mut[0]["cache_hit"] is False
    assert after_mut[0]["form_fingerprint"] != fp

    # Order change also changes fingerprint.
    reordered = list(reversed(_sample_fields()))
    after_order = b.match_form_fields(fields=reordered, **SCOPE, agent_id="agent-a")
    assert after_order[0]["cache_hit"] is False
    assert after_order[0]["form_fingerprint"] != fp


def test_invalidation_on_store_mutations_feedback_and_context():
    b = _seed_broker()
    token = b.create_agent("agent-a")
    b.enable_trusted_local("agent-a")
    fields = _sample_fields()

    fp = b.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")[0]["form_fingerprint"]
    assert b.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="agent-a")[0]["cache_hit"] is True

    # Profile write immediately invalidates.
    b.put_profile("email", "contact", "Email", "updated@example.test")
    with pytest.raises(BrokerError, match="form_fingerprint_miss"):
        b.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="agent-a")

    # Re-warm, then record form mapping feedback -> immediately invalidates.
    re = b.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")
    assert re[0]["cache_hit"] is False
    assert re[0]["form_fingerprint"] == fp
    b.record_form_mapping_feedback(
        "agent-a",
        target_origin=SCOPE["target_origin"],
        purpose=SCOPE["purpose"],
        field_label="Email",
        selected_field_ids=["email"],
        outcome="accepted",
        confirmed=True,
    )
    with pytest.raises(BrokerError, match="form_fingerprint_miss"):
        b.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="agent-a")

    # Re-warm via MCP _call, then write context memory -> immediately invalidates.
    b.grant("agent-a", "profile.read", "*", SCOPE["target_origin"], SCOPE["purpose"])
    b.grant("agent-a", "profile.write", "*", SCOPE["target_origin"], SCOPE["purpose"])
    rows = _call(
        b,
        "match_form_fields",
        {"agent_id": "agent-a", "agent_token": token, "fields": fields, **SCOPE},
    )
    assert rows[0]["cache_hit"] is False
    ctx = ContextMemory(b)
    ctx.write(
        "agent-a",
        kind="bundle",
        record_id="self_contact",
        data={
            "subject": "self",
            "role": "primary",
            "currentness": "current",
            "title": "Primary contact",
            "fields": {"email": "email", "first_name": "first_name"},
        },
        expected_revision=0,
        target_origin=SCOPE["target_origin"],
        purpose=SCOPE["purpose"],
        confirmed=True,
    )
    with pytest.raises(BrokerError, match="form_fingerprint_miss"):
        _call(
            b,
            "match_form_fields",
            {"agent_id": "agent-a", "agent_token": token, "formFingerprint": fp, **SCOPE},
        )


def test_cross_connection_wal_and_replaced_store_invalidation(tmp_path):
    db_path = tmp_path / "vault.sqlite"
    key = b"k" * 32
    b1 = _seed_broker(Store(db_path, key=key))
    b2 = Broker(Store(db_path, key=key))
    try:
        fields = _sample_fields()
        fp = b1.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")[0]["form_fingerprint"]
        assert b1.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="agent-a")[0]["cache_hit"] is True

        # Second connection writes to WAL -> b1 must immediately invalidate.
        b2.put_profile("phone", "contact", "Phone", "+1-555-0100")
        with pytest.raises(BrokerError, match="form_fingerprint_miss"):
            b1.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="agent-a")

        # Re-warm on b1.
        assert b1.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")[0]["cache_hit"] is False
        assert b1.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="agent-a")[0]["cache_hit"] is True

        if os.name != "nt":
            # Replacing the SQLite file atomically must fail fast with BrokerError form_fingerprint_miss.
            other_path = tmp_path / "replacement.sqlite"
            b3 = _seed_broker(Store(other_path, key=key))
            b3.store.db.close()
            os.replace(other_path, db_path)
            with pytest.raises(BrokerError, match="form_fingerprint_miss"):
                b1.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="agent-a")
    finally:
        b1.store.db.close()
        b2.store.db.close()


def test_grant_expiry_invalidates_context_scoped_cache_without_db_write():
    b = _seed_broker()
    b.create_agent("writer")
    b.grant("writer", "profile.read", "*", SCOPE["target_origin"], SCOPE["purpose"])
    b.grant("writer", "profile.write", "*", SCOPE["target_origin"], SCOPE["purpose"])
    b.create_agent("scoped-agent")
    ContextMemory(b).write(
        "writer",
        kind="bundle",
        record_id="self_contact",
        data={
            "subject": "self",
            "role": "primary",
            "currentness": "current",
            "title": "Primary contact",
            "fields": {"email": "email", "first_name": "first_name"},
        },
        expected_revision=0,
        target_origin=SCOPE["target_origin"],
        purpose=SCOPE["purpose"],
        confirmed=True,
    )
    grant = b.grant(
        "scoped-agent",
        "profile.read",
        "*",
        SCOPE["target_origin"],
        SCOPE["purpose"],
        expires_in=60,
    )
    fields = _sample_fields()
    fp = b.match_form_fields(fields=fields, **SCOPE, agent_id="scoped-agent")[0]["form_fingerprint"]
    assert b.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="scoped-agent")[0]["cache_hit"] is True

    # Simulate expiry of the cached grant entry without writing to SQLite.
    key = ("scoped-agent", SCOPE["target_origin"], SCOPE["purpose"], None, 100, fp)
    _, rich_groups, encoded = b._form_cache._plans[key]
    b._form_cache._plans[key] = (datetime.now(UTC) - timedelta(seconds=1), rich_groups, encoded)
    assert grant.expires_at
    with pytest.raises(BrokerError, match="form_fingerprint_miss"):
        b.match_form_fields(form_fingerprint=fp, **SCOPE, agent_id="scoped-agent")


def test_lru_eviction_at_32_entries():
    b = _seed_broker()
    fps: list[str] = []
    for idx in range(33):
        fields = [{"uid": f"@u{idx}", "label": "Email", "id": f"field-{idx}", "type": "email"}]
        rows = b.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")
        assert rows[0]["cache_hit"] is False
        fps.append(rows[0]["form_fingerprint"])
        if idx == 0:
            # Touch entry 0 after adding entry 0 (still oldest once 1..32 arrive).
            assert b.match_form_fields(form_fingerprint=fps[0], **SCOPE, agent_id="agent-a")[0]["cache_hit"] is True

    # Entry 0 was evicted after 33 distinct entries; entry 32 is still warm.
    with pytest.raises(BrokerError, match="form_fingerprint_miss"):
        b.match_form_fields(form_fingerprint=fps[0], **SCOPE, agent_id="agent-a")
    assert b.match_form_fields(form_fingerprint=fps[-1], **SCOPE, agent_id="agent-a")[0]["cache_hit"] is True


def test_rich_group_metadata_preserved_on_cache_hit_and_never_stored_in_cache():
    b = Broker()
    secret_street = "9876 Secret Canyon Way"
    secret_name = "Jordan Secretname"
    prov = {
        "source": "chrome-structured-address",
        "source_profile_id": "Default",
        "source_guid": "guid-home-1",
        "group_label": "Home Address Label",
        "is_primary": True,
    }
    b.put_profile("addr_name", "address", "Full Name", secret_name, provenance={**prov, "field_type": "name"})
    b.put_profile("addr_street", "address", "Street", secret_street, provenance={**prov, "field_type": "street"})
    b.put_profile("addr_state", "address", "State", "CA", provenance={**prov, "field_type": "state"})
    b.put_profile("addr_country", "address", "Country", "US", provenance={**prov, "field_type": "country"})

    fields = [
        {
            "uid": "@u1",
            "label": "Street Address",
            "name": "street",
            "value": "DO-NOT-CACHE-INPUT-VALUE",
            "defaultValue": "DO-NOT-CACHE-DEFAULT",
            "password": "DO-NOT-CACHE-PASSWORD",
        },
        {
            "uid": "@u2",
            "tag": "iframe",
            "src": "https://js.stripe.com/v3/elements-inner-card.html?token=sk_live_do_not_hash",
            "title": "Secure card payment input frame",
        },
    ]
    cold = b.match_form_fields(fields=fields, **SCOPE, agent_id="agent-a")
    fp = cold[0]["form_fingerprint"]
    assert cold[0]["cache_hit"] is False
    cand = cold[0]["candidates"][0]
    assert cand["group_label"] == "Home Address Label"
    assert cand["state"] == "CA"
    assert cand["country"] == "US"
    assert cand["recipient_initials"] == "J. S."
    assert "group_summary" in cand

    # Same fields with different secret values / iframe query tokens produce IDENTICAL fingerprint & hit cache.
    fields_other_secrets = [
        {
            "uid": "@u1",
            "label": "Street Address",
            "name": "street",
            "value": "DIFFERENT-SECRET-VALUE",
        },
        {
            "uid": "@u2",
            "tag": "iframe",
            "src": "https://js.stripe.com/v3/other-path?token=different_token_999",
            "title": "Secure card payment input frame",
        },
    ]
    warm = b.match_form_fields(fields=fields_other_secrets, **SCOPE, agent_id="agent-a")
    assert warm[0]["cache_hit"] is True
    assert warm[0]["form_fingerprint"] == fp
    assert _strip_cache_flag(warm) == _strip_cache_flag(cold)

    # Verify cached serialized plan contains ZERO profile values, group summaries, initials, labels, or tokens.
    cached_blobs = json.dumps([encoded for _, _, encoded in b._form_cache._plans.values()])
    for forbidden in (
        secret_street,
        secret_name,
        "DO-NOT-CACHE-INPUT-VALUE",
        "DO-NOT-CACHE-DEFAULT",
        "DO-NOT-CACHE-PASSWORD",
        "sk_live_do_not_hash",
        "Home Address Label",
        "J. S.",
        "group_summary",
    ):
        assert forbidden not in cached_blobs
