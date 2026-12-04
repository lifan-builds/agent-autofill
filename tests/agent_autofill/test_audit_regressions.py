# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Regression tests for verified audit fixes and monolith modularization."""

from __future__ import annotations

import pytest

from agent_autofill import cli, form_classify, form_dictionaries, form_memory, service
from agent_autofill.form_classify import FormFieldClassification, classify_form_field
from agent_autofill.form_memory import (
    is_ephemeral_locator_uid,
    match_form_fields,
    normalize_locator_uid,
)
from agent_autofill.service import (
    _FORM_MAPPING_NAMESPACE,
    Broker,
    BrokerError,
)
from agent_autofill.service_credentials import _CredentialMixin
from agent_autofill.service_financial import _FinancialMixin
from agent_autofill.service_otp import _OtpMixin
from agent_autofill.service_scope import _ScopeMixin
from agent_autofill.storage import Store


def _make_broker() -> Broker:
    broker = Broker(Store(":memory:", key=b"r" * 32))
    broker.create_agent("service:test")
    broker.enable_trusted_local("service:test")
    broker.put_profile("primary_email", "contact", "Email", "ada@example.test")
    broker.put_profile("primary_phone", "contact", "Phone", "+1-555-0100")
    broker.put_profile("home_city", "address", "City", "Seattle")
    broker.put_profile("home_postcode", "address", "Postal code", "98101")
    return broker


def test_resolve_semantic_falls_back_for_generic_labels_and_fallback_ids() -> None:
    broker = _make_broker()
    rows = broker.match_form_fields(
        [
            {"label": "Contact", "type": "email"},
            {"field_id": "fld_12", "type": "email"},
            {"label": "Reach us", "type": "tel"},
            {"label": "Primary contact", "aria_label": "Email address"},
            {"label": "Where to ship", "placeholder": "Postal code"},
            {"label": "Location", "name": "city"},
        ],
        target_origin="https://checkout.example.test",
        purpose="checkout",
    )
    assert [row["semantic"] for row in rows] == [
        "email",
        "email",
        "phone",
        "email",
        "postcode",
        "city",
    ]
    assert [row["status"] for row in rows] == ["matched"] * 6
    assert rows[0]["matched_field_ids"] == ["primary_email"]
    assert rows[1]["matched_field_ids"] == ["primary_email"]
    assert rows[2]["matched_field_ids"] == ["primary_phone"]
    assert rows[3]["matched_field_ids"] == ["primary_email"]
    assert rows[4]["matched_field_ids"] == ["home_postcode"]
    assert rows[5]["matched_field_ids"] == ["home_city"]


@pytest.mark.parametrize(
    "ephemeral_label",
    ["@u1", "u1", "@U42", "u42", "@a7", "a7", "@e12", "e12", "@ocr5", "ocr5", "@u11 *"],
)
def test_record_form_mapping_feedback_rejects_ephemeral_snapshot_uids(
    ephemeral_label: str,
) -> None:
    broker = _make_broker()
    with pytest.raises(BrokerError, match="ephemeral snapshot locator uid"):
        broker.record_form_mapping_feedback(
            "service:test",
            target_origin="https://portal.example.test",
            purpose="signup",
            field_label=ephemeral_label,
            selected_field_ids=["primary_email"],
            confirmed=True,
        )
    assert (
        broker.store.db.execute(
            "select count(*) from kv where namespace=?", (_FORM_MAPPING_NAMESPACE,)
        ).fetchone()[0]
        == 0
    )


def test_match_form_fields_ignores_ephemeral_uid_learned_preferences() -> None:
    broker = Broker(Store(":memory:", key=b"e" * 32))
    broker.create_agent("service:test")
    broker.enable_trusted_local("service:test")
    broker.put_profile("company_email", "contact", "Company email", "ada@example.test")
    broker.put_profile("work_email", "contact", "Work email", "work@example.test")

    # Simulate a legacy database entry previously persisted under an ephemeral UID.
    legacy_key = broker._form_mapping_key(
        "https://portal.example.test", "signup", "u11"
    )
    broker.store.put(
        _FORM_MAPPING_NAMESPACE,
        legacy_key,
        {
            "target_origin": "https://portal.example.test",
            "purpose": "signup",
            "label": "u11",
            "field_ids": ["work_email"],
            "group_id": None,
            "outcome": "accepted",
        },
    )

    rows = broker.match_form_fields(
        [{"uid": "@u11", "type": "email"}],
        target_origin="https://portal.example.test",
        purpose="signup",
    )
    assert rows[0]["uid"] == "@u11"
    assert rows[0]["label"] == "@u11"
    # Without applying the poisoned ephemeral mapping, both saved emails tie cleanly
    # as ambiguous instead of silently forcing work_email as a learned_mapping.
    assert rows[0]["status"] == "ambiguous"
    assert rows[0].get("selection_basis") != "learned_mapping"

    # Direct form_memory.match_form_fields also ignores ephemeral UID preferences.
    direct = match_form_fields(
        [{"uid": "@u11", "type": "email"}],
        list(broker._iter_profile_fields()),
        preferences={"u11": {"field_ids": ["work_email"]}},
    )
    assert direct[0]["status"] == "ambiguous"
    assert direct[0].get("selection_basis") != "learned_mapping"


def test_classify_form_field_keeps_pass1_and_pass2_in_sync() -> None:
    with pytest.raises(ValueError, match="each form field needs a label"):
        classify_form_field({})

    pw = classify_form_field({"label": "City", "type": "password"})
    assert isinstance(pw, FormFieldClassification)
    assert pw.routed_status == "credential"
    assert pw.semantic is None

    cred_ac = classify_form_field(
        {"label": "Member secret", "autocomplete": "current-password", "name": "street"}
    )
    assert cred_ac.routed_status == "credential"
    assert cred_ac.semantic is None

    otp_ac = classify_form_field(
        {"label": "Token input", "autocomplete": "one-time-code", "name": "postcode"}
    )
    assert otp_ac.routed_status == "transient"
    assert otp_ac.semantic is None

    # Pass 1 must NOT treat a password/credential/one-time-code field as an address
    # component even if its label or name looks like an address field.
    broker = Broker(Store(":memory:", key=b"p" * 32))
    home_prov = {
        "source": "chrome-structured-address",
        "source_profile_id": "default",
        "source_guid_hash": "home",
        "group_label": "Home",
    }
    work_prov = {
        "source": "chrome-structured-address",
        "source_profile_id": "default",
        "source_guid_hash": "work",
        "group_label": "Work",
    }
    broker.put_profile("home_street", "address", "Street", "100 Main St", provenance=home_prov)
    broker.put_profile("home_city", "address", "City", "Seattle", provenance=home_prov)
    broker.put_profile("work_street", "address", "Street", "200 Market St", provenance=work_prov)

    # Only ONE real address component ("Street") is present; the second field has
    # label="City" but type="password", and the third has autocomplete="one-time-code"
    # + name="postcode". Neither may inflate Pass 1's address-component count.
    rows = broker.match_form_fields(
        [
            {"label": "Street"},
            {"label": "City", "type": "password"},
            {"label": "Check", "autocomplete": "one-time-code", "name": "postcode"},
            {"label": "Member handle", "autocomplete": "username", "name": "city"},
        ],
        target_origin="https://portal.example.test",
        purpose="login",
    )
    assert rows[1]["status"] == "credential"
    assert rows[2]["status"] == "transient"
    assert rows[3]["status"] == "credential"
    # Because Pass 1 saw only 1 address component (Street), home_street (which also
    # has home_city) must NOT receive a multi-component address coverage bonus over
    # work_street; both street candidates tie as ambiguous.
    assert rows[0]["status"] == "ambiguous"
    assert rows[0]["candidates"][0]["score"] == rows[0]["candidates"][1]["score"]

    # Empty descriptor anywhere in the batch raises BrokerError consistently.
    with pytest.raises(BrokerError, match="each form field needs a label"):
        broker.match_form_fields([{"label": "Street"}, {}])


def test_normalize_locator_uid_and_module_reexports() -> None:
    assert normalize_locator_uid("  @U42 ") == "@u42"
    assert normalize_locator_uid("@OCR9") == "@ocr9"
    assert normalize_locator_uid("A12") == "@a12"
    assert normalize_locator_uid("A12", allow_bare=False) is None
    assert normalize_locator_uid("not-a-uid") is None
    assert is_ephemeral_locator_uid("@u42") is True
    assert is_ephemeral_locator_uid("u42") is True
    assert is_ephemeral_locator_uid("Email address") is False

    # Modularized architecture invariants & 100% back-compat re-exports
    assert issubclass(Broker, (_OtpMixin, _FinancialMixin, _CredentialMixin, _ScopeMixin))
    assert form_memory.classify_form_field is form_classify.classify_form_field
    assert form_memory._CHROME_FIELD_SEMANTICS is form_dictionaries._CHROME_FIELD_SEMANTICS
    assert service.Broker is Broker
    assert hasattr(cli, "_NO_BROKER_HANDLERS")
    assert hasattr(cli, "_BROKER_HANDLERS")
    assert "revoke-agent" in cli._BROKER_HANDLERS
