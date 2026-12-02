# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Tests for faster-mac-use structured form descriptor @uid pass-through and MCP contract."""

from __future__ import annotations

import json

import pytest

from agent_autofill.catalog import TOOLS
from agent_autofill.form_memory import (
    effective_form_field_label,
    normalize_locator_uid,
)
from agent_autofill.server import _call
from agent_autofill.service import Broker, BrokerError
from agent_autofill.storage import Store


def _make_broker() -> tuple[Broker, str]:
    broker = Broker(Store(":memory:", key=b"u" * 32))
    token = broker.create_agent("service:antigravity")
    broker.enable_trusted_local("service:antigravity")
    prov = {
        "source": "chrome-structured-address",
        "source_profile_id": "default",
        "source_guid_hash": "home",
        "group_label": "Home address",
        "is_primary": True,
    }
    broker.put_profile(
        "home_email",
        "contact",
        "Email address",
        "ada@example.test",
        provenance={**prov, "field_type": "email"},
    )
    broker.put_profile(
        "home_phone",
        "contact",
        "Phone number",
        "415-555-0199",
        provenance={**prov, "field_type": "phone"},
    )
    broker.put_profile(
        "home_street",
        "address",
        "Street address",
        "100 Synthetic Way",
        provenance={**prov, "field_type": "street"},
    )
    broker.put_profile(
        "home_postcode",
        "address",
        "Postal code",
        "94041",
        provenance={**prov, "field_type": "postcode"},
    )
    return broker, token


def test_normalize_locator_uid_accepts_fmu_uids_and_rejects_arbitrary_secrets() -> None:
    assert normalize_locator_uid("@u1") == "@u1"
    assert normalize_locator_uid(" @U42 ") == "@u42"
    assert normalize_locator_uid("@a7") == "@a7"
    assert normalize_locator_uid("@e3") == "@e3"
    assert normalize_locator_uid("@OCR12") == "@ocr12"
    assert normalize_locator_uid("u9", allow_bare=True) == "@u9"
    assert normalize_locator_uid("u9", allow_bare=False) is None

    # Arbitrary identifiers, numeric OTPs, or secrets must never be echoed as @uid
    for invalid in (
        "",
        "   ",
        None,
        123,
        "123456",
        "hunter2",
        "@secret",
        "@u123456789",
        "@u1;drop",
        "shipping_zip",
    ):
        assert normalize_locator_uid(invalid) is None


def test_match_form_fields_preserves_uid_across_all_statuses_without_leaking_secrets() -> None:
    broker, _ = _make_broker()
    broker.put_profile(
        "work_email",
        "contact",
        "Work email",
        "ada.work@example.test",
        provenance={
            "source": "chrome-structured-address",
            "source_profile_id": "default",
            "source_guid_hash": "work",
            "field_type": "email",
            "group_label": "Work address",
        },
    )

    fields = [
        {
            "uid": "@u1",
            "field_id": "ship_street",
            "label": "Shipping Street Address",
            "name": "shipping_address_1",
            "autocomplete": "shipping address-line1",
            "type": "text",
            "required": True,
        },
        {
            "uid": "u2",
            "field_id": "company_title",
            "label": "Job Title",
            "type": "text",
        },
        {
            "uid": "@u3",
            "field_id": "pwd",
            "label": "Password",
            "type": "password",
            "autocomplete": "current-password",
        },
        {
            "uid": "@u4",
            "field_id": "cc_num",
            "label": "Card Number",
            "autocomplete": "cc-number",
            "type": "text",
        },
        {
            "uid": "@u5",
            "field_id": "otp_code",
            "label": "6-digit verification code",
            "autocomplete": "one-time-code",
            "type": "text",
            "maxlength": 6,
        },
        {
            "uid": "@u6",
            "field_id": "tos",
            "label": "I agree to the Terms of Service",
            "type": "checkbox",
            "consent": True,
        },
        {
            "uid": "@u7",
            "field_id": "promo",
            "label": "Promo code",
            "type": "text",
        },
        {
            "uid": "@u8",
            "field_id": "covered_zip",
            "label": "ZIP code",
            "obscured": True,
        },
        {
            "uid": "@u9",
            "field_id": "bad_phone",
            "label": "Phone number",
            "validation_error": True,
        },
        {
            "uid": "SuperSecretPassword123!",
            "field_id": "injected_uid",
            "label": "Street address",
            "name": "street",
        },
    ]

    rows = broker.match_form_fields(
        fields,
        target_origin="https://shop.example.test",
        purpose="checkout",
    )

    expected = [
        ("@u1", "matched"),
        ("@u2", "missing"),
        ("@u3", "credential"),
        ("@u4", "financial"),
        ("@u5", "transient"),
        ("@u6", "consent"),
        ("@u7", "task_specific"),
        ("@u8", "obstructed"),
        ("@u9", "validation_error"),
    ]
    for idx, (exp_uid, exp_status) in enumerate(expected):
        row = rows[idx]
        assert row["status"] == exp_status
        assert row["uid"] == exp_uid
        assert row["locator_hints"]["uid"] == exp_uid

    # Adversarial invalid uid string is stripped and never echoed
    adversarial_row = rows[9]
    assert adversarial_row["status"] == "matched"
    assert "uid" not in adversarial_row
    assert "uid" not in adversarial_row.get("locator_hints", {})
    serialized = json.dumps(rows)
    assert "SuperSecretPassword123!" not in serialized
    assert "100 Synthetic Way" not in serialized


def test_match_form_fields_accepts_fmu_unlabeled_descriptors_and_learned_feedback() -> None:
    broker, _ = _make_broker()

    # Descriptors where `label` is omitted and resolved from placeholder / aria_label / @uid + type
    fields = [
        {
            "uid": "@u10",
            "placeholder": "ZIP / Postal Code",
            "name": "zip",
            "type": "text",
            "required": True,
        },
        {
            "uid": "@u11",
            "type": "email",
        },
        {
            "field_id": "@a4",
            "aria_label": "Mobile number",
            "role": "textbox",
        },
    ]
    rows = broker.match_form_fields(
        fields,
        target_origin="https://portal.example.test",
        purpose="account_setup",
    )
    assert rows[0]["uid"] == "@u10"
    assert rows[0]["status"] == "matched"
    assert rows[0]["matched_field_ids"] == ["home_postcode"]

    assert rows[1]["uid"] == "@u11"
    assert rows[1]["label"] == "@u11"
    assert rows[1]["status"] == "matched"
    assert rows[1]["matched_field_ids"] == ["home_email"]

    assert rows[2]["uid"] == "@a4"
    assert rows[2]["status"] == "matched"
    assert rows[2]["matched_field_ids"] == ["home_phone"]

    # Learned mapping lookup also works when `label` is omitted in favor of `placeholder`
    broker.put_profile(
        "alt_postcode",
        "address",
        "Postal code",
        "98101",
    )
    broker.record_form_mapping_feedback(
        "service:antigravity",
        target_origin="https://portal.example.test",
        purpose="account_setup",
        field_label="ZIP / Postal Code",
        selected_field_ids=["alt_postcode"],
        confirmed=True,
    )
    rematched = broker.match_form_fields(
        [{"uid": "@u10", "placeholder": "ZIP / Postal Code", "type": "text"}],
        target_origin="https://portal.example.test",
        purpose="account_setup",
    )
    assert rematched[0]["uid"] == "@u10"
    assert rematched[0]["matched_field_ids"] == ["alt_postcode"]
    assert rematched[0]["selection_basis"] == "learned_mapping"

    # Completely empty field descriptor still raises BrokerError cleanly
    assert effective_form_field_label({}) == ""
    with pytest.raises(BrokerError, match="each form field needs a label"):
        broker.match_form_fields([{}])


def test_mcp_catalog_and_server_dispatch_roundtrip_with_fmu_uid() -> None:
    match_tool = next(t for t in TOOLS if t["name"] == "match_form_fields")
    item_props = match_tool["inputSchema"]["properties"]["fields"]["items"]["properties"]
    assert item_props["uid"] == {"type": "string"}

    broker, token = _make_broker()
    out = _call(
        broker,
        "match_form_fields",
        {
            "agent_id": "service:antigravity",
            "agent_token": token,
            "target_origin": "https://checkout.example.test",
            "purpose": "checkout",
            "fields": [
                {
                    "uid": "@u14",
                    "field_id": "email",
                    "label": "Email address",
                    "autocomplete": "email",
                    "type": "email",
                    "required": True,
                }
            ],
        },
    )
    assert len(out) == 1
    assert out[0]["uid"] == "@u14"
    assert out[0]["locator_hints"]["uid"] == "@u14"
    assert out[0]["matched_field_ids"] == ["home_email"]
