# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Synthetic multi-step sign-in and household selection through public broker calls."""

from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from agent_autofill.context_memory import ContextMemory
from agent_autofill.form_classify import classify_form_field
from agent_autofill.form_dictionaries import _ALIASES
from agent_autofill.form_memory import match_form_fields
from agent_autofill.models import TextMessage
from agent_autofill.server import _call
from agent_autofill.service import AuthCodeError, Broker, BrokerError
from agent_autofill.storage import Store

PORTAL = "https://portal.example.test"
SSO = "https://central.test"
CONTEXT = {"target_origin": PORTAL, "purpose": "intake"}
AGENT = "service:synthetic"


@pytest.fixture
def broker():
    b = Broker(Store(":memory:", key=b"x" * 32))
    b.create_agent(AGENT)
    b.enable_trusted_local(AGENT)
    return b


def test_federated_rank_redirect_and_proxy(broker):
    broker.put_credential(
        "login", "Login", "https://login.example.test", "a", "synthetic"
    )
    broker.put_credential(
        "central",
        "SSO",
        SSO,
        "b",
        "synthetic",
        linked_origins=[PORTAL + "/entry", PORTAL],
        proxy_profiles=["dependent_1"],
        post_login_notes="Select a profile",
    )
    broker.put_credential("portal", "Portal", PORTAL, "c", "synthetic")
    rows = broker.match_credentials(PORTAL, auth_state="login_username")
    assert [v["match"] for v in rows] == [
        "exact-host",
        "linked-origin",
        "registrable-domain",
    ]
    assert rows[1]["linked_origins"] == [PORTAL]
    assert rows[1]["allowed_origins"] == [SSO]
    selected = rows[1]["credential_id"]
    assert rows[1]["next_action"] == "fill_username"
    assert "synthetic" not in str(rows)
    for state, expected in [
        ("login_password", "fill_password"),
        ("otp_challenge", "request_otp"),
        ("proxy_select", "select_proxy"),
    ]:
        (result,) = broker.match_credentials(
            SSO, credential_id=selected, auth_state=state, proxy_profile="dependent_1"
        )
        assert result["next_action"] == expected
        assert result["post_login_notes"] == "Select a profile"
    assert (
        broker.match_credentials(
            SSO, auth_state="proxy_select", proxy_profile="dependent_2"
        )
        == []
    )
    for target in (
        PORTAL + ".other.test",
        PORTAL.replace("https", "http"),
        PORTAL + ":8443",
    ):
        assert not broker.match_credentials(target, credential_id=selected)
    with patch.object(
        broker.store, "get", side_effect=AssertionError("unexpected vault read")
    ):
        assert broker.match_credentials(PORTAL, auth_state="authenticated") == []


@pytest.mark.parametrize("method", ["google_sso", "apple_sso", "magic_link", "passkey"])
def test_passwordless_metadata_and_method_filter(broker, method):
    entry = dict(
        record_type="credential",
        record_id="login",
        name="Fixture",
        origin=PORTAL,
        auth_method=method,
        sso_account_hint="primary",
    )
    broker.write_records(AGENT, entries=[entry], confirmed=True, **CONTEXT)
    (row,) = broker.match_credentials(PORTAL, auth_state="logged_out")
    assert row["next_action"] == method
    assert row["sso_account_hint"] == "primary"
    for provider in ("google_sso", "apple_sso"):
        assert bool(broker.match_credentials(PORTAL, auth_state=provider)) == (
            method == provider
        )
    assert bool(
        broker.match_credentials(PORTAL, auth_state="login_sso_only")
    ) == method.endswith("_sso")


@pytest.mark.parametrize(
    "metadata",
    [
        {"auth_method": "unknown"},
        {"linked_origins": ["*"]},
        {"linked_origins": ["example.test"]},
        {"proxy_profiles": "unexpected"},
        {"post_login_notes": "otpauth://totp/fixture"},
        {"date_last_used": "yesterday"},
    ],
)
def test_invalid_federation_metadata_never_persists(broker, metadata):
    with pytest.raises(BrokerError):
        broker.put_credential(
            "login", "Fixture", PORTAL, "primary", "synthetic", **metadata
        )
    assert broker.list_credentials() == []


def test_recency_precedes_pagination_and_preserves_different_accounts(broker):
    for key, name, used in [
        ("old", "a", "2025-06-02T02:15:00+05:00"),
        ("recent", "a", "2025-06-01T23:45:00Z"),
        ("second", "b", "2024-01-01T00:00:00Z"),
    ]:
        broker.put_credential(
            key, "Fixture", PORTAL, name, "synthetic", date_last_used=used
        )
    assert broker.match_credentials(PORTAL, limit=1)[0]["credential_id"] == "recent"
    assert broker.match_credentials(PORTAL, offset=1)[0]["credential_id"] == "second"


def test_family_selection_before_preferences_and_value_reads(broker):
    for subject in ("self", "spouse", "dependent_1", "dependent_2", "business"):
        broker.put_profile(
            subject + ".email",
            "contact",
            "Email",
            subject + "-fixture",
            persona=subject,
        )
    broker.record_form_mapping_feedback(
        AGENT,
        **CONTEXT,
        field_label="Email",
        selected_field_ids=["spouse.email"],
        confirmed=True,
    )
    (row,) = broker.match_form_fields([{"label": "Email"}], persona="self", **CONTEXT)
    assert row["matched_field_ids"] == ["self.email"]
    assert "spouse" not in str(row)
    assert "selection_basis" not in row
    for label in ("Patient", "Child", "Parent / Guardian", "Insurance Subscriber"):
        (row,) = broker.match_form_fields(
            [{"label": "Email", "group_legend": label}], **CONTEXT
        )
        assert (
            row["status"] == "missing"
            and row["candidate_rows"] == row["candidates"] == []
        )
    assert (
        broker.request_profile_fields(AGENT, ["email"], persona="business", **CONTEXT)[
            "business.email"
        ]["value"]
        == "business-fixture"
    )
    with pytest.raises(BrokerError, match="persona"):
        broker.request_profile_fields(
            AGENT, ["spouse.email"], persona="self", **CONTEXT
        )


def test_confirmed_subjects_scoped_by_origin_role_and_revision():
    b = Broker(Store(":memory:", key=b"s" * 32))
    token = b.create_agent("fixture")
    for op in ("profile.read", "profile.write"):
        b.grant("fixture", op, "*", PORTAL, "intake")
    memory = ContextMemory(b)
    for key, who, role in [
        ("p", "dependent_1", "patient"),
        ("g", "self", "parent"),
        ("s", "spouse", "policyholder"),
    ]:
        b.put_profile(key, "contact", "Inbox", key + "-fixture")
        memory.write(
            "fixture",
            kind="bundle",
            record_id=key,
            expected_revision=0,
            confirmed=True,
            data={
                "fields": {"email": key},
                "title": "Synthetic",
                "role": role,
                "subject": who,
                "currentness": "current",
            },
            **CONTEXT,
        )
    fields = [
        {"label": "Email", "group_legend": title}
        for title in ("Patient", "Parent / Guardian", "Insurance Subscriber")
    ]
    rows = _call(
        b,
        "match_form_fields",
        dict(agent_id="fixture", agent_token=token, fields=fields, **CONTEXT),
    )
    assert [r["matched_field_ids"] for r in rows] == [["p"], ["g"], ["s"]]
    for row in rows:
        assert len(row["candidates"]) == 1
        assert row["group_id"] in [g["group_id"] for g in b.list_profile_groups()]
    assert (
        b.request_profile_fields("fixture", ["email"], persona="self", **CONTEXT)["g"][
            "value"
        ]
        == "g-fixture"
    )
    assert not b.match_form_fields(
        fields, target_origin=SSO, purpose="intake", persona="self"
    )[1]["candidates"]
    b.put_profile("g", "contact", "Inbox", "changed")
    with pytest.raises(BrokerError, match="persona"):
        b.request_profile_fields("fixture", ["g"], persona="self", **CONTEXT)
    assert not b.match_form_fields(fields, persona="self", **CONTEXT)[1]["candidates"]


def test_dictionary_fuzzy_and_site_precedence():
    assert len(_ALIASES) >= 35
    for canonical in _ALIASES:
        assert classify_form_field({"label": canonical}).semantic == canonical
    assert (
        classify_form_field({"label": "Group insurance number"}).semantic
        == "insurance_group_number"
    )
    assert (
        classify_form_field({"label": "Your preferred name"}).semantic
        == "preferred_name"
    )
    assert classify_form_field({"label": "First name last name"}).semantic is None
    assert (
        classify_form_field(
            {"label": "Right power"}, target_origin="https://www.visibly.com"
        ).semantic
        == "rx_od_sphere"
    )
    assert not classify_form_field(
        {"label": "Right power"}, target_origin=PORTAL
    ).semantic
    assert (
        classify_form_field(
            {"label": "Right power", "type": "password"},
            target_origin="https://www.visibly.com",
        ).routed_status
        == "credential"
    )


def test_widget_descriptors_are_value_free():
    rows = match_form_fields(
        [
            {"label": "State", "role": "combobox", "aria_autocomplete": "list"},
            {"label": "Month", "autocomplete": "bday-month"},
            {"label": "DD", "group_legend": "Date of birth"},
            {"label": "YYYY", "group_legend": "DOB"},
            {"tag": "iframe", "src": "https://js.stripe.com/v3/?private=fixture"},
            {
                "tag": "iframe",
                "title": "Payment",
                "src": "https://stripe.com.other.test",
            },
            {"label": "Region", "aria_haspopup": "listbox"},
        ],
        [],
    )
    assert rows[0]["fill_strategy"] == rows[-1]["fill_strategy"] == "combobox"
    assert rows[0]["searchable"] and not rows[-1]["searchable"]
    assert [row["format"] for row in rows[1:4]] == ["MM", "DD", "YYYY"]
    assert rows[4]["provider"] == "stripe" and rows[4]["requires_confirmation"]
    assert "private" not in str(rows)
    assert "provider" not in rows[5]
    split = match_form_fields(
        [{"label": key} for key in ("MM", "DD", "YYYY")],
        [{"field_id": "birthday", "display_name": "DOB"}],
    )
    assert all(row["matched_field_ids"] == ["birthday"] for row in split)
    assert [row["semantic"] for row in split] == ["dob_month", "dob_day", "dob_year"]


def test_federation_cannot_override_a_webotp_binding_or_guess_between_portals(broker):
    broker.put_credential(
        "care",
        "Fixture",
        "https://care.test",
        "test",
        "synthetic",
        linked_origins=[SSO],
    )
    now = datetime.now(UTC).isoformat()
    broker.texts = [
        TextMessage(
            "1",
            "thread",
            "Care",
            "Care verification code 234567\n@unrelated.test #234567",
            now,
        )
    ]
    with pytest.raises(AuthCodeError):
        broker.request_messages_auth_code(
            AGENT, "messages", target_origin=SSO, purpose="login", wait_seconds=0
        )
    broker.put_credential(
        "other",
        "Fixture",
        "https://other.test",
        "test",
        "synthetic",
        linked_origins=[SSO],
    )
    broker.texts = [
        TextMessage("2", "thread", "Care", "Care verification code 234567", now)
    ]
    with pytest.raises(AuthCodeError):
        broker.request_messages_auth_code(
            AGENT, "messages", target_origin=SSO, purpose="login", wait_seconds=0
        )


def test_password_revision_beats_an_older_copy_and_preserves_role_tags(broker):
    broker.put_credential("a", "Fixture", PORTAL, "one", "synthetic-old")
    broker.put_credential("z", "Fixture", PORTAL, "one", "synthetic-new")
    assert [r["credential_id"] for r in broker.match_credentials(PORTAL)] == ["z"]
    broker.put_profile("inbox", "contact", "Email", "old", persona="self")
    broker.put_profile("inbox", "contact", "Email", "new")
    values = broker.request_profile_fields(AGENT, ["email"], persona="self", **CONTEXT)
    assert values["inbox"]["value"] == "new"
    with pytest.raises(BrokerError, match="persona"):
        broker.request_profile_fields(AGENT, ["inbox"], persona="spouse", **CONTEXT)
