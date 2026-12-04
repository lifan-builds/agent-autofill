# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Interactive payment-card storage and metadata editing flows for the local CLI."""

from __future__ import annotations

import argparse
import getpass
import json
import re
from typing import Any

from .service import Broker

def _payment_card_digits(value: str) -> str:
    """Validate the local CLI card-number input without echoing it."""

    if not isinstance(value, str):
        raise SystemExit("Card number must contain 12 to 19 digits")
    digits = value.strip().replace(" ", "").replace("-", "")
    if not re.fullmatch(r"\d{12,19}", digits):
        raise SystemExit("Card number must contain 12 to 19 digits")
    return digits


def _payment_card_expiration(value: str, label: str, pattern: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value.strip()):
        raise SystemExit(
            f"{label} is invalid; no payment-card record was written"
        )
    value = value.strip()
    return str(int(value)).zfill(2) if label == "Expiration month" else value


def _reject_raw_card_metadata(label: str, value: str) -> None:
    """Avoid echoing an accidental full card number in the review preview."""

    if not isinstance(value, str) or re.search(r"\d{8,}", value):
        raise SystemExit(f"{label} cannot contain a raw financial number")


def _configure_payment_card(
    broker: Broker,
    record_id: str,
    display_name: str,
    *,
    network: str | None = None,
    hint: str | None = None,
    institution: str | None = None,
    is_default: bool = False,
    expiration_month: str | None = None,
    expiration_year: str | None = None,
    cardholder_name: str | None = None,
    billing_postal_code: str | None = None,
    allowed_origins: list[str] | None = None,
    allowed_purposes: list[str] | None = None,
) -> bool:
    """Review and store one payment card using hidden prompts for secrets."""

    _reject_raw_card_metadata("record ID", record_id)
    _reject_raw_card_metadata("display name", display_name)
    if network:
        _reject_raw_card_metadata("card network", network)
    if hint:
        _reject_raw_card_metadata("card hint", hint)
    if institution:
        _reject_raw_card_metadata("card institution", institution)
    card_number = _payment_card_digits(
        getpass.getpass("Payment card number (not echoed): ")
    )
    expiration_month = expiration_month or input("Expiration month (MM): ").strip()
    expiration_month = _payment_card_expiration(
        expiration_month, "Expiration month", r"(?:0?[1-9]|1[0-2])"
    )
    expiration_year = expiration_year or input("Expiration year (YYYY): ").strip()
    expiration_year = _payment_card_expiration(
        expiration_year, "Expiration year", r"\d{4}"
    )
    security_code = getpass.getpass(
        "Security code (optional; press Enter to skip, not echoed): "
    )
    if security_code and not re.fullmatch(r"\d{3,4}", security_code):
        raise SystemExit("Security code must contain 3 or 4 digits")
    additional_security_code = getpass.getpass(
        "Additional 3-digit Amex code (optional; press Enter to skip, not echoed): "
    )
    if additional_security_code and not re.fullmatch(
        r"\d{3}", additional_security_code
    ):
        raise SystemExit("Additional security code must contain 3 digits")
    network = (network if network is not None else input(
        "Card network (optional, e.g. Visa): "
    )).strip()

    existing = broker.store.get("financial", record_id)
    action = "replace" if existing else "store"
    matching_hints = {
        key: value
        for key, value in {
            "network": network or None,
            "last4": card_number[-4:],
            "expiration_month": expiration_month,
            "expiration_year": expiration_year,
        }.items()
        if value is not None
    }
    matching_records = [
        {
            "record_id": item["record_id"],
            "display_name": item["display_name"],
            "field_ids": item["field_ids"],
            "matching_hints": item["matching_hints"],
        }
        for item in broker.match_financial_records(
            kind="payment_card", matching_hints=matching_hints
        )
        if item["record_id"] != record_id
    ]
    normalized_origins = (
        []
        if allowed_origins and any(item.strip() == "*" for item in allowed_origins)
        else (allowed_origins or [])
    )
    normalized_purposes = (
        []
        if allowed_purposes and any(item.strip() == "*" for item in allowed_purposes)
        else (allowed_purposes or [])
    )
    proposal: dict[str, Any] = {
        "action": action,
        "record_id": record_id,
        "kind": "payment_card",
        "display_name": display_name,
        "network": network or None,
        **({"hint": hint} if hint else {}),
        **({"institution": institution} if institution else {}),
        "is_default": is_default,
        "last4": card_number[-4:],
        "expiration_month": expiration_month,
        "expiration_year": expiration_year,
        "fields": [
            "card_number",
            "expiration_month",
            "expiration_year",
            *(["security_code"] if security_code else []),
            *(["additional_security_code"] if additional_security_code else []),
            *(["cardholder_name"] if cardholder_name else []),
            *(["billing_postal_code"] if billing_postal_code else []),
        ],
        "allowed_origins": normalized_origins,
        "allowed_purposes": normalized_purposes,
    }
    if matching_records:
        proposal["matching_records"] = matching_records
        print(
            "Matching existing card metadata found; use one of those record IDs "
            "to replace a record instead of creating a duplicate."
        )
    print("Proposed encrypted local payment-card record (values masked):")
    print(json.dumps(proposal, indent=2))
    if input("Store this payment card locally? [y/N] ").strip().lower() != "y":
        print("Payment-card storage cancelled; no record was written.")
        return False

    broker.put_payment_card(
        record_id=record_id,
        display_name=display_name,
        card_number=card_number,
        expiration_month=expiration_month,
        expiration_year=expiration_year,
        security_code=security_code or None,
        additional_security_code=additional_security_code or None,
        cardholder_name=cardholder_name,
        billing_postal_code=billing_postal_code,
        network=network or None,
        hint=hint or None,
        institution=institution or None,
        is_default=is_default,
        allowed_origins=normalized_origins,
        allowed_purposes=normalized_purposes,
        provenance={"source": "local-cli"},
    )
    print(
        f"Stored payment-card record {record_id} (last four {card_number[-4:]}; "
        "full values remain encrypted and are omitted from listings)."
    )
    return True


def _edit_payment_card_metadata(
    broker: Broker,
    args: argparse.Namespace,
) -> bool:
    """Update payment-card scope/default/metadata without re-entering raw secrets."""

    stored = broker.store.get("financial", args.record_id)
    if stored is None:
        raise SystemExit(f"No saved financial record named {args.record_id}")
    current = broker._financial_defaults(args.record_id, stored)
    display_name = args.display_name or current["display_name"]
    _reject_raw_card_metadata("display name", display_name)
    hints = dict(current.get("matching_hints") or {})
    if args.network is not None:
        _reject_raw_card_metadata("card network", args.network)
        hints["network"] = args.network
    if args.hint is not None:
        _reject_raw_card_metadata("card hint", args.hint)
        hints["hint"] = args.hint
    if args.institution is not None:
        _reject_raw_card_metadata("card institution", args.institution)
        hints["institution"] = args.institution

    is_default = bool(current.get("is_default", False))
    if args.default:
        is_default = True
    elif args.no_default:
        is_default = False

    if args.clear_origins:
        origins: list[str] = []
    elif args.origin:
        origins = [] if any(o.strip() == "*" for o in args.origin) else list(args.origin)
    else:
        origins = list(current.get("allowed_origins", []))

    if args.clear_purposes:
        purposes: list[str] = []
    elif args.purpose:
        purposes = [] if any(p.strip() == "*" for p in args.purpose) else list(args.purpose)
    else:
        purposes = list(current.get("allowed_purposes", []))

    proposal = {
        "action": "update_metadata",
        "record_id": args.record_id,
        "display_name": display_name,
        "is_default": is_default,
        "matching_hints": hints,
        "allowed_origins": origins,
        "allowed_purposes": purposes,
        "encrypted_values": "existing card number and security code retained",
    }
    print("Proposed payment-card metadata/scope update (secrets preserved):")
    print(json.dumps(proposal, indent=2))
    if not args.yes and input("Apply this payment-card update? [y/N] ").strip().lower() != "y":
        print("Payment-card update cancelled; no changes were written.")
        return False

    patch_hints = {
        k: v
        for k, v in hints.items()
        if k not in {"last4", "account_last4", "expiration_month", "expiration_year"}
    }
    broker.put_financial_record(
        record_id=args.record_id,
        kind=current["kind"],
        display_name=display_name,
        values=dict(current["values"]),
        matching_hints=patch_hints or None,
        allowed_origins=origins,
        allowed_purposes=purposes,
        provenance=dict(current.get("provenance") or {"source": "local-cli"}),
        is_default=is_default,
    )
    print(f"Updated payment-card metadata for {args.record_id} (encrypted values preserved).")
    return True
