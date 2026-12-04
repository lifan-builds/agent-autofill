# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Interactive grant setup and site-grant review flows for the local CLI."""

from __future__ import annotations

import json

from .service import Broker

_SETUP_GRANT_EXPIRES_IN = 600


_SITE_DELIVERY_OPERATIONS = {
    "direct": "credential.read",
    "extension": "credential.use",
}


_SITE_OPERATION_DELIVERIES = {
    operation: delivery
    for delivery, operation in _SITE_DELIVERY_OPERATIONS.items()
}


_UNSET = object()


def _setup_parse_selection(
    raw: str, label: str, available: tuple[str, ...]
) -> list[str]:
    """Parse a comma-separated exact-id selection before any grant is written."""

    value = raw.strip()
    if not value:
        return []
    selected = [part.strip() for part in value.split(",")]
    if any(not part for part in selected):
        raise SystemExit(f"{label} contains an empty selection")
    if len(set(selected)) != len(selected):
        raise SystemExit(f"{label} cannot contain duplicate selections")
    if any("*" in part for part in selected):
        raise SystemExit(f"{label} does not permit wildcard selections")
    unknown = [part for part in selected if part not in available]
    if unknown:
        raise SystemExit(f"Unknown {label}: {', '.join(unknown)}")
    return selected


def _setup_validate_agent(broker: Broker, agent_id: str) -> None:
    """Refuse missing or revoked identities without changing their token state."""

    identity = broker.store.get("agent", agent_id)
    if identity is None:
        raise SystemExit(f"Unknown agent identity: {agent_id}")
    if identity.get("revoked", False):
        raise SystemExit(
            f"Agent identity is revoked; refusing to create grants for {agent_id}"
        )


def _configure_site_grants(
    broker: Broker,
    agent_id: str,
    target_origin: str,
    purpose: str,
    operation: str | None | object = _UNSET,
    username_hint: str | None = None,
    expires_in: int = _SETUP_GRANT_EXPIRES_IN,
    *,
    delivery: str | None = None,
) -> list:
    """Preview exact site credential grants, then persist only after approval.

    Existing callers that omit ``operation`` retain the historical extension
    grant (``credential.use``).  The CLI passes ``operation=None`` when both
    delivery options were omitted so that this function can ask for an
    explicit direct/extension choice instead of silently selecting one.
    """

    if operation is _UNSET:
        # Preserve the helper's historical default for setup code and tests.
        operation = "credential.use" if delivery is None else None

    if delivery is not None:
        if delivery not in _SITE_DELIVERY_OPERATIONS:
            raise SystemExit("Credential delivery must be direct or extension")
        if operation is not None:
            raise SystemExit("Credential delivery cannot be combined with operation")
        operation = _SITE_DELIVERY_OPERATIONS[delivery]
    elif operation is None:
        print("Choose credential delivery mode:")
        print(
            "1) direct: selected credential fields are returned in the agent response."
        )
        print(
            "2) extension: the agent receives a one-time handle; the password stays "
            "outside the agent response."
        )
        try:
            selected = input("Delivery mode [1/2] (blank cancels): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            selected = ""
        if selected in {"1", "direct"}:
            delivery = "direct"
        elif selected in {"2", "extension"}:
            delivery = "extension"
        else:
            print(
                "Site credential grant setup cancelled; choose direct or extension "
                "before creating grants."
            )
            return []
        operation = _SITE_DELIVERY_OPERATIONS[delivery]

    if operation not in _SITE_OPERATION_DELIVERIES:
        raise SystemExit("Credential grant operation must be credential.use or credential.read")
    if delivery is None:
        delivery = _SITE_OPERATION_DELIVERIES[operation]

    _setup_validate_agent(broker, agent_id)
    if not isinstance(target_origin, str) or not target_origin.strip():
        raise SystemExit("A nonempty target origin is required")
    if not isinstance(purpose, str) or not purpose.strip():
        raise SystemExit("A nonempty purpose is required")
    if "*" in target_origin or "*" in purpose:
        raise SystemExit("Grant origin and purpose do not permit wildcards")
    if expires_in < 1 or expires_in > 86400:
        raise SystemExit("Grant lifetime must be between 1 and 86400 seconds")
    matches = broker.match_credentials(target_origin, username_hint, limit=100)
    if not matches:
        print("No matching credentials found; no grants created.")
        return []
    if delivery == "direct":
        print(
            'Direct mode selected: after approval, use '
            'request_credential(delivery="direct") with the approved field IDs; '
            "only those fields are returned to the agent."
        )
    else:
        print(
            'Extension mode selected: after approval, use '
            'request_credential(delivery="extension"); the agent receives only a '
            "one-time handle and the password stays outside the agent response."
        )
    proposal = [
        {
            "operation": operation,
            "credential_id": item["credential_id"],
            "name": item["name"],
            "username": item["username"],
            "origin": item["origin"],
            "target_origin": target_origin,
            "purpose": purpose,
            "expires_in_seconds": expires_in,
        }
        for item in matches
    ]
    print("Proposed site credential grants (passwords omitted):")
    print(json.dumps({"grants": proposal}, indent=2))
    if input("Persist these grants? [y/N] ").strip().lower() != "y":
        print("Site credential grant setup cancelled; existing grants remain unchanged.")
        return []
    _setup_validate_agent(broker, agent_id)
    grants = [
        broker.grant(
            agent_id,
            item["operation"],
            item["credential_id"],
            item["target_origin"],
            item["purpose"],
            item["expires_in_seconds"],
        )
        for item in proposal
    ]
    print(f"Created {len(grants)} site credential grants.")
    if delivery == "direct":
        print('Next step: request_credential(delivery="direct") with approved field IDs.')
    else:
        print(
            'Next step: request_credential(delivery="extension"); consume the '
            "one-time handle in the local extension."
        )
    return grants


def _setup_grant_proposal(
    broker: Broker,
    agent_id: str,
    profile_field_ids: list[str] | tuple[str, ...],
    email_account_id: str | None,
    *,
    include_email_search: bool = False,
    include_email_otp: bool = False,
    target_origin: str | None = None,
    purpose: str | None = None,
) -> list[dict]:
    """Validate and build the value-free grant proposal for setup.

    All selection checks happen before callers invoke ``Broker.grant``.  The
    only operations this wizard can produce are the three explicitly scoped
    read operations below; in particular it cannot create a wildcard grant.
    """

    _setup_validate_agent(broker, agent_id)
    available_fields = tuple(
        item["field_id"]
        for item in broker._iter_profile_fields()
        if isinstance(item.get("field_id"), str) and item["field_id"]
    )
    selected_fields = list(profile_field_ids)
    if any(not isinstance(field_id, str) or not field_id for field_id in selected_fields):
        raise SystemExit("Profile field IDs must be nonempty exact IDs")
    if len(set(selected_fields)) != len(selected_fields):
        raise SystemExit("Profile field IDs cannot contain duplicates")
    if any("*" in field_id for field_id in selected_fields):
        raise SystemExit("Profile field IDs do not permit wildcard selections")
    unknown_fields = [
        field_id for field_id in selected_fields if field_id not in available_fields
    ]
    if unknown_fields:
        raise SystemExit(f"Unknown profile field ID: {', '.join(unknown_fields)}")

    available_accounts = tuple(
        source["source_id"]
        for source in broker.list_sources()
        if source.get("kind") == "email"
        and isinstance(source.get("source_id"), str)
        and source["source_id"]
    )
    if email_account_id is not None:
        if not isinstance(email_account_id, str):
            raise SystemExit("Email account ID must be a nonempty exact ID")
        email_account_id = email_account_id.strip()
    if include_email_search or include_email_otp:
        if not email_account_id:
            raise SystemExit(
                "An exact configured email account is required for email grants"
            )
        if "*" in email_account_id or email_account_id not in available_accounts:
            raise SystemExit(f"Unknown email account ID: {email_account_id}")
    elif email_account_id and (
        "*" in email_account_id or email_account_id not in available_accounts
    ):
        raise SystemExit(f"Unknown email account ID: {email_account_id}")

    if selected_fields:
        if not isinstance(target_origin, str) or not target_origin.strip():
            raise SystemExit("A nonempty origin is required for profile grants")
        if not isinstance(purpose, str) or not purpose.strip():
            raise SystemExit("A nonempty purpose is required for profile grants")
        target_origin = target_origin.strip()
        purpose = purpose.strip()
        if "*" in target_origin or "*" in purpose:
            raise SystemExit("Grant origin and purpose do not permit wildcards")

    proposal = [
        {
            "operation": "profile.read",
            "resource_scope": field_id,
            "target_origin": target_origin,
            "purpose": purpose,
            "expires_in_seconds": _SETUP_GRANT_EXPIRES_IN,
        }
        for field_id in selected_fields
    ]
    if include_email_search:
        proposal.append(
            {
                "operation": "email.search",
                "resource_scope": email_account_id,
                "target_origin": None,
                "purpose": None,
                "expires_in_seconds": _SETUP_GRANT_EXPIRES_IN,
            }
        )
    if include_email_otp:
        proposal.append(
            {
                "operation": "email.otp",
                "resource_scope": email_account_id,
                "target_origin": None,
                "purpose": None,
                "expires_in_seconds": _SETUP_GRANT_EXPIRES_IN,
            }
        )
    return proposal


def _configure_setup_grants(broker: Broker, agent_id: str) -> list:
    """Offer optional, exact, value-free grants at the end of setup."""

    _setup_validate_agent(broker, agent_id)
    if input("Configure scoped access grants now? [y/N] ").strip().lower() != "y":
        return []

    profile_ids = tuple(
        item["field_id"]
        for item in broker._iter_profile_fields()
        if isinstance(item.get("field_id"), str) and item["field_id"]
    )
    if profile_ids:
        print("Available profile field IDs: " + ", ".join(profile_ids))
        selected_fields = _setup_parse_selection(
            input("Profile field IDs to authorize (comma-separated, blank to skip): "),
            "profile field IDs",
            profile_ids,
        )
    else:
        print("No saved profile fields are available for setup grants.")
        selected_fields = []

    email_accounts = tuple(
        source["source_id"]
        for source in broker.list_sources()
        if source.get("kind") == "email"
        and isinstance(source.get("source_id"), str)
        and source["source_id"]
    )
    email_account_id = None
    include_email_search = False
    include_email_otp = False
    if email_accounts:
        print("Available email account IDs: " + ", ".join(email_accounts))
        raw_account = input(
            "Email account ID for optional email grants (blank to skip): "
        )
        if raw_account.strip():
            account_selection = _setup_parse_selection(
                raw_account, "email account ID", email_accounts
            )
            if len(account_selection) != 1:
                raise SystemExit("Select exactly one email account ID")
            email_account_id = account_selection[0]
            include_email_search = (
                input("Authorize account-wide email search? [y/N] ").strip().lower()
                == "y"
            )
            include_email_otp = (
                input("Authorize mailbox-read email OTP? [y/N] ").strip().lower()
                == "y"
            )

    target_origin = None
    purpose = None
    if selected_fields:
        target_origin = input("Origin for profile grants (required): ").strip()
        purpose = input("Purpose for profile grants (required): ").strip()

    # Build the complete proposal before printing a confirmation or calling
    # Broker.grant, so a bad id/scope cannot leave a partial grant set behind.
    proposal = _setup_grant_proposal(
        broker,
        agent_id,
        selected_fields,
        email_account_id,
        include_email_search=include_email_search,
        include_email_otp=include_email_otp,
        target_origin=target_origin,
        purpose=purpose,
    )
    if not proposal:
        print("No grants selected; existing grants remain unchanged.")
        return []

    print("Proposed setup grants (no stored values or connector secrets):")
    print(json.dumps({"grants": proposal}, indent=2))
    if any(item["operation"] == "email.search" for item in proposal):
        print(
            "Email search is account-wide for the selected account; it is not "
            "limited to the target origin."
        )
    if input("Persist these grants? [y/N] ").strip().lower() != "y":
        print("Grant setup cancelled; existing grants remain unchanged.")
        return []
    _setup_validate_agent(broker, agent_id)
    grants = [
        broker.grant(
            agent_id,
            item["operation"],
            item["resource_scope"],
            item["target_origin"],
            item["purpose"],
            _SETUP_GRANT_EXPIRES_IN,
        )
        for item in proposal
    ]
    print(f"Created {len(grants)} setup grants (lifetime: {_SETUP_GRANT_EXPIRES_IN}s).")
    return grants
