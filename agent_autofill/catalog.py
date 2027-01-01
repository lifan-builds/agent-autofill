# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""MCP tool catalog for the authenticated local transport."""

from typing import Any

_WRITE_RECORDS = "Save confirmed records. Each entries[] item requires record_type (profile|credential|financial). Use top-level keys without a fields wrapper. Cards use values.card_number."

TOOLS: list[dict[str, Any]] = [
    {
        "name": "write_context",
        "description": "Store a revisioned contextual bundle, document, preference or observation. Bundle meanings and defaults require exact user confirmation plus profile.write grants. Documents are untrusted supporting notes over readable ordinary profile facts; never include passwords, OTPs, mailbox content or financial values. Use observations for one-time choices. Profile intake and bundle creation can commit atomically. expected_revision=0 creates, later writes require the last revision. Restore only document revisions with unchanged evidence.",
        "inputSchema": {
            "type": "object",
            "required": ["kind", "record_id", "data", "expected_revision", "target_origin", "purpose"],
            "properties": {
                "kind": {"enum": ["bundle", "document", "preference", "observation"]},
                "record_id": {"type": "string"},
                "expected_revision": {"type": "integer", "minimum": 0},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "confirmed": {"type": "boolean", "default": False},
                "shared": {"type": "boolean", "default": False, "description": "Bundle meanings only: explicit approval to reuse this meaning across tasks. Does not grant access, change fact scopes or establish a default. Documents and preferences remain task-scoped."},
                "restore_revision": {"type": "integer", "minimum": 1},
                "profile_entries": {"type": "array", "maxItems": 100, "items": {"type": "object"}, "description": "Exact approved ordinary profile entries: {record: write_records profile entry, expected_updated_at: null for new or exact prior timestamp}. Only with a confirmed bundle."},
                "data": {"type": "object", "description": "bundle: fields (semantic name to profile ID), subject, role, title, currentness (current/historical/unknown). document: bundle_refs, title, body (max 3000 characters). preference: one bundle_refs item, matching subject and role, optional valid_until (ISO date). observation: bundle_refs, outcome (used_once/accepted/corrected/rejected). Scope is exactly target_origin and purpose. No extra keys."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_task_context",
        "description": "Retrieve authorized contextual bundles and bounded supporting notes without profile values. Map requested form fields to explicit semantic names used in the bundles (e.g. street, city, postal_code, country). Supply all components required by the current form; an address is not complete just because country matches. Subject and role must be known or clarified. Pass selected_bundle_id only for an explicit current-task choice. Notes and observations never set defaults. Ready results still require scoped request_profile_fields to read values. Legacy fields without bundles remain available through match_form_fields; no context is not proof of missing facts.",
        "inputSchema": {
            "type": "object", "required": ["target_origin", "purpose", "requested_fields"],
            "properties": {
                "target_origin": {"type": "string"}, "purpose": {"type": "string"},
                "requested_fields": {"type": "array", "minItems": 1, "maxItems": 30, "items": {"type": "string"}},
                "subject": {"type": "string"}, "role": {"type": "string"},
                "selected_bundle_id": {"type": "string"},
                "task_summary": {"type": "string", "maxLength": 500, "description": "Optional transient description to rank supporting notes; never changes defaults or gets persisted."},
                "field_label": {"type": "string", "maxLength": 120, "description": "Actual form label, required to reuse an exact legacy mapping. Billing and delivery labels must not be interchanged."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 10, "default": 5},
            }, "additionalProperties": False,
        },
    },
    {
        "name": "list_sources",
        "description": "List bounded configured source metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "kind": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
        },
    },
    {
        "name": "list_profile_fields",
        "description": "List bounded profile metadata without values.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "category": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
            },
        },
    },
    {
        "name": "list_profile_groups",
        "description": "List metadata-only profile/address groups with bounded disambiguation summaries (group_label, is_primary, masked recipient initials, state/country codes), field types, and fields_by_type mappings.",
        "inputSchema": {
            "type": "object",
            "properties": {"agent_id": {"type": "string"}},
        },
    },
    {
        "name": "list_credentials",
        "description": "List bounded credential metadata without secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "query": {"type": "string"},
                "target_origin": {"type": "string"},
                "username_hint": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
            },
        },
    },
    {
        "name": "match_credentials",
        "description": "Return value-free sign-in guidance ranked by exact host, explicit linked origin, then same registrable domain. Pass the observed auth_state and carry the selected credential_id across redirects and OTP steps. An authenticated page skips lookup. For a proxy chooser pass proxy_select and the intended proxy_profile. Provider-only pages return matching Google or Apple sign-in methods. Links help discovery and never grant secret access.",
        "inputSchema": {
            "type": "object",
            "anyOf": [{"required": ["target_origin"]}, {"required": ["origin"]}],
            "properties": {
                "origin": {"type": "string"},
                "webauthn": {"type": "boolean"},
                "agent_id": {"type": "string"},
                "target_origin": {"type": "string"},
                "auth_state": {"enum": ["authenticated", "logged_out", "login_username", "login_password", "login_sso_only", "google_sso", "apple_sso", "otp_challenge", "proxy_select"]},
                "credential_id": {"type": "string"},
                "proxy_profile": {"type": "string"},
                "username_hint": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
            },
        },
    },
    {
        "name": "request_profile_fields",
        "description": "Read selected profile values. Pass persona to select that subject by field ID or unique semantic name from tagged fields and current confirmed bundles for this origin and purpose. When group_id is specified, constrains the read to that profile group and resolves semantic field_type names (such as phone, street, city, state, postcode) to that group's concrete field_ids.",
        "inputSchema": {
            "type": "object",
            "required": ["field_ids"],
            "properties": {
                "agent_id": {"type": "string"},
                "field_ids": {"type": "array", "items": {"type": "string"}},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "persona": {"type": "string"},
                "group_id": {"type": "string"},
                "bundle_id": {"type": "string", "description": "Constrain the read to one fresh authorized contextual bundle in this origin and purpose."},
            },
        },
    },
    {
        "name": "match_form_fields",
        "description": "Build a value-free ranked record table for an acting LLM: it can use the top saved record, ask one focused question when the table is unclear, and record a confirmed choice for the next match. Shipping/task hints, consent hints, and page defaults stay separate from saved data. Pass persona to scope all fields to one subject. Use group_legend for mixed patient, guardian, subscriber or dependent forms. Pass tag, role and aria_autocomplete for dropdowns, and tag and src without query parameters for hosted payment frames. Descriptors include fill_strategy and never submit a form. The first row includes form_fingerprint and cache_hit. For an unchanged form, repeat the same scope and limit with that fingerprint in place of fields. On form_fingerprint_miss send full field metadata.",
        "inputSchema": {
            "type": "object",
            "anyOf": [{"required": [key]} for key in ("fields", "form_fingerprint", "formFingerprint")],
            "properties": {
                "agent_id": {"type": "string"},
                "persona": {"type": "string"},
                "form_fingerprint": {"type": "string"},
                "formFingerprint": {"type": "string"},
                "fields": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "field_id": {"type": "string"},
                            "id": {"type": "string"},
                            "uid": {"type": "string"},
                            "label": {"type": "string"},
                            "display_name": {"type": "string"},
                            "required": {"type": "boolean"},
                            "name": {"type": "string"},
                            "autocomplete": {"type": "string"},
                            "webauthn": {"type": "boolean"},
                            "type": {"type": "string"},
                            "tag": {"type": "string"},
                            "title": {"type": "string"},
                            "src": {"type": "string"},
                            "aria_haspopup": {"type": "string"},
                            "aria_autocomplete": {"type": "string"},
                            "role": {"type": "string"},
                            "aria_label": {"type": "string"},
                            "placeholder": {"type": "string"},
                            "section": {"type": "string"},
                            "group_legend": {"type": "string"},
                            "maxlength": {"type": "integer", "minimum": 1},
                            "inputmode": {"type": "string"},
                            "obscured": {"type": "boolean"},
                            "blocked": {"type": "boolean"},
                            "validation_error": {"type": "boolean"},
                            "task_specific": {"type": "boolean"},
                            "consent": {"type": "boolean"},
                            "page_default": {"type": "boolean"},
                            "value_state": {
                                "type": "string",
                                "enum": ["page_default", "user_entered", "stored_profile"],
                            },
                        },
                    },
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
            },
        },
    },
    {
        "name": "record_form_mapping_feedback",
        "description": "Store a value-free, origin- and purpose-scoped mapping choice after a user-confirmed outcome.",
        "inputSchema": {
            "type": "object",
            "required": [
                "target_origin",
                "purpose",
                "field_label",
                "selected_field_ids",
                "confirmed",
            ],
            "properties": {
                "agent_id": {"type": "string"},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "field_label": {"type": "string"},
                "selected_field_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": 100,
                },
                "group_id": {"type": "string"},
                "outcome": {"type": "string", "enum": ["accepted", "corrected"]},
                "confirmed": {"type": "boolean", "const": True},
            },
        },
    },
    {
        "name": "list_financial_records",
        "description": "List bounded payment and financial metadata (including default-card status) without values.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "kind": {"type": "string"},
                "query": {"type": "string"},
                "is_default": {"type": "boolean"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
            },
        },
    },
    {
        "name": "match_financial_records",
        "description": "Match payment metadata by name/alias query (including hint/institution/network), default-card status, network, last four, expiration, or a four/five-digit card_suffix. Suffix comparison stays inside the vault; values are never returned. Multiple matches require disambiguation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "kind": {"type": "string"},
                "matching_hints": {"type": "object"},
                "card_suffix": {"type": "string", "pattern": "^[0-9]{4,5}$"},
                "query": {"type": "string"},
                "is_default": {"type": "boolean"},
            },
        },
    },
    {
        "name": "write_records",
        "description": _WRITE_RECORDS + " Financial entries require record_id, kind, display_name and a nonempty values object. Use kind=payment_card for cards. Profile entries require field_id, category, display_name and value. They can specify persona (self, spouse, dependent_1, business). Credential entries require credential_id, name and origin. They can include linked_origins (exact HTTP or HTTPS origins), auth_method (password, google_sso, apple_sso, passkey, magic_link), sso_account_hint, proxy_profiles (persona IDs), post_login_notes and date_last_used (ISO timestamp). Use only nonsecret hints. Passwordless methods can omit password. Use record_id in place of field_id or credential_id if preferred.",
        "inputSchema": {
            "type": "object",
            "required": ["target_origin", "purpose", "confirmed", "entries"],
            "properties": {
                "agent_id": {"type": "string"},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "confirmed": {"type": "boolean", "const": True},
                "entries": {"type": "array", "items": {"type": "object"}},
            },
        },
    },
    {
        "name": "update_record_scope",
        "description": "Update allowed_origins/allowed_purposes, default payment-card status (is_default), matching_hints, or profile group disambiguation (group_label, is_primary) on existing records after user confirmation while preserving encrypted secret values.",
        "inputSchema": {
            "type": "object",
            "required": ["confirmed"],
            "additionalProperties": False,
            "properties": {
                "agent_id": {"type": "string"},
                "confirmed": {"type": "boolean", "const": True},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "record_type": {
                    "type": "string",
                    "enum": ["profile", "credential", "financial"],
                },
                "record_id": {"type": "string"},
                "credential_id": {"type": "string"},
                "field_id": {"type": "string"},
                "group_id": {"type": "string"},
                "allowed_origins": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "allowed_purposes": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "is_default": {"type": "boolean"},
                "matching_hints": {"type": "object"},
                "display_name": {"type": "string"},
                "name": {"type": "string"},
                "origin": {"type": "string"},
                "username": {"type": "string"},
                "note": {"type": "string"},
                "group_label": {"type": "string"},
                "is_primary": {"type": "boolean"},
                "category": {"type": "string"},
                "sensitivity": {"type": "string"},
                "provenance": {"type": "object"},
                "entries": {"type": "array", "items": {"type": "object"}},
            },
        },
    },
    {
        "name": "request_credential_fields",
        "description": "Read selected credential fields; local services may omit workflow scope.",
        "inputSchema": {
            "type": "object",
            "required": ["credential_id", "field_ids"],
            "properties": {
                "agent_id": {"type": "string"},
                "credential_id": {"type": "string"},
                "field_ids": {"type": "array", "items": {"type": "string"}},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
            },
        },
    },
    {
        "name": "request_credential",
        "description": "Choose direct fields or an origin-bound extension or fmu handle.",
        "inputSchema": {
            "type": "object",
            "required": ["delivery", "credential_id"],
            "properties": {
                "agent_id": {"type": "string"},
                "delivery": {
                    "type": "string",
                    "enum": ["direct", "extension", "fmu"],
                },
                "credential_id": {"type": "string"},
                "field_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": 5,
                },
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "expires_in": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                },
            },
        },
    },
    {
        "name": "request_financial_fields",
        "description": "Read selected payment or financial fields; local services may omit workflow scope.",
        "inputSchema": {
            "type": "object",
            "required": ["record_id", "field_ids"],
            "properties": {
                "delivery": {"enum": ["direct", "fmu"], "default": "direct"},
                "agent_id": {"type": "string"},
                "record_id": {"type": "string"},
                "field_ids": {"type": "array", "items": {"type": "string"}},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
            },
        },
    },
    {
        "name": "search_email",
        "description": "Search a configured email account; local services do not need a separate grant.",
        "inputSchema": {
            "type": "object",
            "required": ["account_id", "query"],
            "properties": {
                "agent_id": {"type": "string"},
                "account_id": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
        },
    },
    {
        "name": "get_email_message",
        "description": "Read one message from a configured email account; local services do not need a separate grant.",
        "inputSchema": {
            "type": "object",
            "required": ["account_id", "message_id"],
            "properties": {
                "agent_id": {"type": "string"},
                "account_id": {"type": "string"},
                "message_id": {"type": "string"},
            },
        },
    },
    {
        "name": "request_otp",
        "description": "Check TOTP, then poll Messages and email for target_origin and purpose. Use delivery=fmu for a one-use handle.",
        "inputSchema": {
            "type": "object",
            "required": [
                "target_origin",
                "purpose"
            ],
            "properties": {
                "agent_id": {
                    "type": "string"
                },
                "target_origin": {
                    "type": "string"
                },
                "purpose": {
                    "type": "string"
                },
                "recipient": {
                    "type": "string"
                },
                "channels": {
                    "type": "array",
                    "items": {
                        "enum": [
                            "totp",
                            "messages",
                            "email"
                        ]
                    },
                    "minItems": 1
                },
                "wait_seconds": {
                    "type": "integer",
                    "default": 15,
                    "minimum": 0,
                    "maximum": 30
                },
                "delivery": {
                    "enum": [
                        "direct",
                        "fmu"
                    ],
                    "default": "direct"
                }
            }
        }
    },
    {
        "name": "request_totp_code",
        "description": "Generate an authenticator code for a saved credential. Use delivery=fmu for a one-use handle.",
        "inputSchema": {
            "type": "object",
            "required": [
                "credential_id",
                "target_origin",
                "purpose"
            ],
            "properties": {
                "agent_id": {
                    "type": "string"
                },
                "credential_id": {
                    "type": "string"
                },
                "target_origin": {
                    "type": "string"
                },
                "purpose": {
                    "type": "string"
                },
                "delivery": {
                    "enum": [
                        "direct",
                        "fmu"
                    ],
                    "default": "direct"
                }
            }
        }
    },
    {
        "name": "request_auth_code",
        "description": "Retrieve one recent code matched to target_origin by sender domain. Explicit mailbox-read mode omits service matching. Sender matching is not cryptographic email authentication.",
        "inputSchema": {
            "type": "object",
            "required": ["account_id"],
            "properties": {
                "wait_seconds": {"type": "integer", "default": 15, "minimum": 0, "maximum": 30},
                "delivery": {"enum": ["direct", "fmu"], "default": "direct"},
                "agent_id": {"type": "string"},
                "account_id": {"type": "string"},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "max_age_seconds": {"type": "integer"},
                "origin_policy": {
                    "type": "string",
                    "enum": ["target-origin", "mailbox-read"],
                    "default": "target-origin",
                },
            },
        },
    },
    {
        "name": "request_auth_code_for_recipient",
        "description": "Retrieve one recent code for an exact configured recipient, matched to target_origin by default. Requires target_origin unless mailbox-read is explicitly selected.",
        "inputSchema": {
            "type": "object",
            "required": ["recipient"],
            "properties": {
                "wait_seconds": {"type": "integer", "default": 15, "minimum": 0, "maximum": 30},
                "delivery": {"enum": ["direct", "fmu"], "default": "direct"},
                "agent_id": {"type": "string"},
                "recipient": {"type": "string"},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "max_age_seconds": {"type": "integer"},
                "origin_policy": {
                    "type": "string",
                    "enum": ["target-origin", "mailbox-read"],
                    "default": "target-origin",
                },
            },
        },
    },
    {
        "name": "match_email_sources",
        "description": "Match exact configured email recipients to value-free source metadata.",
        "inputSchema": {
            "type": "object",
            "required": ["recipient"],
            "properties": {
                "recipient": {"type": "string"},
            },
        },
    },
    {
        "name": "request_verification_link_for_recipient",
        "description": "Retrieve one recent target-origin-bound verification link without mailbox content.",
        "inputSchema": {
            "type": "object",
            "required": ["recipient", "target_origin", "purpose"],
            "properties": {
                "wait_seconds": {"type": "integer", "default": 15, "minimum": 0, "maximum": 30},
                "agent_id": {"type": "string"},
                "recipient": {"type": "string"},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "max_age_seconds": {"type": "integer", "minimum": 1, "maximum": 3600},
            },
        },
    },
    {
        "name": "request_messages_auth_code",
        "description": "Retrieve one recent SMS/iMessage 2FA code from local macOS Messages without exposing text bodies. Defaults to target-origin matching (Apple WebOTP @domain #code, domain, or service name). Explicit messages-read mode omits service matching.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "wait_seconds": {"type": "integer", "default": 15, "minimum": 0, "maximum": 30},
                "delivery": {"enum": ["direct", "fmu"], "default": "direct"},
                "agent_id": {"type": "string"},
                "source_id": {
                    "type": "string",
                    "description": "Optional configured Messages source ID; defaults to the single configured Mac Messages source.",
                },
                "challenge_started_at": {
                    "type": "string",
                    "description": "UTC timestamp ending in Z when the current SMS was requested. Reject older codes even within max_age_seconds. Requires precise message timestamps, unavailable from sidebar previews.",
                },
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "max_age_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3600,
                    "default": 300,
                },
                "origin_policy": {
                    "type": "string",
                    "enum": ["target-origin", "messages-read"],
                    "default": "target-origin",
                },
                "conversation_scope": {
                    "type": "string",
                    "default": "*",
                    "description": "Optional conversation ID from list_conversations to restrict lookup.",
                },
                "sender": {
                    "type": "string",
                    "description": "Optional SMS short code, phone number, or sender handle filter.",
                },
            },
        },
    },
    {
        "name": "list_conversations",
        "description": "List available read-only message conversations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "source_id": {"type": "string"},
            },
        },
    },
    {
        "name": "search_messages",
        "description": "Search read-only messages; local services do not need a separate grant.",
        "inputSchema": {
            "type": "object",
            "required": ["conversation_scope", "query"],
            "properties": {
                "agent_id": {"type": "string"},
                "conversation_scope": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "get_message",
        "description": "Read one message; local services do not need a separate grant.",
        "inputSchema": {
            "type": "object",
            "required": ["message_id"],
            "properties": {
                "agent_id": {"type": "string"},
                "message_id": {"type": "string"},
            },
        },
    },
    {
        "name": "generate_and_store_password",
        "description": "Generate a Chrome-compatible strong password locally, save it directly to the encrypted Agent Autofill vault, and optionally issue a one-time origin-bound browser extension fill handle with Chrome Password Manager dual-save metadata. Never returns or logs the plaintext password.",
        "inputSchema": {
            "type": "object",
            "required": ["origin", "username", "confirmed"],
            "additionalProperties": False,
            "properties": {
                "agent_id": {"type": "string"},
                "origin": {"type": "string"},
                "username": {"type": "string"},
                "confirmed": {"type": "boolean", "const": True},
                "name": {"type": "string"},
                "record_id": {"type": "string"},
                "credential_id": {"type": "string"},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string", "default": "signup"},
                "allowed_origins": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "allowed_purposes": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "note": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
                "length": {
                    "type": "integer",
                    "minimum": 8,
                    "maximum": 128,
                    "default": 20,
                },
                "include_uppercase": {"type": "boolean", "default": True},
                "include_lowercase": {"type": "boolean", "default": True},
                "include_digits": {"type": "boolean", "default": True},
                "include_symbols": {"type": "boolean", "default": True},
                "symbols": {"type": "string", "minLength": 1, "maxLength": 64},
                "exclude_ambiguous": {"type": "boolean", "default": False},
                "issue_fill_handle": {"type": "boolean", "default": True},
                "expires_in": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "default": 120,
                },
                "fill_mode": {
                    "type": "string",
                    "enum": ["signup", "password_change", "login", "chrome_save"],
                },
                "dual_save_chrome": {"type": "boolean", "default": True},
                "provenance": {"type": "object"},
            },
        },
    },
    {
        "name": "request_credential_use",
        "description": "Request an origin-bound handle. Use chrome_save only with explicit user confirmation.",
        "inputSchema": {
            "type": "object",
            "required": ["credential_id", "target_origin", "purpose"],
            "properties": {
                "agent_id": {"type": "string"},
                "credential_id": {"type": "string"},
                "target_origin": {"type": "string"},
                "purpose": {"type": "string"},
                "expires_in": {"type": "integer"},
                "fill_mode": {"type": "string", "enum": ["chrome_save"]},
                "confirmed": {"type": "boolean"},
            },
        },
    },
    {
        "name": "report_issue",
        "description": (
            "Draft or submit a redacted GitHub issue for lifan-builds/agent-autofill with zero cloud telemetry. "
            "Always call first with confirmedByUser=false to generate a reviewable draft and prefilled GitHub URL, "
            "confirm the exact draft with the user, then call again with confirmedByUser=true to file via gh CLI "
            "when authenticated or return the URL. Hard-rejects secrets, PII, raw home paths, vault values, OTPs, "
            "and Keychain labels or passwords."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["category", "title", "description"],
            "properties": {
                "category": {
                    "type": "string",
                    "enum": [
                        "bug",
                        "wrong_behavior",
                        "missing_feature",
                        "compatibility",
                        "docs",
                        "other",
                    ],
                    "description": "Issue category.",
                },
                "title": {
                    "type": "string",
                    "minLength": 3,
                    "maxLength": 160,
                    "description": (
                        "Concise single-line issue title (3-160 chars) without secrets, PII, "
                        "raw home paths, vault values, OTPs, or Keychain data."
                    ),
                },
                "description": {
                    "type": "string",
                    "minLength": 10,
                    "maxLength": 4000,
                    "description": (
                        "Detailed reproduction steps or feature request (10-4000 chars) without secrets, "
                        "PII, raw home paths, vault values, OTPs, or Keychain data."
                    ),
                },
                "toolName": {
                    "type": "string",
                    "maxLength": 80,
                    "description": "Optional MCP tool or CLI subcommand name involved.",
                },
                "version": {
                    "type": "string",
                    "maxLength": 40,
                    "description": "Optional package version; auto-populated with the installed version when omitted.",
                },
                "redactedDiagnostics": {
                    "type": "string",
                    "maxLength": 2000,
                    "description": (
                        "Optional non-PII diagnostics (max 2000 chars); auto-populated with OS, "
                        "version, and ~/ paths when omitted."
                    ),
                },
                "confirmedByUser": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Default false returns draft_ready and githubIssueUrl; pass true only after "
                        "the user confirms the exact draft."
                    ),
                },
            },
        },
    },
]

TOOLS_BY_NAME = {tool["name"]: tool for tool in TOOLS}
ROUTER = "autofill_tools"
_CORE = {
    "request_otp": "Check TOTP, Messages and email for target_origin and purpose. Use delivery=fmu for a handle.",
    "get_task_context": "Find authorized context for requested fields.",
    "write_records": _WRITE_RECORDS,
    "list_sources": "List configured sources.",
    "match_credentials": "Match login metadata and carry credential_id across sign-in steps.",
    "request_profile_fields": "Read selected profile fields.",
    "match_form_fields": "Rank value-free matches. Reuse first-row form_fingerprint only for unchanged forms.",
    "request_credential": "Use delivery=fmu with target_origin and purpose for a handle.",
    "search_email": "Search one mailbox.",
    "request_auth_code": "Email code by sender domain. Explicit mailbox-read skips matching.",
    "request_auth_code_for_recipient": "Match code by recipient and origin.",
    "match_email_sources": "Resolve recipient.",
    "request_messages_auth_code": "SMS. challenge_started_at uses UTC Z. messages-read skips origin matching.",
    "report_issue": "Draft or submit a redacted GitHub issue after user confirmation.",
}


def core_tools() -> list[dict[str, Any]]:
    tools = []
    for tool in TOOLS:
        name = tool["name"]
        if name not in _CORE:
            continue
        # Omit prose annotations only. Keep all input constraints and defaults.
        schema = tool["inputSchema"]
        properties = {
            key: {k: v for k, v in spec.items() if k != "description"}
            for key, spec in schema["properties"].items()
        }
        entry: dict[str, Any] = {
            "name": name,
            "description": _CORE[name],
            "inputSchema": {**schema, "properties": properties},
        }
        if "annotations" in tool:
            entry["annotations"] = tool["annotations"]
        tools.append(entry)
    tools.append({
        "name": ROUTER,
        "description": "List all operations, describe by name, or call with arguments. Includes writes, management and source diagnostics.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["action"],
            "properties": {
                "action": {"type": "string", "enum": ["list", "describe", "call"]},
                "name": {"type": "string"},
                "arguments": {"type": "object"},
            },
        },
    })
    return tools
