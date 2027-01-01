// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Native JSON-lines stdio MCP server matching Python `agent_autofill/server.py`.

use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

use crate::broker::Broker;
use crate::email_adapter::build_saved_email_adapter;
use crate::error::BrokerError;
use crate::keychain::KeyringProvider;
use crate::local::{LocalConnection, connect_service, database_key_name, default_database_path};
use crate::messages_adapter::MacMessagesAdapter;
use crate::storage::Store;

pub const ATTRIBUTION: &str =
    "Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill)";
pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");

const WRITE_RECORDS: &str = "Save confirmed records. Each entries[] item requires record_type (profile|credential|financial). Use top-level keys without a fields wrapper. Cards use values.card_number.";

const UNAUTHENTICATED_TOOLS: &[&str] = &[
    "list_sources",
    "list_profile_fields",
    "list_profile_groups",
    "match_email_sources",
    "report_issue",
];

fn form_field_properties() -> Value {
    let mut fields = json!({
        "maxlength": {"type": "integer", "minimum": 1},
        "value_state": {"type": "string", "enum": ["page_default", "user_entered", "stored_profile"]}
    });
    for key in [
        "field_id", "id", "uid", "label", "display_name", "name", "autocomplete", "type", "role",
        "tag", "title", "src", "aria_haspopup", "aria_autocomplete", "aria_label", "placeholder",
        "section", "group_legend", "inputmode",
    ] {
        fields[key] = json!({"type": "string"});
    }
    for key in [
        "required", "webauthn", "obscured", "blocked", "validation_error", "task_specific",
        "consent", "page_default",
    ] {
        fields[key] = json!({"type": "boolean"});
    }
    fields
}

pub fn tools_catalog() -> Value {
    Value::Array(vec![
        json!({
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
                    "confirmed": {"type": "boolean", "default": false},
                    "shared": {"type": "boolean", "default": false, "description": "Bundle meanings only: explicit approval to reuse this meaning across tasks. Does not grant access, change fact scopes or establish a default. Documents and preferences remain task-scoped."},
                    "restore_revision": {"type": "integer", "minimum": 1},
                    "profile_entries": {"type": "array", "maxItems": 100, "items": {"type": "object"}, "description": "Exact approved ordinary profile entries: {record: write_records profile entry, expected_updated_at: null for new or exact prior timestamp}. Only with a confirmed bundle."},
                    "data": {"type": "object", "description": "bundle: fields (semantic name to profile ID), subject, role, title, currentness (current/historical/unknown). document: bundle_refs, title, body (max 3000 characters). preference: one bundle_refs item, matching subject and role, optional valid_until (ISO date). observation: bundle_refs, outcome (used_once/accepted/corrected/rejected). Scope is exactly target_origin and purpose. No extra keys."}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_task_context",
            "description": "Retrieve authorized contextual bundles and bounded supporting notes without profile values. Map requested form fields to explicit semantic names used in the bundles (e.g. street, city, postal_code, country). Supply all components required by the current form; an address is not complete just because country matches. Subject and role must be known or clarified. Pass selected_bundle_id only for an explicit current-task choice. Notes and observations never set defaults. Ready results still require scoped request_profile_fields to read values. Legacy fields without bundles remain available through match_form_fields; no context is not proof of missing facts.",
            "inputSchema": {
                "type": "object",
                "required": ["target_origin", "purpose", "requested_fields"],
                "properties": {
                    "target_origin": {"type": "string"},
                    "purpose": {"type": "string"},
                    "requested_fields": {"type": "array", "minItems": 1, "maxItems": 30, "items": {"type": "string"}},
                    "subject": {"type": "string"},
                    "role": {"type": "string"},
                    "selected_bundle_id": {"type": "string"},
                    "task_summary": {"type": "string", "maxLength": 500, "description": "Optional transient description to rank supporting notes; never changes defaults or gets persisted."},
                    "field_label": {"type": "string", "maxLength": 120, "description": "Actual form label, required to reuse an exact legacy mapping. Billing and delivery labels must not be interchanged."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 10, "default": 5}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_sources",
            "description": "List bounded configured source metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": {"type": "string"},
                    "kind": {"type": "string"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
                }
            }
        }),
        json!({
            "name": "list_profile_fields",
            "description": "List bounded profile metadata without values.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": {"type": "string"},
                    "category": {"type": "string"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    "offset": {"type": "integer", "minimum": 0, "default": 0}
                }
            }
        }),
        json!({
            "name": "list_profile_groups",
            "description": "List metadata-only profile/address groups with bounded disambiguation summaries (group_label, is_primary, masked recipient initials, state/country codes), field types, and fields_by_type mappings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": {"type": "string"}
                }
            }
        }),
        json!({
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
                    "offset": {"type": "integer", "minimum": 0, "default": 0}
                }
            }
        }),
        json!({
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
                    "offset": {"type": "integer", "minimum": 0, "default": 0}
                }
            }
        }),
        json!({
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
                    "bundle_id": {"type": "string", "description": "Constrain the read to one fresh authorized contextual bundle in this origin and purpose."}
                }
            }
        }),
        json!({
            "name": "match_form_fields",
            "description": "Build a value-free ranked record table for an acting LLM: it can use the top saved record, ask one focused question when the table is unclear, and record a confirmed choice for the next match. Shipping/task hints, consent hints, and page defaults stay separate from saved data. Pass persona to scope all fields to one subject. Use group_legend for mixed patient, guardian, subscriber or dependent forms. Pass tag, role and aria_autocomplete for dropdowns, and tag and src without query parameters for hosted payment frames. Descriptors include fill_strategy and never submit a form. The first row includes form_fingerprint and cache_hit. For an unchanged form, repeat the same scope and limit with that fingerprint in place of fields. On form_fingerprint_miss send full field metadata.",
            "inputSchema": {
                "type": "object",
                "anyOf": [{"required": ["fields"]}, {"required": ["form_fingerprint"]}, {"required": ["formFingerprint"]}],
                "properties": {
                    "agent_id": {"type": "string"},
                    "persona": {"type": "string"},
                    "form_fingerprint": {"type": "string"},
                    "formFingerprint": {"type": "string"},
                    "fields": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": form_field_properties()
                        }
                    },
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    "target_origin": {"type": "string"},
                    "purpose": {"type": "string"}
                }
            }
        }),
        json!({
            "name": "record_form_mapping_feedback",
            "description": "Store a value-free, origin- and purpose-scoped mapping choice after a user-confirmed outcome.",
            "inputSchema": {
                "type": "object",
                "required": ["target_origin", "purpose", "field_label", "selected_field_ids", "confirmed"],
                "properties": {
                    "agent_id": {"type": "string"},
                    "target_origin": {"type": "string"},
                    "purpose": {"type": "string"},
                    "field_label": {"type": "string"},
                    "selected_field_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "maxItems": 100
                    },
                    "group_id": {"type": "string"},
                    "outcome": {"type": "string", "enum": ["accepted", "corrected"]},
                    "confirmed": {"type": "boolean", "const": true}
                }
            }
        }),
        json!({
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
                    "offset": {"type": "integer", "minimum": 0, "default": 0}
                }
            }
        }),
        json!({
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
                    "is_default": {"type": "boolean"}
                }
            }
        }),
        json!({
            "name": "write_records",
            "description": format!("{WRITE_RECORDS} Financial entries require record_id, kind, display_name and a nonempty values object. Use kind=payment_card for cards. Profile entries require field_id, category, display_name and value. They can specify persona (self, spouse, dependent_1, business). Credential entries require credential_id, name and origin. They can include linked_origins (exact HTTP or HTTPS origins), auth_method (password, google_sso, apple_sso, passkey, magic_link), sso_account_hint, proxy_profiles (persona IDs), post_login_notes and date_last_used (ISO timestamp). Use only nonsecret hints. Passwordless methods can omit password. Use record_id in place of field_id or credential_id if preferred."),
            "inputSchema": {
                "type": "object",
                "required": ["target_origin", "purpose", "confirmed", "entries"],
                "properties": {
                    "agent_id": {"type": "string"},
                    "target_origin": {"type": "string"},
                    "purpose": {"type": "string"},
                    "confirmed": {"type": "boolean", "const": true},
                    "entries": {"type": "array", "items": {"type": "object"}}
                }
            }
        }),
        json!({
            "name": "update_record_scope",
            "description": "Update allowed_origins/allowed_purposes, default payment-card status (is_default), matching_hints, or profile group disambiguation (group_label, is_primary) on existing records after user confirmation while preserving encrypted secret values.",
            "inputSchema": {
                "type": "object",
                "required": ["confirmed"],
                "additionalProperties": false,
                "properties": {
                    "agent_id": {"type": "string"},
                    "confirmed": {"type": "boolean", "const": true},
                    "target_origin": {"type": "string"},
                    "purpose": {"type": "string"},
                    "record_type": {"type": "string", "enum": ["profile", "credential", "financial"]},
                    "record_id": {"type": "string"},
                    "credential_id": {"type": "string"},
                    "field_id": {"type": "string"},
                    "group_id": {"type": "string"},
                    "allowed_origins": {"type": "array", "items": {"type": "string"}},
                    "allowed_purposes": {"type": "array", "items": {"type": "string"}},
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
                    "entries": {"type": "array", "items": {"type": "object"}}
                }
            }
        }),
        json!({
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
                    "purpose": {"type": "string"}
                }
            }
        }),
        json!({
            "name": "request_credential",
            "description": "Choose direct fields or an origin-bound extension or fmu handle.",
            "inputSchema": {
                "type": "object",
                "required": ["delivery", "credential_id"],
                "properties": {
                    "agent_id": {"type": "string"},
                    "delivery": {"type": "string", "enum": ["direct", "extension", "fmu"]},
                    "credential_id": {"type": "string"},
                    "field_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 5},
                    "target_origin": {"type": "string"},
                    "purpose": {"type": "string"},
                    "expires_in": {"type": "integer", "minimum": 1, "maximum": 300}
                }
            }
        }),
        json!({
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
                    "purpose": {"type": "string"}
                }
            }
        }),
        json!({
            "name": "search_email",
            "description": "Search a configured email account; local services do not need a separate grant.",
            "inputSchema": {
                "type": "object",
                "required": ["account_id", "query"],
                "properties": {
                    "agent_id": {"type": "string"},
                    "account_id": {"type": "string"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
                }
            }
        }),
        json!({
            "name": "get_email_message",
            "description": "Read one message from a configured email account; local services do not need a separate grant.",
            "inputSchema": {
                "type": "object",
                "required": ["account_id", "message_id"],
                "properties": {
                    "agent_id": {"type": "string"},
                    "account_id": {"type": "string"},
                    "message_id": {"type": "string"}
                }
            }
        }),
        json!({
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
        }),
        json!({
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
        }),
        json!({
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
                        "default": "target-origin"
                    }
                }
            }
        }),
        json!({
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
                        "default": "target-origin"
                    }
                }
            }
        }),
        json!({
            "name": "match_email_sources",
            "description": "Match exact configured email recipients to value-free source metadata.",
            "inputSchema": {
                "type": "object",
                "required": ["recipient"],
                "properties": {
                    "recipient": {"type": "string"}
                }
            }
        }),
        json!({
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
                    "max_age_seconds": {"type": "integer", "minimum": 1, "maximum": 3600}
                }
            }
        }),
        json!({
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
                        "description": "Optional configured Messages source ID; defaults to the single configured Mac Messages source."
                    },
                    "challenge_started_at": {
                        "type": "string",
                        "description": "UTC timestamp ending in Z when the current SMS was requested. Reject older codes even within max_age_seconds. Requires precise message timestamps, unavailable from sidebar previews."
                    },
                    "target_origin": {"type": "string"},
                    "purpose": {"type": "string"},
                    "max_age_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 3600,
                        "default": 300
                    },
                    "origin_policy": {
                        "type": "string",
                        "enum": ["target-origin", "messages-read"],
                        "default": "target-origin"
                    },
                    "conversation_scope": {
                        "type": "string",
                        "default": "*",
                        "description": "Optional conversation ID from list_conversations to restrict lookup."
                    },
                    "sender": {
                        "type": "string",
                        "description": "Optional SMS short code, phone number, or sender handle filter."
                    }
                }
            }
        }),
        json!({
            "name": "list_conversations",
            "description": "List available read-only message conversations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_id": {"type": "string"},
                    "source_id": {"type": "string"}
                }
            }
        }),
        json!({
            "name": "search_messages",
            "description": "Search read-only messages; local services do not need a separate grant.",
            "inputSchema": {
                "type": "object",
                "required": ["conversation_scope", "query"],
                "properties": {
                    "agent_id": {"type": "string"},
                    "conversation_scope": {"type": "string"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer"}
                }
            }
        }),
        json!({
            "name": "get_message",
            "description": "Read one message; local services do not need a separate grant.",
            "inputSchema": {
                "type": "object",
                "required": ["message_id"],
                "properties": {
                    "agent_id": {"type": "string"},
                    "message_id": {"type": "string"}
                }
            }
        }),
        json!({
            "name": "generate_and_store_password",
            "description": "Generate a Chrome-compatible strong password locally, save it directly to the encrypted Agent Autofill vault, and optionally issue a one-time origin-bound browser extension fill handle with Chrome Password Manager dual-save metadata. Never returns or logs the plaintext password.",
            "inputSchema": {
                "type": "object",
                "required": ["origin", "username", "confirmed"],
                "additionalProperties": false,
                "properties": {
                    "agent_id": {"type": "string"},
                    "origin": {"type": "string"},
                    "username": {"type": "string"},
                    "confirmed": {"type": "boolean", "const": true},
                    "name": {"type": "string"},
                    "record_id": {"type": "string"},
                    "credential_id": {"type": "string"},
                    "target_origin": {"type": "string"},
                    "purpose": {"type": "string", "default": "signup"},
                    "allowed_origins": {"type": "array", "items": {"type": "string"}},
                    "allowed_purposes": {"type": "array", "items": {"type": "string"}},
                    "note": {"type": "string"},
                    "overwrite": {"type": "boolean", "default": false},
                    "length": {"type": "integer", "minimum": 8, "maximum": 128, "default": 20},
                    "include_uppercase": {"type": "boolean", "default": true},
                    "include_lowercase": {"type": "boolean", "default": true},
                    "include_digits": {"type": "boolean", "default": true},
                    "include_symbols": {"type": "boolean", "default": true},
                    "symbols": {"type": "string", "minLength": 1, "maxLength": 64},
                    "exclude_ambiguous": {"type": "boolean", "default": false},
                    "issue_fill_handle": {"type": "boolean", "default": true},
                    "expires_in": {"type": "integer", "minimum": 1, "maximum": 300, "default": 120},
                    "fill_mode": {"type": "string", "enum": ["signup", "password_change", "login", "chrome_save"]},
                    "dual_save_chrome": {"type": "boolean", "default": true},
                    "provenance": {"type": "object"}
                }
            }
        }),
        json!({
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
                    "confirmed": {"type": "boolean"}
                }
            }
        }),
        json!({
            "name": "report_issue",
            "description": "Draft or submit a redacted GitHub issue for lifan-builds/agent-autofill with zero cloud telemetry. Always call first with confirmedByUser=false to generate a reviewable draft and prefilled GitHub URL, confirm the exact draft with the user, then call again with confirmedByUser=true to file via gh CLI when authenticated or return the URL. Hard-rejects secrets, PII, raw home paths, vault values, OTPs, and Keychain labels or passwords.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["category", "title", "description"],
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": ["bug", "wrong_behavior", "missing_feature", "compatibility", "docs", "other"],
                        "description": "Issue category."
                    },
                    "title": {
                        "type": "string",
                        "minLength": 3,
                        "maxLength": 160,
                        "description": "Concise single-line issue title (3-160 chars) without secrets, PII, raw home paths, vault values, OTPs, or Keychain data."
                    },
                    "description": {
                        "type": "string",
                        "minLength": 10,
                        "maxLength": 4000,
                        "description": "Detailed reproduction steps or feature request (10-4000 chars) without secrets, PII, raw home paths, vault values, OTPs, or Keychain data."
                    },
                    "toolName": {
                        "type": "string",
                        "maxLength": 80,
                        "description": "Optional MCP tool or CLI subcommand name involved."
                    },
                    "version": {
                        "type": "string",
                        "maxLength": 40,
                        "description": "Optional package version; auto-populated with the installed version when omitted."
                    },
                    "redactedDiagnostics": {
                        "type": "string",
                        "maxLength": 2000,
                        "description": "Optional non-PII diagnostics (max 2000 chars); auto-populated with OS, version, and ~/ paths when omitted."
                    },
                    "confirmedByUser": {
                        "type": "boolean",
                        "default": false,
                        "description": "Default false returns draft_ready and githubIssueUrl; pass true only after the user confirms the exact draft."
                    }
                }
            }
        }),
    ])
}

const ROUTER: &str = "autofill_tools";
static TOOLS: LazyLock<Value> = LazyLock::new(tools_catalog);

#[derive(Clone, Copy)]
pub enum Profile {
    Core,
    Full,
}

fn catalog() -> &'static [Value] {
    TOOLS.as_array().unwrap()
}

fn core_tools() -> Vec<Value> {
    let mut tools = Vec::new();
    for tool in catalog() {
        let description = match tool["name"].as_str().unwrap() {
            "request_otp" => "Check TOTP, Messages and email for target_origin and purpose. Use delivery=fmu for a handle.",
            "get_task_context" => "Find authorized context for requested fields.",
            "write_records" => WRITE_RECORDS,
            "list_sources" => "List configured sources.",
            "match_credentials" => "Match login metadata and carry credential_id across sign-in steps.",
            "request_profile_fields" => "Read selected profile fields.",
            "match_form_fields" => "Rank value-free matches. Reuse first-row form_fingerprint only for unchanged forms.",
            "request_credential" => "Use delivery=fmu with target_origin and purpose for a handle.",
            "search_email" => "Search one mailbox.",
            "request_auth_code" => "Email code by sender domain. Explicit mailbox-read skips matching.",
            "request_auth_code_for_recipient" => "Match code by recipient and origin.",
            "match_email_sources" => "Resolve recipient.",
            "request_messages_auth_code" => "SMS. challenge_started_at uses UTC Z. messages-read skips origin matching.",
            "report_issue" => "Draft or submit a redacted GitHub issue after user confirmation.",
            _ => continue,
        };
        let mut entry = tool.clone();
        entry["description"] = json!(description);
        // Keep every constraint and default, dropping only property prose.
        for spec in entry["inputSchema"]["properties"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            spec.as_object_mut().unwrap().remove("description");
        }
        tools.push(entry);
    }
    tools.push(json!({
        "name": ROUTER,
        "description": "List all operations, describe by name, or call with arguments. Includes writes, management and source diagnostics.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["action"],
            "properties": {
                "action": {"type": "string", "enum": ["list", "describe", "call"]},
                "name": {"type": "string"},
                "arguments": {"type": "object"}
            }
        }
    }));
    tools
}

pub fn dispatch_tool(
    broker: &Broker,
    name: &str,
    mut params: Map<String, Value>,
    bound_identity: Option<(&str, &str)>,
) -> Result<Value, BrokerError> {
    if name == "match_credentials" && let Some(origin) = params.remove("origin") {
        if params.get("target_origin").is_some_and(|target| target != &origin) {
            return Err(BrokerError::Invalid("conflicting origins".into()));
        }
        params.insert("target_origin".into(), origin);
    }
    let requested_agent = params
        .remove("agent_id")
        .and_then(|v| v.as_str().map(ToString::to_string));
    let requested_token = params
        .remove("agent_token")
        .and_then(|v| v.as_str().map(ToString::to_string));

    let (agent, token): (String, Option<String>) = if let Some((bound_agent, bound_tok)) = bound_identity {
        (bound_agent.to_string(), Some(bound_tok.to_string()))
    } else {
        let env_tok = std::env::var("AGENT_AUTOFILL_AGENT_TOKEN").ok();
        (
            requested_agent.unwrap_or_else(|| "local-agent".into()),
            requested_token.or(env_tok),
        )
    };

    if !UNAUTHENTICATED_TOOLS.contains(&name)
        && !broker.authenticate_agent(&agent, token.as_deref())?
    {
        return Err(BrokerError::Invalid("agent authentication failed".into()));
    }
    if name != "request_messages_auth_code" && params.contains_key("challenge_started_at") {
        return Err(BrokerError::Invalid(
            "challenge_started_at requires request_messages_auth_code".into(),
        ));
    }

    match name {
        "write_context" => broker.write_context(&agent, &params),
        "get_task_context" => broker.get_task_context(&agent, &params),
        "list_sources" => Ok(Value::Array(broker.list_sources(
            params.get("kind"),
            params.get("query"),
            params.get("limit"),
        )?)),
        "list_profile_fields" => Ok(Value::Array(broker.list_profile_fields(
            params.get("category"),
            params.get("query"),
            params.get("limit"),
            params.get("offset"),
        )?)),
        "list_profile_groups" => Ok(Value::Array(
            broker
                .list_profile_groups()?
                .into_iter()
                .map(Value::Object)
                .collect(),
        )),
        "match_form_fields" => Ok(Value::Array(broker.match_form_fields(&agent, &params)?)),
        "record_form_mapping_feedback" => broker.record_form_mapping_feedback(&agent, &params),
        "list_credentials" => Ok(Value::Array(broker.list_credentials(&params)?)),
        "match_credentials" => {
            let mut matches = broker.match_credentials(&params)?;
            if params.get("webauthn") == Some(&Value::Bool(true)) {
                for row in &mut matches {
                    row["passkey_handoff"] = json!({"detected":true,"action":"Use Touch ID or the system passkey prompt"});
                }
            }
            Ok(Value::Array(matches))
        }
        "list_financial_records" => Ok(Value::Array(broker.list_financial_records(&params)?)),
        "match_financial_records" => Ok(Value::Array(broker.match_financial_records(&params)?)),
        "write_records" => broker.write_records(&agent, &params),
        "update_record_scope" => broker.update_record_scope(&agent, &params),
        "request_profile_fields" => broker.request_profile_fields(&agent, &params),
        "request_credential_fields" => broker.request_credential_fields(&agent, &params),
        "request_credential" => broker.request_credential(&agent, &params),
        "request_credential_use" => {
            let cid = params
                .get("credential_id")
                .and_then(Value::as_str)
                .ok_or_else(|| BrokerError::Invalid("credential_id is required".into()))?;
            let to = params
                .get("target_origin")
                .and_then(Value::as_str)
                .ok_or_else(|| BrokerError::Invalid("target_origin is required".into()))?;
            let purpose = params
                .get("purpose")
                .and_then(Value::as_str)
                .ok_or_else(|| BrokerError::Invalid("purpose is required".into()))?;
            let expires_in = params
                .get("expires_in")
                .and_then(Value::as_i64)
                .unwrap_or(60);
            let save = match params.get("fill_mode") {
                None | Some(Value::Null) => false,
                Some(mode) if mode == "chrome_save" && params.get("confirmed") == Some(&Value::Bool(true)) => true,
                _ => return Err(BrokerError::CredentialUse("chrome_save requires confirmed=true".into())),
            };
            broker.credential_handle(&agent, cid, to, purpose, expires_in, save)
        }
        "request_financial_fields" => broker.request_financial_fields(&agent, &params),
        "generate_and_store_password" => broker.generate_and_store_password(&agent, &params),
        "match_email_sources" => Ok(Value::Array(
            broker.match_email_sources(params.get("recipient"))?,
        )),
        "search_email" => broker.search_email(&agent, &params),
        "get_email_message" => broker.get_email_message(&agent, &params),
        "request_otp" => broker.request_otp(&agent, &params),
        "request_totp_code" => broker.request_totp_code(&agent, &params),
        "request_auth_code" => broker.request_auth_code(&agent, &params),
        "request_auth_code_for_recipient" => {
            broker.request_auth_code_for_recipient(&agent, &params)
        }
        "request_verification_link_for_recipient" => {
            broker.request_verification_link_for_recipient(&agent, &params)
        }
        "request_messages_auth_code" => broker.request_messages_auth_code(&agent, &params),
        "list_conversations" => broker.list_conversations(&agent, &params),
        "search_messages" => broker.search_messages(&agent, &params),
        "get_message" => broker.get_message(&agent, &params),
        "report_issue" => crate::issue_report::handle_report_issue(&params),
        _ => Err(BrokerError::Invalid(format!("unknown method: {name}"))),
    }
}

fn connection_ids_in_store(broker: &Broker) -> Result<(HashSet<String>, HashSet<String>), BrokerError> {
    let mut email_ids = HashSet::new();
    let mut msg_ids = HashSet::new();
    for (key, val) in broker.store().list_entries("connection")? {
        let Some(obj) = val.as_object() else {
            continue;
        };
        let source_id = obj
            .get("source_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&key)
            .to_string();
        match obj.get("kind").and_then(Value::as_str) {
            Some("imap" | "gmail") => {
                email_ids.insert(source_id);
            }
            Some("messages") => {
                msg_ids.insert(source_id);
            }
            _ => {}
        }
    }
    Ok((email_ids, msg_ids))
}

pub fn register_connections(
    broker: &mut Broker,
    keyring: Option<&Arc<KeyringProvider>>,
) -> Result<(), BrokerError> {
    let entries = broker.store().list_entries("connection")?;
    for (key, val) in entries {
        let Some(config) = val.as_object() else {
            continue;
        };
        let source_id = config
            .get("source_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&key)
            .to_string();
        let label = config
            .get("label")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        match config.get("kind").and_then(Value::as_str) {
            Some("imap" | "gmail") => {
                if !broker.sources.contains_key(&source_id) {
                    broker.add_source(
                        &source_id,
                        "email",
                        label.as_deref().unwrap_or(&source_id),
                    )?;
                }
                let secret_name = config
                    .get("secret_name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let (Some(sname), Some(kr)) = (secret_name, keyring) else {
                    broker.mark_email_unavailable(&source_id);
                    continue;
                };
                let secret = match kr.get_secret(sname) {
                    Ok(Some(bytes)) if !bytes.is_empty() => bytes,
                    _ => {
                        broker.mark_email_unavailable(&source_id);
                        continue;
                    }
                };
                match build_saved_email_adapter(&source_id, config, secret.expose(), Arc::clone(kr))
                {
                    Ok(adapter) => {
                        broker.register_email_adapter(&source_id, adapter, label.as_deref())?;
                    }
                    Err(_) => {
                        broker.mark_email_unavailable(&source_id);
                    }
                }
            }
            Some("messages") => {
                let database = config.get("database").and_then(Value::as_str);
                let backend = config
                    .get("backend")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("auto");
                let adapter = MacMessagesAdapter::new(database, Some(backend), None, None)
                    .or_else(|_| MacMessagesAdapter::new(database, Some("auto"), None, None))?;
                broker.register_message_adapter(
                    &source_id,
                    Arc::new(adapter),
                    label.as_deref(),
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub type BoundIdentity<'a> = (&'a str, &'a str);

struct Vault {
    broker: Broker,
    fingerprint: Option<Vec<(String, String)>>,
    email: HashSet<String>,
    messages: HashSet<String>,
}

/// Share the encrypted connection and adapters across streams, with a separate service identity per stream.
#[derive(Default)]
pub struct SharedVaults(Mutex<HashMap<PathBuf, Vault>>);

impl SharedVaults {
    fn session(
        &self,
        path: PathBuf,
        provider: &Arc<KeyringProvider>,
        service: &str,
        connection: &mut Option<Box<LocalConnection>>,
    ) -> Result<(), BrokerError> {
        let mut vaults = self.0.lock().unwrap();
        let vault = match vaults.entry(path.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let key = database_key_name(&path);
                let store = Store::open_with_provider(&path, provider, &key)?;
                entry.insert(Vault {
                    broker: Broker::new(store)?,
                    fingerprint: None,
                    email: HashSet::new(),
                    messages: HashSet::new(),
                })
            }
        };
        if connection.is_none() {
            let broker = Broker::new(vault.broker.store.clone())?;
            let name = crate::local::normalize_service_name(service)?;
            *connection = Some(Box::new(crate::local::pair_service(
                name,
                path,
                Arc::clone(provider),
                broker,
            )?));
        }
        ServerTarget::sync_connections_inner(
            &mut vault.broker,
            Some(provider),
            &mut vault.fingerprint,
            &mut vault.email,
            &mut vault.messages,
        )?;
        let session = &mut connection.as_mut().unwrap().broker;
        session.sources.clone_from(&vault.broker.sources);
        session
            .email_adapters
            .clone_from(&vault.broker.email_adapters);
        session
            .message_adapters
            .clone_from(&vault.broker.message_adapters);
        session
            .unavailable_email_sources
            .clone_from(&vault.broker.unavailable_email_sources);
        session
            .removed_email_sources
            .clone_from(&vault.broker.removed_email_sources);
        Ok(())
    }
}

pub enum ServerTarget {
    Lazy {
        shared: Option<Arc<SharedVaults>>,
        profile: Profile,
        db: Option<String>,
        key_name: Option<String>,
        service: Option<String>,
        keyring: Option<Arc<KeyringProvider>>,
        active_keyring: Option<Arc<KeyringProvider>>,
        opened_conn: Option<Box<LocalConnection>>,
        opened_broker: Option<Box<Broker>>,
        connection_fingerprint: Option<Vec<(String, String)>>,
        managed_email_ids: HashSet<String>,
        managed_message_ids: HashSet<String>,
    },
    Direct {
        broker: Box<Broker>,
        bound_identity: Option<(String, String)>,
    },
}

impl ServerTarget {
    pub fn lazy(
        profile: Profile,
        db: Option<String>,
        key_name: Option<String>,
        service: Option<String>,
        keyring: Option<Arc<KeyringProvider>>,
    ) -> Self {
        Self::Lazy {
            shared: None,
            profile,
            db,
            key_name,
            service,
            keyring,
            active_keyring: None,
            opened_conn: None,
            opened_broker: None,
            connection_fingerprint: None,
            managed_email_ids: HashSet::new(),
            managed_message_ids: HashSet::new(),
        }
    }

    pub fn direct(broker: Broker, bound_identity: Option<(String, String)>) -> Self {
        Self::Direct {
            broker: Box::new(broker),
            bound_identity,
        }
    }

    fn invoke(&mut self, name: &str, mut args: Map<String, Value>) -> Result<Value, BrokerError> {
        let (operation, arguments) = if name == ROUTER {
            let action = args.remove("action");
            let action = action.as_ref().and_then(Value::as_str);
            if action == Some("list") && args.is_empty() {
                return crate::telemetry::measure(ROUTER, false, false, || {
                    Ok(Value::Array(catalog().iter().map(|t| t["name"].clone()).collect()))
                });
            }
            let requested = args.remove("name");
            let tool = catalog()
                .iter()
                .find(|t| Some(&t["name"]) == requested.as_ref())
                .ok_or_else(|| BrokerError::Invalid("unknown operation".into()))?;
            if action == Some("describe") && args.is_empty() {
                return crate::telemetry::measure(ROUTER, false, false, || Ok(tool.clone()));
            }
            let nested = args.remove("arguments");
            if action != Some("call") || !args.is_empty() {
                return Err(BrokerError::Invalid("invalid router arguments".into()));
            }
            let nested = match nested {
                Some(Value::Object(obj)) => obj,
                None => Map::new(),
                _ => return Err(BrokerError::Invalid("tool arguments must be an object".into())),
            };
            (tool["name"].as_str().unwrap(), nested)
        } else {
            (name, args)
        };
        if operation == "report_issue" {
            return crate::telemetry::measure("report_issue", false, false, || {
                crate::issue_report::handle_report_issue(&arguments)
            });
        }
        let label = catalog().iter().filter_map(|tool| tool["name"].as_str())
            .find(|&name| name == operation).unwrap_or("unknown");
        let handle = label == "request_credential_use" ||
            arguments.get("delivery").and_then(Value::as_str) == Some("fmu");
        let persona = ["persona", "personas"].iter().any(|key| {
            arguments.get(*key).is_some_and(|v| !v.is_null())
        });
        crate::telemetry::measure(label, handle, persona, || {
            #[cfg(target_os = "macos")]
            let _keychain_lock = crate::keychain::MacOsKeychain::disable_user_interaction()?;
            let (broker, bound) = self.ensure_broker()?;
            dispatch_tool(broker, operation, arguments, bound)
        })
    }

    fn sync_connections_inner(
        broker: &mut Broker,
        keyring: Option<&Arc<KeyringProvider>>,
        connection_fingerprint: &mut Option<Vec<(String, String)>>,
        managed_email_ids: &mut HashSet<String>,
        managed_message_ids: &mut HashSet<String>,
    ) -> Result<(), BrokerError> {
        let current_fp = broker.store().connection_fingerprint()?;
        if connection_fingerprint.as_ref() == Some(&current_fp)
            && !broker.has_unavailable_email_sources()
        {
            return Ok(());
        }
        let (next_email_ids, next_msg_ids) = connection_ids_in_store(broker)?;
        for stale in managed_email_ids.difference(&next_email_ids) {
            broker.remove_email_adapter(stale);
        }
        for stale in managed_message_ids.difference(&next_msg_ids) {
            broker.remove_message_adapter(stale);
        }
        register_connections(broker, keyring)?;
        *managed_email_ids = next_email_ids;
        *managed_message_ids = next_msg_ids;
        *connection_fingerprint = Some(current_fp);
        Ok(())
    }

    fn ensure_broker(&mut self) -> Result<(&Broker, Option<BoundIdentity<'_>>), BrokerError> {
        match self {
            Self::Direct {
                broker,
                bound_identity,
            } => Ok((
                broker,
                bound_identity
                    .as_ref()
                    .map(|(a, t)| (a.as_str(), t.as_str())),
            )),
            Self::Lazy {
                profile: _,
                shared,
                db,
                key_name,
                service,
                keyring,
                active_keyring,
                opened_conn,
                opened_broker,
                connection_fingerprint,
                managed_email_ids,
                managed_message_ids,
            } => {
                if let (Some(pool), Some(svc), Some(provider)) = (shared, service.as_deref(), keyring.as_ref()) {
                    pool.session(default_database_path(db.as_deref()), provider, svc, opened_conn)?;
                    let conn = opened_conn.as_deref().unwrap();
                    return Ok((&conn.broker, Some((&conn.agent_id, conn.token.expose()))));
                }
                if opened_conn.is_none() && opened_broker.is_none() {
                    if let Some(svc) = service.as_deref() {
                        let conn = connect_service(svc, db.as_deref(), keyring.clone())?;
                        *active_keyring = Some(Arc::clone(&conn.keyring));
                        *opened_conn = Some(Box::new(conn));
                    } else {
                        let provider = keyring
                            .clone()
                            .unwrap_or_else(|| Arc::new(KeyringProvider::system()));
                        let path = default_database_path(db.as_deref());
                        let kname = key_name
                            .clone()
                            .unwrap_or_else(|| database_key_name(&path));
                        let store = Store::open_with_provider(&path, &provider, &kname)?;
                        *active_keyring = Some(provider);
                        let mut local = Broker::new(store)?;
                        local.forward_handles = true;
                        *opened_broker = Some(Box::new(local));
                    }
                }
                if let Some(conn) = opened_conn.as_deref_mut() {
                    Self::sync_connections_inner(
                        &mut conn.broker,
                        active_keyring.as_ref(),
                        connection_fingerprint,
                        managed_email_ids,
                        managed_message_ids,
                    )?;
                    return Ok((
                        &conn.broker,
                        Some((conn.agent_id.as_str(), conn.token.expose())),
                    ));
                }
                let broker_ref = opened_broker.as_deref_mut().unwrap();
                Self::sync_connections_inner(
                    broker_ref,
                    active_keyring.as_ref(),
                    connection_fingerprint,
                    managed_email_ids,
                    managed_message_ids,
                )?;
                Ok((broker_ref, None))
            }
        }
    }
}

pub fn handle_jsonrpc_line(line: &str, target: &mut ServerTarget) -> Option<Value> {
    let mut req_id: Value = Value::Null;
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32000,
                    "type": "JSONDecodeError",
                    "message": "Request failed; backend details were withheld",
                }
            }));
        }
    };

    let outcome: Result<Option<Value>, BrokerError> = (|| {
        let Value::Object(mut req) = parsed else {
            return Err(BrokerError::Invalid("request must be an object".into()));
        };
        if let Some(id) = req.get_mut("id") {
            if !(id.is_null() || id.is_string() || id.is_i64()) {
                return Err(BrokerError::Invalid(
                    "request id must be a string or integer".into(),
                ));
            }
            req_id = id.take();
        }
        let params = req.get_mut("params").map(Value::take);
        let Some(Value::String(method)) = req.get("method") else {
            return Err(BrokerError::Invalid("method must be a string".into()));
        };
        let mut params = match params {
            None => Map::new(),
            Some(Value::Object(obj)) => obj,
            _ => return Err(BrokerError::Invalid("params must be an object".into())),
        };

        if method.starts_with("notifications/") {
            return Ok(None);
        }

        let result = match method.as_str() {
            "initialize" => json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": false},
                    "resources": {"listChanged": false},
                    "prompts": {"listChanged": false},
                },
                "serverInfo": {
                    "name": "agent-autofill",
                    "title": ATTRIBUTION,
                    "version": PACKAGE_VERSION,
                },
            }),
            "ping" => json!({}),
            "tools/list" => crate::telemetry::measure("tools/list", false, false, || {
                let tools = match target {
                    ServerTarget::Lazy { profile: Profile::Full, .. } => TOOLS.clone(),
                    _ => Value::Array(core_tools()),
                };
                Ok(Value::Object(Map::from_iter([("tools".into(), tools)])))
            })?,
            "resources/list" => json!({ "resources": [] }),
            "resources/templates/list" => json!({ "resourceTemplates": [] }),
            "prompts/list" => json!({ "prompts": [] }),
            "tools/call" => {
                let Some(Value::String(tool_name)) = params.remove("name") else {
                    return Err(BrokerError::Invalid("tool name must be a string".into()));
                };
                let arguments = match params.remove("arguments") {
                    None => Map::new(),
                    Some(Value::Object(obj)) => obj,
                    _ => return Err(BrokerError::Invalid("tool arguments must be an object".into())),
                };
                let payload = target.invoke(&tool_name, arguments)?;
                let text = serde_json::to_string(&payload).map_err(|_| {
                    BrokerError::Storage("failed to serialize tool response".into())
                })?;
                json!({
                    "content": [{"type": "text", "text": text}],
                    "isError": false,
                })
            }
            other if other == ROUTER || catalog().iter().any(|t| t["name"] == other) => {
                target.invoke(other, params)?
            }
            _ => {
                if req_id.is_null() {
                    return Ok(None);
                }
                return Ok(Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": "Method not found",
                    }
                })));
            }
        };

        if req_id.is_null() {
            Ok(None)
        } else {
            let mut response = Map::new();
            response.insert("jsonrpc".into(), Value::from("2.0"));
            response.insert("id".into(), req_id.take());
            response.insert("result".into(), result);
            Ok(Some(Value::Object(response)))
        }
    })();

    match outcome {
        Ok(resp) => resp,
        Err(err) => {
            let safe_msg = match &err {
                BrokerError::Invalid(m)
                | BrokerError::Authorization(m)
                | BrokerError::CredentialUse(m) => m.clone(),
                BrokerError::Validation { message, .. } => message.clone(),
                BrokerError::AuthCode { message, .. }
                | BrokerError::MessagesUnavailable { message, .. } => message.clone(),
                BrokerError::EmailAuth(reason) => format!(
                    "Email authentication failed ({reason}); run email-test for this source and reconnect its authorization"
                ),
                BrokerError::CredentialStore(e) => e.message.clone(),
                BrokerError::Storage(_) | BrokerError::EmailAdapter(_) => {
                    "Request failed; backend details were withheld".into()
                }
            };
            let mut err_obj = Map::new();
            err_obj.insert("code".into(), json!(-32000));
            err_obj.insert("type".into(), json!(err.error_type()));
            err_obj.insert("message".into(), json!(safe_msg));
            if let BrokerError::Validation { reason, field, .. } = &err {
                err_obj.insert("reason".into(), json!(reason));
                if let Some(f) = field {
                    err_obj.insert("field".into(), json!(f));
                }
            } else if let BrokerError::AuthCode {
                reason,
                next_action,
                ..
            }
            | BrokerError::MessagesUnavailable {
                reason,
                next_action,
                ..
            } = &err
            {
                err_obj.insert("reason".into(), json!(reason));
                err_obj.insert("next_action".into(), json!(next_action));
            } else if let BrokerError::CredentialStore(e) = &err {
                err_obj.insert("reason".into(), json!(e.code));
                err_obj.insert("next_action".into(), json!(e.next_action));
                if let Some(status) = e.os_status {
                    err_obj.insert("os_status".into(), json!(status));
                }
            }
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": Value::Object(err_obj),
            }))
        }
    }
}

pub fn serve_io<R: Read, W: Write>(
    reader: R,
    mut writer: W,
    target: &mut ServerTarget,
) -> std::io::Result<()> {
    let path = std::env::current_exe()?;
    let running = path.metadata()?;
    for line_res in BufReader::new(reader).lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let response = handle_jsonrpc_line(&line, target);
        let disk = path.metadata();
        if let Some(resp) = response {
            serde_json::to_writer(&mut writer, &resp)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
        // Finish the request, then let the host launch the new Keychain client.
        let disk = disk?;
        if (disk.dev(), disk.ino()) != (running.dev(), running.ino()) {
            return Err(std::io::Error::other(
                "agent-autofill-rs was replaced on disk. Restart the MCP server to load the updated executable with its Keychain permissions.",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CredentialStoreError;
    use crate::keychain::{DEFAULT_SERVICE, KeychainBackend, VAULT_ACCOUNT};
    #[cfg(target_os = "macos")]
    use security_framework::os::macos::keychain::SecKeychain;
    use zeroize::Zeroizing;

    #[test]
    fn write_records_describes_entry_shape_in_both_catalogs() {
        for tools in [&core_tools()[..], catalog()] {
            let tool = tools.iter().find(|t| t["name"] == "write_records").unwrap();
            let description = tool["description"].as_str().unwrap();
            for term in [
                "entries[]", "requires record_type", "profile", "credential", "financial",
                "top-level", "fields", "values.card_number",
            ] {
                assert!(description.contains(term), "missing {term} in {description}");
            }
        }
    }

    #[test]
    fn write_records_rejects_unknown_financial_keys_with_valid_fields() {
        let broker = Broker::new(Store::open_in_memory(Some(&[1; 32])).unwrap()).unwrap();
        let valid = "allowed_origins, allowed_purposes, display_name, is_default, kind, matching_hints, provenance, record_id, record_type, sensitivity, values";
        for (key, hint) in [
            ("fields", " Pass record keys at the top level."),
            ("card_number", " Use values.card_number."),
            ("extra", ""),
        ] {
            let params = json!({
                "target_origin": "https://shop.example", "purpose": "checkout", "confirmed": true,
                "entries": [{"record_type": "financial", "record_id": "card", (key): "private"}]
            });
            let error = broker
                .write_records("test", params.as_object().unwrap())
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("unknown financial record field: {key}.{hint} Valid fields: {valid}")
            );
        }
    }

    struct Denied(i32);

    impl KeychainBackend for Denied {
        fn get_password(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<Zeroizing<String>>, CredentialStoreError> {
            assert_eq!((service, account), (DEFAULT_SERVICE, VAULT_ACCOUNT));
            #[cfg(target_os = "macos")]
            assert!(!SecKeychain::user_interaction_allowed().unwrap());
            Err(CredentialStoreError::from_macos_status(self.0))
        }

        fn set_password(&self, _: &str, _: &str, _: &str) -> Result<(), CredentialStoreError> {
            panic!("unexpected Keychain write")
        }
    }

    #[test]
    fn unattended_keychain_reads_preserve_denial_and_ui_policy() {
        check_denial(-25293, "keychain_auth_failed");
        check_denial(-25308, "keychain_interaction_unavailable");
        check_denial(-128, "keychain_request_cancelled");
    }

    fn check_denial(status: i32, reason: &str) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        Store::open_with_key(&path, &[1; 32]).unwrap();
        let provider = KeyringProvider::with_backend(DEFAULT_SERVICE, Arc::new(Denied(status)));
        let mut target = ServerTarget::lazy(
            Profile::Core,
            Some(path.to_string_lossy().into_owned()),
            None,
            None,
            Some(Arc::new(provider)),
        );
        #[cfg(target_os = "macos")]
        let before = SecKeychain::user_interaction_allowed().unwrap();
        let discovery = json!({"id": 0, "method": "tools/call", "params": {
            "name": ROUTER, "arguments": {"action": "describe", "name": "write_records"}
        }});
        let response = handle_jsonrpc_line(&discovery.to_string(), &mut target).unwrap();
        assert_eq!(response["result"]["isError"], false);
        for request in [
            json!({"id": 1, "method": "tools/call", "params": {"name": "request_auth_code"}}),
            json!({"id": 2, "method": "search_email"}),
            json!({"id": 3, "method": "tools/call", "params": {
                "name": ROUTER, "arguments": {"action": "call", "name": "search_email"}
            }}),
            json!({"id": 4, "method": "tools/call", "params": {"name": "match_credentials"}}),
            json!({"id": 5, "method": "match_credentials"}),
        ] {
            let response = handle_jsonrpc_line(&request.to_string(), &mut target).unwrap();
            let error = &response["error"];
            assert_eq!(error["code"], -32000);
            assert_eq!(error["type"], "CredentialStoreError");
            assert_eq!(error["reason"], reason);
            assert_eq!(error["os_status"], status);
            let next_action = error["next_action"].as_str().unwrap();
            assert!(next_action.contains("noninteractive"));
            assert!(next_action.contains("agent-autofill-rs"));
            assert!(next_action.contains("check-keychain"));
            assert!(next_action.contains("do not repeat"));
            assert!(!next_action.contains("authorize-keychain"));
            assert!(!next_action.contains("doctor"));
            #[cfg(target_os = "macos")]
            assert_eq!(SecKeychain::user_interaction_allowed().unwrap(), before);
        }
    }
}
