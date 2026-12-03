# Agent Autofill record & tool behavioral contracts

Live MCP schemas advertise exact tool names and parameter shapes. Read this before
calling `write_records`, `update_record_scope`, `request_credential`, or
`generate_and_store_password` for behavioral rules that schemas alone do not encode.

## Transport, grants & collection limits

- `agent_id` defaults to `local-agent`; `agent_token` is consumed by transport and
  omitted from tool payloads. Every tool except `list_profile_fields` requires
  authentication.
- Keychain-paired local services (`--service`) receive trusted reads and explicitly
  confirmed writes (`confirmed: true`) without per-record grant ceremonies. Legacy
  and remote callers require exact matching grants (`profile.read|write`,
  `credential.read|write|use`, `financial.read|write`) scoped to resource,
  `target_origin`, and `purpose`.
- Array inputs (`field_ids`, `entries`) are capped at 1–100 unique items; duplicates
  or any validation/grant error rejects the entire batch atomically.

## Credential delivery & password generation

- **`request_credential(delivery, credential_id, ...)`**:
  - `delivery="direct"` returns only the requested `field_ids` (fixed set: `name`,
    `origin`, `username`, `password`, `note`) plus `provenance`.
  - `delivery="extension"` omits `field_ids` and issues a short-lived origin-bound
    fill handle (`expires_in` 1–300 s) so the paired browser extension fills without
    exposing plaintext passwords to agent context. (`request_credential_fields` and
    `request_credential_use` remain legacy equivalents.)
- **`generate_and_store_password(origin, username, confirmed=True, ...)`**:
  Generates a Chrome-compatible strong password locally, seals it into the encrypted
  vault without returning or logging plaintext, and by default (`issue_fill_handle=True`,
  `dual_save_chrome=True`) issues a one-time extension fill handle (`fill_mode`:
  `signup` | `password_change` | `login`) carrying Chrome Password Manager dual-save
  metadata. Set `overwrite=True` only when replacing an existing credential.

## `write_records` vs. `update_record_scope`

- **Namespaces & ID aliases:** `record_type` must be `profile` (id `record_id` or
  `field_id`), `credential` (`record_id` or `credential_id`), or `financial`
  (`record_id`; `kind` in `payment_card`, `bank_account`, `financial_account`,
  `custom_financial`). If both `record_id` and an alias are sent, they must match.
- **Full replacement (`write_records`, `confirmed: true`):** Replaces the entire
  record atomically (`updated_at` is broker-assigned). Omitted optional credential
  fields (`username`, `note`) reset to empty string; omitted financial `values` keys
  disappear. Never copy values returned by a scoped read back into `write_records`
  just to preserve them—hold incomplete updates for user verification.
- **Metadata/scope-only patch (`update_record_scope`, `confirmed: true`):** Updates
  `allowed_origins`, `allowed_purposes` (`["*"]` normalizes to `[]` = unrestricted),
  `is_default` (at most one default per financial `kind`), `matching_hints`,
  `display_name`, `name`, `note`, `group_label`, or `is_primary` while rejecting raw
  secret keys and keeping encrypted values untouched. (Also accepts
  `"mode": "update_scope"` inside `write_records`.)
- **Allowed `matching_hints` keys:** `account_last4`, `aliases`,
  `billing_postal_code`, `cardholder_name`, `country`, `currency`,
  `expiration_month`, `expiration_year`, `hint`, `institution`, `last4` (4 digits),
  `network`, `nickname`.

## Form matching, JIT promotion & classification rules

- `match_form_fields` takes value-free browser metadata only (`uid`, `field_id`,
  `name`, `autocomplete`, `type`, `role`, `task_specific`, `consent`,
  `page_default`). `page_default` produces `value_state: "page_default"` (never
  saved user data); `ambiguous` returns `decision: agent_judgment`.
- `record_form_mapping_feedback` stores value-free labels, IDs, `group_id`, origin,
  purpose, and outcome to boost future ranking.
- **JIT missing-field save:** Omit `allowed_origins` and `allowed_purposes` on the
  saved profile entry (stored as unrestricted `[]`; display `any future authorized
  origin/purpose`). One **save to Agent Autofill** response approves both the
  visible entry and its narrow `profile.write` grant—do not add a second prompt.
- **Row classification:** `add` (ID absent), `update` (ID exists + verified diff),
  `no-op` (only when an authorized read confirms equality; never guess from metadata
  alone—mark `held` instead). Mask credential/financial previews as `[masked; set]`
  or `[masked; change]`.

## Forbidden transient & misfiled material

Never propose or save as profile records: `access_token`, `auth_code`, `captcha`,
`cookie`, `csrf`, `credential_handle`, `handle`, `login_code`, `one_time`, `otp`,
`refresh_token`, `session`, `token`, `verification_code`, inferred page defaults, or
passwords/payment values (store those only in `credential`/`financial` records).
