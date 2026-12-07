# Agent Autofill record & tool behavioral contracts

Live MCP schemas define tool names and parameter shapes; this covers behavioral rules schemas do not encode.

## Transport, Grants & Limits

- `agent_id` defaults to `local-agent`; `agent_token` is transport-only (omitted from tool payloads). Every tool except `list_profile_fields` requires auth.
- Keychain-paired local services (`--service`) get trusted reads and user-confirmed writes (`confirmed: true`). Legacy/remote callers need exact scoped grants (`profile.read|write`, `credential.read|write|use`, `financial.read|write`).
- Array inputs (`field_ids`, `entries`) cap at 1–100 unique items; duplicates or any validation/grant error fail the entire batch atomically.

## Credential Delivery & Password Generation

- **`request_credential(delivery, credential_id, ...)`:**
  - `delivery="direct"` returns only requested `field_ids` (`name`, `origin`, `username`, `password`, `note`) + `provenance`.
  - `delivery="extension"` omits `field_ids` and returns a short-lived origin-bound fill handle (`expires_in` 1–300 s; legacy equivalents: `request_credential_fields`, `request_credential_use`).
- **`generate_and_store_password(origin, username, confirmed=True, ...)`:** Seals a strong Chrome-compatible password without exposing plaintext, records `chrome_sync_status` (`pending` when `dual_save_chrome=True`, else `skipped`), and by default (`issue_fill_handle=True`, `dual_save_chrome=True`) returns a one-time extension handle (`fill_mode`: `signup` | `password_change` | `login` | `chrome_save`) plus `chrome_dual_save` verify/export commands. Pass `overwrite=True` only when replacing an existing credential.
- **Chrome Password Manager dual-save & verification (mandatory on new/changed logins):**
  1. **Agent Autofill:** Save via `generate_and_store_password` or `write_records(..., confirmed=True)` (`record_type: "credential"`, canonical `record_id`, `name`, `origin`, `username`, `password`, `allowed_origins: [origin]`, `sensitivity: "credential"`), verified via `match_credentials`.
  2. **Chrome Password Manager:** Paired extension triggers `navigator.credentials.store(...)` on `signup` / `password_change` / `chrome_save` handles (`chrome_save` works on any matching-origin page without a password form); otherwise accept Chrome's native Save Password prompt via `cua.getApp("Google Chrome")`.
  3. **Verify sync:** Run `agent-autofill chrome passwords-status`. If still `"pending"` (e.g., isolated/headless signup or extension absent), run `agent-autofill chrome passwords-export --credential-id <id> --confirm-export` to generate a `0600` Chrome CSV, hand off `chrome://password-manager/settings` → **Import passwords**, delete the temporary CSV afterward, and re-verify `passwords-status` shows `synced`. Never write directly to Chrome's live `Login Data` SQLite DB.

## `write_records` vs. `update_record_scope`

- **Namespaces & ID aliases:** `record_type` is `profile` (`record_id`/`field_id`), `credential` (`record_id`/`credential_id`), or `financial` (`record_id`; `kind` in `payment_card`, `bank_account`, `financial_account`, `custom_financial`). If both `record_id` and alias are sent, they must match.
- **Full replacement (`write_records`, `confirmed: true`):** Atomically replaces the entire record (`updated_at` broker-assigned). Omitted optional credential fields (`username`, `note`) reset to `""`; omitted financial keys are dropped. Never copy values from a scoped read back into `write_records` just to preserve them — hold incomplete updates for user verification.
- **Metadata/scope patch (`update_record_scope`, `confirmed: true` or `"mode": "update_scope"` in `write_records`):** Patches `allowed_origins`, `allowed_purposes` (`["*"]` → `[]` unrestricted), `is_default` (max 1 default per financial `kind`), `matching_hints`, `display_name`, `name`, `note`, `group_label`, `is_primary` while rejecting secret keys and leaving encrypted values untouched.
- **Allowed `matching_hints` keys:** `account_last4`, `aliases`, `country`, `currency`, `expiration_month`, `expiration_year`, `hint`, `institution`, `last4` (4 digits), `network`, `nickname`.

## Classification & Forbidden Transient Material

- **Proposal status:** `add` (ID absent), `update` (ID exists + verified diff), `no-op` (ONLY when authorized read proves equality; otherwise `held`). Mask credential/financial previews as `[masked; set]` / `[masked; change]`.
- **Proposal table (non-login writes):** Present a numbered 10-column table (`# | action | record type/id | display/name | category/kind + fields | value preview | source context | sensitivity | allowed origins/purposes | confidence + ambiguity`) masking credential/financial values, require explicit row-number or named-batch approval (re-confirm if anything changes), and report record IDs/statuses only.
- **Forbidden as profile records:** `access_token`, `auth_code`, `captcha`, `cookie`, `csrf`, `credential_handle`, `handle`, `login_code`, `one_time`, `otp`, `refresh_token`, `session`, `token`, `verification_code`, inferred page defaults, and passwords/payment values (`credential`/`financial` only).
