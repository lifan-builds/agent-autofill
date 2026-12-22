# Record & Tool Behavioral Contracts

Live MCP schemas define tool names and parameter shapes; this file covers non-schema behavioral rules.

## Auth & Batch Limits

- `agent_id` defaults to `local-agent`; `agent_token` is transport-only (omitted from payloads). Every tool except `list_profile_fields` requires auth.
- Paired `--service` callers get trusted reads + `confirmed: true` writes; remote callers need exact grants (`profile|credential|financial` `.read|.write|.use`).
- Array inputs (`field_ids`, `entries`) allow 1–100 unique items; duplicates or any validation/grant error fail the batch atomically.

## Credentials & Chrome Dual-Save

- **`request_credential(delivery, ...)`:** `delivery="fmu"` issues a one-use 60-second handle for a compatible browser client. `delivery="direct"` returns requested `field_ids` + `provenance`; `delivery="extension"` omits `field_ids` and returns a 1–300 s origin-bound fill handle (legacy equivalents: `request_credential_fields`, `request_credential_use`).
- **`generate_and_store_password(..., confirmed=True)`:** Seals a Chrome-compatible password without plaintext exposure, sets `chrome_sync_status` (`pending` if `dual_save_chrome=True`, else `skipped`), and defaults to returning a one-time handle (`fill_mode`: `signup|password_change|login|chrome_save`) plus dual-save commands. Pass `overwrite=True` only when replacing an existing record.
- **Chrome Password Manager dual-save (mandatory on new/changed logins):**
  1. **Vault:** Save via `generate_and_store_password` or `write_records(..., confirmed=True)` (`allowed_origins: [origin]`, `sensitivity: "credential"`); verify via `match_credentials`.
  2. **Chrome:** Paired extension runs `navigator.credentials.store(...)` on `signup`/`password_change`/`chrome_save` handles (`chrome_save` needs no password form); otherwise accept Chrome's Save Password prompt via `cua.getApp("Google Chrome")`.
  3. **Verify:** Run `agent-autofill chrome passwords-status`. If still `pending`, run `agent-autofill chrome passwords-export --credential-id <id> --confirm-export` (`0600` CSV), import at `chrome://password-manager/settings`, delete the CSV, and re-verify `synced`. Never write directly to Chrome's `Login Data` SQLite DB.

## `write_records` vs. `update_record_scope`

- **ID aliases:** If both `record_id` and `field_id`/`credential_id` are sent, they must match.
- **Full replacement (`write_records`, `confirmed: true`):** Atomically replaces the record (`updated_at` broker-assigned). The authenticator stays enrolled when the origin and username match. Other omitted optional credential fields reset to `""`; omitted financial keys are dropped. Never copy scoped reads back into `write_records` just to preserve fields—hold incomplete updates for user verification.
- **Scope/metadata patch (`update_record_scope`, `confirmed: true` or `"mode": "update_scope"`):** Patches scope/metadata (`allowed_purposes: ["*"]` → `[]` unrestricted; max 1 `is_default` per financial `kind`) while rejecting secret keys and leaving encrypted values untouched.
- **Allowed `matching_hints` keys:** `account_last4`, `aliases`, `country`, `currency`, `expiration_month`, `expiration_year`, `hint`, `institution`, `last4` (4 digits), `network`, `nickname`.

## Proposals & Forbidden Material

- **Status:** `add` (ID absent), `update` (verified diff), `no-op` (ONLY when authorized read proves equality; else `held`). Mask credential/financial previews as `[masked; set]` / `[masked; change]`.
- **10-column table (non-login writes):** `# | action | record type/id | display/name | category/kind + fields | value preview | source context | sensitivity | allowed origins/purposes | confidence + ambiguity`. Require explicit row/batch approval (re-confirm on any change) and report IDs/statuses only.
- **Forbidden as profile records:** `access_token`, `auth_code`, `captcha`, `cookie`, `csrf`, `credential_handle`, `handle`, `login_code`, `one_time`, `otp`, `refresh_token`, `session`, `token`, `verification_code`, inferred page defaults, and passwords/payment values.
