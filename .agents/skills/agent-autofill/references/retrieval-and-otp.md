# Retrieval, Matching & 2FA OTP Reference

Load this reference when retrieving credentials or financial records with nuanced matching rules, reading Email/Messages 2FA OTPs, or searching IMAP email.

## Credentials (`match_credentials` → `request_credential`)

- Always pass `target_origin` (never `origin`). Matching ranks `exact-host` first, then `registrable-domain` SSO hosts (`auth.*`, `login.*`, `id.*`, `sso.*`).
- Always pass explicit `delivery`:
  - `delivery="extension"` (omit `field_ids`) when requested or scoped to `credential.use` so the paired extension fills directly without exposing plaintext to agent context.
  - `delivery="direct"` with `target_origin`, `purpose`, and `field_ids` (e.g. `["username", "password"]`) otherwise; ask only if accounts remain ambiguous or missing.

## Financial Records (`match_financial_records` → `request_financial_fields`)

- Match by `card_suffix` (4- or 5-digit — never truncate 5 digits to 4), `query`/`hint` (e.g. `"C1vx"`), `is_default=True`, and expiry.
- If the website already stores the card, select it on-page by last4 + expiry without reading vault fields; otherwise request only the checkout `field_ids` needed.

## 2FA OTPs & Email Search

- **Email OTP:** Call `request_auth_code_for_recipient` (or `request_auth_code`) with exact `target_origin`, `purpose`, mailbox, and freshness window.
- **Mac SMS/RCS/iMessage OTP:** Call `request_messages_auth_code` with exact `target_origin`, `purpose`, and `max_age_seconds` (defaults to `origin_policy="target-origin"` via zero-FDA `faster-mac-use` read-only `Messages.app` AX snapshots).
  - Use `origin_policy="messages-read"`, `sender`, or `conversation_scope` only when needed for generic short-code texts — never silently widen `otp_service_mismatch`.
  - On `messages_app_not_running` or `messages_accessibility_denied`, ask the user to keep `Messages.app` open and run `agent-autofill messages-test`.
- **`search_email`:** `IMAPEmailAdapter` executes literal `UID SEARCH TEXT "<query>"` (no Gmail boolean syntax); use short single terms (`"failed"`, `"github.com"`).
