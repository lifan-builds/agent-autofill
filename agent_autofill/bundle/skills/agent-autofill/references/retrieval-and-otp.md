# Retrieval, Matching & 2FA OTP

## Credentials (`match_credentials` → `request_credential`)

- Pass `target_origin`. `match_credentials` also accepts `origin`. Ranking: `exact-host`, then `registrable-domain` SSO hosts (`auth.*`, `login.*`, `id.*`, `sso.*`).
- Always pass explicit `delivery`:
  - `"fmu"` with a handle-aware client. Pass the exact web origin and purpose. The client redeems the handle once within 60 seconds on the same origin.
  - `"extension"` (omit `field_ids`) when requested or scoped to `credential.use` so the paired extension fills directly without exposing plaintext.
  - `"direct"` with `target_origin`, `purpose`, and `field_ids` (e.g. `["username", "password"]`) otherwise; ask only if ambiguous or missing.

## Financial Records (`match_financial_records` → `request_financial_fields`)

- Match by `card_suffix` (4- or 5-digit—never truncate 5 digits to 4), `query`/`hint` (e.g. `"C1vx"`), `is_default=True`, and expiry.
- Prefer on-page stored cards matched by last4 + expiry without reading vault fields; otherwise request only needed checkout `field_ids`.

## 2FA OTPs & Email Search

- Use `request_otp` first. It checks a matching authenticator, then alternates Messages and email within one wait window. Pass the exact recipient when several inboxes are connected. Select specific sources with `channels`. Set `wait_seconds=0` for an immediate check. The default is 15 seconds and the maximum is 30.
- If `has_totp` is true, `request_totp_code` selects a specific credential by ID. Enroll locally with `agent-autofill credentials add-totp --credential-id ID`. Keep the setup key out of chat.
- After the user confirms a sender, save it locally with `agent-autofill otp-alias add --origin https://site.test --sender-domain notices.test` or use `--brand` for SMS. View confirmed aliases with `agent-autofill otp-alias list`.

- **Email OTP:** Call `request_auth_code_for_recipient` (or `request_auth_code`) with exact `target_origin`, `purpose`, mailbox, and freshness window.
- **Mac Messages OTP:** Call `request_messages_auth_code` with exact `target_origin`, `purpose`, and `max_age_seconds` (default `origin_policy="target-origin"` via zero-FDA `faster-mac-use` AX snapshots).
  - Use `origin_policy="messages-read"`, `sender`, or `conversation_scope` only for generic short-code texts—never silently widen `otp_service_mismatch`.
  - On `messages_app_not_running` or `messages_accessibility_denied`, keep `Messages.app` open and run `agent-autofill messages-test`.
- **`search_email`:** `IMAPEmailAdapter` runs literal `UID SEARCH TEXT "<query>"` (no Gmail boolean syntax); pass short single terms (`"failed"`, `"github.com"`).
