# Agent Autofill — Operator & Integration Reference

<p align="center">
  <a href="index.md">Docs hub</a> ·
  <a href="getting-started.md">Getting started</a> ·
  <a href="access-modes.md">Access modes</a> ·
  <a href="cli.md">CLI cookbook</a> ·
  <a href="chrome-seed-onboarding.md">Chrome onboarding</a> ·
  <a href="contextual-memory.md">Contextual memory</a> ·
  <a href="troubleshooting.md">Troubleshooting</a>
</p>

<p align="center">
  <img src="assets/security-model.svg" alt="Agent Autofill local security model" width="100%">
</p>

> **Platform:** macOS first (Linux/Windows coming soon). The dashboard (`inbox-web`, loopback-only) is read-only; agents request scoped data via CLI/MCP. Run `agent-autofill <subcommand> --help` for exact flags and options.

## Storage & Keychain Vault (`vault:v1`)

- Profile fields, connector metadata, imported credentials, grants, contextual records, and audit logs live in an encrypted local SQLite store (`~/.agent-autofill.sqlite3`).
- The database encryption key and connector secrets live in one versioned `vault:v1` macOS Keychain item via `keyring` (cached in-process after first unlock; never stored in SQLite, logs, files, or environment variables).
- Legacy per-database/per-connector Keychain items migrate automatically once `vault:v1` is durably written; retry manually with `agent-autofill keychain migrate`.
- `Chrome Safe Storage` remains a separate Chrome-managed Keychain item used only during explicit password sync.
- If macOS reports `OS credential store unavailable`, unlock the login Keychain and rerun `agent-autofill doctor` from a normal host process—never work around Keychain via plaintext files or env vars.

## Service Pairing, Grants & Deletion

- **Installed local services (`agent-autofill serve --service <name>`):** Automatically pair via Keychain and receive trusted read access to stored data without per-read grants. Writes still require user confirmation (`confirmed: true`); revoking the service identity stops access immediately.
- **Legacy/remote clients:** Use explicit narrow grants (`agent-create`, `grant`, `grant-email`, `grant-site`). Never re-run `agent-create` on an existing identity expecting rotation; setup preserves existing tokens.
- **Optional first-run wizard grants:** Offered at the end of `setup` for `profile.read`, `email.search`, and `email.otp` with fixed 600-second expiry (never wildcard, write, credential, financial, Messages, or `email.read`). Declining or invalid selections leave existing grants unchanged without rolling back imports.
- **Record deletion (`record-delete`):** Removes the encrypted record, invalidates compatibility fill handles, and revokes exact-record grants. Wildcard category grants remain capabilities but cannot read deleted records.
- **Compatibility MCP operations:** Prefer unified `request_credential` (explicit `delivery="direct"` or `"extension"`, no fallback between modes); legacy `request_credential_fields` and `request_credential_use` remain supported.
- **Agent-led Chrome intake:** Follow [Chrome seed onboarding](chrome-seed-onboarding.md) and the [Chrome intake reference](../.agents/skills/agent-autofill/references/chrome-intake.md). Do **not** substitute `setup` or `chrome import`, which are eager writers without review-before-save; approval is enforced by the consuming agent, and individual commits stop on failure without atomic rollback.

## Chrome Password Manager Sync

- Reads Chrome `Login Data` via `Chrome Safe Storage` for **v10/v11** encryption only; **v20 / App-Bound Encryption** and **passkeys** are unsupported and fail closed without writing credentials.
- Close Chrome before preview/sync (`agent-autofill chrome password-manager`). Additions/updates require explicit confirmation; stale credentials are retained unless explicit stale removal is also passed.

## Email Connectors (IMAP, Gmail OAuth & Thunderbird)

- **Generic IMAP (`email-add` / `email-test`):** Verifies login and read-only mailbox selection before storing the secret in Keychain. Each process opens a fresh TLS connection, selects read-only, and logs out; sockets are never serialized. Remove connectors (and Keychain secrets + scoped grants) via `source-remove`.
- **Gmail Desktop OAuth (`email-add-gmail`):** Agent Autofill does not bundle a shared OAuth client. For your first Gmail account, enable Gmail API in your own Google Cloud project, configure an External consent screen with your accounts as test users, add `https://www.googleapis.com/auth/gmail.readonly` under Data Access, create a **Desktop app** OAuth client JSON, and pass `--client-secrets <path>`. Additional Gmail accounts can omit `--client-secrets` to automatically reuse the saved Gmail OAuth client from Keychain (or pass `--client-from <source_id>` when multiple OAuth clients are saved).
  - Sign-in uses a temporary `127.0.0.1` loopback listener with PKCE/state validation and stores only client ID, optional secret, and refresh token in Keychain (access tokens stay in memory).
  - Google classifies `gmail.readonly` as restricted: **Testing-mode refresh tokens expire after 7 days**, while **Production** keeps refresh tokens valid long-term (up to the 100-user unverified cap) and still shows `"Google hasn't verified this app"` until Google restricted-scope + CASA verification is completed—click **Advanced → Continue** to approve your own personal OAuth project. Reconnect via `email-reconnect-gmail <source_id>` (revoking older full-mail grants in Google Account connections first if downgrading scope). See the [privacy policy](https://clifan.com/agent-autofill/privacy.html).
- **Thunderbird OAuth (`email-test-thunderbird` / `email-import-thunderbird`):** Discovers the active macOS profile (excluding Local Folders), decrypts refresh tokens in memory via Thunderbird NSS, verifies read-only `INBOX` access, and imports verified accounts as `thunderbird-<account-id>`. Rotated Google/Microsoft refresh tokens persist back to Keychain; subsequent broker reads no longer touch the Thunderbird profile.

## OTP, Verification Links & Mac Messages Boundaries

- **Email OTP (`request_auth_code` / `request_auth_code_for_recipient`):** Default `origin_policy="target-origin"` matches parsed `From` domains by exact target host or documented service aliases (OpenAI supports `tm.openai.com` and `tm1.openai.com` per [OpenAI login verification help](https://help.openai.com/en/articles/9889414-why-am-i-being-asked-to-verify-my-login))—never body links, display names, or guessed parent domains. This prevents cross-service mix-ups but does not cryptographically authenticate `From` headers. Never fall back silently to `mailbox-read`.
- **Bounded lookback & single consumption:** IMAP inspects up to 100 messages within a 15–60 minute lookback for stale-code diagnosis, returns only codes inside `max_age_seconds`, rejects ambiguous/consumed newest candidates instead of falling back to older codes, and marks returned `(account, message)` pairs consumed.
- **Recipient verification links (`match_email_sources` → `request_verification_link_for_recipient`):** Requires `email.verification_link` authorization and returns one transient origin-bound link omitted from diagnostics, audits, and storage.
- **Mac Messages (`messages-test` / `request_messages_auth_code`):** Reads `Messages.app` read-only via `faster-mac-use` (`fmu-ax`) Accessibility snapshots by default (**no Full Disk Access**, zero focus theft; requires iPhone Text Message Forwarding and `Messages.app` running). Explicit SQLite `chat.db` mode reads in place without copying; tapbacks are ignored.

## Test Coverage Boundary

- Automated first-run and connector integration suites run strictly against synthetic Chrome fixtures and fake IMAP/provider adapters; they do not establish live Keychain, live IMAP, or live Gmail acceptance.
- Opt-in live smoke tests must use only an operator-owned mailbox/OAuth client, remove the test source afterward with `source-remove`, and never copy real addresses, messages, credentials, tokens, or OTPs into repository files or diagnostics.
