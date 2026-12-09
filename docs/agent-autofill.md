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

> **Platform:** macOS first (Linux/Windows experimental). `inbox-web` is loopback-only and read-only; run `agent-autofill <subcommand> --help` for flags.

## Storage & Keychain (`vault:v1`)

- Encrypted local SQLite vault (`~/.agent-autofill.sqlite3`) stores profiles, connector metadata, credentials, grants, contextual records, and audits.
- One versioned `vault:v1` Keychain item (`keyring`, cached in-process) holds the DB key and connector secrets—never SQLite, files, logs, or env vars. Legacy items auto-migrate after durable write (`agent-autofill keychain migrate` retries manually).
- `Chrome Safe Storage` stays separate and is read only during explicit password sync.
- On `OS credential store unavailable`, unlock login Keychain and rerun `agent-autofill doctor` from a normal host process—never bypass with plaintext/env vars.

## Service Pairing, Grants & Chrome Intake

- **Local services (`serve --service <name>`):** Auto-pair via Keychain for trusted reads; writes still require `confirmed: true`, and revocation takes effect immediately.
- **Legacy/remote clients:** Require explicit narrow grants (`agent-create`, `grant`, `grant-email`, `grant-site`). `agent-create` preserves existing tokens; do not rerun expecting rotation.
- **Setup wizard grants:** Optional 600 s grants for `profile.read`, `email.search`, `email.otp` only (never wildcard, write, credential, financial, Messages, or `email.read`); declines do not roll back imports.
- **Deletion (`record-delete`):** Removes record, invalidates fill handles, and revokes exact-record grants (wildcard grants remain capabilities).
- **Compatibility MCP:** Prefer `request_credential(delivery="direct"|"extension")` (no cross-mode fallback); legacy `request_credential_fields` / `request_credential_use` remain supported.
- **Chrome intake:** Use [Chrome onboarding](chrome-seed-onboarding.md) + [chrome-intake.md](../.agents/skills/agent-autofill/references/chrome-intake.md), never eager writers (`setup` / `chrome import`); commits stop on first failure without atomic rollback.
- **Chrome Password Manager:** Supports **v10/v11** `Login Data` via `Chrome Safe Storage` only; **v20 / App-Bound Encryption** and **passkeys** fail closed. Close Chrome before preview/sync; stale entries stay unless explicitly removed.

## Email Connectors

- **IMAP (`email-add` / `email-test`):** Verifies read-only mailbox selection before saving to Keychain; fresh TLS session per call (sockets never serialized). `source-remove` deletes connector, Keychain secret, and scoped grants.
- **Gmail Desktop OAuth (`email-add-gmail`):** BYO Google Cloud Desktop OAuth client (`--client-secrets <path>` for first account; later accounts reuse saved client or `--client-from <source_id>`). Uses loopback `127.0.0.1` + PKCE/state; stores refresh token in Keychain (access tokens stay in memory).
  - `gmail.readonly` is restricted: **Testing** refresh tokens expire in **7 days**; **Production** keeps tokens long-term (up to 100-user unverified cap) with an `"Google hasn't verified this app"` interstitial (**Advanced → Continue**). Reconnect via `email-reconnect-gmail <source_id>`. See [privacy policy](https://clifan.com/agent-autofill/privacy.html).
- **Thunderbird (`email-test-thunderbird` / `email-import-thunderbird`):** Reads active macOS profile via NSS in memory, verifies read-only `INBOX`, imports as `thunderbird-<account-id>`, and persists rotated Google/Microsoft refresh tokens in Keychain (subsequent reads do not touch Thunderbird).

## OTP, Verification Links & Mac Messages

- **Email OTP:** Default `origin_policy="target-origin"` matches parsed `From` domain by exact host or documented aliases (OpenAI: `tm.openai.com`, `tm1.openai.com` per [OpenAI help](https://help.openai.com/en/articles/9889414-why-am-i-being-asked-to-verify-my-login))—never body links, display names, or guessed parents. Does not cryptographically authenticate `From`; never silently fall back to `mailbox-read`.
- **Lookback & consumption:** IMAP scans up to 100 messages (15–60 min lookback for stale diagnosis), returns only codes within `max_age_seconds`, rejects ambiguous/consumed newest candidates (no fallback to older codes), and marks `(account, message)` consumed.
- **Verification links:** `match_email_sources` → `request_verification_link_for_recipient` requires `email.verification_link`; link is transient and omitted from audits/storage.
- **Mac Messages:** Default `fmu-ax` Accessibility snapshots require **no Full Disk Access** and steal zero focus (`Messages.app` running + Text Message Forwarding). Explicit `chat.db` mode reads in place without copying; tapbacks ignored.

## Test Coverage Boundary

- Automated suites use synthetic fixtures/fakes only (not live Keychain/IMAP/Gmail acceptance). Opt-in live smoke tests must use an operator-owned mailbox, clean up via `source-remove`, and never copy real secrets/OTPs/addresses into repo files.
