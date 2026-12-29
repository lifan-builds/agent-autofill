# Changelog

## 0.3.10

- Prepared Chrome Web Store submission readiness: verified reproducible MV3 archive (`scripts/package_cws.py`), 128x128 icon + crisp 1280x800 extension UI store screenshot (`docs/cws-assets/store-screenshot-01.png`), public privacy policy (`docs/chrome-web-store-privacy.md`), and CWS listing metadata/permission justifications (`docs/chrome-web-store-listing.md`).
- Added the concise 3-step Mac first-time guided onboarding checklist to `agent-autofill init` (with `--json` support and actionable Keychain failure guidance) and `agent-autofill doctor`:
  1. Local Keychain Vault verification/creation with single actionable unlock/fix guidance.
  2. Chrome Extension Pairing status (`paired` vs `not-paired`), 1-step load/pair guidance, and handshake verification in `agent-autofill pair-browser`.
  3. 2FA Sources readiness reporting for zero-FDA Messages.app Accessibility and Gmail connection status with exact macOS System Settings / CLI next steps.

## 0.3.9

- Fixed PyPI README documentation and image links so first-time users reach the hosted guides from the package page.

## 0.3.8

- Repositioned as "Chrome Autofill for AI agents": new PyPI and README hero with a 10s split-screen demo GIF, a 30s demo video, a standalone `pipx run agent-autofill init` / `uvx agent-autofill demo` quickstart, and a Playwright MCP / OpenCLI setup guide.
- Added a one-time, interactive-only GitHub Star hint on stderr after the first verified zero-plaintext login or OTP; it never touches stdout or MCP JSON-RPC and never repeats.

## 0.3.7

- Fixed macOS Keychain `OSStatus -25293` authentication failures and repeated
  re-approval prompts after `agent-autofill-rs` binary upgrades (local rebuilds,
  Homebrew, PyPI, GitHub Releases) and Python interpreter upgrades by routing
  macOS Keychain access in both Rust (`rust/src/keychain.rs`) and Python
  (`agent_autofill/storage.py`) through Apple-signed `/usr/bin/security`
  (`apple-tool:` Keychain partition), with secrets streamed over stdout/stdin
  (`security -i`) and never passed on `argv`.
- Added in-process `Security.framework` non-interactive preflight
  (`SecKeychainCopyDefault`, `SecKeychainGetStatus`, metadata-only item lookup,
  and ACL/Partitions inspection) so locked or unauthorized non-interactive calls
  fail fast (`-25308` / `-25293`) with zero macOS popups, guarded Rust
  `doctor`/`status` with `disable_user_interaction()`, and made Python
  `macos_keychain_non_interactive()` reentrant (`RLock`).
- Added crash-safe generational `chunked-v1` base64url Keychain storage with
  SHA-256 verification and post-commit stale-chunk cleanup for vaults larger
  than `security -i`'s 4,095-byte stdin line buffer, seamless in-place migration
  for legacy `cdhash`-partitioned items, and in-memory database key caching in
  `KeyringProvider`.

## 0.3.6

- Added local-first `report_issue` MCP tool (exposed in both Core and Full tool
  catalogs with standard MCP annotations) and `report-issue --json` CLI in both
  Rust (`agent-autofill-rs`) and Python (`agent-autofill`), with zero cloud
  telemetry, two-step user confirmation (`draft_ready` + prefilled GitHub Issue
  URL capped at 6000 chars with `markdownFallback`, optional `gh issue create`
  on `confirmedByUser=true`), and a fail-fast Single Boundary Sanitizer
  rejecting secrets, PII, raw home paths, vault values, OTPs, and Keychain
  labels/passwords.
- Added value-free form structure fingerprint caching in `match_form_fields`,
  persona-isolated household form matching, and linked sign-in ranking.
- Preserved native macOS vault consent across signed broker upgrades, imported
  selected vault exports with Chrome save-back confirmation, added local MCP
  request telemetry, and fixed Windows `WinError 10053` RST on early inbox HTTP
  error responses.
- Updated `agent-autofill` skill documentation with `report_issue` two-step
  confirmation and zero-secret guardrails.

## 0.3.5

- The setup guide, Agent Inbox and interactive demo bring the next action
  into view on smaller screens. Profile review shows each proposed change
  alongside its previous meaning before you save.
- The Chrome popup groups the active site and bridge status above the request
  picker. Use the arrow keys to highlight a request, press Enter to select it,
  then choose **Fill selected login**. Long account names wrap in the picker.
- This release also includes the shared local broker, single-use FMU handoffs,
  adaptive verification code polling and support for time-based one-time passwords.

## 0.3.4

### First run and permissions

- `agent-autofill start` and `onboard` let you choose a memory-only demo or
  a local vault before opening Keychain or SQLite. Use `--mode demo` or
  `--mode vault` to choose directly. The loopback `start --web` guide at
  `/setup` checks readiness without prompting and waits for a click to act.
- Python and Rust share ten permission states. Run `doctor --strict --task login`
  for a nonzero exit if setup needs attention. Other tasks are `profile`,
  `email` and `messages`. Unavailable inventories show unknown counts.
- Unattended macOS MCP requests fail promptly when Keychain requires interaction.
  The setup guide distinguishes a different host from blocked OS authorization
  and disables repeated requests when blocked. The native `check-keychain`
  command tests access without prompting. For first-time consent,
  `authorize-keychain` requests one read and verifies access in a fresh process.
- Messages uses Messages.app and faster-mac-use Accessibility by default.
  Both brokers check the helper's status without opening a conversation and
  ignore trust flags in window titles. Direct `chat.db` access and Full Disk
  Access remain optional under Advanced.

### MCP and updates

- Python and Rust now advertise ten Core tools plus `autofill_tools`. Use
  `list` and `describe` before opening the vault. Routed calls use the same
  identity, grant and confirmation checks as direct calls. Clients with
  per-tool approval rules can use `--profile full` for all 29 direct tools.
- The CLI installers share user-level MCP registration for Claude Code, Codex,
  Cursor and Antigravity. Release checks and upgrades now run on request with
  `agent-autofill update --check` and `agent-autofill update`. Upgrades refresh
  installed plugins and skills unless you pass `--no-setup`.
- The macOS Rust build script uses a stable identifier for ad hoc signing.
  When the executable is replaced, the running server finishes its response
  and exits with restart instructions. The MCP host can then launch the new
  build with its own Keychain permissions.

### Chrome and profile review

- Setup lets you select Chrome autofill and login rows before import.
  Chrome Safe Storage on macOS allows 60 seconds for consent and reports
  timeouts, cancellation and missing items separately. Unsupported v20
  passwords fail closed.
- Password rotation verifies Chrome sync. The extension rejects a password
  change when the only field is for the current password.
- Profile review checks the displayed fields and prior meanings before saving
  an encrypted proposal once. Applying a trial still checks the live profile
  for changes.

### Builds and packaging

- Fixed Windows permission probes and host-path comparisons. CI tests Python
  3.11–3.13 on Ubuntu and 3.12 on Windows and macOS. The macOS job also runs
  the locked Rust suite and Python compatibility tests.
- `scripts/bump_version.py` synchronizes release manifests and lockfiles.
  The PyPI source distribution includes the Rust sources. After publication
  the workflow pins the Homebrew formula to the verified PyPI URL and SHA-256.

## 0.3.3

- Enabled a TLS backend (`rustls`) on `ureq` agents in the native Rust broker
  (`agent-autofill-rs`) so Gmail API and Google OAuth email sources work
  natively without falling back on TLS errors.
- Added machine-readable `llms.txt` for AI crawler and agent discovery.

## 0.3.2

- Deduplicated repeated verification links within the same email and filtered
  boilerplate same-origin URLs (root/homepage links, static assets, and footer
  links such as privacy/terms/support/unsubscribe) when resolving an unambiguous
  verification link in `agent_autofill/service_otp.py`.
- Added Empower email OTP sender domain aliases (`empower.com` /
  `empower-retirement.com` for `participant.empower-retirement.com` and
  `empower-retirement.com`) and SMS brand aliases (`empower`,
  `empower retirement`) in both the Python and Rust brokers.
- Simplified POSIX storage permission/symlink probes in
  `agent_autofill/storage.py` and tightened bundled `agent-autofill` skill docs
  by moving retrieval, OTP, and dual-save reference details out of `SKILL.md`
  into modular `references/` files.

## 0.3.1

- Added JAL OTP sender domain alias (`jal.com`) for `jal.co.jp` and `www.jal.com`
  origins in both the Python and Rust brokers.
- Hardened macOS Keychain handling to fail closed when the default keychain is
  missing before vault access.
- Added `TRADEMARKS.md`, `NOTICE`, MIT skill license, and CI legal/license guard
  (`scripts/check_legal.py`), plus the project verification skill
  (`.agents/skills/verify-agent-autofill`).
- Tightened `README.md` above-the-fold conversion with a direct problem/value
  hook, unified 1-command install + 10-second terminal proof, collapsible
  secondary install options, and natural star/contribute CTA.

## 0.3.0

- Added standalone native Rust local broker, CLI, and stdio MCP server crate
  (`rust/`, binary `agent-autofill-rs`) with 29/29 MCP tool parity, native
  read-only Gmail OAuth / IMAPS / macOS Messages adapters, loopback
  browser-extension `fill-server`, 100% Fernet SQLite + Keychain `vault:v1`
  wire compatibility, `zeroize` secret wiping, Unix-socket peer auth, and a
  Homebrew formula (`packaging/homebrew/agent-autofill.rb`).
- Added PEP 562 lazy exports in `agent_autofill/__init__.py` and `server.py`
  for faster Python CLI/MCP cold startup without changing the pure-Python wheel.
- Tracked Chrome Password Manager dual-save sync status (`chrome_sync_status`),
  added `chrome_save` extension fill mode for any matching-origin page, and
  added `agent-autofill chrome passwords-status` and explicit `--confirm-export`
  `0600` Chrome CSV export (`agent-autofill chrome passwords-export`).
- Reused saved Keychain Google Desktop OAuth clients automatically in
  `email-add-gmail` (with `--client-from` selection and `login_hint`), added
  `Advanced -> Continue` consent guidance + troubleshooting docs for personal
  restricted-scope `gmail.readonly` OAuth projects, recorded the Google Trust &
  Safety verification submission (`docs/google-verification.json`), and added
  Flying Blue OTP sender domain aliases (`service-flyingblue.com`).
- Tightened `README.md` above-the-fold with a 1-prompt agent install,
  1-command MCP setup, and concrete security/parity proof.

## 0.2.5

- Added detached background auto-update, version-stamped skill/plugin setup
  sync on upgrade, and Claude Code plugin marketplace manifests
  (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`,
  `agent_autofill/update.py`, `cli.py`, `server.py`, `status.py`).
- Accepted list aliases and named unsupported hint keys in financial record
  matching, rejected ephemeral snapshot UIDs in learned mappings, fixed
  form-memory semantic fallback and unified Pass 1/Pass 2 classification, and
  hardened `fill_server` `pair_browser` inputs.
- Modularized `form_memory`, `service`, and `cli` into focused modules,
  documented `revoke-agent` in `--help`, and tightened skill/doc parity and
  MCP tool contract tests.

## 0.2.4

- Preserved `faster-mac-use` `@uid` locators in `match_form_fields`
  (`form_memory.py`, `catalog.py`, `service.py`): added `uid` field support
  with bounded `@uN`/`@aN`/`@eN`/`@ocrN` normalization on returned rows and
  `locator_hints`, and added accessible-attribute fallback resolution
  (`aria_label`, `placeholder`, `name`, `type`) when labels are bare `@uid`
  tokens or generic control roles so `tab.prepareAutofill` / `tab.applyAutofill`
  round-trips stay anchored in one batch.
- Consolidated the three bundled Agent Autofill skills (`agent-autofill`,
  `agent-autofill-chrome-intake`, `agent-autofill-form-memory`) into a single
  unified `agent-autofill` skill with modular reference docs, updated
  `plugin_setup.py` and Antigravity plugin metadata, and pinned `ruff==0.15.12`
  in CI.
- Exposed the `credentials` subcommand (`list saved credential metadata without
  secrets`) in top-level `agent-autofill --help` output (`cli.py`).

## 0.2.3

- Detected live vault context-revision drift in isolated profile review trials
  (`review.py`): `create_trial` now snapshots `bundle:*` context revisions and
  `apply_trial_to_live` refuses promotion if the live vault's bundle revisions
  changed since the snapshot, while closing read-only SQLite connections cleanly.
- Tolerated Gmail HTTP 404 and out-of-scope label changes during `list()`
  pagination (`gmail_adapter.py`) so messages deleted or relabeled between list
  and raw fetch are skipped instead of failing the whole batch.
- Hardened Messages, local service initialization, and MCP server connection
  handling (`messages_adapter.py`, `local.py`, `storage.py`, `server.py`,
  `service.py`):
  - Separated non-AX diagnostic lines from AX snapshot trees, surfaced non-zero
    `faster-mac-use` exit status, and respected explicit `backend="db"` for
    `ax:` IDs.
  - Serialized first-run `Store` initialization and local service pairing under
    a shared private `0600` file lock (`_acquire_lock_file`), closed handles on
    failure, and fixed Windows `mypy` typing for `fcntl`.
  - Validated malformed `connection` config entries in the MCP server and
    evicted stale email adapters when marking an email source unavailable.
- Refreshed `README.md` above-the-fold copy with a concise 4-column feature
  summary, unified 1-command client setup block, and `agent-autofill update`
  quickstart entry.

## 0.2.2

- Added `generate_and_store_password` MCP tool and `agent-autofill password-generate`
  (`generate-password`) CLI command to generate Chrome-compatible strong passwords
  locally via `secrets`, persist directly to the encrypted vault without returning
  or logging plaintext passwords, and issue short-lived origin-bound extension fill
  handles (`signup` / `password_change`) with Chrome Password Manager dual-save
  metadata.
- Extended the local Chrome extension (`login_fields.js`, `popup.js`) and
  `fill-server` (`/v1/pending`, `/v1/consume`) to fill `new-password` / confirm
  signup and password-change forms and request Chrome Password Manager dual-save
  via `navigator.credentials.store(new PasswordCredential(...))` while keeping
  ordinary login handles strictly single-field.
- Fixed MCP Messages backend error handling so SQLite query errors, non-numeric
  message IDs, empty `fmu-ax` socket replies, and minimal-`PATH` CLI discovery
  translate into actionable `MessagesUnavailable` errors instead of generic
  `"backend details were withheld"` responses, and hot-reloaded updated `connection`
  entries in long-lived MCP server processes.
- Added cached GitHub release update checks, `agent-autofill update` self-update
  CLI, and non-blocking MCP `initialize` update hints.
- Hardened cross-platform Windows Python 3.11–3.13 storage locking/permissions
  and Ruff 0.17 lint compatibility across the 9-job CI matrix.

## 0.2.1

- Added `agent-autofill plugin-setup` (`--antigravity`, `--dsh`, `--claude`,
  `--codex`, `--cursor`, `--all`, `--skill-only`) bundling the MCP broker,
  routing rule, and all three Agent Autofill skills into a 1-command native
  Antigravity plugin and DeepSeek Harness (`integrations/dsh-plugin/`) bundle.
- Refocused `README.md` quickstart around Chrome-seeded local-encrypted autofill
  and metadata-first form memory across MCP clients and `skills.sh`.
- Returned JSON-RPC `-32601 Method not found` on unknown server discovery calls
  without touching the OS credential store, and added interactive TTY-only
  GitHub star hints on `demo`, `start`, and `mcp-install --write`.

## 0.2.0

- Added zero-Full-Disk-Access macOS Messages reading via read-only
  `faster-mac-use` (`fmu-ax`) Accessibility snapshots of `Messages.app` with
  zero focus theft; explicit `--database` / `--backend db` keeps read-only
  `chat.db` support.
- Added scoped macOS SMS and iMessage 2FA code retrieval via
  `request_messages_auth_code` (origin-matched by default, Tapback-filtered,
  transient response only) and routed `request_auth_code` through Messages
  when targeting a configured Messages source.
- Fixed unlabeled OTP fallback extraction to ignore calendar years (`1990`–`2099`).
- Allowed trusted local `write_records` calls and defaulted dual-save for newly
  created website logins.
- Added `username_hint` filtering to `list_credentials` and improved semantic
  profile group field resolution.
- Fixed cross-platform `mypy` type checking across Linux, macOS, and Windows.
- Tightened `README.md` quickstart, visual proof, and Mac Messages 2FA docs.

## 0.1.3

- Relicensed as open source `AGPL-3.0-only` with Section 7 attribution terms
  (`LICENSE`, `ATTRIBUTION.md`). `agent-autofill --version` and MCP
  `serverInfo.title` print the attribution. Contributions need a one-time CLA
  (`CLA.md`).
- Added a synthetic, dependency-free macOS-first product demo.
- Added the support matrix, security policy, and public release guidance.
- Clarified the Bitwarden parity foundation and the remaining platform and
  distribution gaps.

## 0.1.2

- Fixed dashboard totals for vaults with more than 100 records and labeled
  bounded metadata previews. Added section navigation, earlier attention items,
  clearer group labels, and no-store responses.
- Disabled Fill until a request or manual handle is available. Expired requests
  cannot fill username-only pages; both delivery steps target the checked document.
- Report page changes when reactive forms replace or clear fields during delivery.
- Added real-browser synthetic field checks and browser-helper tests to CI.
- Recover from malformed server requests and redact unexpected backend errors.
- Keep invalid Messages timestamps unknown and clean up failed temporary imports.
- Resolve repository-wide lint and type-check failures.

## 0.1.1

- Website OTP requests now default to sender-domain matching. Mailbox-wide
  selection requires explicit `origin_policy="mailbox-read"`.
- OTP errors include safe reason codes and recovery actions.
- Fixed inventory counts, address grouping, and matching beyond 100 records;
  added offsets to bounded metadata listings.
- Doctor reports installation identity and specific Keychain failure categories,
  with unknown inventory on startup failure and documented macOS recovery.

## 0.1.0

- Initial local-first information broker release.
- Encrypted local storage, scoped grants, profile and financial records,
  read-only email and Messages adapters, and optional Chrome handoff.
