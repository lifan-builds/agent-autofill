# agent-autofill-rs

Standalone native Rust local broker, CLI, and stdio MCP server for [Agent Autofill](https://github.com/lifan-builds/agent-autofill).

Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill).
Licensed under `AGPL-3.0-only` with Section 7 attribution terms in `../ATTRIBUTION.md`.

## Highlights

- **100% Vault & Keychain wire compatibility:** Uses the exact Fernet (`AES-128-CBC + HMAC-SHA256`, `key[:32]` padded with ASCII `'0'`), SQLite schema (`kv`, `audit`, `store_meta`), and macOS Keychain `vault:v1` JSON format as Python `agent_autofill/storage.py`. Existing vaults open with zero migration.
- **Memory & peer-auth security hardening:**
  - Master keys, decrypted Fernet plaintexts, passwords, tokens, PANs, and OTPs are wrapped in `zeroize::Zeroizing` (`SecretBytes`, `SecretString`, `SecretKey`, `SecretPan`, `SecretOtp`) and wiped on drop with redacted `Debug`/`Display`.
  - Native macOS `getpeereid` + `LOCAL_PEERPID` + `proc_pidpath` (Linux `SO_PEERCRED`) Unix-socket peer authentication helper for `fmu-ax` (`peer_auth.rs`).
- **31/31 MCP tool parity:** Implements the complete local stdio MCP server (`serve`), native read-only Gmail OAuth / IMAPS / macOS Messages (`fmu-ax` + `chat.db`) adapters, the loopback browser-extension `fill-server`, and `status` / `doctor` / `peer-check` CLI commands across all 31 Python catalog tools.

## Shared local service

`serve --service NAME` starts or joins the user's native broker. Check it with
`agent-autofill-rs daemon health`. Each stdio connection keeps its service identity and
sign-in state. Clients share a WAL connection per database and reuse mail adapters.

The broker listens at `~/.local/state/agent-autofill/broker.sock` with mode `0600`.
Both peers check the effective UID. A compatible local client sends
`POST /v1/redeem-local` with JSON fields `handle`, `target_origin`, and `document_origin`.
Both origins must equal the issued origin. A successful response contains only the
requested field values. Redemption consumes the handle, and pending handles expire
after 60 seconds or on broker restart. Never send the response back to the model.

## Saved sign-in verification status

Rust `serve --service NAME` adds one observation to the shared catalog. Call
`saved_sign_in_status` with `{}` on the same dedicated stdio connection as
the saved login. Its single text item encodes an object such as
`{"status":"unavailable"}`. Treat a missing tool as unavailable. A separate
connection or a copied response cannot establish continuity.

Only `filled` confirms a paired extension write. It says nothing about
submission or site acceptance. Stop on `unavailable`, `refused`, `expired`,
`owner_action_required` or `indeterminate`. Lost acknowledgement after release
is indeterminate. Never retry or fall back to reading a code.

The Rust fill-server requires independent authenticated saved-login approval
and provider challenge evidence. No current connector produces these proofs.
Real providers therefore remain unavailable. Python and earlier Rust builds
lack the status channel. The offline Rust tests use isolated issuers and the
popup with simulated Chrome APIs. The existing credential and mailbox tools
have separate disclosure rules and cannot establish verification.

## Build and verify

### macOS install and upgrades

For a local build, install Xcode Command Line Tools and Rust, then run from
the repository root in your own login session.

```sh
scripts/build-rust.sh --install --setup-signing
"$HOME/.local/bin/agent-autofill-rs" authorize-keychain
```

Run the second command for an existing vault. Check that the macOS prompt
names `agent-autofill-keychain` and the Agent Autofill vault. Choose **Always
Allow** only if you intend to grant continuing access to that item. The
command checks access again in a fresh process with prompts disabled.
Point the MCP client to the installed path. For later builds, run
`scripts/build-rust.sh --install`. Set `AGENT_AUTOFILL_BIN_DIR` to use another
directory. A raw `cargo build` or `cargo install` skips this signing step.

For a compatible broker you built separately, run
`agent-autofill setup-signing --binary /path/to/agent-autofill-rs` once.
Use `agent-autofill sign-binary --binary /path/to/agent-autofill-rs` on later
raw builds before replacing your installed copy. Without setup or an explicit
identity the build script uses an ad-hoc signature and warns about upgrades.

Local setup creates a dedicated signing key in the login Keychain and
keeps its public certificate, signer and fixed vault client under
`~/.agent-autofill/signing`. Keep this directory across upgrades. The signer
uses macOS Security framework signing SPI for a self-signed identity, which
can change across macOS releases. Local signing gives your macOS account
authority to sign broker builds. Only enable it on a trusted development
account and only install code you trust.

If you manage a dedicated Developer ID Application certificate, use
`agent-autofill setup-signing --identity 'FULL CERTIFICATE NAME OR FINGERPRINT'`
instead of creating a local identity. The build script accepts
`AGENT_AUTOFILL_CODESIGN_IDENTITY` and `AGENT_AUTOFILL_CODESIGN_KEYCHAIN`.
Developer ID builds access the item directly. A change of certificate,
replacement of the vault client, or a different macOS login may require
fresh consent.

### Verification

On macOS, `python3 scripts/verify_macos_signing.py` builds three versions
in an isolated home, creates a disposable login Keychain and tests both
fresh processes and new daemons. It also tests rejection of an unrelated
process by the vault client and by Keychain itself.

From the repository root with Cargo and uv installed, run

```bash
export CARGO_TARGET_DIR="$PWD/rust/target"
cargo build --manifest-path rust/Cargo.toml --release --locked
uv run --frozen python scripts/bench-rust-vs-python.py
```

The benchmark compares `rust/target/release/agent-autofill-rs` with the Python CLI and both Python MCP launchers. It times fresh processes from launch through exit, reporting the first run separately from 15 later runs. MCP cases use `--service benchmark` for discovery and pings without opening the vault.

Run the Rust tests with the project's Python dependencies available for parity checks.

```bash
uv run --frozen cargo test --manifest-path rust/Cargo.toml --locked
cargo clippy --manifest-path rust/Cargo.toml --locked --all-targets -- -D warnings
```
