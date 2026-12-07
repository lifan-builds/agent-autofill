# agent-autofill-rs

Standalone native Rust local broker, CLI, and stdio MCP server for [Agent Autofill](https://github.com/lifan-builds/agent-autofill).

Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill).
Licensed under `AGPL-3.0-only` with Section 7 attribution terms in `../ATTRIBUTION.md`.

## Highlights

- **100% Vault & Keychain wire compatibility:** Uses the exact Fernet (`AES-128-CBC + HMAC-SHA256`, `key[:32]` padded with ASCII `'0'`), SQLite schema (`kv`, `audit`, `store_meta`), and macOS Keychain `vault:v1` JSON format as Python `agent_autofill/storage.py`. Existing vaults open with zero migration.
- **Memory & peer-auth security hardening:**
  - Master keys, decrypted Fernet plaintexts, passwords, tokens, PANs, and OTPs are wrapped in `zeroize::Zeroizing` (`SecretBytes`, `SecretString`, `SecretKey`, `SecretPan`, `SecretOtp`) and wiped on drop with redacted `Debug`/`Display`.
  - Native macOS `getpeereid` + `LOCAL_PEERPID` + `proc_pidpath` (Linux `SO_PEERCRED`) Unix-socket peer authentication helper for `fmu-ax` (`peer_auth.rs`).
- **Sub-5ms cold startup:** Implements the core local stdio MCP server (`serve`) and `status` / `doctor` / `peer-check` CLI commands with 19 MCP tools (`write_context`, `get_task_context`, `list_sources`, `list_profile_fields`, `list_profile_groups`, `match_form_fields`, `record_form_mapping_feedback`, `list_credentials`, `match_credentials`, `list_financial_records`, `match_financial_records`, `write_records`, `update_record_scope`, `request_profile_fields`, `request_credential_fields`, `request_credential`, `request_credential_use`, `request_financial_fields`, `generate_and_store_password`).

## Build & Verify

```bash
../scripts/build-rust.sh
cargo test
cargo clippy --all-targets -- -D warnings
python3 ../scripts/bench-rust-vs-python.py
```
