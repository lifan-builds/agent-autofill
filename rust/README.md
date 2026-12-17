# agent-autofill-rs

Standalone native Rust local broker, CLI, and stdio MCP server for [Agent Autofill](https://github.com/lifan-builds/agent-autofill).

Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill).
Licensed under `AGPL-3.0-only` with Section 7 attribution terms in `../ATTRIBUTION.md`.

## Highlights

- **100% Vault & Keychain wire compatibility:** Uses the exact Fernet (`AES-128-CBC + HMAC-SHA256`, `key[:32]` padded with ASCII `'0'`), SQLite schema (`kv`, `audit`, `store_meta`), and macOS Keychain `vault:v1` JSON format as Python `agent_autofill/storage.py`. Existing vaults open with zero migration.
- **Memory & peer-auth security hardening:**
  - Master keys, decrypted Fernet plaintexts, passwords, tokens, PANs, and OTPs are wrapped in `zeroize::Zeroizing` (`SecretBytes`, `SecretString`, `SecretKey`, `SecretPan`, `SecretOtp`) and wiped on drop with redacted `Debug`/`Display`.
  - Native macOS `getpeereid` + `LOCAL_PEERPID` + `proc_pidpath` (Linux `SO_PEERCRED`) Unix-socket peer authentication helper for `fmu-ax` (`peer_auth.rs`).
- **29/29 MCP tool parity:** Implements the complete local stdio MCP server (`serve`), native read-only Gmail OAuth / IMAPS / macOS Messages (`fmu-ax` + `chat.db`) adapters, the loopback browser-extension `fill-server`, and `status` / `doctor` / `peer-check` CLI commands across all 29 Python catalog tools.

## Build and verify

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
