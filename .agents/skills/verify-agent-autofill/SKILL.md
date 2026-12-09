---
name: verify-agent-autofill
description: "End-to-end verification for Agent Autofill (Python CLI, native Rust stdio MCP broker, and value-free vault readiness). Use whenever proving behavior changes in agent-autofill."
disable-model-invocation: true
triggers: [user]
---

# Verify Agent Autofill

Broker is information-only and secret-hygienic: never touch the user's real vault, OS Keychain secrets, or Messages DB, and never print raw secret values or OTPs.

## Launch

Isolate vault and XDG paths in a temporary directory:

```bash
export AA_EVIDENCE="${TMPDIR:-/tmp}/verify-aa-evidence-$(date +%s)"
export AA_SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/verify-aa-scratch.XXXXXX")"
mkdir -p "$AA_EVIDENCE" "$AA_SCRATCH/home" "$AA_SCRATCH/data"
export DISABLE_AUTOUPDATER=1
```

Prefer `.venv/bin/agent-autofill` (or `agent-autofill` on PATH — note `agent_autofill/cli.py` has no `__main__` block, so do not run `python3 -m agent_autofill.cli`), and `cargo build --release --manifest-path rust/Cargo.toml` (or `agent-autofill-rs`) for the native Rust MCP server.

## Doctor

```bash
AA_BIN=".venv/bin/agent-autofill"; [ -x "$AA_BIN" ] || AA_BIN="agent-autofill"
env HOME="$AA_SCRATCH/home" XDG_DATA_HOME="$AA_SCRATCH/data" DISABLE_AUTOUPDATER=1 \
  "$AA_BIN" --db "$AA_SCRATCH/vault.db" status --json > "$AA_EVIDENCE/status.json"
env HOME="$AA_SCRATCH/home" XDG_DATA_HOME="$AA_SCRATCH/data" DISABLE_AUTOUPDATER=1 \
  "$AA_BIN" --db "$AA_SCRATCH/vault.db" doctor --json > "$AA_EVIDENCE/doctor.json"
```
Verify exit code `0`, valid JSON, and zero raw secret values in output. Under an isolated temp `HOME`, macOS login Keychain is unreachable, so `broker.status` must fail closed as `"unavailable"` without falling back to plaintext files.

## Drive

- **Synthetic memory-only demo:** Run `env HOME="$AA_SCRATCH/home" XDG_DATA_HOME="$AA_SCRATCH/data" DISABLE_AUTOUPDATER=1 "$AA_BIN" demo` and confirm clean exit with synthetic profile data.
- **Stdio MCP handshake:** Pipe JSON-RPC `initialize` + `tools/list` into `env HOME="$AA_SCRATCH/home" XDG_DATA_HOME="$AA_SCRATCH/data" DISABLE_AUTOUPDATER=1 "$AA_BIN" --db "$AA_SCRATCH/vault.db" serve` (and `agent-autofill-rs --db "$AA_SCRATCH/vault.db" serve` when built) and verify every registered MCP tool (`catalog.TOOLS`) appears with zero stdout noise.
- **Test & lint gates:** `python3 -m pytest -q tests`, `node --test tests/agent_autofill/*.test.cjs`, `mypy agent_autofill`, `ruff check agent_autofill tests`.

See [features/README.md](features/README.md) for per-feature user POV flows.

## Evidence

Store outputs in `$AA_EVIDENCE/`:
- `status.json`, `doctor.json` (value-free vault checks)
- `demo.txt`
- `mcp-tools.jsonl` (proving `initialize` + `tools/list` over stdio)

## Cleanup

```bash
rm -rf "$AA_SCRATCH"
ls -la "$AA_EVIDENCE"
```
Confirm `$AA_EVIDENCE` survives teardown and zero stray temp vault remains.
