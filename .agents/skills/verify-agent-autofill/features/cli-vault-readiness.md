# Value-Free Status, Doctor & Synthetic Demo

## Sub-features
- Metadata-only vault readiness (`status --json`)
- Connector/Keychain/grant diagnostics (`doctor --json`)
- Zero-persistence synthetic tour (`demo`)

## How to get to it (user POV)
A user inspects broker readiness and tests the flow without exposing real credentials or mutating their vault.

## Driving it with CLI
```bash
AA_BIN=".venv/bin/agent-autofill"; [ -x "$AA_BIN" ] || AA_BIN="agent-autofill"
env HOME="$AA_SCRATCH/home" XDG_DATA_HOME="$AA_SCRATCH/data" DISABLE_AUTOUPDATER=1 "$AA_BIN" --db "$AA_SCRATCH/vault.db" status --json > "$AA_EVIDENCE/status.json"
env HOME="$AA_SCRATCH/home" XDG_DATA_HOME="$AA_SCRATCH/data" DISABLE_AUTOUPDATER=1 "$AA_BIN" demo > "$AA_EVIDENCE/demo.txt"
```
Verify: Both commands exit `0`, `status.json` parses cleanly with fail-closed `broker.status == "unavailable"` under isolated `HOME`, and `demo.txt` prints the synthetic walkthrough.

## Gotchas
- Always use the installed `.venv/bin/agent-autofill` console script (not `python3 -m agent_autofill.cli`, which exits with no output because `cli.py` has no `__main__` guard).
- Always override `HOME`, `XDG_DATA_HOME`, and `--db` together so nothing touches `~/.local/share/agent-autofill/` or the live Keychain.
