# Stdio MCP Server Handshake & Tool Catalog

## Sub-features
- JSON-lines stdio `initialize` handshake & attribution
- `tools/list` returning the full broker tool catalog (matching `catalog.TOOLS` in Python/Rust)
- Read-only `list_sources` call against empty isolated vault

## How to get to it (user POV)
An MCP host launches `agent-autofill serve` (or `agent-autofill-rs serve`), discovers tools, and queries configured sources.

## Driving it with stdio JSON-RPC
```bash
AA_BIN=".venv/bin/agent-autofill"; [ -x "$AA_BIN" ] || AA_BIN="agent-autofill"
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"verify","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | env HOME="$AA_SCRATCH/home" XDG_DATA_HOME="$AA_SCRATCH/data" DISABLE_AUTOUPDATER=1 \
    "$AA_BIN" --db "$AA_SCRATCH/vault.db" serve \
  > "$AA_EVIDENCE/mcp-tools.jsonl"
```
Verify: Both JSON-RPC responses parse cleanly and `tools/list` returns every registered broker tool (`catalog.TOOLS`) without stdout noise.

## Gotchas
- Never log secrets or non-JSON text to stdout in `serve` mode.
- Calling vault-opening tools (`list_sources`, etc.) under an isolated temp `HOME` fails closed because login Keychain is unreachable; test read/write vault behavior in `pytest` with synthetic in-memory keyring backends.
