# Agent Autofill — DeepSeek Harness (`dsh`) Bundle

Integrates [Agent Autofill](https://github.com/lifan-builds/agent-autofill) (`Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill)`) into DeepSeek Harness (`Compatible with: dsh 0.2.x`) as a local Keychain-encrypted autofill and form-memory MCP server launched via `uvx`.

## Install

```bash
# 1. Pair the local Keychain vault and install the 3 shared Agent Autofill skills + dsh MCP patch:
uvx --from agent-autofill agent-autofill plugin-setup --dsh

# Or add the Cordis bundle directly via dsh CLI:
dsh plugin --profile desktop add github:lifan-builds/agent-autofill#path:integrations/dsh-plugin
```

Licensed under `AGPL-3.0-only` with the Section 7 attribution terms in [../../ATTRIBUTION.md](../../ATTRIBUTION.md).
