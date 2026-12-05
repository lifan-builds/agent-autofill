# Optional Chrome Password Manager intake

Use only after an explicit affirmative yes to the local-only password import question. CLI path only (no password-returning MCP tool).

## Preview, Then Sync

Ask the user to close Chrome (never force-close). Preview value-free metadata/counts for the selected profile:

```bash
agent-autofill --db ~/.agent-autofill.sqlite3 chrome password-manager \
  --profile-dir "/path/to/selected/Chrome/Profile" --preview
```

Supports Chrome v10/v11 `Login Data` via macOS Safe Storage; never prints plaintext passwords. Show the full preview and get explicit approval before running:

```bash
agent-autofill --db ~/.agent-autofill.sqlite3 chrome password-manager \
  --profile-dir "/path/to/selected/Chrome/Profile" --confirm-import
```

- Never pass `--remove-stale` unless the user explicitly approves deleting stale entries.
- On unsupported encryption, locked DB, or unavailable Safe Storage, stop with safe local retry guidance (close Chrome / unlock OS credential store). Never fall back to CSV, plaintext files, chat-pasted passwords, copied Chrome keys, or browser automation.

## Failure & Output Rules

- Declined/ambiguous/revoked consent → zero `Login Data` reads and zero writes.
- Keep passwords strictly inside the importer until sealed by the broker; never put them in proposals, provenance, audits, screenshots, logs, or responses. Report only counts, credential IDs, and retry guidance.
