# Optional Chrome Password Manager Intake

Use only after explicit affirmative yes to local password import. CLI only (no password-returning MCP tool).

## Preview, Then Sync

Ask the user to close Chrome (never force-close). Preview value-free metadata/counts, show the full preview, and run with `--confirm-import` only after approval:

```bash
agent-autofill --db ~/.agent-autofill.sqlite3 chrome password-manager \
  --profile-dir "/path/to/selected/Chrome/Profile" --preview   # then --confirm-import after approval
```

- Supports Chrome v10/v11 `Login Data` via macOS Safe Storage; never prints plaintext passwords.
- Never pass `--remove-stale` without explicit approval to delete stale entries.
- On unsupported encryption, locked DB, or unavailable Safe Storage, stop with safe local retry guidance (close Chrome / unlock OS credential store). Never fall back to CSV, plaintext files, chat-pasted passwords, copied keys, or browser automation.

## Consent & Secret Rules

- Declined/ambiguous/revoked consent → zero `Login Data` reads and zero writes.
- Keep passwords inside the importer until sealed; never include them in proposals, provenance, audits, screenshots, logs, or responses. Report counts, credential IDs, and retry guidance only.
