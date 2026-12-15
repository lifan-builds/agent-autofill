# Agent Autofill + Form Memory

Use the local `agent-autofill` MCP broker and its bundled `agent-autofill` skill whenever a task needs saved personal profile fields, addresses, logins, payment cards, or email/Messages 2FA verification codes:

1. Match metadata first (`match_form_fields`, `match_credentials`, or routed operations such as `get_task_context` and `list_credentials` via `autofill_tools`) instead of dumping full profiles into context or asking the user to re-type saved details.
2. Request only the approved fields needed for the current origin and purpose (or use `request_credential(delivery="extension")` to keep passwords out of model context).
3. Load `agent-autofill` (and its `references/chrome-intake.md` or `references/form-memory.md` on demand) for Chrome profile intake or multi-field form filling.
4. Always pause for explicit user confirmation before any external form submission, account change, or payment.
