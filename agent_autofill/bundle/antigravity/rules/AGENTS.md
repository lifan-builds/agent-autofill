# Agent Autofill + Form Memory

Use the local `agent-autofill` MCP broker and its bundled skills (`agent-autofill`, `agent-autofill-form-memory`, `agent-autofill-chrome-intake`) whenever a task needs saved personal profile fields, addresses, logins, payment cards, or email/Messages 2FA verification codes:

1. Match metadata first (`match_form_fields`, `get_task_context`, `list_credentials`) instead of dumping full profiles into context or asking the user to re-type saved details.
2. Request only the approved fields needed for the current origin and purpose (or use `credential.use` extension handoff to keep passwords out of model context).
3. Load `agent-autofill-chrome-intake` when bootstrapping from a local Chrome profile, and `agent-autofill-form-memory` when filling or learning multi-field forms.
4. Always pause for explicit user confirmation before any external form submission, account change, or payment.
