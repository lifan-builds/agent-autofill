# Package guide

Contributor boundaries for the `agent_autofill` Python package (root [README](../README.md) covers usage; [AGENTS.md](../AGENTS.md) covers verification and cross-OS constraints).

## Compatibility boundaries

- Keep `agent_autofill.cli.main` as the executable entry point, `agent_autofill.server` as the transport boundary, and `Broker` (`service.py`) as the single source of authorization and redaction decisions — CLI, dashboard, extension, and transport must not duplicate those rules.
- Public exports: `from agent_autofill import Broker, LocalConnection, connect_service`.
- Information-only boundary: never add browser navigation, form submission, outbound messaging, automatic site verification, unscoped password retrieval, or connector-secret logging.
- Explicit credential delivery: `request_credential(delivery="direct")` returns approved field IDs; `delivery="extension"` returns a short-lived handle for the local extension so passwords stay out of agent context.

See the [operator guide](../docs/agent-autofill.md) for connector setup and [AGENTS.md](../AGENTS.md) for verification commands.
