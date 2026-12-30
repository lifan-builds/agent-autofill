<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/wordmark-light.svg">
    <img alt="Agent Autofill" src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/wordmark-light.svg" width="284">
  </picture>
</p>

<p align="center">
  <strong>Chrome Autofill for AI agents</strong> &mdash; fill logins, forms, and 2FA codes locally without ever showing your password or OTP to the model.
</p>

<p align="center">
  <a href="https://pypi.org/project/agent-autofill/"><img alt="PyPI" src="https://img.shields.io/pypi/v/agent-autofill?style=flat-square&labelColor=132d3e&color=006859"></a>
  <a href="https://github.com/lifan-builds/agent-autofill/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/lifan-builds/agent-autofill/ci.yml?branch=main&style=flat-square&label=CI&labelColor=132d3e&color=006859"></a>
  <a href="https://github.com/lifan-builds/agent-autofill/blob/main/LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-1e3a4c?style=flat-square&labelColor=132d3e"></a>
</p>

<p align="center">
  English · <a href="https://github.com/lifan-builds/agent-autofill/blob/main/README_CN.md">简体中文</a> ·
  <a href="https://clifan.com/agent-autofill/demo/">Interactive Demo</a> ·
  <a href="https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/media/agent-autofill-split-30s.mp4">30s Video</a> ·
  <a href="https://github.com/lifan-builds/agent-autofill/blob/main/docs/index.md">Docs</a> ·
  <a href="https://clifan.com/agent-autofill/">Website</a>
</p>

<p align="center">
  <a href="https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/media/agent-autofill-split-30s.mp4"><img src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/media/agent-autofill-demo-10s.gif" alt="Split screen: a standard agent types the password and 2FA code into its prompt log, while Agent Autofill gives the model only opaque handles and Chrome fills the login locally" width="100%"></a>
</p>

## Quickstart

One command registers the local MCP server and skill across detected clients (**Claude Code, Antigravity, Codex, Cursor, DeepSeek Harness**) and verifies with a 10-second memory-only synthetic demo:

```bash
uvx --from agent-autofill agent-autofill plugin-setup --all && uvx agent-autofill demo
```

Create your local encrypted vault with `uvx agent-autofill init`, then pair alongside Playwright MCP, OpenCLI, or [`faster-mac-use`](https://github.com/lifan-builds/faster-mac-use) and ask: *"Log me into example.com with Agent Autofill."* Prefer to inspect in a browser first? Try the zero-install [interactive synthetic demo](https://clifan.com/agent-autofill/demo/) or [33-second product tour](https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/assets/agent-autofill-tour.mp4).

## Zero-Plaintext Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/architecture-light.svg">
    <img alt="Zero-Plaintext Opaque-Handle Architecture: AI agent requests an origin-bound handle, local Keychain and Fernet vault resolves in RAM, and browser fills directly without plaintext entering LLM prompts or logs" src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/architecture-light.svg" width="100%">
  </picture>
</p>

| Capability | How it works |
| --- | --- |
| **Zero-plaintext logins &amp; dual-save** | Keychain + Fernet SQLite vault issues 60s single-use, origin-bound fill handles (`generate_and_store_password` syncs to Chrome Password Manager). |
| **Zero-FDA Mac Messages 2FA** | Reads SMS/iMessage codes via `faster-mac-use` Accessibility snapshots of `Messages.app` with zero Full Disk Access and no `chat.db` copy, plus read-only Gmail OAuth &amp; IMAP. |
| **Value-free form matching** | `match_form_fields` ranks saved identity, address, and preference groups from visible labels alone—no profile values are sent to rank candidates. |
| **Native Rust option** | Optional `agent-autofill-rs` shares the exact Keychain/Fernet vault without migration, supports all 31 MCP tools + `fill-server`, and wipes secrets with `zeroize`. |

> [!IMPORTANT]
> Information-only and local-first (macOS first; Linux/Windows core storage &amp; CI supported). The broker never drives a browser, sends messages, or submits forms; acting agents pause for fresh confirmation before external submits, and financial fields always require confirmation.

<details>
<summary><strong>Install, client setup, Chrome extension &amp; first run</strong></summary>

- **Zero-install per client (`--claude | --codex | --cursor | --antigravity | --dsh`):** `uvx --from agent-autofill agent-autofill plugin-setup --claude` (Claude uses `~/.claude.json`; Codex `~/.codex/config.toml`; Cursor `~/.cursor/mcp.json`).
- **Persistent install &amp; explicit MCP config:** `uv tool install agent-autofill` (or `pipx install agent-autofill`) then `agent-autofill mcp-install --client claude --write` (omit `--write` to print stdio JSON for OpenCLI/custom harnesses). Pair with Playwright MCP (`claude mcp add playwright -- npx @playwright/mcp@latest`) or the unified bundle (`uvx --from faster-mac-use fmu setup --antigravity --with-autofill`). Skills-only: `npx skills add lifan-builds/agent-autofill`.
- **First-run macOS commands:** `agent-autofill start` (`--mode demo`, `--mode vault`, or `--web` for the loopback `/setup` guide), `agent-autofill doctor --strict --task login` (`login | profile | email | messages`), `agent-autofill inbox-web` (read-only inventory), `agent-autofill quickstart`, `agent-autofill update --check` / `agent-autofill update` (or `brew upgrade agent-autofill`).
- **Optional Chrome extension (no clone needed):** Download &amp; unzip [`agent-autofill-chrome-extension.zip`](https://github.com/lifan-builds/agent-autofill/releases/latest/download/agent-autofill-chrome-extension.zip), load unpacked in `chrome://extensions` (Developer mode), run `agent-autofill fill-server`, click **Pair this browser session**, and run `agent-autofill pair-browser --agent-id <agent> --extension-id <id>`.

</details>

<details>
<summary><strong>Security model, delivery modes &amp; zero-FDA 2FA</strong></summary>

- **Local vault &amp; redaction:** SQLite values are Fernet-encrypted with keys in macOS Keychain; IMAP/OAuth secrets stay in Keychain; HTTP review/fill surfaces bind strictly to loopback (`127.0.0.1` / `localhost` / `::1`); passwords, full card numbers, CVVs, tokens, message bodies, and OTPs never enter logs, listings, or audits.
- **Delivery modes:** **Direct** returns approved selected fields to the agent; **Extension** or **`delivery="fmu"`** issues a 60s single-use, origin-bound handle so plaintext stays out of agent input (`grant-site agent-1 https://example.test "account setup" --delivery direct`). Configure confirmation via `agent-autofill policy form-submission --confirmation always|non-financial` (financial always confirms).
- **Password generation &amp; Chrome sync:** `generate_and_store_password` writes encrypted credentials (`overwrite=true` rotates and invalidates unconsumed handles) and supports `fill_mode="signup"|"password_change"|"chrome_save"` with `dual_save_chrome=True`. Audit via `agent-autofill chrome passwords-status` or export pending rows to owner-only `0600` CSV with `agent-autofill chrome passwords-export --confirm-export`.
- **Unified OTP &amp; zero-FDA Messages:** `agent-autofill messages-add && agent-autofill messages-test` enables origin-matched SMS/iMessage codes via `Messages.app` AX (enable iPhone Text Message Forwarding; `--database` / `--backend db` keeps opt-in `chat.db`). `request_otp` checks saved TOTP (`credentials add-totp --credential-id ID`), then polls Messages and email (`wait_seconds` 0–30, `otp-alias add --origin ... --sender-domain ...`).
- **Vault record types (synthetic):** Identity (`legal_name`, DOB, phone, emails), separate Address groups, Preferences, Website credentials, Payment cards (matched by network/`last4`), read-only Email (Gmail OAuth/IMAP), and read-only Mac Messages. CLI inspection: `profile list`, `credentials list`, `financial-records`, `email-match`, `grant-email`.

</details>

<details>
<summary><strong>MCP tool surface, form memory, native Rust &amp; workflows</strong></summary>

- **MCP operations (`agent-autofill-server`):** Starts with 13 core tools (including `get_task_context`, `match_form_fields`, `request_credential`, `request_otp`, `request_messages_auth_code`, `write_records`) plus the `autofill_tools` router (`{"action":"list"|"describe"|"call", ...}`) covering all 31 operations. Pass `--profile full` if your client approves all 31 tools individually.
- **Three safe workflows ([Skill](https://github.com/lifan-builds/agent-autofill/blob/main/.agents/skills/agent-autofill/SKILL.md)):** (1) **Use saved data** — metadata match first, transient scoped reads, fresh submit confirmation; (2) **Propose new entries** — review-first add/update cards via `write_records` (use once / save / skip), never storing passwords or OTPs as profile fields; (3) **Import from Chrome** — read-only profile snapshots (`docs/chrome-seed-onboarding.md`; macOS v10/v11 password opt-in, v20/passkeys stop safely). `record_form_mapping_feedback` learns value-free field mappings over time.
- **Native Rust broker (`agent-autofill-rs`):** Supports all 31 tools, Gmail OAuth, IMAP, Messages, and `fill-server` on the same Keychain/vault ([build &amp; verify](https://github.com/lifan-builds/agent-autofill/blob/main/rust/README.md#build-and-verify)). Point your MCP client to `agent-autofill-rs serve --service <client>`.
- **Example browser journeys:** Zero-plaintext hotel login &amp; checkout, scoped job applications, 2FA support-portal recovery, short-lived checkout grants, event registration from profile memory, and mid-task new-field saving.

</details>

<details>
<summary><strong>Documentation map &amp; development</strong></summary>

- **Guides:** [Docs Hub](https://github.com/lifan-builds/agent-autofill/blob/main/docs/index.md) · [Getting Started](https://github.com/lifan-builds/agent-autofill/blob/main/docs/getting-started.md) · [Chrome Seed Onboarding](https://github.com/lifan-builds/agent-autofill/blob/main/docs/chrome-seed-onboarding.md) · [Access Modes](https://github.com/lifan-builds/agent-autofill/blob/main/docs/access-modes.md) · [CLI Cookbook](https://github.com/lifan-builds/agent-autofill/blob/main/docs/cli.md) · [Architecture](https://github.com/lifan-builds/agent-autofill/blob/main/docs/agent-autofill.md) · [Troubleshooting](https://github.com/lifan-builds/agent-autofill/blob/main/docs/troubleshooting.md) · [Support Matrix](https://github.com/lifan-builds/agent-autofill/blob/main/docs/support-matrix.md) · [Extension Guide](https://github.com/lifan-builds/agent-autofill/blob/main/browser_extension/README.md) · [Rust Broker](https://github.com/lifan-builds/agent-autofill/blob/main/rust/README.md) · [Evals](https://github.com/lifan-builds/agent-autofill/blob/main/evals/form_filling/README.md) · [Changelog](https://github.com/lifan-builds/agent-autofill/blob/main/CHANGELOG.md) · [Security](https://github.com/lifan-builds/agent-autofill/blob/main/SECURITY.md) · [llms.txt](https://github.com/lifan-builds/agent-autofill/blob/main/llms.txt)
- **Verification commands:**

```bash
python3 -m pytest -q tests && node --test tests/agent_autofill/*.test.cjs
ruff check agent_autofill tests && mypy agent_autofill && python3 scripts/check_legal.py
(cd rust && cargo test && cargo clippy --all-targets -- -D warnings)
```

</details>

<!-- mcp-name: io.github.lifan-builds/agent-autofill -->

## Community &amp; License

Thanks to the [LINUX DO](https://linux.do) open-source developer community for discussions and feedback.

- **Engine, CLI, Python/Rust MCP servers &amp; Chrome extension:** [AGPL-3.0-only](https://github.com/lifan-builds/agent-autofill/blob/main/LICENSE) with Section 7 attribution in [ATTRIBUTION.md](https://github.com/lifan-builds/agent-autofill/blob/main/ATTRIBUTION.md) and [NOTICE](https://github.com/lifan-builds/agent-autofill/blob/main/NOTICE) (local personal use has zero copyleft obligations; network/hosted modified versions trigger AGPL Section 13).
- **Agent Skill (`.agents/skills/agent-autofill/` &amp; `agent_autofill/bundle/skills/agent-autofill/`):** [MIT License](https://github.com/lifan-builds/agent-autofill/blob/main/.agents/skills/agent-autofill/LICENSE).
- **Trademarks ([TRADEMARKS.md](https://github.com/lifan-builds/agent-autofill/blob/main/TRADEMARKS.md)):** Copies and modified versions must retain this attribution in README and `--version` / About / MCP `serverInfo` output, mark changes, and not use `Agent Autofill`, `agent-autofill`, or `lifan-builds`:

> Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill)

Copyright © 2026 [lifan-builds](https://github.com/lifan-builds). PRs welcome under [CONTRIBUTING.md](https://github.com/lifan-builds/agent-autofill/blob/main/CONTRIBUTING.md) + [CLA.md](https://github.com/lifan-builds/agent-autofill/blob/main/CLA.md).
