# Agent Autofill

<p align="center">
  <strong>Chrome Autofill for AI agents</strong> &mdash; safely remember &amp; fill logins, forms, and 2FA codes without ever showing your password or OTP to the model.
</p>

<p align="center">
  <a href="https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/media/agent-autofill-split-30s.mp4"><img src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/media/agent-autofill-demo-10s.gif" alt="Split screen: a standard agent types the password and 2FA code into its prompt log, while Agent Autofill gives the model only opaque handles and Chrome fills the login locally" width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/lifan-builds/agent-autofill"><strong>&#11088; Star on GitHub</strong></a> ·
  <a href="https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/media/agent-autofill-split-30s.mp4">Watch the 30s demo</a> ·
  <a href="https://clifan.com/agent-autofill/demo/">Try it in your browser</a>
</p>

<p align="center">
  <a href="https://pypi.org/project/agent-autofill/"><img alt="PyPI version" src="https://img.shields.io/pypi/v/agent-autofill?color=3776AB"></a>
  <a href="https://github.com/lifan-builds/agent-autofill/blob/main/LICENSE"><img alt="License AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-334155"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="https://github.com/lifan-builds/agent-autofill/blob/main/docs/chrome-seed-onboarding.md">Chrome seed intake</a> ·
  <a href="#llm-guided-record-matching">Form memory</a> ·
  <a href="#watch-the-33-second-product-tour">33s tour</a> ·
  <a href="https://github.com/lifan-builds/agent-autofill/blob/main/docs/index.md">Docs</a> ·
  <a href="https://clifan.com/agent-autofill/">Website</a>
</p>

## Quickstart

Two copy-paste lines, no install step. The vault stays on your Mac and the demo uses synthetic, memory-only data.

```bash
uvx agent-autofill init    # create your local encrypted vault
uvx agent-autofill demo    # 10-second synthetic check, nothing leaves your machine
```

### Use it with Playwright MCP, OpenCLI, or any browser-driving agent

Agent Autofill is a standalone MCP server. Add it next to whatever already drives your browser: the browser tool navigates, Agent Autofill returns a one-time, origin-bound handle, and the paired Chrome extension fills the password or OTP locally. The model never receives the plaintext.

```bash
# 1. Your browser tool, for example Playwright MCP (skip if you already have one)
claude mcp add playwright -- npx @playwright/mcp@latest

# 2. Register Agent Autofill with zero-install uvx (--claude | --cursor | --codex | --antigravity)
uvx --from agent-autofill agent-autofill plugin-setup --claude

# Or install persistently so `agent-autofill-server` is on PATH, then use `mcp-install`:
pipx install agent-autofill
agent-autofill mcp-install --client claude --write

# Any other client (OpenCLI, custom harness): print the stdio server entry and paste it in
agent-autofill mcp-install --client claude
```

Then ask the client: *"Log me into example.com with Agent Autofill."* It requests the exact origin and purpose, receives opaque handles, and the login and 2FA code are filled locally.

Register the local MCP server and install its skill for each detected client, including **Claude Code, Antigravity, Codex, Cursor, and DeepSeek Harness**.

```bash
uvx --from agent-autofill agent-autofill plugin-setup --all
```

Setup prints each client's MCP config path and vault pairing status. For Claude Code it uses the user-scoped `~/.claude.json`. For Codex and Cursor it merges the server into `~/.codex/config.toml` and `~/.cursor/mcp.json`. If your client hasn't created a config directory yet, select it explicitly, for example with `plugin-setup --codex`.

```text
Agent Autofill demo: ready
Passed: Read an approved profile field through the agent tool
Passed: Deliver a login through a one-time browser handoff
Passed: Revoke the agent and verify the next read is denied
```

<details>
<summary><strong>More install options</strong> (1-prompt agent setup, per-client flags, <code>faster-mac-use</code> bundle, <code>skills.sh</code>, <code>uv tool</code>)</summary>

**Paste 1 prompt into Claude Code, Antigravity, Codex, or Cursor:**

```text
Install Agent Autofill (https://github.com/lifan-builds/agent-autofill) by running `uvx --from agent-autofill agent-autofill plugin-setup --all`, verify with `uvx agent-autofill demo`, and walk me through review-first Chrome autofill seeding without saving anything until I approve.
```

**Or target a specific client / bundle in your terminal:**

```bash
# Antigravity (native plugin + skill + Keychain-paired MCP server):
uvx --from agent-autofill agent-autofill plugin-setup --antigravity

# Register MCP and install the skill for one client (--claude, --codex, --cursor, or --dsh)
uvx --from agent-autofill agent-autofill plugin-setup --claude

# Unified 'Agent Hands + Vault' bundle (faster-mac-use background Chrome/AX + Agent Autofill):
uvx --from faster-mac-use fmu setup --antigravity --with-autofill

# Skills-only via skills.sh, or persistent CLI install + explicit MCP config write:
npx skills add lifan-builds/agent-autofill
uv tool install agent-autofill && agent-autofill start && agent-autofill mcp-install --client claude --write
```

</details>

> Using Agent Autofill in your local agent workflow? [Star the repo](https://github.com/lifan-builds/agent-autofill) to follow releases, or [open an issue](https://github.com/lifan-builds/agent-autofill/issues) with client, Linux/Windows, or evaluation-case requests.

<table>
<tr>
<td width="25%"><strong>0 plaintext passwords in chat</strong><br>Keychain-encrypted SQLite vault + one-time origin-bound extension fill handles + Chrome Password Manager dual-save verification.</td>
<td width="25%"><strong>0 Full Disk Access for 2FA</strong><br>One-time SMS/iMessage codes via <code>faster-mac-use</code> AX (no <code>chat.db</code> copy), plus read-only Gmail OAuth &amp; IMAP.</td>
<td width="25%"><strong>Native Rust option</strong><br>Optional <code>agent-autofill-rs</code> uses the same Fernet vault &amp; Keychain without migration and wipes secrets with <code>zeroize</code>.</td>
<td width="25%"><strong>One-command setup</strong><br>Pair the MCP server and skill across clients. Refresh installed skills when you upgrade.</td>
</tr>
</table>

<p align="center">
  <img src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/agent-autofill-hero.png" alt="A local encrypted information vault connecting a user, an autonomous agent, and secure form data" width="100%">
</p>

> Run `agent-autofill update --check` to check for a release. Run `agent-autofill update` to upgrade and refresh installed plugins and skills. Add `--no-setup` to skip that refresh. Homebrew users can run `brew upgrade agent-autofill`.

> **Platform:** macOS first (Keychain, Chrome intake, and zero-FDA Messages 2FA); Linux and Windows support are coming soon (core storage and tests run on Linux and Windows CI). Pair with [`faster-mac-use`](https://github.com/lifan-builds/faster-mac-use) (`fmu setup --antigravity --with-autofill`) for 1-turn `tab.prepareAutofill()` form metadata extraction, `@uid` pass-through in `match_form_fields`, and background Chrome/macOS execution that still pauses at Agent Autofill's external submission gate. Prefer to explore in a browser first? Open the zero-install [interactive synthetic demo](https://clifan.com/agent-autofill/demo/).

## Zero-plaintext password generation + Chrome dual-save

When an agent signs up or rotates a password, `generate_and_store_password` generates a Chrome-compatible strong password locally, encrypts it directly into your vault (`chrome_sync_status: "pending"`), and issues a one-time, origin-bound browser extension handle (`fill_mode="signup"`, `"password_change"`, or `"chrome_save"` with `dual_save_chrome=True`).

- **Zero plaintext exposure:** the generated password never enters MCP responses, agent transcripts, or audit logs.
- **Chrome Password Manager dual-save + verification:** the optional browser extension fills `new-password` / confirmation fields (or stores directly on any matching-origin page via `chrome_save`) and invokes Chrome's native credential save prompt. Verify sync anytime with `agent-autofill chrome passwords-status`, and export any still-pending logins to an owner-only `0600` Chrome import CSV via `agent-autofill chrome passwords-export --confirm-export` when signing up without the extension.
- **Safe overwrite & rotation:** existing logins refuse silent clobbering (`overwrite=true` rotates and immediately invalidates any prior unconsumed fill handle).

## Zero-Full-Disk-Access Mac Messages 2FA

Most macOS Messages tools ask for **Full Disk Access** on your terminal or AI client, exposing `~/Library/Messages/chat.db` and other protected files. Agent Autofill reads incoming SMS and iMessage verification codes in the background using read-only [`faster-mac-use`](https://github.com/lifan-builds/faster-mac-use) (`fmu-ax`) Accessibility snapshots of `Messages.app` with **zero Full Disk Access, zero focus theft, and no `chat.db` copies**.

```bash
agent-autofill messages-add
agent-autofill messages-test
```

- **Origin-matched by default:** `request_messages_auth_code` matches Apple WebOTP (`@domain #code`), domain, or brand first; pass `sender` or `origin_policy="messages-read"` for generic short-code texts.
- **Transient response only:** extracted OTP codes are returned once to the requesting tool call and never written to logs or audit trails. Tapback reactions and calendar years (`1990`–`2099`) are filtered out automatically.
- **Works with SMS from your iPhone:** enable **iPhone Settings > Apps > Messages > Text Message Forwarding** and keep `Messages.app` running in the background. Passing an explicit `--database` path or `--backend db` keeps read-only `chat.db` support available when needed.

## Watch the 33-second product tour

[![Watch the 33-second Agent Autofill tour](https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/agent-autofill-tour.jpg)](https://github.com/lifan-builds/agent-autofill/blob/main/docs/assets/agent-autofill-tour.mp4)

**Chrome remembers your details. Your agent can reuse the ones you approve.**
[Watch or download the MP4](https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/assets/agent-autofill-tour.mp4), try the [interactive web demo](https://clifan.com/agent-autofill/demo/), or read [what each scene shows](https://github.com/lifan-builds/agent-autofill/blob/main/docs/product-tour.md). *(Illustrated tour with synthetic data, AI narration, and original music; not a live browser recording.)*

> [!IMPORTANT]
> Agent Autofill is information-only and local-first. The broker never drives a browser, sends outbound messages, or submits forms. Selected values returned to a cloud agent enter that provider's context; the acting agent must pause for fresh user confirmation immediately before any external submit, and financial information always requires confirmation.

## How the pieces fit

<p align="center">
  <img src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/agent-autofill-flow.svg" alt="Agent Autofill information flow from local sources through the encrypted vault to direct or optional extension delivery" width="100%">
</p>

```text
local sources (Chrome, Gmail/IMAP, Mac Messages)
        |
        v
encrypted broker (Keychain key, scopes, redaction, one-time OTP/handles)
   |         |                 \
Inbox    MCP stdio          optional Chrome extension
```

- **Broker:** validates scopes, matches metadata without exposing values, and owns one-time reads.
- **Inbox (`inbox-web`):** loopback-only, read-only inventory and grant health view (`What is stored?` and `What needs attention?`).
- **MCP transport (`agent-autofill-server`):** authenticated local JSON-lines stdio server. Keychain-paired local services use their trusted local identity for read paths and reviewed writes; older or remote clients use explicit short-lived grants.
- **Optional extension:** consumes an origin-bound credential handle locally so passwords never enter agent input.

## LLM-guided record matching

Forms do not need a hard-coded profile schema. The acting agent sends only visible field metadata to `match_form_fields`, and Agent Autofill returns a ranked, value-free table:

| Step | What happens | Agent behavior |
| --- | --- | --- |
| **Rank** | Candidate records are scored by label meaning, Chrome field semantics, and value-free learned mappings. | Try the first high-confidence row. |
| **Clarify** | Tied or missing rows include one focused `question` (such as which saved address to use). | Use page context first; ask the user only when ambiguous. |
| **Remember** | After confirmation or correction, `record_form_mapping_feedback` stores only field IDs, origin, purpose, and outcome. | Put that choice first next time. |

No profile value is sent merely to rank candidates, and matching never approves external submission.

## Three safe agent workflows

Start with the [Agent Autofill skill](https://github.com/lifan-builds/agent-autofill/blob/main/.agents/skills/agent-autofill/SKILL.md) (with on-demand references for [form memory](https://github.com/lifan-builds/agent-autofill/blob/main/.agents/skills/agent-autofill/references/form-memory.md), [Chrome intake](https://github.com/lifan-builds/agent-autofill/blob/main/.agents/skills/agent-autofill/references/chrome-intake.md), and the [Chrome seed onboarding guide](https://github.com/lifan-builds/agent-autofill/blob/main/docs/chrome-seed-onboarding.md)).

| Workflow | What the agent does | User control and boundary |
| --- | --- | --- |
| **1. Use saved data** | Match metadata first (`list_credentials` with optional `username_hint`, semantic group resolution, `match_form_fields`), then request only fields needed for the current origin and purpose. | Values stay transient. Credential delivery is explicitly `direct` or `extension`; OTPs are one-time reads. Fresh confirmation before external submit, purchase, or account change. |
| **2. Propose new saved entries** | Turn a user-supplied or verified stable value into a structured add/update proposal with sensitivity, scope, and confidence. | Nothing is written until the user approves exact rows. Passwords, full payment values, tokens, and OTPs never enter profile proposals; newly created website logins default to reviewed dual-save. |
| **3. Import from Chrome** | Read structured autofill names, contacts, and addresses from a selected local Chrome profile, keeping source groups separate. | Local and read-only snapshots. Saved-password import (macOS v10/v11) is a separate local-only opt-in; v20/App-Bound Encryption and passkeys stop safely. |

When a form asks for a field that is not saved yet, the acting agent asks once in context — **use once**, **save to Agent Autofill**, or **skip** — showing one compact confirmation card so saving the reusable record and its narrow write scope happens in a single approval without approving form submission.

## Choose your delivery mode

Agent Autofill supports two explicit ways to deliver a website credential. Direct CLI/MCP delivery is the default; the Chrome extension is optional.

| Mode | What crosses into agent input | Choose it when |
| --- | --- | --- |
| **Direct** | Only approved selected fields | The acting agent is allowed to handle the value and complete the step. |
| **Optional extension bridge** | A short-lived, origin-bound handle; the password stays out of agent input | You want lower-exposure local password delivery after reviewing the grant. |

```bash
# 1. Inspect credential metadata without returning passwords
agent-autofill --db ~/.agent-autofill.sqlite3 \
  credentials list --target-origin https://example.test

# 2. Grant site access with an explicit delivery mode
agent-autofill --db ~/.agent-autofill.sqlite3 \
  grant-site agent-1 https://example.test "account setup" --delivery direct

# 3. Optional: start the local bridge and follow the printed Chrome installation steps
agent-autofill --db ~/.agent-autofill.sqlite3 fill-server
```

**Install the optional Chrome extension (no git clone needed):**
1. Download and unzip [`agent-autofill-chrome-extension.zip`](https://github.com/lifan-builds/agent-autofill/releases/latest/download/agent-autofill-chrome-extension.zip) from the latest GitHub Release.
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked**, and select the unzipped folder.
3. Start `agent-autofill fill-server`, open **Pair this browser session** in the popup, and run `agent-autofill pair-browser --agent-id <agent> --extension-id <id>`.

Configure form-submission confirmation (`always` by default; `non-financial` allowed for ordinary forms, while financial forms always require confirmation):

```bash
agent-autofill --db ~/.agent-autofill.sqlite3 policy form-submission --confirmation non-financial
agent-autofill --db ~/.agent-autofill.sqlite3 policy form-submission --json
```

## Security model

<p align="center">
  <img src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/security-model.svg" alt="Security model showing local sources entering an encrypted broker, then direct selected fields or an optional one-time extension handle" width="100%">
</p>

- SQLite values are encrypted with a key stored in the OS credential store (macOS Keychain).
- IMAP and OAuth connector secrets stay in Keychain — never in files, prompts, or environment variables.
- Local review and fill HTTP servers bind strictly to loopback (`127.0.0.1` / `localhost` / `::1`).
- Passwords, full payment numbers, security codes, mailbox tokens, message bodies, and OTPs never appear in logs, audits, listings, or diagnostics.

## What the local vault can remember

Synthetic examples of what you can store and how agents access it:

| Record | Example stored data (synthetic) | What an agent can request |
| --- | --- | --- |
| **Identity** | `legal_name`: "Synthetic Demo User"; `date_of_birth`: `1990-04-12`; phone; primary & backup email | Only named fields for one origin and purpose |
| **Addresses** | Separate reviewed groups for home (`100 Demo Way`, `98101`) and shipping | A selected address group or individual fields, with provenance |
| **Preferences** | Organization, dietary preference, accessibility preference, stable form answers | Named preference fields; asks when a form needs something new |
| **Website credential** | `example.test` username + encrypted password + optional note | Direct selected fields or a one-time origin-bound extension handoff |
| **Payment card** | Network, last four `4242`, expiration `05/2031`; encrypted card number & security code | Metadata matching first, then approved checkout fields only |
| **Email source** | Read-only IMAP or Gmail account (`owner@example.test`) | Scoped search/read, or one recent OTP via `request_auth_code` |
| **Mac Messages source** | Read-only macOS Messages via zero-FDA `faster-mac-use` AX (or explicit `chat.db`) | Origin-matched SMS/iMessage 2FA via `request_messages_auth_code`, plus scoped `list_conversations` / `search_messages` / `get_message` (no send/delete) |

Quick metadata CLI examples:

```bash
agent-autofill --db ~/.agent-autofill.sqlite3 email-match owner@example.test
agent-autofill --db ~/.agent-autofill.sqlite3 profile list --category identity --limit 20
agent-autofill --db ~/.agent-autofill.sqlite3 financial-records --kind payment_card --last4 1234
agent-autofill --db ~/.agent-autofill.sqlite3 grant-email codex email.otp owner@example.test --expires-in 600
```

## Example agent journeys

<details>
<summary><strong>6 end-to-end browser workflows Agent Autofill unlocks</strong> (hotel booking, job applications, 2FA account recovery, checkout, event registration, missing-field memory)</summary>

1. **Book a hotel without pasting a password or card number:** Match the saved login by exact origin, fill via a one-time extension handle (password stays out of the transcript), pull `legal_name` + billing address + live email or Mac Messages 2FA code, match the card by last four, and pause for mandatory financial confirmation before checkout.
2. **Complete a job application with scoped identity fields:** Approve only name, phone, email, address, and birthdate for one recruiting origin; pause on optional demographic questions instead of guessing; confirm before submitting.
3. **Recover a support portal with an email or SMS code:** Match the portal login, request one recent email OTP or zero-FDA Mac Messages code (`request_messages_auth_code`), enter the code, and stop at any password change or security consent.
4. **Check out online without standing grants:** Match shipping address and card hints under a short-lived checkout grant, keep unrelated cards/addresses local, and require mandatory financial confirmation before purchase.
5. **Register for an event from reusable profile memory:** Share only selected identity and preference fields (dietary, accessibility, org), fetch a verification code if prompted, and let the grant expire afterward.
6. **Save a new field mid-task without losing flow:** When a form asks for an unsaved field like company name, the agent offers **use once**, **save to Agent Autofill**, or **skip** in one compact card, persists approved records via `write_records`, and still pauses at the final submission gate.

</details>

## Setup, CLI, and MCP configuration

Install with `uv` or `pipx` (or editable `python3 -m pip install -e .` for contributors):

```bash
uv tool install agent-autofill      # or: pipx install agent-autofill
```

### First run on macOS

Run `agent-autofill start` to choose a demo, a local vault or the web guide
before opening Keychain or SQLite. You can also go straight to a task.

| Goal | Command |
| --- | --- |
| Try synthetic data in memory | `agent-autofill start --mode demo` |
| Check permissions in the local setup guide | `agent-autofill start --web` |
| Configure the encrypted vault and review Chrome imports | `agent-autofill start --mode vault` |
| Check whether a saved login is ready to use | `agent-autofill doctor --strict --task login` |

Open the private `/setup` link printed by `start --web`. The page checks
readiness without prompting. Choose a task to see what it needs. For Messages,
the default uses Messages.app and faster-mac-use Accessibility. Only direct
`chat.db` access under Advanced needs Full Disk Access.

Both Python and Rust support `doctor --strict`. It exits nonzero when the
selected task needs attention. Replace `login` with `profile`, `email` or
`messages` to check another task.

### What changed in v0.3.4

- MCP clients start with [ten tools and a router](#find-an-mcp-operation).
  Use `--profile full` if your client approves each of the 31 tools by name.
- Setup and diagnostics share ten permission states. Unattended MCP requests
  fail promptly if macOS requires Keychain interaction. If you see
  `blocked_os_auth`, [check the exact executable](https://github.com/lifan-builds/agent-autofill/blob/main/docs/troubleshooting.md#keychain-is-unavailable)
  before trying again.
- Review Chrome rows before importing. Safe Storage allows 60 seconds for
  consent and rejects unsupported v20 passwords. Password changes now check
  Chrome sync. Profile review checks for edits before saving your decision.
- Updates are explicit. Run `agent-autofill update --check` to check and
  `agent-autofill update` to upgrade. After a native binary replacement the
  running server finishes its response and exits. Restart it in your MCP client.
- [Release notes](https://github.com/lifan-builds/agent-autofill/blob/main/CHANGELOG.md#034) cover client registration, macOS ad hoc
  signing, cross-platform CI with Rust tests on macOS, automated version
  updates and the Homebrew formula's PyPI checksum.

### Inspect and connect a vault

Inspect your vault before connecting an agent:

```bash
agent-autofill --db ~/.agent-autofill.sqlite3 init
agent-autofill --db ~/.agent-autofill.sqlite3 quickstart   # value-free readiness summary
agent-autofill --db ~/.agent-autofill.sqlite3 inbox-web    # loopback read-only review page
agent-autofill --db ~/.agent-autofill.sqlite3 setup        # guided identity & connector setup
agent-autofill --db ~/.agent-autofill.sqlite3 doctor       # Keychain, source, Messages & grant checks
agent-autofill update                                      # upgrade package and resync installed plugins/skills
```

Preview the MCP config before writing (`mcp-install` pairs a local service identity in Keychain):

```bash
agent-autofill mcp-install --client cursor
```

```json
{
  "mcpServers": {
    "agent-autofill": {
      "command": "agent-autofill-server",
      "args": ["--service", "cursor"]
    }
  }
}
```

### Find an MCP operation

Core lists 13 operations and the `autofill_tools` router. Call `get_task_context`,
`write_records` and `request_otp` directly. To discover any of the 31 operations,
pass one of these argument sets to `autofill_tools`.

| Goal | Arguments |
| --- | --- |
| List names | `{"action":"list"}` |
| Inspect a schema | `{"action":"describe","name":"write_records"}` |
| Run a metadata query | `{"action":"call","name":"list_profile_groups","arguments":{}}` |

Discovery works before the vault opens. Calls use the same identity, grants and confirmation
checks as direct calls. Treat the router as write-capable when configuring client approvals.
For clients that need all original tool names or per-tool approval rules, append
`--profile full` to `agent-autofill-server`, `agent-autofill serve` or `agent-autofill-rs serve`
and reconnect. Keep the existing service and database settings.

### Native Rust MCP server (`agent-autofill-rs`)

[Build Rust and compare startup locally](https://github.com/lifan-builds/agent-autofill/blob/main/rust/README.md#build-and-verify). Launch times vary by command and machine. To use Rust, point your MCP client to the built `agent-autofill-rs` binary with `serve --service <client>`, keeping your existing service name.

Rust supports all 31 tools, Gmail OAuth, IMAP, Messages and the loopback `fill-server`. It shares the encrypted vault and macOS Keychain with Python. Keep the Python CLI for interactive setup and Chrome intake.

### Sign-in codes and local handoff

Call `request_otp` with `target_origin` and `purpose`. Add `recipient` to select an inbox.
The broker checks a saved authenticator first, then polls Messages and email for up to
15 seconds. Set `wait_seconds` from 0 to 30. A passkey hint means the user can continue
in the system prompt.

```sh
agent-autofill credentials add-totp --credential-id ID
agent-autofill otp-alias add --origin https://site.test --sender-domain mail.test
agent-autofill otp-alias list
```

Enter the authenticator URI or Base32 key at the hidden prompt. Save only confirmed sender
domains or SMS brands (`--brand`). With a compatible local browser client, use `delivery="fmu"`
for credentials, payment fields or codes. The native broker returns a one-use handle valid
for 60 seconds on the exact origin. Direct delivery returns the requested values to the caller.

## Documentation map

Start at the [docs hub](https://github.com/lifan-builds/agent-autofill/blob/main/docs/index.md), or jump to a specific guide:

| I want to… | Read |
| --- | --- |
| Install and complete my first safe run | [Getting started](https://github.com/lifan-builds/agent-autofill/blob/main/docs/getting-started.md) |
| Seed autofill and optionally saved passwords from Chrome | [Chrome seed onboarding](https://github.com/lifan-builds/agent-autofill/blob/main/docs/chrome-seed-onboarding.md) |
| Understand direct versus extension delivery | [Access modes](https://github.com/lifan-builds/agent-autofill/blob/main/docs/access-modes.md) |
| Find the right command | [CLI cookbook](https://github.com/lifan-builds/agent-autofill/blob/main/docs/cli.md) |
| Recover from Keychain, Chrome, Messages, or bridge issues | [Troubleshooting](https://github.com/lifan-builds/agent-autofill/blob/main/docs/troubleshooting.md) |
| Understand the architecture and MCP surface | [Architecture and operator guide](https://github.com/lifan-builds/agent-autofill/blob/main/docs/agent-autofill.md) |
| Check platform and feature coverage | [Support matrix](https://github.com/lifan-builds/agent-autofill/blob/main/docs/support-matrix.md) |
| Add code safely | [Package guide](https://github.com/lifan-builds/agent-autofill/blob/main/agent_autofill/README.md) |
| Use the optional Chrome extension | [Extension guide](https://github.com/lifan-builds/agent-autofill/blob/main/browser_extension/README.md) |
| Run form-filling scenarios | [Evaluation set](https://github.com/lifan-builds/agent-autofill/blob/main/evals/form_filling/README.md) |

## Development

```bash
python3 -m pytest -q tests
node --test tests/agent_autofill/*.test.cjs
ruff check agent_autofill tests
mypy agent_autofill
python3 -m compileall -q agent_autofill tests
(cd rust && cargo test && cargo clippy --all-targets -- -D warnings)
git diff --check
```

Cross-layer synthetic smoke test (memory-only; never touches Keychain, vault, browser, mail, or Messages):

```bash
python3 -m pytest -q tests/agent_autofill/test_workflows_e2e.py
```

Read the [support matrix](https://github.com/lifan-builds/agent-autofill/blob/main/docs/support-matrix.md) before integrating, and use [SECURITY.md](https://github.com/lifan-builds/agent-autofill/blob/main/SECURITY.md) for responsible vulnerability reports. Use synthetic values only in tests, fixtures, screenshots, and documentation.

<p align="center">
  <strong>✦ Remember once. Reuse safely. Keep control. ✦</strong><br>
  If Agent Autofill saves you time on local agent workflows, consider starring the repo or sharing an evaluation case.
</p>

<!-- mcp-name: io.github.lifan-builds/agent-autofill -->

## Community

Thanks to the [LINUX DO](https://linux.do) open-source developer community for discussions and feedback.

## License & Trademarks

- **Core engine, CLI, Python & Rust MCP servers, and Chrome extension:** Open source under [AGPL-3.0-only](https://github.com/lifan-builds/agent-autofill/blob/main/LICENSE), with Section 7 attribution terms in [ATTRIBUTION.md](https://github.com/lifan-builds/agent-autofill/blob/main/ATTRIBUTION.md) and [NOTICE](https://github.com/lifan-builds/agent-autofill/blob/main/NOTICE). Running the local broker on your own machine has zero copyleft obligations; **hosting or operating a modified or network-accessible version for other users triggers AGPL-3.0 Section 13** (you must prominently offer the Complete Corresponding Source under `AGPL-3.0-only` and retain all attribution notices).
- **Agent Skill (`.agents/skills/agent-autofill/` and `agent_autofill/bundle/skills/agent-autofill/`):** Skill instructions and references are licensed under the [MIT License](https://github.com/lifan-builds/agent-autofill/blob/main/.agents/skills/agent-autofill/LICENSE) (all engine, MCP, extension, and script code remains `AGPL-3.0-only`).
- **Trademarks:** See [TRADEMARKS.md](https://github.com/lifan-builds/agent-autofill/blob/main/TRADEMARKS.md). Copies and modified versions must keep this attribution in their README and `--version` / About / MCP `serverInfo` output, mark their changes, and may not use the `Agent Autofill`, `agent-autofill`, or `lifan-builds` marks:

> Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill)

Copyright © 2026 [lifan-builds](https://github.com/lifan-builds). Pull requests are welcome under [CONTRIBUTING.md](https://github.com/lifan-builds/agent-autofill/blob/main/CONTRIBUTING.md) with a one-time [CLA](https://github.com/lifan-builds/agent-autofill/blob/main/CLA.md). For licensing outside AGPL, open an issue.
