# Chrome Web Store listing pack

Prepared for owner review before external upload. This listing has **not** been submitted to the Chrome Web Store.

## Store listing fields

- **Name:** `Agent Autofill`
- **Short description (111 / 132 chars):**
  `Fill approved logins from your local Agent Autofill vault on the matching site. You review and submit the form.`
- **Category:** Productivity (or Developer Tools)
- **Language:** English
- **Homepage URL:** `https://clifan.com/agent-autofill/`
- **Privacy Policy URL:** `https://github.com/lifan-builds/agent-autofill/blob/main/docs/chrome-web-store-privacy.md`
- **Support URL:** `https://github.com/lifan-builds/agent-autofill/issues`

## Single purpose

Fill user-approved website credentials locally from the Agent Autofill broker on the matching active tab while keeping passwords out of AI agent chat and remote services.

## Full description

Agent Autofill is the local Chrome bridge for the open-source Agent Autofill broker. When an AI agent needs to sign in to a site you approved, the agent receives only a scoped, one-time bridge handle—never your plaintext password.

Open the Agent Autofill popup on the matching site, review the approved request (account label, agent, and purpose), and click **Fill selected login**. The extension verifies the exact page origin and fills the login fields locally. It never navigates, clicks submit, or transmits credentials off your computer. You review the populated form and submit it yourself.

**Privacy & security by design**
- **Zero-plaintext local storage:** Your vault is encrypted locally using your OS Keychain. Passwords never enter agent chat or model context.
- **Loopback-only bridge:** The extension talks exclusively to `127.0.0.1:8766` or `localhost:8766` on your own machine—zero cloud APIs, zero analytics, zero telemetry.
- **Session-scoped pairing:** Pairing codes live only in Chrome session memory for up to 8 hours and clear when the browser closes or when you click **Forget pairing on this browser**.
- **Minimal permissions:** Only inspects the active tab when you click the extension icon.

**Quick start**
1. Install Agent Autofill (`pipx install agent-autofill` or `uv tool install agent-autofill`) and run `agent-autofill init`.
2. Start the local bridge with `agent-autofill fill-server`.
3. Open **Pair this browser session** in the popup and run the displayed `agent-autofill pair-browser` command.
4. On any approved sign-in page, open the popup, select the request, and click **Fill selected login**.

## Permission justifications (CWS Privacy tab)

- **`activeTab`**: Needed to read the current tab's origin and inspect visible login input controls only after the user explicitly opens the extension popup. Avoids requesting persistent broad host or `tabs` permissions.
- **`scripting`**: Needed to inject the local field detector (`login_fields.js`) and fill the approved username/password controls into the active tab only after the user clicks **Fill selected login**.
- **`storage`**: Needed to store non-sensitive local preferences (`bridgeUrl` and `agentId`) in `chrome.storage.local` and the ephemeral browser-session pairing token and delivery receipt in `chrome.storage.session`. Passwords and one-time handles are never persisted.
- **`host_permissions` (`http://127.0.0.1:8766/*`, `http://localhost:8766/*`)**: Needed solely to communicate with the user's local Agent Autofill loopback fill server on the same machine. No remote hosts or `<all_urls>` access are requested.
- **Remote code**: **No, I am not using remote code.** All HTML, CSS, and JavaScript are statically bundled inside the extension zip archive.

## Data usage disclosures (CWS Privacy Practices tab)

- Does the extension collect or transmit user data off-device? **No.** All requests stay on loopback (`127.0.0.1:8766` / `localhost:8766`).
- Certifications:
  - I do not sell or transfer user data to third parties, outside of the approved use cases.
  - I do not use or transfer user data for purposes that are unrelated to the item's single purpose.
  - I do not use or transfer user data to determine creditworthiness or for lending purposes.

## Verified build & store assets

- **Extension icon (128x128 PNG):** `browser_extension/icons/128.png`
- **Store screenshot (1280x800 PNG):** `docs/cws-assets/store-screenshot-01.png`
- **Reproducible upload archive:** Run `python3 scripts/package_cws.py` -> `dist/agent-autofill-<version>.zip`
