# Agent Autofill Chrome extension privacy policy

**Effective date: 2026-12-28**

Agent Autofill is a local Chrome extension for the Agent Autofill broker. The extension has no analytics, advertising, tracking, or remote service, and transmits zero data off your computer.

## Local zero-plaintext storage

Credentials, profile fields, and connector secrets are stored locally in the user's Agent Autofill SQLite vault, encrypted at rest with a key managed by the operating-system credential store (macOS Login Keychain). Passwords and one-time codes are never written to plaintext disk files by Agent Autofill and are never returned into AI agent chat or model context during extension delivery.

## Extension data handling and zero remote transmission

When you open the extension popup, it reads only the active tab's origin (scheme, host, and port) and sends that origin together with the session pairing code exclusively to the local Agent Autofill fill server running on the same computer (`http://127.0.0.1:8766` or `http://localhost:8766`). No requests are ever sent to remote servers, cloud APIs, analytics endpoints, or developer infrastructure.

The local broker returns only approved, exact-origin-bound fill requests. When you explicitly choose a request and click **Fill selected login**, the extension delivers the credential to the matching login controls on that active tab. It never navigates, clicks buttons, submits forms, or reads browsing history. Review the populated form and submit it yourself.

## Browser storage

- `chrome.storage.local` stores only your local bridge URL (`http://127.0.0.1:8766`) and agent identifier on this device.
- `chrome.storage.session` holds the ephemeral browser-session pairing code and per-tab delivery receipt in memory only. Both are cleared automatically when Chrome restarts or immediately when you click **Forget pairing on this browser**.
- Passwords and one-time handles are never persisted by the extension. If you approve a request that saves a credential to Chrome Password Manager, Chrome's own browser and account settings govern saving and syncing.

## Permissions

- `activeTab` — inspect the active tab's origin and login controls only after you open the popup.
- `scripting` — populate the approved login fields in the active tab after you select an approved request.
- `storage` — persist the local bridge URL and agent identifier in `chrome.storage.local` and the ephemeral pairing token in `chrome.storage.session`.
- `http://127.0.0.1:8766/*` and `http://localhost:8766/*` — communicate exclusively with the local Agent Autofill fill server on loopback; no remote hosts are permitted.
- No remote code is loaded or executed; all JavaScript is bundled in the extension package.

## Deletion and contact

Click **Forget pairing on this browser** in the popup to clear the session pairing code immediately, or remove the extension from Chrome to delete all extension storage. For vault retention and deletion, remove the local SQLite database and Keychain entry on your device. For privacy questions, contact [Lifan Builds](mailto:lifan.builds@gmail.com).
