# Agent Autofill optional bridge

For the synthetic installed-browser validation steps, see
[the extension smoke check](../docs/extension-smoke-check.md).

> **Platform:** macOS first. Linux and Windows support are coming soon.

The Agent Autofill dashboard is read-only, and the CLI/MCP path is the
canonical agent-facing interface. This optional Chrome component is only a
local transport helper for the lower-exposure credential mode; it is not a
second dashboard or a general form-filling UI.

1. Install Agent Autofill with `uv tool install .` (or `pipx install .`) from
   the repository root, then start the loopback bridge:

   ```bash
   agent-autofill \
     --db ~/.agent-autofill.sqlite3 fill-server
   ```

2. Follow the installation instructions printed by `fill-server`. You can
   also see them with `agent-autofill fill-server --help`.
3. Open **Pair this browser session** in the popup and generate a pairing code.
   Run the displayed `agent-autofill pair-browser --agent-id YOUR_AGENT_ID
   --extension-id EXTENSION_ID` command, using the same database as the bridge.
   Paste the pairing code into its hidden terminal prompt, never into chat or
   command-line arguments. Pairing permits discovery of that agent's already
   approved login requests for eight hours. It creates no new credential grant.
4. On the target page, select **Refresh requests**, choose the account and
   purpose, and select **Fill selected login**. The agent still requests
   extension delivery through CLI/MCP; routine handle copying is unnecessary.
   Pairing is required for every fill, including fills with a manual handle.

The pairing secret exists only in Chrome's extension session memory; the
broker stores an encrypted verifier. Restarting the browser or selecting
**Forget pairing on this browser** removes the local secret. Pair again to
replace the server verifier, or revoke the agent to stop its pending requests.
No pairing secret or handoff is saved in extension persistent storage.

The approved exact-origin and purpose grant is the consent boundary. The
one-time handle is a scoped verification handoff, not a reusable verification
link or proof that the site accepted the value. Review the populated page and
submit it yourself.

For a login, the extension checks for a visible, unambiguous existing-account
form before consuming a handle, then verifies origin and fields again at
delivery. Signup and password changes require a matching new-password
request. On a username-first page, a paired request fills only the username and leaves the
handle unused. At the password step, refresh requests and select the same
request again. The extension checks the form again and skips the username.

Unused manual handles remain only in the open popup after preflight failures.
If the popup times out after delivery may have started, check the form before
continuing. Do not fill again or request a fresh handoff. The broker retains
unconsumed handoffs encrypted for paired discovery, rejects them after expiry,
and clears the handoff when consumed; they are never
included in audits or diagnostics. The extension never navigates, clicks, or
submits. Review the populated page before submitting.

## Privacy policy

Agent Autofill uses the active tab's URL to check the destination when you
open the popup. It sends the site origin (scheme, host and port) to the
Agent Autofill bridge on your computer to find approved requests. The
popup shows account labels, agents and purposes. When you choose **Fill**,
the extension checks the page's login controls and uses the paired bridge
to deliver credentials to that site. The password stays out of the agent's
response. Site scripts can read filled values before you submit.

For requests that include saving to Chrome, the extension passes the
credential to Chrome Password Manager. Your browser and account settings
govern saving and syncing. The extension sends no data to the developer
or analytics services and does not sell data or use it for advertising.

Chrome stores the agent ID and local bridge address on this device until
you change them or remove the extension. Pairing codes and delivery receipts
last only for the browser session. Use **Forget pairing on this browser**
to clear the pairing code sooner. The extension does not persist passwords
or one-time handles. See the [local broker privacy policy](https://clifan.com/agent-autofill/privacy.html)
for vault retention and deletion. For privacy questions, contact
[Lifan Builds](mailto:lifan.builds@gmail.com).
