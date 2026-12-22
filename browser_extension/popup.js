// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
const DEFAULT_BRIDGE_URL = "http://127.0.0.1:8766";
const agentInput = document.getElementById("agent");
const handleInput = document.getElementById("handle");
const bridgeInput = document.getElementById("bridge-url");
const originStatus = document.getElementById("origin");
const bridgeStatus = document.getElementById("bridge");
const status = document.getElementById("status");
const fillButton = document.getElementById("fill");
const refreshButton = document.getElementById("refresh");
const requestsInput = document.getElementById("requests");
const detail = document.getElementById("request-detail");
let pendingRequests = [];

let pageState = {tabId: null, origin: null, supported: false};
let bridgeReady = false;
let filling = false;
let refreshingRequests = false;
let healthRevision = 0;
const UNCERTAIN = "Delivery uncertain. Check the form before continuing. Do not fill again.";
const warningKey = tab => "deliveryWarning:" + tab;

// Browser-session receipts contain no credentials or reusable handles.
// A username-only step may still advance to the password step on this tab.
async function receiptKey(handle) {
  const bytes = new TextEncoder().encode("popup-delivery/v1:" + handle);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return "attempt:" + Array.from(hash, b => b.toString(16).padStart(2, "0")).join("");
}

async function withDeadline(promise, timeoutMs = 5000, controller) {
  let timer;
  try {
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        controller?.abort();
        reject(new Error("The browser did not respond."));
      }, timeoutMs);
    });
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

function selectedRequest() {
  return requestsInput.value === "" ? null : pendingRequests[Number(requestsInput.value)];
}

function updateFillButton() {
  const request = selectedRequest();
  const hasRequest = Boolean(request || (handleInput.value.trim() && agentInput.value.trim()));
  fillButton.disabled = filling || !bridgeReady || !pageState.supported || !hasRequest;
}

function setStatus(message, kind = "") {
  status.className = kind ? `status-message ${kind}` : "status-message";
  status.textContent = message;
}

function setElementStatus(element, message, kind = "") {
  // Keep the presentational class chosen by the popup markup. This lets the
  // status renderer work with both the compact `status-row` cards and older
  // `status-chip` markup without changing the bridge contract.
  const baseClass = element.classList.contains("status-row")
    ? "status-row"
    : element.classList.contains("status-chip")
      ? "status-chip"
      : "status-row";
  element.className = kind ? `${baseClass} ${kind}` : baseClass;
  element.textContent = message;
}

function normalizeBridgeUrl(value) {
  const candidate = String(value || "").trim();
  let parsed;
  try {
    parsed = new URL(candidate || DEFAULT_BRIDGE_URL);
  } catch (_) {
    throw new Error("Bridge URL is invalid. Use the loopback fill-server URL.");
  }
  if (
    parsed.protocol !== "http:" ||
    !["127.0.0.1", "localhost", "::1", "[::1]"].includes(parsed.hostname) ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error("Bridge URL must use an HTTP loopback address.");
  }
  return parsed.origin;
}

function storageGet(defaults) {
  if (!chrome.storage?.local) return Promise.resolve(defaults);
  return chrome.storage.local.get(defaults).catch(() => defaults);
}

function storageSet(values) {
  if (!chrome.storage?.local) return Promise.resolve();
  return chrome.storage.local.set(values).catch(() => undefined);
}

async function loadPreferences() {
  const values = await storageGet({agentId: "codex", bridgeUrl: DEFAULT_BRIDGE_URL});
  agentInput.value = typeof values.agentId === "string" ? values.agentId : "codex";
  try {
    bridgeInput.value = normalizeBridgeUrl(values.bridgeUrl);
  } catch (_) {
    bridgeInput.value = DEFAULT_BRIDGE_URL;
  }
}

function savePreferences() {
  const agentId = agentInput.value.trim();
  let bridgeUrl;
  try {
    bridgeUrl = normalizeBridgeUrl(bridgeInput.value);
  } catch (_) {
    return;
  }
  // Deliberately persist only nonsecret preferences. The one-time handle is
  // never passed to chrome.storage and is cleared in the fill finally block.
  void storageSet({agentId, bridgeUrl});
}

async function activeTabState() {
  const tabs = await chrome.tabs.query({active: true, currentWindow: true});
  const tab = tabs?.[0];
  if (!tab?.id || !tab.url) {
    return {tabId: null, origin: null, supported: false};
  }
  try {
    const parsed = new URL(tab.url);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return {tabId: tab.id, origin: null, supported: false};
    }
    return {tabId: tab.id, origin: parsed.origin, href: parsed.href, supported: true};
  } catch (_) {
    return {tabId: tab.id, origin: null, supported: false};
  }
}

function renderOrigin() {
  if (!pageState.supported) {
    setElementStatus(
      originStatus,
      "Active origin: unavailable (open an HTTP or HTTPS page)",
      "warn",
    );
    return;
  }
  setElementStatus(originStatus, `Active origin: ${pageState.origin}`, "ok");
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 1800) {
  const controller = new AbortController();
  const response = fetch(url, {...options, redirect: "error", signal: controller.signal});
  return withDeadline(response, timeoutMs, controller);
}

async function checkBridge(revision) {
  let bridgeUrl;
  try {
    bridgeUrl = normalizeBridgeUrl(bridgeInput.value);
    bridgeInput.value = bridgeUrl;
  } catch (error) {
    bridgeReady = false;
    setElementStatus(bridgeStatus, error.message, "error");
    fillButton.disabled = true;
    return false;
  }
  try {
    const response = await fetchWithTimeout(`${bridgeUrl}/v1/consume`, {
      method: "OPTIONS",
      mode: "cors",
    });
    if (revision !== healthRevision) return false;
    bridgeReady = response.status === 204 || response.ok;
    setElementStatus(
      bridgeStatus,
      bridgeReady
        ? `Bridge: available at ${bridgeUrl}`
        : `Bridge: returned HTTP ${response.status}`,
      bridgeReady ? "ok" : "warn",
    );
  } catch (_) {
    if (revision !== healthRevision) return false;
    bridgeReady = false;
    setElementStatus(
      bridgeStatus,
      `Bridge: unavailable at ${bridgeUrl}. Start the loopback fill-server, then refresh.`,
      "warn",
    );
  }
  updateFillButton();
  return bridgeReady;
}

async function refreshState() {
  if (filling) return;
  const revision = ++healthRevision;
  refreshButton.disabled = true;
  let uncertain = status.textContent === UNCERTAIN;
  if (!uncertain) setStatus("Checking local bridge and active origin…");
  try {
    const page = await activeTabState();
    const key = warningKey(page.tabId);
    uncertain = (await chrome.storage.session.get(key))[key];
    if (revision !== healthRevision) return;
    pageState = page;
    renderOrigin();
    await checkBridge(revision);
  } catch (_) {
    if (revision !== healthRevision) return;
    pageState = {tabId: null, origin: null, supported: false};
    renderOrigin();
    bridgeReady = false;
    fillButton.disabled = true;
    setElementStatus(bridgeStatus, "Bridge status could not be checked.", "warn");
  }
  if (revision !== healthRevision) return;
  refreshButton.disabled = false;
  if (uncertain) {
    setStatus(UNCERTAIN, "warn");
  } else if (!bridgeReady || !pageState.supported) {
    setStatus("Resolve the origin or bridge message above before consuming a handle.", "warn");
  } else {
    setStatus("");
  }
}

async function loginStep(tabId, documentId, args) {
  const target = documentId ? {tabId, documentIds: [documentId]} : {tabId};
  const results = await withDeadline(chrome.scripting.executeScript({target, func: loginPage, args}));
  const frame = results?.[0];
  if (!Array.isArray(results) || results.length !== 1 || frame?.frameId !== 0 || frame.error || !frame.documentId ||
      (documentId && frame.documentId !== documentId)) {
    throw new Error("The browser could not identify this document. No handle was consumed.");
  }
  return {...frame.result, documentId: frame.documentId};
}

async function refreshRequests() {
  if (refreshingRequests || filling) return;
  refreshingRequests = true;
  let verifying = false;
  try {
    pendingRequests = [];
    requestsInput.replaceChildren(new Option("Select an approved request", ""));
    detail.textContent = "";
    await refreshState();
    if (!bridgeReady || !pageState.supported) return;
    const warning = warningKey(pageState.tabId);
    const session = await chrome.storage.session.get(["pairingToken", "savedSignIn", warning]);
    const {pairingToken, savedSignIn} = session;
    if (!pairingToken) { detail.textContent = "Pair this browser session to load pending requests and fill handles."; return; }
    if (savedSignIn?.started && savedSignIn.tab === pageState.tabId) {
      setStatus(UNCERTAIN, "warn");
      return;
    }
    if (!session[warning] && savedSignIn && savedSignIn.tab === pageState.tabId) {
      // Keep Forget able to cancel, even from a reopened popup. A started
      // attempt is never automatically retried after an interrupted reply.
      await chrome.storage.session.set({savedSignIn: {...savedSignIn, started: true}, [warning]: true});
      verifying = true;
      setStatus("Checking verification delivery…");
      const result = await continueSavedSignIn(savedSignIn, pairingToken);
      const current = await chrome.storage.session.get("savedSignIn");
      if (current.savedSignIn?.transaction !== savedSignIn.transaction) return;
      await chrome.storage.session.remove("savedSignIn");
      if (result !== "indeterminate") await chrome.storage.session.remove(warning);
      const confirmed = result === "filled";
      setStatus(confirmed ? "Verification filled. Review before submitting."
        : result === "indeterminate" ? UNCERTAIN
        : "Verification needs your attention.", confirmed ? "ok" : "warn");
      return;
    }
    const response = await fetchWithTimeout(`${normalizeBridgeUrl(bridgeInput.value)}/v1/pending`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({pairing_token: pairingToken, target_origin: pageState.origin}),
    });
    const body = await withDeadline(response.json());
    if (!response.ok) throw new Error();
    const requests = body.requests || [];
    const keys = await Promise.all(requests.map(request => receiptKey(request.handle)));
    const previous = await chrome.storage.session.get(keys);
    pendingRequests = requests.filter((_, i) => !previous[keys[i]] || previous[keys[i]].usernameTab === pageState.tabId);
    pendingRequests.forEach((request, index) => {
      const modeTag = request.fill_mode === "signup"
        ? " · new password"
        : request.fill_mode === "password_change"
          ? " · password change"
          : request.fill_mode === "chrome_save"
            ? " · save to Chrome"
            : "";
      requestsInput.add(new Option(`${request.label} · ${request.agent_id} · ${request.purpose}${modeTag}`, String(index)));
    });
    detail.textContent = pendingRequests.length ? "Choose the account and purpose you approved." : "No current requests for this site.";
  } catch {
    if (verifying) setStatus(UNCERTAIN, "warn");
    else if (status.textContent !== UNCERTAIN) setStatus("Could not load approved requests.", "error");
  } finally {
    refreshingRequests = false;
    updateFillButton();
  }
}

document.getElementById("refresh-requests").addEventListener("click", refreshRequests);
requestsInput.addEventListener("change", () => {
  const request = pendingRequests[Number(requestsInput.value)];
  detail.textContent = requestsInput.value !== "" && request
    ? `${request.target_origin} · ${request.purpose} · one use · expires ${new Date(request.expires_at).toLocaleTimeString()}` : "";
  updateFillButton();
});
async function forgetPairing() {
  const {pairingToken, savedSignIn} = await chrome.storage.session.get(["pairingToken", "savedSignIn"]);
  await chrome.storage.session.remove(["pairingToken", "savedSignIn"]);
  if (savedSignIn && pairingToken) {
    const reply = await signInExchange(savedSignIn, pairingToken, {action: "cancel", reason: "refused"})
      .catch(() => null);
    const canceled = reply?.status === "refused";
    if (canceled) await chrome.storage.session.remove(warningKey(savedSignIn.tab));
    else await chrome.storage.session.set({[warningKey(savedSignIn.tab)]: true});
    setStatus(canceled ? "Verification canceled." : UNCERTAIN, "warn");
  }
}

document.getElementById("pair").addEventListener("click", async () => {
  await forgetPairing();
  const token = [...crypto.getRandomValues(new Uint8Array(32))].map(x => x.toString(16).padStart(2, "0")).join("");
  await chrome.storage.session.set({pairingToken: token});
  document.getElementById("pairing-code").value = token;
  document.getElementById("pair-command").textContent = `Run agent-autofill pair-browser --agent-id YOUR_AGENT_ID --extension-id ${chrome.runtime.id}, then paste the code into its hidden prompt.`;
});
document.getElementById("forget-pairing").addEventListener("click", async () => {
  await forgetPairing();
  document.getElementById("pairing-code").value = "";
  pendingRequests = [];
  requestsInput.replaceChildren(new Option("Browser pairing forgotten", ""));
  detail.textContent = "";
  updateFillButton();
});

agentInput.addEventListener("input", () => { savePreferences(); updateFillButton(); });
handleInput.addEventListener("input", updateFillButton);
bridgeInput.addEventListener("change", () => {
  savePreferences();
  if (!refreshingRequests) void refreshState();
});
refreshButton.addEventListener("click", () => {
  if (!refreshingRequests) void refreshState();
});

fillButton.addEventListener("click", async () => {
  if (filling || refreshingRequests) return;
  const selected = selectedRequest();
  const handle = selected?.handle || handleInput.value;
  const agentId = selected?.agent_id || agentInput.value.trim();
  let started = false;
  const uncertain = () => setStatus(UNCERTAIN, "warn");
  if (!handle || !agentId) {
    setStatus("Choose an approved request, or enter an agent ID and one-time handle under the manual option.", "warn");
    return;
  }
  savePreferences();
  filling = true;
  // A health check started before this selection no longer owns the popup.
  const revision = ++healthRevision;
  refreshButton.disabled = true;
  fillButton.disabled = true;
  setStatus("Checking the active origin before consuming the handle…");
  try {
    const checkedPage = await activeTabState();
    const targetOrigin = checkedPage.origin;
    pageState = checkedPage;
    renderOrigin();
    const tab = checkedPage.tabId;
    const warning = warningKey(tab);
    const key = await receiptKey(handle);
    const session = await chrome.storage.session.get(["pairingToken", key, warning]);
    if (session[key] && session[key].usernameTab !== tab) {
      started = true;
      setStatus(session[warning] ? UNCERTAIN : "This request was already used. Check the form.", "warn");
      return;
    }
    if (selected && selected.target_origin !== targetOrigin) {
      throw new Error("The selected request belongs to another site. Refresh requests. No handle was consumed.");
    }
    if (selected && (!Number.isFinite(Date.parse(selected.expires_at)) || Date.parse(selected.expires_at) <= Date.now())) {
      throw new Error("This request expired. Ask your agent for a new request, then refresh. No fields were filled.");
    }
    if (!checkedPage.supported) {
      throw new Error("Open the supported HTTPS page before consuming the handle.");
    }
    if (!(await checkBridge(revision))) {
      throw new Error("The loopback bridge is unavailable; no handle was consumed.");
    }
    const bridgeUrl = normalizeBridgeUrl(bridgeInput.value);
    const requestedFillMode = selected?.fill_mode || "login";
    const isChromeSaveMode = requestedFillMode === "chrome_save";
    const isNewPasswordMode = requestedFillMode === "signup" || requestedFillMode === "password_change";
    const prior = session[key];
    const options = {attempt: crypto.randomUUID(), fillMode: requestedFillMode, skipUsername: Boolean(prior)};
    if (prior) options.usernameAttempt = prior.attempt;
    const preflight = await loginStep(tab, null, ["check", targetOrigin, null, null, options]);
    if (prior && (preflight.state === "changed" ||
        (preflight.newPage && preflight.documentId === prior.documentId))) {
      started = true;
      await chrome.storage.session.set({[key]: "used", [warning]: true});
      return uncertain();
    }
    if (preflight.state === "authenticated") {
      setStatus("Already signed in. Check the active account.", "ok");
      return;
    }
    if (["google_sso", "apple_sso", "login_sso_only"].includes(preflight.state)) {
      setStatus("Continue with the sign-in provider on the page.", "ok");
      return;
    }
    if (preflight.state === "otp_challenge") {
      setStatus("Continue with the verification code on the page.", "ok");
      return;
    }
    const usernameOnly = preflight.state === "username";
    const expectedPasswordState = isChromeSaveMode
      ? "chrome_save"
      : isNewPasswordMode
        ? "signup_password"
        : "password";
    if (!usernameOnly && preflight.state !== expectedPasswordState) {
      if (prior && requestedFillMode === "login") {
        setStatus("Check the form before continuing. No password was sent.", "warn");
        return;
      }
      throw new Error(
        isChromeSaveMode
          ? "Open any page on the matching origin to save this credential to Chrome Password Manager. No handle was consumed."
          : isNewPasswordMode
            ? `New-password fields are ${preflight.state || "unavailable"}. Open the signup or password-change form and retry. No handle was consumed.`
            : `Login fields are ${preflight.state || "unavailable"}. Open a single existing-account login form and retry. No handle was consumed.`,
      );
    }
    const {pairingToken} = session;
    if (!pairingToken) {
      throw new Error("Pair this browser session before filling. No handle was consumed.");
    }
    if (usernameOnly && (!selected?.username || session[key])) {
      setStatus("Check the username on the site and continue to the password step. No handle was consumed.", "warn");
      return;
    }
    const current = async () => {
      const pairing = await chrome.storage.session.get("pairingToken");
      const page = await activeTabState();
      return pairing.pairingToken === pairingToken && page.tabId === tab && page.href === checkedPage.href &&
        (!selected || Date.parse(selected.expires_at) > Date.now());
    };
    const confirmed = async result => {
      const expected = usernameOnly ? "username_filled" : "filled";
      if (result.state !== expected || !await current()) return false;
      const review = await loginStep(tab, preflight.documentId, ["review", targetOrigin, null, null, options]);
      return review.state === expected && await current();
    };
    if (!await current()) throw new Error("The active page changed. No handle was consumed.");
    // Commit the stop before crossing either delivery boundary. Closing the
    // popup can lose any subsequent reply, including a username-only write.
    await chrome.storage.session.set({[key]: "used", [warning]: true});
    started = true;
    setStatus("Sending login details. Check the form before continuing.");
    if (usernameOnly) {
      const result = await loginStep(tab, preflight.documentId, ["username", targetOrigin, selected.username, null, options]);
      if (!await confirmed(result)) return uncertain();
      const receipt = {usernameTab: tab, documentId: preflight.documentId, attempt: options.attempt};
      await chrome.storage.session.set({[key]: receipt, [warning]: false});
      setStatus("Username sent. Check the form and continue to the password step on the site.", "ok");
      return;
    }
    const response = await fetchWithTimeout(`${bridgeUrl}/v1/consume`, {
      method: "POST",
      mode: "cors",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        pairing_token: pairingToken,
        handle,
        agent_id: agentId,
        target_origin: targetOrigin,
        ...(selected?.purpose === "login" && requestedFillMode === "login" && targetOrigin.startsWith("https://")
          ? {login: {tab: checkedPage.tabId, document: preflight.documentId}} : {}),
      }),
    }, 5000);
    const body = await withDeadline(response.json());
    if (!response.ok) {
      return setStatus((body?.error === "Credential handle expired" ? "Request expired. " : "") + UNCERTAIN, "warn");
    }
    if (typeof body?.username !== "string" || !body.username ||
        (selected?.username && selected.username !== body.username) ||
        typeof body.password !== "string" || !body.password) return uncertain();
    const activeFillMode = body.fill_mode || requestedFillMode;
    if (activeFillMode !== requestedFillMode || !await current()) return uncertain();
    const dualSaveChrome = Boolean(body.dual_save_chrome ?? selected?.dual_save_chrome);
    const filled = await loginStep(tab, preflight.documentId, [
      "fill", targetOrigin, body.username, body.password,
      {...options, dualSaveChrome, label: body.label || selected?.label || ""},
    ]);
    const delivered = isChromeSaveMode ? filled.state === "chrome_saved" && await current() : await confirmed(filled);
    if (!delivered) return uncertain();
    const okMessage = isChromeSaveMode
      ? "Chrome Password Manager save requested. Confirm Chrome's Save Password prompt."
      : activeFillMode !== "login"
        ? filled?.chromeSaveRequested
          ? "New password sent and Chrome Password Manager save requested. Check the form before submitting."
          : "New password sent. Check the form before submitting."
        : "Login details sent. Check the form before submitting.";
    const completion = {[warning]: false};
    if (activeFillMode === "login" && selected?.purpose === "login" && /^[a-f0-9]{64}$/.test(body.sign_in)) {
      completion.savedSignIn = {transaction: body.sign_in, tab, origin: targetOrigin, bridge: bridgeUrl};
    }
    await chrome.storage.session.set(completion);
    setStatus(okMessage, "ok");
  } catch (error) {
    if (started) uncertain();
    else setStatus(error?.message || "Could not check this form.", "error");
  } finally {
    // Keep an unused handle in this popup for recoverable preflight failures only.
    if (started) {
      handleInput.value = "";
      pendingRequests = [];
      requestsInput.replaceChildren(new Option("Select an approved request", ""));
      detail.textContent = "";
    }
    filling = false;
    refreshButton.disabled = false;
    updateFillButton();
  }
});

void (async () => {
  await loadPreferences();
  await refreshRequests();
})();
