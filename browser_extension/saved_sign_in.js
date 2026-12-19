// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

// Executed in Chrome's isolated top frame. Only the fixed saved-login challenge
// layout is supported. A page can decline a write, never authorize one.
function signInPage(origin, attempt, delivery, review = null) {
  const previous = globalThis.savedLoginCheck;
  delete globalThis.savedLoginCheck;
  previous?.observer.disconnect();
  if (window !== window.top || !isSecureContext || location.origin !== origin ||
      document.visibilityState !== "visible") return "refused";
  const match = /^\/login\/verify\/([a-zA-Z0-9_-]{1,128})$/.exec(location.pathname);
  if (!match || location.href !== origin + match[0] || document.forms.length !== 1 ||
      document.querySelector('dialog,iframe,object,embed,textarea,select,button,[contenteditable],[role],[aria-modal],[id*="captcha" i],[class*="captcha" i]') ||
      Array.from(document.querySelectorAll("*")).some(element =>
        element.shadowRoot || globalThis.chrome?.dom?.openOrClosedShadowRoot?.(element))) {
    return "owner_action_required";
  }
  const challenge = match[1];
  const form = document.forms[0];
  const fields = document.querySelectorAll("input");
  const field = fields[0];
  const mustBeEmpty = !review;
  if (form.id !== "verify-sign-in" || form.method !== "post" || form.action !== location.href ||
      form.target || form.dataset.challenge !== challenge || form.elements.length !== 1 ||
      fields.length !== 1 || field.form !== form || field.type !== "text" ||
      field.id !== "sign-in-code" || field.autocomplete !== "one-time-code" ||
      !field.required || !field.willValidate || field.validity.valueMissing !== mustBeEmpty ||
      !field.isConnected || field.closest("[hidden],[inert],[aria-hidden=true]") ||
      !field.checkVisibility({opacityProperty: true, visibilityProperty: true}) ||
      !field.getClientRects().length) return "owner_action_required";
  const rect = field.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0 ||
      document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2) !== field) return "refused";

  const watch = observer => observer.observe(document, {
    subtree: true, attributes: true, childList: true, characterData: true,
  });
  if (!delivery && !review) {
    const observer = new MutationObserver(() => {
      observer.disconnect();
      delete globalThis.savedLoginCheck;
    });
    watch(observer);
    globalThis.savedLoginCheck = {form, field, challenge, attempt, observer};
    window.addEventListener("pagehide", () => {
      observer.disconnect();
      delete globalThis.savedLoginCheck;
    }, {once: true});
    return {challenge};
  }
  if (!previous || previous.attempt !== attempt || previous.form !== form ||
      previous.field !== field || previous.challenge !== challenge) return "refused";
  if (review) {
    if (delivery || !(Date.now() < previous.writtenUntil)) return "refused";
    if (review === "ack") {
      globalThis.savedLoginCheck = previous;
      watch(previous.observer);
    }
    return "confirmed";
  }
  if (previous.writtenUntil || delivery.challenge !== challenge || !/^[0-9]{6}$/.test(delivery.code)) return "refused";
  if (Date.now() >= delivery.expires) return "expired";
  // No readback, click, input/change handler or submission.
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(field, delivery.code);
  // Keep only the checked destination and deadline until the value-free review.
  globalThis.savedLoginCheck = {...previous, writtenUntil: delivery.expires};
  watch(previous.observer);
  return "filled";
}

function signInNonce() {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, "0")).join("");
}

// Pairing proves the extension session. Authenticate the request and require
// a Fernet response keyed to that exact request, including its fresh nonce.
async function signInExchange(session, token, operation) {
  const encode = value => new TextEncoder().encode(value);
  const hmac = key => crypto.subtle.importKey("raw", key, {name: "HMAC", hash: "SHA-256"}, false, ["sign", "verify"]);
  const pairing = await hmac(encode(token));
  const verifier = await hmac(await crypto.subtle.sign("HMAC", pairing, encode("sign-in-channel/v1:" + session.transaction)));
  const message = JSON.stringify({transaction: session.transaction, nonce: signInNonce(), operation});
  const sign = label => crypto.subtle.sign("HMAC", verifier, encode(label + message));
  const signature = new Uint8Array(await sign("sign-in-request/v1:"));
  const mac = Array.from(signature, b => b.toString(16).padStart(2, "0")).join("");
  const response = await fetchWithTimeout(session.bridge + "/v1/sign-in", {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({message, mac}),
    credentials: "omit", cache: "no-store",
  });
  if (!response.ok) throw new Error("Verification unavailable");
  const {envelope} = await withDeadline(response.json());
  const bytes = Uint8Array.from(atob(envelope.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const key = await sign("sign-in-reply/v1:");
  if (bytes[0] !== 128 || bytes.length < 73 ||
      !await crypto.subtle.verify("HMAC", await hmac(key.slice(0, 16)), bytes.slice(-32), bytes.slice(0, -32))) {
    throw new Error("Invalid verification reply");
  }
  const aes = await crypto.subtle.importKey("raw", key.slice(16), "AES-CBC", false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({name: "AES-CBC", iv: bytes.slice(9, 25)}, aes, bytes.slice(25, -32));
  return JSON.parse(new TextDecoder().decode(plain));
}

async function continueSavedSignIn(session, token) {
  const {tab, origin} = session;
  const attempt = signInNonce();
  let href;
  const active = async () => {
    const page = await activeTabState();
    href ??= page.href;
    const current = await chrome.storage.session.get(["pairingToken", "savedSignIn"]);
    return page.tabId === tab && page.origin === origin && page.href === href && current.pairingToken === token &&
      current.savedSignIn?.transaction === session.transaction;
  };
  const exchange = operation => signInExchange(session, token, operation);
  const cancel = async reason => {
    await exchange({action: "cancel", reason});
    return reason;
  };
  let claimed = false;
  try {
    if (!origin.startsWith("https://") || !await active()) return await cancel("refused");
    const pages = await withDeadline(chrome.scripting.executeScript({
      target: {tabId: tab}, world: "ISOLATED", func: signInPage, args: [origin, attempt, null],
    }));
    const page = pages?.[0];
    if (!Array.isArray(pages) || pages.length !== 1 || !page?.documentId || page.error ||
        page.frameId !== 0 || !page.result?.challenge || !await active()) {
      return await cancel(page?.result === "owner_action_required" ? page.result : "refused");
    }
    const destination = {tab, origin, document: page.documentId, challenge: page.result.challenge};
    claimed = true;
    const reply = await exchange({action: "claim", destination});
    if (["refused", "expired", "owner_action_required", "unavailable"].includes(reply.status)) return reply.status;
    if (!/^[a-f0-9]{64}$/.test(reply.receipt) || !Number.isSafeInteger(reply.expires) ||
        typeof reply.code !== "string" || !/^[0-9]{6}$/.test(reply.code)) return "indeterminate";
    // A script already queued by Chrome cannot be recalled by Forget.
    const run = async (delivery, review = null) => {
      const frames = await withDeadline(chrome.scripting.executeScript({
        target: {tabId: tab, documentIds: [page.documentId]}, world: "ISOLATED", func: signInPage,
        args: [origin, attempt, delivery, review],
      }));
      const frame = frames?.[0];
      if (!Array.isArray(frames) || frames.length !== 1 || frame?.frameId !== 0 ||
          frame.error || frame.documentId !== page.documentId || !await active()) return null;
      return frame.result;
    };
    let result = "refused";
    if (await active()) {
      result = await run({code: reply.code, expires: reply.expires, challenge: destination.challenge});
      if (!["filled", "refused", "expired", "owner_action_required"].includes(result)) return "indeterminate";
      // The write reply can be delayed. Only acknowledge the same required
      // field if it is still present and nonempty on the checked document.
      if (result === "filled" && await run(null, "ack") !== "confirmed") return "indeterminate";
    }
    const ack = await exchange({action: "ack", receipt: reply.receipt, destination, result});
    if (ack.status !== result) return "indeterminate";
    // The acknowledgement records a point in time. A later reset during
    // that exchange must not leave a success message on an empty form.
    if (result === "filled" && (!await active() || await run(null, "display") !== "confirmed")) {
      return "indeterminate";
    }
    return result;
  } catch {
    return claimed ? "indeterminate" : "refused";
  }
}
