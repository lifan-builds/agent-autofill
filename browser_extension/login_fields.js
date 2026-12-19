// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
// Runs in the selected document. Never returns field values to the popup.
function loginPage(action, expectedOrigin, username, password, options) {
  const checked = globalThis.checkedLogin;
  delete globalThis.checkedLogin;
  if (location.origin !== expectedOrigin) return {state: "origin_changed"};
  const opts = options && typeof options === "object" ? options : {};
  const fillMode = opts.fillMode || "login";
  if (fillMode === "chrome_save") {
    if (action === "check") return {state: "chrome_save"};
    if (action !== "fill") return {state: "changed"};
    if (
      typeof username !== "string" ||
      username.length === 0 ||
      typeof password !== "string" ||
      password.length === 0 ||
      typeof PasswordCredential !== "function" ||
      typeof navigator === "undefined" ||
      typeof navigator.credentials?.store !== "function"
    ) {
      return {state: "chrome_save_unsupported"};
    }
    try {
      const cred = new PasswordCredential({
        id: username,
        password,
        name: typeof opts.label === "string" && opts.label ? opts.label : username,
      });
      void Promise.resolve(navigator.credentials.store(cred)).catch(() => undefined);
      return {state: "chrome_saved", chromeSaveRequested: true};
    } catch (_) {
      return {state: "chrome_save_unsupported"};
    }
  }
  const isNewPasswordMode = fillMode === "signup" || fillMode === "password_change";
  const usable = (element) => element.isConnected && !element.disabled && !element.readOnly
    && !element.matches?.(":disabled, [inert] *")
    && element.getClientRects().length > 0
    && getComputedStyle(element).visibility !== "hidden";
  const passwordFields = () => [...document.querySelectorAll('input[type="password"]')].filter(usable);
  const usernameFields = () => [...document.querySelectorAll(
    'input[autocomplete="username"], input[type="email"], input[name*="user" i], input[id*="user" i]'
  )].filter(el => el.type !== "password" && usable(el));
  const passwords = passwordFields();
  const usernames = usernameFields();
  if (usernames.length > 1) return {state: "ambiguous"};
  const user = usernames[0];
  let targetPasswords = passwords;
  if (isNewPasswordMode) {
    if (fillMode === "password_change" && passwords.length) {
      targetPasswords = passwords.filter((el) => !/(^|\s)current-password(\s|$)/i.test(el.autocomplete));
      if (!targetPasswords.length) return {state: "missing"};
    }
    if (targetPasswords.length > 2) return {state: "ambiguous"};
    if (targetPasswords.length === 2 && targetPasswords[0].form !== targetPasswords[1].form) {
      return {state: "ambiguous"};
    }
  } else {
    if (passwords.length > 1) return {state: "ambiguous"};
    if (passwords[0]?.autocomplete === "new-password") return {state: "new_password"};
  }
  const pass = targetPasswords[0];
  if (!pass && !user) return {state: "missing"};
  if (pass && user && pass.form !== user.form) return {state: "ambiguous"};
  const state = pass ? (isNewPasswordMode ? "signup_password" : "password") : "username";
  if (action === "check") {
    // Keep references in this document's isolated world. A replacement with
    // identical attributes is still a different destination.
    const href = location.href;
    const fields = [...usernames, ...passwords].map(element => {
      const {form, name, id, type, autocomplete} = element;
      const action = form?.action, method = form?.method, target = form?.target;
      return current => current === element && element.form === form && element.name === name &&
        element.id === id && element.type === type && element.autocomplete === autocomplete &&
        form?.action === action && form?.method === method && form?.target === target;
    });
    globalThis.checkedLogin = {attempt: opts.attempt, fillMode, state, valid() {
      const current = [...usernameFields(), ...passwordFields()];
      return location.href === href && current.length === fields.length &&
        fields.every((matches, i) => matches(current[i]));
    }};
    return {state};
  }
  if (!checked || checked.attempt !== opts.attempt || checked.fillMode !== fillMode ||
      checked.state !== state || !checked.valid()) {
    return {state: "changed"};
  }
  // Ask the browser for a missing-input flag. No field value crosses back
  // into JS, even for optional inputs or after synchronous page handlers.
  const missing = element => {
    if (!element.validity) return false;
    if (element.required) return element.validity.valueMissing;
    element.required = true;
    try { return element.validity.valueMissing; }
    finally { element.required = false; }
  };
  // The reply can be delayed while handlers replace or clear the form. The
  // final check is document-bound and receives no username or password.
  if (action === "review") {
    if (!checked.written || checked.written.some(missing)) return {state: "changed"};
    return {state: pass ? "filled" : "username_filled"};
  }
  if (checked.written || (action !== "fill" && action !== "username") ||
      (action === "fill") !== Boolean(pass)) return {state: "changed"};
  const written = [];
  const intact = () => checked.valid() && !written.some(missing);
  const setValue = (element, value) => {
    if (!value || typeof value !== "string" || !intact()) return false;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(element, value);
    written.push(element);
    element.dispatchEvent(new Event("input", {bubbles: true}));
    if (!intact()) return false;
    element.dispatchEvent(new Event("change", {bubbles: true}));
    return intact();
  };
  const shouldFillUser = user && !opts.skipUsername && (fillMode !== "password_change" || action === "username");
  if (shouldFillUser && !setValue(user, username)) return {state: "changed"};
  if (action === "fill") {
    for (const field of targetPasswords) {
      if (!setValue(field, password)) return {state: "changed"};
    }
    globalThis.checkedLogin = {...checked, written};
    let chromeSaveRequested = false;
    if (
      opts.dualSaveChrome === true &&
      typeof username === "string" &&
      username.length > 0 &&
      typeof PasswordCredential === "function" &&
      typeof navigator !== "undefined" &&
      typeof navigator.credentials?.store === "function"
    ) {
      try {
        const cred = new PasswordCredential({
          id: username,
          password,
          name: typeof opts.label === "string" && opts.label ? opts.label : username,
        });
        void Promise.resolve(navigator.credentials.store(cred)).catch(() => undefined);
        chromeSaveRequested = true;
      } catch (_) {
        chromeSaveRequested = false;
      }
    }
    return chromeSaveRequested ? {state: "filled", chromeSaveRequested: true} : {state: "filled"};
  }
  globalThis.checkedLogin = {...checked, written};
  return {state: "username_filled"};
}
