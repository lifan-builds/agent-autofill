// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
// Runs in the selected document. Never returns field values to the popup.
function loginPage(action, expectedOrigin, username, password, options) {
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
  const usable = (element) => !element.disabled && !element.readOnly
    && element.getClientRects().length > 0
    && getComputedStyle(element).visibility !== "hidden";
  const passwords = [...document.querySelectorAll('input[type="password"]')].filter(usable);
  const usernames = [...document.querySelectorAll(
    'input[autocomplete="username"], input[type="email"], input[name*="user" i], input[id*="user" i]'
  )].filter(usable);
  if (usernames.length > 1) return {state: "ambiguous"};
  const user = usernames[0];
  let targetPasswords = passwords;
  if (isNewPasswordMode) {
    if (fillMode === "password_change" && passwords.length >= 2) {
      const nonCurrent = passwords.filter((el) => el.autocomplete !== "current-password");
      if (nonCurrent.length >= 1 && nonCurrent.length <= 2) targetPasswords = nonCurrent;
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
  if (action === "check") return {state};
  if (action === "fill" && !pass) return {state: "changed"};
  if (action === "username" && state !== "username") return {state: "changed"};
  const setValue = (element, value) => {
    if (!element || typeof value !== "string") return;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(element, value);
    element.dispatchEvent(new Event("input", {bubbles: true}));
    element.dispatchEvent(new Event("change", {bubbles: true}));
  };
  const shouldFillUser = Boolean(user && (fillMode !== "password_change" || action === "username"));
  if (shouldFillUser) setValue(user, username);
  if (shouldFillUser && (!user.isConnected || user.value !== username)) return {state: "changed"};
  // Input handlers can replace or hide the password field during username delivery.
  for (const field of targetPasswords) {
    if (!field.isConnected || !usable(field)) return {state: "changed"};
  }
  if (action === "fill") {
    for (const field of targetPasswords) {
      setValue(field, password);
      if (!field.isConnected || field.value !== password) return {state: "changed"};
    }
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
  return {state: "username_filled"};
}
