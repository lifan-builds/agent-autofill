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
  const allPasswords = () => [...document.querySelectorAll('input[type="password"]')];
  const allUsers = () => [...document.querySelectorAll(
    'input[autocomplete="username"], input[type="email"], input[name*="user" i], input[id*="user" i]'
  )].filter(el => el.type !== "password");
  const passwords = allPasswords().filter(usable);
  const usernames = allUsers().filter(usable);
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
  if (!pass && !user) {
    if (action !== "check" || fillMode !== "login") return {state: "missing"};
    const controls = [...document.querySelectorAll('button, a, [role="button"], [role="menuitem"]')]
      .filter(el => !el.hidden && !el.disabled && el.getClientRects?.().length !== 0
        && getComputedStyle(el).visibility !== "hidden")
      .map(el => (el.getAttribute?.("aria-label") || el.textContent || "").trim().replace(/\s+/g, " "));
    const has = pattern => controls.some(label => pattern.test(label));
    if ([...document.querySelectorAll('input[autocomplete="one-time-code"]')].some(usable)) {
      return {state: "otp_challenge"};
    }
    if (has(/^(sign out|log out|logout|signout)$/i)) return {state: "authenticated"};
    const google = has(/^(continue|sign in|log in) with google$/i);
    const apple = has(/^(continue|sign in|log in) with apple$/i);
    if (google && apple) return {state: "login_sso_only"};
    if (google || apple) return {state: google ? "google_sso" : "apple_sso"};
    return {state: "missing"};
  }
  if (pass && user && pass.form !== user.form) return {state: "ambiguous"};
  const state = pass ? (isNewPasswordMode ? "signup_password" : "password") : "username";
  // Ask the browser for a missing-input flag. No field value crosses back
  // into JS, even for optional inputs or after synchronous page handlers.
  const missing = element => {
    if (!element.validity) return false;
    if (element.required) return element.validity.valueMissing;
    element.required = true;
    try { return element.validity.valueMissing; }
    finally { element.required = false; }
  };
  if (action === "check") {
    const continuing = opts.skipUsername && fillMode === "login";
    const prior = globalThis.usernameStep;
    if (continuing) {
      if (prior) {
        if (prior.attempt !== opts.usernameAttempt || !prior.matches(user, pass)) return {state: "changed"};
      } else if (allUsers().length || !pass) {
        return {state: "changed"};
      }
    }
    // Keep references in this document's isolated world. A replacement with
    // identical attributes is still a different destination.
    const href = location.href;
    const rememberForm = form => {
      const {action, method, target} = form || {};
      return () => form?.action === action && form?.method === method && form?.target === target;
    };
    const remember = element => {
      const {form, name, id, type, autocomplete} = element;
      const unchanged = rememberForm(form);
      return current => current === element && element.form === form && element.name === name &&
        element.id === id && element.type === type && element.autocomplete === autocomplete && unchanged();
    };
    const fields = [...usernames, ...passwords].map(remember);
    // A username handler may reveal an existing password field. It cannot
    // choose a different field or turn this operation into a password write.
    const form = user?.form;
    const unchanged = rememberForm(form);
    const hidden = state === "username" && fillMode === "login" && form
      ? allPasswords().filter(el => el.form === form) : [];
    const reveal = hidden.length === 1 && !hidden[0].disabled && !hidden[0].readOnly &&
      hidden[0].autocomplete !== "new-password"
      ? remember(hidden[0]) : null;
    globalThis.checkedLogin = {attempt: opts.attempt, fillMode, state, valid(usernameSent) {
      const current = [...allUsers().filter(usable), ...allPasswords().filter(usable)];
      if (location.href !== href || !fields.every((matches, i) => matches(current[i]))) return false;
      return current.length === fields.length ||
        (usernameSent && current.length === fields.length + 1 && reveal?.(current.at(-1)));
    }, matches(nextUser, nextPass) {
      if (location.href !== href || !unchanged() || (nextPass && nextPass.form !== form)) return false;
      if (hidden.length && nextPass && !reveal?.(nextPass)) return false;
      return nextUser ? fields[0](nextUser) && !missing(nextUser)
        : !user.isConnected && !allUsers().length;
    }};
    return continuing && !prior ? {state, newPage: true} : {state};
  }
  if (!checked || checked.attempt !== opts.attempt || checked.fillMode !== fillMode ||
      (action !== "review" && checked.state !== state) || !checked.valid(action === "review")) {
    return {state: "changed"};
  }
  // The reply can be delayed while handlers replace or clear the form. The
  // final check is document-bound and receives no username or password.
  if (action === "review") {
    if (!checked.written || checked.written.some(missing)) return {state: "changed"};
    if (checked.state !== "username") return {state: "filled"};
    if (fillMode === "login") globalThis.usernameStep = {attempt: checked.attempt, matches: checked.matches};
    return {state: "username_filled"};
  }
  if (checked.written || (action !== "fill" && action !== "username") ||
      (action === "fill") !== Boolean(pass)) return {state: "changed"};
  delete globalThis.usernameStep;
  // A retained username is a prerequisite throughout the password step.
  // Include it in the final review without ever writing it again.
  const written = fillMode === "login" && opts.skipUsername && user ? [user] : [];
  const intact = () => checked.valid(action === "username" && written.length > 0) && !written.some(missing);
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
