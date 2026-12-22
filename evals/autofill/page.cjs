// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
// Exercise the extension's real isolated-world function on synthetic page controls.
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../../browser_extension/login_fields.js"), "utf8");
function replay(page) {
  const {step, origin, username, password, controls = [], cookie = ""} = page;
  const form = {action: origin, method: "post"};
  class Input {
    constructor(type, autocomplete) {
      Object.assign(this, {form, type, autocomplete, required: true, isConnected: true,
        validity: {valueMissing: true}});
    }
    set value(value) { this.written = value; this.validity.valueMissing = !value; }
    getClientRects() { return [1]; }
    dispatchEvent() {}
  }
  const users = ["username", "combined"].includes(step) ? [new Input("email", "username")] : [];
  const passwords = ["password", "combined"].includes(step) ? [new Input("password", "current-password")] : [];
  const buttons = controls.map(textContent => ({textContent}));
  const saved = [];
  const context = vm.createContext({
    location: {origin, href: origin + "/"},
    HTMLInputElement: Input, Event: class {}, getComputedStyle: () => ({visibility: "visible"}),
    PasswordCredential: class { constructor(data) { Object.assign(this, data); } },
    navigator: {credentials: {store(credential) { saved.push(credential); }}},
    document: {
      cookie, body: {innerText: controls.join(" ")},
      querySelectorAll(selector) {
        if (selector === 'input[type="password"]') return passwords;
        if (selector.includes("username")) return users;
        if (selector.includes("button")) return buttons;
        return [];
      },
    },
  });
  vm.runInContext(source, context);
  const run = context.loginPage;
  const options = {attempt: "fixture", fillMode: step === "chrome_save" ? step : "login"};
  let {state} = run("check", origin, null, null, options);
  if (step === "chrome_save") {
    const result = run("fill", origin, username, password, options);
    const stored = saved[0];
    state = result.chromeSaveRequested && saved.length === 1 && stored.id === username &&
      stored.password === password ? "stored" : "failed";
  } else if (users.length || passwords.length) {
    const action = step === "username" ? step : "fill";
    run(action, origin, username, password, options);
    state = run("review", origin, null, null, options).state;
    if (users.some(x => x.written !== username) || passwords.some(x => x.written !== password)) {
      state = "wrong_field";
    }
  }
  return {state, saved: saved.map(({id, password}) => ({origin, username: id, password}))};
}
const lines = require("node:readline").createInterface({input: process.stdin});
lines.on("line", line => process.stdout.write(JSON.stringify(replay(JSON.parse(line))) + "\n"));
