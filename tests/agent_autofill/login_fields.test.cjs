// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const {test} = require('node:test');
const source = readFileSync(join(__dirname, '../../browser_extension/login_fields.js'), 'utf8');

function fixture({users = 1, passwords = 1, controls = [], hidden = false, newPassword = false} = {}) {
  class Input {
    constructor() {
      this.form = 'login'; this.events = []; this.currentValue = ''; this.isConnected = true;
      this.required = true; this.validity = {valueMissing:true}; this.writes = 0;
    }
    get value() { throw Error('Destination read'); }
    set value(value) { this.currentValue = value; this.validity.valueMissing = !value; this.writes++; }
    getClientRects() { return hidden || this.hidden ? [] : [1]; }
    dispatchEvent(event) { this.events.push(event.type); }
  }
  const user = Array.from({length: users}, () => new Input());
  const pass = Array.from({length: passwords}, () => new Input());
  pass.forEach(input => { input.autocomplete = newPassword ? 'new-password' : 'current-password'; });
  const sandbox = {location: {origin: 'https://example.test'}, HTMLInputElement: Input,
    Event: class { constructor(type) { this.type = type; } },
    getComputedStyle: () => ({visibility: 'visible'}),
    document: {querySelectorAll: selector => selector === 'input[type="password"]' ? pass
      : selector.includes("button") ? controls.map(textContent => ({textContent}))
      : selector.includes("username") ? user : []}};
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  return {sandbox, user, pass, run: (...args) => sandbox.loginPage(...args)};
}

test('preflight never changes values; delivery supports password-only steps', () => {
  const f = fixture({users: 0});
  assert.equal(f.run('check', 'https://example.test').state, 'password');
  assert.equal(f.pass[0].currentValue, '');
  assert.equal(f.run('fill', 'https://example.test', 'user', 'synthetic').state, 'filled');
  assert.equal(f.pass[0].currentValue, 'synthetic');
});
test('wrong origin and changed documents never receive values', () => {
  const f = fixture();
  assert.equal(f.run('check', 'https://example.test').state, 'password');
  f.sandbox.location.origin = 'https://other.test';
  assert.equal(f.run('fill', 'https://example.test', 'user', 'synthetic').state, 'origin_changed');
  assert.equal(f.user[0].currentValue, '');
  assert.equal(f.pass[0].currentValue, '');
});
test('ambiguous, hidden and new-password forms require user recovery', () => {
  assert.equal(fixture({passwords: 2}).run('check', 'https://example.test').state, 'ambiguous');
  assert.equal(fixture({users: 2}).run('check', 'https://example.test').state, 'ambiguous');
  assert.equal(fixture({hidden: true}).run('check', 'https://example.test').state, 'missing');
  assert.equal(fixture({newPassword: true}).run('check', 'https://example.test').state, 'new_password');
});
test('username-first step fills only the username and does not submit', () => {
  const f = fixture({passwords: 0});
  assert.equal(f.run('check', 'https://example.test').state, 'username');
  assert.equal(f.run('username', 'https://example.test', 'synthetic-user').state, 'username_filled');
  assert.equal(f.user[0].currentValue, 'synthetic-user');
  assert.deepEqual(f.user[0].events, ['input', 'change']);
  assert.equal(f.run('fill', 'https://example.test', 'user', 'secret').state, 'changed');
});

test('an existing password field can appear during username delivery but needs a separate checked step', () => {
  const origin = 'https://example.test';
  for (const change of ['none', 'clear', 'disable', 'replace', 'redirect', 'replaceUser', 'resetAfterCheck']) {
    const f = fixture();
    const user = f.user[0], pass = f.pass[0];
    const form = user.form = pass.form = {action: origin};
    pass.hidden = true;
    user.dispatchEvent = event => { if (event.type === 'change') pass.hidden = false; };
    const first = {attempt:'first'};
    const next = {attempt:'next', skipUsername:true, usernameAttempt:first.attempt};
    assert.equal(f.run('check', origin, null, null, first).state, 'username');
    assert.equal(f.run('username', origin, 'synthetic', null, first).state, 'username_filled');
    assert.equal(f.run('review', origin, null, null, first).state, 'username_filled');
    assert.equal(pass.writes, 0);
    if (change === 'clear') user.validity.valueMissing = true;
    if (change === 'disable') user.disabled = true;
    if (change === 'replace') f.pass[0] = Object.assign(fixture().pass[0], {form});
    if (change === 'redirect') form.action += '/different';
    if (change === 'replaceUser') {
      f.user[0] = Object.assign(fixture().user[0], {form, validity:{valueMissing:false}});
    }
    const state = f.run('check', origin, null, null, next).state;
    if (['none', 'resetAfterCheck'].includes(change)) {
      assert.equal(state, 'password');
      if (change === 'resetAfterCheck') user.validity.valueMissing = true;
      assert.equal(f.run('fill', origin, 'synthetic', 'synthetic', next).state,
        change === 'none' ? 'filled' : 'changed');
    } else assert.equal(state, 'changed', change);
    assert.equal(user.writes, 1);
    assert.equal(f.pass[0].writes, change === 'none' ? 1 : 0);
  }
});

test('revealing a replacement or redirecting the form is not a username-only completion', () => {
  for (const change of ['replace', 'redirect', 'differentForm']) {
    const f = fixture();
    const origin = 'https://example.test';
    const form = f.user[0].form = f.pass[0].form = {action: origin};
    f.pass[0].hidden = true;
    f.user[0].dispatchEvent = () => {
      if (change === 'replace') f.pass[0] = Object.assign(fixture().pass[0], {form});
      if (change === 'redirect') form.action += '/changed';
      if (change === 'differentForm') f.pass[0].form = {};
      f.pass[0].hidden = false;
    };
    assert.equal(f.run('check', origin).state, 'username');
    assert.equal(f.run('username', origin, 'synthetic').state, 'changed');
    assert.equal(f.pass[0].writes, 0);
  }
});

test('reactive replacement never reports a successful fill on a detached field', () => {
  const f = fixture();
  assert.equal(f.run('check', 'https://example.test').state, 'password');
  f.user[0].dispatchEvent = () => { f.pass[0].isConnected = false; };
  assert.equal(f.run('fill', 'https://example.test', 'synthetic-user', 'synthetic-secret').state, 'changed');
  assert.equal(f.pass[0].currentValue, '');
});

test('a page that clears the password does not receive a false success', () => {
  const f = fixture();
  assert.equal(f.run('check', 'https://example.test').state, 'password');
  f.pass[0].dispatchEvent = () => { f.pass[0].value = ''; };
  assert.equal(f.run('fill', 'https://example.test', 'synthetic-user', 'synthetic-secret').state, 'changed');
  assert.equal(f.pass[0].writes, 2); // one delivery and the page's own clear
});

test('the same-document field identity and one-time check survive no replacement or replay', () => {
  const origin = 'https://example.test';
  for (const change of ['replacement', 'attempt', 'replay']) {
    const f = fixture();
    const options = {attempt:'first'};
    f.run('check', origin, null, null, options);
    const fill = () => f.run('fill', origin, 'synthetic-user', 'synthetic-secret', options).state;
    if (change === 'replacement') f.pass[0] = fixture().pass[0];
    if (change === 'attempt') options.attempt = 'other';
    if (change === 'replay') assert.equal(fill(), 'filled');
    assert.equal(fill(), 'changed');
    assert.equal(f.user[0].writes, change === 'replay' ? 1 : 0);
    assert.equal(f.pass[0].writes, change === 'replay' ? 1 : 0);
  }
});

test('input and change handlers cannot redirect the next write', () => {
  const origin = 'https://example.test';
  for (const event of ['input', 'change']) {
    for (const mutation of ['clear', 'disabled', 'owner', 'action', 'redirect']) {
      const f = fixture();
      const form = {action:origin};
      const u = f.user[0], p = f.pass[0];
      u.form = p.form = form;
      u.required = false;
      f.run('check', origin);
      u.dispatchEvent = e => {
        if (e.type !== event) return;
        if (mutation === 'clear') u.value = '';
        if (mutation === 'disabled') p.disabled = true;
        if (mutation === 'owner') p.form = {};
        if (mutation === 'action') form.action += '/changed';
        if (mutation === 'redirect') f.sandbox.location.href = origin + '/elsewhere';
      };
      assert.equal(f.run('fill', origin, 'synthetic-user', 'synthetic-secret').state, 'changed', mutation);
      assert.equal(u.required, false);
      assert.equal(p.writes, 0);
    }
  }
});

test('the final check takes no credentials and detects late changes without another write', () => {
  const origin = 'https://example.test';
  for (const mode of ['normal','clear','replace','disable']) {
    const f = fixture();
    const p = f.pass[0];
    f.run('check', origin);
    assert.equal(f.run('fill', origin, 'synthetic-user', 'synthetic-secret').state, 'filled');
    if (mode === 'clear') p.validity.valueMissing = true;
    if (mode === 'replace') f.pass[0] = fixture().pass[0];
    if (mode === 'disable') p.disabled = true;
    assert.equal(f.run('review', origin).state, mode === 'normal' ? 'filled' : 'changed');
    assert.equal(f.run('review', origin).state, 'changed');
    assert.equal(p.writes, 1);
    assert.equal(f.user[0].writes, 1);
  }
});

test('a new-password handler cannot replace the confirmation field', () => {
  const f = fixture({passwords:2,newPassword:true});
  const origin = 'https://example.test', options = {fillMode:'signup'};
  f.run('check', origin, null, null, options);
  const original = f.pass[1];
  f.pass[0].dispatchEvent = () => { f.pass[1] = fixture({newPassword:true}).pass[0]; };
  assert.equal(f.run('fill', origin, 'synthetic-user', 'synthetic-secret', options).state, 'changed');
  assert.equal(f.pass[0].writes, 1);
  assert.equal(original.writes + f.pass[1].writes, 0);
});

test('signup mode fills new-password and confirm fields and requests Chrome Password Manager dual-save', () => {
  const f = fixture({users: 1, passwords: 2, newPassword: true});
  const stored = [];
  f.sandbox.PasswordCredential = class {
    constructor(init) { Object.assign(this, init); }
  };
  f.sandbox.navigator = {
    credentials: {
      store(cred) {
        stored.push(cred);
        return Promise.resolve(cred);
      },
    },
  };
  assert.equal(
    f.run('check', 'https://example.test', null, null, {fillMode: 'signup'}).state,
    'signup_password',
  );
  const res = f.run(
    'fill',
    'https://example.test',
    'ada@example.test',
    'Synthetic!Strong99',
    {fillMode: 'signup', dualSaveChrome: true, label: 'Example Cloud'},
  );
  assert.equal(res.state, 'filled');
  assert.equal(res.chromeSaveRequested, true);
  assert.equal(f.user[0].currentValue, 'ada@example.test');
  assert.equal(f.pass[0].currentValue, 'Synthetic!Strong99');
  assert.equal(f.pass[1].currentValue, 'Synthetic!Strong99');
  assert.equal(stored.length, 1);
  assert.equal(stored[0].id, 'ada@example.test');
  assert.equal(stored[0].password, 'Synthetic!Strong99');
  assert.equal(stored[0].name, 'Example Cloud');
});

test('password_change mode skips current-password input and fills only new/confirm fields', () => {
  const f = fixture({users: 1, passwords: 3, newPassword: true});
  f.pass[0].autocomplete = 'current-password';
  f.pass[1].autocomplete = 'new-password';
  f.pass[2].autocomplete = 'new-password';
  assert.equal(
    f.run('check', 'https://example.test', null, null, {fillMode: 'password_change'}).state,
    'signup_password',
  );
  const res = f.run(
    'fill',
    'https://example.test',
    'ada@example.test',
    'Synthetic!Rotated99',
    {fillMode: 'password_change', dualSaveChrome: false},
  );
  assert.equal(res.state, 'filled');
  assert.equal(f.user[0].currentValue, '');
  assert.equal(f.pass[0].currentValue, '');
  assert.equal(f.pass[1].currentValue, 'Synthetic!Rotated99');
  assert.equal(f.pass[2].currentValue, 'Synthetic!Rotated99');
});

test('rotation rejects current-password-only forms at preflight and delivery', () => {
  const options = {fillMode: 'password_change'};
  for (const [users, autocomplete] of [
    [0, 'current-password'],
    [1, 'section-login current-password webauthn'],
  ]) {
    const f = fixture({users});
    f.pass[0].autocomplete = autocomplete;
    assert.equal(f.run('check', 'https://example.test', null, null, options).state, 'missing');
    assert.equal(f.run('fill', 'https://example.test', 'user', 'synthetic', options).state, 'missing');
    assert.equal(f.pass[0].currentValue, '');
    assert.deepEqual(f.pass[0].events, []);
    for (const field of f.user) assert.deepEqual(field.events, []);
  }
});

test('chrome_save mode stores credential via PasswordCredential without requiring password inputs', () => {
  const stored = [];
  const f = fixture({users: 0, passwords: 0});
  f.sandbox.PasswordCredential = class PasswordCredential {
    constructor(data) {
      Object.assign(this, data);
    }
  };
  f.sandbox.navigator = {
    credentials: {
      store(cred) {
        stored.push(cred);
        return Promise.resolve(cred);
      },
    },
  };
  assert.equal(
    f.run('check', 'https://example.test', null, null, {fillMode: 'chrome_save'}).state,
    'chrome_save',
  );
  const res = f.run(
    'fill',
    'https://example.test',
    'lefthand-lab',
    'Synthetic!SaveOnly99',
    {fillMode: 'chrome_save', dualSaveChrome: true, label: 'GitHub Alt'},
  );
  assert.equal(res.state, 'chrome_saved');
  assert.equal(res.chromeSaveRequested, true);
  assert.equal(stored.length, 1);
  assert.equal(stored[0].id, 'lefthand-lab');
  assert.equal(stored[0].password, 'Synthetic!SaveOnly99');
  assert.equal(stored[0].name, 'GitHub Alt');
});

test('login preflight distinguishes visible sign-out, provider choices and ordinary pages', () => {
  const state = controls => fixture({users: 0, passwords: 0, controls}).run('check', 'https://example.test').state;
  assert.equal(state(['Account', 'Sign out']), 'authenticated');
  assert.equal(state(['Account']), 'missing');
  assert.equal(state(['Sign in with Apple']), 'apple_sso');
  assert.equal(state(['Continue with Google']), 'google_sso');
  assert.equal(state(['Continue with Google', 'Sign in with Apple']), 'login_sso_only');
  assert.equal(fixture({controls: ['Sign out']}).run('check', 'https://example.test').state, 'password');
});
