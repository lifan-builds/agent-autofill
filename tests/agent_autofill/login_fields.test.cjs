// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const {test} = require('node:test');
const source = readFileSync(join(__dirname, '../../browser_extension/login_fields.js'), 'utf8');

function fixture({users = 1, passwords = 1, hidden = false, newPassword = false} = {}) {
  class Input {
    constructor() { this.form = 'login'; this.events = []; this.currentValue = ''; this.isConnected = true; }
    get value() { return this.currentValue; }
    set value(value) { this.currentValue = value; }
    getClientRects() { return hidden ? [] : [1]; }
    dispatchEvent(event) { this.events.push(event.type); }
  }
  const user = Array.from({length: users}, () => new Input());
  const pass = Array.from({length: passwords}, () => new Input());
  pass.forEach(input => { input.autocomplete = newPassword ? 'new-password' : 'current-password'; });
  const sandbox = {location: {origin: 'https://example.test'}, HTMLInputElement: Input,
    Event: class { constructor(type) { this.type = type; } },
    getComputedStyle: () => ({visibility: 'visible'}),
    document: {querySelectorAll: selector => selector === 'input[type="password"]' ? pass : user}};
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  return {sandbox, user, pass, run: (...args) => sandbox.loginPage(...args)};
}

test('preflight never changes values; delivery supports password-only steps', () => {
  const f = fixture({users: 0});
  assert.equal(f.run('check', 'https://example.test').state, 'password');
  assert.equal(f.pass[0].value, '');
  assert.equal(f.run('fill', 'https://example.test', 'user', 'synthetic').state, 'filled');
  assert.equal(f.pass[0].value, 'synthetic');
});
test('wrong origin and changed documents never receive values', () => {
  const f = fixture();
  assert.equal(f.run('check', 'https://example.test').state, 'password');
  f.sandbox.location.origin = 'https://other.test';
  assert.equal(f.run('fill', 'https://example.test', 'user', 'synthetic').state, 'origin_changed');
  assert.equal(f.user[0].value, '');
  assert.equal(f.pass[0].value, '');
});
test('ambiguous, hidden and new-password forms require user recovery', () => {
  assert.equal(fixture({passwords: 2}).run('check', 'https://example.test').state, 'ambiguous');
  assert.equal(fixture({users: 2}).run('check', 'https://example.test').state, 'ambiguous');
  assert.equal(fixture({hidden: true}).run('check', 'https://example.test').state, 'missing');
  assert.equal(fixture({newPassword: true}).run('check', 'https://example.test').state, 'new_password');
});
test('username-first step fills only the username and does not submit', () => {
  const f = fixture({passwords: 0});
  assert.equal(f.run('username', 'https://example.test', 'synthetic-user').state, 'username_filled');
  assert.equal(f.user[0].value, 'synthetic-user');
  assert.deepEqual(f.user[0].events, ['input', 'change']);
  assert.equal(f.run('fill', 'https://example.test', 'user', 'secret').state, 'changed');
});

test('reactive replacement never reports a successful fill on a detached field', () => {
  const f = fixture();
  f.user[0].dispatchEvent = () => { f.pass[0].isConnected = false; };
  assert.equal(f.run('fill', 'https://example.test', 'synthetic-user', 'synthetic-secret').state, 'changed');
  assert.equal(f.pass[0].value, '');
});

test('a page that clears the password does not receive a false success', () => {
  const f = fixture();
  f.pass[0].dispatchEvent = () => { f.pass[0].value = ''; };
  assert.equal(f.run('fill', 'https://example.test', 'synthetic-user', 'synthetic-secret').state, 'changed');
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
  assert.equal(f.user[0].value, 'ada@example.test');
  assert.equal(f.pass[0].value, 'Synthetic!Strong99');
  assert.equal(f.pass[1].value, 'Synthetic!Strong99');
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
  assert.equal(f.user[0].value, '');
  assert.equal(f.pass[0].value, '');
  assert.equal(f.pass[1].value, 'Synthetic!Rotated99');
  assert.equal(f.pass[2].value, 'Synthetic!Rotated99');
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
    assert.equal(f.pass[0].value, '');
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
