// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const {test} = require('node:test');

async function fixture(state = 'password', {paired = true} = {}) {
  const nodes = new Map();
  const node = id => {
    if (!nodes.has(id)) nodes.set(id, {value: '', textContent: '', disabled: false,
      classList: {contains: () => true}, listeners: {},
      addEventListener(name, callback) { this.listeners[name] = callback; },
      replaceChildren() { this.value = ''; }, add() {}});
    return nodes.get(id);
  };
  const calls = [];
  const pairingToken = '1'.repeat(64);
  const active = {id: 7, url: 'https://example.test/login'};
  const sandbox = {document: {getElementById: node}, URL, AbortController,
    setTimeout, clearTimeout, Option: class {}, loginPage() {},
    chrome: {tabs: {query: async () => [active]},
      storage: {local: {get: async d => d, set: async () => {}},
        session: {
          get: async () => (paired ? {pairingToken} : {}),
          set: async () => {},
          remove: async () => {},
        }},
      scripting: {executeScript: async request => {
        calls.push(request);
        return [{documentId: 'doc-1', result: {state: request.args[0] === 'check' ? state : 'filled'}}];
      }}},
    fetch: async (url, options) => {
      if (options.method === 'OPTIONS') return {status: 204, ok: true};
      if (url.endsWith('/v1/pending')) return {ok: true, json: async () => ({requests: []})};
      calls.push({consume: true, body: JSON.parse(options.body)});
      return {ok: true, json: async () => ({username: 'synthetic-user', password: 'synthetic-secret'})};
    }};
  vm.createContext(sandbox);
  vm.runInContext(readFileSync(join(__dirname, '../../browser_extension/popup.js'), 'utf8'), sandbox);
  await new Promise(resolve => setImmediate(resolve));
  node('handle').value = 'synthetic-handle';
  node('handle').listeners.input();
  return {nodes, node, calls, sandbox, active, pairingToken, click: () => node('fill').listeners.click()};
}

test('initial refresh works and missing fields preserve the unused handoff', async () => {
  const f = await fixture('missing');
  assert.equal(f.node('fill').disabled, false);
  await f.click();
  assert.equal(f.calls.some(call => call.consume), false);
  assert.equal(f.node('handle').value, 'synthetic-handle');
  assert.match(f.node('status').textContent, /No handle was consumed/);
});

test('password delivery targets the preflight document and clears the handoff', async () => {
  const f = await fixture();
  await f.click();
  const consumes = f.calls.filter(call => call.consume);
  assert.equal(consumes.length, 1);
  assert.equal(consumes[0].body.pairing_token, f.pairingToken);
  const fill = f.calls.find(call => call.args?.[0] === 'fill');
  assert.equal(fill.target.documentIds[0], 'doc-1');
  assert.equal(fill.args[1], 'https://example.test');
  assert.equal(f.node('handle').value, '');
});

test('concurrent clicks cannot consume a handoff twice', async () => {
  const f = await fixture();
  await Promise.all([f.click(), f.click()]);
  assert.equal(f.calls.filter(call => call.consume).length, 1);
});

test('selected request never fills a username on another origin', async () => {
  const f = await fixture('username');
  vm.runInContext(`pendingRequests = [{handle: 'synthetic-handle', agent_id: 'codex',
    target_origin: 'https://other.test', username: 'synthetic-user'}]`, f.sandbox);
  f.node('requests').value = '0';
  await f.click();
  assert.equal(f.calls.length, 0);
  assert.match(f.node('status').textContent, /another site/);
});

test('navigation after preflight prevents consumption', async () => {
  const f = await fixture();
  const execute = f.sandbox.chrome.scripting.executeScript;
  f.sandbox.chrome.scripting.executeScript = async request => {
    const result = await execute(request);
    if (request.args[0] === 'check') f.active.url = 'https://other.test/login';
    return result;
  };
  await f.click();
  assert.equal(f.calls.some(call => call.consume), false);
  assert.equal(f.node('handle').value, 'synthetic-handle');
});

test('navigation during delivery never retargets a new document', async () => {
  const f = await fixture();
  const execute = f.sandbox.chrome.scripting.executeScript;
  f.sandbox.chrome.scripting.executeScript = async request => {
    if (request.args[0] === 'fill') {
      assert.deepEqual(Array.from(request.target.documentIds), ['doc-1']);
      throw new Error('Original document no longer exists');
    }
    return execute(request);
  };
  await f.click();
  assert.equal(f.calls.filter(call => call.consume).length, 1);
  assert.equal(f.node('handle').value, '');
  assert.doesNotMatch(f.node('status').textContent, /Login filled/);
});

test('expired request never injects fields and clears the attempted handle', async () => {
  const f = await fixture();
  f.sandbox.fetch = async (url, options) => options.method === 'OPTIONS'
    ? {status: 204, ok: true}
    : {ok: false, json: async () => ({error: 'Credential handle expired'})};
  await f.click();
  assert.equal(f.calls.some(call => call.args?.[0] === 'fill'), false);
  assert.equal(f.node('handle').value, '');
  assert.match(f.node('status').textContent, /expired/);
});

test('a new browser session requires pairing again', async () => {
  const f = await fixture('password', {paired: false});
  // The fixture has persistent preferences but empty chrome.storage.session.
  await f.node('refresh-requests').listeners.click();
  assert.match(f.node('request-detail').textContent, /Pair this browser session/);
  await f.click();
  assert.match(f.node('status').textContent, /Pair this browser session/);
  assert.equal(f.calls.some(call => call.consume), false);
});

test('fill stays disabled until there is a selected request or manual handle', async () => {
  const f = await fixture();
  f.node('handle').value = '';
  f.node('handle').listeners.input();
  assert.equal(f.node('fill').disabled, true);
  f.node('handle').value = 'synthetic-handle';
  f.node('handle').listeners.input();
  assert.equal(f.node('fill').disabled, false);
  await f.click();
  assert.equal(f.node('fill').disabled, true);
});

test('expired approved request never fills the username step', async () => {
  const f = await fixture('username');
  vm.runInContext(`pendingRequests = [{handle: 'synthetic-handle', agent_id: 'codex',
    target_origin: 'https://example.test', username: 'synthetic-user',
    expires_at: '2020-01-01T00:00:00Z'}]`, f.sandbox);
  f.node('requests').value = '0';
  await f.click();
  assert.equal(f.calls.length, 0);
  assert.match(f.node('status').textContent, /expired/);
});

test('missing document identity refuses consumption', async () => {
  const f = await fixture();
  f.sandbox.chrome.scripting.executeScript = async () => [{result: {state: 'password'}}];
  await f.click();
  assert.equal(f.calls.some(call => call.consume), false);
  assert.match(f.node('status').textContent, /identify this document/);
});

test('username delivery stays bound to the checked document', async () => {
  const f = await fixture('username');
  vm.runInContext(`pendingRequests = [{handle: 'synthetic-handle', agent_id: 'codex',
    target_origin: 'https://example.test', username: 'synthetic-user',
    expires_at: new Date(Date.now() + 60000).toISOString()}]`, f.sandbox);
  f.node('requests').value = '0';
  await f.click();
  const delivery = f.calls.find(call => call.args?.[0] === 'username');
  assert.deepEqual(Array.from(delivery.target.documentIds), ['doc-1']);
  assert.equal(f.calls.some(call => call.consume), false);
});

test('bridge requests reject redirects on every route', async () => {
  const f = await fixture();
  const fetch = f.sandbox.fetch;
  const requests = [];
  f.sandbox.fetch = (url, options) => {
    requests.push([options.method, new URL(url).pathname, options.redirect]);
    return fetch(url, options);
  };
  await f.node('refresh-requests').listeners.click();
  await f.click();
  assert.deepEqual(requests, [
    ['OPTIONS', '/v1/consume', 'error'], ['POST', '/v1/pending', 'error'],
    ['OPTIONS', '/v1/consume', 'error'], ['POST', '/v1/consume', 'error'],
  ]);
});

test('refresh during pairing lookup preserves the checked origin for consumption', async () => {
  const f = await fixture();
  f.sandbox.chrome.storage.session.get = async () => {
    f.active.url = 'https://other.test/login';
    await vm.runInContext('refreshState()', f.sandbox);
    return {pairingToken: f.pairingToken};
  };
  await f.click();
  assert.equal(f.calls.find(call => call.consume)?.body.target_origin, 'https://example.test');
});

test('signup handoff passes fillMode and dualSaveChrome to loginPage without leaking password', async () => {
  const f = await fixture('signup_password');
  f.sandbox.fetch = async (url, options) => {
    if (options.method === 'OPTIONS') return {status: 204, ok: true};
    if (url.endsWith('/v1/pending')) return {ok: true, json: async () => ({requests: []})};
    f.calls.push({consume: true, body: JSON.parse(options.body)});
    return {
      ok: true,
      json: async () => ({
        username: 'ada@example.test',
        password: 'Synthetic!Strong99',
        fill_mode: 'signup',
        dual_save_chrome: true,
        label: 'Example Cloud',
      }),
    };
  };
  const execute = f.sandbox.chrome.scripting.executeScript;
  f.sandbox.chrome.scripting.executeScript = async request => {
    f.calls.push(request);
    if (request.args[0] === 'check') {
      return [{documentId: 'doc-1', result: {state: 'signup_password'}}];
    }
    return [{documentId: 'doc-1', result: {state: 'filled', chromeSaveRequested: true}}];
  };
  void execute;
  vm.runInContext(`pendingRequests = [{handle: 'synthetic-signup-handle', agent_id: 'service:antigravity',
    target_origin: 'https://example.test', username: 'ada@example.test',
    label: 'Example Cloud', purpose: 'signup', fill_mode: 'signup', dual_save_chrome: true,
    expires_at: new Date(Date.now() + 60000).toISOString()}]`, f.sandbox);
  f.node('requests').value = '0';
  f.node('requests').listeners.change();
  await f.click();
  const fillCall = f.calls.find(call => call.args?.[0] === 'fill');
  assert.deepEqual({...fillCall.args[4]}, {
    fillMode: 'signup',
    dualSaveChrome: true,
    label: 'Example Cloud',
  });
  assert.match(f.node('status').textContent, /Chrome Password Manager save requested/);
  assert.doesNotMatch(f.node('status').textContent, /Synthetic!Strong99/);
});

test('chrome_save handoff saves credential on any matching origin page without password inputs', async () => {
  const f = await fixture('chrome_save');
  f.sandbox.fetch = async (url, options) => {
    if (options.method === 'OPTIONS') return {status: 204, ok: true};
    if (url.endsWith('/v1/pending')) return {ok: true, json: async () => ({requests: []})};
    f.calls.push({consume: true, body: JSON.parse(options.body)});
    return {
      ok: true,
      json: async () => ({
        username: 'lefthand-lab',
        password: 'Synthetic!SaveOnly99',
        fill_mode: 'chrome_save',
        dual_save_chrome: true,
        label: 'GitHub Alt',
      }),
    };
  };
  f.sandbox.chrome.scripting.executeScript = async request => {
    f.calls.push(request);
    if (request.args[0] === 'check') {
      return [{documentId: 'doc-save', result: {state: 'chrome_save'}}];
    }
    return [{documentId: 'doc-save', result: {state: 'chrome_saved', chromeSaveRequested: true}}];
  };
  vm.runInContext(`pendingRequests = [{handle: 'synthetic-save-handle', agent_id: 'service:antigravity',
    target_origin: 'https://example.test', username: 'lefthand-lab',
    label: 'GitHub Alt', purpose: 'signup', fill_mode: 'chrome_save', dual_save_chrome: true,
    expires_at: new Date(Date.now() + 60000).toISOString()}]`, f.sandbox);
  f.node('requests').value = '0';
  f.node('requests').listeners.change();
  await f.click();
  const fillCall = f.calls.find(call => call.args?.[0] === 'fill');
  assert.equal(fillCall.args[4].fillMode, 'chrome_save');
  assert.match(f.node('status').textContent, /Chrome Password Manager save requested/);
  assert.doesNotMatch(f.node('status').textContent, /Synthetic!SaveOnly99/);
});
