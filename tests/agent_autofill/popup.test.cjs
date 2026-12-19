// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const {test} = require('node:test');

async function fixture(state = 'password', {paired = true, storage = {}} = {}) {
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
  if (paired) storage.pairingToken = pairingToken;
  const sandbox = {document: {getElementById: node}, URL, AbortController, crypto:require('node:crypto').webcrypto, TextEncoder,
    setTimeout, clearTimeout, Option: class {}, loginPage() {},
    chrome: {tabs: {query: async () => [active]},
      storage: {local: {get: async d => d, set: async () => {}},
        session: {
          get: async () => ({...storage}),
          set: async changes => Object.assign(storage, changes),
          remove: async keys => { for (const key of [keys].flat()) delete storage[key]; },
        }},
      scripting: {executeScript: async request => {
        calls.push(request);
        return [{documentId: 'doc-1', frameId: 0, result: {
          state: request.args[0] === 'check' ? state : state === 'username' ? 'username_filled' : 'filled'
        }}];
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
  return {nodes, node, calls, sandbox, active, pairingToken, storage, click: () => node('fill').listeners.click()};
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

function assertUncertain(f) {
  const message = f.node('status').textContent;
  assert.match(message, /Delivery uncertain\. Check the form/);
  assert.doesNotMatch(message, /retry|fresh|filled|new request|synthetic/i);
}

test('ambiguous or lost delivery stays stopped after refresh and reopening', async () => {
  for (const mode of ['consume','invalid-body','username','script','empty','frame','document','duplicate','review']) {
    const f = await fixture(mode === 'username' ? 'username' : 'password');
    if (mode === 'username') {
      vm.runInContext(`pendingRequests = [{handle:'synthetic-handle',agent_id:'codex',username:'synthetic-user',
        target_origin:'https://example.test',expires_at:new Date(Date.now()+60000).toISOString()}]`, f.sandbox);
      f.node('requests').value = '0';
    }
    const fetch = f.sandbox.fetch;
    f.sandbox.fetch = async (url, options) => {
      const response = await fetch(url, options);
      if (options.method === 'OPTIONS' || url.endsWith('/pending')) return response;
      if (mode === 'consume') throw new TypeError('synthetic-secret');
      if (mode === 'invalid-body') response.json = async () => { throw Error('synthetic-secret'); };
      return response;
    };
    const execute = f.sandbox.chrome.scripting.executeScript;
    f.sandbox.chrome.scripting.executeScript = async request => {
      const result = await execute(request);
      if (request.args[0] === 'check') return result;
      if (request.args[0] === 'review') {
        assert.deepEqual(Array.from(request.args.slice(2,4)), [null,null]);
        if (mode === 'review') throw Error('late failure');
      }
      if (['script','username'].includes(mode)) throw Error('synthetic-secret');
      if (mode === 'empty') return [];
      if (mode === 'duplicate') return result.concat(result);
      if (mode === 'frame') result[0].frameId = 1;
      if (mode === 'document') result[0].documentId = 'doc-2';
      return result;
    };
    await f.click();
    assertUncertain(f);
    assert.equal(f.node('handle').value, '');
    assert.equal(f.calls.filter(c => c.consume).length, mode === 'username' ? 0 : 1);
    assert.equal(f.calls.filter(c => ['fill','username'].includes(c.args?.[0])).length,
      ['consume','invalid-body'].includes(mode) ? 0 : 1);
    assert.doesNotMatch(JSON.stringify(f.storage), /synthetic/);
    await f.node('refresh-requests').listeners.click();
    assertUncertain(f);
    const reopened = await fixture('password', {storage:f.storage});
    assertUncertain(reopened);
    await reopened.click(); // explicitly present the same manual handle
    assertUncertain(reopened);
    assert.equal(reopened.calls.length, 0);
  }
});

test('username completion permits only the next step and never rewrites the username', async () => {
  const f = await fixture('username');
  vm.runInContext(`pendingRequests = [{handle:'synthetic-handle',agent_id:'codex',username:'synthetic-user',
    target_origin:'https://example.test',expires_at:new Date(Date.now()+60000).toISOString()}]`, f.sandbox);
  f.node('requests').value = '0';
  await f.click();
  assert.match(f.node('status').textContent, /Username sent/);
  assert.equal(f.calls.filter(c => c.args?.[0] === 'username').length, 1);
  const next = await fixture('password', {storage:f.storage});
  await next.click();
  assert.equal(next.calls.filter(c => c.consume).length, 1);
  assert.equal(next.calls.find(c => c.args?.[0] === 'fill').args[4].skipUsername, true);
  assert.match(next.node('status').textContent, /Login details sent/);
});

test('a pending health response cannot replace the lost-delivery warning', async () => {
  for (const healthy of [true, false]) {
    const f = await fixture();
    const fetch = f.sandbox.fetch;
    let settle;
    f.sandbox.fetch = (url, options) => {
      if (!settle && options.method === 'OPTIONS') {
        return new Promise((resolve, reject) => {
          settle = () => healthy ? resolve({ok:true}) : reject(Error());
        });
      }
      return fetch(url, options);
    };
    const pending = vm.runInContext('refreshState()', f.sandbox);
    await new Promise(resolve => setImmediate(resolve));
    const execute = f.sandbox.chrome.scripting.executeScript;
    f.sandbox.chrome.scripting.executeScript = async req => {
      const reply = await execute(req);
      if (req.args[0] === 'fill') throw Error();
      return reply;
    };
    await f.click();
    const warning = f.node('status').textContent;
    assert.match(warning, /uncertain.*Check the form/);
    settle();
    await pending;
    assert.equal(f.node('status').textContent, warning);
    await f.node('refresh-requests').listeners.click();
    assert.equal(f.node('status').textContent, warning);
    assert.equal(f.calls.filter(c => c.args?.[0] === 'fill').length, 1);
  }
});

test('a late script response cannot restore success after the popup timeout', async () => {
  const f = await fixture();
  let resume;
  const execute = f.sandbox.chrome.scripting.executeScript;
  f.sandbox.chrome.scripting.executeScript = async request => {
    const result = await execute(request);
    if (request.args[0] === 'fill') await new Promise(resolve => { resume = resolve; });
    return result;
  };
  f.sandbox.setTimeout = callback => setTimeout(callback, 10);
  await f.click();
  assertUncertain(f);
  resume();
  await new Promise(resolve => setImmediate(resolve));
  assertUncertain(f);
  assert.equal(f.calls.filter(c => c.args?.[0] === 'fill').length, 1);
});

test('a reopened interrupted verification warns without invoking the continuation again', async () => {
  const f = await fixture('password', {storage:{savedSignIn:{tab:7,started:true}}});
  assertUncertain(f);
  let claims = 0;
  f.sandbox.continueSavedSignIn = async () => { claims++; return 'filled'; };
  await f.node('refresh-requests').listeners.click();
  assertUncertain(f);
  assert.equal(claims, 0);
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

test('navigation during pairing lookup prevents consumption', async () => {
  const f = await fixture();
  f.sandbox.chrome.storage.session.get = async () => {
    f.active.url = 'https://other.test/login';
    await vm.runInContext('refreshState()', f.sandbox);
    return {pairingToken: f.pairingToken};
  };
  await f.click();
  assert.equal(f.calls.some(call => call.consume), false);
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
      return [{documentId: 'doc-1', frameId: 0, result: {state: 'signup_password'}}];
    }
    return [{documentId: 'doc-1', frameId: 0, result: {state: 'filled', chromeSaveRequested: true}}];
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
    attempt: f.calls.find(call => call.args?.[0] === 'check').args[4].attempt,
    skipUsername: false,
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
      return [{documentId: 'doc-save', frameId: 0, result: {state: 'chrome_save'}}];
    }
    return [{documentId: 'doc-save', frameId: 0, result: {state: 'chrome_saved', chromeSaveRequested: true}}];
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
