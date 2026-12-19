// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

// The Rust test owns the bridge. Its anonymous pipes replace HTTP, never
// write request/response bodies to test output, and carry only synthetic data.
const {readFileSync} = require("node:fs");
const {webcrypto} = require("node:crypto");
const {createInterface} = require("node:readline");
const vm = require("node:vm");
const lines = createInterface({input: process.stdin})[Symbol.asyncIterator]();
const send = o => process.stdout.write(JSON.stringify(o) + "\n");
const receive = async () => JSON.parse((await lines.next()).value);

async function run() {
  const {mode, token, origin, challenge, expected} = await receive();
  const storage = {pairingToken: token};
  const tab = {id: 7, url: origin + "/login"};
  let loaded;
  const ready = new Promise(resolve => {loaded = resolve;});
  const nodes = new Map();
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, {value:"", textContent:"", classList:{contains:()=>true},
      listeners:{}, addEventListener(name, fn) {this.listeners[name] = fn;},
      replaceChildren() {this.value = "";}, add() {loaded();}});
    return nodes.get(id);
  }
  let writes = 0, claims = 0, acks = 0, reads = 0, submits = 0, logs = 0;
  let documentId = "original-doc", replaced = false;
  const form = {id:"verify-sign-in", method:"post", dataset:{challenge}, target:"", elements:[{}],
    submit(){submits++;}, requestSubmit(){submits++;}};
  const location = new URL(tab.url);
  class Input {
    constructor() {
      Object.assign(this, {form, required:true, willValidate:true, validity:{valueMissing:true},
        id:"sign-in-code", autocomplete:"one-time-code", type:"text", isConnected:true});
    }
    closest() {return null;}
    checkVisibility() {return true;}
    getClientRects() {return [{}];}
    getBoundingClientRect() {return {x:0,y:0,width:160,height:24};}
    set value(v) {if (v !== expected) throw Error(); writes++; this.validity.valueMissing=false;}
    get value() {reads++; throw Error();}
    dispatchEvent() {submits++;}
  }
  let field = new Input();
  const doc = {forms:[form], visibilityState:"visible",
    elementFromPoint: () => mode === "overlay" ? {} : field,
    querySelector: () => mode === "captcha" ? {} : null,
    querySelectorAll: () => mode === "conflict" ? [field, new Input()] : [field]};
  const page = {document:doc, location, window:{addEventListener(){}}, isSecureContext:true,
    HTMLInputElement: Input, MutationObserver:class {observe(){} disconnect(){}}};
  page.window.top = page.window;
  vm.createContext(page);
  const scripts = {executeScript: async injection => {
    if (injection.target.tabId !== tab.id || injection.target.documentIds?.[0] &&
        injection.target.documentIds[0] !== documentId) throw Error();
    const [action] = injection.args;
    // The pre-existing password step is outside the challenge page. Supply
    // only the Chrome completion event for that original tab and document.
    if (documentId === "original-doc") return [{documentId,frameId:0,result:{state:action==="check"?"password":"filled"}}];
    if (injection.world !== "ISOLATED") throw Error();
    if (injection.args[2] && mode === "replace") {field = new Input(); replaced = true;}
    if (injection.args[2] && mode === "navigate") location.pathname = "/account";
    if (injection.args[2] && mode === "hidden") doc.visibilityState = "hidden";
    if (injection.args[2] && mode === "expired-at-write") page.Date = {now:()=>Number.MAX_SAFE_INTEGER};
    if (injection.args[2] && mode === "forget-dispatched") await node("forget-pairing").listeners.click();
    if (mode.startsWith("pre-") || (mode.startsWith("late-") && injection.args[2])) {
      const layout = mode.split("-")[1];
      if (layout === "native") doc.querySelector = s => s.split(",").includes("dialog") ? {open:true} : null;
      if (layout === "aria") doc.querySelector = s => s.includes("[role]") ? {role:"alertdialog"} : null;
      if (layout === "shadow") {
        const host = {shadowRoot:{mode:"open", querySelector:()=>new Input()}};
        doc.querySelectorAll = s => s === "*" ? [field,host] : [field];
      }
      if (layout === "closed") {
        const host = {};
        doc.querySelectorAll = s => s === "*" ? [field,host] : [field];
        page.chrome = {dom:{openOrClosedShadowRoot:el => el === host ? {mode:"closed"} : null}};
      }
    }
    const result = vm.runInContext("(" + injection.func.toString() + ")",page)(...injection.args);
    if (result === "filled") {
      if (mode === "reset-after-write") field.validity.valueMissing = true;
      if (mode === "replace-after-write") {
        field = new Input();
        field.validity.valueMissing = false; // Nonempty replacement still has the wrong identity.
      }
      if (mode === "expired-after-write") page.Date = {now:()=>Number.MAX_SAFE_INTEGER};
    }
    if (injection.args[3] && (injection.args[2] !== null || mode === "lost-review")) throw Error();
    return [{documentId, frameId:0, result}];
  }};
  const fetch = async (url, options) => {
    if (options.method === "OPTIONS") return {ok:true, status:204};
    const path = new URL(url).pathname;
    const payload = JSON.parse(options.body);
    const action = payload.message && JSON.parse(payload.message).operation.action;
    if (action === "claim") claims++;
    if (action === "claim" && mode === "forget-racing") await node("forget-pairing").listeners.click();
    if (action === "ack") {
      acks++;
      if (mode === "reset-during-ack") field.validity.valueMissing = true;
      if (mode === "forget-ack") await node("forget-pairing").listeners.click();
      if (mode === "lost") throw Error();
      if (mode === "forged-ack") payload.mac = "0".repeat(64);
    }
    send({path, payload});
    const {status,body} = await receive();
    if (action === "claim") {
      if (mode === "forget-in-transit") await node("forget-pairing").listeners.click();
      if (mode === "forge") return {ok:true,json:async()=>({status:"filled",code:expected})};
      if (mode === "new-doc") documentId = "replaced-doc";
      if (mode === "switched-tab") tab.id++;
      if (mode === "unpair") delete storage.pairingToken;
    }
    return {status,ok:status===200,json:async()=>body};
  };
  const sandbox = {URL,AbortController,TextDecoder,TextEncoder,atob,setTimeout,clearTimeout,crypto:webcrypto,
    console:{log(){logs++;},error(){logs++;},warn(){logs++;}}, document:{getElementById:node},
    Option:class {}, fetch, chrome:{tabs:{query:async()=>[tab]},scripting:scripts,
      storage:{local:{get:async v=>v,set:async()=>{}},session:{
        get:async()=>({...storage}),set:async v=>Object.assign(storage,v),
        remove:async k=>{for (const key of [k].flat()) delete storage[key];}}}}};
  vm.createContext(sandbox);
  for (const file of ["login_fields.js","saved_sign_in.js","popup.js"]) {
    vm.runInContext(readFileSync("../browser_extension/" + file, "utf8"),sandbox);
  }
  await Promise.race([ready, new Promise((_, reject) => setTimeout(reject, 3000))]);
  node("requests").value = "0";
  await node("fill").listeners.click();
  if (mode !== "unsupported" && !storage.savedSignIn) throw Error();
  if (mode === "cancelled") await node("forget-pairing").listeners.click();
  if (mode === "populated") field.validity.valueMissing = false;
  documentId = "challenge-doc";
  location.pathname = "/login/verify/" + challenge;
  form.action = tab.url = location.href;
  if (mode === "redirect") form.action += "/other";
  await node("refresh-requests").listeners.click();
  const confirmed = node("status").textContent.startsWith("Verification filled");
  if (mode.endsWith("-after-write") || mode === "lost-review") {
    if (acks || !node("status").textContent.startsWith("Delivery uncertain.")) throw Error();
  }
  if (mode === "reset-during-ack" && (acks !== 1 || !node("status").textContent.startsWith("Delivery uncertain."))) throw Error();
  if (["forget-racing","forget-in-transit","forget-dispatched","forget-ack"].includes(mode)) {
    if (storage.pairingToken || storage.savedSignIn) throw Error();
    const notice = mode === "forget-racing" ? "Verification canceled." : "Delivery uncertain.";
    if (!node("status").textContent.startsWith(notice)) throw Error();
  }
  if (node("status").textContent.includes(expected)) throw Error();
  await node("refresh-requests").listeners.click();
  if (mode === "replace" && !replaced) throw Error();
  if (node("status").textContent.includes(expected)) throw Error();
  send({done:true,writes,claims,acks,reads,submits,logs,confirmed});
}
run().then(()=>process.exit(0),()=>process.exit(1));
