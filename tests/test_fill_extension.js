/* Node tests for the akdbx fill extension's gesture and sender checks.
 * Mocked Chrome APIs only; no browser, broker or value is involved. */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const root = path.join(__dirname, "../crates/akdbx/assets/fill_extension");
const {userGesture, privateLink, versionText, showConfirm} = require(path.join(root, "popup.js"));
const trust = require(path.join(root, "trust.js"));
const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
// Origin statements that a broker identity signed, with synthetic keys.
const signed = JSON.parse(fs.readFileSync(path.join(__dirname, "origin_statement_fixture.json"), "utf8"));
const copy = value => JSON.parse(JSON.stringify(value));
// A random build ID that per-deployment builds (fill extension 0.18.x and earlier) saved with each record.
const BUILD = "build-one-AAAAAAAAAAAA";
// A saved record; `build`: as a per-deployment build saved it (null: as this generic build saves it).
const recordOf = (message, build = null) => ({v: 1, public_key: message.public_key, key_id: message.statement.key_id,
  origin: message.statement.origin, seq: message.statement.seq, ...(build === null ? {} : {build})});

// Set globals for one call of `fn` (the popup's document and navigator), then restore them.
function withGlobals(values, fn) {
  const saved = Object.fromEntries(Object.keys(values).map(name => [name, Object.getOwnPropertyDescriptor(globalThis, name)]));
  for (const [name, value] of Object.entries(values)) {
    Object.defineProperty(globalThis, name, {value, configurable: true, writable: true});
  }
  const restore = () => {
    for (const [name, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  };
  let result;
  try {
    result = fn();
  } catch (error) {
    restore();
    throw error;
  }
  if (result && typeof result.then === "function") return result.finally(restore);
  restore();
  return result;
}

// `disk`: the version in manifest.json on disk (default: what this worker runs); `version`: what config.js says.
// `globals`: other values a config.js could hold (a stale per-deployment one); this build reads none of them.
function loadBackground({local = {}, answer, fetch, session, version, disk, globals = {},
  browserNamespace = false} = {}) {
  const posted = [];
  const listeners = {};
  // `listeners[name]` is the last listener; `listeners[name + "[]"]` keeps them all.
  const event = name => ({addListener: fn => { listeners[name] = fn; (listeners[name + "[]"] ??= []).push(fn); }});
  const area = store => ({get: async key => (key in store ? {[key]: copy(store[key])} : {}),
    set: async items => { Object.assign(store, copy(items)); },
    remove: async keys => { for (const key of [keys].flat()) delete store[key]; },
    setAccessLevel: options => {
      assert.deepEqual(copy(options), {accessLevel: "TRUSTED_CONTEXTS"});
      return Promise.resolve();
    }});
  // Session storage outlives one service worker: pass the same object to model a restart.
  session = session ?? {};
  const port = {postMessage: m => {
    posted.push(m);
    // A scripted broker answers the popup's state request through the port.
    if (answer && m.type === "request") setTimeout(() => listeners["port.message"]({type: "response", id: m.id, result: answer(m)}));
  }, onMessage: event("port.message"), onDisconnect: event("port.disconnect"), disconnect: () => { port.disconnected = true; }};
  const chrome = {
    runtime: {id: "jjoamaejjkldcjcpgncoomoaagdfimhg", getURL: p => "chrome-extension://jjoamaejjkldcjcpgncoomoaagdfimhg/" + p,
      getManifest: () => manifest, connectNative: () => port, onStartup: event("startup"), onInstalled: event("installed"),
      onMessage: event("message"), lastError: undefined, reloads: 0, reload() { this.reloads += 1; }},
    storage: {session: area(session), local: area(local)},
    alarms: {create: () => {}, clear: () => {}, onAlarm: event("alarm")},
    contextMenus: {create: () => {}, onClicked: event("menu")},
    action: {openPopup: async () => {}},
    windows: {opened: [], removed: [], onRemoved: event("windows.removed"),
      create: async details => { chrome.windows.opened.push(details); return {id: 40 + chrome.windows.opened.length}; },
      remove: async id => { chrome.windows.removed.push(id); }},
    tabs: {get: async () => null, query: async () => []},
    webNavigation: {getAllFrames: async () => []},
    scripting: {executeScript: async () => []},
  };
  // The worker takes no screenshot and adds no style sheet (the pixel check of fill
  // extension 0.5.0 to 0.15.x did both): any such call is recorded here.
  const screen = {css: [], captures: 0};
  chrome.scripting.insertCSS = async details => { screen.css.push(details); };
  chrome.tabs.captureVisibleTab = async () => { screen.captures += 1; return "data:image/png;base64,AAAA"; };
  const sandbox = {chrome, crypto: globalThis.crypto, btoa, atob, setTimeout, clearTimeout, URL, URLSearchParams, TextEncoder,
    TextDecoder, Uint8Array, AbortController, module: {exports: {}}, ...globals};
  if (browserNamespace) sandbox.browser = chrome;  // Chromium148+ exposes both as the same API objects.
  if (version !== undefined) sandbox.AKDBX_EXTENSION_VERSION = version;
  // No network in these tests: the broker's HTTPS statement comes only from a scripted fetch,
  // and the worker's own manifest.json from `disk`.
  const own = chrome.runtime.getURL("manifest.json");
  const onDisk = disk === undefined ? (version ?? manifest.version) : disk;
  sandbox.fetch = async (url, options) => {
    if (url === own) {
      assert.equal(options.cache, "no-store");
      if (onDisk === null) throw new TypeError("missing");
      return {json: async () => ({...manifest, version: onDisk})};
    }
    if (!fetch) throw new TypeError("no network in tests");
    return fetch(url, options);
  };
  vm.createContext(sandbox);
  sandbox.importScripts = (...names) => {
    for (const name of names.filter(n => n !== "config.js")) {
      vm.runInContext(fs.readFileSync(path.join(root, name), "utf8"), sandbox);
    }
  };
  vm.runInContext(fs.readFileSync(path.join(root, "background.js"), "utf8"), sandbox);
  return {exports: sandbox.module.exports, listeners, posted, chrome, local, session, port, screen};
}

test("a Chromium worker starts when browser and chrome namespaces are both present", () => {
  const {listeners} = loadBackground({browserNamespace: true});
  assert.equal(typeof listeners.message, "function");
});

test("popup fills only from a trusted click with user activation", () => {
  assert.equal(userGesture({isTrusted: true}, {isActive: true}), true);
  assert.equal(userGesture({isTrusted: false}, {isActive: true}), false);  // Synthetic click.
  assert.equal(userGesture({isTrusted: true}, {isActive: false}), false);  // No activation.
  assert.equal(userGesture(null, {isActive: true}), false);
});

test("popup opens private links only on the configured broker origin", () => {
  const trusted = "https://localhost:9443";
  assert.equal(privateLink("https://localhost:9443/extension/pair?token=x", "/extension/pair", trusted),
    "https://localhost:9443/extension/pair?token=x");
  assert.equal(privateLink("https://look-alike.example/extension/pair?token=x", "/extension/pair", trusted), null);
  assert.equal(privateLink("https://localhost:9443/extension/pair?token=x", "/extension/pair", null), null);
  assert.equal(privateLink("http://localhost:9443/extension/pair?token=x", "/extension/pair", "http://localhost:9443"), null);
  assert.equal(privateLink("https://u:p@localhost:9443/extension/pair", "/extension/pair", trusted), null);
  assert.equal(privateLink("javascript:alert(1)", "/extension/pair", trusted), null);
});

test("agent fill trusts only the sealed facts and refuses a forged destination", async () => {
  const {exports, chrome} = loadBackground();
  const key = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  exports.setSealKey(key);
  // The broker authorized a bank page; the browser's tab 7 shows another site.
  const facts = {tab_id: 7, document_id: "DOC", chain: [{document_id: "DOC", url: "https://bank.example/login"}],
    kind: "password", pin_id: "p".repeat(32)};
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData: new TextEncoder().encode("fill:" + facts.pin_id)},
    key, new TextEncoder().encode(JSON.stringify({values: {mode: "password", password: "synthetic"}, facts})));
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  chrome.tabs.get = async () => ({id: 7, url: "https://evil.example/login"});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: "https://evil.example/login"}];
  const scripts = [];
  chrome.scripting.executeScript = async details => { scripts.push(details); return [{result: true}]; };
  // A host in the middle claims the evil page is the authorized one.
  const result = await exports.fill({pin_id: facts.pin_id, tab_id: 7, document_id: "DOC", kind: "password",
    top_url: "https://evil.example/login", chain: [{document_id: "DOC", url: "https://evil.example/login"}],
    sealed: {iv: b64(iv), data: b64(data)}, max_age_ms: 1000});
  assert.equal(result.state, "refused");
  assert.ok(scripts.every(s => !String(s.func).includes("__akdbxContent.fill(")));
});

test("service worker accepts popup requests only from its own popup page", async () => {
  const {exports, listeners} = loadBackground();
  const popup = {id: "jjoamaejjkldcjcpgncoomoaagdfimhg", url: "chrome-extension://jjoamaejjkldcjcpgncoomoaagdfimhg/popup.html"};
  assert.equal(exports.fromPopup(popup), true);
  assert.equal(exports.fromPopup({...popup, tab: {id: 1}}), false);            // A content script.
  assert.equal(exports.fromPopup({...popup, url: "https://example.com/"}), false);
  assert.equal(exports.fromPopup({...popup, id: "a".repeat(32)}), false);       // Another extension.
  let answered = false;
  const kept = listeners.message({op: "fill", session: "s", index: 0}, {...popup, tab: {id: 1}}, () => { answered = true; });
  assert.equal(kept, false);
  assert.equal(answered, false);
});

test("service worker sends only its public key and version, and refuses unsealed or foreign values", async () => {
  const {exports, posted} = loadBackground();
  for (let i = 0; i < 50 && !posted.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(posted.length, 1);
  assert.deepEqual(Object.keys(posted[0]).sort(), ["protocol", "public_key", "type", "version"]);
  assert.equal(posted[0].version, manifest.version);
  assert.match(posted[0].public_key, /^[A-Za-z0-9_-]{87}$/);
  assert.match(await exports.localCode(posted[0].public_key), /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  // No agreed key yet: nothing can be unsealed.
  await assert.rejects(exports.unseal({iv: "AAAAAAAAAAAAAAAA", data: "AAAA"}, "fill:x"));
  // A key agreed with another party fails AES-GCM authentication.
  const other = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  exports.setSealKey(other);
  await assert.rejects(exports.unseal({iv: "AAAAAAAAAAAAAAAA", data: "AAAAAAAAAAAAAAAAAAAAAAAA"}, "fill:x"));
});

const settle = async (until, rounds = 50) => {
  for (let i = 0; i < rounds && !until(); i++) await new Promise(resolve => setTimeout(resolve, 10));
};

test("the hello reports the version of config.js, which Chrome caches with the worker", async () => {
  const local = {stale_reload: "0.6.0.1"};
  const {posted, chrome} = loadBackground({version: "0.6.0.7", local});
  await settle(() => posted.length);
  assert.deepEqual(Object.keys(posted[0]).sort(), ["protocol", "public_key", "type", "version"]);
  assert.equal(posted[0].version, "0.6.0.7");
  assert.equal(chrome.runtime.reloads, 0);
  assert.equal("stale_reload" in local, false);  // Running the build on disk: the reload record goes.
});

test("a worker older than the build on disk reloads once; if that does not help it says it is stale", async () => {
  // Chrome kept the worker of build 0.6.0.1; the folder now holds 0.6.0.2.
  const local = {};
  const first = loadBackground({version: "0.6.0.1", disk: "0.6.0.2", local});
  await settle(() => first.chrome.runtime.reloads);
  assert.equal(first.chrome.runtime.reloads, 1);
  assert.equal(first.posted.length, 0);  // No hello: the reload ends this worker.
  assert.equal(local.stale_reload, "0.6.0.2");
  // The worker after the reload still runs 0.6.0.1: no second reload, and the broker hears it.
  const second = loadBackground({version: "0.6.0.1", disk: "0.6.0.2", local});
  await settle(() => second.posted.length);
  assert.equal(second.chrome.runtime.reloads, 0);
  assert.deepEqual([second.posted[0].version, second.posted[0].stale], ["0.6.0.1", true]);
  // A manifest that cannot be read is not a newer build.
  const unread = loadBackground({version: "0.6.0.1", disk: null});
  await settle(() => unread.posted.length);
  assert.equal(unread.posted[0].stale, undefined);
  assert.equal(unread.chrome.runtime.reloads, 0);
});

test("a frame list or pin call to a worker older than the build on disk answers stale, then reloads", async () => {
  const local = {stale_reload: "0.6.0.2"};  // Already reloaded for this build: the hello says stale.
  const {posted, listeners, chrome, port} = loadBackground({version: "0.6.0.1", disk: "0.6.0.2", local});
  await settle(() => posted.length);
  delete local.stale_reload;  // The folder changed again under the running worker.
  const scripts = [];
  chrome.scripting.executeScript = async details => { scripts.push(details); return []; };
  // Two tabs show the URL, one another page: the stale frame answer counts the two, so a URL that
  // another browser also shows stays ambiguous for the broker.
  chrome.tabs.query = async () => [{id: 1, url: "https://example.com/"}, {id: 2, url: "https://example.com/"},
    {id: 3, url: "https://other.example/"}];
  for (const [id, op] of [[1, "frames"], [2, "pin"]]) {
    listeners["port.message"]({type: "call", id, op, top_url: "https://example.com/", tab_id: null});
  }
  await settle(() => posted.length === 3);
  assert.deepEqual(copy(posted.slice(1).map(m => [m.id, m.result]).sort((a, b) => a[0] - b[0])),
    [[1, {ok: false, error: "stale", tabs: 2}], [2, {ok: false, error: "stale"}]]);
  assert.deepEqual(scripts, []);  // Nothing injected from the newer files.
  await settle(() => chrome.runtime.reloads, 60);
  assert.equal(chrome.runtime.reloads, 1);
  assert.equal(port.disconnected, undefined);
});

test("a birth date pin requires a content script with the date field rules", async () => {
  const url = "https://shop.example/account";
  let calls = 0;
  const content = {pin: () => { calls++; return "d".repeat(32); }, diagnose: () => []};
  const {exports, chrome} = loadBackground({globals: {__akdbxContent: content}});
  chrome.tabs.get = async () => ({id: 7, url, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url}];
  chrome.scripting.executeScript = async ({func, args}) => [{result: func && await func(...args)}];
  const pin = field => exports.pin({tab_id: 7, document_id: "DOC", top_url: url, frame_url: null,
    kind: "identity", spec: {selector: "#part", field, field_purpose: field}});
  for (const field of ["bday", "bday-day", "bday-month", "bday-year"]) assert.equal((await pin(field)).ok, false);
  assert.equal(calls, 0);
  content.birthDates = true;
  assert.equal((await pin("bday-day")).ok, true);
  assert.equal(calls, 1);
});

test("a restarted service worker keeps its pairing key, so its code and pending link stay the same", async () => {
  const hello = async posted => {
    for (let i = 0; i < 50 && !posted.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
    return posted[0];
  };
  const session = {};
  const first = loadBackground({session});
  const before = await hello(first.posted);
  assert.ok(session.pairing && session.pairing.publicKey === before.public_key);
  // Chrome stopped the idle worker; the next event starts a new one with the same session storage.
  const second = loadBackground({session});
  const after = await hello(second.posted);
  assert.equal(after.public_key, before.public_key);
  assert.equal(await second.exports.localCode(after.public_key), await first.exports.localCode(before.public_key));
  // A browser restart clears session storage: a new key, so a new code and a new pairing.
  const restarted = await hello(loadBackground({session: {}}).posted);
  assert.notEqual(restarted.public_key, before.public_key);
});

test("frame chains compare exactly", () => {
  const {exports} = loadBackground();
  const a = [{document_id: "A", url: "https://example.com/"}];
  assert.equal(exports.sameChain(a, [{document_id: "A", url: "https://example.com/"}]), true);
  assert.equal(exports.sameChain(a, [{document_id: "B", url: "https://example.com/"}]), false);
});

test("agent fill refuses a pin whose field spec differs from the sealed one", async () => {
  const {exports, chrome} = loadBackground();
  const key = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  exports.setSealKey(key);
  const chain = [{document_id: "DOC", url: "https://shop.example/checkout"}];
  chrome.tabs.get = async () => ({id: 7, url: chain[0].url, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: chain[0].url}];
  const scripts = [];
  chrome.scripting.executeScript = async details => {
    scripts.push(details);
    return [{result: details.files ? undefined : "q".repeat(32)}];
  };
  // The relay asked the browser to pin the name field...
  const pinned = await exports.pin({tab_id: 7, document_id: "DOC", top_url: chain[0].url, frame_url: null, kind: "card",
    spec: {selector: "#name", field: "cc-name", processor: null}});
  assert.equal(pinned.ok, true);
  // ...but the broker authorized and sealed a number fill for "#number".
  const facts = {tab_id: 7, document_id: "DOC", chain, kind: "card", pin_id: pinned.pin_id, max_age_ms: 1000,
    spec: {selector: "#number", field: "cc-number", processor: null}};
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData: new TextEncoder().encode("fill:" + pinned.pin_id)},
    key, new TextEncoder().encode(JSON.stringify({values: {value: "4111111111111111"}, facts})));
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  const count = scripts.length;
  const result = await exports.fill({pin_id: pinned.pin_id, sealed: {iv: b64(iv), data: b64(data)}});
  assert.equal(result.state, "refused");
  assert.ok(scripts.slice(count).every(s => !String(s.func).includes("__akdbxContent.fill(")));
});

// A broker identity key, its saved trust record and a signature over one connection.
async function signedChannel(extensionKey) {
  const identity = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false, ["sign"]);
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", identity.publicKey));
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  const keyId = b64(new Uint8Array(await crypto.subtle.digest("SHA-256", point)));
  const ecdh = await crypto.subtle.generateKey({name: "ECDH", namedCurve: "P-256"}, true, ["deriveBits"]);
  const brokerKey = b64(new Uint8Array(await crypto.subtle.exportKey("raw", ecdh.publicKey)));
  const statement = {broker_key: brokerKey, extension_key: extensionKey, key_id: keyId, type: "akdbx-channel", v: 1};
  const signature = b64(new Uint8Array(await crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, identity.privateKey,
    new TextEncoder().encode(trust.canonical(statement)))));
  const record = {v: 1, public_key: b64(point), key_id: keyId, origin: "https://localhost:9443", seq: 1};
  return {record, brokerKey, signature};
}

test("a read answers only a signed broker connection and facts sealed for that pin, sealed to the broker", async () => {
  const local = {};
  const {exports, chrome} = loadBackground({local});
  const key = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  exports.setSealKey(key);
  exports.setCaptureKey(key);
  const chain = [{document_id: "DOC", url: "https://keys.example/new"}];
  chrome.tabs.get = async () => ({id: 7, url: chain[0].url, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: chain[0].url}];
  const scripts = [];
  chrome.scripting.executeScript = async details => {
    scripts.push(details);
    const source = String(details.func);
    if (details.files) return [{}];
    if (source.includes(".pin(")) return [{result: "r".repeat(32)}];
    if (source.includes(".read(")) return [{result: "sk_synthetic_value"}];
    return [{result: true}];
  };
  const spec = {selector: "#secret", frame_origin: null};
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  const sealFor = async (context, facts) => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData: new TextEncoder().encode(context)}, key,
      new TextEncoder().encode(JSON.stringify({values: {}, facts})));
    return {iv: b64(iv), data: b64(data)};
  };
  const readOnce = async () => {
    const pinned = await exports.pin({tab_id: 7, document_id: "DOC", top_url: chain[0].url, frame_url: null, kind: "read", spec});
    assert.equal(pinned.ok, true);
    const facts = {tab_id: 7, document_id: "DOC", chain, kind: "read", pin_id: pinned.pin_id, max_age_ms: 1000, spec};
    return [pinned.pin_id, await exports.read({pin_id: pinned.pin_id, sealed: await sealFor("read:" + pinned.pin_id, facts)})];
  };
  const extensionKey = (await exports.pairingKeys()).publicKey;
  const {record, brokerKey, signature} = await signedChannel(extensionKey);
  // No trusted identity yet, then a signature for another extension key: nothing is read.
  exports.setChannel({brokerKey, signature});
  assert.equal((await readOnce())[1].state, "refused");
  local.broker_trust = record;
  exports.setChannel({brokerKey, signature: (await signedChannel("A".repeat(87))).signature});
  assert.equal((await readOnce())[1].state, "refused");
  assert.ok(scripts.every(s => !String(s.func).includes("__akdbxContent.read(")));
  exports.setChannel({brokerKey, signature});
  // A fill-sealed message is not a read request.
  const pinned = await exports.pin({tab_id: 7, document_id: "DOC", top_url: chain[0].url, frame_url: null, kind: "read", spec});
  const facts = {tab_id: 7, document_id: "DOC", chain, kind: "read", pin_id: pinned.pin_id, max_age_ms: 1000, spec};
  const asFill = await exports.read({pin_id: pinned.pin_id, sealed: await sealFor("fill:" + pinned.pin_id, facts)});
  assert.equal(asFill.state, "refused");
  assert.ok(scripts.every(s => !String(s.func).includes("__akdbxContent.read(")));
  const [pinId, good] = await readOnce();
  assert.equal(good.state, "read");
  assert.ok(!JSON.stringify(good).includes("sk_synthetic_value"));
  const iv = Buffer.from(good.sealed.iv, "base64url"), data = Buffer.from(good.sealed.data, "base64url");
  const plain = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name: "AES-GCM", iv,
    additionalData: new TextEncoder().encode("capture:" + pinId)}, key, data)));
  assert.equal(plain.value, "sk_synthetic_value");
  assert.equal(JSON.stringify(plain.facts), JSON.stringify({tab_id: 7, document_id: "DOC", chain, pin_id: pinId}));
});

test("a port keeps its first broker key: a second attached message cannot swap the keys", async () => {
  const {exports, port, posted} = loadBackground();
  for (let i = 0; i < 50 && !posted.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  const brokerKey = async () => {
    const pair = await crypto.subtle.generateKey({name: "ECDH", namedCurve: "P-256"}, true, ["deriveBits"]);
    return b64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
  };
  const first = await brokerKey(), second = await brokerKey();
  exports.onHost(port, {type: "attached", connected: true, broker_public_key: first});
  const kept = exports.channel();
  assert.equal(kept.brokerKey, first);
  exports.onHost(port, {type: "attached", connected: true, broker_public_key: second, channel_signature: "A".repeat(86)});
  const after = exports.channel();
  assert.equal(after.brokerKey, first);
  assert.equal(after.captureKey, kept.captureKey);
  assert.equal(after.sealKey, kept.sealKey);
  assert.equal(after.signature, null);  // A signature for another key never attaches to this one.
});

test("popup compares origins as the browser serializes them", () => {
  assert.equal(privateLink("https://localhost/extension/pair?token=x", "/extension/pair", "https://localhost:443"),
    "https://localhost/extension/pair?token=x");
});

test("released pins do not evict a live pin's spec record", async () => {
  const {exports, chrome} = loadBackground();
  const key = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  exports.setSealKey(key);
  const chain = [{document_id: "DOC", url: "https://shop.example/checkout"}];
  chrome.tabs.get = async () => ({id: 7, url: chain[0].url, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: chain[0].url}];
  let next = 0;
  chrome.scripting.executeScript = async details => {
    if (details.files) return [{}];
    const source = String(details.func);
    if (source.includes(".pin(")) return [{result: String(next++).padStart(32, "0")}];
    return [{result: source.includes(".fill(") ? "filled" : true}];
  };
  const spec = {selector: "#number", field: "cc-number", processor: null};
  const request = {tab_id: 7, document_id: "DOC", top_url: chain[0].url, frame_url: null, kind: "card", spec};
  const live = await exports.pin(request);
  for (let i = 0; i < 33; i++) {
    const other = await exports.pin(request);
    await exports.release({tab_id: 7, document_id: "DOC", pin_id: other.pin_id});
  }
  const facts = {tab_id: 7, document_id: "DOC", chain, kind: "card", pin_id: live.pin_id, max_age_ms: 1000, spec};
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData: new TextEncoder().encode("fill:" + live.pin_id)},
    key, new TextEncoder().encode(JSON.stringify({values: {value: "4111111111111111"}, facts})));
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  const result = await exports.fill({pin_id: live.pin_id, sealed: {iv: b64(iv), data: b64(data)}});
  assert.equal(result.state, "filled");
});

// A card pin and its fill with a scripted content script. `local` is the extension's
// local storage: fill extension 0.5.0 to 0.15.x stored Enhanced security there.
async function pinAndFill(local) {
  const {exports, chrome, screen} = loadBackground({local});
  const key = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  exports.setSealKey(key);
  const chain = [{document_id: "DOC", url: "https://shop.example/checkout"}];
  chrome.tabs.get = async () => ({id: 7, url: chain[0].url, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: chain[0].url}];
  const calls = [];
  chrome.scripting.executeScript = async details => {
    if (details.files) return [{}];
    const source = String(details.func);
    calls.push([source, details.args]);
    if (source.includes(".pin(")) return [{result: "c".repeat(32)}];
    return [{result: source.includes(".fill(") ? "filled" : true}];
  };
  const spec = {selector: "#number", field: "cc-number", processor: null};
  const pinned = await exports.pin({tab_id: 7, document_id: "DOC", top_url: chain[0].url, frame_url: null, kind: "card", spec});
  const facts = {tab_id: 7, document_id: "DOC", chain, kind: "card", pin_id: pinned.pin_id, max_age_ms: 1000, spec};
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData: new TextEncoder().encode("fill:" + pinned.pin_id)},
    key, new TextEncoder().encode(JSON.stringify({values: {value: "4111111111111111"}, facts})));
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  const result = await exports.fill({pin_id: pinned.pin_id, sealed: {iv: b64(iv), data: b64(data)}});
  return {pinned, result, screen, calls};
}

test("a stored Enhanced security setting is ignored: the pin and fill run the DOM checks only", async () => {
  // Fill extension 0.5.0 to 0.15.x stored this when the user turned the setting on; 0.16.0 keeps filling.
  for (const local of [{}, {settings: {enhanced_security: true}}, {settings: {enhanced_security: false}}]) {
    const {pinned, result, screen, calls} = await pinAndFill(copy(local));
    assert.equal(pinned.ok, true, JSON.stringify(local));
    assert.equal(result.state, "filled");
    // No screenshot, no style sheet, and no call to a cover check that content.js no longer has.
    assert.equal(screen.captures, 0);
    assert.equal(screen.css.length, 0);
    assert.ok(calls.every(([source]) => !/\.(clear|challengeSpec|challengeHeld|painted|guardPoint)\(/.test(source)));
    // The fill gets the pin, kind, values and deadline only.
    const fills = calls.filter(([source]) => source.includes(".fill("));
    assert.equal(fills.length, 1);
    assert.equal(fills[0][1].length, 4);
  }
});

test("the manifest asks for https pages only and has no settings page", () => {
  assert.deepEqual(manifest.host_permissions, ["https://*/*"]);
  assert.equal(manifest.optional_host_permissions, undefined);
  assert.equal(manifest.options_ui, undefined);
  for (const name of ["options.html", "options.js", "options.css"]) assert.equal(fs.existsSync(path.join(root, name)), false);
  // The worker, the content script and the popup take no screenshot, add no style sheet and open no settings page.
  for (const name of ["background.js", "content.js", "popup.js"]) {
    const source = fs.readFileSync(path.join(root, name), "utf8");
    assert.ok(!/captureVisibleTab|insertCSS|removeCSS|trackVisibility|openOptionsPage/.test(source), name);
  }
});

test("popup footer shows the extension's own version", () => {
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
  assert.equal(versionText(manifest), "akdbx extension " + manifest.version);
  assert.equal(versionText({version: "<b>1</b>"}), "akdbx extension");
  assert.equal(versionText(null), "akdbx extension");
  // An AMO-signed Firefox build (akdbx extension sign) has nine digits in its fourth part.
  assert.equal(versionText({version: "0.17.0.111058001"}), "akdbx extension 0.17.0.111058001");
  assert.equal(versionText({version: "0.17.0.1110580010"}), "akdbx extension");
});

// ----- broker trust: signed origin statements ---------------------------------------
const LOCAL = "https://localhost:9443";
const RELAY = "https://abcdefghijkl.akdbx.link";

test("the canonical statement bytes equal the ones Python signs", () => {
  assert.equal(trust.canonical(signed.first.statement), signed.canonical);
  // Key order in the message does not matter; the bytes are always sorted.
  const reordered = {v: 1, seq: 1, origin: LOCAL, key_id: signed.first.statement.key_id, type: "akdbx-origin"};
  assert.equal(trust.canonical(reordered), signed.canonical);
});

test("a statement signed by the Python broker verifies", async () => {
  const {v, ...facts} = recordOf(signed.first, null);
  assert.deepEqual(await trust.verifyIdentity(signed.first), facts);
  assert.equal((await trust.verifyIdentity(signed.moved)).origin, RELAY);
  assert.equal((await trust.verifyIdentity(signed.ipv6)).origin, "https://[::1]:9443");
});

test("a changed, malformed or misnamed statement does not verify", async () => {
  const changes = [
    m => { m.statement.origin = RELAY; },                         // Origin changed after signing.
    m => { m.statement.seq = 9; },                                // Sequence changed after signing.
    m => { m.statement.extra = true; },
    m => { delete m.signature; },
    m => { m.signature = m.signature.slice(0, 80); },
    m => { m.public_key = signed.other_key.public_key; },        // Another key: the key id no longer matches.
    m => { m.statement.seq = 2 ** 53; },
    m => { m.statement.seq = "1"; },
    m => { m.statement.v = 2; },
  ];
  for (const change of changes) {
    const message = copy(signed.first);
    change(message);
    assert.equal(await trust.verifyIdentity(message), null);
  }
  assert.equal(await trust.verifyIdentity(signed.bad_origin), null);    // Signed, but the origin has a path.
  assert.equal(await trust.verifyIdentity(signed.wrong_key_id), null);  // Signed, but names another key.
  for (const value of [null, [], "x", {statement: signed.first.statement}]) assert.equal(await trust.verifyIdentity(value), null);
});

test("only exact HTTPS origins are valid", () => {
  for (const good of [LOCAL, RELAY, "https://localhost", "https://[::1]:9443", "https://127.0.0.1:9443"]) {
    assert.equal(trust.validOrigin(good), true, good);
  }
  for (const bad of ["http://localhost:9443", LOCAL + "/", LOCAL + "/x", LOCAL + "?a", "https://u:p@localhost",
    "https://localhost:443", "https://LOCALHOST", "https://exa mple.test", "https://xn--", "javascript:alert(1)", null, 7]) {
    assert.equal(trust.validOrigin(bad), false, String(bad));
  }
});

// A statement that a fresh key signs in the test: the key a replaced native host could make itself.
async function hostKeyStatement(origin, seq = 1) {
  const pair = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false, ["sign", "verify"]);
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  const statement = {type: "akdbx-origin", v: 1, origin, seq,
    key_id: b64(new Uint8Array(await crypto.subtle.digest("SHA-256", point)))};
  const signature = await crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, pair.privateKey,
    new TextEncoder().encode(trust.canonical(statement)));
  return {public_key: b64(point), statement, signature: b64(new Uint8Array(signature))};
}

// A scripted HTTPS answer for the broker's identity page.
function identityFetch(body, {status = 200, type = "application/json", calls = []} = {}) {
  return async (url, options) => {
    calls.push({url, options});
    if (body instanceof Error) throw body;
    const text = typeof body === "string" ? body : JSON.stringify(body);
    return {status, redirected: false, url, headers: {get: name => (name.toLowerCase() === "content-type" ? type : null)},
      text: async () => text};
  };
}

test("first use: the host's origin is only a proposal; nothing opens and nothing is read or stored", async () => {
  const first = await trust.verifyIdentity(signed.first);
  for (const fetched of [undefined, null, first]) {
    const decision = trust.decide(null, first, true, fetched);
    assert.deepEqual([decision.origin, decision.propose, decision.error], [null, LOCAL, null]);
    assert.deepEqual([decision.store, decision.fetch, decision.reset, decision.forget, decision.learned],
      [undefined, undefined, false, false, false]);
  }
  // A statement that does not verify, or none at all (a broker before 0.29.0): no proposal either.
  const invalid = trust.decide(null, null, true);
  assert.deepEqual([invalid.origin, invalid.propose, invalid.store, invalid.fetch], [null, null, undefined, undefined]);
  assert.match(invalid.error, /could not be verified/);
  const none = trust.decide(null, null, false);
  assert.deepEqual([none.origin, none.propose], [null, null]);
  assert.match(none.error, /sent no signed address/);
  // Nothing saved, or a record this build does not trust: nothing is trusted.
  for (const stored of [{v: 1, reset: true}, {v: 2, origin: LOCAL}, {v: 1, origin: "http://localhost:9443"}, "x", []]) {
    assert.equal(trust.trustedOrigin(stored), null);
    assert.equal(trust.decide(stored, first, true).propose, LOCAL);
  }
  assert.deepEqual(trust.originRecord(LOCAL), {v: 1, origin: LOCAL});
  assert.equal(trust.originRecord("https://look-alike.example.test/x"), null);
});

test("after the user confirms, the confirmed origin's HTTPS page alone binds the first key", async () => {
  const first = await trust.verifyIdentity(signed.first);
  const confirmed = trust.originRecord(LOCAL);
  assert.equal(trust.trustedOrigin(confirmed), LOCAL);
  assert.equal(trust.trustedKey(confirmed), null);
  const pending = trust.decide(confirmed, first, true);
  assert.deepEqual([pending.origin, pending.fetch, pending.store, pending.propose], [LOCAL, LOCAL, undefined, null]);
  const learned = trust.decide(confirmed, first, true, first);
  assert.equal(learned.learned, true);
  assert.deepEqual(learned.store, recordOf(signed.first));
  // A replaced host sends its own key for the confirmed origin; the broker's page has the real one.
  const forged = await trust.verifyIdentity(await hostKeyStatement(LOCAL));
  const mismatch = trust.decide(confirmed, forged, true, first);
  assert.deepEqual([mismatch.origin, mismatch.store, mismatch.reset, mismatch.forget], [LOCAL, undefined, false, false]);
  assert.match(mismatch.error, /another identity than the native host sent/);
  // The page answers with a statement for another origin: refused.
  const offOrigin = trust.decide(confirmed, first, true, await trust.verifyIdentity(signed.moved));
  assert.deepEqual([offOrigin.origin, offOrigin.store], [LOCAL, undefined]);
  assert.ok(offOrigin.error);
  // The read failed: keep the confirmed origin, store nothing, no warning; the next statement tries again.
  const failed = trust.decide(confirmed, first, true, null);
  assert.deepEqual([failed.origin, failed.store, failed.error, failed.fetch], [LOCAL, undefined, null, undefined]);
  // An older broker sends no statement: the confirmed origin works for links, and no key is learned.
  assert.equal(trust.decide(confirmed, null, false).origin, LOCAL);
  // The host names another origin than the confirmed one: nothing is read there; only the user can forget.
  const moved = await trust.verifyIdentity(signed.moved);
  const refused = trust.decide(confirmed, moved, true);
  assert.deepEqual([refused.origin, refused.fetch, refused.store, refused.reset, refused.forget, refused.propose],
    [LOCAL, undefined, undefined, false, true, null]);
  assert.match(refused.error, /names https:\/\/abcdefghijkl\.akdbx\.link, but this extension trusts https:\/\/localhost:9443/);
  assert.match(refused.error, /forget this broker below/);
});

test("after a reset, the kept origin's HTTPS page alone binds the next key", async () => {
  for (const afterReset of [trust.originRecord(RELAY)]) {
    const fresh = await trust.verifyIdentity(await hostKeyStatement(RELAY));
    const pending = trust.decide(afterReset, fresh, true);
    assert.deepEqual([pending.origin, pending.fetch, pending.store], [RELAY, RELAY, undefined]);
    const learned = trust.decide(afterReset, fresh, true, fresh);
    assert.equal(learned.learned, true);
    assert.deepEqual(learned.store, {v: 1, ...fresh});
    // The read failed: nothing is stored.
    const failed = trust.decide(afterReset, fresh, true, null);
    assert.deepEqual([failed.origin, failed.store, failed.learned], [RELAY, undefined, false]);
    // The page has another key than the host sent: nothing is stored.
    const forged = await trust.verifyIdentity(await hostKeyStatement(RELAY));
    const refused = trust.decide(afterReset, forged, true, fresh);
    assert.equal(refused.store, undefined);
    assert.match(refused.error, /another identity/);
    // The host names another origin: no reset can help; the user may forget this broker.
    const off = trust.decide(afterReset, await trust.verifyIdentity(signed.first), true);
    assert.deepEqual([off.origin, off.fetch, off.store, off.reset, off.forget], [RELAY, undefined, undefined, false, true]);
  }
});

test("the identity page is read with no redirect, no credentials and no cache, and only a valid answer counts", async () => {
  const calls = [];
  const facts = await trust.fetchIdentity(LOCAL, identityFetch(signed.first, {calls}));
  assert.deepEqual(facts, await trust.verifyIdentity(signed.first));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, LOCAL + "/.well-known/akdbx-identity");
  const {redirect, credentials, cache, method} = calls[0].options;
  assert.deepEqual({redirect, credentials, cache, method}, {redirect: "error", credentials: "omit", cache: "no-store", method: "GET"});
  assert.ok(calls[0].options.signal);
  assert.equal(await trust.fetchIdentity(LOCAL, identityFetch(signed.first, {status: 404})), null);
  assert.equal(await trust.fetchIdentity(LOCAL, identityFetch(signed.first, {type: "text/html"})), null);
  assert.equal(await trust.fetchIdentity(LOCAL, identityFetch("{not json")), null);
  assert.equal(await trust.fetchIdentity(LOCAL, identityFetch(signed.wrong_key_id)), null);
  assert.equal(await trust.fetchIdentity(LOCAL, identityFetch("x".repeat(5000))), null);
  assert.equal(await trust.fetchIdentity(LOCAL, identityFetch(new TypeError("network"))), null);
  assert.equal(await trust.fetchIdentity(LOCAL + "/x", identityFetch(signed.first)), null);
  const redirected = async url => ({status: 200, redirected: true, url, headers: {get: () => "application/json"},
    text: async () => JSON.stringify(signed.first)});
  assert.equal(await trust.fetchIdentity(LOCAL, redirected), null);
  // A page that never answers ends at the timeout.
  const hang = (url, options) => new Promise((resolve, reject) => options.signal.addEventListener("abort", () => reject(new Error("aborted"))));
  assert.equal(await trust.fetchIdentity(LOCAL, hang, 20), null);
});

test("a signed origin change with a higher sequence replaces the stored origin", async () => {
  const decision = trust.decide(recordOf(signed.first), await trust.verifyIdentity(signed.moved), true);
  assert.equal(decision.origin, RELAY);
  assert.equal(decision.changed, true);
  assert.equal(decision.from, LOCAL);
  assert.deepEqual(decision.store, recordOf(signed.moved));
  assert.equal(decision.error, null);
  const same = trust.decide(recordOf(signed.moved), await trust.verifyIdentity(signed.moved), true);
  assert.deepEqual([same.origin, same.store, same.error, same.forget], [RELAY, undefined, null, false]);
});

test("a rollback, a conflicting statement, a bad statement or another key keeps the stored origin", async () => {
  const stored = recordOf(signed.moved);
  const rollback = trust.decide(stored, await trust.verifyIdentity(signed.first), true);
  assert.deepEqual([rollback.origin, rollback.store, rollback.forget], [RELAY, undefined, false]);
  assert.match(rollback.error, /older origin statement/);
  const conflict = trust.decide(stored, await trust.verifyIdentity(signed.same_seq_other_origin), true);
  assert.deepEqual([conflict.origin, conflict.store, conflict.forget], [RELAY, undefined, false]);
  assert.ok(conflict.error);
  const invalid = trust.decide(stored, null, true);
  assert.equal(invalid.origin, RELAY);
  assert.match(invalid.error, /could not be verified/);
  // A host that drops the statement changes nothing.
  assert.equal(trust.decide(stored, null, false).origin, RELAY);
});

test("another broker key keeps the saved record but leaves no origin for links", async () => {
  const stored = recordOf(signed.moved);
  // The same origin with another key: a reset is offered, and no link opens meanwhile.
  const sameOrigin = trust.decide(stored, await trust.verifyIdentity(await hostKeyStatement(RELAY, 9)), true);
  assert.deepEqual([sameOrigin.origin, sameOrigin.store, sameOrigin.reset, sameOrigin.forget], [null, undefined, true, false]);
  assert.match(sameOrigin.error, /another identity key/);
  assert.match(sameOrigin.error, /did not set up this broker again yourself, do not reset and do not enter your master password/);
  // Another key and another origin: no reset (it could not bind there); the user may forget the broker.
  const otherKey = trust.decide(stored, await trust.verifyIdentity(signed.other_key), true);
  assert.deepEqual([otherKey.origin, otherKey.store, otherKey.reset, otherKey.forget, otherKey.propose],
    [null, undefined, false, true, null]);
  assert.match(otherKey.error, /forget this broker below/);
});

test("a per-deployment build's record is never trusted: the popup asks once after the update", async () => {
  // Those builds saved the random build ID of their config.js with each record.
  const legacy = recordOf(signed.first, BUILD);
  assert.equal(trust.trustedOrigin(legacy), null);
  assert.equal(trust.trustedKey(legacy), null);
  // Even a statement with the saved key, origin and sequence proves nothing: statements are public and carry no
  // freshness, so a replaced host could replay it. The popup asks to confirm the origin, as on first use.
  for (const statement of [signed.first, signed.moved]) {
    const decision = trust.decide(legacy, await trust.verifyIdentity(statement), true);
    assert.deepEqual([decision.origin, decision.propose, decision.store, decision.fetch],
      [null, statement.statement.origin, undefined, undefined]);
  }
  // A record with no build field (an unreleased 0.3.0 build) is in this build's own format.
  assert.equal(trust.trustedOrigin(recordOf(signed.first)), LOCAL);
});

test("a per-deployment build's stale record never brings back a broker that a later rebuild replaced", async () => {
  // Built for A, key A bound; then rebuilt for broker B, which never bound its key: record A stayed in storage,
  // ignored by build B. After the update, record A must not count again.
  const stale = recordOf(signed.first, BUILD);
  const keyB = await trust.verifyIdentity(await hostKeyStatement(RELAY));
  const otherKey = trust.decide(stale, keyB, true);
  assert.deepEqual([otherKey.origin, otherKey.propose, otherKey.store, otherKey.fetch, otherKey.forget],
    [null, RELAY, undefined, undefined, false]);
  // A replaced host that sends no statement, or one that does not verify, gets no link on A either.
  const silent = trust.decide(stale, null, false);
  assert.deepEqual([silent.origin, silent.store], [null, undefined]);
  assert.match(silent.error, /sent no signed address/);
  assert.deepEqual([trust.decide(stale, null, true).origin, trust.decide(stale, null, true).store], [null, undefined]);
  // An older statement of key A (a rollback) is no proof either: nothing is adopted.
  const rollback = trust.decide(recordOf(signed.moved, BUILD), await trust.verifyIdentity(signed.first), true);
  assert.deepEqual([rollback.origin, rollback.store, rollback.propose], [null, undefined, LOCAL]);
  // A reset that such a build kept (origin only) is not adopted: the next origin needs a confirmation.
  const reset = {v: 1, reset: true, origin: LOCAL, build: BUILD};
  assert.equal(trust.trustedOrigin(reset), null);
  assert.deepEqual([trust.decide(reset, await trust.verifyIdentity(signed.first), true).propose,
    trust.decide(reset, await trust.verifyIdentity(signed.first), true).fetch], [LOCAL, undefined]);
});

function brokerAnswer(fields) {
  return () => ({ok: true, channel: "c0ffee00", protocol: 1, broker_public_key: "x", ...copy(fields)});
}

test("first use in the popup: nothing opens until the user confirms the shown origin; then the key is bound", async () => {
  let fields = {paired: false, locked: true, pairing: {code: "AAAA-AAAA", url: LOCAL + "/extension/pair?token=t1"},
    identity: signed.first};
  const local = {};
  const calls = [];
  const {exports} = loadBackground({local, answer: () => brokerAnswer(fields)(), fetch: identityFetch(signed.first, {calls})});
  let state = await exports.popupState();
  assert.deepEqual([state.origin, state.propose_origin, state.pairing_url, state.trust_error], [null, LOCAL, null, null]);
  assert.deepEqual([state.origin_learned, state.trust_reset, state.trust_forget], [false, false, false]);
  assert.equal(calls.length, 0);  // No read on the host's word alone.
  assert.equal(local[trust.STORAGE_KEY], undefined);
  // The user clicks "Trust this address" for exactly that origin: it is saved, and its HTTPS page binds the key.
  const confirmed = copy(await exports.popupConfirm({op: "confirm-origin", origin: LOCAL}));
  assert.deepEqual(confirmed, {ok: true, origin: LOCAL, origin_learned: true});
  assert.deepEqual(calls.map(c => c.url), [LOCAL + "/.well-known/akdbx-identity"]);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
  state = await exports.popupState();
  assert.deepEqual([state.origin, state.propose_origin, state.pairing_url], [LOCAL, null, LOCAL + "/extension/pair?token=t1"]);
  // The broker restarted on the relay origin and signed it with the stored key: no confirmation, no reload.
  fields = {paired: true, locked: true, unlock_url: RELAY + "/?token=u1", identity: signed.moved};
  state = await exports.popupState();
  assert.deepEqual([state.origin, state.unlock_url, state.origin_changed], [RELAY, RELAY + "/?token=u1", true]);
  assert.equal(local[trust.STORAGE_KEY].seq, 2);
  assert.equal(calls.length, 1);  // A signed change needs no read.
  // A replaced host replays the first statement and a link to the old origin.
  fields = {paired: true, locked: true, unlock_url: LOCAL + "/?token=u2", identity: signed.first};
  state = await exports.popupState();
  assert.deepEqual([state.origin, state.unlock_url], [RELAY, null]);
  assert.match(state.trust_error, /older origin statement/);
  // Or claims another key and a look-alike page: no link, no proposal, no reset.
  fields = {paired: false, locked: true, pairing: {code: "AAAA-AAAA", url: "https://look-alike.example.test/extension/pair?token=t"},
    identity: signed.other_key};
  state = await exports.popupState();
  assert.deepEqual([state.pairing_url, state.origin, state.propose_origin, state.trust_reset, state.trust_forget],
    [null, null, null, false, true]);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.moved));
});

test("the confirmation saves only the origin the host names now, only once, and only from the popup", async () => {
  let fields = {paired: false, locked: true, identity: signed.first};
  const local = {};
  const calls = [];
  const {exports, listeners} = loadBackground({local, answer: () => brokerAnswer(fields)(),
    fetch: identityFetch(signed.first, {calls})});
  // Another origin than the host names, an invalid one, or none: nothing saved, nothing read.
  for (const origin of [RELAY, LOCAL + "/", "http://localhost:9443", null, undefined]) {
    const refused = await exports.popupConfirm({op: "confirm-origin", origin});
    assert.equal(refused.ok, false, String(origin));
    assert.equal(local[trust.STORAGE_KEY], undefined);
  }
  // The host's statement changed after the popup showed the origin.
  fields = {paired: false, locked: true, identity: signed.moved};
  assert.match((await exports.popupConfirm({origin: LOCAL})).error, /address changed/);
  // A statement that does not verify, or none.
  fields = {paired: false, locked: true, identity: {...copy(signed.first), signature: signed.moved.signature}};
  assert.equal((await exports.popupConfirm({origin: LOCAL})).ok, false);
  fields = {paired: false, locked: true};
  assert.equal((await exports.popupConfirm({origin: LOCAL})).ok, false);
  assert.equal(local[trust.STORAGE_KEY], undefined);
  assert.equal(calls.length, 0);
  // Web pages and content scripts cannot send it: only the popup page's own messages reach the handlers.
  const popup = {id: "jjoamaejjkldcjcpgncoomoaagdfimhg", url: "chrome-extension://jjoamaejjkldcjcpgncoomoaagdfimhg/popup.html"};
  fields = {paired: false, locked: true, identity: signed.first};
  for (const sender of [{...popup, tab: {id: 1}}, {...popup, url: "https://localhost:9443/"}, {...popup, id: "x"}]) {
    assert.equal(listeners.message({op: "confirm-origin", origin: LOCAL}, sender, () => {}), false);
  }
  await exports.trustIdle();
  assert.equal(local[trust.STORAGE_KEY], undefined);
  // The popup's message saves it once; a second confirmation is refused and changes nothing.
  const answer = copy(await new Promise(resolve => listeners.message({op: "confirm-origin", origin: LOCAL}, popup, resolve)));
  assert.deepEqual(answer, {ok: true, origin: LOCAL, origin_learned: true});
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
  fields = {paired: false, locked: true, identity: signed.other_key};
  assert.match((await exports.popupConfirm({origin: signed.other_key.statement.origin})).error, /already trusts/);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
});

test("a failed read after the confirmation keeps the confirmed origin and retries", async () => {
  const fields = {paired: false, locked: true, pairing: {code: "AAAA-AAAA", url: LOCAL + "/extension/pair?token=t1"},
    identity: signed.first};
  const local = {};
  let page = new TypeError("connection refused");
  const calls = [];
  const fetch = (url, options) => identityFetch(page, {calls})(url, options);
  const {exports} = loadBackground({local, answer: brokerAnswer(fields), fetch});
  assert.deepEqual(copy(await exports.popupConfirm({origin: LOCAL})), {ok: true, origin: LOCAL, origin_learned: false});
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, origin: LOCAL});
  let state = await exports.popupState();
  // The confirmed origin works for links, as a built origin did; no key is learned from the host alone.
  assert.deepEqual([state.origin, state.pairing_url, state.origin_learned, state.trust_error],
    [LOCAL, LOCAL + "/extension/pair?token=t1", false, null]);
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, origin: LOCAL});
  assert.equal(calls.length, 2);
  // The next popup reads the page again and then learns the key.
  page = signed.first;
  state = await exports.popupState();
  assert.equal(calls.length, 3);
  assert.equal(state.origin_learned, true);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
});

test("a replaced host's own key for the confirmed origin is refused when the HTTPS page has another", async () => {
  const forged = await hostKeyStatement(LOCAL);
  const local = {};
  const {exports} = loadBackground({local, fetch: identityFetch(signed.first),
    answer: brokerAnswer({paired: false, locked: true, pairing: {code: "AAAA-AAAA", url: LOCAL + "/extension/pair?token=t"},
      identity: forged})});
  const confirmed = copy(await exports.popupConfirm({origin: LOCAL}));
  assert.deepEqual(confirmed, {ok: true, origin: LOCAL, origin_learned: false});
  const state = await exports.popupState();
  assert.equal(state.origin, LOCAL);
  assert.match(state.trust_error, /another identity than the native host sent/);
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, origin: LOCAL});
  // Without a stored key, the forged key can never sign a move away from the confirmed origin.
  const moved = await hostKeyStatement(RELAY, 2);
  const again = loadBackground({local, fetch: identityFetch(signed.first),
    answer: brokerAnswer({paired: true, locked: true, unlock_url: RELAY + "/?token=u", identity: moved})});
  const next = await again.exports.popupState();
  assert.deepEqual([next.origin, next.unlock_url, next.trust_forget], [LOCAL, null, true]);
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, origin: LOCAL});
});

test("one build, two brokers: each user's extension trusts only the broker that its user confirmed", async () => {
  const brokerB = await hostKeyStatement(RELAY);
  const users = [[signed.first, LOCAL], [brokerB, RELAY]].map(([identity, origin]) => {
    const local = {};
    const calls = [];
    const fields = {paired: false, locked: true, pairing: {code: "AAAA-AAAA", url: origin + "/extension/pair?token=t"}, identity};
    return {identity, origin, local, calls, ...loadBackground({local, answer: brokerAnswer(fields),
      fetch: identityFetch(identity, {calls})})};
  });
  for (const user of users) {
    assert.equal((await user.exports.popupState()).propose_origin, user.origin);
    assert.equal((await user.exports.popupConfirm({origin: user.origin})).origin_learned, true);
    assert.deepEqual(user.calls.map(c => c.url), [user.origin + "/.well-known/akdbx-identity"]);
    assert.equal(user.local[trust.STORAGE_KEY].key_id, user.identity.statement.key_id);
    assert.equal((await user.exports.popupState()).pairing_url, user.origin + "/extension/pair?token=t");
  }
  // The same files run for both: nothing in the build named either broker.
  assert.notEqual(users[0].local[trust.STORAGE_KEY].key_id, users[1].local[trust.STORAGE_KEY].key_id);
  // A host that sends the other user's broker is refused by each.
  for (const [user, other] of [[users[0], users[1]], [users[1], users[0]]]) {
    const swapped = loadBackground({local: user.local, fetch: identityFetch(other.identity),
      answer: brokerAnswer({paired: false, locked: true, identity: other.identity,
        pairing: {code: "AAAA-AAAA", url: other.origin + "/extension/pair?token=x"}})});
    const state = await swapped.exports.popupState();
    assert.deepEqual([state.origin, state.pairing_url, state.propose_origin, state.trust_forget], [null, null, null, true]);
    assert.equal(user.local[trust.STORAGE_KEY].origin, user.origin);
  }
});

test("a broker that moved without a signed statement is forgotten only by the user, then confirmed again", async () => {
  // Key A is bound at LOCAL. Broker B was set up at RELAY with a new key, and its HTTPS page serves key B.
  const local = {[trust.STORAGE_KEY]: recordOf(signed.first)};
  const keyB = await hostKeyStatement(RELAY);
  let fields = {paired: false, locked: true, pairing: {code: "BBBB-BBBB", url: RELAY + "/extension/pair?token=b"},
    identity: keyB};
  const calls = [];
  const {exports, session, port} = loadBackground({local, fetch: identityFetch(keyB, {calls}),
    answer: () => brokerAnswer(fields)()});
  let state = await exports.popupState();
  assert.deepEqual([state.origin, state.pairing_url, state.trust_reset, state.trust_forget, state.propose_origin],
    [null, null, false, true, null]);
  assert.match(state.trust_error, /forget this broker below and confirm https:\/\/abcdefghijkl\.akdbx\.link/);
  assert.equal(calls.length, 0);
  const keyBefore = session.pairing.publicKey;
  // While the broker names the trusted origin again, there is nothing to forget.
  fields = {...fields, identity: signed.first};
  assert.equal((await exports.popupForget({op: "forget-trust"})).ok, false);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
  // The user forgets the broker: the saved trust and the pairing go, and nothing is trusted.
  fields = {...fields, identity: keyB};
  local.broker_trust_moved = {from: LOCAL, to: LOCAL};
  assert.deepEqual(copy(await exports.popupForget({op: "forget-trust"})), {ok: true});
  assert.deepEqual([local[trust.STORAGE_KEY], local.broker_trust_moved, session.pairing], [undefined, undefined, undefined]);
  assert.equal(port.disconnected, true);
  assert.notEqual((await exports.pairingKeys()).publicKey, keyBefore);
  // The next popup asks again, for broker B's origin, and binds key B through B's HTTPS page after the confirmation.
  state = await exports.popupState();
  assert.deepEqual([state.origin, state.propose_origin, state.pairing_url], [null, RELAY, null]);
  assert.equal(calls.length, 0);
  assert.equal((await exports.popupConfirm({origin: RELAY})).origin_learned, true);
  assert.deepEqual(calls.map(c => c.url), [RELAY + "/.well-known/akdbx-identity"]);
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, public_key: keyB.public_key, key_id: keyB.statement.key_id,
    origin: RELAY, seq: 1});
  state = await exports.popupState();
  assert.deepEqual([state.origin, state.pairing_url, state.trust_forget], [RELAY, RELAY + "/extension/pair?token=b", false]);
});

test("after a signed move away, a replacement broker at the old address needs a forget and a confirmation", async () => {
  // Key A is bound at A, then the broker signs a move to B with key A.
  const local = {};
  let fields = {paired: false, locked: true, pairing: {code: "AAAA-AAAA", url: LOCAL + "/extension/pair?token=a"},
    identity: signed.first};
  const first = loadBackground({local, fetch: identityFetch(signed.first), answer: () => brokerAnswer(fields)()});
  assert.equal((await first.exports.popupConfirm({origin: LOCAL})).origin_learned, true);
  fields = {paired: true, locked: true, unlock_url: RELAY + "/?token=b", identity: signed.moved};
  assert.equal((await first.exports.popupState()).origin, RELAY);
  const saved = copy(local[trust.STORAGE_KEY]);
  assert.deepEqual([saved.origin, saved.key_id, saved.seq], [RELAY, signed.first.statement.key_id, 2]);
  // A replacement broker with a new key now runs at A, and A's HTTPS page serves the new key.
  const replacement = await hostKeyStatement(LOCAL);
  fields = {paired: false, locked: true, unlock_url: LOCAL + "/?token=u",
    pairing: {code: "CCCC-CCCC", url: LOCAL + "/extension/pair?token=c"}, identity: replacement};
  const calls = [];
  const reloaded = loadBackground({local, fetch: identityFetch(replacement, {calls}), answer: () => brokerAnswer(fields)()});
  const refused = await reloaded.exports.popupState();
  assert.deepEqual([refused.origin, refused.pairing_url, refused.unlock_url, refused.trust_reset, refused.trust_forget],
    [null, null, null, false, true]);
  assert.match(refused.trust_error, /trusts https:\/\/abcdefghijkl\.akdbx\.link/);
  assert.deepEqual(local[trust.STORAGE_KEY], saved);
  assert.equal(calls.length, 0);
  assert.equal((await reloaded.exports.popupForget({})).ok, true);
  assert.equal((await reloaded.exports.popupConfirm({origin: LOCAL})).origin_learned, true);
  const state = await reloaded.exports.popupState();
  assert.deepEqual(calls.map(c => c.url), [LOCAL + "/.well-known/akdbx-identity"]);
  assert.deepEqual([state.origin, state.trust_error, state.pairing_url, state.unlock_url],
    [LOCAL, null, LOCAL + "/extension/pair?token=c", LOCAL + "/?token=u"]);
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, public_key: replacement.public_key,
    key_id: replacement.statement.key_id, origin: LOCAL, seq: 1});
});

test("after the update from a per-deployment build, one confirmation binds the key again", async () => {
  // The update rewrites config.js (no address, no build ID) and the worker reloads into it. Even a stale
  // config.js that still names an origin and a build ID changes nothing: this build never reads them.
  const local = {[trust.STORAGE_KEY]: recordOf(signed.first, BUILD)};
  const calls = [];
  const fields = {paired: false, locked: true, pairing: {code: "AAAA-AAAA", url: LOCAL + "/extension/pair?token=t"},
    identity: signed.first};
  const {exports, listeners} = loadBackground({local, fetch: identityFetch(signed.first, {calls}),
    globals: {AKDBX_TRUSTED_ORIGIN: LOCAL, AKDBX_BUILD_ID: BUILD}, answer: brokerAnswer(fields)});
  for (let i = 0; i < 200 && !listeners["port.message"]; i++) await new Promise(resolve => setTimeout(resolve, 5));
  listeners["port.message"]({type: "attached", ...fields});
  await exports.trustIdle();
  let state = await exports.popupState();
  assert.deepEqual([state.origin, state.pairing_url, state.propose_origin], [null, null, LOCAL]);
  assert.equal(calls.length, 0);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first, BUILD));  // Left as it was until the click.
  assert.equal((await exports.popupConfirm({origin: LOCAL})).origin_learned, true);
  assert.deepEqual(calls.map(c => c.url), [LOCAL + "/.well-known/akdbx-identity"]);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
  state = await exports.popupState();
  assert.deepEqual([state.origin, state.pairing_url], [LOCAL, LOCAL + "/extension/pair?token=t"]);
});

test("confirm and forget need a fresh broker answer and act on no state that changed meanwhile", async () => {
  let fields = {paired: false, locked: true, identity: signed.first};
  let answering = true;
  const local = {};
  const calls = [];
  const {exports, listeners} = loadBackground({local, fetch: identityFetch(signed.first, {calls}),
    answer: () => (answering ? brokerAnswer(fields)() : {ok: false, error: "busy"})});
  assert.equal((await exports.popupState()).propose_origin, LOCAL);
  // The broker does not answer the state request: the cached proposal is not enough.
  answering = false;
  assert.match((await exports.popupConfirm({origin: LOCAL})).error, /did not answer/);
  assert.equal(local[trust.STORAGE_KEY], undefined);
  answering = true;
  // A host message that arrives while the state request is pending wins over the late answer: nothing saved.
  let racing = true;
  const {exports: raced, listeners: hosts, local: racedLocal} = loadBackground({
    answer: () => {
      if (racing) hosts["port.message"]({type: "state", paired: false, locked: true, identity: signed.moved});
      return brokerAnswer(fields)();
    }});
  assert.match((await raced.popupConfirm({origin: LOCAL})).error, /state changed/);
  await raced.trustIdle();
  assert.equal(racedLocal[trust.STORAGE_KEY], undefined);
  assert.equal(raced.state().identity.statement.origin, RELAY);  // The newer message stays the state.
  racing = false;
  // A host message that arrives while the statement is checked supersedes the answer: nothing saved.
  const verify = globalThis.crypto.subtle.verify.bind(globalThis.crypto.subtle);
  let injected = false;
  globalThis.crypto.subtle.verify = async (...args) => {
    if (!injected) {
      injected = true;
      listeners["port.message"]({type: "state", paired: false, locked: true, identity: signed.first});
    }
    return verify(...args);
  };
  try {
    assert.match((await exports.popupConfirm({origin: LOCAL})).error, /state changed/);
  } finally {
    globalThis.crypto.subtle.verify = verify;
  }
  await exports.trustIdle();
  assert.equal(local[trust.STORAGE_KEY], undefined);
  assert.equal((await exports.popupConfirm({origin: LOCAL})).ok, true);
  // Forget: an unanswered state request deletes nothing.
  fields = {paired: false, locked: true, identity: signed.other_key};
  assert.equal((await exports.popupState()).trust_forget, true);
  answering = false;
  assert.match((await exports.popupForget({})).error, /did not answer/);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
  answering = true;
  assert.equal((await exports.popupForget({})).ok, true);
  assert.equal(local[trust.STORAGE_KEY], undefined);
});

test("a signed move that arrives while the popup is closed is shown once in the next popup", async () => {
  const local = {[trust.STORAGE_KEY]: recordOf(signed.first)};
  const fields = {paired: true, locked: true, unlock_url: RELAY + "/?token=u", identity: signed.moved};
  const {exports, listeners} = loadBackground({local, answer: brokerAnswer(fields)});
  for (let i = 0; i < 200 && !listeners["port.message"]; i++) await new Promise(resolve => setTimeout(resolve, 5));
  listeners["port.message"]({type: "attached", ...fields});
  await exports.trustIdle();
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.moved));
  // The popup opens later; the broker's state now repeats the same (already saved) statement.
  let state = await exports.popupState();
  assert.deepEqual([state.origin, state.origin_changed, state.moved_from], [RELAY, true, LOCAL]);
  assert.equal(state.unlock_url, RELAY + "/?token=u");
  state = await exports.popupState();
  assert.deepEqual([state.origin, state.origin_changed, state.moved_from], [RELAY, false, null]);
});

test("a move notice waits while the popup shows a trust warning", async () => {
  const local = {[trust.STORAGE_KEY]: recordOf(signed.first)};
  let fields = {paired: true, locked: true, unlock_url: RELAY + "/?token=u", identity: signed.moved};
  const {exports, listeners} = loadBackground({local, answer: () => brokerAnswer(fields)()});
  for (let i = 0; i < 200 && !listeners["port.message"]; i++) await new Promise(resolve => setTimeout(resolve, 5));
  listeners["port.message"]({type: "attached", ...fields});
  await exports.trustIdle();
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.moved));
  // The popup opens while the broker sends another key for a moment: only the key warning shows.
  fields = {...fields, identity: await hostKeyStatement(RELAY, 9)};
  let state = await exports.popupState();
  assert.deepEqual([state.origin, state.origin_changed, state.trust_reset], [null, false, true]);
  assert.match(state.trust_error, /another identity key/);
  // The broker is back with the trusted key: the move is shown once, then no more.
  fields = {...fields, identity: signed.moved};
  state = await exports.popupState();
  assert.deepEqual([state.origin, state.origin_changed, state.moved_from, state.trust_error], [RELAY, true, LOCAL, null]);
  state = await exports.popupState();
  assert.deepEqual([state.origin_changed, state.moved_from], [false, null]);
});

test("with nothing confirmed, the host's statement and links open nothing and read nothing", async () => {
  const local = {};
  const calls = [];
  const {exports, listeners} = loadBackground({local, fetch: identityFetch(signed.first, {calls}),
    answer: brokerAnswer({paired: false, locked: true, unlock_url: LOCAL + "/?token=u",
      pairing: {code: "AAAA-AAAA", url: LOCAL + "/extension/pair?token=t"}, identity: signed.first})});
  for (let i = 0; i < 200 && !listeners["port.message"]; i++) await new Promise(resolve => setTimeout(resolve, 5));
  listeners["port.message"]({type: "attached", paired: false, locked: true, identity: signed.first});
  await exports.trustIdle();
  const state = await exports.popupState();
  assert.deepEqual([state.origin, state.pairing_url, state.unlock_url, state.propose_origin], [null, null, null, LOCAL]);
  assert.deepEqual([state.origin_learned, state.trust_reset, state.trust_forget, state.trust_error], [false, false, false, null]);
  assert.equal(calls.length, 0);
  assert.equal(local[trust.STORAGE_KEY], undefined);
  // The reset needs a trusted origin to keep: with none, it saves nothing.
  assert.equal((await exports.popupReset()).ok, true);
  assert.equal(local[trust.STORAGE_KEY], undefined);
});

test("a key change on the saved origin opens no link there until a reset and a new HTTPS binding", async () => {
  const local = {[trust.STORAGE_KEY]: recordOf(signed.first)};
  const replaced = await hostKeyStatement(LOCAL, 1);
  let page = new TypeError("connection refused");
  const calls = [];
  const fetch = (url, options) => identityFetch(page, {calls})(url, options);
  const {exports} = loadBackground({local, fetch,
    answer: brokerAnswer({paired: true, locked: true, unlock_url: LOCAL + "/?token=u", identity: replaced})});
  let state = await exports.popupState();
  assert.deepEqual([state.origin, state.unlock_url, state.trust_reset, state.trust_forget], [null, null, true, false]);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
  assert.equal(calls.length, 0);
  // Forget is not offered for a key change on the trusted origin, and the worker refuses it too.
  assert.equal((await exports.popupForget({})).ok, false);
  // The reset keeps the origin; the new key is not trusted while its page cannot be read.
  await exports.popupReset();
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, origin: LOCAL});
  state = await exports.popupState();
  assert.equal(state.origin_learned, false);
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, origin: LOCAL});
  assert.ok(calls.every(c => c.url === LOCAL + "/.well-known/akdbx-identity") && calls.length >= 1);
  // The page at the kept origin has the new key: now it is bound, and the link opens.
  page = replaced;
  state = await exports.popupState();
  assert.deepEqual([state.origin_learned, state.origin, state.unlock_url], [true, LOCAL, LOCAL + "/?token=u"]);
  assert.equal(local[trust.STORAGE_KEY].key_id, replaced.statement.key_id);
});

test("identities are checked when they arrive: a first key on attach, a signed move on a state message", async () => {
  const local = {[trust.STORAGE_KEY]: trust.originRecord(LOCAL)};
  const calls = [];
  const {exports, listeners} = loadBackground({local, fetch: identityFetch(signed.first, {calls})});
  // connect() opens the port once the browser key exists.
  for (let i = 0; i < 200 && !listeners["port.message"]; i++) await new Promise(resolve => setTimeout(resolve, 5));
  const send = message => listeners["port.message"](message);
  send({type: "attached", paired: true, locked: true, identity: signed.first});
  await exports.trustIdle();
  assert.deepEqual(calls.map(c => c.url), [LOCAL + "/.well-known/akdbx-identity"]);
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.first));
  send({type: "state", paired: true, locked: true, identity: signed.moved});
  await exports.trustIdle();
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.moved));
  // A later, older statement in memory never replaces the saved sequence number.
  send({type: "state", paired: true, locked: true, identity: signed.first});
  await exports.trustIdle();
  assert.deepEqual(local[trust.STORAGE_KEY], recordOf(signed.moved));
  assert.equal(calls.length, 1);
});

test("an unsigned link off the trusted origin never opens, and the reset needs a new pairing", async () => {
  const local = {[trust.STORAGE_KEY]: trust.originRecord(LOCAL)};
  const {exports, session, port} = loadBackground({local, answer: brokerAnswer({paired: false,
    locked: true, pairing: {code: "AAAA-AAAA", url: "https://look-alike.example.test/extension/pair?token=t"}})});
  const state = await exports.popupState();
  assert.equal(state.origin, LOCAL);
  assert.equal(state.pairing_url, null);
  assert.ok(session.pairing);
  const keyBefore = session.pairing.publicKey;
  assert.equal((await exports.popupReset()).ok, true);
  assert.deepEqual(local[trust.STORAGE_KEY], {v: 1, origin: LOCAL});
  assert.equal(session.pairing, undefined);
  assert.equal(port.disconnected, true);
  assert.notEqual((await exports.pairingKeys()).publicKey, keyBefore);
});

// A small stand-in for the popup page: elements by id, with the fields popup.js sets.
function popupDocument() {
  const elements = {};
  return {elements, getElementById: id => (elements[id] ??= {id, hidden: true, textContent: "", onclick: null})};
}

test("the popup shows the exact proposed origin, and only a real click confirms it", async () => {
  const doc = popupDocument();
  const sent = [];
  const send = async message => { sent.push(message); return {ok: false, error: "The broker's address changed; nothing saved."}; };
  const status = doc.getElementById("status");
  const shown = withGlobals({document: doc, navigator: {userActivation: {isActive: true}}}, () =>
    showConfirm({connected: true, origin: null, propose_origin: RELAY}, send, status));
  assert.equal(shown, true);
  assert.equal(doc.elements["confirm-origin"].textContent, RELAY);
  assert.equal(doc.elements.confirm.hidden, false);
  await withGlobals({document: doc, navigator: {userActivation: {isActive: true}}}, async () => {
    await doc.elements["confirm-yes"].onclick({isTrusted: false, target: {}});  // A script's click: nothing sent.
    assert.deepEqual(sent, []);
    await doc.elements["confirm-yes"].onclick({isTrusted: true, target: {}});
  });
  assert.deepEqual(sent, [{op: "confirm-origin", origin: RELAY}]);
  assert.match(status.textContent, /address changed/);
  // A trusted origin, or an invalid proposal: no question.
  for (const state of [{origin: LOCAL, propose_origin: null}, {origin: null, propose_origin: "http://x.test"},
    {origin: null, propose_origin: null}]) {
    assert.equal(withGlobals({document: popupDocument(), navigator: {}}, () => showConfirm(state, send, {})), false);
  }
});

test("the popup and its trust actions are reachable only from the popup page", () => {
  const html = fs.readFileSync(path.join(root, "popup.html"), "utf8");
  assert.ok(html.indexOf('src="trust.js"') < html.indexOf('src="popup.js"'));
  for (const id of ["reset-yes", "forget-yes", "confirm-yes", "confirm-origin"]) assert.match(html, new RegExp(`id="${id}"`));
  assert.doesNotMatch(html, /config\.js/);
  const source = fs.readFileSync(path.join(root, "background.js"), "utf8");
  assert.match(source, /importScripts\("api.js", "config.js", "trust.js", "webauthn.js", "webauthn-page.js"\)/);
  for (const handler of ['"reset-trust": popupReset', '"confirm-origin": popupConfirm', '"forget-trust": popupForget']) {
    assert.ok(source.includes(handler), handler);
  }
  // No build-time address or build ID is read anywhere.
  for (const name of ["background.js", "popup.js", "trust.js"]) {
    const text = fs.readFileSync(path.join(root, name), "utf8");
    assert.doesNotMatch(text, /AKDBX_TRUSTED_ORIGIN|AKDBX_BUILD_ID/, name);
  }
});

// ----- hardware key for unlock pages ---------------------------------------
const HARDWARE_ANSWER = "ab".repeat(20);

// A broker identity for `origin` and a signer for its per-page hardware statements (broker_identity.sign_hardware).
async function hardwareBroker(origin) {
  const pair = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false, ["sign", "verify"]);
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const b64 = bytes => Buffer.from(bytes).toString("base64url");
  const sign = async statement => b64(new Uint8Array(await crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"},
    pair.privateKey, new TextEncoder().encode(trust.canonical(statement)))));
  const keyId = b64(new Uint8Array(await crypto.subtle.digest("SHA-256", point)));
  const statement = {type: "akdbx-origin", v: 1, origin, seq: 1, key_id: keyId};
  const identity = JSON.stringify({public_key: b64(point), statement, signature: await sign(statement)});
  const proof = async (challenge, issued = Math.floor(Date.now() / 1000)) => {
    const hardware = {type: "akdbx-hardware", v: 1, origin, key_id: keyId, challenge, issued};
    return JSON.stringify({statement: hardware, signature: await sign(hardware)});
  };
  return {identity, proof, keyId};
}
const pageSender = (origin, extra = {}) =>
  ({id: "jjoamaejjkldcjcpgncoomoaagdfimhg", tab: {id: 3}, frameId: 0, url: origin + "/?token=synthetic", ...extra});

// The host's reply goes to every port listener, as the browser does for one port; the
// worker's main port ignores "hardware-key" messages, the request's own port takes them.
function fromHost(listeners, message) {
  for (const listener of listeners["port.message[]"]) listener(message);
}

function askHardware(listeners, message, sender) {
  // Objects from the worker's sandbox: compare plain JSON copies.
  return new Promise(resolve => {
    const kept = listeners["message[]"].map(listener => listener(message, sender, reply => resolve(copy(reply ?? null))));
    if (!kept.includes(true)) resolve("ignored");
  });
}

// Wait until `ready()` (the worker verifies signatures and reads storage asynchronously).
async function settleHardware(ready = () => true) {
  for (let i = 0; i < 400 && !ready(); i += 1) await new Promise(resolve => setTimeout(resolve, 5));
  for (let i = 0; i < 20; i += 1) await new Promise(resolve => setTimeout(resolve, 0));
}

test("the trusted broker origin gets the hardware key's answer from its own host connection", async () => {
  const {listeners, posted, chrome} = loadBackground({local: {[trust.STORAGE_KEY]: trust.originRecord(LOCAL)}});
  assert.deepEqual(await askHardware(listeners, {op: "hardware-key-allowed"}, pageSender(LOCAL)), {ok: true});
  const reply = askHardware(listeners, {op: "hardware-key", challenge: "01".repeat(32)}, pageSender(LOCAL));
  await settleHardware(() => posted.some(message => message.type === "hardware-key"));
  const request = posted.find(message => message.type === "hardware-key");
  assert.deepEqual(copy(request), {type: "hardware-key", id: request.id, challenge: "01".repeat(32)});
  fromHost(listeners, {type: "hardware-key", id: request.id, responses: [HARDWARE_ANSWER, "not hex"]});
  assert.deepEqual(await reply, {responses: [HARDWARE_ANSWER]});
  assert.equal(chrome.windows.opened.length, 0);  // no consent window for the trusted origin
  // A host error comes back as a fixed code only; a closed host connection is "unavailable".
  const failing = askHardware(listeners, {op: "hardware-key", challenge: "01".repeat(32)}, pageSender(LOCAL));
  await settleHardware(() => posted.filter(message => message.type === "hardware-key").length === 2);
  const second = posted.filter(message => message.type === "hardware-key").at(-1);
  fromHost(listeners, {type: "hardware-key", id: second.id, error: "no-key"});
  assert.deepEqual(await failing, {error: "no-key"});
  const closed = askHardware(listeners, {op: "hardware-key", challenge: "01".repeat(32)}, pageSender(LOCAL));
  await settleHardware(() => posted.filter(message => message.type === "hardware-key").length === 3);
  for (const listener of listeners["port.disconnect[]"]) listener();
  assert.deepEqual(await closed, {error: "unavailable"});
});

test("only a content script in a top HTTPS document may ask, and a page without a fresh signed identity gets nothing", async () => {
  const calls = [];
  const {listeners, posted, chrome} = loadBackground({local: {[trust.STORAGE_KEY]: trust.originRecord(LOCAL)},
    fetch: identityFetch("{}", {calls})});
  for (const sender of [pageSender(LOCAL, {frameId: 2}), pageSender(LOCAL, {tab: undefined}),
    pageSender(LOCAL, {id: "a".repeat(32)}), pageSender("http://example.com")]) {
    assert.equal(await askHardware(listeners, {op: "hardware-key-allowed"}, sender), "ignored");
  }
  const other = "https://phishing.example", challenge = "01".repeat(32);
  const relay = await hardwareBroker(RELAY), own = await hardwareBroker(other);
  for (const message of [
    {},
    {identity: "not json", proof: "{}", activation: true},
    // Another broker's statement and proof, copied: they name another origin.
    {identity: relay.identity, proof: await relay.proof(challenge), activation: true},
    // Its own statement without a proof, with an old proof, or a proof for another challenge.
    {identity: own.identity, activation: true},
    {identity: own.identity, proof: await own.proof(challenge, Math.floor(Date.now() / 1000) - 7200), activation: true},
    {identity: own.identity, proof: await own.proof("02".repeat(32)), activation: true},
  ]) {
    assert.deepEqual(await askHardware(listeners, {op: "hardware-key-allowed", challenge, ...message},
      pageSender(other)), {ok: false});
    assert.deepEqual(await askHardware(listeners, {op: "hardware-key", challenge, ...message}, pageSender(other)),
      {error: "denied"});
  }
  assert.equal(chrome.windows.opened.length, 0);
  assert.equal(posted.some(message => message.type === "hardware-key"), false);
  assert.deepEqual(calls, []);  // no request to the site: it cannot tell that the extension is there
});

test("another akdbx broker asks once, after a click, and the answer needs a fresh signature by the same key", async () => {
  const broker = await hardwareBroker(RELAY), challenge = "02".repeat(32);
  const local = {[trust.STORAGE_KEY]: trust.originRecord(LOCAL)};
  const {listeners, posted, chrome} = loadBackground({local});
  const fresh = async () => ({challenge, identity: broker.identity, proof: await broker.proof(challenge)});
  // Without a click on the page, a new identity gets no answer and no window.
  assert.deepEqual(await askHardware(listeners, {op: "hardware-key-allowed", ...await fresh()}, pageSender(RELAY)),
    {ok: false});
  const asked = {op: "hardware-key", ...await fresh(), activation: true};
  assert.deepEqual(await askHardware(listeners, {...asked, op: "hardware-key-allowed"}, pageSender(RELAY)), {ok: true});
  // The user closes the window: denied, nothing asked.
  let reply = askHardware(listeners, asked, pageSender(RELAY));
  await settleHardware(() => chrome.windows.opened.length === 1);
  listeners["windows.removed"](41);
  assert.deepEqual(await reply, {error: "denied"});
  // Only the consent page may read the request and answer it; it learns the origin from the worker.
  reply = askHardware(listeners, asked, pageSender(RELAY));
  await settleHardware(() => chrome.windows.opened.length === 2);
  const url = new URL(chrome.windows.opened[1].url);
  assert.equal(url.pathname, "/hardware.html");
  assert.equal(url.searchParams.has("origin"), false);
  const id = url.searchParams.get("id");
  const consentPage = {id: "jjoamaejjkldcjcpgncoomoaagdfimhg", url: url.href};
  assert.equal(await askHardware(listeners, {op: "hardware-consent", id, allow: true}, pageSender(RELAY)), "ignored");
  assert.deepEqual(await askHardware(listeners, {op: "hardware-consent-origin", id}, consentPage), {origin: RELAY});
  await askHardware(listeners, {op: "hardware-consent", id, allow: true}, consentPage);
  await settleHardware(() => posted.some(message => message.type === "hardware-key"));
  const request = posted.find(message => message.type === "hardware-key");
  fromHost(listeners, {type: "hardware-key", id: request.id, responses: [HARDWARE_ANSWER]});
  assert.deepEqual(await reply, {responses: [HARDWARE_ANSWER]});
  assert.deepEqual(copy(local.hardware_key_identities), [{origin: RELAY, key_id: broker.keyId}]);
  // Allowed: a fresh signature by the same key needs no click and no window next time.
  const again = askHardware(listeners, {op: "hardware-key", ...await fresh()}, pageSender(RELAY));
  await settleHardware(() => posted.filter(message => message.type === "hardware-key").length === 2);
  assert.equal(chrome.windows.opened.length, 2);
  const next = posted.filter(message => message.type === "hardware-key").at(-1);
  fromHost(listeners, {type: "hardware-key", id: next.id, error: "timeout"});
  assert.deepEqual(await again, {error: "timeout"});
  // A server that later answers at this address with the copied public statement, but no fresh
  // signature by that key, gets nothing; another key at the address is a new question.
  assert.deepEqual(await askHardware(listeners, {op: "hardware-key-allowed", challenge, identity: broker.identity},
    pageSender(RELAY)), {ok: false});
  const replaced = await hardwareBroker(RELAY);
  assert.deepEqual(await askHardware(listeners, {op: "hardware-key-allowed", challenge, identity: replaced.identity,
    proof: await replaced.proof(challenge)}, pageSender(RELAY)), {ok: false});
});

// ----- passkey window (0.23.0) ----------------------------------------------
test("the passkey wrapper loads at document start in top HTTPS documents only, and hides its globals from the page", () => {
  const scripts = manifest.content_scripts.filter(entry => entry.js.some(name => name.startsWith("webauthn")));
  assert.deepEqual(copy(scripts), [
    {matches: ["https://*/*"], js: ["webauthn.js", "webauthn-auto-relay.js"], run_at: "document_start"},
    {matches: ["https://*/*"], js: ["webauthn-page.js", "webauthn-auto-page.js"], run_at: "document_start", world: "MAIN"}]);
  // A browser runs one file once per document: no file may serve both worlds.
  assert.equal(new Set(scripts.flatMap(entry => entry.js)).size, 4);
  const installed = [];
  const page = {akdbxWebauthnPage: nonce => installed.push(nonce), akdbxWebauthnRelay: () => {}};
  vm.createContext(page);
  vm.runInContext(fs.readFileSync(path.join(root, "webauthn-auto-page.js"), "utf8"), page);
  assert.deepEqual(installed, ["auto"]);
  assert.equal("akdbxWebauthnPage" in page, false);
  assert.equal("akdbxWebauthnRelay" in page, false);
});

test("a WebAuthn call with no pin opens no window while akdbx is not connected", async () => {
  const {listeners, posted, chrome} = loadBackground();
  chrome.webNavigation.getFrame = async () => ({documentId: "D".repeat(32), url: "https://example.com/login"});
  const sender = {id: chrome.runtime.id, tab: {id: 7}, frameId: 0, documentId: "D".repeat(32)};
  const request = JSON.stringify({kind: "get", options: {challenge: {$b64: "AAAAAAAAAAAAAAAAAAAAAA"}}});
  const answer = await new Promise(resolve => {
    for (const listener of listeners["message[]"]) listener({op: "passkey-request", request}, sender, resolve);
  });
  assert.deepEqual(copy(answer), {armed: false});
  assert.equal(chrome.windows.opened.length, 0);
  assert.equal(posted.filter(m => m.type === "request").length, 0);
});

test("only the passkey window's own page reads or answers its request", async () => {
  const {exports, chrome} = loadBackground();
  exports.passkeyWindows.set("r1", {summary: {request_id: "r1"}, tabId: 7, windowId: 41});
  const url = chrome.runtime.getURL("passkey.html") + "?request=r1";
  assert.equal(exports.fromPasskeyWindow({id: chrome.runtime.id, url}, "r1"), true);
  assert.equal(exports.fromPasskeyWindow({id: chrome.runtime.id, url, tab: {id: 50}, frameId: 0}, "r1"), true);
  assert.equal(exports.fromPasskeyWindow({id: chrome.runtime.id, url, tab: {id: 7}, frameId: 3}, "r1"), false);
  assert.equal(exports.fromPasskeyWindow({id: "another-extension", url}, "r1"), false);
  assert.equal(exports.fromPasskeyWindow({id: chrome.runtime.id, url: url + "x"}, "r1"), false);
  assert.equal(exports.fromPasskeyWindow({id: chrome.runtime.id, url: chrome.runtime.getURL("popup.html")}, "r1"), false);
  assert.equal(exports.fromPasskeyWindow({id: chrome.runtime.id, url}, "r2"), false);
  assert.deepEqual(copy(await exports.passkeyWindowDecide({request_id: "r1", choice: "sign"})),
    {ok: false, error: "invalid choice"});
  assert.deepEqual(copy(await exports.passkeyWindowDecide({request_id: "r1", choice: "use"})),
    {ok: false, error: "invalid choice"});
});

test("an abort, a closed tab or a new top document ends the tab's passkey request, also before its window opens", async () => {
  const {exports, listeners, chrome} = loadBackground();
  let release;
  chrome.webNavigation.getFrame = () => new Promise(resolve => { release = resolve; });
  const sender = {id: chrome.runtime.id, tab: {id: 7}, frameId: 0, documentId: "D".repeat(32)};
  const request = JSON.stringify({kind: "get", options: {}});
  const send = message => new Promise(resolve => {
    for (const listener of listeners["message[]"]) listener(message, sender, resolve);
  });
  const answer = send({op: "passkey-request", request, call: 1});
  // Recorded before the first wait: an abort that arrives now finds it.
  const [call] = exports.passkeyCalls.get(7);
  assert.deepEqual(copy(call), {id: 1, aborted: false});
  assert.deepEqual(copy(await send({op: "passkey-abort", call: 2})), {ok: true});
  assert.equal(call.aborted, false);  // Another call's abort leaves this one alone.
  await send({op: "passkey-abort", call: 1});
  assert.equal(call.aborted, true);
  release({documentId: "D".repeat(32), url: "https://example.com/login"});
  assert.deepEqual(copy(await answer), {armed: false});
  assert.equal(chrome.windows.opened.length, 0);
  assert.equal(exports.passkeyCalls.has(7), false);
  // Two calls in one tab: an abort ends only its own; a closed tab or a new top document ends both.
  const first = {id: 1, aborted: false}, second = {id: 2, aborted: false};
  exports.passkeyCalls.set(8, new Set([first, second]));
  exports.cancelPasskeyTab(8, 1);
  assert.deepEqual([first.aborted, second.aborted], [true, false]);
  exports.cancelPasskeyTab(8);
  assert.equal(second.aborted, true);
});

// ----- passkey pin replies always name their reason (fill extension 0.23.1) -----------------
const PASSKEY_URL = "https://www.npmjs.com/settings/someone/tfa/";

async function passkeyPinReply(setup, message = {}, {trusted = true} = {}) {
  const local = {};
  const {exports, listeners, posted, chrome} = loadBackground({local});
  if (trusted) {
    // A paired channel whose broker identity this browser trusts (the popup's first-use confirmation was given).
    const key = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
    exports.setSealKey(key);
    exports.setCaptureKey(key);
    const {record, brokerKey, signature} = await signedChannel((await exports.pairingKeys()).publicKey);
    local.broker_trust = record;
    exports.setChannel({brokerKey, signature});
  }
  chrome.tabs.get = async id => ({id, url: PASSKEY_URL});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "D1", url: PASSKEY_URL, documentLifecycle: "active"}];
  // The relay that 0.23.0's content scripts installed at document start answers with its nonce "auto".
  chrome.scripting.executeScript = async details => [{result: details.world === "MAIN" ? "installed" : "auto"}];
  setup(chrome);
  await new Promise(resolve => setTimeout(resolve, 20));
  listeners["port.message"]({type: "call", id: 7, op: "pin", tab_id: 5, document_id: "D1", top_url: PASSKEY_URL,
    frame_url: null, kind: "passkey", spec: {mode: "create", ttl_ms: 60000}, ...message});
  for (let i = 0; i < 100; i++) {
    const reply = posted.find(m => m.type === "reply" && m.id === 7);
    if (reply) return reply.result;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw new Error("no reply");
}

test("a passkey pin arms a document whose relay the content scripts installed", async () => {
  const reply = await passkeyPinReply(() => {});
  assert.equal(reply.ok, true);
  assert.deepEqual(copy(reply.chain), [{document_id: "D1", url: PASSKEY_URL}]);
});

test("a passkey pin names the step of an exception and never answers a bare refusal", async () => {
  const cases = [
    [chrome => { chrome.tabs.get = () => { throw new TypeError("Error in invocation of tabs.get"); }; }, "tab-exception-typeerror"],
    [chrome => { chrome.tabs.get = async () => { throw new Error("No tab with id: 5."); }; }, "tab-frame-gone"],
    [chrome => { chrome.webNavigation.getAllFrames = async () => { throw new Error("No tab with id: 5."); }; },
      "document-frame-gone"],
    [chrome => { chrome.scripting.executeScript = async () => { throw new Error("Cannot access contents of the page."); }; },
      "relay-no-access"],
    [chrome => { chrome.scripting.executeScript = async () => []; }, "relay-result"],
  ];
  for (const [setup, reason] of cases) assert.deepEqual(copy(await passkeyPinReply(setup)), {ok: false, reason}, reason);
  // An error whose own fields throw still gives a fixed word.
  const odd = {get message() { throw new Error("x"); }};
  assert.deepEqual(copy(await passkeyPinReply(chrome => { chrome.tabs.get = () => { throw odd; }; })),
    {ok: false, reason: "tab-exception-error"});
  // An operation this build does not know.
  assert.deepEqual(copy(await passkeyPinReply(() => {}, {op: "unknown-op"})), {ok: false, reason: "op"});
});

test("a passkey pin is refused with untrusted while this browser has not confirmed the broker's address", async () => {
  // As after the update from a per-deployment build: the page's call could never be sealed to the broker.
  assert.deepEqual(copy(await passkeyPinReply(() => {}, {}, {trusted: false})), {ok: false, reason: "untrusted"});
});

// ----- page credentials (0.25.2) ---------------------------------------------
// Runs webauthn-page.js in a mocked page and answers its next request with `data`.
function pageCredential(kind, data) {
  class PublicKeyCredential {}
  class AuthenticatorAttestationResponse {}
  class AuthenticatorAssertionResponse {}
  class CredentialsContainer {
    create() { throw new Error("browser create"); }
    get() { throw new Error("browser get"); }
  }
  const window = new EventTarget();
  const page = {window, CustomEvent, DOMException, setTimeout, clearTimeout, atob, btoa, PublicKeyCredential,
    AuthenticatorAttestationResponse, AuthenticatorAssertionResponse, CredentialsContainer,
    navigator: {credentials: new CredentialsContainer()}};
  vm.createContext(page);
  vm.runInContext(fs.readFileSync(path.join(root, "webauthn-page.js"), "utf8"), page);
  assert.equal(page.akdbxWebauthnPage("n1"), "installed");
  window.addEventListener("akdbx-webauthn-ask-n1", event => {
    const {id} = JSON.parse(event.detail);
    queueMicrotask(() => window.dispatchEvent(new CustomEvent("akdbx-webauthn-answer-n1",
      {detail: JSON.stringify({id, ok: true, credential: data})})));
  });
  const call = page.navigator.credentials[kind]({publicKey: {challenge: new Uint8Array(16)}});
  return call.then(credential => ({credential, page}));
}

test("a page credential keeps writable methods and read-only data, as the browser's own", async () => {
  const response = {clientDataJSON: "AQI", authenticatorData: "AwQ"};
  const made = {id: "AAEC", rawId: "AAEC", authenticatorAttachment: "cross-platform", clientExtensionResults: {},
    response: {...response, attestationObject: "BQY", publicKey: "Bwg", transports: ["usb"], publicKeyAlgorithm: -7}};
  const used = {id: "AAEC", rawId: "AAEC", authenticatorAttachment: "cross-platform", clientExtensionResults: {},
    response: {...response, signature: "CQo", userHandle: "Cww"}};
  const methods = {create: ["getTransports", "getAuthenticatorData", "getPublicKey", "getPublicKeyAlgorithm"], get: []};
  for (const [kind, data] of [["create", made], ["get", used]]) {
    const {credential, page} = await pageCredential(kind, data);
    assert.ok(credential instanceof page.PublicKeyCredential);
    // Before any assignment, JSON.stringify uses akdbx's toJSON.
    const json = JSON.parse(JSON.stringify(credential));
    assert.equal(json.id, "AAEC");
    assert.equal(json.response.clientDataJSON, "AQI");
    assert.equal(json.type, "public-key");
    // GitHub's webauthn-json assigns toJSON in strict mode (this file is strict): it must not throw.
    const mine = () => ({mine: true});
    credential.toJSON = mine;
    credential.getClientExtensionResults = () => ({});
    assert.equal(credential.toJSON, mine);
    assert.deepEqual(JSON.parse(JSON.stringify(credential)), {mine: true});
    for (const name of methods[kind]) {
      const replacement = () => name;
      credential.response[name] = replacement;
      assert.equal(credential.response[name], replacement);
    }
    // Data stays read-only.
    for (const name of ["id", "rawId", "type", "authenticatorAttachment", "response"]) {
      assert.throws(() => { credential[name] = null; }, TypeError);
    }
    for (const name of kind === "create" ? ["clientDataJSON", "attestationObject"]
      : ["clientDataJSON", "authenticatorData", "signature", "userHandle"]) {
      assert.throws(() => { credential.response[name] = null; }, TypeError);
    }
  }
});

test("a password or read pin names only the top document's missing focus; other refusals stay generic", async () => {
  const {exports, chrome} = loadBackground();
  const chain = [{document_id: "TOP", url: "https://keys.example/login"}];
  chrome.tabs.get = async () => ({id: 7, url: chain[0].url, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "TOP", url: chain[0].url}];
  let focused = false, pinAnswer = null;
  const scripts = [];
  chrome.scripting.executeScript = async details => {
    scripts.push(details);
    if (details.files) return [{}];
    const source = String(details.func);
    if (source.includes("hasFocus")) {
      // Only the tab's top document, before any frame lookup, pin script or injected file.
      assert.deepEqual(JSON.parse(JSON.stringify(details.target)), {tabId: 7, frameIds: [0]});
      assert.deepEqual(JSON.parse(JSON.stringify(details.args)), [chain[0].url]);
      // Run in the top document: a page that replaced the pinned one answers null (no named reason).
      const page = (href, focus) => vm.runInNewContext(`(${source})(url)`, {url: chain[0].url, location: {href},
        document: {hasFocus: () => focus, visibilityState: focus ? "visible" : "hidden"}});
      assert.equal(page(chain[0].url, false), false);
      assert.equal(page(chain[0].url, true), true);
      assert.equal(page("https://other.example/", false), null);
      if (focused === "throw") throw new Error("no access");
      return [{result: focused}];
    }
    return [{result: source.includes(".pin(") ? pinAnswer : true}];
  };
  // The worker runs in another realm: compare plain copies.
  const plain = (value, expected) => assert.deepEqual(JSON.parse(JSON.stringify(value)), expected);
  const pin = (kind, spec) => exports.pin({tab_id: 7, document_id: "TOP", top_url: chain[0].url, frame_url: null, kind, spec});
  const password = {selector: "#password", username_selector: null, mode: "password", password_purpose: null,
    allow_autocomplete_off: false, frame_origin: null};
  const read = {selector: "#secret", frame_origin: null};
  plain(await pin("password", password), {ok: false, reason: "no-focus"});
  plain(await pin("read", read), {ok: false, reason: "no-focus"});
  plain(await pin("read", {...read, read_kind: "qr"}), {ok: false, reason: "no-focus"});
  assert.ok(scripts.every(s => !s.files && String(s.func).includes("hasFocus")));
  // Also for a document that is gone (a stale frame id): the frame is never looked up first.
  let lookups = 0;
  const frames = chrome.webNavigation.getAllFrames;
  chrome.webNavigation.getAllFrames = async details => { lookups++; return frames(details); };
  plain(await exports.pin({tab_id: 7, document_id: "GONE", top_url: chain[0].url, frame_url: null, kind: "password",
    spec: password}), {ok: false, reason: "no-focus"});
  assert.equal(lookups, 0);
  chrome.webNavigation.getAllFrames = frames;
  // A card pin makes no focus check here and names no reason.
  plain(await pin("card", {selector: "#number", field: "cc-number", processor: null}), {ok: false});
  // With focus, or when the check cannot run, the content script decides, and its refusal is generic.
  for (focused of [true, "throw", null, 1]) {
    plain(await pin("password", password), {ok: false});
    plain(await pin("read", read), {ok: false});
  }
  // A frozen tab (Chrome 132+) runs no script until it is shown: no-focus without a script.
  focused = true;
  chrome.tabs.get = async () => ({id: 7, url: chain[0].url, active: false, windowId: 1, frozen: true});
  scripts.length = 0;
  plain(await pin("password", password), {ok: false, reason: "no-focus"});
  plain(await pin("read", read), {ok: false, reason: "no-focus"});
  assert.equal(scripts.length, 0);
  chrome.tabs.get = async () => ({id: 7, url: chain[0].url, active: true, windowId: 1, frozen: false});
  pinAnswer = "p".repeat(32);
  assert.equal((await pin("password", password)).ok, true);
});

test("explain runs the password pin's checks in the page and arms nothing", async () => {
  const {exports, chrome} = loadBackground();
  // Replies are objects of the background's own realm: compare their JSON.
  const explain = async message => JSON.parse(JSON.stringify(await exports.explainPin(message)));
  const chain = [{document_id: "DOC", url: "https://shop.example/login"}];
  chrome.tabs.get = async () => ({id: 7, url: chain[0].url, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: chain[0].url}];
  const scripts = [];
  let focused = false;
  chrome.scripting.executeScript = async details => {
    scripts.push(details);
    if (details.files) return [{result: undefined}];
    const source = String(details.func);
    if (source.includes("hasFocus")) return [{result: focused}];
    if (source.includes(".explain(")) return [{result: ["token-off", 7, "field-disabled"]}];
    return [{result: null}];
  };
  const request = {tab_id: 7, document_id: "DOC", top_url: chain[0].url, kind: "password",
    spec: {selector: "#password", username_selector: null, mode: "password", password_purpose: null,
      allow_autocomplete_off: false, frame_origin: null}};
  // The focus check and every field check: only codes leave the page, with the browser's own frame chain
  // (the broker applies the pin's frame policy to it).
  assert.deepEqual(await explain(request), {ok: true, reasons: ["page-focus", "token-off", "field-disabled"], chain});
  focused = true;
  assert.deepEqual(await explain(request), {ok: true, reasons: ["token-off", "field-disabled"], chain});
  const call = scripts.find(s => String(s.func || "").includes(".explain("));
  assert.equal(call.args[0].frame_origin, "https://shop.example");
  assert.ok(scripts.every(s => !String(s.func || "").includes(".pin(")));
  // Another kind or another page gets no answer.
  assert.deepEqual(await explain({...request, kind: "card"}), {ok: false});
  assert.deepEqual(await explain({...request, top_url: "https://shop.example/other"}), {ok: false});
  // A child frame: without its origin it is frame-changed, as on the CDP route, and no field check runs.
  const child = {document_id: "AUTH", url: "https://auth.shop.example/login"};
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: chain[0].url},
    {frameId: 3, parentFrameId: 0, documentId: "AUTH", parentDocumentId: "DOC", url: child.url}];
  scripts.length = 0;
  assert.deepEqual(await explain({...request, document_id: "AUTH"}),
    {ok: true, reasons: ["frame-changed"], chain: [chain[0], child]});
  assert.ok(scripts.every(s => !String(s.func || "").includes(".explain(")));
  // With its origin, the pin's owner checks run and are released at once; owners that do not hold are frame-owner.
  const framed = {...request, document_id: "AUTH", spec: {...request.spec, frame_origin: "https://auth.shop.example"}};
  assert.deepEqual(await explain(framed), {ok: true, reasons: ["frame-owner", "token-off", "field-disabled"],
    chain: [chain[0], child]});
  assert.ok(scripts.some(s => String(s.func || "").includes("ownerListen")));
  assert.ok(scripts.every(s => !String(s.func || "").includes(".pin(")));
});

// ----- named refusals of card, identity and code pins (fill extension 0.29.0) -----
test("a refused card, identity or code pin names its first failed check, as the CDP route does", async () => {
  const {exports, chrome} = loadBackground();
  const pin = async message => JSON.parse(JSON.stringify(await exports.pin(message)));
  const top = "https://shop.example/checkout", processor = "https://pay.example.net/card";
  let tabURL = top, diagnosis = ["field-hidden", "field-covered"], guard = null;
  let frames = [{frameId: 0, documentId: "DOC", url: top}];
  chrome.tabs.get = async () => ({id: 7, url: tabURL, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => frames;
  const scripts = [];
  chrome.scripting.executeScript = async details => {
    scripts.push(details);
    if (details.files) return [{result: undefined}];
    const source = String(details.func);
    if (source.includes(".diagnose(")) return [{result: diagnosis}];
    if (source.includes(".pin(")) return [{result: details.target.documentIds[0] === "CARD" ? "p".repeat(32) : null}];
    if (source.includes(".guard(")) return [{result: guard}];
    return [{result: null}];
  };
  const card = {tab_id: 7, document_id: "DOC", top_url: top, frame_url: null, kind: "card",
    spec: {selector: "#number", field: "cc-number"}};
  assert.deepEqual(await pin(card), {ok: false, reason: "field-hidden"});
  // The diagnosis gets the pin's own arguments, in the pinned document.
  const call = scripts.find(s => String(s.func || "").includes(".diagnose("));
  assert.deepEqual(JSON.parse(JSON.stringify(call.args)), ["card", card.spec, top, top, false]);
  assert.deepEqual(JSON.parse(JSON.stringify(call.target)), {tabId: 7, documentIds: ["DOC"]});
  for (const [kind, spec] of [["identity", {selector: "#tel", field: "tel"}],
    ["code", {selector: "#code", field: "one-time-code"}]]) {
    assert.deepEqual(await pin({...card, kind, spec}), {ok: false, reason: "field-hidden"});
  }
  // No failed check (the pin script refused for another cause): the refusal stays generic.
  diagnosis = [];
  assert.deepEqual(await pin(card), {ok: false});
  // A password pin names no such reason and runs no diagnosis.
  scripts.length = 0;
  diagnosis = ["field-hidden"];
  const password = {selector: "#password", username_selector: null, mode: "password", password_purpose: null,
    allow_autocomplete_off: false, frame_origin: null};
  chrome.scripting.executeScript = (original => async details =>
    String(details.func || "").includes("hasFocus") ? [{result: true}] : original(details))(chrome.scripting.executeScript);
  assert.deepEqual(await pin({...card, kind: "password", spec: password}), {ok: false});
  assert.ok(scripts.every(s => !String(s.func || "").includes(".diagnose(")));
  // The page and frame checks before the pin script.
  tabURL = top + "?next";
  assert.deepEqual(await pin(card), {ok: false, reason: "page-changed"});
  tabURL = top;
  assert.deepEqual(await pin({...card, document_id: "GONE"}), {ok: false, reason: "frame-changed"});
  assert.deepEqual(await pin({...card, frame_url: top + "#other"}), {ok: false, reason: "frame-changed"});
  // A card frame of another origin that passed its own checks: its owner on the merchant page did not.
  frames = [...frames, {frameId: 4, parentFrameId: 0, documentId: "CARD", parentDocumentId: "DOC", url: processor}];
  assert.deepEqual(await pin({...card, document_id: "CARD"}), {ok: false, reason: "frame-owner"});
  // The owner guard holds, but its <iframe> does not hold the field's point: frame-owner. A card frame that
  // gives no field point changed its field, not its owner: generic (crossfire A5).
  let point = {x: 4, y: 4}, holds = false;
  guard = "g".repeat(32);
  chrome.scripting.executeScript = (original => async details => {
    const source = String(details.func || "");
    if (source.includes(".geometry(")) return [{result: point}];
    if (source.includes(".guardCheck(")) return [{result: holds}];
    return original(details);
  })(chrome.scripting.executeScript);
  assert.deepEqual(await pin({...card, document_id: "CARD"}), {ok: false, reason: "frame-owner"});
  point = null;
  assert.deepEqual(await pin({...card, document_id: "CARD"}), {ok: false});
  point = {x: 4, y: 4};
  holds = true;
  assert.equal((await pin({...card, document_id: "CARD"})).ok, true);
  // The address and card paths check the full URL, but return only the origin for long frames.
  const url = processor + "#" + "x".repeat(165000);
  frames[1].url = url;
  const digest = require("node:crypto").createHash("sha256").update(url).digest("hex");
  const address = {...card, document_id: "CARD", kind: "identity", frame_url: new URL(url).origin,
    spec: {selector: "#zip", field: "postal-code", address_processor: true, frame_url_sha256: digest}};
  holds = false;
  assert.deepEqual(await pin(address), {ok: false, reason: "frame-owner"});
  holds = true;
  const receipt = await pin(address);
  assert.equal(receipt.ok, true);
  assert.equal(receipt.chain[1].url, address.frame_url);
  assert.equal((await pin({...address, kind: "card", spec: {...card.spec, frame_url_sha256: digest}})).ok, true);
  frames[1].url = url.slice(0, -1) + "y";
  assert.deepEqual(await pin(address), {ok: false, reason: "frame-changed"});
  frames[1].url = processor;
  // Only a web address of another scheme is page-insecure, as on the CDP route; a frame with no host and a
  // chain deeper than the broker takes name nothing (crossfire O1).
  for (const [url, expected] of [["http://shop.example/card", {ok: false, reason: "page-insecure"}],
    ["about:blank", {ok: false}], ["about:srcdoc", {ok: false}], ["data:text/html,x", {ok: false}],
    ["blob:https://shop.example/0b6c", {ok: false}]]) {
    frames = [{frameId: 0, documentId: "DOC", url: top}, {frameId: 5, parentFrameId: 0, documentId: "SAME", parentDocumentId: "DOC", url}];
    assert.deepEqual(await pin({...card, document_id: "SAME"}), expected, url);
  }
  frames = [{frameId: 0, documentId: "D0", url: top}];
  for (let i = 1; i <= 10; ++i) {
    frames.push({frameId: i, parentFrameId: i - 1, documentId: "D" + i, parentDocumentId: "D" + (i - 1), url: top});
  }
  assert.deepEqual(await pin({...card, document_id: "D10"}), {ok: false});
  assert.deepEqual(await pin({...card, document_id: "D8", frame_url: top + "#other"}), {ok: false, reason: "frame-changed"});
});

test("a card frame that moved inside its iframe binds its owner through the owner probe", async () => {
  const {exports, chrome} = loadBackground();
  const pin = async message => JSON.parse(JSON.stringify(await exports.pin(message)));
  const top = "https://shop.example/checkout", processor = "https://pay.example.net/session;id=1";
  chrome.tabs.get = async () => ({id: 7, url: top, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: top},
    {frameId: 4, parentFrameId: 0, documentId: "CARD", parentDocumentId: "DOC", url: processor}];
  let heard = ["nonce"], owned = {id: "o".repeat(32), origin: "https://start.example.net"};
  const scripts = [];
  chrome.scripting.executeScript = async details => {
    scripts.push(details);
    if (details.files) return [{result: undefined}];
    const source = String(details.func);
    if (source.includes(".pin(")) return [{result: "p".repeat(32)}];
    if (source.includes(".guard(")) return [{result: null}];  // No iframe's src is the frame's URL.
    if (source.includes(".ownerListen(")) return [{result: "listen"}];
    if (source.includes(".ownerProbe(")) return [{result: "probe"}];
    if (source.includes(".ownerHeard(")) return [{result: heard}];
    if (source.includes(".guardOwned(")) return [{result: owned}];
    if (source.includes(".geometry(")) return [{result: {x: 4, y: 4}}];
    if (source.includes(".guardCheck(")) return [{result: true}];
    return [{result: null}];
  };
  const card = {tab_id: 7, document_id: "CARD", top_url: top, frame_url: null, kind: "card",
    spec: {selector: "#number", field: "cc-number"}};
  // The owner's src origin goes to the broker, which checks it against the card frame's site; the
  // frame's own origin keeps the earlier reply.
  const reply = await pin(card);
  assert.equal(reply.ok, true);
  assert.equal(reply.owner_origin, "https://start.example.net");
  owned = {id: "o".repeat(32), origin: "https://pay.example.net"};
  assert.equal("owner_origin" in await pin(card), false);
  owned = {id: "o".repeat(32), origin: "https://start.example.net"};
  // The probe's nonce and the exact frame and top URLs go to the merchant page's guard.
  const call = scripts.find(s => String(s.func || "").includes(".guardOwned("));
  assert.deepEqual(JSON.parse(JSON.stringify(call.args)), ["probe", "nonce", processor, top]);
  assert.deepEqual(JSON.parse(JSON.stringify(call.target)), {tabId: 7, documentIds: ["DOC"]});
  assert.ok(scripts.some(s => String(s.func || "").includes(".ownerDone(")));
  // Two nonces heard (a page that forwards a probe), none heard, or no iframe bound: frame-owner.
  for (const [nonces, guard] of [[["a", "b"], owned], [[], owned], [["nonce"], null], [["nonce"], "o".repeat(32)]]) {
    heard = nonces;
    owned = guard;
    assert.deepEqual(await pin(card), {ok: false, reason: "frame-owner"});
  }
});

test("explain checks each frame owner once and keeps no guard, so no pin's guard is pushed out", async () => {
  const {exports, chrome} = loadBackground();
  const explain = async message => JSON.parse(JSON.stringify(await exports.explainPin(message)));
  const top = {document_id: "DOC", url: "https://shop.example/login"};
  const child = {document_id: "AUTH", url: "https://auth.shop.example/login"};
  chrome.tabs.get = async () => ({id: 7, url: top.url, active: true, windowId: 1});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: top.url},
    {frameId: 3, parentFrameId: 0, documentId: "AUTH", parentDocumentId: "DOC", url: child.url}];
  const scripts = [];
  let shown = true;
  chrome.scripting.executeScript = async details => {
    scripts.push(details);
    if (details.files) return [{result: undefined}];
    const source = String(details.func);
    if (source.includes("hasFocus")) return [{result: true}];
    if (source.includes(".ownerListen(")) return [{result: "listen"}];
    if (source.includes(".ownerProbe(")) return [{result: "probe"}];
    if (source.includes(".ownerHeard(")) return [{result: ["nonce"]}];
    if (source.includes(".ownerOnce(")) return [{result: shown}];
    if (source.includes(".ownerGuard(")) return [{result: "g".repeat(32)}];
    if (source.includes(".explain(")) return [{result: []}];
    return [{result: null}];
  };
  const request = {tab_id: 7, document_id: "AUTH", top_url: top.url, kind: "password",
    spec: {selector: "#password", username_selector: null, mode: "password", password_purpose: null,
      allow_autocomplete_off: false, frame_origin: "https://auth.shop.example"}};
  assert.deepEqual(await explain(request), {ok: true, reasons: [], chain: [top, child]});
  shown = false;
  assert.deepEqual(await explain(request), {ok: true, reasons: ["frame-owner"], chain: [top, child]});
  const calls = scripts.map(s => String(s.func || ""));
  assert.ok(calls.some(source => source.includes(".ownerOnce(")));
  // No guard enters the content script's map (it holds 16 and drops the oldest), so none needs a release.
  assert.ok(calls.every(source => !source.includes(".ownerGuard(") && !source.includes(".ownerRelease(")));
});

// A minimal DOM for the popup's lists: elements with children, text and click listeners.
function popupList() {
  const make = tag => {
    const element = {tag, children: [], textContent: "", className: "", disabled: false, listeners: {},
      append(...nodes) { this.children.push(...nodes); },
      replaceChildren() { this.children = []; },
      addEventListener(type, fn) { this.listeners[type] = fn; },
      querySelectorAll() {
        const found = [];
        const walk = node => { for (const c of node.children) { if (c.tag === "button") found.push(c); walk(c); } };
        walk(this);
        return found;
      }};
    return element;
  };
  return {make, list: make("ul"), status: {textContent: ""},
    buttons(list) { return list.querySelectorAll(); }};
}

test("a field guessed as another detail also offers the card details it may take, by the user's click only", async () => {
  const {showFound} = require(path.join(root, "popup.js"));
  const dom = popupList();
  const probes = [];
  const card = {ok: true, session: "s", kind: "card", origin: "https://shop.example",
    entries: [{index: 0, title: "Synthetic card", brand: "visa", last_four: "1111"}]};
  const probe = async purpose => { probes.push(purpose); return card; };
  const globals = {document: {createElement: dom.make}, navigator: {userActivation: {isActive: true}}};
  await withGlobals(globals, async () => {
    // The guessed action found nothing to fill: the card offer still shows.
    showFound({ok: false, error: "akdbx refused this field", also: ["cc-name", "not-a-card-detail"]}, dom.status,
      dom.list, async () => null, probe);
    assert.equal(dom.status.textContent, "akdbx refused this field");
    const [offer] = dom.buttons(dom.list);
    assert.equal(offer.textContent, "Fill a card detail instead");
    await offer.listeners.click({isTrusted: false});  // A script's click names nothing.
    assert.deepEqual(probes, []);
    const asking = offer.listeners.click({isTrusted: true});  // Resolves after the user's choice.
    const choices = dom.buttons(dom.list);
    assert.deepEqual(choices.map(b => b.textContent), ["Name on card"]);
    assert.equal(dom.status.textContent, "Choose the card detail that this field takes:");
    choices[0].listeners.click({isTrusted: true});
    await asking;
    assert.deepEqual(probes, ["cc-name"]);
    // The chosen detail's own probe: its entries, and no second offer.
    assert.deepEqual(dom.buttons(dom.list).map(b => b.textContent), ["Synthetic card"]);
  });
  // Entries of the guessed kind keep their buttons, with the offer after them; no offer without card details.
  const other = popupList();
  withGlobals(globals, () => showFound({...card, kind: "login", entries: [{index: 0, title: "A", username: "u"}],
    also: ["cc-number"]}, other.status, other.list, async () => null, probe));
  assert.deepEqual(other.buttons(other.list).slice(-1).map(b => b.textContent), ["Fill a card detail instead"]);
  const none = popupList();
  withGlobals(globals, () => showFound(card, none.status, none.list, async () => null, probe));
  assert.ok(none.buttons(none.list).every(b => b.textContent !== "Fill a card detail instead"));
});

test("sealed checkout fills recheck long frames and their retained owners", async () => {
  const {exports, chrome} = loadBackground();
  const key = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  exports.setSealKey(key);
  const top = "https://shop.example/checkout", origin = "https://pay.example.net";
  const url = origin + "/hosted#" + "x".repeat(165000);
  const digest = require("node:crypto").createHash("sha256").update(url).digest("hex");
  const child = {frameId: 1, documentId: "FORM", parentFrameId: 0, parentDocumentId: "DOC", url};
  chrome.tabs.get = async () => ({id: 7, url: top, active: true});
  chrome.webNavigation.getAllFrames = async () => [{frameId: 0, documentId: "DOC", url: top}, child];
  let owner = true, writes = 0, next = 0;
  chrome.scripting.executeScript = async details => {
    const source = String(details.func || "");
    if (source.includes(".pin(")) return [{result: String(++next).padStart(32, "0")}];
    if (source.includes(".guard(")) return [{result: "g".repeat(32)}];
    if (source.includes(".geometry(")) return [{result: {x: 4, y: 4}}];
    if (source.includes(".guardCheck(")) return [{result: owner}];
    if (source.includes(".fill(")) {
      writes++;
      return [{result: "filled"}];
    }
    return [{result: null}];
  };
  for (const kind of ["card", "identity"]) {
    const spec = kind === "card" ? {selector: "#number", field: "cc-number"} :
      {selector: "#zip", field: "postal-code", address_processor: true, frame_url_sha256: digest};
    const request = {tab_id: 7, document_id: "FORM", top_url: top, frame_url: kind === "card" ? null : origin, kind, spec};
    for (const change of ["none", "fragment", "owner"]) {
      child.url = url;
      owner = true;
      const receipt = await exports.pin(request);
      assert.equal(receipt.ok, true);
      assert.ok(JSON.stringify(receipt).length < 1024);
      assert.equal(receipt.chain[1].url, origin);
      if (kind === "card") assert.equal(receipt.chain[1].url_sha256, digest);
      const facts = {tab_id: 7, document_id: "FORM", kind, spec, chain: receipt.chain,
        pin_id: receipt.pin_id, max_age_ms: 1000};
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const data = await crypto.subtle.encrypt({name: "AES-GCM", iv,
        additionalData: new TextEncoder().encode("fill:" + facts.pin_id)}, key,
        new TextEncoder().encode(JSON.stringify({values: {value: "synthetic"}, facts})));
      if (change === "fragment") child.url = url.slice(0, -1) + "y";
      if (change === "owner") owner = false;
      const b64 = bytes => Buffer.from(bytes).toString("base64url");
      const result = await exports.fill({pin_id: facts.pin_id, sealed: {iv: b64(iv), data: b64(data)}});
      assert.equal(result.state, change === "none" ? "filled" : "refused");
    }
  }
  assert.equal(writes, 2);
});
