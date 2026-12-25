/* akdbx extension service worker.
 *
 * It keeps one native-messaging port to the akdbx host, answers the broker's
 * frame, pin and fill requests with facts from the browser itself (tabs,
 * webNavigation, injection results), and serves the popup. Values arrive
 * sealed (AES-GCM) to this extension's ECDH key, so the host relays only
 * ciphertext. After decryption they go only to the retained element in the
 * exact document; they are never stored, logged or put on the clipboard.
 * A secret that a read pin captures goes the other way, sealed to the broker
 * under a second key (akdbx-extension-capture-v1) and bound to that pin.
 * A passkey pin (0.22.0) arms one top document: the page's next WebAuthn call
 * there goes to the broker the same way, and only that call (webauthn.js).
 *
 * Pairing and unlock links open only on the origin that trust.js decides:
 * the origin the user confirmed in the popup on first use (or the trust an
 * earlier build saved), then the broker identity read over HTTPS from that
 * origin, and the origin changes that identity signed. Every identity the host
 * sends is checked when it arrives, one at a time. This build is the same for
 * every user: config.js holds only its version.
 */
"use strict";
if (typeof importScripts === "function") importScripts("api.js", "config.js", "trust.js", "webauthn.js", "webauthn-page.js");
const HOST = "org.akdbx.extension";
const PROTOCOL = 1;
const RECONNECT_MINUTES = [0.5, 1, 2, 5, 10];
const MAX_FRAMES = 64, MAX_TABS = 4, MAX_SESSIONS = 4, SESSION_MS = 60000;
let port = null;
let state = {connected: false};
let sequence = 0;
let reconnects = 0;
let sealKey = null;   // Promise of the AES-GCM key agreed with the broker for the current port.
let captureKey = null;  // Promise of the AES-GCM key that seals captured secrets to the broker.
// The broker key of the current port, the keys agreed with it and the broker's signature over it
// (see channelTrusted). A port gets one broker key: its first `attached` message sets it.
let channel = {brokerKey: null, signature: null, sealKey: null, captureKey: null};
const waiting = new Map();
const sessions = new Map();
const frameGuards = new Map();

/* The build this worker runs. Chrome keeps a registered worker, with the
 * scripts it imported, until the manifest version changes or the extension
 * reloads; content scripts and injected files come from disk. So after
 * `akdbx extension build` rewrites the folder, an old worker can run beside
 * new content scripts, and getManifest() can already describe the new build.
 * config.js is cached with this worker, so its version names the code that
 * runs here; manifest.json on disk names the newest build. */
const VERSION = typeof globalThis.AKDBX_EXTENSION_VERSION === "string" ? globalThis.AKDBX_EXTENSION_VERSION
  : akdbxBrowser.runtime.getManifest().version;
const RELOAD_KEY = "stale_reload";  // The disk version that this extension last reloaded for.

// The version of the build on disk, or null when it cannot be read.
async function diskVersion() {
  try {
    const response = await fetch(akdbxBrowser.runtime.getURL("manifest.json"), {cache: "no-store"});
    const version = (await response.json()).version;
    return typeof version === "string" ? version : null;
  } catch {
    return null;
  }
}

// The disk version when this worker is older than the build on disk, else null.
async function staleBuild() {
  const disk = await diskVersion();
  return disk !== null && disk !== VERSION ? disk : null;
}

// Reload once for each build on disk, so the new worker runs. A reload ends the
// pairing (the pairing key lives in session storage). If that worker still runs
// old code, there is no second reload: it reports itself stale.
async function reloadFor(disk) {
  if ((await akdbxBrowser.storage.local.get(RELOAD_KEY))[RELOAD_KEY] === disk) return false;
  await akdbxBrowser.storage.local.set({[RELOAD_KEY]: disk});
  akdbxBrowser.runtime.reload();
  return true;
}

// Only extension pages may read session storage; content scripts may not.
// Chromium148+ also exposes browser: the manifest format, not the namespace, selects the signature.
const storageAccess = akdbxBrowser.runtime.getManifest().browser_specific_settings?.gecko
  ? "TRUSTED_CONTEXTS" : {accessLevel: "TRUSTED_CONTEXTS"};
Promise.resolve(akdbxBrowser.storage.session.setAccessLevel?.(storageAccess)).catch(() => {});
// The broker trust lives in local storage: keep content scripts out of it too where the browser allows it.
try {
  Promise.resolve(akdbxBrowser.storage.local.setAccessLevel?.(storageAccess)).catch(() => {});
} catch {
  // Older browsers keep local storage open to content scripts; this extension's content script never reads it.
}

const encoder = new TextEncoder();
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function base64url(data) {
  return btoa(String.fromCharCode(...new Uint8Array(data))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unbase64url(text) {
  const plain = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(plain, c => c.charCodeAt(0));
}

function randomText(bytes) {
  return base64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

let keysPromise = null;

function pairingKeys() {
  // One shared promise: concurrent callers must never create two key pairs.
  if (!keysPromise) keysPromise = loadPairingKeys().catch(error => {
    keysPromise = null;
    throw error;
  });
  return keysPromise;
}

async function loadPairingKeys() {
  // An ECDH P-256 key pair, in memory only for this browser session: a
  // restart needs a new pairing. Only the public key ever leaves the worker.
  const stored = (await akdbxBrowser.storage.session.get("pairing")).pairing;
  if (stored && stored.jwk && typeof stored.publicKey === "string") {
    const privateKey = await crypto.subtle.importKey("jwk", stored.jwk, {name: "ECDH", namedCurve: "P-256"}, false,
      ["deriveBits"]);
    return {privateKey, publicKey: stored.publicKey};
  }
  const pair = await crypto.subtle.generateKey({name: "ECDH", namedCurve: "P-256"}, true, ["deriveBits"]);
  const publicKey = base64url(await crypto.subtle.exportKey("raw", pair.publicKey));
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  await akdbxBrowser.storage.session.set({pairing: {jwk, publicKey}});
  return {privateKey: pair.privateKey, publicKey};
}

async function localCode(publicKey) {
  // The same code the broker's pairing page shows for the key it received.
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", unbase64url(publicKey)));
  const mac = new Uint8Array(await crypto.subtle.digest("SHA-256",
    concat(encoder.encode("akdbx-pairing-code\0"), digest)));
  const letters = Array.from(mac.slice(0, 8), b => CODE_ALPHABET[b % CODE_ALPHABET.length]).join("");
  return letters.slice(0, 4) + "-" + letters.slice(4);
}

// From fill extension 0.4.0 the keys also bind this extension's own version: a
// host that reports another version to the broker makes every sealed message fail.
function keyInfo(label) {
  return label + "/" + VERSION;
}

async function agreeKey(brokerPublicKey, info = keyInfo("akdbx-extension-v1"), usages = ["decrypt"]) {
  const keys = await pairingKeys();
  const brokerRaw = unbase64url(brokerPublicKey);
  const broker = await crypto.subtle.importKey("raw", brokerRaw, {name: "ECDH", namedCurve: "P-256"}, false, []);
  const shared = await crypto.subtle.deriveBits({name: "ECDH", public: broker}, keys.privateKey, 256);
  const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32),
    info: concat(encoder.encode(info), unbase64url(keys.publicKey), brokerRaw)},
  base, {name: "AES-GCM", length: 256}, false, usages);
}

// The native host relays the broker's per-connection key, so it could offer its
// own. A captured secret goes only to a key that the broker's identity key
// signed for this extension's key; the identity key is the one this extension
// learned over HTTPS from its trusted origin (trust.js).
// Returns the verified channel (one object with its own keys), or null.
async function channelTrusted() {
  try {
    const current = channel;
    if (!current.brokerKey || !current.signature || !current.sealKey || !current.captureKey) return null;
    const trusted = akdbxTrust.trustedKey(await storedTrust());
    if (!trusted) return null;
    const valid = await akdbxTrust.verifyChannel(trusted, current.brokerKey, (await pairingKeys()).publicKey,
      current.signature);
    return valid && channel === current ? current : null;
  } catch {
    return null;
  }
}

async function sealCapture(value, facts, context, keyPromise = captureKey) {
  // Only the broker can open this: the host relays ciphertext bound to one read pin.
  const key = keyPromise && await keyPromise;
  if (!key) throw new Error();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData: encoder.encode(context)}, key,
    encoder.encode(JSON.stringify({value, facts})));
  return {iv: base64url(iv), data: base64url(data)};
}

async function unseal(sealed, context, keyPromise = sealKey) {
  // A value sealed for another pin, selection or key fails authentication.
  const key = keyPromise && await keyPromise;
  if (!key || !sealed || typeof sealed.iv !== "string" || typeof sealed.data !== "string") throw new Error();
  const plain = await crypto.subtle.decrypt({name: "AES-GCM", iv: unbase64url(sealed.iv),
    additionalData: encoder.encode(context)}, key, unbase64url(sealed.data));
  const payload = JSON.parse(new TextDecoder().decode(plain));
  new Uint8Array(plain).fill(0);
  if (!payload || typeof payload.values !== "object" || payload.values === null ||
      typeof payload.facts !== "object" || payload.facts === null) throw new Error();
  return payload;
}

async function connect() {
  if (port) return;
  const disk = await staleBuild();
  if (disk && await reloadFor(disk).catch(() => false)) return;
  if (!disk) await akdbxBrowser.storage.local.remove(RELOAD_KEY).catch(() => {});
  const key = (await pairingKeys()).publicKey;
  if (port) return;
  let current;
  try {
    current = akdbxBrowser.runtime.connectNative(HOST);
  } catch {
    scheduleReconnect();
    return;
  }
  port = current;
  current.onMessage.addListener(message => onHost(current, message));
  current.onDisconnect.addListener(() => {
    void akdbxBrowser.runtime.lastError;
    if (port !== current) return;
    port = null;
    sealKey = null;
    captureKey = null;
    channel = {brokerKey: null, signature: null, sealKey: null, captureKey: null};
    state = {connected: false};
    for (const resolve of waiting.values()) resolve(null);
    waiting.clear();
    scheduleReconnect();
  });
  // The version lets `akdbx status` show an outdated or stale unpacked extension after an update.
  current.postMessage({type: "hello", protocol: PROTOCOL, public_key: key, version: VERSION,
    ...(disk ? {stale: true} : {})});
}

function scheduleReconnect() {
  const delay = RECONNECT_MINUTES[Math.min(reconnects, RECONNECT_MINUTES.length - 1)];
  reconnects += 1;
  akdbxBrowser.alarms.create("akdbx-reconnect", {delayInMinutes: delay});
}

akdbxBrowser.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === "akdbx-reconnect") connect();
});
akdbxBrowser.runtime.onStartup.addListener(() => connect());
akdbxBrowser.runtime.onInstalled.addListener(() => {
  (akdbxBrowser.menus || akdbxBrowser.contextMenus).create({id: "akdbx-fill", title: "Fill with akdbx…", contexts: ["editable"]}, () => {
    void akdbxBrowser.runtime.lastError;
  });
  connect();
});
(akdbxBrowser.menus || akdbxBrowser.contextMenus).onClicked.addListener(info => {
  // The popup is the only place where an entry is chosen.
  if (info.menuItemId === "akdbx-fill") akdbxBrowser.action.openPopup().catch(() => {});
});

function onHost(current, message) {
  if (!message || typeof message !== "object") return;
  if (message.type === "attached" || message.type === "state") {
    if (message.connected === false) {
      state = {connected: false, error: "broker unavailable"};
      return;
    }
    reconnects = 0;
    akdbxBrowser.alarms.clear("akdbx-reconnect");
    // One broker key per port: a host cannot swap keys under a running read or fill.
    if (message.type === "attached" && typeof message.broker_public_key === "string" && port === current &&
        !channel.brokerKey) {
      sealKey = agreeKey(message.broker_public_key).catch(() => null);
      captureKey = agreeKey(message.broker_public_key, keyInfo("akdbx-extension-capture-v1"), ["encrypt"])
        .catch(() => null);
      channel = {brokerKey: message.broker_public_key, signature: null, sealKey, captureKey};
    }
    // The signature comes with every state message (a new identity re-signs the same key).
    if (port === current && typeof message.channel_signature === "string" &&
        message.broker_public_key === channel.brokerKey) {
      channel = {...channel, signature: message.channel_signature};
    }
    state = brokerState(message);
    // Bind a first key or follow a signed move now, not only when the popup opens.
    if (port === current) observeTrust(state);
  } else if (message.type === "call") {
    // A pin always names its refusal (pin-passkey shows it); other calls keep their fixed shapes.
    handleCall(message).catch(error => (message.op === "pin" ? {ok: false, reason: "call-" + safeReason(error)}
      : {ok: false})).then(result => {
      if (port === current) current.postMessage({type: "reply", id: message.id, result});
    });
  } else if (message.type === "response") {
    const resolve = waiting.get(message.id);
    if (resolve) resolve(message.result);
  } else if (message.type === "error") {
    state = {connected: false, error: "attach refused"};
  }
}

// What the popup needs from a broker state message. The identity is checked later, against stored trust.
function brokerState(message) {
  return {connected: true, paired: message.paired === true, locked: message.locked === true,
    pairing: message.pairing || null, unlock_url: message.unlock_url || null,
    identity_received: Object.prototype.hasOwnProperty.call(message, "identity"), identity: message.identity ?? null};
}

// One trust decision at a time, so two popups never save records out of order.
let trustQueue = Promise.resolve();

function withTrust(task) {
  const next = trustQueue.then(task, task);
  trustQueue = next.catch(() => {});
  return next;
}

// A verified signed move (old origin -> new origin), kept until a popup shows it once.
const MOVE_KEY = "broker_trust_moved";

async function storedTrust() {
  return (await akdbxBrowser.storage.local.get(akdbxTrust.STORAGE_KEY))[akdbxTrust.STORAGE_KEY] ?? null;
}

// Run only inside withTrust: decide against the saved record as it is now, so an older
// statement can never replace a newer saved sequence number.
async function trustNow(current) {
  const stored = await storedTrust();
  const verified = current.identity_received ? await akdbxTrust.verifyIdentity(current.identity) : null;
  const received = current.identity_received === true;
  let decision = akdbxTrust.decide(stored, verified, received);
  if (decision.fetch) {
    // A first key: read the statement over HTTPS from the trusted origin.
    decision = akdbxTrust.decide(stored, verified, received, await akdbxTrust.fetchIdentity(decision.fetch));
  }
  if (decision.store) {
    const items = {[akdbxTrust.STORAGE_KEY]: decision.store};
    if (decision.changed) items[MOVE_KEY] = {from: decision.from, to: decision.origin};
    await akdbxBrowser.storage.local.set(items);
  }
  return decision;
}

// The move notice to show now, or null. While the decision has an error, the popup shows only that warning
// and the notice waits; the next decision with no error clears it, and shows it if it names the trusted origin.
async function takeMove(trust) {
  if (trust.error) return null;
  const notice = (await akdbxBrowser.storage.local.get(MOVE_KEY))[MOVE_KEY];
  if (!notice) return null;
  await akdbxBrowser.storage.local.remove(MOVE_KEY);
  return akdbxTrust.validOrigin(notice.from) && notice.to === trust.origin ? notice : null;
}

function observeTrust(current) {
  if (current.identity_received) withTrust(() => trustNow(current)).catch(() => {});
}

function brokerRequest(op, payload = {}, timeout = 10000) {
  return new Promise(resolve => {
    if (!port) {
      resolve(null);
      return;
    }
    const id = "p" + (++sequence);
    const timer = setTimeout(() => {
      waiting.delete(id);
      resolve(null);
    }, timeout);
    waiting.set(id, result => {
      clearTimeout(timer);
      waiting.delete(id);
      resolve(result);
    });
    port.postMessage({type: "request", id, op, ...payload});
  });
}

// ----- browser facts ---------------------------------------------------
async function chainFor(tabId, documentId) {
  const frames = await akdbxBrowser.webNavigation.getAllFrames({tabId});
  if (!frames) return null;
  const byDocument = new Map(frames.filter(f => f.documentId).map(f => [f.documentId, f]));
  let frame = byDocument.get(documentId);
  const chain = [];
  while (frame) {
    if (frame.documentLifecycle && frame.documentLifecycle !== "active") return null;
    chain.unshift({document_id: frame.documentId, url: frame.url});
    if (chain.length > 9) return false;  // Deeper than the broker takes: no frame changed (pin names nothing).
    if (frame.frameId === 0) return chain;
    frame = frame.parentDocumentId ? byDocument.get(frame.parentDocumentId) : null;
  }
  return null;
}

// Only the final checkout frame can be long. Compare the complete URL here,
// at pin and again against the sealed field spec at fill. Keep the full URL
// for the DOM and owner guards, but only send its origin across the relay.
async function checkoutChain(chain, kind, spec) {
  const expected = spec?.frame_url_sha256;
  const last = chain[chain.length - 1], url = last.url;
  if (kind !== "card" && kind !== "identity") return chain;
  if (chain.slice(0, -1).some(hop => hop.url.length > 4096)) return null;
  if (url.length <= 4096) return expected === undefined ? chain : null;
  if (chain.length < 2 || url.length > 256 * 1024 || !/^https:\/\/[!-~]+$/.test(url)) return null;
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(url));
  const digest = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("");
  const hop = {...last, url: new URL(url).origin};
  if (expected === undefined) {
    // When no URL was supplied the browser discovers it. Bind its digest in
    // the chain the broker seals, and recompute it from the live URL at fill.
    if (spec?.address_processor) return null;
    hop.url_sha256 = digest;
  } else if (digest !== expected) return null;
  return [...chain.slice(0, -1), hop];
}

const sameChain = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// The CDP route's page-insecure rule (browser_card.secure_url): a web address of another scheme. A frame
// with no host (about:blank, srcdoc, data:, blob:) is not one, and its pin names nothing.
function insecure(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol !== "https:" && parsed.hostname !== "";
  } catch {
    return false;
  }
}

// Key-order independent JSON, to compare broker-sealed facts with local ones.
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  return JSON.stringify(value === undefined ? null : value);
}
const pinSpecs = new Map();

async function inject(tabId, documentId) {
  await akdbxBrowser.scripting.executeScript({target: {tabId, documentIds: [documentId]}, files: ["content.js"]});
}

// The vendored QR decoder, only into the isolated world of a document that gets a QR read pin.
async function injectDecoder(tabId, documentId) {
  await akdbxBrowser.scripting.executeScript({target: {tabId, documentIds: [documentId]}, files: ["jsQR.js"]});
}

async function run(tabId, documentId, func, args = []) {
  const [result] = await akdbxBrowser.scripting.executeScript({target: {tabId, documentIds: [documentId]}, func, args});
  return result ? result.result : undefined;
}

// ----- broker requests (agent route) -------------------------------------
async function handleCall(message) {
  if (message.op === "frames" || message.op === "namecheap-page" || message.op === "pin" || message.op === "explain") {
    // A newer build on disk: this worker's code may not match the content script it would inject.
    const disk = await staleBuild();
    if (disk) {
      setTimeout(() => reloadFor(disk).catch(() => {}), 200);  // After the reply has gone out.
      if (message.op !== "frames") return {ok: false, error: "stale"};
      // The broker still counts this browser's tabs with the URL: a URL open in two browsers stays ambiguous.
      return {ok: false, error: "stale", tabs: (await akdbxBrowser.tabs.query({})).filter(tab => tab.url === message.top_url &&
        (message.tab_id === null || message.tab_id === undefined || tab.id === message.tab_id)).length};
    }
  }
  if (message.op === "namecheap-page") {
    const session = await channelTrusted();
    if (!session) return {ok: false};
    const {facts} = await unseal(message.sealed, "namecheap-page", session.sealKey);
    const {tab_id: tab, document_id: doc, top_url: url, client_ip: ip} = facts;
    const chain = await chainFor(tab, doc);
    if (!chain || chain.length !== 1 || chain[0].url !== url) return {ok: false};
    await inject(tab, doc);
    const data = await run(tab, doc, (url, ip) => {
      const content = globalThis.__akdbxContent;
      return content.namecheapLayout === 5 ? content.namecheapControls(url, ip) : {reason: "page-reload"};
    }, [url, ip]);
    if (!data || channel !== session) return {ok: false};
    return {sealed: await sealCapture(data, facts, "namecheap-controls", session.captureKey)};
  }
  if (message.op === "frames") return frames(message);
  if (message.op === "pin") return pin(message);
  if (message.op === "explain") return explainPin(message);
  if (message.op === "check-totp") {
    // Public field-format preflight only; fill still verifies sealed facts and owners.
    try {
      const chain = await chainFor(message.tab_id, message.document_id);
      if (!chain || !sameChain(chain, message.chain)) return {ok: false};
      const ok = await run(message.tab_id, message.document_id,
        (id, digits) => globalThis.__akdbxContent.checkTotp(id, digits), [message.pin_id, message.digits]);
      return {ok: ok === true};
    } catch { return {ok: false}; }
  }
  if (message.op === "fill") return fill(message);
  if (message.op === "read") return read(message);
  if (message.op === "release") return release(message);
  return {ok: false, reason: "op"};  // An operation this build does not know.
}

async function frames(message) {
  const tabs = (await akdbxBrowser.tabs.query({})).filter(tab => tab.url === message.top_url &&
    (message.tab_id === null || message.tab_id === undefined || tab.id === message.tab_id));
  if (tabs.length > MAX_TABS) return {ok: false};
  const result = [];
  for (const tab of tabs) {
    const all = (await akdbxBrowser.webNavigation.getAllFrames({tabId: tab.id})) || [];
    const listed = [];
    for (const frame of all.filter(f => f.documentId && (!f.documentLifecycle || f.documentLifecycle === "active"))
      .slice(0, MAX_FRAMES + 1)) {
      let visible = null;
      if (frame.url.startsWith("https://")) {
        try {
          await inject(tab.id, frame.documentId);
          visible = await run(tab.id, frame.documentId, () => globalThis.__akdbxContent.count());
        } catch {
          visible = null;
        }
      }
      // Only origins matter below the top document; this also bounds the reply.
      const url = frame.frameId === 0 ? frame.url
        : frame.url.startsWith("https://") ? new URL(frame.url).origin + "/" : frame.url.split(":")[0] + ":";
      listed.push({document_id: frame.documentId, parent_document_id: frame.frameId === 0 ? null : (frame.parentDocumentId || null),
        url, visible_fields: visible || null});
    }
    result.push({tab_id: tab.id, frames: listed});
  }
  return {ok: true, tabs: result};
}

// True: the merchant's <iframe> holds the field's point. False: it does not (frame-owner). Null: the card
// frame gives no field point (its field changed, not its owner).
async function frameGuardCheck(tabId, chain, pinId, guardId) {
  const point = await run(tabId, chain[chain.length - 1].document_id, id => globalThis.__akdbxContent.geometry(id), [pinId]);
  if (!point) return null;
  return (await run(tabId, chain[chain.length - 2].document_id,
    (id, p) => globalThis.__akdbxContent.guardCheck(id, p), [guardId, point])) === true;
}

// A bounded wait for a renderer call: a page that stops answering cannot hold the worker.
function bounded(promise, ms) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("timeout")), ms); })])
    .finally(() => clearTimeout(timer));
}

// ----- child-frame owners --------------------------------------------------
const ownerGuards = new Map();
const OWNER_SETTLE_MS = 50, OWNER_WAIT_MS = 1500;
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

// For each hop, find the parent's <iframe> element that holds the child document
// and retain the CDP route's owner guard on it (see content.js ownerListen).
// `once` (--explain): each owner's checks run once and no guard is kept, so no pin's guard is
// pushed out (crossfire A12); an empty list then means every owner held.
async function holdOwners(tabId, chain, once = false) {
  const held = [];
  try {
    for (let i = 1; i < chain.length; ++i) {
      const parent = chain[i - 1].document_id, child = chain[i].document_id;
      const parentOrigin = new URL(chain[i - 1].url).origin, childOrigin = new URL(chain[i].url).origin;
      if (parentOrigin === "null" || childOrigin === "null") throw new Error();
      await inject(tabId, child);
      await inject(tabId, parent);
      const listen = await run(tabId, child, origin => globalThis.__akdbxContent.ownerListen(origin), [parentOrigin]);
      if (typeof listen !== "string") throw new Error();
      try {
        const {probe, nonce} = await probeOwner(tabId, parent, child, listen, childOrigin);
        if (once) {
          const shown = await run(tabId, parent, (id, heard) => globalThis.__akdbxContent.ownerOnce(id, heard),
            [probe, nonce]);
          if (shown !== true) throw new Error();
          continue;
        }
        const guard = await run(tabId, parent, (id, heard) => globalThis.__akdbxContent.ownerGuard(id, heard),
          [probe, nonce]);
        if (typeof guard !== "string") throw new Error();
        held.push({documentId: parent, guard});
      } finally {
        await run(tabId, child, id => globalThis.__akdbxContent.ownerDone(id), [listen]).catch(() => {});
      }
    }
  } catch {
    await releaseOwners(tabId, held);
    return null;
  }
  return held;
}

// The parent posts a fresh nonce into each child window; the child, already
// listening (`listen`), must hear exactly one. Throws when it does not.
async function probeOwner(tabId, parent, child, listen, childOrigin) {
  const probe = await run(tabId, parent, origin => globalThis.__akdbxContent.ownerProbe(origin), [childOrigin]);
  if (typeof probe !== "string") throw new Error();
  let heard = [];
  const until = Date.now() + OWNER_WAIT_MS;
  while (Date.now() < until) {
    heard = await run(tabId, child, id => globalThis.__akdbxContent.ownerHeard(id), [listen]);
    if (!Array.isArray(heard) || heard.length) break;
    await pause(10);
  }
  // A page that repeats a nonce it saw adds a second one: wait a moment for it.
  await pause(OWNER_SETTLE_MS);
  heard = await run(tabId, child, id => globalThis.__akdbxContent.ownerHeard(id), [listen]);
  if (!Array.isArray(heard) || heard.length !== 1) throw new Error();
  return {probe, nonce: heard[0]};
}

// The card guard of a card frame whose iframe src no longer names its document
// (the hosted page navigated inside its iframe): the owner probe finds the iframe
// that holds the card frame's window. {id, origin}: the guard and the iframe src's
// origin, which the broker checks against the frame's site. Null when no single iframe does.
async function ownedGuard(tabId, chain, frameURL, topURL) {
  const parent = chain[chain.length - 2], child = chain[chain.length - 1];
  const parentOrigin = new URL(parent.url).origin, childOrigin = new URL(child.url).origin;
  if (parentOrigin === "null" || childOrigin === "null") return null;
  await inject(tabId, child.document_id);
  const listen = await run(tabId, child.document_id, origin => globalThis.__akdbxContent.ownerListen(origin),
    [parentOrigin]);
  if (typeof listen !== "string") return null;
  try {
    const {probe, nonce} = await probeOwner(tabId, parent.document_id, child.document_id, listen, childOrigin);
    const id = await run(tabId, parent.document_id,
      (probeId, heard, url, top) => globalThis.__akdbxContent.guardOwned(probeId, heard, url, top),
      [probe, nonce, frameURL, topURL]);
    return id && typeof id.id === "string" && typeof id.origin === "string" ? {id: id.id, origin: id.origin} : null;
  } catch {
    return null;
  } finally {
    await run(tabId, child.document_id, id => globalThis.__akdbxContent.ownerDone(id), [listen]).catch(() => {});
  }
}

async function ownersHold(tabId, held) {
  for (const item of held || []) {
    if ((await run(tabId, item.documentId, id => globalThis.__akdbxContent.ownerCheck(id), [item.guard])) !== true) {
      return false;
    }
  }
  return true;
}

async function releaseOwners(tabId, held) {
  for (const item of held || []) {
    await run(tabId, item.documentId, id => globalThis.__akdbxContent.ownerRelease(id), [item.guard]).catch(() => {});
  }
}

// --explain on the extension route (fill extension 0.28.0): the password pin's checks in the
// document the broker names, and the top document's focus, as pin() reads them. It injects
// the content script but retains no element, holds no frame owner and arms no pin; only
// reason codes come back.
async function explainPin(message) {
  if (message.kind !== "password") return {ok: false};
  const tab = await akdbxBrowser.tabs.get(message.tab_id);
  if (!tab || tab.url !== message.top_url) return {ok: false};
  // The browser's own frame chain: the broker applies the pin's frame policy to it (extension_route).
  const chain = await chainFor(message.tab_id, message.document_id);
  if (!chain || chain[0].url !== message.top_url) return {ok: false};
  // A frozen tab runs no script until it is shown: its focus is the one check that can run.
  if (tab.frozen === true) return {ok: true, reasons: ["page-focus"], chain};
  const found = [];
  try {
    const [result] = await akdbxBrowser.scripting.executeScript({target: {tabId: message.tab_id, frameIds: [0]},
      func: url => location.href === url ? document.hasFocus() && document.visibilityState === "visible" : null,
      args: [message.top_url]});
    if (result && result.result === false) found.push("page-focus");
  } catch {
    // The field checks below still run.
  }
  const frameURL = chain[chain.length - 1].url;
  if (!frameURL.startsWith("https://")) return {ok: false};
  const spec = {...message.spec};
  if (spec.frame_origin === null || spec.frame_origin === undefined) {
    // As on the CDP route, a child frame needs its explicit origin.
    if (chain.length !== 1) return {ok: true, reasons: [...found, "frame-changed"], chain};
    spec.frame_origin = new URL(frameURL).origin;
  }
  // The pin's owner checks of a child frame, run once: nothing stays armed, and no pin's guard is replaced.
  if (chain.length > 1 && !Array.isArray(await holdOwners(message.tab_id, chain, true))) found.push("frame-owner");
  let list = null;
  try {
    await inject(message.tab_id, message.document_id);
    list = await run(message.tab_id, message.document_id,
      (value, url) => globalThis.__akdbxContent.explain(value, url), [spec, frameURL]);
  } catch {
    list = null;
  }
  if (!Array.isArray(list)) return {ok: false};
  return {ok: true, reasons: [...new Set([...found, ...list.filter(code => typeof code === "string")])], chain};
}

async function pin(message) {
  // A passkey arm names every refusal, also an exception (never its text: fixed words only).
  if (message.kind === "passkey") return armPasskey(message).catch(error => ({ok: false, reason: safeReason(error)}));
  // What this browser pinned, before any local completion of the spec.
  const pinned = canonical({kind: message.kind, spec: message.spec});
  // Card, identity and code pins name a refusal (fill extension 0.29.0) by the CDP route's codes
  // (reasons.py): page and frame state the agent can see, never page content. Other kinds stay generic.
  const named = ["card", "identity", "code"].includes(message.kind);
  const refuse = reason => (named && reason ? {ok: false, reason} : {ok: false});
  const tab = await akdbxBrowser.tabs.get(message.tab_id);
  if (!tab || tab.url !== message.top_url) return refuse(tab ? "page-changed" : null);
  // Password and read pins name one refusal (fill extension 0.26.0): the tab's top document
  // has no focus (the window is not in front, or the address bar has the focus) or is hidden.
  // It runs before any frame or selector query and reads only the top document's focus and
  // visibility, which is true while the focus is anywhere in the page, also in a child frame;
  // never the target, the selection or the content, so it says nothing about the page. A check
  // that cannot run leaves the refusal to the later checks; every other refusal stays generic.
  if (message.kind === "password" || message.kind === "read") {
    // A frozen tab (Chrome 132+) is a background tab that runs no script until it is shown.
    if (tab.frozen === true) return {ok: false, reason: "no-focus"};
    let shown = null;
    try {
      // A page that replaced the pinned one answers null: no named reason for another page.
      const [result] = await akdbxBrowser.scripting.executeScript({target: {tabId: message.tab_id, frameIds: [0]},
        func: url => location.href === url ? document.hasFocus() && document.visibilityState === "visible" : null,
        args: [message.top_url]});
      shown = result ? result.result : null;
    } catch {
      shown = null;
    }
    if (shown === false) return {ok: false, reason: "no-focus"};
  }
  const chain = await chainFor(message.tab_id, message.document_id);
  if (!chain) return refuse(chain === false ? null : "frame-changed");
  if (chain[0].url !== message.top_url) return refuse("page-changed");
  const frameURL = chain[chain.length - 1].url;
  const wire = await checkoutChain(chain, message.kind, message.spec);
  if (!wire || (message.frame_url != null && message.frame_url !== wire[wire.length - 1].url)) {
    return refuse("frame-changed");
  }
  if (!frameURL.startsWith("https://")) return refuse(insecure(frameURL) ? "page-insecure" : null);
  const spec = {...message.spec};
  if (message.kind === "password" || message.kind === "read") {
    const origin = new URL(frameURL).origin;
    if (spec.frame_origin === null || spec.frame_origin === undefined) spec.frame_origin = origin;
    else if (spec.frame_origin !== origin) return {ok: false};
  }
  // A card frame of another origin than the top page (the merchant's site or a
  // payment processor; the broker decides which may take cards): its parent holds
  // the merchant's iframe owner. From the browser's own chain, never the page.
  const checkout = message.kind === "card" || (message.kind === "identity" && spec.address_processor === true);
  const crossOrigin = checkout && chain.length > 1 &&
    new URL(frameURL).origin !== new URL(chain[0].url).origin;
  // The extension reads secrets only in the top document.
  if (message.kind === "read" && chain.length !== 1) return {ok: false};
  const qr = message.kind === "read" && spec.read_kind === "qr";
  if (message.kind === "read" && spec.read_kind !== undefined && !qr && spec.read_kind !== "namecheap") return {ok: false};
  // Password pins in a child frame need the frame owners, as on the CDP route.
  let owners = [];
  if (message.kind === "password" && chain.length > 1) {
    owners = await holdOwners(message.tab_id, chain);
    let held = false;
    try {
      held = Boolean(owners) && await ownersHold(message.tab_id, owners);
    } catch {
      held = false;
    }
    if (!held) {
      await releaseOwners(message.tab_id, owners);
      return {ok: false};
    }
  }
  let pinId = null;
  try {
    await inject(message.tab_id, message.document_id);
    if (qr) await injectDecoder(message.tab_id, message.document_id);
    pinId = await run(message.tab_id, message.document_id,
      (kind, value, url, top, cross) => {
        // An open document can still hold an older isolated script.
        const content = globalThis.__akdbxContent;
        if (kind === "read" && value.read_kind === "namecheap" && content.namecheapLayout !== 5) return null;
        if (kind === "identity" && value.field.startsWith("bday") && content.birthDates !== true) return null;
        return content.pin(kind, value, url, top, cross);
      },
      [message.kind, spec, frameURL, message.top_url, crossOrigin]);
  } catch {
    pinId = null;
  }
  if (typeof pinId !== "string") {
    await releaseOwners(message.tab_id, owners);
    if (!named) return {ok: false};
    // The first failed check of the pin script, as the CDP route's diagnosis names it.
    let found = null;
    try {
      found = await run(message.tab_id, message.document_id,
        (kind, value, url, top, cross) => globalThis.__akdbxContent.diagnose(kind, value, url, top, cross),
        [message.kind, spec, frameURL, message.top_url, crossOrigin]);
    } catch {
      found = null;
    }
    return refuse(Array.isArray(found) ? found.find(code => typeof code === "string") : null);
  }
  let ownerOrigin = null;
  if (crossOrigin) {
    let guardId = null, held = null;
    try {
      const parent = chain[chain.length - 2].document_id;
      await inject(message.tab_id, parent);
      guardId = await run(message.tab_id, parent, (url, top) => globalThis.__akdbxContent.guard(url, top),
        [frameURL, message.top_url]);
      // No iframe whose src is the frame's URL: the hosted page may have navigated inside its iframe.
      if (typeof guardId !== "string") {
        const owned = await ownedGuard(message.tab_id, chain, frameURL, message.top_url);
        guardId = owned ? owned.id : null;
        // The frame's own origin keeps the reply of fill extension 0.30.1; only another one needs the broker's check.
        ownerOrigin = owned && owned.origin !== new URL(frameURL).origin ? owned.origin : null;
      }
      held = typeof guardId === "string" ? await frameGuardCheck(message.tab_id, chain, pinId, guardId) : false;
    } catch {
      held = null;
    }
    if (held !== true) {
      await release({tab_id: message.tab_id, document_id: message.document_id, pin_id: pinId, chain});
      // The card frame passed its own checks; frame-owner only when its owner on the merchant page did not.
      return refuse(held === false ? "frame-owner" : null);
    }
    frameGuards.set(pinId, guardId);
  }
  while (pinSpecs.size >= 32) pinSpecs.delete(pinSpecs.keys().next().value);
  pinSpecs.set(pinId, pinned);
  if (owners.length) ownerGuards.set(pinId, {tabId: message.tab_id, held: owners});
  // An owner bound through the probe: the broker checks its iframe src's origin.
  return ownerOrigin === null ? {ok: true, pin_id: pinId, chain: wire}
    : {ok: true, pin_id: pinId, chain: wire, owner_origin: ownerOrigin};
}

// The facts the broker sealed must equal what this browser reports now.
async function currentFacts(message, facts) {
  const tab = await akdbxBrowser.tabs.get(facts.tab_id);
  const chain = await chainFor(facts.tab_id, facts.document_id);
  const pinned = pinSpecs.get(facts.pin_id);
  pinSpecs.delete(facts.pin_id);
  if (facts.pin_id !== message.pin_id || pinned !== canonical({kind: facts.kind, spec: facts.spec}) ||
      !Number.isFinite(facts.max_age_ms) || !Array.isArray(facts.chain) || !facts.chain.length || !tab ||
      tab.url !== facts.chain[0].url || !chain ||
      !sameChain(await checkoutChain(chain, facts.kind, facts.spec), facts.chain)) return null;
  const owners = ownerGuards.get(facts.pin_id);
  if (facts.chain.length > 1 && (facts.kind === "password" || facts.kind === "read") &&
      (!owners || owners.tabId !== facts.tab_id || !(await ownersHold(facts.tab_id, owners.held)))) return null;
  return chain;
}

async function read(message) {
  // Only to a broker key that the trusted broker identity signed, with that channel's own keys throughout.
  const session = await channelTrusted();
  if (!session) {
    await release(message);
    return {state: "refused"};
  }
  let facts;
  try {
    ({facts} = await unseal(message.sealed, "read:" + message.pin_id, session.sealKey));
  } catch {
    await release(message);
    return {state: "refused"};
  }
  try {
    const chain = facts.kind === "read" ? await currentFacts(message, facts) : null;
    if (!chain) return {state: "refused"};
    let value = null;
    try {
      // The extension reads only in the top document; the pin's own deadline bounds the read.
      if (chain.length === 1) {
        value = await run(facts.tab_id, facts.document_id,
          (id, maxAge) => globalThis.__akdbxContent.read(id, maxAge), [facts.pin_id, facts.max_age_ms]);
      }
    } catch {
      value = null;
    }
    // The port, and so the channel, must not have changed while the page was read.
    if (typeof value !== "string" || channel.brokerKey !== session.brokerKey || channel.captureKey !== session.captureKey) {
      return {state: "refused"};
    }
    const bound = {tab_id: facts.tab_id, document_id: facts.document_id, chain: facts.chain, pin_id: facts.pin_id};
    return {state: "read", sealed: await sealCapture(value, bound, "capture:" + facts.pin_id, session.captureKey)};
  } finally {
    await release({...message, tab_id: facts.tab_id, document_id: facts.document_id});
  }
}

async function fill(message) {
  let values = {};
  try {
    let facts;
    try {
      ({values, facts} = await unseal(message.sealed, "fill:" + message.pin_id));
    } catch {
      await release(message);
      return {state: "refused"};
    }
    // Only the facts the broker authorized and sealed count, never the
    // relayed message: they must equal what this browser reports now.
    const chain = facts.kind !== "read" ? await currentFacts(message, facts) : null;
    if (!chain || (facts.kind === "identity" && facts.spec.field.startsWith("bday") && await staleBuild())) {
      await release({...message, tab_id: facts.tab_id, document_id: facts.document_id});
      return {state: "refused"};
    }
    const guardId = frameGuards.get(facts.pin_id);
    let result = "refused";
    // Cross-origin checkout requires the retained owner, even if a guard was lost.
    const cross = (facts.kind === "card" || facts.spec?.address_processor === true) &&
      new URL(chain[chain.length - 1].url).origin !== new URL(chain[0].url).origin;
    const held = !cross || (guardId &&
      await frameGuardCheck(facts.tab_id, chain, facts.pin_id, guardId).catch(() => false));
    if (held) {
      try {
        // Before this call nothing reached the field; an error after it is uncertain.
        result = await run(facts.tab_id, facts.document_id,
          (id, kind, value, maxAge) => globalThis.__akdbxContent.fill(id, kind, value, maxAge),
          [facts.pin_id, facts.kind, values, facts.max_age_ms]);
      } catch {
        result = "uncertain";
      }
    }
    if (result === "refused") await release({...message, tab_id: facts.tab_id, document_id: facts.document_id});
    return {state: result === "filled" || result === "refused" ? result : "uncertain"};
  } finally {
    for (const key of Object.keys(values)) values[key] = "";
    frameGuards.delete(message.pin_id);
    const owners = ownerGuards.get(message.pin_id);
    ownerGuards.delete(message.pin_id);
    if (owners) await releaseOwners(owners.tabId, owners.held);
  }
}

async function release(message) {
  passkeyArms.delete(message.pin_id);
  try {
    await run(message.tab_id, message.document_id, id => globalThis.__akdbxContent.release(id), [message.pin_id]);
  } catch {
    // The document is gone; its isolated world went with it.
  }
  frameGuards.delete(message.pin_id);
  pinSpecs.delete(message.pin_id);
  const owners = ownerGuards.get(message.pin_id);
  ownerGuards.delete(message.pin_id);
  if (owners) await releaseOwners(owners.tabId, owners.held);
  return {ok: true};
}

// ----- passkey pins (agent route, 0.22.0) ----------------------------------
// pin_id -> {tabId, documentId, mode, expires}: armed top documents, in memory only.
const passkeyArms = new Map();
const MAX_ARMS = 8, MAX_PASSKEY_REQUEST = 24576;
const PASSKEY_ERRORS = new Set(["NotAllowedError", "InvalidStateError", "NotSupportedError", "SecurityError", "TypeError"]);

function randomHex(bytes) {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), b => b.toString(16).padStart(2, "0")).join("");
}

// The relay in the isolated world and the wrapper in the page's main world, once per document.
// A fixed reason word for an exception: the browser's message is matched, never passed on.
function errorReason(error) {
  const text = String(error && error.message || "");
  // Chromium says "Frame with ID N is showing error page": test for the error page first.
  if (/error page/i.test(text)) return "error-page";
  if (/Cannot access|cannot be scripted|ExtensionsSettings|runtime_blocked_hosts|permission/i.test(text)) return "no-access";
  if (/No tab with id|No frame with id|No document with id|Frame with ID|was removed|not found/i.test(text)) return "frame-gone";
  const name = String(error && error.name || "").toLowerCase();
  return "exception-" + (["typeerror", "referenceerror", "rangeerror", "syntaxerror", "domexception"].includes(name)
    ? name : "error");
}

// errorReason, which can never throw itself.
function safeReason(error) {
  try {
    return errorReason(error);
  } catch {
    return "exception-error";
  }
}

// Returns null when installed, else a fixed reason code for the broker's refusal (never page content).
async function ensureWebauthn(tabId, documentId) {
  const target = {tabId, documentIds: [documentId]};
  const fresh = randomText(18);
  let nonce = null;
  try {
    const [relay] = await akdbxBrowser.scripting.executeScript({target, func: globalThis.akdbxWebauthnRelay,
      args: [fresh]});
    nonce = relay ? relay.result : null;
  } catch (error) {
    const reason = errorReason(error);
    return reason.startsWith("exception-") ? "relay-inject" : "relay-" + reason;
  }
  if (typeof nonce !== "string") return "relay-result";
  if (nonce !== fresh) return null;  // Installed by an earlier pin in this document.
  let installed = null;
  try {
    const [page] = await akdbxBrowser.scripting.executeScript({target, world: "MAIN", func: globalThis.akdbxWebauthnPage,
      args: [fresh]});
    installed = page ? page.result : null;
  } catch (error) {
    const reason = errorReason(error);
    installed = reason.startsWith("exception-") ? "page-inject" : "page-" + reason;
  }
  if (installed === "installed") return null;
  try {
    await run(tabId, documentId, () => globalThis.__akdbxWebauthnReset && globalThis.__akdbxWebauthnReset());
  } catch {
    // The document is gone.
  }
  return typeof installed === "string" && /^[a-z-]{1,24}$/.test(installed) ? "page-" + installed.replace(/^page-/, "")
    : "page-result";
}

// The steps of an arm: an exception names the step it happened in (tab-..., document-..., arm-...).
async function armPasskey(message) {
  let step = "arm";
  try {
    return await armSteps(message, name => { step = name; });
  } catch (error) {
    return {ok: false, reason: step + "-" + safeReason(error)};
  }
}

async function armSteps(message, at) {
  const spec = message.spec || {};
  // Each refusal names a fixed reason, so `pin-passkey` can say which check failed.
  if ((spec.mode !== "create" && spec.mode !== "get") || !Number.isFinite(spec.ttl_ms) || spec.ttl_ms <= 0 ||
      spec.ttl_ms > 120000 || Object.keys(spec).length !== 2) return {ok: false, reason: "spec"};
  at("tab");
  const tab = await akdbxBrowser.tabs.get(message.tab_id);  // A closed tab rejects: the step names it.
  if (!tab || tab.url !== message.top_url || !message.top_url.startsWith("https://")) return {ok: false, reason: "tab-url"};
  // The top document only: WebAuthn in a child frame needs the parent's permission, which this does not check.
  at("document");
  const chain = await chainFor(message.tab_id, message.document_id);
  if (!chain || chain.length !== 1 || chain[0].url !== message.top_url) return {ok: false, reason: "document"};
  at("arm");
  const now = Date.now();
  // A new pin replaces an older one in the same document.
  for (const [id, arm] of passkeyArms) {
    if (arm.expires <= now || arm.documentId === message.document_id) passkeyArms.delete(id);
  }
  if (passkeyArms.size >= MAX_ARMS) return {ok: false, reason: "busy"};
  // The request goes sealed under the capture key, to a broker identity this browser trusts: without that
  // trust (first use, or the update from a per-deployment build) the page's call could never reach the broker.
  at("trust");
  if (!(await channelTrusted())) return {ok: false, reason: "untrusted"};
  at("arm");
  let refused = null;
  try {
    refused = await ensureWebauthn(message.tab_id, message.document_id);
  } catch {
    refused = "install";
  }
  if (refused) return {ok: false, reason: refused};
  const pinId = randomHex(16);
  passkeyArms.set(pinId, {tabId: message.tab_id, documentId: message.document_id, mode: spec.mode,
    expires: Date.now() + spec.ttl_ms});
  return {ok: true, pin_id: pinId, chain};
}

// A WebAuthn call from the relay in a tab's top document. {armed: false} lets the browser answer it.
async function passkeyRequest(message, sender) {
  if (sender.id !== akdbxBrowser.runtime.id || !sender.tab || sender.frameId !== 0 ||
      typeof message.request !== "string" || message.request.length > MAX_PASSKEY_REQUEST) return {armed: false};
  let kind = null;
  try {
    kind = JSON.parse(message.request).kind;
  } catch {
    return {armed: false};
  }
  const tabId = sender.tab.id;
  // The tab's call is recorded before the first wait: an abort, a closed tab or a navigation from now on ends
  // it (0.23.0). A newer call in the tab replaces the older one; an abort names the call it ends.
  const call = {id: Number.isSafeInteger(message.call) ? message.call : null, aborted: false};
  const calls = passkeyCalls.get(tabId) || new Set();
  calls.add(call);
  passkeyCalls.set(tabId, calls);
  try {
    return await passkeyRoute(message, kind, tabId, sender, call);
  } finally {
    calls.delete(call);
    if (!calls.size && passkeyCalls.get(tabId) === calls) passkeyCalls.delete(tabId);
  }
}

async function passkeyRoute(message, kind, tabId, sender, call) {
  const top = await akdbxBrowser.webNavigation.getFrame({tabId, frameId: 0});
  const documentId = top && top.documentId;
  if (!documentId || (sender.documentId !== undefined && sender.documentId !== documentId)) return {armed: false};
  let pinId = null;
  const now = Date.now();
  for (const [id, arm] of passkeyArms) {
    if (arm.expires <= now) passkeyArms.delete(id);
    else if (arm.tabId === tabId && arm.documentId === documentId && arm.mode === kind) pinId = id;
  }
  // No agent pin: the person's passkey window may answer (0.23.0), else the browser does.
  if (!pinId) return passkeyWindow(message.request, kind, tabId, documentId, top.url, call);
  passkeyArms.delete(pinId);  // Single use: only this call reaches the broker.
  const refused = {ok: false, error: "NotAllowedError"};
  // A consumed pin that fails before the broker answers: tell the broker, so passkey-result says why.
  const note = reason => brokerRequest("passkey-note", {pin_id: pinId, reason}, 5000).catch(() => null);
  const session = await channelTrusted();
  if (!session) {
    note("untrusted");
    return refused;
  }
  let reply;
  try {
    const facts = {tab_id: tabId, document_id: documentId, pin_id: pinId, kind, url: top.url};
    const sealed = await sealCapture(message.request, facts, "passkey-request:" + pinId, session.captureKey);
    reply = await brokerRequest("passkey", {pin_id: pinId, sealed}, 45000);
  } catch {
    note("seal");
    return refused;
  }
  if (!reply) note("no-reply");
  if (!reply || reply.ok !== true) return {ok: false, error: PASSKEY_ERRORS.has(reply && reply.error) ? reply.error : "NotAllowedError"};
  try {
    const {values, facts} = await unseal(reply.sealed, "passkey:" + pinId, session.sealKey);
    const after = await akdbxBrowser.webNavigation.getFrame({tabId, frameId: 0});
    if (canonical(facts) !== canonical({tab_id: tabId, document_id: documentId, pin_id: pinId, kind}) ||
        !after || after.documentId !== documentId || channel.brokerKey !== session.brokerKey) return refused;
    return {ok: true, credential: values};
  } catch {
    return refused;
  }
}

// ----- passkey window (person's click, 0.23.0) ------------------------------
// A WebAuthn call with no armed agent pin goes to the broker sealed with the
// trusted channel's capture key, together with the browser's facts for the
// document (never the page's). With a passkey for the site in the vault (or a
// registration the vault can save), the broker returns a request; this opens
// passkey.html, where the person picks an account or entry, "Use another device
// or security key" (the browser's own WebAuthn) or Cancel. Anything unusual
// leaves the call to the browser.
const PASSKEY_WINDOW = "passkey.html";
const passkeyWindows = new Map();  // request_id -> {summary, tabId, windowId}
const passkeyCalls = new Map();    // tabId -> Set of {id, aborted}: the tab's calls from their start, until they end
const BROWSER = {armed: false};

function passkeyWindowUrl(id) {
  return akdbxBrowser.runtime.getURL(PASSKEY_WINDOW) + "?request=" + encodeURIComponent(id);
}

function fromPasskeyWindow(sender, id) {
  // The window's page runs in a tab of its own popup window; only this extension can open its URL.
  return sender.id === akdbxBrowser.runtime.id && typeof id === "string" && passkeyWindows.has(id) &&
    sender.url === passkeyWindowUrl(id) && (!sender.tab || !sender.frameId);
}

async function passkeyDecision(id, value) {
  const session = await channelTrusted();
  if (!session) return {ok: false, error: "akdbx is not connected."};
  const sealed = await sealCapture(value, {request_id: id}, "passkey-decide:" + id, session.captureKey);
  const result = await brokerRequest("passkey-decide", {request_id: id, sealed}, 10000);
  return result && typeof result === "object" ? result : {ok: false, error: "akdbx did not answer."};
}

async function passkeyWindow(request, kind, tabId, documentId, url, call) {
  if (!url || !url.startsWith("https://") || !state.connected || !state.paired || state.locked) return BROWSER;
  const session = await channelTrusted();
  if (!session || call.aborted) return BROWSER;
  let offered;
  try {
    const sealed = await sealCapture(request, {tab_id: tabId, document_id: documentId, kind, url}, "passkey-offer",
      session.captureKey);
    offered = await brokerRequest("passkey-offer", {sealed}, 15000);
  } catch {
    return BROWSER;
  }
  // Anything akdbx cannot answer goes to the browser, which applies its own rules.
  if (!offered || typeof offered !== "object" || offered.ok !== true || offered.fallback === true ||
      typeof offered.request_id !== "string") return BROWSER;
  const id = offered.request_id;
  let summary;
  try {
    const opened = await unseal(offered.sealed, "passkey-offer:" + id, session.sealKey);
    summary = opened.values;
    if (canonical(opened.facts) !== canonical({request_id: id, tab_id: tabId}) || summary.request_id !== id ||
        summary.kind !== kind || summary.origin !== new URL(url).origin) throw new Error();
  } catch {
    // No wait follows: the cancel ends the broker's request at once, and the browser answers.
    await passkeyDecision(id, {choice: "cancel"}).catch(() => {});
    return BROWSER;
  }
  const record = {summary, tabId, windowId: null, call, session};
  passkeyWindows.set(id, record);
  try {
    if (call.aborted) {
      // The page gave up while the broker prepared the request: no window.
      await passkeyDecision(id, {choice: "cancel"}).catch(() => {});
      return {ok: false, error: "NotAllowedError"};
    }
    try {
      const created = await akdbxBrowser.windows.create({url: passkeyWindowUrl(id), type: "popup", width: 400,
        height: 480, focused: true});
      record.windowId = created.id;
    } catch {
      // No window: the browser answers. The cancel ends the broker's request at once.
      await passkeyDecision(id, {choice: "cancel"}).catch(() => {});
      return BROWSER;
    }
    const waited = await brokerRequest("passkey-window-wait", {request_id: id}, (Number(summary.expires_in) + 15) * 1000);
    if (!waited || typeof waited !== "object") return {ok: false, error: "NotAllowedError"};
    if (waited.ok === true && waited.fallback === true) return BROWSER;
    if (waited.ok !== true) return {ok: false, error: PASSKEY_ERRORS.has(waited.error) ? waited.error : "NotAllowedError"};
    const {values, facts} = await unseal(waited.sealed, "passkey-window:" + id, session.sealKey);
    const after = await akdbxBrowser.webNavigation.getFrame({tabId, frameId: 0});
    if (canonical(facts) !== canonical({request_id: id, tab_id: tabId, document_id: documentId, kind}) ||
        !after || after.documentId !== documentId || channel.brokerKey !== session.brokerKey) {
      return {ok: false, error: "NotAllowedError"};
    }
    return {ok: true, credential: values};
  } catch {
    return {ok: false, error: "NotAllowedError"};
  } finally {
    passkeyWindows.delete(id);
    if (record.windowId !== null) akdbxBrowser.windows.remove(record.windowId).catch(() => {});
  }
}

// End a tab's passkey request: the page aborted its call (or its wrapper gave up), the tab closed or
// its top document changed. An open window then refuses the click; one not yet open does not open.
// `callId`: the page's call that ended; an abort of an older call leaves a newer one alone.
function cancelPasskeyTab(tabId, callId = null) {
  for (const call of passkeyCalls.get(tabId) || []) {
    if (callId !== null && call.id !== null && call.id !== callId) continue;
    call.aborted = true;
    for (const [id, record] of passkeyWindows) {
      if (record.tabId === tabId && record.call === call) passkeyDecision(id, {choice: "cancel"}).catch(() => {});
    }
  }
}

function passkeyWindowAbort(message, sender) {
  if (sender.id !== akdbxBrowser.runtime.id || !sender.tab || sender.frameId !== 0) return {ok: false};
  cancelPasskeyTab(sender.tab.id, Number.isSafeInteger(message.call) ? message.call : null);
  return {ok: true};
}

if (akdbxBrowser.tabs && akdbxBrowser.tabs.onRemoved) akdbxBrowser.tabs.onRemoved.addListener(tabId => cancelPasskeyTab(tabId));
if (akdbxBrowser.webNavigation && akdbxBrowser.webNavigation.onCommitted) {
  akdbxBrowser.webNavigation.onCommitted.addListener(details => {
    if (details.frameId === 0) cancelPasskeyTab(details.tabId);
  });
}

// The open window asks for its list: only now does the broker read the vault, so the page's focus change
// never waits on what the vault holds.
async function passkeyWindowDetails(message) {
  const id = message.request_id;
  const record = passkeyWindows.get(id);
  if (!record) return {ok: false, error: "This request ended."};
  const result = await brokerRequest("passkey-window-details", {request_id: id}, 15000);
  try {
    const {values, facts} = await unseal(result.sealed, "passkey-details:" + id, record.session.sealKey);
    if (canonical(facts) !== canonical({request_id: id}) || values.request_id !== id ||
        values.kind !== record.summary.kind || values.origin !== record.summary.origin) throw new Error();
    return {ok: true, request: values};
  } catch {
    return {ok: false, error: "akdbx did not answer. Close this window and try again."};
  }
}

function passkeyWindowDecide(message) {
  const choice = message.choice;
  if (!["use", "cancel", "fallback"].includes(choice)) return {ok: false, error: "invalid choice"};
  if (choice === "use" && !Number.isInteger(message.index)) return {ok: false, error: "invalid choice"};
  return passkeyDecision(message.request_id, choice === "use" ? {choice, index: message.index} : {choice});
}

// Closing the passkey window cancels its request.
if (akdbxBrowser.windows && akdbxBrowser.windows.onRemoved) {
  akdbxBrowser.windows.onRemoved.addListener(windowId => {
    for (const [id, record] of passkeyWindows) {
      if (record.windowId === windowId) {
        record.windowId = null;
        passkeyDecision(id, {choice: "cancel"}).catch(() => {});
      }
    }
  });
}

akdbxBrowser.runtime.onMessage.addListener((message, sender, respond) => {
  if (!message || typeof message !== "object") return false;
  if (message.op === "passkey-request") {
    passkeyRequest(message, sender).then(respond, () => respond({ok: false, error: "NotAllowedError"}));
    return true;
  }
  if (message.op === "passkey-abort") {
    respond(passkeyWindowAbort(message, sender));
    return false;
  }
  if ((message.op === "passkey-details" || message.op === "passkey-decide") && fromPasskeyWindow(sender, message.request_id)) {
    Promise.resolve(message.op === "passkey-details" ? passkeyWindowDetails(message) : passkeyWindowDecide(message))
      .then(respond, () => respond({ok: false, error: "akdbx request failed."}));
    return true;
  }
  return false;
});

// ----- popup (user-click route) ------------------------------------------
function fromPopup(sender) {
  // Web pages cannot reach this listener, and content scripts carry a tab.
  return sender.id === akdbxBrowser.runtime.id && !sender.tab && sender.url === akdbxBrowser.runtime.getURL("popup.html");
}

async function popupState() {
  await freshState();
  // The popup shows the code of this browser's own key, never one from the host.
  const code = await localCode((await pairingKeys()).publicKey);
  // After the identity work queued before it, on the newest broker state.
  const {current, trust, moved} = await withTrust(async () => {
    const latest = state;
    if (!latest.connected) return {current: latest, trust: null, moved: null};
    const decision = await trustNow(latest);
    return {current: latest, trust: decision, moved: await takeMove(decision)};
  });
  if (!current.connected) return {ok: true, connected: false, code};
  // Links open only on the trusted origin; the popup checks them again.
  const pairing = !current.paired && current.pairing && akdbxTrust.privateLink(current.pairing.url, "/extension/pair", trust.origin);
  const unlock = current.locked && current.unlock_url && akdbxTrust.privateLink(current.unlock_url, "/", trust.origin);
  return {ok: true, connected: true, paired: current.paired, locked: current.locked, code, origin: trust.origin,
    pairing_url: pairing || null, unlock_url: unlock || null, trust_error: trust.error, trust_reset: trust.reset,
    trust_forget: trust.forget, propose_origin: trust.propose,
    origin_changed: moved !== null, moved_from: moved ? moved.from : null, origin_learned: trust.learned};
}

const UNANSWERED = "The akdbx broker did not answer; nothing changed. Open akdbx again.";
const CHANGED = "The broker's state changed; nothing changed. Open akdbx again.";

/* Ask the broker for its newest state over the port when one is open. null when its answer is the state now;
 * else why not (UNANSWERED, or CHANGED when the port closed or a host message arrived while the request was
 * pending: that newer message stays the state, and the late answer is dropped). */
async function freshState() {
  await connect();
  const current = port, before = state;
  const fresh = current ? await brokerRequest("state", {}, 5000) : null;
  if (!(fresh && fresh.ok)) return UNANSWERED;
  if (port !== current || state !== before) return CHANGED;
  state = brokerState(fresh);
  return null;
}

async function popupConfirm(message) {
  /* The user clicked "Trust this address" in the popup for the exact origin it showed (first use). Save it only
   * while this extension trusts no origin yet and the native host, now, names that same origin in a statement
   * that verifies. Then bind the broker key through that origin's HTTPS page at once, as for any trusted origin. */
  const origin = message && message.origin;
  if (!akdbxTrust.validOrigin(origin)) return {ok: false, error: "invalid broker address; nothing saved"};
  const stale = await freshState();
  if (stale) return {ok: false, error: stale};
  return withTrust(async () => {
    const latest = state;
    if (!latest.connected) return {ok: false, error: UNANSWERED};
    if (akdbxTrust.trustedOrigin(await storedTrust())) {
      return {ok: false, error: "This extension already trusts a broker address; nothing saved."};
    }
    const verified = latest.identity_received ? await akdbxTrust.verifyIdentity(latest.identity) : null;
    if (!verified || verified.origin !== origin) {
      return {ok: false, error: "The broker's address changed; nothing saved. Open akdbx again."};
    }
    if (state !== latest) return {ok: false, error: CHANGED};  // A newer host message arrived meanwhile.
    await akdbxBrowser.storage.local.set({[akdbxTrust.STORAGE_KEY]: akdbxTrust.originRecord(origin)});
    const decision = await trustNow(latest);
    return {ok: true, origin: decision.origin, origin_learned: decision.learned};
  });
}

// A new browser key and no open port: the next connection pairs again, as after a reset.
async function dropPairing() {
  keysPromise = null;
  await akdbxBrowser.storage.session.remove("pairing");
  const current = port;
  if (current) {
    port = null;
    sealKey = null;
    captureKey = null;
    channel = {brokerKey: null, signature: null, sealKey: null, captureKey: null};
    state = {connected: false};
    for (const resolve of waiting.values()) resolve(null);
    waiting.clear();
    try {
      current.disconnect();
    } catch {
      // Already closed.
    }
  }
}

async function popupReset() {
  // The user clicked "Reset broker trust": forget the key and its sequence number, keep the trusted origin,
  // and pair again with a new browser key. The next key is bound only through that origin's HTTPS page.
  await withTrust(async () => {
    const origin = akdbxTrust.trustedOrigin(await storedTrust());
    if (origin) await akdbxBrowser.storage.local.set({[akdbxTrust.STORAGE_KEY]: akdbxTrust.originRecord(origin)});
    else await akdbxBrowser.storage.local.remove(akdbxTrust.STORAGE_KEY);
  });
  await dropPairing();
  return {ok: true};
}

async function popupForget() {
  /* The user clicked "Forget this broker": the broker names another origin than the trusted one, and the stored
   * key did not sign that move. Delete the saved trust only while that is still the case; the next origin then
   * needs the user's confirmation again (first use), and the browser pairs again with a new key. */
  const stale = await freshState();
  if (stale) return {ok: false, error: stale};
  const error = await withTrust(async () => {
    const latest = state;
    if (!latest.connected) return UNANSWERED;
    if (!(await trustNow(latest)).forget) return "The broker names the trusted address again; nothing forgotten.";
    if (state !== latest) return CHANGED;  // A newer host message arrived meanwhile.
    await akdbxBrowser.storage.local.remove([akdbxTrust.STORAGE_KEY, MOVE_KEY]);
    return null;
  });
  if (error) return {ok: false, error};
  await dropPairing();
  return {ok: true};
}

// The card details a user may name for a field with no hint (popup purpose picker).
const CARD_PURPOSES = ["cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc", "cc-name"];

async function popupProbe(message) {
  const purpose = CARD_PURPOSES.includes(message.purpose) ? message.purpose : null;
  const tab = await akdbxBrowser.tabs.get(message.tab_id);
  if (!tab || typeof tab.url !== "string" || !tab.url.startsWith("https://")) return {ok: false, error: "open an HTTPS page first"};
  await akdbxBrowser.scripting.executeScript({target: {tabId: tab.id, allFrames: true}, files: ["content.js"]}).catch(() => {});
  const results = await akdbxBrowser.scripting.executeScript({target: {tabId: tab.id, allFrames: true},
    func: chosen => globalThis.__akdbxContent ? globalThis.__akdbxContent.probe(chosen) : null, args: [purpose]});
  const best = results.filter(r => r.result && r.documentId).sort((a, b) => b.result.t - a.result.t)[0];
  if (!best) return {ok: false, error: "click into a login, authenticator code, card or address field first"};
  if (Array.isArray(best.result.choose)) {
    // The field has no hint: the user names the card detail in the popup, then the popup probes again.
    const choose = CARD_PURPOSES.filter(field => best.result.choose.includes(field));
    return choose.length ? {ok: false, choose, error: "this field has no hint"} :
      {ok: false, error: "click into a login, authenticator code, card or address field first"};
  }
  // The card details that a field guessed as another kind may take (crossfire S5): the popup offers them too.
  const also = Array.isArray(best.result.also) ? CARD_PURPOSES.filter(field => best.result.also.includes(field)) : [];
  const offer = also.length ? {also} : {};
  const chain = await chainFor(tab.id, best.documentId);
  if (!chain || chain[0].url !== tab.url) return {ok: false, error: "page changed; try again"};
  const match = await brokerRequest("match", {tab_id: tab.id, document_id: best.documentId, top_url: tab.url, chain,
    kind: best.result.kind, ...(best.result.kind === "totp" ? {probe_id: best.result.id} : {})});
  if (!match || match.ok !== true) return {ok: false, error: (match && match.error) || "akdbx refused this field", ...offer};
  let entries;
  try {
    const sealed = await unseal(match.sealed, "match");
    const facts = sealed.facts;
    if (facts.tab_id !== tab.id || facts.document_id !== best.documentId || facts.kind !== best.result.kind ||
        (best.result.kind === "totp" && facts.probe_id !== best.result.id) ||
        !sameChain(facts.chain, chain) || !Array.isArray(sealed.values.entries)) throw new Error();
    entries = sealed.values.entries;
  } catch {
    return {ok: false, error: "akdbx answer could not be verified"};
  }
  const id = randomText(16);
  while (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
  // A one-time-code field also lists the inbox's texts (fill extension 0.15.0): each entry keeps its own kind.
  const kinds = entries.map(e => best.result.kind === "totp" && e.kind === "sms" ? "sms" : best.result.kind);
  sessions.set(id, {tabId: tab.id, documentId: best.documentId, topUrl: tab.url, chain, probe: best.result.id,
    kind: best.result.kind, kinds, lengths: entries.map(e => e.code_length),
    roles: best.result.roles, formats: best.result.formats, handles: entries.map(e => e.handle),
    created: Date.now()});
  return {ok: true, session: id, kind: best.result.kind, origin: new URL(chain[chain.length - 1].url).origin,
    entries: entries.map(({handle, ...metadata}, index) => ({index, ...metadata})), ...offer};
}

async function popupFill(message) {
  const deadline = performance.timeOrigin + performance.now() + 4000;
  const session = sessions.get(message.session);
  sessions.delete(message.session);
  if (!session || Date.now() - session.created >= SESSION_MS || !Number.isInteger(message.index) ||
      !session.handles[message.index]) return {ok: false, error: "selection expired; open akdbx again"};
  const tab = await akdbxBrowser.tabs.get(session.tabId);
  const chain = await chainFor(session.tabId, session.documentId);
  if (!tab || tab.url !== session.topUrl || !chain || !sameChain(chain, session.chain)) {
    return {ok: false, error: "page changed; nothing filled"};
  }
  if (session.kinds[message.index] === "sms") return popupText(session, message, deadline);
  const liveOtp = (digits = null) => run(session.tabId, session.documentId, (id, size) => globalThis.__akdbxContent.liveOtp(id, size),
    [session.probe, digits]).catch(() => false);
  const expired = {ok: false, error: "code field changed or expired; open akdbx again"};
  if (session.kind === "totp" && !(await liveOtp())) return expired;
  const released = await brokerRequest("release", {handle: session.handles[message.index], tab_id: session.tabId,
    document_id: session.documentId, top_url: session.topUrl, chain, roles: session.roles, formats: session.formats});
  if (!released || released.ok !== true) {
    return {ok: false, error: (released && released.error) || "akdbx refused this fill"};
  }
  let values = {};
  try {
    const sealed = await unseal(released.sealed, "release:" + session.handles[message.index]);
    const facts = sealed.facts;
    // The broker authorized exactly this tab, document, chain, kind and fields.
    if (facts.tab_id !== session.tabId || facts.document_id !== session.documentId || facts.kind !== session.kind ||
        !sameChain(facts.chain, session.chain) || !sameChain(facts.roles, session.roles) ||
        canonical(facts.formats) !== canonical(session.formats)) throw new Error();
    values = sealed.values;
    // The page may have navigated while the broker answered.
    const [liveTab, liveChain] = await Promise.all([akdbxBrowser.tabs.get(session.tabId), chainFor(session.tabId, session.documentId)]);
    if (!liveTab || liveTab.url !== session.topUrl || !liveChain || !sameChain(liveChain, session.chain)) throw new Error();
  } catch {
    return {ok: false, error: "akdbx answer could not be verified; nothing filled"};
  }
  try {
    if (session.kind === "totp") {
      if (!/^(?:[0-9]{6}|[0-9]{8})$/.test(values.totp) || !(await liveOtp(values.totp.length))) {
        return {ok: false, error: "code field changed or cannot accept this code; check the field"};
      }
      if (performance.timeOrigin + performance.now() >= deadline) return expired;
      await akdbxBrowser.runtime.sendMessage({op: "return-focus", session: message.session}).catch(() => {});
    }
    const result = session.kind === "totp"
      ? await run(session.tabId, session.documentId, (id, v, end) => globalThis.__akdbxContent.popupTotp(id, v, end),
          [session.probe, values, deadline])
      : await run(session.tabId, session.documentId, (id, v) => globalThis.__akdbxContent.probeFill(id, v),
          [session.probe, values]);
    return result === "filled" ? {ok: true} : {ok: false, error: result === "uncertain"
      ? "fill incomplete; check the page" : "field changed or hidden; nothing filled"};
  } catch {
    return {ok: false, error: "fill not confirmed; check the page"};
  } finally {
    for (const key of Object.keys(values)) values[key] = "";
  }
}

// A texted code chosen in the popup (fill extension 0.15.0). The popup closes first,
// so the page gets the focus back; then the agent code pin's checks pin the field
// (content.js popupCodePin). Only then does the broker spend the text, once. When
// nothing reached the field, the token sealed in that release puts the text back in the inbox.
const TEXT_FILL_MS = 10000;

async function popupText(session, message, deadline) {
  const {tabId, documentId, chain} = session;
  const handle = session.handles[message.index];
  // While the popup is still open to show it: the field can take a code of the length the broker listed.
  const length = session.lengths[message.index];
  const live = await run(tabId, documentId, (id, size) => globalThis.__akdbxContent.liveCode(id, size),
    [session.probe, length]).catch(() => false);
  if (live !== true) {
    return {ok: false, error: `code field changed or cannot take a ${Number(length) || ""}-digit code; check the field`};
  }
  await akdbxBrowser.runtime.sendMessage({op: "return-focus", session: message.session}).catch(() => {});
  let pinId = null;
  try {
    pinId = await run(tabId, documentId, (id, end) => globalThis.__akdbxContent.popupCodePin(id, end),
      [session.probe, deadline]);
  } catch {
    pinId = null;
  }
  if (typeof pinId !== "string") return {ok: false, error: "field changed or hidden; nothing filled"};
  let values = {}, restore = null;
  try {
    const released = await brokerRequest("release", {handle, tab_id: tabId, document_id: documentId,
      top_url: session.topUrl, chain, roles: session.roles, formats: session.formats});
    if (!released || released.ok !== true) return {ok: false, error: (released && released.error) || "akdbx refused this fill"};
    try {
      const sealed = await unseal(released.sealed, "release:" + handle);
      const facts = sealed.facts;
      values = sealed.values;
      restore = typeof values.restore === "string" ? values.restore : null;
      if (facts.tab_id !== tabId || facts.document_id !== documentId || facts.kind !== "sms" ||
          !sameChain(facts.chain, chain) || !sameChain(facts.roles, session.roles) ||
          canonical(facts.formats) !== canonical(session.formats) || !/^[0-9]{4,8}$/.test(values.code)) throw new Error();
      const [liveTab, liveChain] = await Promise.all([akdbxBrowser.tabs.get(tabId), chainFor(tabId, documentId)]);
      if (!liveTab || liveTab.url !== session.topUrl || !liveChain || !sameChain(liveChain, chain)) throw new Error();
    } catch {
      return {ok: false, error: "akdbx answer could not be verified; nothing filled"};
    }
    let result;
    try {
      // Before this call nothing reached the field; a timeout after it is uncertain.
      result = await bounded(run(tabId, documentId,
        (id, kind, value, maxAge) => globalThis.__akdbxContent.fill(id, kind, value, maxAge),
        [pinId, "code", {value: values.code}, TEXT_FILL_MS]), 9000);
    } catch {
      result = "uncertain";
    }
    if (result === "filled") {
      restore = null;
      return {ok: true};
    }
    if (result !== "refused") restore = null;  // It may have reached the field: the text stays spent.
    return {ok: false, error: result === "refused" ? "field changed or hidden; nothing filled" : "fill incomplete; check the page"};
  } finally {
    for (const key of Object.keys(values)) values[key] = "";
    await run(tabId, documentId, id => globalThis.__akdbxContent.release(id), [pinId]).catch(() => {});
    if (restore) await brokerRequest("restore", {token: restore}, 5000);
  }
}

// ----- hardware key for akdbx unlock pages ------------------------------
// An unlock page asks for the responses of a hardware key on this computer.
// The trusted broker origin may ask at once. Another origin must give its
// broker's signed identity (verified here, with no request to the site), and
// the user must allow that identity once, in an extension window that opens
// only right after a click on the page and that the page cannot draw or
// click. An allowed origin that later shows another identity asks again.
// Each request uses its own native host connection, which needs no broker.
const HARDWARE_ORIGINS = "hardware_key_identities";
const HARDWARE_ANSWER = /^[0-9a-f]{40}$/;
const MAX_HARDWARE_IDENTITY = 4096;
const consents = new Map();
let hardwareId = 0;

function hardwareOrigin(sender) {
  // A content script in the top document of an HTTPS page; never the page itself.
  if (sender.id !== akdbxBrowser.runtime.id || !sender.tab || sender.frameId !== 0 || typeof sender.url !== "string") {
    return null;
  }
  try {
    const origin = new URL(sender.url).origin;
    return akdbxTrust.validOrigin(origin) ? origin : null;
  } catch {
    return null;
  }
}

async function allowedIdentities() {
  const saved = (await akdbxBrowser.storage.local.get(HARDWARE_ORIGINS))[HARDWARE_ORIGINS];
  return Array.isArray(saved) ? saved.filter(item => item && akdbxTrust.validOrigin(item.origin) &&
    typeof item.key_id === "string") : [];
}

// "yes", "ask" (a verified identity, not allowed yet, during a click) or "no". Another origin
// needs its broker's origin statement and a fresh signature by the same key for this challenge:
// a copy of the public statement, at an address that changed hands, proves nothing.
async function hardwareAllowed(origin, message) {
  if (akdbxTrust.trustedOrigin(await storedTrust()) === origin) return {allowed: "yes"};
  let identity = null, proven = false;
  try {
    if (typeof message.identity === "string" && message.identity.length <= MAX_HARDWARE_IDENTITY &&
        typeof message.proof === "string" && message.proof.length <= MAX_HARDWARE_IDENTITY) {
      identity = await akdbxTrust.verifyIdentity(JSON.parse(message.identity));
      proven = await akdbxTrust.verifyHardwareProof(JSON.parse(message.proof), identity, message.challenge);
    }
  } catch {
    identity = null;
  }
  if (!identity || !proven || identity.origin !== origin) return {allowed: "no"};
  if ((await allowedIdentities()).some(item => item.origin === origin && item.key_id === identity.key_id)) {
    return {allowed: "yes"};
  }
  return {allowed: message.activation === true ? "ask" : "no", identity};
}

async function askConsent(origin) {
  if (!akdbxBrowser.windows || [...consents.values()].some(item => item.origin === origin)) return false;
  const id = crypto.randomUUID();
  const url = akdbxBrowser.runtime.getURL("hardware.html") + "?" + new URLSearchParams({id});
  const created = await akdbxBrowser.windows.create({url, type: "popup", width: 440, height: 320}).catch(() => null);
  if (!created) return false;
  return new Promise(resolve => {
    const finish = allow => {
      clearTimeout(timer);
      consents.delete(id);
      akdbxBrowser.windows.remove(created.id).catch(() => {});
      resolve(allow);
    };
    const timer = setTimeout(() => finish(false), 120000);
    consents.set(id, {origin, windowId: created.id, finish});
  });
}

// Firefox for Android has no windows API: there, only the trusted origin may ask.
akdbxBrowser.windows?.onRemoved.addListener(windowId => {
  for (const item of [...consents.values()]) if (item.windowId === windowId) item.finish(false);
});

function askHost(challenge) {
  let current;
  try {
    current = akdbxBrowser.runtime.connectNative(HOST);
  } catch {
    return Promise.resolve({error: "unavailable"});
  }
  hardwareId = (hardwareId + 1) % 2147483647;
  const id = hardwareId;
  return new Promise(resolve => {
    let settled = false;
    const done = reply => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        current.disconnect();
      } catch {
        // Already closed.
      }
      resolve(reply);
    };
    const timer = setTimeout(() => done({error: "timeout"}), 60000);
    current.onMessage.addListener(message => {
      if (!message || typeof message !== "object" || message.type !== "hardware-key" || message.id !== id) return;
      const answers = Array.isArray(message.responses) ?
        message.responses.filter(item => typeof item === "string" && HARDWARE_ANSWER.test(item)).slice(0, 4) : [];
      done(answers.length ? {responses: answers} :
        {error: typeof message.error === "string" && /^[a-z-]{1,20}$/.test(message.error) ? message.error : "failed"});
    });
    current.onDisconnect.addListener(() => {
      void akdbxBrowser.runtime.lastError;
      done({error: "unavailable"});
    });
    current.postMessage({type: "hardware-key", id, challenge});
  });
}

async function hardwareKey(message, origin) {
  if (typeof message.challenge !== "string" || !/^(?:[0-9a-f]{2}){1,64}$/.test(message.challenge)) {
    return {error: "failed"};
  }
  const decision = await hardwareAllowed(origin, message);
  let allowed = decision.allowed;
  if (allowed === "ask") {
    allowed = await askConsent(origin) ? "yes" : "no";
    if (allowed === "yes") {
      const list = (await allowedIdentities()).filter(item => item.origin !== origin);
      list.push({origin, key_id: decision.identity.key_id});
      await akdbxBrowser.storage.local.set({[HARDWARE_ORIGINS]: list.slice(-32)});
    }
  }
  if (allowed !== "yes") return {error: "denied"};
  return askHost(message.challenge);
}

// The consent window: an extension page, never a tab of a web page.
function fromHardwarePage(sender) {
  return sender.id === akdbxBrowser.runtime.id && typeof sender.url === "string" &&
    sender.url.startsWith(akdbxBrowser.runtime.getURL("hardware.html") + "?");
}

akdbxBrowser.runtime.onMessage.addListener((message, sender, respond) => {
  if (!message || typeof message !== "object") return false;
  if (message.op === "hardware-consent" || message.op === "hardware-consent-origin") {
    const item = fromHardwarePage(sender) ? consents.get(message.id) : null;
    if (message.op === "hardware-consent") {
      if (item) item.finish(message.allow === true);
    } else {
      respond(item ? {origin: item.origin} : null);
    }
    return false;
  }
  if (message.op !== "hardware-key" && message.op !== "hardware-key-allowed") return false;
  const origin = hardwareOrigin(sender);
  if (!origin) return false;
  const work = message.op === "hardware-key" ? hardwareKey(message, origin) :
    hardwareAllowed(origin, message).then(decision => ({ok: decision.allowed !== "no"}));
  work.then(respond, () => respond({error: "failed"}));
  return true;
});

akdbxBrowser.runtime.onMessage.addListener((message, sender, respond) => {
  if (!fromPopup(sender) || !message || typeof message !== "object") return false;
  const handler = {state: popupState, probe: popupProbe, fill: popupFill, "reset-trust": popupReset,
    "confirm-origin": popupConfirm, "forget-trust": popupForget}[message.op];
  if (!handler) return false;
  handler(message).then(respond, () => respond({ok: false, error: "akdbx request failed"}));
  return true;
});

connect();
if (typeof module !== "undefined") {
  module.exports = {fromPopup, chainFor, sameChain, onHost, localCode, unseal, agreeKey, pairingKeys, fill, pin, explainPin, release, read,
    sealCapture, holdOwners, channelTrusted, setCaptureKey: key => { captureKey = Promise.resolve(key); },
    setChannel: value => { channel = {sealKey, captureKey, ...value}; }, channel: () => channel,
    popupState, popupReset, popupConfirm, popupForget, popupText, armPasskey, passkeyRequest, passkeyArms, passkeyWindow, passkeyWindows, passkeyCalls, cancelPasskeyTab, passkeyWindowDecide, fromPasskeyWindow, trustIdle: () => trustQueue, setSealKey: key => { sealKey = Promise.resolve(key); }, state: () => state};
}
