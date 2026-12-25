/* akdbx: WebAuthn answers for an agent's passkey pin (fill extension 0.22.0)
 * and for the person's passkey window (0.23.0).
 *
 * From 0.23.0 both functions also run at document start in every top-level
 * HTTPS document (webauthn-auto-relay.js, webauthn-auto-page.js, nonce
 * "auto"). A call with no armed agent pin then goes to the passkey window when
 * the vault has a passkey for the site (or for a registration); else the
 * browser answers it as before. A document loaded before the extension was
 * installed or updated gets them when the broker arms a pin:
 *
 * - akdbxWebauthnRelay, into this extension's isolated world. It passes the
 *   page's request to the service worker and the answer back.
 * - akdbxWebauthnPage, into the page's main world. It wraps
 *   navigator.credentials.create() and get(). A call with publicKey options
 *   (not conditional mediation) first asks the service worker; when no pin is
 *   armed for this document and operation, the call goes on to the browser's
 *   own WebAuthn unchanged. An armed pin answers the first matching call only.
 *
 * The service worker checks the sender's tab and top document against the
 * arm, seals the request to the broker, and checks the broker's sealed answer
 * against its own browser facts. The broker builds clientDataJSON from the
 * origin that the browser reports, never from the page, and keeps the private
 * key. Both functions run from scripting.executeScript, so each must be self-contained.
 */
"use strict";

globalThis.akdbxWebauthnRelay = function akdbxWebauthnRelay(nonce) {
  "use strict";
  // One relay per document: a later pin there reuses the first wrapper and its nonce.
  if (typeof globalThis.__akdbxWebauthnNonce === "string") return globalThis.__akdbxWebauthnNonce;
  globalThis.__akdbxWebauthnNonce = nonce;
  const api = globalThis.browser || globalThis.chrome;
  const ask = "akdbx-webauthn-ask-" + nonce, answer = "akdbx-webauthn-answer-" + nonce;
  const reply = message => window.dispatchEvent(new CustomEvent(answer, {detail: JSON.stringify(message)}));
  globalThis.__akdbxWebauthnReset = () => {
    // The page-world install failed and changed nothing: the next pin installs again with a new nonce.
    if (globalThis.__akdbxWebauthnNonce === nonce) delete globalThis.__akdbxWebauthnNonce;
  };
  window.addEventListener(ask, event => {
    let message = null;
    try {
      message = typeof event.detail === "string" && event.detail.length <= 32768 ? JSON.parse(event.detail) : null;
    } catch {
      message = null;
    }
    if (message && message.abort === true && Number.isSafeInteger(message.id)) {
      // The page aborted its call or gave up: an open passkey window for this tab closes (0.23.0).
      try {
        Promise.resolve(api.runtime.sendMessage({op: "passkey-abort", call: message.id})).catch(() => {});
      } catch {
        // After an extension reload this relay is orphaned.
      }
      return;
    }
    if (!message || !Number.isSafeInteger(message.id) || typeof message.request !== "string") return;
    const id = message.id;
    // WebAuthn that the document's Permissions-Policy turns off stays with the browser, which refuses it.
    let kind = null;
    try {
      kind = JSON.parse(message.request).kind;
    } catch {
      kind = null;
    }
    const feature = kind === "create" ? "publickey-credentials-create" : "publickey-credentials-get";
    const policy = document.featurePolicy;
    // Only a feature this browser knows: allowsFeature() is false for an unknown name.
    if (policy && typeof policy.features === "function" && policy.features().includes(feature) &&
        !policy.allowsFeature(feature)) {
      reply({id, armed: false});
      return;
    }
    let sent;
    try {
      sent = api.runtime.sendMessage({op: "passkey-request", request: message.request, call: id});
    } catch {
      sent = Promise.reject(new Error());  // After an extension reload this relay is orphaned.
    }
    Promise.resolve(sent)
      .then(result => reply(result && typeof result === "object" ? {...result, id} : {id, armed: false}),
        () => reply({id, armed: false}));
  });
  return nonce;
};
