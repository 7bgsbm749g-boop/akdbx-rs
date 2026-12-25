/* akdbx: the passkey relay in every top-level HTTPS document (fill extension 0.23.0).
 * Runs in this extension's isolated world at document start, after webauthn.js. */
"use strict";
if (typeof globalThis.akdbxWebauthnRelay === "function") globalThis.akdbxWebauthnRelay("auto");
