/* akdbx: the passkey wrapper in every top-level HTTPS document (fill extension 0.23.0).
 * Runs in the page's main world at document start, after webauthn.js, before any page script.
 * It removes webauthn.js's two globals first, so the page never sees them. */
"use strict";
(() => {
  const install = globalThis.akdbxWebauthnPage;
  delete globalThis.akdbxWebauthnPage;
  delete globalThis.akdbxWebauthnRelay;
  if (typeof install === "function") install("auto");
})();
