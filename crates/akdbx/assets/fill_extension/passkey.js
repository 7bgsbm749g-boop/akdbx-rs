/* akdbx passkey window (fill extension 0.23.0): the person approves one page's
 * WebAuthn call. Sign-in: pick the account. Registration: add the passkey to a
 * login entry for this site, or save it as a new entry. "Use another device or
 * security key" hands the call to the browser's own WebAuthn; Cancel, Escape or
 * closing the window refuses it. The window shows only what the broker sealed
 * for this request: the site, account names and vault entry titles. */
"use strict";
(async () => {
  const id = new URLSearchParams(location.search).get("request") || "";
  const $ = name => document.getElementById(name);
  const status = $("status");
  let busy = false;
  let kind = "get";

  async function decide(choice, extra = {}) {
    if (busy) return;
    busy = true;
    for (const button of document.querySelectorAll("button")) button.disabled = true;
    status.textContent = choice === "use" ? (kind === "create" ? "Saving the passkey…" : "Signing in…") : "Closing…";
    let result;
    try {
      result = await akdbxBrowser.runtime.sendMessage({op: "passkey-decide", request_id: id, choice, ...extra});
    } catch {
      result = null;
    }
    // On success the service worker closes this window when the page has its answer.
    if (result && result.ok) return;
    status.textContent = (result && result.error) || "akdbx did not answer. Close this window and try again.";
  }

  function button(label, detail, onClick) {
    const item = document.createElement("li");
    const element = document.createElement("button");
    element.type = "button";
    element.className = "choice";
    element.textContent = label;
    if (detail) {
      const small = document.createElement("span");
      small.className = "detail";
      small.textContent = detail;
      element.append(small);
    }
    element.addEventListener("click", onClick);
    item.append(element);
    $("choices").append(item);
    return element;
  }

  let details;
  try {
    details = await akdbxBrowser.runtime.sendMessage({op: "passkey-details", request_id: id});
  } catch {
    details = null;
  }
  if (!details || !details.ok) {
    status.textContent = (details && details.error) || "This request ended.";
    return;
  }
  const request = details.request;
  kind = request.kind;
  $("origin").textContent = request.origin;
  $("origin").hidden = false;
  let first = null;
  if (kind === "get") {
    $("heading").textContent = "Sign in with a passkey";
    status.textContent = "This site asks for a passkey. Choose the account:";
    for (const candidate of request.candidates) {
      const element = button(candidate.username || candidate.title || "Passkey",
        candidate.username && candidate.title ? candidate.title : "", () => decide("use", {index: candidate.index}));
      first = first || element;
    }
  } else {
    $("heading").textContent = "Save a passkey";
    status.textContent = "This site wants to create a passkey. akdbx saves it in your vault.";
    if (request.user_name) {
      $("account").textContent = "Account: " + request.user_name;
      $("account").hidden = false;
    }
    for (const candidate of request.candidates) {
      const label = candidate.new ? "Save as a new entry" : "Add to " + (candidate.title || "this entry");
      const detail = candidate.new ? (candidate.title || request.rp_id) : candidate.username;
      const element = button(label, detail, () => decide("use", {index: candidate.index}));
      first = first || element;
    }
  }
  if (!request.candidates.length) {
    // The window opens for every call while akdbx is unlocked, so a site cannot tell what the vault holds.
    status.textContent = kind === "get" ? "No saved passkey matches this request."
      : "akdbx cannot save a passkey right now.";
  }
  $("other").hidden = false;
  (first || $("fallback")).focus();
  $("fallback").addEventListener("click", () => decide("fallback"));
  $("cancel").addEventListener("click", () => decide("cancel"));
  document.addEventListener("keydown", event => {
    if (event.key === "Escape") decide("cancel");
  });
  $("note").textContent = "This window closes by itself when the site has its answer.";
  $("note").hidden = false;
})();
