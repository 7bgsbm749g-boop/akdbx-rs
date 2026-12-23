/* akdbx popup: the user picks one entry; only a real click in this popup fills. */
"use strict";

// A fill starts only from a trusted click with transient user activation.
function userGesture(event, activation) {
  return Boolean(event && event.isTrusted === true && activation && activation.isActive === true);
}

// Links arrive through the native host, so they open only on the origin that the
// service worker trusts (trust.js): the origin the user confirmed here, or one the broker's key signed.
const trust = globalThis.akdbxTrust || (typeof require === "function" ? require("./trust.js") : null);
const privateLink = trust.privateLink;

// The extension's own version, so a user can see a stale unpacked copy. Add-ons that the removed
// `akdbx extension sign` (akdbx 0.53.0 to 0.54.x) had signed have nine digits in the fourth part.
function versionText(manifest) {
  const version = manifest && typeof manifest.version === "string" ? manifest.version : "";
  return /^\d{1,5}\.\d{1,5}\.\d{1,5}(\.\d{1,9})?$/.test(version) ? "akdbx extension " + version : "akdbx extension";
}

// How long ago a text arrived, in words.
function age(seconds) {
  const minutes = Math.floor(Math.max(0, Number(seconds) || 0) / 60);
  return minutes < 1 ? "just now" : minutes === 1 ? "1 minute ago" : minutes + " minutes ago";
}

function label(kind, entry) {
  // A texted code (fill extension 0.15.0): its sender and masked preview, never the code.
  if (kind === "totp" && entry.kind === "sms") {
    return ["Text from " + (entry.sender || entry.source), entry.preview + " (" + entry.code_length +
      "-digit code, " + age(entry.age_seconds) + ")"];
  }
  if (kind === "totp") return [entry.title, entry.username + " (authenticator code)"];
  if (kind === "card") return [entry.title, `${entry.brand} •••• ${entry.last_four}`];
  if (kind === "login") return [entry.title, entry.username + (entry.passwordless ? " (no password)" : "")];
  return [entry.title, "address and contact details"];
}

// A two-step action (reset or forget) that only real clicks in this popup start.
// The card details a field with no hint may take, as the user names them.
const CARD_PURPOSE_NAMES = {"cc-number": "Card number", "cc-exp": "Expiry date (month and year)",
  "cc-exp-month": "Expiry month", "cc-exp-year": "Expiry year", "cc-csc": "Security code", "cc-name": "Name on card"};

function twoStep(name, op, done, note, send) {
  const box = document.getElementById(name);
  box.hidden = false;
  document.getElementById(name + "-start").onclick = event => {
    if (!userGesture(event, navigator.userActivation)) return;
    document.getElementById(name + "-confirm").hidden = false;
  };
  document.getElementById(name + "-yes").onclick = async event => {
    if (!userGesture(event, navigator.userActivation)) return;
    event.target.disabled = true;
    const result = await send({op});
    note.textContent = result && result.ok ? done : (result && result.error) || "Nothing changed.";
    note.className = "detail";
    note.hidden = false;
    box.hidden = true;
  };
}

// The trust message, and the reset or forget that only real clicks in this popup start.
function showTrust(state, send) {
  const note = document.getElementById("trust");
  const text = state.trust_error || (state.origin_changed && trust.validOrigin(state.origin) &&
    trust.validOrigin(state.moved_from) ? "The broker signed a move from " + state.moved_from + " to " +
    state.origin + "; this extension now trusts " + state.origin + "." : "");
  note.textContent = typeof text === "string" ? text : "";
  note.hidden = !note.textContent;
  note.className = state.trust_error ? "warning" : "detail";
  if (state.trust_reset === true) {
    twoStep("reset", "reset-trust", "Broker trust reset. Open akdbx again to pair this browser.", note, send);
  } else if (state.trust_forget === true) {
    twoStep("forget", "forget-trust", "Broker forgotten. Open akdbx again to confirm the broker's address.", note, send);
  }
}

/* First use: nothing is trusted yet, and the native host names `state.propose_origin`. Show that exact origin;
 * only a real click saves it, and the worker saves it only if the host still names it. Returns true when the
 * popup shows the question (then it shows nothing else). */
function showConfirm(state, send, status) {
  const origin = state.propose_origin;
  if (state.origin || !trust.validOrigin(origin)) return false;
  status.textContent = "This extension does not trust a broker address yet.";
  document.getElementById("confirm-origin").textContent = origin;
  document.getElementById("confirm").hidden = false;
  document.getElementById("confirm-yes").onclick = async event => {
    if (!userGesture(event, navigator.userActivation)) return;
    event.target.disabled = true;
    const result = await send({op: "confirm-origin", origin});
    document.getElementById("confirm").hidden = true;
    if (result && result.ok) {
      status.textContent = "This extension now trusts " + origin + ".";
      await main();
    } else {
      status.textContent = (result && result.error) || "Nothing saved.";
    }
  };
  return true;
}

async function main() {
  const status = document.getElementById("status");
  const list = document.getElementById("entries");
  const send = message => akdbxBrowser.runtime.sendMessage(message);
  document.getElementById("version").textContent = versionText(akdbxBrowser.runtime.getManifest());
  const state = await send({op: "state"});
  if (!state || !state.connected) {
    status.textContent = "The akdbx broker is not reachable. Start the broker, then run “akdbx extension install” for this browser.";
    return;
  }
  showTrust(state, send);
  if (showConfirm(state, send, status)) return;
  if (!state.paired) {
    const link = state.pairing_url && privateLink(state.pairing_url, "/extension/pair", state.origin);
    status.textContent = "This browser is not paired with akdbx yet.";
    // The code comes from this browser's own key, never from the host.
    if (link && /^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(state.code)) {
      document.getElementById("code").textContent = state.code;
      document.getElementById("origin").textContent = "Pairing page: " + new URL(link).origin;
      document.getElementById("pairing").hidden = false;
      document.getElementById("pair").onclick = () => akdbxBrowser.tabs.create({url: link});
    }
    return;
  }
  if (state.locked) {
    const link = state.unlock_url && privateLink(state.unlock_url, "/", state.origin);
    status.textContent = "The akdbx vault is locked.";
    if (link) {
      const unlock = document.getElementById("unlock");
      unlock.hidden = false;
      unlock.onclick = () => akdbxBrowser.tabs.create({url: link});
      const origin = document.getElementById("unlock-origin");
      origin.textContent = "Unlock page: " + new URL(link).origin;
      origin.hidden = false;
    }
    return;
  }
  const [tab] = await akdbxBrowser.tabs.query({active: true, currentWindow: true});
  if (!tab) return;
  const probe = purpose => send({op: "probe", tab_id: tab.id, ...(purpose ? {purpose} : {})});
  let found = await probe(null);
  if (found && Array.isArray(found.choose) && found.choose.length) {
    // A field with no hint: only the user's own click names what it takes.
    const purpose = await choosePurpose(found.choose, status, list);
    if (!purpose) return;
    found = await probe(purpose);
  }
  showFound(found, status, list, send, probe);
}

// What the probe found, as buttons. A field that its role guess gives to another detail
// also offers the card details it may take; only the user's click names one (crossfire S5).
function showFound(found, status, list, send, probe) {
  const also = found && Array.isArray(found.also) ? found.also.filter(choice => CARD_PURPOSE_NAMES[choice]) : [];
  const offerCard = () => {
    if (!also.length) return;
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.textContent = "Fill a card detail instead";
    button.addEventListener("click", async event => {
      if (!userGesture(event, navigator.userActivation)) return;
      list.replaceChildren();
      const purpose = await choosePurpose(also, status, list, "Choose the card detail that this field takes:");
      if (purpose) showFound(await probe(purpose), status, list, send, probe);
    });
    item.append(button);
    list.append(item);
  };
  if (!found || !found.ok) {
    status.textContent = (found && found.error) || "Click into a login, authenticator code, card or address field first.";
    offerCard();
    return;
  }
  if (!found.entries.length) {
    status.textContent = found.kind === "totp" ? `No authenticator code or text matches ${found.origin}.`
      : `No saved ${found.kind === "login" ? "login" : found.kind} matches ${found.origin}.`;
    offerCard();
    return;
  }
  // akdbx cannot tell which site sent a text: the user checks its sender and words.
  status.textContent = found.entries.some(entry => entry.kind === "sms")
    ? `Choose what to fill on ${found.origin}. Fill a text only if this site sent it:` : `Choose what to fill on ${found.origin}:`;
  for (const entry of found.entries) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    const [title, detail] = label(found.kind, entry);
    button.textContent = title;
    const small = document.createElement("span");
    small.className = "detail";
    small.textContent = detail;
    button.append(small);
    button.addEventListener("click", async event => {
      if (!userGesture(event, navigator.userActivation)) return;
      for (const other of list.querySelectorAll("button")) other.disabled = true;
      if (found.kind === "totp") {
        // Stay open to show broker refusals. Return focus only after the
        // worker has verified the answer for this clicked selection.
        akdbxBrowser.runtime.onMessage.addListener((msg, sender) => {
          if (sender.id === akdbxBrowser.runtime.id && !sender.tab &&
              msg.op === "return-focus" && msg.session === found.session) window.close();
        });
      }
      const result = await send({op: "fill", session: found.session, index: entry.index});
      status.textContent = result && result.ok ? "Filled." : (result && result.error) || "Nothing filled.";
      if (result && result.ok) setTimeout(() => window.close(), 400);
    });
    item.append(button);
    list.append(item);
  }
  offerCard();
}

// Ask which card detail the focused field takes; resolves to the user's choice.
function choosePurpose(choices, status, list, prompt = "This field does not say what it takes. Choose it to fill a saved card:") {
  status.textContent = prompt;
  return new Promise(resolve => {
    for (const purpose of choices.filter(choice => CARD_PURPOSE_NAMES[choice])) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.textContent = CARD_PURPOSE_NAMES[purpose];
      button.addEventListener("click", event => {
        if (!userGesture(event, navigator.userActivation)) return;
        list.replaceChildren();
        resolve(purpose);
      });
      item.append(button);
      list.append(item);
    }
  });
}

if (typeof document !== "undefined" && typeof akdbxBrowser !== "undefined" && akdbxBrowser.runtime) {
  main().catch(() => {
    document.getElementById("status").textContent = "akdbx request failed.";
  });
}
if (typeof module !== "undefined") module.exports = {userGesture, privateLink, label, versionText, age, showConfirm, showFound};
