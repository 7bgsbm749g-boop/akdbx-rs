/* akdbx content script. It runs in the extension's isolated world only.
 *
 * Page scripts cannot read this world's variables, retained elements or the
 * values that pass through it. `akdbx extension build` fills the markers below
 * with the CDP route's own DOM checks, so both routes apply the same rules.
 * No value is stored, logged or copied. A field is read back only by a read
 * pin (secret capture), and that value goes only to the service worker.
 */
"use strict";
(() => {
  if (globalThis.__akdbxContent) return;
  const CAPTURE = __PASSWORD_CAPTURE__;
  const totpField = __TOTP_FIELD__;
  const PASSWORD_FILL = __PASSWORD_FILL__;
  const READ_CAPTURE = __READ_CAPTURE__;
  // QR read pins (capture-totp --qr): the CDP route's QR checks and decode. The service
  // worker injects the vendored jsQR into this isolated world (jsQR.js) for such a pin.
  const QR_CAPTURE = __QR_CAPTURE__;
  const READ = __READ__;
  const OWNER_GUARD = __OWNER_GUARD__;
  // The broker's read-pin selector grammar: tags, #id, .class and :nth-*(n) only.
  // Attribute and functional selectors could test a secret, so the extension
  // refuses them too: the pin call comes through the untrusted native host.
  const READ_SELECTOR = new RegExp("^(?:" + __READ_SELECTOR__ + ")$");
  const MAX_READ_SELECTOR = __MAX_READ_SELECTOR__;
  // True only when the manifest's document_start entry ran early.js first, before
  // any page script; content.js injected later by the worker finds no flag.
  const STARTED_EARLY = globalThis.__akdbxEarly === true;
  const CARD_PIN = __CARD_PIN_SCRIPT__;
  // The CDP route's code pin (browser_code): one focused, visible, enabled plain input.
  const CODE_PIN = __CODE_PIN_SCRIPT__;
  const CODE_FIELDS = ["one-time-code", "webhook-url"];
  // The popup's address fields: the identity pin script without its own focus check
  // (browser_identity.POPUP_PIN_SCRIPT). The popup checks the focused field itself.
  const POPUP_IDENTITY_PIN = __POPUP_IDENTITY_PIN__;
  // The CDP route's phone-digit pin (browser_identity.DIGIT_PIN_SCRIPT): one single-character
  // box of a split "last digits of your number" challenge, at its place among the boxes.
  const DIGIT_PIN = __DIGIT_PIN_SCRIPT__;
  const GUARD = __CARD_GUARD__;
  const count = () => __PASSWORD_COUNT__;
  const MAX_PINS = 16, MAX_PROBES = 4, PIN_MS = 30000, PROBE_MS = 60000;
  // The shared field rules (field_rules.py), as the agent pins use them.
  const RULES = __FIELD_RULES__;
  // Their diagnosis (field_rules.DIAGNOSE): why a card, identity or code pin refused, by the CDP route's codes.
  const DIAGNOSE = __DIAGNOSE__;
  const pins = new Map(), guards = new Map(), probes = new Map();
  const owners = new Map(), listens = new Map(), ownerProbes = new Map();
  const MAX_NODES = 50000, MAX_FRAMES = 256, LISTEN_MS = 5000;
  let lastFocus = null, cancelOtpProbe = null;
  // The field the popup asked the user about (purpose picker): a chosen purpose applies to it only.
  let picked = null;

  const randomId = () => Array.from(crypto.getRandomValues(new Uint8Array(16)),
    b => b.toString(16).padStart(2, "0")).join("");
  const remember = (map, limit, id, value) => {
    while (map.size >= limit) map.delete(map.keys().next().value);
    map.set(id, value);
  };

  // The user-click route fills the field that last received focus in this
  // document. Shadow-DOM fields retarget to their host and are not tracked.
  document.addEventListener("focusin", event => {
    const el = event.target;
    if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) {
      lastFocus = {el, t: Date.now()};
    }
  }, true);

  // Owner probes (see ownerListen). This listener is added at document_start,
  // before any page listener, so a page can neither see a probe nor stop one.
  window.addEventListener("message", event => {
    const data = event.data;
    if (!data || typeof data !== "object" || !Object.prototype.hasOwnProperty.call(data, "akdbx_owner")) return;
    event.stopImmediatePropagation();
    if (Object.keys(data).length !== 1 || typeof data.akdbx_owner !== "string" ||
        !/^[0-9a-f]{32}$/.test(data.akdbx_owner) || event.source !== window.parent) return;
    for (const item of listens.values()) {
      if (event.origin === item.parentOrigin && item.heard.size < 8) item.heard.add(data.akdbx_owner);
    }
  }, true);

  // ----- hardware key for an akdbx unlock page ----------------------------
  // The page sends the vault's challenge (not a secret) and its broker's signed
  // identity. The service worker answers only for the trusted broker origin,
  // for another akdbx broker identity that the user allowed once, or, right
  // after a click on the page, to ask the user about a verified identity. Only
  // then does this world acknowledge the request; other pages get no answer.
  // The native host asks the key on this computer. Only the top document.
  if (window === window.top) {
    window.addEventListener("message", event => {
      const data = event.data;
      if (event.source !== window || event.origin !== location.origin || !data || typeof data !== "object" ||
          data.akdbx_hardware !== "request") return;
      const id = data.akdbx_hardware_id, challenge = data.challenge;
      const identity = typeof data.identity === "string" && data.identity.length <= 4096 ? data.identity : null;
      const proof = typeof data.proof === "string" && data.proof.length <= 4096 ? data.proof : null;
      if (typeof id !== "string" || !/^[0-9a-f-]{36}$/.test(id) || typeof challenge !== "string" ||
          !/^(?:[0-9a-f]{2}){1,64}$/.test(challenge)) return;
      // A click on this page just now: only then may the extension ask the user.
      const activation = navigator.userActivation?.isActive === true;
      // This world has no api.js: use the browser's own namespace (Firefox `browser`, Chromium `chrome`).
      const runtime = (globalThis.browser || globalThis.chrome).runtime;
      const ask = message => runtime.sendMessage(message).catch(() => null);
      ask({op: "hardware-key-allowed", challenge, identity, proof, activation}).then(allowed => {
        if (!allowed || allowed.ok !== true) return null;
        window.postMessage({akdbx_hardware: "ack", akdbx_hardware_id: id}, location.origin);
        return ask({op: "hardware-key", challenge, identity, proof, activation}).then(reply => {
          const result = {akdbx_hardware: "result", akdbx_hardware_id: id};
          if (reply && Array.isArray(reply.responses)) result.responses = reply.responses;
          else result.error = reply && typeof reply.error === "string" ? reply.error : "failed";
          window.postMessage(result, location.origin);
        });
      });
    });
  }

  const dashboard = "https://ap.www.namecheap.com/settings/tools/apiaccess";
  function onDashboard(url, key = false) {
    return window === window.top && isSecureContext && location.href === url &&
      self.origin === "https://ap.www.namecheap.com" && document.hasFocus() && document.visibilityState === "visible" &&
      (url === dashboard || url === dashboard + "/" || !key &&
        [dashboard + "/whitelisted-ips", dashboard + "/whitelisted-ips/"].includes(url));
  }

  const dashboardRendered = el => el.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}) && el.getClientRects().length > 0;
  const dashboardVisible = el => el instanceof HTMLElement && !el.closest("[inert],[aria-hidden=true]") && dashboardRendered(el);
  const dashboardLabel = text => text.trim().toLowerCase().replace(/\s+/g, " ").replace(/[ *:]+$/, "");

  const uniqueDashboardId = node => node.id &&
    [...document.querySelectorAll("[id]")].filter(el => el.id === node.id).length === 1;

  const keyTitle = /^(?:your |namecheap )?api key$/;
  const inlineKey = /^(?:your |namecheap )?api key[ \t]*:[ \t]*([a-f0-9]{32})$/i;
  const keyValue = text => inlineKey.exec(text.trim())?.[1] ?? text;
  const titleTags = "label,dt,th,td,span,div,p,b,strong,h1,h2,h3,h4,h5,h6,legend,[role=heading]";
  // Match rendered labels even when an icon or emphasis splits the words.
  // Nested copies of the same label are a single heading, not several panels.
  function dashboardTitles(pattern) {
    const matches = [...document.querySelectorAll(titleTags)].filter(el =>
      el.textContent.length <= 128 && !el.textContent.includes("*") && pattern.test(dashboardLabel(el.textContent)) &&
      !el.closest("a,button,nav,[role=navigation]") && !el.querySelector("input,button,textarea,select") &&
      dashboardVisible(el) && pattern.test(dashboardLabel(el.innerText)));
    const all = new Set(matches);
    // The key's field follows the label wrapper. For controls keep the
    // innermost heading, so an empty wrapper never widens the panel.
    if (pattern === keyTitle) return matches.filter(el => {
      // A formatting element can interrupt the chain of matching wrappers.
      // Collapse the same label only, never siblings or separate fields.
      let parent = el.parentElement;
      while (parent?.matches("em,i,small,mark,u") && !parent.hasAttribute("role") &&
             parent.childElementCount === 1 && parent.textContent.trim() === el.textContent.trim()) {
        parent = parent.parentElement;
      }
      return !all.has(parent);
    });
    for (const el of matches) all.delete(el.parentElement);
    return [...all];
  }

  // The API Access row can show the update time below the key and Reset
  // beside it. Only a separate first leaf is readable. Never pin the row,
  // trim metadata off a value, or interact with the adjacent action.
  function keyWithMetadata(field, node) {
    if (!field.matches("div,span,p,dd,td") || node instanceof HTMLInputElement ||
        node.textContent.trim() !== node.innerText.trim() ||
        node.closest("label,[role=button],[role=link]") || field.childNodes.length > 12) return false;
    const parts = [...field.childNodes].filter(n => n.nodeType !== Node.COMMENT_NODE &&
      !(n.nodeType === Node.TEXT_NODE && !n.textContent.trim()));
    if (parts.shift() !== node || !parts.length) return false;
    const plain = (el, selector, pattern) => el instanceof HTMLElement && el.matches(selector) &&
      !el.childElementCount && dashboardVisible(el) && pattern.test(el.textContent.trim()) && pattern.test(el.innerText.trim());
    if (parts[0] instanceof HTMLBRElement) parts.shift();
    const updated = /^Updated on (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (?:0?[1-9]|[12]\d|3[01]), 20\d\d at (?:0?[1-9]|1[0-2]):[0-5]\d [AP]M \(E[SD]T\)$/i;
    const date = plain(parts[0], "small,span,div,time,p", updated);
    if (date) parts.shift();
    return !parts.length ? date : parts.length === 1 && plain(parts[0], "button,a,[role=button]", /^reset$/i);
  }

  // Derive a structural selector locally. Neither the selector nor any candidate text leaves this world.
  function keyTarget(url) {
    if (!onDashboard(url, true)) return {reason: "page-inactive"};
    const titles = dashboardTitles(keyTitle);
    const leaves = "code,pre,span,div,p,td,dd,b,strong,samp,output,input[readonly]";
    const inline = [...document.querySelectorAll(leaves)].filter(el =>
      !el.childElementCount && inlineKey.test(el.textContent.trim()) && dashboardVisible(el) &&
      inlineKey.test(el.innerText.trim()));
    if (!titles.length && !inline.length) return {reason: "key-label-missing"};
    if (titles.length + inline.length !== 1) return {reason: "key-label-ambiguous"};
    let node = inline[0];
    if (!node) {
      const anchor = titles[0];
      let field = anchor.nextSibling;
      while (field && (field.nodeType === Node.COMMENT_NODE ||
             field.nodeType === Node.TEXT_NODE && !field.textContent.trim())) field = field.nextSibling;
      if (!(field instanceof HTMLElement) || field.matches("section,form,table,article,fieldset")) {
        return {reason: "key-layout"};
      }
      const nearby = anchor.parentElement.querySelectorAll(leaves);
      if (nearby.length > 40) return {reason: "key-layout"};
      for (const el of nearby) {
        if (el.childElementCount || !dashboardVisible(el) || el.closest("a,button,[contenteditable]")) continue;
        const text = el instanceof HTMLInputElement ? el.type === "text" && el.readOnly ? el.value : "" : el.innerText;
        if (/^[a-f0-9]{32}$/i.test(text.trim())) {
          if (node || !field.contains(el)) return {reason: "key-ambiguous"};
          node = el;
        }
      }
      // Form values are absent from textContent. A masked control beside an
      // identifier must not make the identifier look like the sole value.
      if ([...field.querySelectorAll("input,textarea,select")].some(el => el !== node && dashboardVisible(el))) {
        return {reason: "key-ambiguous"};
      }
      const labels = [...anchor.querySelectorAll("label[for]")];
      const owner = anchor.closest("label[for]");
      if (owner) labels.push(owner);
      if (labels.length && (labels.length !== 1 || !node || labels[0].control !== node || !uniqueDashboardId(node))) {
        return {reason: "key-ambiguous"};
      }
      if (node && field !== node) {
        const text = node instanceof HTMLInputElement ? node.value : node.innerText;
        if (field.textContent.trim() !== text.trim() && !keyWithMetadata(field, node)) {
          return {reason: "key-field-layout"};
        }
      }
    }
    if (!node || node.closest("a,button,[contenteditable]")) return {reason: "key-layout"};
    if (node instanceof HTMLInputElement && document.activeElement !== node) return {reason: "key-input-unfocused"};
    let rects = [node.getBoundingClientRect()];
    if (!(node instanceof HTMLInputElement)) {
      const range = document.createRange();
      range.selectNodeContents(node);
      rects = [...range.getClientRects()];
    }
    if (rects.some(r => r.top < 0 || r.left < 0 || r.bottom > innerHeight || r.right > innerWidth)) {
      return {reason: "key-offscreen"};
    }
    const path = [];
    while (node && node !== document.documentElement) {
      path.unshift(":nth-child(" + (Array.prototype.indexOf.call(node.parentElement.children, node) + 1) + ")");
      node = node.parentElement;
    }
    return {selector: "html>" + path.join(">")};
  }

  function keySelector(url) {
    return keyTarget(url).selector ?? null;
  }

  const fieldLabels = el => [el.placeholder, el.getAttribute("aria-label"), ...Array.from(el.labels || [], l => l.innerText)]
    .filter(Boolean);
  const isTextField = el => el.matches("input,textarea") && ["text", "tel", "textarea"].includes(el.type) && !el.readOnly;
  // undefined: not one of the named controls. null: a field with two meanings.
  function dashboardRole(el, texts) {
    if (el.matches("input,textarea") && !el.matches("input[type=button],input[type=submit]")) {
      if (el.type === "password" && !el.readOnly) return "password";
      if (!isTextField(el)) return undefined;
      const labels = texts.map(dashboardLabel);
      const ip = labels.some(s => /^(?:enter )?(?:ipv4|ip)(?: address)?$/.test(s));
      const description = labels.some(s => /^(?:ip )?(?:description|name)(?: \(optional\))?$/.test(s));
      return ip && description ? null : ip ? "ip" : description ? "description" : undefined;
    }
    const name = dashboardLabel(el instanceof HTMLInputElement ? el.value : el.innerText || el.getAttribute("aria-label") || "");
    if (name === "edit") return "edit";
    if (/^\+? ?add ip(?: address)?$/.test(name)) return "add_ip";
    return name === "save changes" ? "save" : undefined;
  }

  // The element at the centre of el, and that point in whole viewport pixels. A click on a field's own label
  // reaches the field, so a label drawn over its field does not cover it.
  function dashboardHit(el) {
    const r = el.getBoundingClientRect(), x = Math.floor(r.left + r.width / 2), y = Math.floor(r.top + r.height / 2);
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return null;
    const top = document.elementFromPoint(x, y), label = top?.closest("label");
    return {x, y, top, front: el.contains(top) || Boolean(label && label.control === el &&
      !label.contains(top.closest("a,button,input,select,textarea,summary,[role],[tabindex],[contenteditable]")))};
  }

  // The text nodes in el whose own element is rendered and that hold a word, also in buttons and in aria-hidden
  // parts: any of them can change what a label means. The text in a textarea is its value.
  function dashboardWords(el) {
    const text = document.createTreeWalker(el, NodeFilter.SHOW_TEXT), words = [];
    while (text.nextNode()) {
      const {data, parentElement} = text.currentNode;
      if (/[\p{L}\p{N}]/u.test(data) && !parentElement.closest("textarea") && dashboardRendered(parentElement)) words.push(text.currentNode);
    }
    return words;
  }
  const dashboardText = el => dashboardLabel(dashboardWords(el).map(node => node.data).join(" "));

  // Something covers the list's Add IP button. Accept it only as an overlay whose first words are the title Add IP
  // and whose one IP field is in front. Everything else is refused, because markup cannot tell what other words
  // mean. For the same reason, words after the title, and in buttons and links before it, are not weighed.
  // Returns null when nothing usable covers the button.
  function overlayControls(add, heading, ip) {
    const cover = dashboardHit(add).top;
    if (!cover || cover.contains(add)) return null;
    // The outermost positioned wrapper of el without the list's own button or heading. It must hold the element
    // that covers the button, or el must lie directly over that element.
    const overlayOf = el => {
      const at = dashboardHit(el);
      if (!at?.front) return null;
      let layer = null;
      for (let n = el.matches("iframe") ? el : el.parentElement; n && !n.contains(add) && !n.contains(heading); n = n.parentElement) {
        if (["fixed", "absolute"].includes(getComputedStyle(n).position)) layer = n;
      }
      return layer && (layer.contains(cover) || document.elementsFromPoint(at.x, at.y).includes(cover)) ? layer : null;
    };
    // The first name that a field has: its linked text, the words of the nearest wrapper with any if it is the only
    // field there, or its placeholder. A later one never overrides an earlier one that says something else.
    const texts = el => {
      const refs = (el.getAttribute("aria-labelledby") ?? "").split(/\s+/).map(id => id && document.getElementById(id));
      const linked = refs.filter(Boolean).map(ref => ref.innerText).join(" ") || el.getAttribute("aria-label") ||
        Array.from(el.labels || [], l => l.innerText).join(" ");
      if (linked) return [linked];
      let row = el.parentElement;
      while (row && !dashboardText(row)) row = row.parentElement;
      const alone = row?.querySelectorAll("input:not([type=hidden]),textarea,select").length === 1;
      return [alone ? dashboardText(row) : el.placeholder];
    };
    const usable = el => dashboardVisible(el) && !el.matches(":disabled,[aria-disabled=true]");
    const inFront = [...document.querySelectorAll("input,textarea,iframe")].filter(overlayOf);
    const layers = new Set(inFront.map(overlayOf));
    const found = [...layers].flatMap(layer => [...layer.querySelectorAll("input,textarea")])
      .filter(el => usable(el) && dashboardRole(el, texts(el)) === "ip");
    if (found.length > 1) return {reason: "ip-controls-ambiguous"};
    if (!found.length) {
      const fields = inFront.filter(el => isTextField(el) || el.type === "password");
      if (fields.length) return {reason: fields.some(dashboardVisible) ? "ip-form-unrecognized" : "ip-dialog-hidden"};
      return {reason: inFront.some(el => el.matches("iframe")) ? "ip-dialog-frame" : "ip-overlay-unrecognized"};
    }
    const field = found[0], layer = [...layers].find(el => el.contains(field));
    const title = el => /^add ip(?: address)?$/.test(dashboardText(el));
    let named = dashboardWords(layer).find(node => !node.parentElement.closest("a,button,[role=button]"))?.parentElement;
    while (named && named !== layer && !title(named)) named = named.parentElement;
    if (!named || named === layer || dashboardHit(named)?.front === false ||
        ![...layer.querySelectorAll("h1,h2,h3,h4,h5,h6,legend,[role=heading]")].every(el => !dashboardText(el) || title(el))) {
      return {reason: "ip-dialog-unsupported"};
    }
    const spot = dashboardHit(field);
    if (!spot?.front) return {reason: spot ? "ip-controls-obscured" : "ip-controls-unavailable"};
    const matches = new Map(), controls = {};
    for (const el of layer.querySelectorAll("a,button,[role=button],input,textarea")) {
      const role = usable(el) && dashboardRole(el, el.matches("input,textarea") ? texts(el) : []);
      if (["ip", "description", "password", "save"].includes(role)) matches.set(role, matches.has(role) ? null : el);
    }
    const oneForm = layer.querySelectorAll("form").length < 2;
    for (const [role, el] of matches) {
      // A footer button can sit outside the overlay's only form. Never use a control of another form.
      const owner = el && (el.form || el.closest("form"));
      if (!el || owner !== field.form && (owner || !oneForm)) continue;
      const at = dashboardHit(el);
      if (at?.front) controls[role] = {x: at.x, y: at.y, focused: el === document.activeElement};
    }
    return {controls, ip_listed: false, ip_entered: field.value.trim() === ip};
  }

  // Only named controls in the IP section. Never return labels, input values or arbitrary DOM attributes.
  function namecheapControls(url, ip) {
    if (!onDashboard(url)) return {reason: "page-inactive"};
    // A failed pin gets a sealed, fixed diagnosis only. Never send the structural selector.
    if (ip === null) return {reason: keyTarget(url).reason ?? "key-pin-refused"};
    const listPage = url === dashboard + "/whitelisted-ips" || url === dashboard + "/whitelisted-ips/";
    const listTitle = /^(?:whitelisted ips?|ip whitelist|whitelisted ip addresses|allowed ips?)(?: \([0-9]+\))?$/;
    const headings = dashboardTitles(listTitle);
    const dialogs = [...document.querySelectorAll("dialog,[role=dialog]")].filter(dashboardVisible);
    const titles = dialogs.length ? [...document.querySelectorAll("dialog h1,dialog h2,dialog h3,[role=dialog] :is(h1,h2,h3,h4,[role=heading])")]
      .filter(el => dashboardVisible(el) && /^add ip(?: address)?$/.test(dashboardLabel(el.innerText))) : headings;
    if (titles.length > 1 || dialogs.length > 1) return {reason: "ip-panel-ambiguous"};
    if (dialogs.length && !titles.length) return {reason: "ip-dialog-unsupported"};
    const heading = titles[0];
    const boundary = "section,fieldset,article,dialog,[role=dialog],[role=region]";
    const labelledDialog = dialogs[0]?.contains(heading) && heading.id &&
      dialogs[0].getAttribute("aria-labelledby") === heading.id && document.getElementById(heading.id) === heading;
    const title = heading?.closest("h1,h2,h3,h4,h5,h6,[role=heading]") || heading;
    const section = labelledDialog ? dialogs[0] : title?.parentElement;
    // A header can separate Edit from the heading that names its section.
    // Bind only the adjacent button, never the whole parent.
    const panelEdit = () => {
      if (listPage || dialogs.length || !section?.matches("header") || !title.id || /\s/.test(title.id)) return null;
      const panel = section.parentElement, button = section.nextElementSibling;
      if (!panel?.matches("section,[role=region]") || panel.getAttribute("aria-labelledby") !== title.id ||
          panel.hasAttribute("aria-label") || !listTitle.test(dashboardLabel(section.innerText)) ||
          section.querySelector("[aria-label],[aria-labelledby]") ||
          !button?.matches("button[type=button]:not([aria-label],[aria-labelledby],[aria-controls],[form],[popovertarget],[commandfor])")) return null;
      if ([...panel.childNodes].some(n => n !== section && n !== button &&
          (n.nodeType === Node.ELEMENT_NODE || n.nodeType === Node.TEXT_NODE && n.textContent.trim()))) return null;
      return uniqueDashboardId(title) ? button : null;
    };
    const editButton = panelEdit();
    const inSection = el => section && section !== document.body && section.contains(el) &&
      el.closest(boundary) === heading.closest(boundary);
    // A dedicated list can put its toolbar, table and form outside the title wrapper.
    // Only the specific Add IP action, an IP form and the IP column can use this scope.
    const labelledForList = el => {
      for (let panel = el; panel; panel = panel.parentElement?.closest(boundary)) {
        const labels = [panel.getAttribute("aria-label"), panel.querySelector(":scope > caption")?.innerText];
        const ref = panel.getAttribute("aria-labelledby");
        if (ref) labels.push(document.getElementById(ref)?.innerText ?? "");
        if (labels.some(label => label != null && !listTitle.test(dashboardLabel(label)))) return false;
      }
      return true;
    };
    const inList = el => {
      if (!listPage || dialogs.length || el.closest("nav,aside,footer,[role=navigation]")) return false;
      const main = document.querySelectorAll("main,[role=main]");
      if (main.length && (main.length !== 1 || !main[0].contains(el))) return false;
      const panel = el.closest(boundary);
      if (!panel || panel.contains(heading)) return true;
      const title = panel.querySelector("h1,h2,h3,h4,h5,h6,legend,[role=heading]");
      return !title || /^add ip(?: address)?$/.test(dashboardLabel(title.innerText));
    };
    let obscured = false;
    const point = (el, control = false) => {
      if (!dashboardVisible(el)) return null;
      const at = dashboardHit(el);
      if (!at) return null;
      if (!at.front) {
        if (control) obscured = true;
        return null;
      }
      return {x: at.x, y: at.y, focused: el === document.activeElement};
    };
    const matches = new Map(), controls = {}, addButtons = [];
    for (const el of document.querySelectorAll("a,button,[role=button],input,textarea")) {
      if (!dashboardVisible(el) || el.matches(":disabled,[aria-disabled=true]")) continue;
      const directEdit = el === editButton || !dialogs.length && !listPage && el instanceof HTMLAnchorElement &&
        [dashboard + "/whitelisted-ips", dashboard + "/whitelisted-ips/"].includes(el.href);
      if (!inSection(el) && !inList(el) && !directEdit) continue;
      const role = dashboardRole(el, fieldLabels(el));
      const owner = el.form || el.closest("form");
      if (role === "edit" && !directEdit && !inSection(el)) continue;
      if (role === "add_ip" && !inSection(el) && !inList(el)) continue;
      if (["edit", "add_ip"].includes(role) && (dialogs.length || owner !== (heading?.closest("form") ?? null))) continue;
      if (!inSection(el) && role !== "edit" && role !== "add_ip" && !(heading && inList(el) && owner)) continue;
      if (role) matches.set(role, matches.has(role) ? null : el);
      if (role === "add_ip") addButtons.push(el);
    }
    const dependent = ["password", "description", "save"];
    for (const [role, el] of matches) {
      if (dependent.includes(role)) {
        const address = matches.get("ip");
        if (!address || !el || (el.form || el.closest("form")) !== address.form) continue;
      }
      const pos = el && point(el, true);
      if (pos) controls[role] = pos;
    }
    const ip_entered = Boolean(controls.ip && matches.get("ip").value.trim() === ip);
    // Only a saved row in the IP column counts, never the edit field, a description or a current-IP hint.
    let rows = 0;
    const tables = [...document.querySelectorAll("table,[role=table]")].filter(table =>
      heading && !dialogs.length && (inSection(table) || inList(table)) && dashboardVisible(table) && labelledForList(table));
    const table = tables.length === 1 ? tables[0] : null;
    const headers = [...(table?.querySelectorAll("th,[role=columnheader]") || [])];
    const columns = headers.filter(h => /^(?:ip|ipv4)(?: address)?$/.test(dashboardLabel(h.innerText)));
    const column = columns.length === 1 && dashboardVisible(columns[0]) ? headers.indexOf(columns[0]) : -1;
    for (const cell of table?.querySelectorAll("td,[role=cell]") || []) {
      if (!point(cell) || cell.innerText.trim() !== ip || cell.querySelector("input,textarea")) continue;
      if (column < 0 || table.parentElement.closest("table,[role=table]") ||
          table.querySelector("table,[role=table],[colspan],[rowspan],[aria-colspan],[aria-rowspan]") ||
          headers.length !== cell.parentElement.children.length || headers.length !== headers[0].parentElement.children.length ||
          !headers.every(h => h.parentElement === headers[0].parentElement)) continue;
      const index = Array.prototype.indexOf.call(cell.parentElement.children, cell);
      if (index === column) ++rows;
    }
    const covered = addButtons.filter(el => dashboardHit(el)?.front === false);
    const over = listPage && rows !== 1 && covered.length === 1 ? overlayControls(covered[0], heading, ip) : null;
    if (over?.controls) return over;
    // A refusal is final, also when the list's own rules match the fields of a form. Only the list's own Edit button
    // stays usable, and only while no field or frame lies in front.
    const listed = Object.keys(controls);
    if (over && !(over.reason === "ip-overlay-unrecognized" && listed.length && listed.every(role => role === "edit"))) return over;
    if (!Object.keys(controls).length && rows !== 1) {
      if (rows > 1 || [...matches.values()].includes(null)) return {reason: "ip-controls-ambiguous"};
      // An unbound form never reached the hit test. Scrolling cannot bind it.
      if (!matches.has("ip") && dependent.some(role => matches.has(role))) return {reason: "ip-form-unrecognized"};
      if (obscured) return {reason: dialogs.length ? "ip-dialog-obscured" : "ip-controls-obscured"};
      if (matches.size) return {reason: "ip-controls-unavailable"};
      return {reason: heading ? "ip-layout" : "ip-panel-missing"};
    }
    return {controls, ip_listed: rows === 1, ip_entered};
  }

  // ----- agent route: retained pins --------------------------------------
  // A read pin focuses its element itself (fill extension 0.25.0), as the agent's
  // script does on the CDP route: a setup QR code or key is often not focusable, a
  // click does not focus it, and nobody can run a script in the person's own
  // browser. Only on the pinned page's exact URL, in a focused, visible secure
  // document, for exactly one match that is not focused yet and can be what the
  // pin reads (QR: an <img>, <canvas> or outermost <svg>; text: a non-editable
  // leaf element), and not a shadow host. Never a form control: focusing a
  // read-only input can select its text (a select-on-focus handler, or the
  // input's own kept selection), which X11 publishes to PRIMARY before any check
  // could refuse; it still needs the person's focus. Not while any text is selected, in the document or in the
  // focused control, nor while a child frame has the focus. An element that takes
  // focus as it is, or has its own tabindex, is focused as it is; only one that
  // cannot gets tabindex -1. This runs before the capture installs its focus and
  // mutation listeners, so neither the tabindex write nor the focus move taints
  // the pin; the capture then makes all of its checks as before. Returns the
  // element only when this call added its tabindex, so a refused pin can remove
  // it again.
  const inputSelection = (() => {
    const start = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "selectionStart").get;
    const end = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "selectionEnd").get;
    const areaStart = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "selectionStart").get;
    const areaEnd = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "selectionEnd").get;
    return el => el instanceof HTMLInputElement ? start.call(el) !== end.call(el) :
      el instanceof HTMLTextAreaElement && areaStart.call(el) !== areaEnd.call(el);
  })();
  function focusReadTarget(selector, url, qr) {
    try {
      if (!isSecureContext || location.href !== url || !document.hasFocus() || document.visibilityState !== "visible") {
        return null;
      }
      const found = document.querySelectorAll(selector);
      if (found.length !== 1) return null;
      const el = found[0];
      if (el === document.activeElement) return null;
      // A shadow host could pass focus on to a control inside it (delegatesFocus).
      // Only an HTML element can host a shadow root.
      const readable = !(el instanceof HTMLElement && shadowRootOf(el)) && (qr ?
        el instanceof HTMLImageElement || el instanceof HTMLCanvasElement ||
          el instanceof SVGSVGElement && el.ownerSVGElement === null && el.parentElement instanceof HTMLElement :
        el instanceof HTMLElement && !(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement ||
          el instanceof HTMLSelectElement || el instanceof HTMLButtonElement) && !el.isContentEditable &&
          el.childElementCount === 0);
      if (!readable) return null;
      // A selection in a child frame's document does not show here: leave a focused frame alone,
      // also one inside a shadow tree (the document's active element is then its host).
      let active = document.activeElement;
      for (let depth = 0; depth < 32; ++depth) {
        const root = active instanceof HTMLElement && shadowRootOf(active);
        if (!root || !root.activeElement) break;
        active = root.activeElement;
      }
      const selection = getSelection();
      if (selection && !selection.isCollapsed || inputSelection(active) || active instanceof HTMLIFrameElement ||
          active instanceof HTMLFrameElement || active instanceof HTMLObjectElement || active instanceof HTMLEmbedElement) {
        return null;
      }
      // An element that takes focus as it is (a link) keeps its place in the tab order.
      el.focus({preventScroll: true});
      if (el === document.activeElement || el.hasAttribute("tabindex")) return null;
      el.tabIndex = -1;
      el.focus({preventScroll: true});
      return el;
    } catch {
      return null;
    }
  }

  // crossOrigin: the browser's frame chain shows a checkout frame of another origin
  // than the top page (background.js); its merchant parent then holds the guard.
  async function pin(kind, spec, frameURL, topURL, crossOrigin = false) {
    for (const [id, item] of pins) {
      if (performance.now() - item.created >= PIN_MS) release(id);
    }
    if (pins.size >= MAX_PINS) return null;
    const registrar = kind === "read" && spec.read_kind === "namecheap";
    if (registrar) {
      if (spec.selector !== undefined) return null;
      spec = {...spec, selector: keySelector(frameURL)};
    }
    if (kind === "read" && (typeof spec.selector !== "string" || spec.selector.length > MAX_READ_SELECTOR ||
        !READ_SELECTOR.test(spec.selector) || !registrar && spec.read_kind !== undefined && spec.read_kind !== "qr")) return null;
    let state, focused = null;
    try {
      if (kind === "password") {
        state = CAPTURE(spec.selector, spec.username_selector, spec.mode, frameURL, spec.password_purpose,
          spec.allow_autocomplete_off === true, spec.frame_origin);
      } else if (kind === "read") {
        // The CDP route's read pin: a focused, visible, single-line text, never a
        // selection. The extension reads only in the top document, and focuses
        // the element itself first.
        if (window !== window.top) return null;
        focused = focusReadTarget(spec.selector, frameURL, spec.read_kind === "qr");
        state = spec.read_kind === "qr" ? await QR_CAPTURE(globalThis.jsQR, spec.selector, frameURL, null) :
          READ_CAPTURE(spec.selector, frameURL, null, registrar ? keyValue : null);
        if (registrar) {
          const check = state.check;
          state.check = () => check() && keySelector(frameURL) === spec.selector;
        }
      } else if (kind === "identity" && (spec.phone_digit !== undefined || spec.of_last !== undefined)) {
        // The broker checked these too; a purpose never combines with a digit pin.
        if (spec.field !== "tel" || spec.field_purpose !== undefined || spec.allow_autocomplete_off !== undefined ||
            !Number.isInteger(spec.phone_digit) || !Number.isInteger(spec.of_last)) return null;
        state = DIGIT_PIN(spec.selector, "tel", frameURL, topURL, false, true, false, false, shadowRootOf,
          {index: spec.phone_digit - 1, count: spec.of_last});
      } else if (kind === "card" || kind === "identity") {
        const identity = kind === "identity";
        // The broker checked the purpose; a card frame of another origin takes one too.
        const purpose = typeof spec.field_purpose === "string";
        state = CARD_PIN(spec.selector, spec.field, frameURL, topURL, crossOrigin === true, identity,
          purpose ? spec.field_purpose : false, purpose && spec.allow_autocomplete_off === true, shadowRootOf);
      } else if (kind === "code") {
        // An SMS code or a source's webhook URL, never a field of another kind.
        if (!CODE_FIELDS.includes(spec.field)) return null;
        state = CODE_PIN(spec.selector, spec.field, frameURL, topURL, false, false, false, false, true, shadowRootOf);
      }
    } catch {
      state = null;
    }
    // A refused read pin takes back the tabindex that it added.
    const unfocus = () => {
      try {
        if (focused && focused.getAttribute("tabindex") === "-1") focused.removeAttribute("tabindex");
      } catch {
        // The page changed the element.
      }
    };
    if (!state) {
      unfocus();
      return null;
    }
    const id = randomId();
    // A pin added while this one awaited its QR decode may have filled the map.
    if (pins.size >= MAX_PINS) {
      if (state.dispose) state.dispose();
      unfocus();
      return null;
    }
    pins.set(id, {kind, mode: kind === "password" ? spec.mode : kind === "read" ? "read" : spec.field, state,
      created: performance.now()});
    return id;
  }

  // A refused card, identity or code pin (fill extension 0.29.0): the shared diagnosis with the
  // pin's own arguments in this document. It retains nothing; only reason codes leave this world.
  function diagnose(kind, spec, frameURL, topURL, crossOrigin = false) {
    if (!["card", "identity", "code"].includes(kind)) return null;
    const purpose = typeof spec.field_purpose === "string";
    const digit = kind === "identity" && Number.isInteger(spec.phone_digit) && Number.isInteger(spec.of_last)
      ? {index: spec.phone_digit - 1, count: spec.of_last} : false;
    let found = null;
    try {
      found = DIAGNOSE(spec.selector, kind, spec.field, frameURL, topURL, (kind === "card" || kind === "identity") && crossOrigin === true,
        purpose, purpose && spec.allow_autocomplete_off === true, digit, shadowRootOf);
    } catch {
      found = null;
    }
    return Array.isArray(found) ? found.filter(code => typeof code === "string") : null;
  }

  // --explain (fill extension 0.28.0): the password pin's own checks with explain on, which
  // retain nothing and arm nothing. Only reason codes leave this world.
  function explain(spec, frameURL) {
    let state = null;
    try {
      state = CAPTURE(spec.selector, spec.username_selector, spec.mode, frameURL, spec.password_purpose,
        spec.allow_autocomplete_off === true, spec.frame_origin, true);
    } catch {
      state = null;
    }
    return state && Array.isArray(state.explain) ? state.explain.filter(code => typeof code === "string") : null;
  }

  function geometry(id) {
    const item = pins.get(id);
    try {
      if (!item || item.kind === "password" || item.kind === "read") return null;
      return item.state.geometry() || null;
    } catch {
      return null;
    }
  }

  function release(id) {
    const item = pins.get(id);
    pins.delete(id);
    try {
      if (item && item.state.dispose) item.state.dispose();
    } catch {
      // Nothing to clean up.
    }
  }

  // Every DOM check and the write run in one task: no page task runs between them.
  // Only a card expiry dropdown (an ARIA button) continues after that task: it waits
  // for the page's list, and checks the field again before it chooses an option.
  async function fill(id, kind, values, maxAgeMs) {
    const item = pins.get(id);
    pins.delete(id);
    if (!item || item.kind !== kind || performance.now() - item.created >= PIN_MS) {
      if (item && item.state.dispose) item.state.dispose();
      return "refused";
    }
    try {
      if (kind === "password") {
        let valid = false;
        try {
          valid = values.mode === item.mode && item.state.check();
        } catch {
          valid = false;
        }
        if (!valid) return "refused";
        const deadline = item.created + Math.max(0, Math.min(maxAgeMs, PIN_MS));
        return PASSWORD_FILL.call(item.state, values.mode, values.username, values.password, deadline) ? "filled" : "refused";
      }
      if (!item.state.geometry()) return "refused";
      // A card expiry dropdown (an ARIA button) chooses its option across a few tasks.
      const state = await item.state.fill(values.value, maxAgeMs, values.notify_page === true);
      return state === "filled" || state === "refused" ? state : "uncertain";
    } catch {
      return "uncertain";
    } finally {
      try {
        if (item.state.dispose) item.state.dispose();
      } catch {
        // Nothing to clean up.
      }
    }
  }

  // Secret capture: the checked value of a read pin, once. It goes back only to the
  // extension's service worker, which seals it to the broker.
  function read(id, maxAgeMs) {
    const item = pins.get(id);
    pins.delete(id);
    if (!item || item.kind !== "read" || performance.now() - item.created >= PIN_MS) {
      if (item && item.state.dispose) item.state.dispose();
      return null;
    }
    try {
      const deadline = item.created + Math.max(0, Math.min(maxAgeMs, PIN_MS));
      if (!item.state.check()) return null;
      const value = READ.call(item.state, deadline);
      return typeof value === "string" ? value : null;
    } catch {
      return null;
    } finally {
      try {
        item.state.dispose();
      } catch {
        // Nothing to clean up.
      }
    }
  }

  // ----- child-frame owners ----------------------------------------------
  // The browser names a frame's parent document but not its <iframe> element.
  // The parent's isolated world posts a fresh nonce into each of its child
  // windows; the child's isolated world reports the nonces that its parent
  // window sent. Exactly one names the child's window. A page that forwards a
  // nonce it saw in another frame makes the child hear two, which refuses. The
  // <iframe> that holds that window then gets the CDP route's owner guard.
  function ownerListen(parentOrigin) {
    // A script injected after the page started could be preceded by page listeners.
    if (!STARTED_EARLY || window === window.top || typeof parentOrigin !== "string") return null;
    const id = randomId();
    remember(listens, MAX_PINS, id, {heard: new Set(), parentOrigin});
    setTimeout(() => listens.delete(id), LISTEN_MS);
    return id;
  }

  function ownerHeard(id) {
    const item = listens.get(id);
    return item ? Array.from(item.heard) : null;
  }

  function ownerDone(id) {
    listens.delete(id);
  }

  function ownerProbe(childOrigin) {
    // Every child window: those the window lists and those of every iframe,
    // frame and object element, also in shadow roots (window.frames leaves
    // those out). The real child always gets its own nonce, so a page that
    // forwards another frame's nonce to it makes it hear two. An embed's
    // window cannot be reached, so a document with one refuses.
    if (typeof childOrigin !== "string" || window.length > MAX_FRAMES) return null;
    const roots = shadowRoots();
    if (roots === null) return null;
    const views = new Set();
    for (let i = 0; i < window.length; ++i) {
      if (window[i]) views.add(window[i]);
    }
    for (const root of [document, ...roots]) {
      if (root.querySelector("embed")) return null;
      for (const el of root.querySelectorAll("iframe, frame, object")) {
        if (el.contentWindow) views.add(el.contentWindow);
      }
    }
    if (views.size > MAX_FRAMES) return null;
    const sent = new Map();
    for (const view of views) {
      const nonce = randomId();
      try {
        view.postMessage({akdbx_owner: nonce}, childOrigin);
        sent.set(nonce, view);
      } catch {
        // A frame that cannot take the message cannot be the owner.
      }
    }
    const id = randomId();
    remember(ownerProbes, MAX_PINS, id, sent);
    return id;
  }

  // Only extension content scripts have these accessors. Undefined means no proof.
  function shadowRootOf(el) {
    const dom = (globalThis.browser || globalThis.chrome)?.dom;
    return typeof dom?.openOrClosedShadowRoot === "function"
      ? dom.openOrClosedShadowRoot(el) : el.openOrClosedShadowRoot;
  }

  // Every open or closed shadow root of this document; null when the page is too large.
  function shadowRoots(doc = document) {
    const found = [];
    const pending = [doc];
    let seen = 0;
    while (pending.length) {
      const root = pending.pop();
      for (const el of root.querySelectorAll("*")) {
        if (++seen > MAX_NODES) return null;
        const shadow = shadowRootOf(el);
        if (shadow === undefined) return null;  // An unavailable closed-root check refuses the pin.
        if (shadow) {
          found.push(shadow);
          pending.push(shadow);
        }
      }
    }
    return found;
  }

  function ownerGuard(probeId, nonce) {
    const sent = ownerProbes.get(probeId);
    ownerProbes.delete(probeId);
    const view = sent && sent.get(nonce);
    if (!view) return null;
    // Exactly one <iframe> of this document's own tree holds that window; an
    // owner in a shadow root, an object or an embed refuses, as on the CDP route.
    const frames = Array.from(document.querySelectorAll("iframe")).slice(0, MAX_FRAMES + 1)
      .filter(frame => frame.contentWindow === view);
    if (frames.length !== 1) return null;
    let guardState;
    try {
      guardState = OWNER_GUARD.call(frames[0], true);
    } catch {
      guardState = null;
    }
    if (!guardState) return null;
    const id = randomId();
    while (owners.size >= MAX_PINS) ownerRelease(owners.keys().next().value);
    owners.set(id, {state: guardState, frame: frames[0]});
    return id;
  }

  // --explain (fill extension 0.29.0): ownerGuard's checks once, kept nowhere. A guard in the map
  // would push out the oldest pin's guard when the map is full (crossfire A12).
  function ownerOnce(probeId, nonce) {
    const sent = ownerProbes.get(probeId);
    ownerProbes.delete(probeId);
    const view = sent && sent.get(nonce);
    if (!view) return false;
    const frames = Array.from(document.querySelectorAll("iframe")).slice(0, MAX_FRAMES + 1)
      .filter(frame => frame.contentWindow === view);
    if (frames.length !== 1) return false;
    try {
      return Boolean(OWNER_GUARD.call(frames[0], false));
    } catch {
      return false;
    }
  }

  function ownerCheck(id) {
    const item = owners.get(id);
    try {
      return Boolean(item && item.state.check());
    } catch {
      return false;
    }
  }

  function ownerRelease(id) {
    const item = owners.get(id);
    owners.delete(id);
    try {
      if (item) item.state.dispose();
    } catch {
      // Nothing to clean up.
    }
  }

  // Card frames of another origin: retain the merchant's iframe owner and check its chain.
  function guard(frameURL, topURL) {
    const frames = Array.from(document.querySelectorAll("iframe")).slice(0, 256);
    const found = frames.map(frame => {
      try {
        const state = GUARD.call(frame, frameURL, topURL, shadowRootOf);
        return state ? {state, frame} : null;
      } catch {
        return null;
      }
    }).filter(Boolean);
    if (found.length !== 1) return null;
    const id = randomId();
    remember(guards, MAX_PINS, id, found[0]);
    return id;
  }

  // A card frame whose iframe src no longer names its document (the hosted page
  // navigated inside the iframe): the owner probe's nonce names the iframe that
  // holds the card frame's window, and the card guard binds that iframe with the
  // same checks. Its src must be HTTPS; the broker accepts the src's origin only
  // on the card frame's own site (registrable domain).
  function guardOwned(probeId, nonce, frameURL, topURL) {
    const sent = ownerProbes.get(probeId);
    ownerProbes.delete(probeId);
    const view = sent && sent.get(nonce);
    if (!view) return null;
    const frames = Array.from(document.querySelectorAll("iframe")).slice(0, MAX_FRAMES + 1)
      .filter(frame => frame.contentWindow === view);
    if (frames.length !== 1) return null;
    let state;
    try {
      state = GUARD.call(frames[0], frameURL, topURL, shadowRootOf, true);
    } catch {
      state = null;
    }
    if (!state) return null;
    const id = randomId();
    remember(guards, MAX_PINS, id, {state, frame: frames[0]});
    // The src's origin, read in the same task as the guard: the broker accepts it only on the
    // card frame's own site.
    return {id, origin: new URL(frames[0].src).origin};
  }

  function guardCheck(id, point) {
    const item = guards.get(id);
    try {
      return Boolean(item && point && item.state.check(point));
    } catch {
      return false;
    }
  }

  // ----- user-click route ------------------------------------------------
  function tokens(el) {
    const list = (el.getAttribute("autocomplete") || "").toLowerCase().match(/[^\t\n\f\r ]+/g) || [];
    if (list[list.length - 1] === "webauthn") list.pop();
    return list;
  }

  // The shared visibility rule (field_rules) without the viewport: the focused field's
  // partners in the same form may be below the fold, never outside the page.
  function shown(el) {
    return RULES.shown(el, false) === null;
  }

  // One rule in every frame: the standard autocomplete token. The broker decides
  // which frames may take which kind (card_route, login_origin, identity_route).
  // A card field follows the agent card pin's own rule (RULES.detail).
  function role(el) {
    const input = el instanceof HTMLInputElement;
    const type = input ? el.type : el.tagName.toLowerCase();
    const last = tokens(el).slice(-1)[0] || "";
    const card = RULES.detail(el);
    if (card && card.kind === "card") return {kind: "card", role: card.field};
    if (input && last === "one-time-code") return {kind: "totp", role: "totp"};
    if (input && type === "password") return {kind: "login", role: "password"};
    if (input && ["text", "email"].includes(type) && last === "username") return {kind: "login", role: "username"};
    return identityRole(el);
  }

  // The identity pin's own field rule (field_rules, as the agent pin applies it): the
  // autocomplete grammar and the element type each field takes. The scope is the section
  // and the address part, so the popup fills only the focused field's own address, never
  // a billing and a shipping mix.
  function identityRole(el) {
    const list = RULES.tokens(el) || [];
    const field = list[list.length - 1];
    if (!RULES.IDENTITY.includes(field) || RULES.purpose(el, "identity", field) !== null) return null;
    const prefix = list.slice(0, -1);
    const section = prefix[0]?.startsWith("section-") ? prefix.shift() : "";
    const part = ["shipping", "billing"].includes(prefix[0]) ? prefix.shift() : "";
    return {kind: "identity", role: field, scope: section + " " + part};
  }

  // The card details the user may name in the popup for a field whose own
  // autocomplete token names none (no token, `on` or `off`): those its element
  // type can take, by the agent pin's rule with a named purpose.
  function cardChoices(el) {
    return RULES.CARD.filter(field => RULES.purpose(el, "card", field, true, true) === null);
  }

  // A structural selector for exactly this element of the document tree, so the
  // page's DOM gets no marker attribute.
  function pathTo(el) {
    const steps = [];
    for (let node = el; node !== document.documentElement; node = node.parentElement) {
      const parent = node.parentElement;
      if (!parent || steps.length >= 64) return null;
      steps.unshift(":nth-child(" + (Array.prototype.indexOf.call(parent.children, node) + 1) + ")");
    }
    if (!steps.length) return null;
    const path = ":root>" + steps.join(">");
    const found = document.querySelectorAll(path);
    return found.length === 1 && found[0] === el ? path : null;
  }

  // A selector that names exactly this element now: its ID when that is unique, else its path.
  function selectorFor(el) {
    if (el.id) {
      const byId = "#" + CSS.escape(el.id);
      const found = document.querySelectorAll(byId);
      if (found.length === 1 && found[0] === el) return byId;
    }
    return pathTo(el);
  }

  // The popup's address field, pinned with the agent identity pin's checks, or null.
  function identityPin(el, fieldRole, top) {
    try {
      const selector = selectorFor(el);
      return selector ? POPUP_IDENTITY_PIN(selector, fieldRole, location.href, top, false, true, false, false,
        shadowRootOf) : null;
    } catch {
      return null;
    }
  }

  function isLoginPassword(el) {
    const found = role(el);
    return Boolean(found && found.kind === "login" && found.role === "password");
  }

  // A guessed username may have no hint. An explicit hint must name a login identifier.
  function usernamePartner(el) {
    const list = RULES.tokens(el);
    if (!list) return false;
    if (!list.length || list.length === 1 && ["on", "off"].includes(list[0])) return true;
    if (RULES.named(list, "username", "username") === null) return true;
    if (list[list.length - 1] === "webauthn") list.pop();
    return RULES.named(list, "identity", "email") === null;
  }

  function sameScope(focused, el) {
    return focused.form ? el.form === focused.form : !el.form;
  }

  // These fields require a dedicated agent pin. Never guess a login partner.
  function pinOnly(el) {
    return tokens(el).some(token => token === "tel-national" || RULES.BDAY.includes(token));
  }

  // purpose: a card detail the user chose in the popup for a field with no hint
  // of its own (cardChoices); without one, such a field answers its choices.
  function probe(purpose = null) {
    const focus = lastFocus;
    if (!focus || focus.el !== document.activeElement || !shown(focus.el)) return null;
    if (pinOnly(focus.el)) return null;
    let first = null;
    if (purpose !== null) {
      // The user's choice names the field they were asked about: one use, the same element
      // unchanged on the same page. A page that moved the focus (also to a tagged field) or
      // replaced the field meanwhile gets nothing.
      const asked = picked;
      picked = null;
      if (!asked || asked.el !== focus.el || asked.identity !== identity(focus.el) || asked.url !== location.href ||
          performance.now() - asked.created >= PROBE_MS || !cardChoices(focus.el).includes(purpose)) return null;
      first = {kind: "card", role: purpose};
    }
    first = first || role(focus.el);
    const inputs = Array.from(document.querySelectorAll("input,select,textarea")).slice(0, 256)
      .filter(el => sameScope(focus.el, el) && shown(el));
    const index = inputs.indexOf(focus.el);
    if (!first && focus.el instanceof HTMLInputElement && ["text", "email"].includes(focus.el.type) &&
        inputs.slice(index + 1).some(el => isLoginPassword(el))) {
      first = {kind: "login", role: "username"};  // A sign-in form without hints.
    }
    if (!first && index >= 0 && cardChoices(focus.el).length) {
      picked = {el: focus.el, identity: identity(focus.el), url: location.href, created: performance.now()};
      return {t: focus.t, choose: cardChoices(focus.el)};
    }
    if (!first || index < 0) return null;
    // A field that its role guess gives to another detail may still take a card detail (an
    // autocomplete=name cardholder field, a hintless masked input): the popup offers the card
    // details beside the guessed action, and only the user's click names one (crossfire S5).
    const also = purpose === null && first.kind !== "card" ? cardChoices(focus.el) : [];
    if (also.length) picked = {el: focus.el, identity: identity(focus.el), url: location.href, created: performance.now()};
    const onlyCard = () => (also.length ? {t: focus.t, choose: also} : null);
    // Only the top document can use the popup TOTP path. Framed codes need
    // the owner guards that pin-password-target retains for each ancestor.
    if (first.kind === "totp" && (!window.navigation || window !== window.top || self.origin !== location.origin)) {
      return onlyCard();
    }
    const fields = [{el: focus.el, role: first.role}];
    if (first.kind === "login") {
      const text = el => el instanceof HTMLInputElement && ["text", "email"].includes(el.type);
      const partner = first.role === "password"
        ? inputs.slice(0, index).reverse().find(text)
        : inputs.slice(index + 1).find(el => isLoginPassword(el));
      // Check the nearest candidate in place. Skipping a conflict could fill an unrelated earlier field.
      if (partner && (first.role === "password" ? usernamePartner(partner) : !pinOnly(partner))) {
        fields.push({el: partner, role: first.role === "password" ? "username" : "password"});
      }
    } else {
      for (const el of inputs) {
        const other = el === focus.el ? null : role(el);
        if (other && other.kind === first.kind && (first.kind !== "identity" || other.scope === first.scope) &&
            !fields.some(item => item.role === other.role)) {
          fields.push({el, role: other.role});
        }
      }
    }
    if (first.kind === "identity") {
      // Every address field passes the agent identity pin's checks now and again just
      // before its value is written: exact URLs, only frames of the top origin, style
      // guard, hit tests through each frame. A partner that fails them stays empty; the
      // focused field must pass.
      let top;
      try {
        top = window.top.location.href;
      } catch {
        return onlyCard();
      }
      const held = fields.map(item => identityPin(item.el, item.role, top));
      if (!held[0]) return onlyCard();
      fields.splice(0, fields.length, ...fields.filter((item, i) => held[i]));
    }
    const formats = {};
    for (const item of fields) {
      if (item.role === "cc-exp") {
        // The field's own hint ("MM / YY", "MM/YYYY") decides, else its length.
        const hint = ((item.el.getAttribute("placeholder") || "") + " " +
          (item.el.getAttribute("aria-label") || "")).toUpperCase();
        formats[item.role] = /YYYY/.test(hint) ? "MM/YYYY" : /YY/.test(hint) || !(item.el.maxLength >= 7)
          ? "MM/YY" : "MM/YYYY";
      } else if (item.role === "cc-exp-year") {
        formats[item.role] = item.el instanceof HTMLSelectElement
          ? (Array.from(item.el.options).some(o => /^[0-9]{4}$/.test(o.value)) ? "YYYY" : "YY")
          : (item.el.maxLength === 2 ? "YY" : "YYYY");
      }
    }
    for (const item of fields) {
      item.identity = identity(item.el);
      item.form = item.el.form;
    }
    const id = randomId();
    const probe = {kind: first.kind, fields, focused: focus.el, created: performance.now(), url: location.href};
    if (first.kind === "totp") {
      // The toolbar popup owns window focus while the user chooses. Remember
      // any field change during that interval, including a change undone.
      const el = focus.el;
      if (cancelOtpProbe) cancelOtpProbe();
      const invalidate = () => { probes.delete(id); probe.dispose(); };
      const observe = new MutationObserver(records => {
        if (records.some(r => r.type === "attributes" ? r.target === el :
          Array.from(r.removedNodes).some(n => n === el || n.contains(el)))) invalidate();
      });
      observe.observe(document, {attributes: true, childList: true, subtree: true});
      const changedFocus = e => { if (e.target !== el) invalidate(); };
      const lostFocus = e => { if (e.target === el && (e.relatedTarget || document.hasFocus())) invalidate(); };
      document.addEventListener("focusout", lostFocus, true);
      document.addEventListener("focusin", changedFocus, true);
      document.addEventListener("visibilitychange", invalidate);
      window.navigation.addEventListener("navigate", invalidate);
      const timer = setTimeout(invalidate, PIN_MS);
      cancelOtpProbe = invalidate;
      probe.dispose = () => {
        cancelOtpProbe = null;
        clearTimeout(timer);
        observe.disconnect();
        document.removeEventListener("focusout", lostFocus, true);
        document.removeEventListener("focusin", changedFocus, true);
        document.removeEventListener("visibilitychange", invalidate);
        window.navigation.removeEventListener("navigate", invalidate);
      };
    }
    remember(probes, MAX_PROBES, id, probe);
    return {id, t: focus.t, kind: first.kind, roles: fields.map(item => item.role), formats, ...(also.length ? {also} : {})};
  }

  // What a retained field was when the user opened the popup.
  function identity(el) {
    return JSON.stringify([el.tagName, el instanceof HTMLInputElement ? el.type : "", el.getAttribute("autocomplete"),
      el.id, el.getAttribute("name"), el.parentElement === null]);
  }

  // Plan one assignment without touching the field; null refuses.
  function plan(el, value, fieldRole) {
    if (el instanceof HTMLSelectElement) {
      const options = Array.from(el.options).filter(o => !o.disabled && (o.value === value ||
        fieldRole === "cc-exp-month" && /^[0-9]{1,2}$/.test(o.value) && Number(o.value) === Number(value) ||
        fieldRole.startsWith("country") && o.textContent.trim().toLowerCase() === value.toLowerCase()));
      if (options.length !== 1) return null;
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "selectedIndex").set;
      const step = () => setter.call(el, options[0].index);
      step.expected = options[0].value;
      return step;
    }
    if (el instanceof HTMLInputElement && value.includes("\n")) return null;
    if (el.maxLength >= 0 && value.length > el.maxLength) return null;
    const proto = el instanceof HTMLInputElement ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
    const step = () => setter.call(el, value);
    step.expected = value;
    return step;
  }

  function accepted(field, value, expected) {
    const el = field.el;
    const proto = el instanceof HTMLInputElement ? HTMLInputElement.prototype
      : el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLSelectElement.prototype;
    const actual = Object.getOwnPropertyDescriptor(proto, "value").get.call(el);
    // Card fields may add grouping spaces in their own input handler.
    return actual === expected || ["cc-number", "cc-exp"].includes(field.role) &&
      actual.replace(/\s/g, "") === expected.replace(/\s/g, "");
  }

  // A one-time-code probe that still holds its field: same focus, form, page and top document.
  function liveProbe(id) {
    const item = probes.get(id);
    return Boolean(item && item.dispose && performance.now() - item.created < PIN_MS &&
      document.activeElement === item.focused && shown(item.focused) && item.focused.form === item.fields[0].form &&
      window === window.top && self.origin === location.origin && location.href === item.url);
  }

  function liveOtp(id, digits = null) {
    return liveProbe(id) && totpField(probes.get(id).focused, digits);
  }

  // Before the popup closes for a texted code: the probed field can take a code of this
  // length (its type and length limits, as the code pin's fill checks them later).
  function liveCode(id, length) {
    const el = probes.get(id)?.focused;
    return liveProbe(id) && Number.isInteger(length) && length >= 4 && length <= 8 &&
      ["text", "tel", "number", "password"].includes(el.type) && !(el.maxLength >= 0 && el.maxLength < length) &&
      !(el.minLength > length);
  }

  const now = () => performance.timeOrigin + performance.now();

  // Closing the action popup restores focus to the page. Do not activate a
  // tab or focus any field. A document that stays unfocused cannot fill.
  async function focusBack(deadline) {
    if (document.hasFocus() || now() >= deadline) return;
    await new Promise(resolve => {
      const done = () => { clearTimeout(timer); window.removeEventListener("focus", done); resolve(); };
      const timer = setTimeout(done, Math.max(0, deadline - now()));
      window.addEventListener("focus", done);
    });
    // Chromium fires the window's focus event before the field it gives the
    // focus back to matches :focus again. Check in a later task, after the
    // browser has finished that restore; every check after it still applies.
    await new Promise(resolve => setTimeout(resolve, 0));
  }

  async function popupTotp(id, values, deadline) {
    await focusBack(deadline);
    if (!liveOtp(id) || now() >= deadline || !document.hasFocus()) return "refused";
    const item = probes.get(id);
    probes.delete(id);
    item.dispose();
    let pin;
    try {
      pin = CAPTURE(":focus", null, "totp", item.url, null, false, null);
      if (pin.password !== item.focused) return "refused";
      return PASSWORD_FILL.call(pin, "totp", "", values.totp, deadline - performance.timeOrigin) ? "filled" : "refused";
    } catch {
      return pin ? "uncertain" : "refused";
    } finally {
      if (pin) pin.dispose();
    }
  }

  // A texted code chosen in the popup (fill extension 0.15.0). After the closing popup
  // gave the focus back, the agent code pin's script (CODE_PIN) pins the probed field,
  // and the pin is kept like an agent pin: the service worker runs fill() on it. Null
  // when the field changed: then the broker never spends the text.
  async function popupCodePin(id, deadline) {
    await focusBack(deadline);
    if (!liveProbe(id) || now() >= deadline || !document.hasFocus()) return null;
    const item = probes.get(id);
    probes.delete(id);
    item.dispose();
    for (const [old, pinned] of pins) {
      if (performance.now() - pinned.created >= PIN_MS) release(old);
    }
    if (pins.size >= MAX_PINS) return null;
    let state = null;
    try {
      state = CODE_PIN(":focus", "one-time-code", item.url, location.href, false, false, false, false, true, shadowRootOf);
    } catch {
      state = null;
    }
    if (!state || state.node() !== item.focused) return null;
    const pinId = randomId();
    pins.set(pinId, {kind: "code", mode: "one-time-code", state, created: performance.now()});
    return pinId;
  }

  // A country select whose option values are codes: the one option that shows the saved name.
  function optionValue(el, fieldRole, value) {
    if (!(el instanceof HTMLSelectElement) || !fieldRole.startsWith("country")) return value;
    const usable = Array.from(el.options).filter(o => !o.disabled && !o.parentElement.disabled);
    if (usable.some(o => o.value === value)) return value;
    const named = usable.filter(o => o.textContent.trim().toLowerCase() === value.toLowerCase());
    return named.length === 1 ? named[0].value : value;
  }

  // The identity pin's own value checks, before any field is written.
  function fits(el, value) {
    if (el instanceof HTMLSelectElement) {
      return Array.from(el.options).filter(o => !o.disabled && !o.parentElement.disabled && o.value === value).length === 1;
    }
    return !(el instanceof HTMLInputElement && value.includes("\n")) && !(el.maxLength >= 0 && value.length > el.maxLength);
  }

  // The popup's address fill: the agent identity pin's fill on each field, with the
  // input and change events of fill-identity --notify-page. Each field is pinned again
  // just before its write, as an agent pins a field just before its fill: the retained
  // element, unchanged since the popup opened (tag, type, autocomplete, id, name, form),
  // must pass every pin check at that moment. So a page that adds a node next to a
  // field while it handles an earlier field's events does not stop the fill. Every
  // field is also checked before the first write; a page handler that changes a field
  // after its events makes the result uncertain, never filled.
  function identityFill(item, values) {
    let top;
    try {
      top = window.top.location.href;
    } catch {
      return "refused";
    }
    const fresh = field => {
      if (!field.el.isConnected || identity(field.el) !== field.identity || field.el.form !== field.form) return null;
      const state = identityPin(field.el, field.role, top);
      return state && state.node() === field.el ? state : null;
    };
    const planned = [];
    for (const field of item.fields.filter(field => typeof values[field.role] === "string")) {
      const value = optionValue(field.el, field.role, values[field.role]);
      const state = fresh(field);
      if (!state || !fits(field.el, value)) return "refused";
      planned.push({field, value, state});
    }
    if (!planned.length) return "refused";
    for (let i = 0; i < planned.length; ++i) {
      const {field, value} = planned[i];
      let state;
      try {
        const pinned = i === 0 ? planned[0].state : fresh(field);
        state = pinned ? pinned.fill(value, PIN_MS, true) : "refused";
      } catch {
        state = "uncertain";
      }
      if (state !== "filled") return i === 0 && state === "refused" ? "refused" : "uncertain";
    }
    return planned.every(({field, value}) => field.el.isConnected && accepted(field, value, value)) ? "filled" : "uncertain";
  }

  function probeFill(id, values) {
    const item = probes.get(id);
    probes.delete(id);
    if (!item || item.dispose || performance.now() - item.created >= PROBE_MS || document.activeElement !== item.focused ||
        !shown(item.focused) || typeof values !== "object" || values === null) return "refused";
    if (item.kind === "identity") return identityFill(item, values);
    const targets = item.fields.filter(field => typeof values[field.role] === "string");
    // A field that became hidden, disabled, detached or different never
    // receives a value. Every check and assignment runs before any page event.
    if (!targets.length || targets.some(field => !shown(field.el) || identity(field.el) !== field.identity ||
        field.el.form !== field.form)) return "refused";
    const steps = targets.map(field => plan(field.el, values[field.role], field.role));
    if (steps.some(step => step === null)) return "refused";
    steps.forEach(step => step());
    for (const field of targets) {
      field.el.dispatchEvent(new Event("input", {bubbles: true}));
      field.el.dispatchEvent(new Event("change", {bubbles: true}));
    }
    // A page handler may change a later field; never report that as filled.
    // The comparison stays in this isolated world and returns only a state.
    const kept = targets.every((field, i) => field.el.isConnected && identity(field.el) === field.identity &&
      field.el.form === field.form && accepted(field, values[field.role], steps[i].expected));
    return kept ? "filled" : "uncertain";
  }

  Object.defineProperty(globalThis, "__akdbxContent", {value: Object.freeze({
    birthDates: true,
    checkTotp: (id, digits) => {
      const item = pins.get(id);
      return Boolean(item && item.kind === "password" && item.mode === "totp" && item.state.check() && item.state.acceptsTotp(digits));
    },
    namecheapLayout: 5, namecheapControls, pin, explain, diagnose, geometry, release, fill, read, guard, guardOwned, guardCheck, count, probe, probeFill, liveOtp, liveCode,
    popupTotp, popupCodePin,
    releaseGuard: id => guards.delete(id),
    ownerListen, ownerHeard, ownerDone, ownerProbe, ownerGuard, ownerOnce, ownerCheck, ownerRelease,
  })});
})();
