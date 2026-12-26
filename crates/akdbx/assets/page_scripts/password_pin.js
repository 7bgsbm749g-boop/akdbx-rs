(function(selector, usernameSelector, mode, url, passwordPurpose, allowAutocompleteOff, frameOrigin, explain = false) {
  const rules = __FIELD_RULES__;
  // Each check before the secret names its reason (reasons.REASONS). Explain mode
  // notes every failed check, arms nothing and returns them.
  const found = [];
  const fail = code => { if (!explain) throw code; if (!found.includes(code)) found.push(code); };
  // A child frame must keep its exact non-opaque origin (sandboxing makes it "null").
  const sameOrigin = () => frameOrigin === null || (location.origin === frameOrigin && self.origin === frameOrigin);
  if (!isSecureContext) fail('page-insecure');
  if (location.href !== url || !sameOrigin()) fail(frameOrigin === null ? 'page-changed' : 'frame-changed');
  if (!document.hasFocus() || document.visibilityState !== 'visible') fail('page-focus');
  const one = s => { const a = document.querySelectorAll(s); return a.length === 1 ? a[0] : null; };
  const query = s => {
    const a = document.querySelectorAll(s);
    if (a.length !== 1) fail(a.length ? 'selector-many' : 'selector-none');
    return a.length === 1 ? a[0] : null;
  };
  const password = mode === 'username' ? null : query(selector);
  const username = ['password','totp'].includes(mode) ? null : query(mode === 'username' ? selector : usernameSelector);
  const created = performance.now();
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  const type = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
  const attribute = Element.prototype.getAttribute;
  const originalPasswordAutocomplete = password ? attribute.call(password, 'autocomplete') : null;
  // Explicit OTP mode admits one whole code only, in one field or in one box per digit.
  // Retain all field metadata; changing it away and back taints the pin as well.
  // A single-character input counts only as the first box of a split code.
  const totpField = __TOTP_FIELD__;
  const totpBoxes = e => (__TOTP_BOXES__)(e, totpField, n => rules.shown(n, true, false));
  const split = mode === 'totp' && password instanceof HTMLInputElement && password.maxLength === 1;
  const boxes = split ? totpBoxes(password) : null;
  const codeFields = boxes || (password ? [password] : []);
  const otpAttributes = mode === 'totp' ? new Map(codeFields.map(e => [e, [...e.attributes].map(a => [a.name, a.value])])) : null;
  const otpMetadata = () => codeFields.every(e => otpAttributes.get(e).length === e.attributes.length &&
    otpAttributes.get(e).every(([name, value]) => attribute.call(e, name) === value));
  const sameBoxes = () => {
    if (!split) return true;
    const now = boxes && totpBoxes(password);
    return Boolean(now) && now.length === boxes.length && now.every((e, i) => e === boxes[i]);
  };
  const acceptsTotp = digits => mode === 'totp' && [6,8].includes(digits) && otpMetadata() && sameBoxes() &&
    (split ? boxes.length === digits : totpField(password, digits));
  const hasAutocomplete = (e, secret) => {
    if (mode === 'totp') return otpMetadata() && totpField(e) && sameBoxes();
    // The autocomplete IDL getter can deduplicate malformed raw token lists.
    const value = attribute.call(e, 'autocomplete') || '';
    if (value.length > 4096) return false;
    const tokens = value.split(/[\t\n\f\r ]+/).filter(Boolean).map(t => t.replace(/[A-Z]/g, c => c.toLowerCase()));
    // A caller may explicitly attest a password-only field's purpose when the
    // site supplies no semantic hint. Never infer it from a name or rewrite DOM.
    if (secret && passwordPurpose) {
      if (attribute.call(e, 'autocomplete') !== originalPasswordAutocomplete) return false;
      if (tokens.length === 0 || tokens.length === 1 && tokens[0] === 'on') return true;
      if (allowAutocompleteOff && tokens.length === 1 && tokens[0] === 'off') return true;
    }
    if (tokens[0]?.startsWith('section-')) tokens.shift();
    if (['shipping','billing'].includes(tokens[0])) tokens.shift();
    if (tokens[tokens.length - 1] === 'webauthn') tokens.pop();
    return tokens.length === 1 && (secret ? ['current-password','new-password'] : ['username']).includes(tokens[0]) &&
      (!secret || !passwordPurpose || tokens[0] === passwordPurpose);
  };
  // The shared purpose and visibility rules (field_rules); a code field keeps the whole-code rule.
  // Every failed check of the field, in order: --explain lists them all, a pin refuses on the first.
  const reasonsOf = (e, secret) => {
    if (!(e instanceof HTMLInputElement) || e.ownerDocument !== document) return ['field-kind'];
    const wrong = mode === 'totp' ?
      (['text','tel','number','password'].includes(type.call(e)) && hasAutocomplete(e, secret) ? null : 'field-kind') :
      rules.purpose(e, secret ? 'password' : 'username', null, secret && passwordPurpose || false, allowAutocompleteOff);
    return [wrong, rules.shown(e, true, false)].filter(Boolean);  // page-focus is checked above
  };
  // hasAutocomplete also holds the taint rules: a changed attested field or code field refuses.
  const valid = (e, secret) => reasonsOf(e, secret).length === 0 && hasAutocomplete(e, secret);
  for (const [e, secret] of [[password, true], [username, false]]) {
    for (const r of e ? reasonsOf(e, secret) : []) fail(r);
  }
  if (password && username && (password === username || password.form !== username.form)) fail('field-form');
  if ((username || password) && document.activeElement !== (username || password)) fail('field-focus');
  if (explain) return {explain: found};
  let tainted = false;
  const dirty = () => { tainted = true; };
  if (!window.navigation) throw 0;
  window.navigation.addEventListener('navigate', dirty);
  window.addEventListener('blur', dirty, true);
  document.addEventListener('visibilitychange', dirty, true);
  document.addEventListener('focusin', dirty, true);
  const observer = new MutationObserver(records => {
    for (const r of records) {
      if (r.type === 'childList' && [...r.removedNodes].some(n => n === username || n.contains(username) || codeFields.some(e => n.contains(e)))) dirty();
      if ((passwordPurpose || mode === 'totp') && r.type === 'attributes' && codeFields.includes(r.target)) dirty();
    }
  });
  observer.observe(document, {childList:true, subtree:true, ...((passwordPurpose || mode === 'totp') ? {attributes:true, ...(mode === 'totp' ? {} : {attributeFilter:['autocomplete','type']})} : {})});
  const dispose = () => {
    window.navigation.removeEventListener('navigate', dirty);
    window.removeEventListener('blur', dirty, true);
    document.removeEventListener('visibilitychange', dirty, true);
    document.removeEventListener('focusin', dirty, true);
    observer.disconnect();
  };
  const originalFocus = document.activeElement;
  const check = () => performance.now() - created < 30000 && !tainted && isSecureContext && location.href === url && sameOrigin() && document.hasFocus() && document.visibilityState === 'visible' && document.activeElement === originalFocus &&
    (!password || valid(password, true) && one(selector) === password) &&
    (!username || valid(username, false) && one(mode === 'username' ? selector : usernameSelector) === username) &&
    (!password || !username || password !== username && password.form === username.form);
  if (!check() || originalFocus !== (username || password)) { dispose(); throw 0; }
  return {password, username, setter, getter:Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').get, check, acceptsTotp, boxes, mode, url, dispose};
})