(function(selector, url, kind) {
  if (!isSecureContext || location.href !== url || !document.hasFocus() || document.visibilityState !== 'visible') throw 0;
  const query = s => { const a = document.querySelectorAll(s); if (a.length !== 1) throw 0; return a[0]; };
  const field = query(selector);
  const created = performance.now();
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  const getter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').get;
  const type = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
  const kinds = {password: ['password'], username: ['text', 'email'], code: ['text', 'tel', 'number']};
  const valid = e => {
    if (!(e instanceof HTMLInputElement) || !e.isConnected || e.ownerDocument !== document || e.disabled || e.readOnly || e.closest('[inert]')) return false;
    const t = type.call(e), r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return kinds[kind].includes(t) && e.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}) && r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth && s.visibility === 'visible' && s.display !== 'none' && s.opacity !== '0';
  };
  let tainted = false;
  const dirty = () => { tainted = true; };
  if (!window.navigation) throw 0;
  window.navigation.addEventListener('navigate', dirty);
  document.addEventListener('visibilitychange', dirty, true);
  const observer = new MutationObserver(records => {
    for (const r of records) if (r.type === 'childList' && [...r.removedNodes].some(n => n === field || n.contains(field))) dirty();
  });
  observer.observe(document, {childList:true, subtree:true});
  const dispose = () => {
    window.navigation.removeEventListener('navigate', dirty);
    document.removeEventListener('visibilitychange', dirty, true);
    observer.disconnect();
  };
  const check = () => performance.now() - created < 60000 && !tainted && isSecureContext && location.href === url &&
    document.hasFocus() && document.visibilityState === 'visible' && valid(field) && query(selector) === field;
  if (!check()) { dispose(); throw 0; }
  return {kind, field, check, dispose, focused: document.activeElement === field,
    // Empty the field and focus it; the helper then types into the focused
    // element. Answers the field's maximum length (-1 for none), or false.
    prepare(deadline) {
      if (!this.check() || performance.now() >= deadline) return false;
      setter.call(field, '');
      field.dispatchEvent(new Event('input', {bubbles:true}));
      field.focus();
      return document.activeElement === field && getter.call(field) === '' && this.check() ? [field.maxLength, type.call(field)] : false;
    },
    // The field's text, for the broker to compare: the expected text never goes to this peer.
    read() { return this.check() && document.activeElement === field ? getter.call(field) : null; },
    // Set the value on this element only; report whether the field keeps it.
    set(value) {
      if (!this.check() || document.activeElement !== field) return false;
      setter.call(field, value);
      field.dispatchEvent(new Event('input', {bubbles:true}));
      field.dispatchEvent(new Event('change', {bubbles:true}));
      return getter.call(field) === value ? true : 'changed';
    }};
})