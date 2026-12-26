function(mode, username, password, deadline) {
  if (mode !== this.mode || !this.check() || performance.now() >= deadline) return false;
  if (mode === 'totp' && (username !== '' || typeof password !== 'string' || !/^(?:[0-9]{6}|[0-9]{8})$/.test(password) || !this.acceptsTotp(password.length))) return false;
  if (this.boxes) {
    // One digit per box, each followed by its events: a page keeps the code in its own
    // state and can redraw every box after each one, which clears digits that it was
    // not told about. A box that the page took away or closed, or a new URL, stops the
    // fill; earlier digits were delivered, so the outcome is then uncertain.
    for (const [i, e] of this.boxes.entries()) {
      if (i && (performance.now() >= deadline || location.href !== this.url || !e.isConnected || e.disabled || e.readOnly)) throw 0;
      this.setter.call(e, password[i]);
      if (this.getter.call(e) !== password[i]) throw 0;
      e.dispatchEvent(new Event('input', {bubbles:true}));
      e.dispatchEvent(new Event('change', {bubbles:true}));
    }
    if (performance.now() >= deadline) throw 0;
    return true;
  }
  // Native setters do not dispatch page handlers. No key, Tab, focus change,
  // await, or re-selection occurs between validation and assignment.
  if (this.username) this.setter.call(this.username, username);
  if (this.password) this.setter.call(this.password, password);
  if (mode === 'totp' && this.getter.call(this.password) !== password) throw 0;
  // Send compatibility notifications only after all assignments are complete.
  for (const e of [this.username, this.password]) if (e) {
    e.dispatchEvent(new Event('input', {bubbles:true}));
    e.dispatchEvent(new Event('change', {bubbles:true}));
  }
  // A challenge may consume the code and remove its field in an input handler.
  // Delivery was checked before page notification; expiry still makes it uncertain.
  if (mode === 'totp' && performance.now() >= deadline) throw 0;
  return true;
}