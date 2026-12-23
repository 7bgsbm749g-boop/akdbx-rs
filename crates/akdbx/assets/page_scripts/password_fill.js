function(mode, username, password, deadline) {
  if (mode !== this.mode || !this.check() || performance.now() >= deadline) return false;
  if (mode === 'totp' && (username !== '' || typeof password !== 'string' || !/^(?:[0-9]{6}|[0-9]{8})$/.test(password) || !this.acceptsTotp(password.length))) return false;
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