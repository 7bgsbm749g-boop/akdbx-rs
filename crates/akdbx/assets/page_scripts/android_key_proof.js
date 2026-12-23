(function(guard, field, mode, url) {
  if (!guard || !field || !window.navigation || field !== document.activeElement) throw 0;
  let tainted = false;
  const dirty = () => { tainted = true; };
  const observer = new MutationObserver(records => {
    if (records.some(r => [...r.removedNodes].some(n => n === field || n.contains(field)))) dirty();
  });
  observer.observe(document, {childList:true, subtree:true});
  window.navigation.addEventListener('navigate', dirty);
  document.addEventListener('visibilitychange', dirty);
  field.addEventListener('blur', dirty);
  const valid = () => !tainted && location.href === url && isSecureContext && document.hasFocus() &&
    document.visibilityState === 'visible' && document.activeElement === field &&
    (mode === 'read' ? guard.check() : guard.geometry());
  let keys = '', timer;
  const observe = e => {
    if (e.isTrusted && /^[a-z0-9]$/.test(e.key)) {
      e.preventDefault();
      e.stopImmediatePropagation();
      if (e.type === 'keydown' && e.target === field && valid() && keys.length < 17) keys += e.key;
    }
  };
  const stop = () => {
    window.removeEventListener('keydown', observe, true);
    window.removeEventListener('keyup', observe, true);
    clearTimeout(timer);
  };
  return {focused: !!valid(), node: () => field, points() {
    if (!valid()) return [];
    if (mode !== 'read') return [guard.geometry()];
    // Match the read guard's visibility probes for every rendered text line.
    let rects;
    if (field instanceof HTMLInputElement) {
      rects = [field.getBoundingClientRect()];
    } else {
      const range = document.createRange();
      range.selectNodeContents(field);
      rects = Array.from(range.getClientRects());
    }
    if (rects.length > 16) return [];
    return rects.flatMap(r => [r.left + 1, r.left + r.width / 2, r.right - 1].map(x =>
      ({rootX: x + scrollX, rootY: r.top + r.height / 2 + scrollY})));
  }, prepare() {
    if (!valid()) return false;
    keys = '';
    window.addEventListener('keydown', observe, true);
    window.addEventListener('keyup', observe, true);
    timer = setTimeout(stop, 8000);
    return true;
  }, proof() { stop(); return valid() ? keys : null; },
  capture(deadline) { return mode === 'read' && performance.now() < deadline && valid() ? guard.value() : null; },
  write(value, notify, deadline) {
    if (performance.now() >= deadline || !valid()) return 'refused';
    const result = guard.fill(value, 30000, notify);
    return result === 'filled' && !valid() ? 'uncertain' : result;
  }, dispose() {
    stop();
    observer.disconnect();
    window.navigation.removeEventListener('navigate', dirty);
    document.removeEventListener('visibilitychange', dirty);
    field.removeEventListener('blur', dirty);
    if (guard.dispose) guard.dispose();
  }};
})