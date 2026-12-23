function(track) {
  const frame = this, doc = document, parent = frame.parentElement, url = location.href;
  const attribute = Element.prototype.getAttribute, has = Element.prototype.hasAttribute;
  if (!(frame instanceof HTMLIFrameElement) || !frame.isConnected || frame.ownerDocument !== doc || frame.getRootNode() !== doc) return null;
  if (has.call(frame, 'srcdoc')) return null;
  const names = ['src', 'srcdoc', 'sandbox', 'allow', 'name', 'credentialless'];
  const values = names.map(n => attribute.call(frame, n));
  if (has.call(frame, 'sandbox')) {
    const tokens = (values[2] || '').split(/[\t\n\f\r ]+/).filter(Boolean).map(t => t.replace(/[A-Z]/g, c => c.toLowerCase()));
    if (!tokens.includes('allow-scripts') || !tokens.includes('allow-same-origin')) return null;
  }
  const child = frame.contentWindow;
  let tainted = false, dispose = () => {};
  const check = () => {
    if (tainted || location.href !== url || !frame.isConnected || frame.ownerDocument !== doc || frame.getRootNode() !== doc || frame.parentElement !== parent ||
        !child || frame.contentWindow !== child || names.some((n, i) => attribute.call(frame, n) !== values[i]) ||
        doc.visibilityState !== 'visible' || frame.closest('[inert]')) return false;
    const r = frame.getBoundingClientRect(), s = getComputedStyle(frame);
    return frame.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}) && r.width > 0 && r.height > 0 &&
      r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth && s.visibility === 'visible' && s.display !== 'none';
  };
  if (!check()) return null;
  if (track) {
    if (!window.navigation) return null;
    const dirty = () => { tainted = true; };
    window.navigation.addEventListener('navigate', dirty);
    doc.addEventListener('visibilitychange', dirty, true);
    const observer = new MutationObserver(records => {
      for (const r of records) {
        if (r.type === 'attributes' && r.target === frame) dirty();
        if (r.type === 'childList' && [...r.removedNodes].some(n => n === frame || n.contains(frame))) dirty();
      }
    });
    observer.observe(frame, {attributes: true, attributeFilter: names});
    observer.observe(doc, {childList: true, subtree: true});
    dispose = () => {
      window.navigation.removeEventListener('navigate', dirty);
      doc.removeEventListener('visibilitychange', dirty, true);
      observer.disconnect();
    };
  }
  return {check, dispose: () => dispose()};
}