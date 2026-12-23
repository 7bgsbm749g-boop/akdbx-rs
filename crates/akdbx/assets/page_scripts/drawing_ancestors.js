function() {
  const get = (proto, name) => Object.getOwnPropertyDescriptor(proto, name).get;
  const slotOf = get(Element.prototype, 'assignedSlot'), parentOf = get(Node.prototype, 'parentElement');
  const containerOf = get(Node.prototype, 'parentNode'), hostOf = get(ShadowRoot.prototype, 'host');
  const documentOf = get(Node.prototype, 'ownerDocument'), viewOf = get(Document.prototype, 'defaultView');
  const up = node => {
    const next = slotOf.call(node) || parentOf.call(node);
    if (next) return next;
    try { return hostOf.call(containerOf.call(node)); } catch { return null; }
  };
  const out = [];
  let node = this.node();
  for (let depth = 0; node; ++depth) {
    if (depth > 16) return null;
    for (let next = up(node); next; next = up(next)) {
      if (out.length >= 1024) return null;
      out.push(next);
    }
    const view = viewOf.call(documentOf.call(node));
    let frame = null;
    try { frame = view && view !== view.top ? view.frameElement : null; } catch { frame = null; }
    node = frame;
  }
  return out;
}