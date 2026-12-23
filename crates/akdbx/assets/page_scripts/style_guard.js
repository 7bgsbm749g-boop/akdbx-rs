function insetContains(value, owner, rect, style) {
  // Only px and % lengths: no calc(), no round corners, no reference box keyword.
  // Only an HTML block or atomic inline with one box: its reference box is then
  // its border box.
  const n = '-?(?:\\d+(?:\\.\\d+)?|\\.\\d+)(?:px|%)';
  const m = new RegExp('^inset\\((' + n + '(?: ' + n + '){0,3})\\)$').exec(value);
  if (!m || owner.namespaceURI !== 'http://www.w3.org/1999/xhtml' || owner.getClientRects().length !== 1 ||
      !['block','flow-root','flex','grid','inline-block','inline-flex','inline-grid'].includes(style.display))
    return false;
  // A scale the DOM walk cannot see (a shadow-tree wrapper) changes the
  // rendered size against the layout size. Allow only rounding, and widen each
  // inset by that much.
  const box = owner.getBoundingClientRect(), px = k => parseFloat(style.getPropertyValue(k));
  const extra = style.boxSizing === 'border-box' ? [0, 0] :
    [px('padding-left') + px('padding-right') + px('border-left-width') + px('border-right-width'),
     px('padding-top') + px('padding-bottom') + px('border-top-width') + px('border-bottom-width')];
  const width = px('width') + extra[0], height = px('height') + extra[1], slack = 0.001;
  if (!(width > 0 && height > 0 && Math.abs(box.width - width) <= slack * width &&
        Math.abs(box.height - height) <= slack * height)) return false;
  const [top, right=top, bottom=top, left=right] = m[1].split(' ');
  const length = (v, size) => {
    const used = v.endsWith('%') ? parseFloat(v) * size / 100 : parseFloat(v);
    return used + slack * Math.abs(used);
  };
  const t = length(top, height), r = length(right, width);
  const b = length(bottom, height), l = length(left, width);
  return [t, r, b, l, rect.left, rect.right, rect.top, rect.bottom].every(Number.isFinite) &&
    rect.left >= box.left + l && rect.right <= box.right - r &&
    rect.top >= box.top + t && rect.bottom <= box.bottom - b;
}
// A translation moves an element and its clip together, and
// getBoundingClientRect() includes it; scaling, rotation, perspective, a
// motion path or zoom would make the inset lengths differ from screen pixels.
// So would an SVG viewport around a foreignObject, and a shadow tree into which
// the element is slotted: its wrappers are not in the parentElement chain. Only
// the extension can see closed shadow roots, so the CDP page script has no such accessor
// and never accepts an inset: a closed wrapper that mirrors the
// element keeps its size but swaps the edges an inset clips (issue #69).
function flatChain(element, style, shadowRootOf) {
  const transform = style.getPropertyValue('transform').trim();
  if (transform !== '' && transform !== 'none') {
    if (!transform.startsWith('matrix(')) return false;
    const m = new DOMMatrixReadOnly(transform);
    if (!(m.is2D && m.a === 1 && m.b === 0 && m.c === 0 && m.d === 1)) return false;
  }
  const parent = element.parentElement;
  return element.namespaceURI === 'http://www.w3.org/1999/xhtml' && element.assignedSlot === null &&
    typeof shadowRootOf === 'function' && (parent === null || parent.shadowRoot === null && shadowRootOf(parent) === null) &&
    ['rotate','scale','perspective','offset-path'].every(k =>
      ['', 'none'].includes(style.getPropertyValue(k).trim())) &&
    ['', '1'].includes(style.getPropertyValue('zoom').trim()) && (element.currentCSSZoom ?? 1) === 1;
}
// The element that draws `node` (issue #69): the slot it is assigned to in its parent's shadow
// root, else its parent, and at the top of a shadow tree that tree's host. The DOM getters come
// from the prototypes, so a form control named `assignedSlot` or `parentElement` cannot steer the
// walk. A closed root hides its slot (assignedSlot is null); with `shadowRootOf` (the extension
// route) the slot is found in that root, and false means no slot draws the node. The CDP route
// cannot see closed roots: card_hit_test.closed_shadow refuses them there.
const domGet = (proto, name) => Object.getOwnPropertyDescriptor(proto, name).get;
const slotOf = domGet(Element.prototype, 'assignedSlot'), parentOf = domGet(Node.prototype, 'parentElement');
const containerOf = domGet(Node.prototype, 'parentNode'), hostOf = domGet(ShadowRoot.prototype, 'host');
const namespaceOf = domGet(Element.prototype, 'namespaceURI');
function drawnBy(node, shadowRootOf=null) {
  let slot = slotOf.call(node);
  const parent = parentOf.call(node);
  // Only HTML elements host shadow roots (chrome.dom refuses an SVG element).
  const closed = !slot && parent && typeof shadowRootOf === 'function' &&
    namespaceOf.call(parent) === 'http://www.w3.org/1999/xhtml' ? shadowRootOf(parent) : null;
  if (closed) {
    slot = Array.from(closed.querySelectorAll('slot')).find(s => s.assignedNodes().includes(node));
    if (!slot) return false;
  }
  if (slot || parent) return slot || parent;
  try {
    return hostOf.call(containerOf.call(node));
  } catch {
    return null;  // The document element: its container is the document, not a shadow root.
  }
}
// The style guard on every element that draws `node`: true when no ancestor's style hides,
// moves or distorts it, false when one does, null when the walk cannot finish (a closed
// shadow root with no slot for it, or a tree deeper than 64). An ancestor's clip-path inset
// that holds the node's whole border box is accepted; from that ancestor up, nothing may
// scale, rotate or reparent it. The card, identity and code pins and their diagnosis share it.
function styleChain(node, owner, forbidTransform=false, shadowRootOf=null) {
  const rect = node.getBoundingClientRect();
  let ancestor = node, flat = false;
  for (let i = 0; ancestor !== null; ++i, ancestor = drawnBy(ancestor, shadowRootOf)) {
    if (ancestor === false || i >= 64) return null;
    const style = owner.defaultView.getComputedStyle(ancestor), clipper = ancestor;
    let inset = false;
    const clipped = value => inset = insetContains(value, clipper, rect, style);
    // A frame may be in a moved dialog: a 2D translation keeps its axes, as in the card guard.
    if (!supportedStyle(style,forbidTransform,forbidTransform,clipped)) return false;
    flat = flat || inset;
    if (flat && !flatChain(ancestor, style, shadowRootOf)) return false;
  }
  return true;
}
function supportedStyle(style, mapping=false, allowTranslation=false, clipped=null) {
  if (style.display === 'none' || style.visibility !== 'visible' || Number(style.opacity) === 0 ||
      style.getPropertyValue('content-visibility') === 'hidden') return false;
  const blend = style.getPropertyValue('mix-blend-mode').trim();
  if (blend !== '' && blend !== 'normal') return false;
  const visual=['filter','backdrop-filter','clip','clip-path','mask-image','-webkit-mask-image',
                '-webkit-mask-box-image-source','mask-border-source'];
  const geometry=mapping ? ['transform','rotate','translate','scale','perspective','offset-path'] : [];
  return [...visual,...geometry].every(k => {
    const value=style.getPropertyValue(k).trim();
    if (clipped && k === 'clip-path' && value.startsWith('inset(')) return clipped(value);
    if (allowTranslation && k === 'transform' && value.startsWith('matrix(')) {
      const m = new DOMMatrixReadOnly(value);
      return m.is2D && m.a === 1 && m.b === 0 && m.c === 0 && m.d === 1 &&
        Number.isFinite(m.e) && Number.isFinite(m.f);
    }
    if (allowTranslation && k === 'translate' && value !== '' && value !== 'none') {
      return /^-?(?:\d+(?:\.\d+)?|\.\d+)(?:px|%)(?: -?(?:\d+(?:\.\d+)?|\.\d+)(?:px|%))?$/.test(value);
    }
    return value === '' || value === 'none' || k === 'clip' && value === 'auto';
  });
}