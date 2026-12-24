(function(selector, url, frameOrigin, extract = null) {
  const sameOrigin = () => frameOrigin === null || (location.origin === frameOrigin && self.origin === frameOrigin);
  if (!isSecureContext || location.href !== url || !sameOrigin() || !document.hasFocus() || document.visibilityState !== 'visible') throw 0;
  const query = s => { const a = document.querySelectorAll(s); if (a.length !== 1) throw 0; return a[0]; };
  const element = query(selector);
  const created = performance.now();
  const inputValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').get;
  const inputType = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
  const inputReadOnly = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'readOnly').get;
  const innerText = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'innerText').get;
  const isInput = element instanceof HTMLInputElement;
  // A read-only text input, or a leaf element that holds only text: the
  // element's own visibility check then covers every character that is read.
  const leaf = () => !element.isContentEditable && (isInput ? inputReadOnly.call(element) : element.childElementCount === 0);
  if (!(element instanceof HTMLElement) || element instanceof HTMLTextAreaElement || element instanceof HTMLSelectElement ||
      isInput && inputType.call(element) !== 'text' || element.isContentEditable || !leaf()) throw 0;
  const text = () => isInput ? inputValue.call(element) : innerText.call(element);
  // An authenticator setup key printed in groups ("abcd efgh ijkl mnop"): only
  // the Base32 alphabet (with "=" padding at the end only), one ASCII space
  // between groups, every group as long as the first (3 to 8) except a shorter
  // last one, and at least 16 characters.
  const grouped = value => {
    const groups = value.split(' '), size = groups[0].length, joined = groups.join('');
    return groups.length > 1 && size >= 3 && size <= 8 && joined.length >= 16 && /^[A-Za-z2-7]+=*$/.test(joined) &&
      groups.every((g, i) => g.length > 0 && (i < groups.length - 1 ? g.length === size : g.length <= size));
  };
  // The extension can remove a fixed site label. The full original text remains
  // subject to the pin's visibility, selection and mutation checks.
  const clean = raw => {
    if (extract) raw = extract(raw);
    if (typeof raw !== 'string') return null;
    const value = raw.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, '');
    if (!value || value.length > 4096) return null;
    if (/[\s\p{C}\p{Z}]/u.test(value) && !grouped(value)) return null;
    if (/[…•]/.test(value)) return null;  // A preview that the page itself shortened or masked. A real key can hold "..." or "***".
    return value;
  };
  const visible = () => {
    if (!element.isConnected || element.ownerDocument !== document || element.closest('[inert]')) return false;
    const r = element.getBoundingClientRect(), s = getComputedStyle(element);
    return element.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}) && r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 &&
      r.top < innerHeight && r.left < innerWidth && s.visibility === 'visible' && s.display !== 'none' && s.opacity !== '0' &&
      shown(r);
  };
  // The text itself must be on screen and hit-test to the element at its
  // start, centre and end, in an opaque colour: a clipped start, covers, indents
  // and pointer-transparent tricks then refuse rather than read unseen text.
  // A Range is measured only; the document selection is never changed.
  const opaque = value => !/^(?:transparent|rgba\([^)]*,\s*0(?:\.0*)?\)|.*\/\s*(?:0(?:\.0*)?|none)\))$/.test(value.trim());
  const painted = value => value !== 'none' && (value.match(/[a-z-]+\([^)]*\)/g) || [value]).some(opaque);  // A shadow list
  const ink = s => opaque(s.color) || opaque(s.webkitTextFillColor || s.color);
  // Pages show a long key shortened and lay a see-through layer with the whole
  // key over it, so that a person can select all of it. Such a layer takes the
  // hit test and proves that the element holds the whole key: it must hold
  // exactly the same text, and nothing else may lie between it and the element. It
  // and its parents up to the common ancestor must have no paint that the checks
  // below look at. A clip-path on the text under it does not show here; pages set
  // one that hides nothing, and its computed value does not tell.
  const seeThrough = box => {
    const s = getComputedStyle(box), empty = p => ['none', 'normal'].includes(getComputedStyle(box, p).content);
    return !opaque(s.backgroundColor) && s.backgroundImage === 'none' && (s.backdropFilter || 'none') === 'none' &&
      !painted(s.boxShadow) && !painted(s.textShadow) && !(s.textDecorationLine !== 'none' && opaque(s.textDecorationColor)) &&
      !(parseFloat(s.webkitTextStrokeWidth) > 0) &&
      !(s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0 && opaque(s.outlineColor)) &&
      s.borderImageSource === 'none' && !['Top', 'Right', 'Bottom', 'Left'].some(k => parseFloat(s[`border${k}Width`]) > 0 && opaque(s[`border${k}Color`])) &&
      empty('::before') && empty('::after');
  };
  const underLayer = (x, y) => {
    const stack = document.elementsFromPoint(x, y), layer = stack[0];
    if (!(layer instanceof HTMLElement) || layer instanceof HTMLInputElement || layer.childElementCount ||
        layer.contains(element) || innerText.call(layer) !== innerText.call(element)) return false;
    for (let e = layer; !e.contains(element); e = e.parentElement) {
      const text = [...e.childNodes].some(n => n.nodeType === Node.TEXT_NODE && n.data.trim());
      if (!seeThrough(e) || text && ink(getComputedStyle(e))) return false;
    }
    const under = stack.findIndex(e => e.contains(element));
    return under > 0 && stack.slice(0, under).every(e => e.contains(layer));
  };
  const hit = (x, y) => {
    const found = document.elementFromPoint(x, y);
    return found === element || !isInput && element.contains(found);
  };
  // The last whole pixel at the end of a text box. Chromium hit-tests a box only
  // up to round(right) - 1: with a fractional right edge below .5 (an inline
  // <code> or <span> whose box ends with the text), right - 1 falls outside it.
  const end = t => Math.round(t.right) - 1.5;
  // One line of left-to-right text under a see-through layer, whole or cut off
  // at its end by a box with hidden or scrolled overflow. The part on screen must
  // hold the start of the line, be at least eight font sizes wide if it is cut
  // off, end before the window's edge and lie under the layer all along. Without
  // such a layer cut-off text refuses: a page can also split one key between two
  // boxes, and the box with the start looks the same as one with the whole key.
  const layered = rects => {
    // Text nodes, and the shown part under text-overflow: ellipsis, have their own rectangles.
    const t = rects[0], start = Math.min(...rects.map(q => q.left)), stop = Math.max(...rects.map(q => q.right));
    if (!t || !rects.every(q => Math.abs(q.top - t.top) < 1 && Math.abs(q.bottom - t.bottom) < 1)) return false;
    const style = getComputedStyle(element);
    let size = 0, left = 0, top = 0, right = Infinity, bottom = innerHeight;
    for (let e = element; e && e !== document.body && e !== document.documentElement; e = e.assignedSlot || e.parentElement || e.getRootNode().host) {
      const s = getComputedStyle(e), b = e.getBoundingClientRect(), paint = /paint|strict|content/.test(s.contain) || (s.contentVisibility || 'visible') !== 'visible',
        clips = v => paint || ['hidden', 'clip', 'auto', 'scroll'].includes(v);
      if (['inline', 'contents'].includes(s.display)) continue;
      const x = b.width / e.offsetWidth || 1, y = b.height / e.offsetHeight || 1;  // CSS zoom and scale
      size = size || parseFloat(style.fontSize) * x;
      if (clips(s.overflowX)) {
        left = Math.max(left, b.left + e.clientLeft * x);
        right = Math.min(right, b.left + (e.clientLeft + e.clientWidth) * x);
      }
      if (clips(s.overflowY)) {
        top = Math.max(top, b.top + e.clientTop * y);
        bottom = Math.min(bottom, b.top + (e.clientTop + e.clientHeight) * y);
      }
      if (s.position === 'fixed' || e.matches(':modal, :popover-open')) break;  // Boxes outside do not clip, except one that a fixed box is laid out in.
    }
    const cut = stop > right + 1, edge = Math.min(stop, right), from = start + 1, to = Math.round(edge) - 1.5, y = t.top + t.height / 2;
    return style.direction === 'ltr' && style.writingMode === 'horizontal-tb' && t.height > 0 && start >= left - 1 && edge <= innerWidth &&
      t.top >= top - size / 4 && t.bottom <= bottom + size / 4 && to > from && (!cut || to - from >= 8 * size) &&
      Array.from({length: 9}, (_, i) => from + (to - from) * i / 8).every(x => underLayer(x, y));
  };
  // The rectangles of the text from its first to its last character that is not
  // blank: clean() drops blanks at the ends, such as the last newline in a <pre>.
  const lines = () => {
    if (isInput) return [element.getBoundingClientRect()];
    const nodes = [...element.childNodes].filter(n => n.nodeType === Node.TEXT_NODE && /[^\t\n\f\r ]/.test(n.data));
    if (!nodes.length) return [];
    const range = document.createRange(), last = nodes.at(-1);
    range.setStart(nodes[0], nodes[0].data.search(/[^\t\n\f\r ]/));
    range.setEnd(last, last.data.replace(/[\t\n\f\r ]+$/, '').length);
    return [...range.getClientRects()];
  };
  const shown = r => {
    const s = getComputedStyle(element);
    if (!opaque(s.color) || !opaque(s.webkitTextFillColor || s.color) || parseFloat(s.fontSize) < 4 ||
        (s.webkitTextSecurity || 'none') !== 'none') return false;  // Masked glyphs do not show the value.
    const rects = lines();
    return rects.length > 0 && rects.every(t => t.width > 0 && t.height > 0 && t.left >= 0 && t.top >= 0 &&
      t.right <= innerWidth && t.bottom <= innerHeight && t.left >= r.left - 1 && t.right <= r.right + 1 &&
      t.top >= r.top - 1 && t.bottom <= r.bottom + 1 &&
      [t.left + 1, t.left + t.width / 2, end(t)].every(x => hit(x, t.top + t.height / 2))) || !isInput && layered(rects);
  };
  // Focus only, with no active selection anywhere: on X11 a selection is
  // published to PRIMARY.
  const selectionStart = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'selectionStart').get;
  const selectionEnd = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'selectionEnd').get;
  const pointed = () => {
    const selection = getSelection();
    return document.activeElement === element && (!selection || selection.isCollapsed) &&
      (!isInput || selectionStart.call(element) === selectionEnd.call(element));
  };
  const raw = text();
  const initial = clean(raw);
  let tainted = false;
  const dirty = () => { tainted = true; };
  if (!window.navigation || initial === null) throw 0;
  window.navigation.addEventListener('navigate', dirty);
  window.addEventListener('blur', dirty, true);
  document.addEventListener('visibilitychange', dirty, true);
  document.addEventListener('focusin', dirty, true);
  element.addEventListener('input', dirty, true);
  const observer = new MutationObserver(records => {
    for (const r of records) {
      if (r.target === element || element.contains(r.target)) dirty();
      if (r.type === 'childList' && [...r.removedNodes].some(n => n === element || n.contains(element))) dirty();
    }
  });
  observer.observe(document, {childList:true, subtree:true, characterData:true, attributes:true});
  const dispose = () => {
    window.navigation.removeEventListener('navigate', dirty);
    window.removeEventListener('blur', dirty, true);
    document.removeEventListener('visibilitychange', dirty, true);
    document.removeEventListener('focusin', dirty, true);
    element.removeEventListener('input', dirty, true);
    observer.disconnect();
  };
  const originalFocus = document.activeElement;
  const check = () => performance.now() - created < 30000 && !tainted && isSecureContext && location.href === url && sameOrigin() &&
    document.hasFocus() && document.visibilityState === 'visible' && document.activeElement === originalFocus &&
    visible() && leaf() && query(selector) === element && pointed() && text() === raw;
  if (!check()) { dispose(); throw 0; }
  return {mode: 'read', check, dispose, lines, value: () => clean(text())};
})