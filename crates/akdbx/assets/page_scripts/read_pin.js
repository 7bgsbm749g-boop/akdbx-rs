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
  // start, centre and end, in an opaque colour: clipping, covers, indents
  // and pointer-transparent tricks then refuse rather than read unseen text.
  // A Range is measured only; the document selection is never changed.
  const hit = (x, y) => {
    const found = document.elementFromPoint(x, y);
    return found === element || !isInput && element.contains(found);
  };
  const opaque = value => !/^(?:transparent|rgba\([^)]*,\s*0(?:\.0*)?\))$/.test(value.trim());
  // The last whole pixel at the end of a text box. Chromium hit-tests a box only
  // up to round(right) - 1: with a fractional right edge below .5 (an inline
  // <code> or <span> whose box ends with the text), right - 1 falls outside it.
  const end = t => Math.round(t.right) - 1.5;
  const shown = r => {
    const s = getComputedStyle(element);
    if (!opaque(s.color) || !opaque(s.webkitTextFillColor || s.color) || parseFloat(s.fontSize) < 4 ||
        (s.webkitTextSecurity || 'none') !== 'none') return false;  // Masked glyphs do not show the value.
    let rects = [r];
    if (!isInput) {
      const range = document.createRange();
      range.selectNodeContents(element);
      rects = [...range.getClientRects()];
    }
    return rects.length > 0 && rects.every(t => t.width > 0 && t.height > 0 && t.left >= 0 && t.top >= 0 &&
      t.right <= innerWidth && t.bottom <= innerHeight && t.left >= r.left - 1 && t.right <= r.right + 1 &&
      t.top >= r.top - 1 && t.bottom <= r.bottom + 1 &&
      [t.left + 1, t.left + t.width / 2, end(t)].every(x => hit(x, t.top + t.height / 2)));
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
  return {mode: 'read', check, dispose, value: () => clean(text())};
})