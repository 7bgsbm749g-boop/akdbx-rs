(selector, kind, field, frameURL, topURL, crossOrigin, attested, allowOff, digit=false,
              shadowRootOf=null) => {
  __STYLE_GUARD__
  __DIGIT_BOXES__
  const rules = __FIELD_RULES__, found = [];
  // Password pins have no style guard (README "Visibility checks").
  const guarded = ['card','identity','code'].includes(kind);
  const add = code => { if (!found.includes(code)) found.push(code); };
  const top = window === window.top;
  if (!isSecureContext) add('page-insecure');
  if (location.href !== frameURL) add(top ? 'page-changed' : 'frame-changed');
  if (!top && !crossOrigin) {
    try {
      if (window.top.location.href !== topURL) add('page-changed');
    } catch {
      add('frame-cross-site');
    }
  }
  if (document.visibilityState !== 'visible' || kind !== 'card' && !document.hasFocus()) add('page-focus');
  let all;
  try {
    all = document.querySelectorAll(selector);
  } catch {
    all = [];
  }
  if (all.length !== 1) {
    add(all.length ? 'selector-many' : 'selector-none');
    return found;
  }
  const el = all[0];
  // An expiry month or year may be a custom dropdown (a button or an ARIA combobox). It takes only a named
  // purpose, so without one its reason is the missing token, not the element type.
  const custom = kind === 'card' && ['cc-exp-month','cc-exp-year'].includes(field) &&
    (el instanceof HTMLButtonElement || el.getAttribute('role') === 'combobox');
  // A phone-digit box ({index, count}): one box at the digit's place in a group of that many boxes.
  const boxes = digit && digitBox(el, document) ? digitBoxesOf(el, document) : null;
  const wrong = digit ? (!digitBox(el, document) ? 'field-kind' :
    boxes !== null && boxes.length === digit.count && boxes[digit.index] === el ? null : 'field-place') :
    custom ? rules.token(el, kind, field, attested, allowOff) : rules.purpose(el, kind, field, attested, allowOff);
  if (wrong) add(wrong);
  const hidden = rules.shown(el, true, false);  // page-focus is noted above
  if (hidden) add(hidden);
  else if (guarded && styleChain(el, document, false, shadowRootOf) === false) add('field-style');
  if (kind !== 'card' && document.activeElement !== el) add('field-focus');
  if (!hidden) {
    const r = el.getBoundingClientRect(), hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    if (hit !== el && !(custom && el.contains(hit))) add('field-covered');
  }
  if (!top && !crossOrigin && !hidden) {
    // The pin's own walk (browser_card valid()): the field's centre, mapped through each frame element.
    const r = el.getBoundingClientRect();
    let x = r.left + r.width / 2, y = r.top + r.height / 2;
    for (let view = window, i = 0; view !== view.top; ++i, view = view.parent) {
      // A parent of another origin hides the frame element: the walk cannot finish (generic, as the pin).
      const frame = view.frameElement;
      if (!frame) break;
      const owner = frame.ownerDocument;
      let held = i < 16 && frame && !rules.shown(frame, false, false) && frame.offsetWidth && frame.offsetHeight &&
        !(guarded && styleChain(frame, owner, true, shadowRootOf) === false);
      if (held) {
        const box = frame.getBoundingClientRect();
        x = box.left + (frame.clientLeft + x) * box.width / frame.offsetWidth;
        y = box.top + (frame.clientTop + y) * box.height / frame.offsetHeight;
        held = owner.elementFromPoint(x, y) === frame;
      }
      if (!held) {
        add('frame-owner');
        break;
      }
    }
  }
  return found;
}