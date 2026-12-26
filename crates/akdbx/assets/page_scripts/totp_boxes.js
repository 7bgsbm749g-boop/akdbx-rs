(function(e, totpField, shown) {
  const box = n => n instanceof HTMLInputElement && n.maxLength === 1 && ['text','tel','number','password'].includes(n.type);
  // One decimal digit only: a box that also takes letters belongs to a recovery code.
  const digit = n => {
    const pattern = Element.prototype.getAttribute.call(n, 'pattern');
    return pattern === null || /^(?:\\d|\[0-9\])(?:[*+?]|\{1\})?$/.test(pattern);
  };
  if (!box(e)) return null;
  let boxes = null;
  for (let node = e.parentElement, i = 0; node && i < 8 && !boxes; node = node.parentElement, ++i) {
    const found = [...node.querySelectorAll('input')].filter(box);
    if (found.length > 8) return null;
    if ([6,8].includes(found.length)) boxes = found;
  }
  if (!boxes || boxes[0] !== e || !boxes.every(n => totpField(n) && digit(n) && !shown(n))) return null;
  const rects = boxes.map(n => n.getBoundingClientRect());
  return rects.every((r, i) => !i || r.left >= rects[i - 1].right - 1 &&
    r.top < rects[0].bottom && r.bottom > rects[0].top) ? boxes : null;
})