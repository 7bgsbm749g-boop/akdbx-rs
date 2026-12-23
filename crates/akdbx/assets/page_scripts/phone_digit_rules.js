  // One single-character box among the boxes for the last digits of a phone number.
  const box = n => n instanceof HTMLInputElement && ['text','tel','number'].includes(n.type) &&
    n.maxLength === 1 && n.getRootNode() === doc;
  function digitBoxes() {
    let node = el.parentElement;
    for (let i = 0; node && i < 8; ++i, node = node.parentElement) {
      const boxes = Array.from(node.querySelectorAll('input')).filter(box);
      if (boxes.length > 1) return boxes;
    }
    return null;
  }
  function digitPlace() {
    const boxes = box(el) ? digitBoxes() : null;
    return boxes !== null && boxes.length === digit.count && boxes[digit.index] === el;
  }
  if (!identity || field !== 'tel' || purpose !== false || digit === null || typeof digit !== 'object' ||
      !Number.isInteger(digit.index) || !Number.isInteger(digit.count) ||
      digit.count < __MIN_BOXES__ || digit.count > __MAX_BOXES__ || digit.index < 0 || digit.index >= digit.count ||
      !digitPlace()) return null;
  let digitWritten = false;
  // The saved number's last digits arrive together; only the pinned box's digit is
  // written. A disabled or read-only box that shows a digit must show the saved
  // digit at its place, or the page asks about another number.
  function digitOf(value) {
    if (typeof value !== 'string' || value.length !== digit.count || !/^[0-9]+$/.test(value)) return null;
    const boxes = digitBoxes();
    if (boxes === null || boxes.length !== digit.count || boxes[digit.index] !== el) return null;
    for (let i = 0; i < boxes.length; ++i) {
      const other = boxes[i];
      if (other === el || !(other.disabled || other.matches(':disabled') || other.readOnly)) continue;
      const shown = getter.call(other).trim();
      if (/^[0-9]$/.test(shown) && shown !== value[i]) return null;
    }
    return value[digit.index];
  }
