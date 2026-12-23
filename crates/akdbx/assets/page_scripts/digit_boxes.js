
  const digitBox = (n, doc) => n instanceof HTMLInputElement && ['text','tel','number'].includes(n.type) &&
    n.maxLength === 1 && n.getRootNode() === doc;
  function digitBoxesOf(el, doc) {
    let node = el.parentElement;
    for (let i = 0; node && i < 8; ++i, node = node.parentElement) {
      const boxes = Array.from(node.querySelectorAll('input')).filter(n => digitBox(n, doc));
      if (boxes.length > 1) return boxes;
    }
    return null;
  }
