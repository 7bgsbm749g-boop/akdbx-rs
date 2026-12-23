(function() {
  const type = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
  const attribute = Element.prototype.getAttribute;
  // A selector is usable only when its one match is the element it describes.
  let current = null;
  const only = (s, element) => { try { const a = document.querySelectorAll(s); return a.length === 1 && a[0] === element; } catch (e) { return false; } };
  const unique = s => only(s, current);
  const fields = [];
  for (const e of document.querySelectorAll('input')) {
    const t = type.call(e);
    if (!['text', 'email', 'password', 'tel', 'number', 'search', 'url'].includes(t)) continue;
    const r = e.getBoundingClientRect();
    if (!e.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}) || r.width <= 0 || r.height <= 0) continue;
    current = e;
    const id = attribute.call(e, 'id'), name = attribute.call(e, 'name');
    let selector = null;
    const short = s => s.length <= 1000 && unique(s);
    if (id && short('#' + CSS.escape(id))) selector = '#' + CSS.escape(id);
    else if (name && short('input[name="' + CSS.escape(name) + '"]')) selector = 'input[name="' + CSS.escape(name) + '"]';
    else if (unique('input[type="' + t + '"]')) selector = 'input[type="' + t + '"]';
    else {
      // A structural path from the nearest ancestor with a unique id, or the root.
      const steps = [];
      for (let node = e; node && node.nodeType === 1 && node !== document.documentElement; node = node.parentElement) {
        const nodeId = attribute.call(node, 'id');
        if (node !== e && nodeId && only('#' + CSS.escape(nodeId), node)) { steps.unshift('#' + CSS.escape(nodeId)); break; }
        let index = 1;
        for (let sibling = node.previousElementSibling; sibling; sibling = sibling.previousElementSibling)
          if (sibling.localName === node.localName) index++;
        steps.unshift(node.localName + ':nth-of-type(' + index + ')');
      }
      const path = steps.join(' > ');
      if (path.length <= 1000 && unique(path)) selector = path;
    }
    const clip = v => typeof v === 'string' ? v.slice(0, 200) : null;
    const label = e.labels && e.labels.length ? e.labels[0].textContent.trim() : attribute.call(e, 'aria-label');
    fields.push({selector: selector, type: t, id: clip(id), name: clip(name),
                 autocomplete: clip(attribute.call(e, 'autocomplete')), placeholder: clip(attribute.call(e, 'placeholder')),
                 label: clip(label), focused: document.activeElement === e, has_value: e.value.length > 0,
                 disabled: e.disabled || e.readOnly});
    if (fields.length >= 40) break;
  }
  return fields;
})()