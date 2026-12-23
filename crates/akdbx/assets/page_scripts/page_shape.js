(selector, frameURL, birth) => {
  // The document the broker checked, in the same call that reads it: a page that navigated meanwhile is not read.
  if (location.href !== frameURL) return {changed: true, top: window === window.top};
  const ATTRIBUTES = __ATTRIBUTES__, STYLES = __STYLES__;
  function node(el) {
    const attributes = {};
    for (const a of Array.from(el.attributes).slice(0, 64)) {
      // Date widgets can repeat a short number in a label, id or other
      // attribute. Keep only fixed control vocabulary in a birth date shape.
      if (birth && !(['type','role','inputmode','autocomplete'].includes(a.name) &&
          /^(date|number|text|tel|hidden|spinbutton|textbox|group|numeric|on|off|bday(-day|-month|-year)?)$/i.test(a.value)))
        continue;
      // Truncation can remove the character that identifies a private label.
      if (ATTRIBUTES.includes(a.name)) attributes[a.name] = a.value.length > 128 ? '[redacted]' : a.value;
    }
    const s = getComputedStyle(el), r = el.getBoundingClientRect(), style = {};
    for (const p of STYLES) style[p] = s.getPropertyValue(p).slice(0, 128);
    return {tag: el.tagName.toLowerCase(), attributes, style,
            rect: [r.left, r.top, r.width, r.height].map(Math.round), shadow: el.shadowRoot ? 'open' : null};
  }
  let all;
  try {
    all = document.querySelectorAll(selector);
  } catch {
    all = [];
  }
  if (all.length !== 1) return {matches: all.length};
  const el = all[0], ancestors = [];
  for (let a = el.parentElement; a && ancestors.length < 32; a = a.parentElement) ancestors.push(node(a));
  const r = el.getBoundingClientRect(), hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
  const form = el.form ? Array.from(el.form.elements).slice(0, 64).filter(c => c !== el).map(node) : [];
  return {matches: 1, target: node(el), ancestors, form, viewport: [innerWidth, innerHeight],
          hit: hit === el ? 'target' : hit ? node(hit) : null, focused: document.activeElement === el,
          top: window === window.top};
}