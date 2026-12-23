(selector) => {
  const all = document.querySelectorAll(selector);
  if (all.length !== 1) return null;
  const el = all[0];
  return {node() { return el; }, geometry() {
    const r = el.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
    return {x, y, width: innerWidth, height: innerHeight, rootX: x + scrollX, rootY: y + scrollY};
  }};
}