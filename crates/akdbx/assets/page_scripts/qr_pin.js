(async function(jsQR, selector, url, frameOrigin) {
  const sameOrigin = () => frameOrigin === null || (location.origin === frameOrigin && self.origin === frameOrigin);
  if (typeof jsQR !== 'function' || !isSecureContext || location.href !== url || !sameOrigin() || !document.hasFocus() ||
      document.visibilityState !== 'visible') throw 0;
  const query = s => { const a = document.querySelectorAll(s); if (a.length !== 1) throw 0; return a[0]; };
  const element = query(selector);
  const created = performance.now();
  const kind = element instanceof HTMLImageElement ? 'img' : element instanceof HTMLCanvasElement ? 'canvas' :
    element instanceof SVGSVGElement && element.ownerSVGElement === null && element.parentElement instanceof HTMLElement ? 'svg' : null;
  if (kind === null) throw 0;
  // At least one CSS pixel per module of the smallest code; at most 1024 pixels a side are decoded.
  const MIN = 21, MAX = 1024, LIMIT = 4096;
  // The whole source shows in the box: object-fit fill, or contain at the default position.
  const fitted = () => {
    const s = getComputedStyle(element);
    return kind === 'svg' || s.objectFit === 'fill' || s.objectFit === 'contain' && s.objectPosition === '50% 50%';
  };
  // Every point of a 5 x 5 grid over the code (10% to 90% of the box, clear of
  // rounded corners in the quiet zone) hit-tests to the element: clipping,
  // covers and pointer-transparent tricks then refuse rather than read a code
  // nobody sees.
  const hit = r => {
    for (let i = 0; i < 5; ++i) for (let j = 0; j < 5; ++j) {
      const found = document.elementFromPoint(r.left + r.width * (.1 + .2 * i), r.top + r.height * (.1 + .2 * j));
      if (found !== element && !(kind === 'svg' && element.contains(found))) return false;
    }
    return true;
  };
  const visible = () => {
    if (!element.isConnected || element.ownerDocument !== document || element.closest('[inert]')) return false;
    const r = element.getBoundingClientRect(), s = getComputedStyle(element);
    return element.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}) && r.width >= MIN && r.height >= MIN &&
      r.left >= 0 && r.top >= 0 && r.right <= innerWidth && r.bottom <= innerHeight && s.visibility === 'visible' &&
      s.display !== 'none' && s.opacity !== '0' && hit(r);
  };
  // Focus only, with no active selection anywhere: on X11 a selection is published to PRIMARY.
  const pointed = () => {
    const selection = getSelection();
    return document.activeElement === element && (!selection || selection.isCollapsed);
  };
  // An image's own URL must be on the page's origin, or a data: URL, checked
  // before anything is drawn: a Firefox content script with <all_urls> host
  // access reads another origin's pixels even without CORS (see originClean()).
  // The image must not load in CORS mode (crossorigin): after a redirect to
  // another origin that allows the read, its canvas stays origin-clean.
  const ownImage = () => {
    let source;
    try { source = new URL(element.currentSrc); } catch { return false; }
    return source.protocol === 'data:' || source.origin === location.origin && element.crossOrigin === null;
  };
  // The source on opaque white, as on a page, at most MAX pixels a side.
  const painted = () => {
    let width, height;
    if (kind === 'img') {
      if (!ownImage() || !element.complete || !(element.naturalWidth > 0 && element.naturalHeight > 0)) return null;
      width = element.naturalWidth, height = element.naturalHeight;
    } else {
      if (!(element.width > 0 && element.height > 0)) return null;
      width = element.width, height = element.height;
    }
    const scale = Math.min(1, MAX / Math.max(width, height));
    const w = Math.max(1, Math.round(width * scale)), h = Math.max(1, Math.round(height * scale));
    const context = new OffscreenCanvas(w, h).getContext('2d', {willReadFrequently: true});
    context.fillStyle = '#fff';
    context.fillRect(0, 0, w, h);
    context.drawImage(element, 0, 0, w, h);
    return context;
  };
  const pixels = context => context && context.getImageData(0, 0, context.canvas.width, context.canvas.height);
  // Only pixels the page itself may read. A source that is not origin-clean (an
  // image of another origin without CORS, also behind a redirect from a URL on
  // the page's origin, or a canvas that drew one) taints the canvas, and
  // getImageData throws in a page or a Chromium isolated world. A Firefox content
  // script with <all_urls> host access (fill extension 0.5.0 to 0.15.x could ask
  // for it) may read a tainted canvas anyway, so the pin decodes only after
  // convertToBlob, which refuses a canvas that is not origin-clean whatever its
  // caller may read.
  const originClean = async context => {
    if (context) await context.canvas.convertToBlob();
    return context;
  };
  // An inline <svg>: its plain shapes (rect, circle, ellipse, line, polyline,
  // polygon, path), drawn into the canvas with their computed geometry, paint
  // and transform at the size the code shows (512 to 1024 pixels a side).
  // Nothing is loaded, so no page policy can block it. Anything else that could
  // paint (text, images, <use>, nested <svg>, gradients or patterns, markers,
  // clip paths, masks, filters, blend modes, dashes, vector-effect, paint-order)
  // refuses rather than draw something other than the page shows.
  const PLAIN = new Set(['g', 'title', 'desc', 'metadata', 'style']);
  const SHAPES = new Set(['rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon', 'path']);
  const COLOUR = /^(?:none|rgba?\([0-9., ]+\))$/;
  const number = value => { const n = parseFloat(value); return Number.isFinite(n) && n >= 0 && /^[0-9.]+(?:px)?$/.test(value) ? n : NaN; };
  const shapes = () => {
    const r = element.getBoundingClientRect(), s = getComputedStyle(element);
    const width = r.width - parseFloat(s.borderLeftWidth) - parseFloat(s.borderRightWidth) - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight);
    const height = r.height - parseFloat(s.borderTopWidth) - parseFloat(s.borderBottomWidth) - parseFloat(s.paddingTop) - parseFloat(s.paddingBottom);
    if (!(width >= MIN && height >= MIN)) return null;
    const long = Math.max(width, height), scale = Math.min(MAX, Math.max(512, long * devicePixelRatio)) / long;
    const w = Math.max(1, Math.round(width * scale)), h = Math.max(1, Math.round(height * scale));
    const ops = [];
    let count = 0;
    const walk = (node, opacity) => {
      if (++count > 20000) return false;
      const style = getComputedStyle(node), name = node.localName;
      if (style.display === 'none' || name === 'defs') return true;  // Not rendered.
      if (node.namespaceURI !== 'http://www.w3.org/2000/svg' || node !== element && !PLAIN.has(name) && !SHAPES.has(name) ||
          style.clipPath !== 'none' || style.mask !== 'none' || style.filter !== 'none' ||
          (style.mixBlendMode || 'normal') !== 'normal') return false;
      const alpha = opacity * parseFloat(style.opacity);
      if (!(alpha >= 0)) return false;
      if (SHAPES.has(name)) {
        const fill = style.fill, stroke = style.stroke, lineWidth = number(style.strokeWidth);
        if (!COLOUR.test(fill) || !COLOUR.test(stroke) || style.strokeDasharray !== 'none' || style.vectorEffect !== 'none' ||
            style.paintOrder !== 'normal' || !(lineWidth >= 0) ||
            [style.markerStart, style.markerMid, style.markerEnd].some(marker => (marker || 'none') !== 'none')) return false;
        if (style.visibility !== 'visible' || alpha === 0 || fill === 'none' && stroke === 'none') return true;
        let geometry;
        if (name === 'rect') {
          // Rounded corners from the computed rx and ry (a style sheet can set them; one alone sets both).
          const radius = value => value === undefined || value === 'auto' ? null : number(value);
          let rx = radius(style.rx), ry = radius(style.ry);
          if (Number.isNaN(rx) || Number.isNaN(ry)) return false;  // A percentage or other unit.
          if (style.rx === undefined) rx = node.rx.baseVal.value, ry = node.ry.baseVal.value;
          rx = rx === null ? (ry === null ? 0 : ry) : rx;
          ry = ry === null ? rx : ry;
          const box = node.getBBox();
          geometry = [box.x, box.y, box.width, box.height, Math.min(rx, box.width / 2), Math.min(ry, box.height / 2)];
        } else if (name === 'circle' || name === 'ellipse') {
          const box = node.getBBox();
          geometry = [box.x, box.y, box.width, box.height];
        } else if (name === 'line') {
          geometry = [node.x1.baseVal.value, node.y1.baseVal.value, node.x2.baseVal.value, node.y2.baseVal.value];
        } else if (name === 'path') {
          // The computed d: a style sheet's d: path(...) overrides the attribute.
          const d = style.d;
          if (d === undefined) geometry = node.getAttribute('d') || '';
          else if (d === 'none') return true;
          else {
            const found = /^path\("([^"]*)"\)$/.exec(d);
            if (!found) return false;
            geometry = found[1];
          }
        } else {
          geometry = Array.from({length: node.points.numberOfItems}, (_, i) => node.points.getItem(i)).flatMap(p => [p.x, p.y]);
        }
        const m = node.getCTM();
        if (!m) return false;
        ops.push({name, geometry, matrix: [m.a, m.b, m.c, m.d, m.e, m.f], fill, stroke, alpha,
                  fillOpacity: parseFloat(style.fillOpacity), fillRule: style.fillRule === 'evenodd' ? 'evenodd' : 'nonzero',
                  strokeOpacity: parseFloat(style.strokeOpacity), lineWidth, lineCap: style.strokeLinecap,
                  lineJoin: style.strokeLinejoin, miterLimit: parseFloat(style.strokeMiterlimit)});
        return true;
      }
      return Array.from(node.children).every(child => walk(child, alpha));
    };
    if (!walk(element, 1) || !ops.length) return null;
    return {text: JSON.stringify([w, h, width, height, ops]), w, h, width, height, ops};
  };
  const drawn = drawing => {
    const context = new OffscreenCanvas(drawing.w, drawing.h).getContext('2d', {willReadFrequently: true});
    context.fillStyle = '#fff';
    context.fillRect(0, 0, drawing.w, drawing.h);
    const sx = drawing.w / drawing.width, sy = drawing.h / drawing.height;
    for (const op of drawing.ops) {
      const [a, b, c, d, e, f] = op.matrix, g = op.geometry, path = new Path2D();
      context.setTransform(sx * a, sy * b, sx * c, sy * d, sx * e, sy * f);
      if (op.name === 'rect') g[4] > 0 || g[5] > 0 ? path.roundRect(g[0], g[1], g[2], g[3], [{x: g[4], y: g[5]}]) : path.rect(g[0], g[1], g[2], g[3]);
      else if (op.name === 'circle' || op.name === 'ellipse') path.ellipse(g[0] + g[2] / 2, g[1] + g[3] / 2, g[2] / 2, g[3] / 2, 0, 0, 2 * Math.PI);
      else if (op.name === 'line') { path.moveTo(g[0], g[1]); path.lineTo(g[2], g[3]); }
      else if (op.name === 'path') path.addPath(new Path2D(g));
      else {
        for (let i = 0; i < g.length; i += 2) i ? path.lineTo(g[i], g[i + 1]) : path.moveTo(g[i], g[i + 1]);
        if (op.name === 'polygon') path.closePath();
      }
      if (op.fill !== 'none' && op.name !== 'line') {
        context.globalAlpha = op.alpha * op.fillOpacity;
        context.fillStyle = op.fill;
        context.fill(path, op.fillRule);
      }
      if (op.stroke !== 'none' && op.lineWidth > 0) {
        context.globalAlpha = op.alpha * op.strokeOpacity;
        context.strokeStyle = op.stroke;
        context.lineWidth = op.lineWidth;
        context.lineCap = op.lineCap;
        context.lineJoin = op.lineJoin;
        context.miterLimit = op.miterLimit;
        context.stroke(path);
      }
    }
    return context.getImageData(0, 0, drawing.w, drawing.h);
  };
  // One code only: after the first is found, blank it (quiet zone included) and
  // look again; a second code refuses. jsQR returns one code per call.
  const decode = data => {
    let found = jsQR(data.data, data.width, data.height, {inversionAttempts: 'dontInvert'}), light = 255;
    if (!found) {
      found = jsQR(data.data, data.width, data.height, {inversionAttempts: 'invertFirst'});
      light = 0;  // A light code on a dark ground.
    }
    if (!found || !found.location || typeof found.data !== 'string') return null;
    const corners = ['topLeftCorner', 'topRightCorner', 'bottomLeftCorner', 'bottomRightCorner'].map(k => found.location[k]);
    const xs = corners.map(p => p.x), ys = corners.map(p => p.y);
    const margin = Math.max(Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys)) / 4;
    const left = Math.max(0, Math.floor(Math.min(...xs) - margin)), right = Math.min(data.width, Math.ceil(Math.max(...xs) + margin));
    const top = Math.max(0, Math.floor(Math.min(...ys) - margin)), bottom = Math.min(data.height, Math.ceil(Math.max(...ys) + margin));
    if (!(right > left && bottom > top)) return null;
    const rest = new Uint8ClampedArray(data.data);
    for (let y = top; y < bottom; ++y) {
      for (let x = left; x < right; ++x) {
        const i = (y * data.width + x) * 4;
        rest[i] = rest[i + 1] = rest[i + 2] = light;
        rest[i + 3] = 255;
      }
    }
    if (jsQR(rest, data.width, data.height, {inversionAttempts: 'attemptBoth'})) return null;
    const value = found.data;
    return value && value.length <= LIMIT && !/[\s\p{C}\p{Z}]/u.test(value) ? value : null;
  };
  // What identifies the source without drawing it: the image URL, the canvas size.
  const source = () => kind === 'img' ? element.currentSrc : kind === 'canvas' ? element.width + 'x' + element.height : '';
  let tainted = false;
  const dirty = () => { tainted = true; };
  if (!window.navigation) throw 0;
  window.navigation.addEventListener('navigate', dirty);
  window.addEventListener('blur', dirty, true);
  document.addEventListener('visibilitychange', dirty, true);
  document.addEventListener('focusin', dirty, true);
  element.addEventListener('load', dirty, true);
  element.addEventListener('error', dirty, true);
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
    element.removeEventListener('load', dirty, true);
    element.removeEventListener('error', dirty, true);
    observer.disconnect();
  };
  const originalFocus = document.activeElement, origin = source();
  // check() holds the DOM checks; the content comparison is in same(), which the
  // read runs once through value().
  const check = () => performance.now() - created < 30000 && !tainted && isSecureContext && location.href === url && sameOrigin() &&
    document.hasFocus() && document.visibilityState === 'visible' && document.activeElement === originalFocus &&
    visible() && query(selector) === element && pointed() && source() === origin;
  let snapshot = null, drawing = null, decoded = null;
  try {
    if (!check() || !fitted()) throw 0;
    if (kind === 'svg') {
      drawing = shapes();
      decoded = drawing && decode(drawn(drawing));
    } else {
      snapshot = pixels(await originClean(painted()));
      decoded = snapshot && decode(snapshot);
    }
    if (typeof decoded !== 'string' || !check() || !fitted()) throw 0;
  } catch {
    dispose();
    throw 0;
  }
  // The same pixels as at the pin, or for an <svg> the same shapes, transforms and paint.
  const same = () => {
    try {
      if (!fitted()) return false;
      if (kind === 'svg') {
        const now = shapes();
        return now !== null && now.text === drawing.text;
      }
      // Not decoded again: any change after the pin, to another origin's pixels too, refuses here.
      const now = pixels(painted());
      if (!now || now.width !== snapshot.width || now.height !== snapshot.height) return false;
      const a = now.data, b = snapshot.data;
      for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return false;
      return true;
    } catch {
      return false;
    }
  };
  return {mode: 'read', kind: 'qr', check, dispose, value: () => same() ? decoded : null};
})