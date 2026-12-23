function(frameURL, topURL, shadowRootOf=null, owned=false) {
  __STYLE_GUARD__
  const frame = this, doc = document, parent = frame.parentElement;
  if (!(frame instanceof HTMLIFrameElement) || frame.getRootNode() !== doc) return null;
  const childWindow = frame.contentWindow;
  const source = frame.src;
  const attributes = ['src','srcdoc','sandbox','name'].map(k => frame.getAttribute(k));
  // A hosted card page may be POSTed into a named, initially blank iframe. The
  // browser ancestry/URL proof still attests the loaded document. Also retain
  // the unique merchant POST form (method post, target = the iframe's name,
  // action = the exact frame URL) rather than trusting a blank src. An iframe
  // with a src keeps the exact-src rule.
  // `owned`: the caller already proved that this iframe holds the card frame's
  // window (the extension's owner probe: a fresh nonce posted into each child
  // window, heard only by the card frame). A hosted card page that navigated
  // inside its iframe after load (a redirect to a session URL) then binds by
  // that proof, and its src need only be an HTTPS URL: the caller reports the
  // src's origin, and the broker accepts it only on the frame document's own
  // site (registrable domain). No src, or one that is not HTTPS, refuses here.
  // The prototype getters: a form control named action, method or target (or an
  // element named forms) must not hide the real values.
  const formGet = name => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, name).get;
  const formMethod = formGet('method'), formTarget = formGet('target'), formAction = formGet('action');
  const docForms = Object.getOwnPropertyDescriptor(Document.prototype, 'forms').get;
  function postForms() {
    const all = docForms.call(doc);
    if (!frame.name || all.length > 64) return [];
    return Array.from(all).filter(f => formMethod.call(f) === 'post' &&
      formTarget.call(f) === frame.name && formAction.call(f) === frameURL);
  }
  function secure(a) {
    try {
      return new URL(a).protocol === 'https:';
    } catch {
      return false;
    }
  }
  const posted = !owned && (source === '' || source === 'about:blank');
  const forms = posted ? postForms() : [];
  if (owned ? !secure(source) || !secure(frameURL) : posted ? forms.length !== 1 : source !== frameURL) return null;
  const post = forms[0], postParent = post?.parentElement;
  const postAttributes = post ? ['method','target','action'].map(k=>post.getAttribute(k)) : null;
  const ancestors = [];
  let view = window;
  for (let i=0;; ++i) {
    if (i >= 16 || view.location.origin !== window.top.location.origin) return null;
    const owner=view.frameElement;
    ancestors.push({view, doc:view.document, url:view.location.href,
      root:view.document.documentElement, owner, ownerParent:owner?.parentElement,
      attributes:owner ? ['src','srcdoc','sandbox','name'].map(k=>owner.getAttribute(k)) : null});
    if (view === view.top) break;
    view = view.parent;
  }
  function shown(node, owner) {
    for (let e=node, i=0; e !== null; e=drawnBy(e, shadowRootOf), ++i) {
      if (e === false || i >= 64) return false;
      const s=owner.defaultView.getComputedStyle(e);
      if (!supportedStyle(s, true, true) ||
          e.hasAttribute('inert')) return false;
    }
    return owner.visibilityState === 'visible';
  }
  return {node() { return frame; }, check(point) {
    if (!point || window.top.location.href !== topURL || !frame.isConnected ||
        frame.ownerDocument !== doc || frame.getRootNode() !== doc ||
        frame.parentElement !== parent || frame.contentWindow !== childWindow ||
        frame.src !== source || frame.hasAttribute('srcdoc') ||
        attributes.some((v,i) => frame.getAttribute(['src','srcdoc','sandbox','name'][i]) !== v) ||
        frame.clientWidth !== point.width || frame.clientHeight !== point.height ||
        !Number.isFinite(point.x) || !Number.isFinite(point.y) ||
        point.x < 0 || point.y < 0 || point.x >= point.width || point.y >= point.height) return false;
    if (posted && (!post.isConnected || post.ownerDocument !== doc ||
        post.getRootNode() !== doc || post.parentElement !== postParent ||
        postAttributes.some((v,i)=>post.getAttribute(['method','target','action'][i]) !== v) ||
        postForms().length !== 1 || postForms()[0] !== post)) return false;
    for (const a of ancestors) {
      if (a.view.document !== a.doc || a.doc.documentElement !== a.root ||
          a.view.location.href !== a.url || a.view.frameElement !== a.owner) return false;
      if (a.owner && (a.owner.parentElement !== a.ownerParent ||
          a.attributes.some((v,i)=>a.owner.getAttribute(['src','srcdoc','sandbox','name'][i]) !== v))) return false;
    }
    let ownerFrame=frame, x=point.x, y=point.y;
    for (const a of ancestors) {
      if (!ownerFrame || !shown(ownerFrame,a.doc) || !ownerFrame.offsetWidth || !ownerFrame.offsetHeight) return false;
      const box=ownerFrame.getBoundingClientRect();
      x=box.left+(ownerFrame.clientLeft+x)*box.width/ownerFrame.offsetWidth;
      y=box.top+(ownerFrame.clientTop+y)*box.height/ownerFrame.offsetHeight;
      if (a.doc.elementFromPoint(x,y) !== ownerFrame) return false;
      if (a.view === a.view.top) return {x,y,rootX:x+a.view.scrollX,rootY:y+a.view.scrollY};
      ownerFrame=a.owner;
    }
    return false;
  }};
}