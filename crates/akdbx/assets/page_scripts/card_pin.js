(selector, field, frameURL, topURL, crossOrigin=false, identity=false, purpose=false, allowOff=false, shadowRootOf=null) => {
  __STYLE_GUARD__
  const RULES = __FIELD_RULES__;
  const matches = document.querySelectorAll(selector);
  if (matches.length !== 1) return null;
  const el = matches[0], doc = document, form = el.form, parent = el.parentElement;
  const input = el instanceof HTMLInputElement;
  const select = el instanceof HTMLSelectElement;
  const textarea = identity && field === 'street-address' && el instanceof HTMLTextAreaElement;
  // A card expiry month or year in a custom dropdown, with an explicit field
  // purpose: a type=button <button> or a role=combobox element that opens one
  // listbox, named by aria-controls or aria-owns, of role=option choices.
  function ariaList() {
    if (identity || crossOrigin || purpose !== field || !['cc-exp-month','cc-exp-year'].includes(field) ||
        input || select || !(el instanceof HTMLElement)) return null;
    const role = el.getAttribute('role'), popup = (el.getAttribute('aria-haspopup') || '').toLowerCase();
    if (el instanceof HTMLButtonElement ? el.type !== 'button' || role !== null && role !== 'combobox' :
        role !== 'combobox') return null;
    // A combobox may also say aria-haspopup="true" (Microsoft's card form). The
    // list it owns must then not be anything but a listbox (a menu refuses), and
    // the fill still accepts only a role=listbox list.
    if (role === 'combobox' ? el.hasAttribute('aria-haspopup') && popup !== 'listbox' && popup !== 'true' :
        popup !== 'listbox') return null;
    // A click must not also follow a link, submit a form or activate a label.
    if (el.parentElement?.closest('a[href],button,label,summary') ||
        el.getAttribute('aria-disabled') === 'true' || el.closest('[inert]')) return null;
    const owned = ['aria-controls','aria-owns'].filter(a => el.hasAttribute(a)).map(a => el.getAttribute(a).trim());
    if (!owned.length || owned.some(n => !/^[^\t\n\f\r ]+$/.test(n)) || new Set(owned).size !== 1) return null;
    const list = popup === 'true' ? doc.getElementById(owned[0]) : null;
    if (list && list.getAttribute('role') !== 'listbox') return null;
    return owned[0];
  }
  const listId = ariaList(), aria = listId !== null;
  const birth = identity && RULES.BDAY.includes(field);
  const segment = birth && RULES.birthSegment(el, field);
  if (!input && !select && !textarea && !aria && !segment) return null;
  const type = el.type, autocomplete = el.getAttribute('autocomplete');
  if ((purpose !== false || segment) && purpose !== field) return null;
  // The shared field rule (field_rules): the element type the detail needs, then
  // the autocomplete token in the HTML grammar, or the purpose the agent named
  // after it checked the page (no token or `on`; `off` only with its own flag).
  // A custom dropdown's element type is checked above (ariaList).
  const kind = identity ? 'identity' : 'card';
  const wrong = aria ? RULES.token(el, kind, field, purpose === field, allowOff) :
    RULES.purpose(el, kind, field, purpose === field, allowOff);
  if (wrong) return null;
  const proto = input || segment ? HTMLInputElement.prototype :
    textarea ? HTMLTextAreaElement.prototype : HTMLSelectElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
  const getter = Object.getOwnPropertyDescriptor(proto, 'value').get;
  const selectIndex = identity && select && Object.getOwnPropertyDescriptor(proto, 'selectedIndex');
  const binding = birth && RULES.birthBinding(el, field);
  // Never replace an existing or partly typed date. A number or date input
  // can have an empty value while the browser is editing an invalid number.
  const placeholder = segment && el.textContent;
  const valueText = birth && el.getAttribute('aria-valuetext');
  const hint = {'bday-day':'dd','bday-month':'mm','bday-year':'yyyy'}[field];
  const emptyHint = text => ['empty', hint].includes(text.trim().toLowerCase());
  // For a cleared native input the value attribute can still set the
  // step base. Bind that attribute only until the write starts.
  const stepBase = birth && input ? el.getAttribute('value') : null;
  function empty() {
    if (el.hasAttribute('aria-valuenow') || el.getAttribute('aria-valuetext') !== valueText ||
        valueText && !emptyHint(valueText)) return false;
    if (!segment) return getter.call(el) === '' && !el.validity.badInput && el.getAttribute('value') === stepBase;
    return el.textContent === placeholder && ['', hint].includes(placeholder.trim().toLowerCase());
  }
  if (birth && (crossOrigin || binding === null || !empty())) return null;
  function birthValue(value) {
    const pattern = {'bday-day': /^(0[1-9]|[12][0-9]|3[01])$/, 'bday-month': /^(0[1-9]|1[0-2])$/,
                     'bday-year': /^(?!0000)[0-9]{4}$/, bday: /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/}[field];
    if (typeof value !== 'string' || !pattern.test(value) || !empty()) return null;
    const actual = type === 'number' ? String(Number(value)) : value;
    // Check native calendar/range/step constraints without writing into the page.
    const probe = doc.createElement('input');
    probe.type = field === 'bday' ? 'date' : 'number';
    if (type === probe.type && stepBase !== null) probe.defaultValue = stepBase;
    probe.min = el.min || '';
    probe.max = el.max || '';
    probe.step = el.step || '';
    setter.call(probe, actual);
    if (getter.call(probe) !== actual || !probe.validity.valid || input && actual.length < el.minLength) return null;
    // ARIA bounds do not establish a native step base.
    probe.step = 'any';
    probe.min = el.getAttribute('aria-valuemin') || '';
    probe.max = el.getAttribute('aria-valuemax') || '';
    if (!probe.validity.valid) return null;
    if (el.hasAttribute('pattern') && ['tel','text'].includes(type)) {
      probe.type = type;
      probe.pattern = el.pattern;
      if (probe.validity.patternMismatch) return null;
    }
    return actual;
  }
  let segmentWritten = false;
  // A segmented editor can advance focus as it consumes the entire part.
  // The original node and selector must still match and no second write follows.
  const focused = () => doc.activeElement === el || segmentWritten &&
    doc.activeElement?.parentElement === parent && doc.activeElement.getAttribute('role') === 'spinbutton';
  async function insertSegment(value) {
    const event = new InputEvent('beforeinput', {inputType:'insertText', data:value, bubbles:true, cancelable:true});
    if (el.dispatchEvent(event)) return 'uncertain';
    segmentWritten = true;
    // The widget owns its state. Never paint the text or set an ARIA value.
    await pause();
    const shown = el.textContent.trim(), now = el.getAttribute('aria-valuenow');
    const spoken = el.getAttribute('aria-valuetext');
    if (spoken !== null && (!spoken.trim() || emptyHint(spoken))) return 'uncertain';
    const same = text => (text === value || text === String(Number(value)));
    return valid() && same(shown) && same(now) ? 'filled' : 'uncertain';
  }
  // The shared style guard (card_processor.styleChain) on the node and every element that draws it.
  function shown(node, owner, forbidTransform=false) {
    return styleChain(node, owner, forbidTransform, shadowRootOf) === true &&
      owner.visibilityState === 'visible' && !node.closest('[inert]');
  }
  function exposed(node, owner) {
    const rect = node.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0 || !shown(node, owner)) return false;
    const hit = owner.elementFromPoint(rect.left + rect.width/2, rect.top + rect.height/2);
    // A dropdown button's own text and icon are part of it.
    return hit === node || aria && node === el && ownPart(hit);
  }
  function valid() {
    if (!isSecureContext || location.href !== frameURL || (!crossOrigin && window.top.location.href !== topURL) ||
        !el.isConnected || el.ownerDocument !== doc || el.getRootNode() !== doc ||
        el.form !== form || el.parentElement !== parent ||
        el.type !== type || el.getAttribute('autocomplete') !== autocomplete ||
        (birth && RULES.birthBinding(el, field) !== binding) ||
        (aria && ariaList() !== listId) ||
        el.disabled || el.matches(':disabled') || el.readOnly || el.hidden || el.closest('[inert]') ||
        document.querySelectorAll(selector).length !== 1 || document.querySelector(selector) !== el ||
        document.visibilityState !== 'visible') return false;
    if (identity && (!doc.hasFocus() || !focused() || (select && el.multiple))) return false;
    if (!exposed(el, doc)) return false;
    // A cross-origin card frame cannot inspect its parents. The retained
    // merchant-side guard and browser frame ancestry supply that check.
    const rect = el.getBoundingClientRect();
    let x = rect.left + rect.width/2, y = rect.top + rect.height/2;
    const point={x,y,width:innerWidth,height:innerHeight,rootX:x+scrollX,rootY:y+scrollY};
    if (crossOrigin) return point;
    let view = window;
    for (let i = 0; view !== view.top; ++i) {
      const frame = view.frameElement, owner = view.parent.document;
      if (i >= 16 || !frame || !shown(frame, owner, true) || !frame.offsetWidth || !frame.offsetHeight) return false;
      const box = frame.getBoundingClientRect();
      x = box.left + (frame.clientLeft + x) * box.width / frame.offsetWidth;
      y = box.top + (frame.clientTop + y) * box.height / frame.offsetHeight;
      if (owner.elementFromPoint(x,y) !== frame) return false;
      view = view.parent;
    }
    return {...point,rootX:x+window.top.scrollX,rootY:y+window.top.scrollY};
  }
  // Elements inside the dropdown button, never an embedded document.
  function ownPart(node) {
    return node instanceof Element && node !== el && el.contains(node) &&
      !node.closest('iframe,frame,object,embed') && node.getRootNode() === doc;
  }
  const text = node => (node.textContent || '').replace(/\s+/g, ' ').trim();
  const pause = () => new Promise(resolve => setTimeout(resolve, 25));
  // The open listbox's enabled choices, or null while it has none.
  function ariaOptions() {
    const list = doc.getElementById(listId);
    if (!list || list.getAttribute('role') !== 'listbox' || list.getRootNode() !== doc ||
        doc.querySelectorAll('#' + CSS.escape(listId)).length !== 1 || list.contains(el) || el.contains(list) ||
        list.closest('[hidden],[inert]')) return null;
    const options = Array.from(list.querySelectorAll('[role="option"]')).filter(o =>
      o.closest('[role="listbox"]') === list && o.getAttribute('aria-disabled') !== 'true' &&
      !o.closest('[hidden],[inert]') && !(o.disabled === true));
    return options.length ? options : null;
  }
  // An option's visible text and its value attributes.
  const names = o => [text(o), o.getAttribute('data-value'), o.getAttribute('value')]
    .filter(v => v !== null).map(v => v.trim()).filter(v => v !== '');
  const MONTHS = ['january','february','march','april','may','june','july','august','september','october',
                  'november','december'];
  // The visible text names the saved value. A value attribute counts only when
  // the text is that month's English name: a list that shows names may count
  // its values from 0, so a value alone could name another month.
  function matching(o, forms) {
    const shown = text(o);
    if (forms.includes(shown)) return true;
    const name = field === 'cc-exp-month' ? MONTHS[Number(forms[0]) - 1] : null;
    const label = shown.toLowerCase().replace(/\.$/, '');
    return name !== null && (label === name || label === name.slice(0, 3)) &&
      names(o).slice(1).some(v => forms.includes(v));
  }
  // Open the dropdown, choose the one option that names the saved month or
  // year, and confirm the choice. No keys are sent; the value is never typed.
  async function choose(value, maxAgeMs) {
    const forms = field === 'cc-exp-month' ?
      (/^(0[1-9]|1[0-2])$/.test(value) ? [value, String(Number(value))] : null) :
      /^[0-9]{4}$/.test(value) ? [value, value.slice(2)] : /^[0-9]{2}$/.test(value) ? ['20' + value, value] : null;
    if (!forms) return 'refused';
    const late = () => performance.now() - pinnedAt >= Math.min(30000, maxAgeMs);
    const opened = el.getAttribute('aria-expanded') !== 'true';
    // A refusal leaves the selection as it was: it only closes what it opened.
    const refuse = () => {
      try {
        if (opened && el.isConnected && el.getAttribute('aria-expanded') === 'true') el.click();
      } catch {
        // The selection did not change.
      }
      return 'refused';
    };
    if (opened) el.click();
    let options = null;
    for (let i = 0; i < 24 && options === null; ++i) {
      await pause();
      if (late() || !valid()) return refuse();
      options = ariaOptions();
    }
    if (options === null) return refuse();
    const matches = options.filter(o => matching(o, forms));
    if (matches.length !== 1) return refuse();
    // Confirm only with what named the saved value: the visible text, and a value
    // attribute only when it names it too (never a stale label equal to another value).
    const option = matches[0], chosen = [text(option), ...names(option).slice(1).filter(n => forms.includes(n))];
    if (option.closest('a[href],label,summary,input,select,textarea,button:not([type="button" i])') ||
        option.querySelector('a[href],input,select,textarea,button,iframe,frame,object,embed') ||
        late() || !valid() || ariaOptions()?.includes(option) !== true) return refuse();
    option.click();
    // The button (or its label inside it, beside an icon) shows the choice, or
    // the option stays selected.
    for (let i = 0; i < 24; ++i) {
      if (!el.isConnected) return 'uncertain';
      // The button's own value attributes never confirm: they may be stale.
      const shows = [el, ...el.querySelectorAll('*')].some(n => chosen.includes(text(n)));
      if (shows || option.isConnected && option.getAttribute('aria-selected') === 'true') return 'filled';
      await pause();
    }
    return 'uncertain';
  }
  if (!valid()) return null;
  const pinnedAt = performance.now();
  return {node() { return el; },geometry() { return valid() || null; },
  // A hit can land on the segment's text or the dropdown button's text or icon.
  part(node) {
    const element = node instanceof Text ? node.parentElement : node;
    return segment && node instanceof Text && element === el ||
      aria && (node instanceof Text && element === el || ownPart(element));
  },
  fill(value, maxAgeMs, notifyPage) {
    if (performance.now() - pinnedAt >= Math.min(30000, maxAgeMs) || !valid()) return 'refused';
    if (aria) return choose(value, maxAgeMs);
    if (identity && field === 'tel-national' &&
        (typeof value !== 'string' || !/^[0-9]{4,14}$/.test(value))) return 'refused';
    if (birth) {
      value = birthValue(value);
      if (value === null || performance.now() - pinnedAt >= Math.min(30000, maxAgeMs)) return 'refused';
      if (segment) return notifyPage === true ? insertSegment(value) : 'refused';
    }
    if (identity && input && value.includes('\n')) return 'refused';
    if ((input || textarea) && el.maxLength >= 0 && value.length > el.maxLength) return 'refused';
    let actual = value, option;
    if (select) {
      const options = Array.from(el.options).filter(o => !o.disabled && !o.parentElement.disabled &&
        (o.value === value || field === 'cc-exp-month' && /^[0-9]{1,2}$/.test(o.value) && Number(o.value) === Number(value)));
      if (options.length !== 1) return 'refused';
      option = options[0];
      actual = option.value;
    }
    if (performance.now() - pinnedAt >= Math.min(30000, maxAgeMs)) return 'refused';
    if (selectIndex) {
      selectIndex.set.call(el, option.index);
    } else {
      setter.call(el, actual);
    }
    if (identity) {
      const retained = () => getter.call(el) === actual && (!birth || el.validity.valid) &&
        (!selectIndex || el.options[el.selectedIndex] === option);
      if (notifyPage === true) {
        el.dispatchEvent(new Event('input', {bubbles:true}));
        if (!valid() || !retained()) return 'uncertain';
        el.dispatchEvent(new Event('change', {bubbles:true}));
        if (!valid()) return 'uncertain';
      }
      return retained() ? 'filled' : 'uncertain';
    }
    el.dispatchEvent(new Event('input', {bubbles:true}));
    el.dispatchEvent(new Event('change', {bubbles:true}));
    const accepted=getter.call(el);
    // Secured fields may format grouping spaces during their input handler.
    // Accept only an equivalent number/expiry; other edits remain uncertain.
    const equivalent=crossOrigin && ['cc-number','cc-exp'].includes(field) &&
      accepted.replace(/\s/g,'') === actual.replace(/\s/g,'');
    return accepted === actual || equivalent ? 'filled' : 'uncertain';
  }};
}