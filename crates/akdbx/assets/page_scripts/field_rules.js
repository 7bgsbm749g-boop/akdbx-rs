(() => {
  const attribute = Element.prototype.getAttribute;
  const CARD = __CARD_FIELDS__, IDENTITY = __IDENTITY_FIELDS__, BDAY = __BDAY_FIELDS__;
  const CONTACT = ['home','work','mobile','fax','pager'];
  // The element type each detail needs. A custom dropdown (an ARIA combobox for
  // an expiry month or year) is checked by the card pin itself.
  function fits(el, kind, field) {
    const input = el instanceof HTMLInputElement, type = input ? el.type : '';
    const select = el instanceof HTMLSelectElement && !el.multiple;
    if (kind === 'username') return input && ['text','email'].includes(type);
    if (kind === 'password') return input && type === 'password';
    if (kind === 'card') return input ? ['text','tel','password'].includes(type) :
      select && ['cc-exp-month','cc-exp-year'].includes(field);
    if (kind === 'identity' && BDAY.includes(field)) return input ?
      (field === 'bday' ? ['date','text'] : ['number','text','tel']).includes(type) : birthSegment(el, field);
    if (kind === 'identity') return input ? type === 'text' || type === 'email' && field === 'email' ||
      type === 'tel' && ['tel','tel-national'].includes(field) :
      select ? ['country','country-name','address-level1'].includes(field) :
      el instanceof HTMLTextAreaElement && field === 'street-address';
    if (kind === 'code') return input &&
      (field === 'one-time-code' ? ['text','tel','number','password'] : ['text','url']).includes(type);
    return false;
  }
  // The autocomplete tokens as HTML splits them (ASCII case-insensitive), or null when too long.
  function tokens(el) {
    const raw = attribute.call(el, 'autocomplete') || '';
    if (raw.length > 4096) return null;
    return raw.replace(/[A-Z]/g, c => c.toLowerCase()).match(/[^\t\n\f\r ]+/g) || [];
  }
  // null when the field's own token names this detail; else the reason.
  function named(list, kind, field, attested) {
    const rest = list.slice();
    if (rest[0]?.startsWith('section-')) rest.shift();
    if (kind === 'card' ? rest[0] === 'billing' : ['shipping','billing'].includes(rest[0])) rest.shift();
    if (kind === 'identity' && ['tel','tel-national','email'].includes(field) && CONTACT.includes(rest[0])) rest.shift();
    if (['username','password'].includes(kind) && rest[rest.length - 1] === 'webauthn') rest.pop();
    if (rest.length !== 1) return 'token-conflict';
    const wanted = kind === 'username' ? ['username'] : kind === 'password' ?
      (attested ? [attested] : ['current-password','new-password']) : [field];
    return wanted.includes(rest[0]) ? null : 'token-conflict';
  }
  // kind: username, password, card, identity or code. attested: the purpose that
  // the agent or the user named (a password purpose names its token), or false.
  function purpose(el, kind, field, attested=false, allowOff=false) {
    if (!fits(el, kind, field)) return 'field-kind';
    if (kind === 'identity' && BDAY.includes(field) && !(el instanceof HTMLInputElement) && !attested)
      return 'token-missing';
    const wrong = token(el, kind, field, attested, allowOff);
    if (!wrong && kind === 'identity' && BDAY.includes(field) && birthBinding(el, field) === null) return 'field-kind';
    return wrong;
  }
  // A segmented editor receives one beforeinput event. An ARIA role alone
  // does not make a display, a hidden backing input or a wrapper editable.
  function birthSegment(el, field) {
    return field !== 'bday' && (el instanceof HTMLSpanElement || el instanceof HTMLDivElement) &&
      el.getAttribute('role') === 'spinbutton' && el.inputMode === 'numeric' &&
      el.hasAttribute('contenteditable') && el.isContentEditable && !el.parentElement?.isContentEditable &&
      !el.childElementCount && !el.closest('button,a[href],label');
  }
  function birthLabels(el) {
    const labels = [attribute.call(el, 'aria-label')];
    const refs = (attribute.call(el, 'aria-labelledby') || '').match(/\S+/g) || [];
    if (refs.length > 8) return null;
    for (const id of refs) {
      const matches = el.ownerDocument.querySelectorAll('#' + CSS.escape(id));
      if (matches.length !== 1) return null;
      // A segment can reference its own aria-label and the group's label.
      // Its changing text is a value and must never stand in for a label.
      const ref = matches[0];
      if (ref === el) {
        if (!labels[0]) return null;
        labels.push(labels[0]);
      } else {
        // Only a plain text label can stand on its own. An image, a form
        // control or a descendant can supply a different accessible name.
        if (ref.childElementCount || 'value' in ref || ref.isContentEditable || !ref.textContent.trim() ||
            ref.matches('[aria-label],[aria-labelledby],[alt]')) return null;
        labels.push(ref.textContent);
      }
    }
    return labels;
  }
  // Without a token the caller verifies that this is a birth date. A split
  // field must still name its own part. Never infer it from position or width.
  // Keep the evidence in the isolated world to detect a relabelled field.
  function birthBinding(el, field) {
    const attr = key => attribute.call(el, key);
    const role = attr('role');
    if (!fits(el, 'identity', field) || role && role !== 'textbox' && !(role === 'spinbutton' && field !== 'bday') ||
        el.closest('[aria-hidden="true" i],[aria-disabled="true" i],[aria-readonly="true" i],[hidden],[disabled],[readonly]'))
      return null;
    const labels = birthLabels(el);
    if (!labels || el.labels?.length > 8) return null;
    const spinRefs = el instanceof HTMLInputElement && el.type === 'text' && role === 'spinbutton' &&
      labels.length > 1 ? labels.slice(1) : null;
    // Only native inputs can take a name from a placeholder. A generic
    // editable segment needs its own accessible part label.
    if (el instanceof HTMLInputElement) {
      labels.push(...Array.from(el.labels || [], label => label.textContent));
      if (!labels.some(label => label?.trim())) labels.push(attr('title'));
      labels.push(attr('placeholder'));
    }
    // A presentation wrapper can sit between the part and the named date
    // group. Bind the nearest name without interpreting unrelated headings.
    const groups = 'fieldset,[role~=group i]';
    let context = [], dateGroup = null;
    for (let group = el.closest(groups), n = 0; group; group = group.parentElement?.closest(groups)) {
      if (++n > 8) return null;
      context = birthLabels(group);
      if (!context) return null;
      if (group instanceof HTMLFieldSetElement) context.push(group.querySelector(':scope > legend')?.textContent);
      const names = context.filter(label => label?.trim());
      if (!names.length) continue;
      // A shared "Date" label names the widget, not its purpose. Look
      // through it so it cannot hide an outer expiry or validity label.
      if (spinRefs && names.length === 1 && /^date$/i.test(names[0].trim())) {
        if (dateGroup || names[0].length > 256) return null;
        dateGroup = [context, attribute.call(group, 'aria-labelledby')];
        context = [];
        continue;
      }
      break;
    }
    // Do not guess where a period of validity starts or ends. Reject
    // the cue itself, even alongside a matching autocomplete token.
    if ([...labels, ...context].some(label => label &&
        (label.length > 256 || /\b(expir\w*|valid)\b/i.test(label)))) return null;
    const part = field === 'bday' ? 'date' : field.slice(5);
    const parts = {day:'day', dd:'day', month:'month', mm:'month', year:'year', yyyy:'year'};
    const named = el instanceof HTMLInputElement && token(el, 'identity', field) === null;
    // The token or verified purpose is still required. The references
    // themselves must name exactly one part, with an optional Date prefix.
    const words = spinRefs && spinRefs.map(label => label.trim().toLowerCase().replace(/\s+/g, ' '));
    if (words && new Set(words).size !== words.length) return null;
    const name = words && words.join(' ');
    // Keep the ordinary token rules for localized or ungrouped inputs.
    const prefixed = name === 'date ' + part;
    const shared = dateGroup ? !named || name === part || prefixed :
      prefixed && context.some(label => label?.trim());
    if (shared) {
      if (name !== part && !prefixed) return null;
      // A referenced <label for> is one source. A second label or title
      // could describe a different date even when both mention this part.
      const ids = attr('aria-labelledby').match(/\S+/g);
      if (labels[0]?.trim() || attr('title')?.trim() ||
          Array.from(el.labels).some(label => !ids.includes(label.id))) return null;
    }
    // On a segment aria-labelledby takes precedence. An aria-label must
    // agree, but it can identify the part only if the references include it.
    const referenced = !(el instanceof HTMLInputElement) && attr('aria-labelledby')?.trim();
    let identified = shared || el.type === 'date';
    const checks = shared ? [attr('placeholder')] : labels;
    for (const [index, label] of checks.entries()) {
      if (!label) continue;
      const text = label.trim().toLowerCase().replace(/\s+/g, ' ').replace(/[\s,*:]+$/, '');
      const detail = text.replace(/\b(date of birth|birth date|birthday|dob)\b/, '')
        .replace(/^birth | of birth$/g, '').replace(/^[ ,:-]+|[ ,:-]+$/g, '');
      if (!detail || detail === 'yyyy-mm-dd' && part === 'date') {
        if (part === 'date' && text) identified = true;
      } else if (Object.hasOwn(parts, detail) && parts[detail] === part) {
        if (!referenced || index > 0) identified = true;
      } else if (shared || !named || /\b(day|month|year|dd|mm|yy|yyyy)\b/.test(text)) return null;
    }
    if (!named && !identified) return null;
    if ((shared || !named) && part !== 'date' && context.some(label => label &&
        !/^(date of birth|birth date|birthday|dob)(?:\s+\(required\))?[\s:*]*$/i.test(label.trim()))) return null;
    return JSON.stringify([labels, context, dateGroup, ...['id','name','role','aria-labelledby','contenteditable','inputmode',
      'min','max','step','aria-valuemin','aria-valuemax','minlength','maxlength','pattern'].map(attr)]);
  }
  // The autocomplete part of purpose(): also for a custom dropdown, whose element
  // type the card pin checks itself.
  function token(el, kind, field, attested=false, allowOff=false) {
    if (kind === 'code') return null;  // A code field takes any autocomplete value.
    const list = tokens(el);
    if (list === null) return 'token-conflict';
    // A national phone pin always needs the field's own token, even with an attested purpose.
    if (kind === 'identity' && field === 'tel-national') attested = false;
    if (list.length === 0 || list.length === 1 && list[0] === 'on') return attested ? null : 'token-missing';
    if (list.length === 1 && list[0] === 'off') return attested && allowOff === true ? null : 'token-off';
    // A name on card is also marked with the generic full-name token.
    if (attested && kind === 'card' && field === 'cc-name' && list.length === 1 && list[0] === 'name') return null;
    return named(list, kind, field, kind === 'password' ? attested : false);
  }
  // The field's own state. view: true for a pin (the field must be in the
  // viewport); false for the popup's fields, which may be anywhere on the page
  // (a page may scroll an inner box). page: false when the caller checks the
  // page's visibility itself and wants the field's own reasons too.
  function shown(el, view=true, page=true) {
    const doc = el.ownerDocument, win = doc.defaultView;
    if (!el.isConnected) return 'selector-none';
    if (page && doc.visibilityState !== 'visible') return 'page-focus';
    if (el.disabled || el.matches(':disabled') || el.readOnly || el.closest('[inert]')) return 'field-disabled';
    const r = el.getBoundingClientRect(), s = win.getComputedStyle(el);
    if (el.hidden || !el.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}) ||
        !(r.width > 0 && r.height > 0) || s.visibility !== 'visible' || s.display === 'none' ||
        Number(s.opacity) === 0) return 'field-hidden';
    const out = view && (r.bottom <= 0 || r.right <= 0 || r.top >= win.innerHeight || r.left >= win.innerWidth);
    return out ? 'field-offscreen' : null;
  }
  // The detail a field's own token names, for the popup: {kind, field} or null.
  function detail(el) {
    const list = tokens(el);
    const last = list && list[list.length - 1] === 'webauthn' ? list[list.length - 2] : list?.[list.length - 1];
    if (!last) return null;
    if (CARD.includes(last)) return purpose(el, 'card', last) ? null : {kind: 'card', field: last};
    if (IDENTITY.includes(last)) return purpose(el, 'identity', last) ? null : {kind: 'identity', field: last};
    if (last === 'username') return purpose(el, 'username', last) ? null : {kind: 'username', field: last};
    if (['current-password','new-password'].includes(last)) {
      return purpose(el, 'password', last) ? null : {kind: 'password', field: last};
    }
    return null;
  }
  return Object.freeze({CARD, IDENTITY, BDAY, birthBinding, birthSegment, fits, tokens, named, purpose, token, shown, detail});
})()