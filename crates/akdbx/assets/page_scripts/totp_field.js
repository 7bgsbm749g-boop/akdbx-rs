(function(e, digits = null) {
  const attribute = Element.prototype.getAttribute;
  if (!(e instanceof HTMLInputElement) || !['text','tel','number','password'].includes(e.type)) return false;
  const ac = (attribute.call(e, 'autocomplete') || '').trim().toLowerCase();
  const tokens = ac.split(/[\t\n\f\r ]+/).filter(Boolean);
  if (tokens[0]?.startsWith('section-')) tokens.shift();
  if (tokens.length && !(tokens.length === 1 && ['one-time-code','on','off'].includes(tokens[0]))) return false;
  const hints = ['id','name','aria-label'].map(k => attribute.call(e, k) || '');
  if (hints.some(h => /(?:credit.?card|card[-_ ]?(?:number|holder|expir|security|verification|cvc|cvv)|cc[-_ ]?(?:name|number|csc|cvc|cvv|exp)|(?:^|[^a-z0-9])(?:cvc|cvv|csc)2?(?:$|[^a-z0-9]))/i.test(h) ||
      /password/i.test(h) && !/(?:one[-_ ]?time|totp|otp)/i.test(h))) return false;
  // Only a decimal whole-code format. Unsupported constraints fail closed.
  if (['min','max','step'].some(k => e.hasAttribute(k)) ||
      !['','numeric','decimal','tel'].includes(e.inputMode)) return false;
  if (digits === null) return true;
  if (![6,8].includes(digits)) return false;
  const pattern = attribute.call(e, 'pattern');
  if ((e.maxLength >= 0 && e.maxLength < digits) || e.minLength > digits) return false;
  if (pattern !== null) {
    // Do not evaluate arbitrary page patterns against a secret or support split codes.
    // HTML matches a pattern as ^(?:pattern)$ (v flag), so a top-level alternative
    // that is exactly a whole-code digit pattern, alone or in one group, admits the
    // code whatever the other alternatives are (GitHub: a TOTP or a recovery code).
    // The pattern is only parsed; anything this parser cannot split refuses.
    if (pattern.length > 128) return false;
    const branches = [];
    let start = 0, depth = 0, classes = 0;
    for (let i = 0; i < pattern.length; i++) {
      const c = pattern[i];
      if (c === '\\') {
        // Backreferences (\1-\9, \k<name>) outside a class refuse.
        if (++i >= pattern.length || !classes && /[1-9k]/.test(pattern[i])) return false;
      } else if (classes) {
        // v-flag classes nest: [[a-z]--[aeiou]].
        if (c === '[') classes++;
        else if (c === ']') classes--;
      } else if (c === '[') classes = 1;
      else if (c === ']') return false;
      else if (c === '(') {
        // One group level, plain or (?:...); lookarounds, named groups and modifiers refuse.
        if (depth++ || pattern[i + 1] === '?' && pattern[i + 2] !== ':') return false;
      } else if (c === ')') {
        if (!depth--) return false;
      } else if (c === '|' && !depth) {
        branches.push(pattern.slice(start, i));
        start = i + 1;
      }
    }
    if (depth || classes) return false;
    branches.push(pattern.slice(start));
    if (!branches.some(branch => {
      const group = /^\((?:\?:)?([^()]*)\)$/.exec(branch);
      const match = /^(?:\\d|\[0-9\])(?:\+|\{(6|8)(?:,(6|8))?\})$/.exec(group ? group[1] : branch);
      return match && !(match[1] && (digits < +match[1] || digits > +(match[2] || match[1])));
    })) return false;
  }
  return true;
})