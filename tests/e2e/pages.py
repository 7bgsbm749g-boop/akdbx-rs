"""The synthetic web pages, by host name and path."""
import json
from pathlib import Path

STRIPE = 'https://js.stripe.com/v3/elements-inner-card-fedcba9876543210fedcba9876543210.html#componentName=card'
HOSTS = ('login.example.test', 'auth.example.test', 'evil.example.net', 'js.stripe.com')
STYLE = ('<!doctype html><meta charset="utf-8"><style>body{margin:0}'
         'input,select{display:block;width:220px;height:24px;margin:4px}iframe{border:0}</style>')
EVENTS = "<script>window.events = []; document.addEventListener('input', e => events.push(e.target.id));</script>"

LOGIN = STYLE + '''<form onsubmit="return false"><input id="username" autocomplete="username">
<input id="password" type="password" autocomplete="current-password"><input id="other" type="password"></form>''' + EVENTS
PAGES = {
    '/empty': STYLE,
    '/login': LOGIN,
    '/hidden': LOGIN.replace('id="password"', 'id="password" style="opacity:0"'),
    '/framed': STYLE + '<iframe id="frame" src="https://auth.example.test/login" width="400" height="200"></iframe>',
    '/foreign': STYLE + '<iframe id="frame" src="https://evil.example.net/login" width="400" height="200"></iframe>',
    '/code': STYLE + '<input id="code" autocomplete="one-time-code" inputmode="numeric" maxlength="6"><input id="other">',
    '/signup': STYLE + '''<form onsubmit="return false"><input id="username" autocomplete="username">
<input id="new" type="password" autocomplete="new-password"><input id="again" type="password" autocomplete="new-password">
</form>''' + EVENTS,
    '/card': STYLE + '''<input id="number" autocomplete="cc-number"><input id="name" autocomplete="cc-name">
<input id="expiry" autocomplete="cc-exp"><input id="csc" autocomplete="cc-csc"><input id="plain">''' + EVENTS,
    '/shop': STYLE + f'<iframe id="frame" name="__privateStripeFrame5551" src="{STRIPE}" width="400" height="200"></iframe>',
    '/foreign-card': STYLE + '<iframe id="frame" src="https://evil.example.net/card" width="400" height="200"></iframe>',
    '/address': STYLE + '''<input id="given" autocomplete="given-name"><input id="line1" autocomplete="address-line1">
<input id="postal" autocomplete="postal-code"><input id="email" autocomplete="email">''' + EVENTS,
    '/key': STYLE + '<code id="key" tabindex="0">MFRG GZDF MZTW Q2LK NNWG 23TB MFRG GZDF</code>',
    '/secret': STYLE + '<code id="secret" tabindex="0">synthetic-shown-once-0123456789abcdef</code>',
}
CARD_FRAME = STYLE + '''<form><input name="cardnumber" id="n" autocomplete="cc-number"><input name="exp-date" id="e"
autocomplete="cc-exp" placeholder="MM / YY"><input name="cvc" id="c" autocomplete="cc-csc"></form>'''


def setup_code():
    """A page with the picture of an authenticator setup code."""
    rows = json.loads((Path(__file__).resolve().parents[1] / 'synthetic_qr.json').read_text('utf-8'))['rows']
    path = ''.join(f'M{x} {y}h1v1h-1z' for y, row in enumerate(rows) for x, dot in enumerate(row) if dot == '1')
    return STYLE + (f'<svg id="picture" tabindex="0" width="{6 * len(rows)}" height="{6 * len(rows)}" '
                    f'viewBox="0 0 {len(rows)} {len(rows)}" shape-rendering="crispEdges" style="display:block">'
                    f'<rect width="100%" height="100%" fill="#fff"/><path d="{path}"/></svg>')


def page(host, path):
    """The content type and the bytes of a page, or None."""
    if host.split(':')[0] == 'js.stripe.com':
        text = CARD_FRAME if path.startswith('/v3/') else None
    else:
        text = setup_code() if path == '/picture' else PAGES.get(path)
    return None if text is None else ('text/html; charset=utf-8', text.encode())
