"""The commands for cards, identities, texts, SSH keys, Android devices, processors and Namecheap for `cli_run_interop.py`."""
from akdbx import (android_remote, android_route, browser_card, browser_code, browser_identity, card_processor, extension_route, fill_approvals,
                   identities, mobile, namecheap, native_fields, reasons, sms, ssh_agent, target)
from akdbx import card_cli, identity_cli, sms_cli

HANDLE = 'a' * 64
TOKEN = 'T' * 43
ID = '0123456789abcdef' * 2
TIME = '2026-01-31T23:59:59Z'
PAGE = {'ok': True, 'state': 'pending', 'write_handle': HANDLE, 'expires_in': 300, 'expires_at': TIME}
CARD, IDENTITY, CODE = browser_card.DELIVERY, identity_cli.DELIVERY, browser_code.DELIVERY
EXTENSION, NATIVE = extension_route.DELIVERY, native_fields.DELIVERY
APP, CHROME, WEBVIEW = android_route.DELIVERY, android_route.CHROME_DELIVERY, android_route.WEBVIEW_DELIVERY

FIELD_CAPABILITIES = {
    'cards_supported': True, 'card_protocol': 1, 'card_delivery': CARD, 'card_edit_protocol': 1, 'card_frame_rule': card_processor.RULE,
    'card_browser_configured': True, 'card_field_purpose_protocol': 1, 'card_save_notifications_supported': True,
    'card_save_notifications_protocol': 1, 'card_save_notifications_until_result': True,
    'identity_protocol': 1, 'identity_delivery': IDENTITY, 'identity_browser_configured': True, **identities.capabilities(),
    **sms.capabilities(1), 'sms_notifications_supported': True, 'sms_notifications_protocol': 1, 'sms_notifications_any_text': True,
    'sms_fill_routes': ['cdp'], 'code_browser_configured': True, 'extension_code_protocol': 1, 'extension_code_min_version': '0.13.0',
    'extension_browsers': [{'paired': True, 'version': '0.20.1', 'version_status': 'current'}],
    'ssh_agent_protocol': ssh_agent.PROTOCOL, 'ssh_agent': True, 'ssh_auth_sock': '/run/user/1/akdbx/agent it\'s',
    'android_fill_protocol': 1, 'android_fill_delivery': APP, 'android_devices_configured': True,
    'android_fill_modes': list(android_route.MODES), 'android_pending_totp': True, 'android_webview_pages': 1,
    'android_app_approval_protocol': 1, 'android_managed_devices': {},
    'card_processor_approval_protocol': 1, 'card_processor_submission_protocol': 1,
}

LABEL = ['--title', 'Mine', '--group', 'Cards']
CARD_PAGE = {**PAGE, 'private_url': 'ORIGIN/card?token=' + TOKEN}
IDENTITY_PAGE = {**PAGE, 'private_url': 'ORIGIN/identity?token=' + TOKEN}
CARD_WAIT = {'ok': True, 'subscription_id': ID, 'state': 'subscribed', 'attempts': 0, 'result': None}
SMS_WAIT = {'ok': True, 'subscription_id': ID, 'state': 'subscribed', 'attempts': 0, 'source': None, 'message_id': None}
ROW = {'handle': HANDLE, 'title': 'Mine', 'group': 'Cards', 'brand': 'visa', 'last_four': '4242'}
PERSON = {'handle': HANDLE, 'title': 'Mine', 'group': 'People'}
FRAME = ['--page-id', 'P', '--frame-id', 'F', '--top-url', 'https://shop.test/pay', '--frame-url', 'https://shop.test/pay', '--selector', '#a']
NO_FRAME = [*FRAME[:6], *FRAME[8:]]
OTHER_FRAME = [*FRAME[:7], 'https://pay.test/f', *FRAME[8:]]
CARD_PIN = {'ok': True, 'target': HANDLE, 'expires_in': 30, 'field': 'cc-number', 'card_delivery': CARD}
IDENTITY_PIN = {'ok': True, 'target': HANDLE, 'expires_in': 30, 'field': 'email', 'identity_delivery': IDENTITY}
CODE_PIN = {'ok': True, 'target': HANDLE, 'expires_in': 30, 'field': 'one-time-code', 'code_delivery': CODE}
CARD_FILL = ['fill-card', HANDLE, '--target', HANDLE, '--field']
IDENTITY_FILL = ['fill-identity', HANDLE, '--target', HANDLE, '--field']
TEXT = {'id': ID, 'source': 'iphone', 'sender': 'Shop', 'preview': 'Your code is ******', 'code_length': 6, 'received_at': TIME, 'age_seconds': 4}
SOURCE = {'name': 'iphone', 'kind': 'shortcut', 'created': TIME}
SETUP = 'ORIGIN/sms/setup?token=' + TOKEN
SHORT = mobile.short_code(ID)
STATUS = {'ok': True, 'device': ID, 'paired': True, 'pending': False, 'register': False, 'passwords': True}
PAIR = {'ok': True, 'device': ID, 'pairing_url': 'ORIGIN/android/pair?token=' + TOKEN}
ANDROID_PIN = {'ok': True, 'target': HANDLE, 'expires_in': 30, 'android_delivery': CHROME, 'mode': 'password', 'origin': 'https://site.test',
               'site_source': 'chrome', 'package': 'com.android.chrome'}
REMOTE_STATUS = {'ok': True, 'online': True, 'whole_device': False, 'busy': False, 'seconds_left': 3512}
REMOTE_DONE = [{'ok': True, 'id': ID, 'state': 'pending'}, {'ok': True, 'id': ID, 'state': 'pending'}, {'ok': True, 'id': ID, 'state': 'performed'}]
SCREEN = ['{"app": "org.example.mail", "width": 72', '0, "height": 1600, "truncated": false, "elements": [{"ref": "012345-1", "text": "\\u00e9"}], ', '"image": "/9j/AAAA"}']
APPROVAL = {**PAGE, 'private_url': 'ORIGIN/app?token=' + TOKEN, 'metadata': {'title': 'a', 'username': 'b', 'url': 'c', 'group': 'd'},
            'app': {'package': 'test.app', 'signer': 'AB' * 32}}
PROCESSOR_PAGE = {**PAGE, 'private_url': 'ORIGIN/processor?token=' + TOKEN, 'origin': 'https://pay.test'}
ANDROID = ['--device', 'phone']
CONTROLS = {'ok': True, 'ip_listed': False, 'ip_entered': True, 'controls': {'edit': {'x': 5, 'y': 9, 'focused': False}}}
IP = ['namecheap-page', '--page-id', '1.2', '--frame-id', 'F', '--client-ip', '192.0.2.1']
KEY = ['namecheap-page', '--page-id', '1.2', '--frame-id', 'F', '--pin-key']
SSH_KEY = {'title': 'k', 'fingerprint': 'SHA256:x', 'public_key': 'ssh-ed25519 AAAA'}

FIELD_CASES = [
    # ----- cards -----
    (['subscribe-card-save', HANDLE, '--webhook-url-file', 'WEBHOOK'], {**CARD_WAIT, 'expires_in': None}),
    (['subscribe-card-save', HANDLE, '--webhook-url-file', '/nonexistent'], {**CARD_WAIT, 'expires_in': None}),
    (['card-save-subscription-status', ID], {**CARD_WAIT, 'state': 'delivered', 'attempts': 1, 'result': 'saved'}),
    (['unsubscribe-card-save', ID], {**CARD_WAIT, 'state': 'cancelled'}),
    (['unsubscribe-card-save', ID], {'ok': False, 'error': 'unknown or expired card-save subscription'}),
    (['create-card', *LABEL], CARD_PAGE),
    (['create-card', *LABEL, '--valid-minutes', '9'], {**CARD_PAGE, 'expires_in': 540}),
    (['update-card', HANDLE, *LABEL], CARD_PAGE),
    (['edit-card', HANDLE, *LABEL, '--name', 'A B'], {'ok': True, 'state': 'saved', 'title': 'Mine', 'group': 'Cards', 'name_changed': True}),
    (['search-cards'], {'ok': True, 'entries': [ROW, {**ROW, 'brand': 'other'}]}),
    (['search-cards', '4242'], {'ok': True, 'entries': [ROW]}),
    (['search-cards', 'x'], {'ok': True, 'entries': [ROW] * 21}),
    (['pin-card-target', *FRAME, '--field', 'cc-number'], CARD_PIN),
    (['pin-card-target', *NO_FRAME, '--field', 'cc-number'], CARD_PIN),
    (['pin-card-target', *NO_FRAME, '--field', 'cc-number', '--route', 'extension'], {**CARD_PIN, 'card_delivery': EXTENSION}),
    (['pin-card-target', *OTHER_FRAME, '--field', 'cc-number', '--processor', 'x'], CARD_PIN),
    (['pin-card-target', *FRAME, '--field', 'cc-number', '--field-purpose', 'cc-number', '--allow-autocomplete-off'], CARD_PIN),
    (['pin-card-target', *FRAME, '--field', 'cc-number', '--field-purpose', 'cc-name'], CARD_PIN),
    (['pin-card-target', *FRAME, '--field', 'cc-number', '--browser-slot', 'slot2'], CARD_PIN),
    (['pin-card-target', *FRAME, '--field', 'cc-number'], reasons.refusal('page-focus', 'card fill')),
    ([*CARD_FILL, 'cc-number'], {'ok': True, 'filled': 'cc-number', 'card_delivery': CARD}),
    ([*CARD_FILL, 'cc-exp', '--format', 'MM/YY'], {'ok': True, 'filled': 'cc-exp', 'card_delivery': NATIVE}),
    ([*CARD_FILL, 'cc-number'], {'ok': True, 'filled': 'cc-number', 'card_delivery': CHROME}),
    ([*CARD_FILL, 'cc-number'], fill_approvals.REFUSED),
    *(([*CARD_FILL, 'cc-number'], {'ok': False, 'error': error, 'delivery': 'uncertain'}) for error in sorted(card_cli.ERRORS)),
    # ----- identities -----
    (['create-identity', *LABEL], IDENTITY_PAGE),
    (['create-identity', *LABEL, '--fields', 'bday, email'], IDENTITY_PAGE),
    (['update-identity', HANDLE, *LABEL, '--fields', 'tel', '--valid-minutes', '30'], {**IDENTITY_PAGE, 'expires_in': 1800}),
    (['search-identities', 'mine'], {'ok': True, 'entries': [PERSON]}),
    (['search-identities', 'Mine', '--exact', '--group', 'People'], {'ok': True, 'entries': [PERSON]}),
    (['search-identities', 'other'], {'ok': True, 'entries': [PERSON]}),
    (['pin-identity-target', *FRAME, '--field', 'email'], IDENTITY_PIN),
    (['pin-identity-target', *NO_FRAME, '--field', 'email', '--route', 'extension'], {**IDENTITY_PIN, 'identity_delivery': EXTENSION}),
    (['pin-identity-target', *OTHER_FRAME, '--field', 'email', '--address-processor'], IDENTITY_PIN),
    (['pin-identity-target', *FRAME, '--field', 'bday'], {**IDENTITY_PIN, 'field': 'bday'}),
    (['pin-identity-target', *FRAME, '--field', 'bday', '--address-processor'], {**IDENTITY_PIN, 'field': 'bday'}),
    (['pin-identity-target', *FRAME, '--field', 'tel-national'], {**IDENTITY_PIN, 'field': 'tel-national'}),
    (['pin-identity-target', *FRAME, '--field', 'email', '--field-purpose', 'email', '--allow-autocomplete-off'], IDENTITY_PIN),
    (['pin-identity-target', *FRAME, '--field', 'tel', '--phone-digit', '2', '--of-last', '4'], {**IDENTITY_PIN, 'field': 'tel'}),
    (['pin-identity-target', *FRAME, '--field', 'tel', '--phone-digit', '5', '--of-last', '4'], {**IDENTITY_PIN, 'field': 'tel'}),
    (['pin-identity-target', *FRAME, '--field', 'email'], reasons.refusal('page-focus', 'identity fill')),
    ([*IDENTITY_FILL, 'email', '--notify-page'], {'ok': True, 'filled': 'email', 'identity_delivery': IDENTITY}),
    ([*IDENTITY_FILL, 'email'], {'ok': True, 'filled': 'email', 'identity_delivery': APP}),
    ([*IDENTITY_FILL, 'bday-day'], {'ok': True, 'filled': 'bday-day', 'identity_delivery': EXTENSION}),
    ([*IDENTITY_FILL, 'tel', '--format', 'international', '--calling-code', '44'], {'ok': True, 'filled': 'tel', 'identity_delivery': NATIVE}),
    ([*IDENTITY_FILL, 'tel', '--calling-code', '044', '--format', 'national'], {'ok': True, 'filled': 'tel', 'identity_delivery': NATIVE}),
    ([*IDENTITY_FILL, 'tel-national', '--format', 'national', '--calling-code', '44'],
     {'ok': True, 'filled': 'tel-national', 'identity_delivery': CHROME}),
    *(([*IDENTITY_FILL, 'email'], refusal) for refusal in (identity_cli.TARGET_REFUSED, identity_cli.TARGET_UNCERTAIN,
                                                          identity_cli.NOTIFY_PAGE_REFUSED, fill_approvals.UNREADABLE)),
    *((['search-identities', 'x'], {'ok': False, 'error': error}) for error in sorted(identity_cli.ERRORS)),
    # ----- texts -----
    (['sms-add-source', 'iphone', '--kind', 'shortcut'], {'ok': True, 'name': 'iphone', 'kind': 'shortcut', 'private_url': SETUP}),
    (['sms-add-source', 'us', '--kind', 'twilio', '--replace', '--target', HANDLE],
     {'ok': True, 'name': 'us', 'kind': 'twilio', 'filled': 'webhook-url', 'code_delivery': CODE}),
    (['sms-add-source', 'us', '--kind', 'twilio', '--target', HANDLE],
     {**sms_cli.TARGET_UNCERTAIN, 'name': 'us', 'kind': 'twilio', 'private_url': SETUP}),
    (['sms-test-page', 'iphone'], {'ok': True, 'name': 'iphone', 'private_url': SETUP}),
    (['sms-remove-source', 'iphone'], {'ok': True, 'removed': True}),
    (['sms-sources'], {'ok': True, 'sources': [SOURCE, {**SOURCE, 'last_received': TIME, 'last_result': 'no-code'}]}),
    (['sms-wait'], {'ok': True, 'messages': [TEXT]}),
    (['sms-wait', '--since', '100.5', '--source', 'iphone', '--timeout', '9'], {'ok': True, 'messages': [], 'last_request': 'none-observed'}),
    (['sms-wait', '--recent', '60'], {'ok': True, 'messages': []}),
    (['sms-wait', '--timeout', '301'], {'ok': True, 'messages': []}),
    (['pin-code-target', *FRAME], CODE_PIN),
    (['pin-code-target', *FRAME, '--field', 'webhook-url', '--route', 'cdp', '--browser-slot', 'slot1'], {**CODE_PIN, 'field': 'webhook-url'}),
    (['pin-code-target', *FRAME, '--route', 'extension'], {**CODE_PIN, 'code_delivery': EXTENSION}),
    (['pin-code-target', *FRAME], reasons.refusal('page-focus', 'code fill')),
    (['fill-sms-code', ID, '--target', HANDLE], {'ok': True, 'filled': 'one-time-code', 'code_delivery': CODE}),
    (['fill-sms-code', ID, '--target', HANDLE, '--target-url', 'https://site.test'],
     {'ok': True, 'filled': 'one-time-code', 'target_delivery': target.DELIVERY}),
    (['fill-sms-code', ID[1:], '--target', HANDLE], {'ok': True, 'filled': 'one-time-code', 'code_delivery': CODE}),
    (['fill-sms-code', ID, '--target', HANDLE], target.failure(True)),
    (['subscribe-sms', '--webhook-url-file', 'WEBHOOK'], {**SMS_WAIT, 'expires_in': None}),
    (['subscribe-sms', '--webhook-url-file', 'WEBHOOK', '--source', 'iphone', '--any-text', '--ttl', '60'],
     {**SMS_WAIT, 'source': 'iphone', 'expires_in': 60, 'any_text': True, 'result': None}),
    (['subscribe-sms', '--webhook-url-file', 'WEBHOOK', '--recent', '60'], {**SMS_WAIT, 'expires_in': None}),
    (['subscribe-sms', '--webhook-url-file', '/nonexistent'], {**SMS_WAIT, 'expires_in': None}),
    (['sms-subscription-status', ID], {**SMS_WAIT, 'state': 'delivered', 'message_id': ID, 'any_text': True, 'result': 'code'}),
    (['unsubscribe-sms', ID], {**SMS_WAIT, 'state': 'cancelled'}),
    *((['unsubscribe-sms', ID], {'ok': False, 'error': error}) for error in sorted(sms_cli.SUBSCRIPTION_ERRORS)),
    # ----- SSH keys -----
    (['ssh', 'list'], {'ok': True, 'keys': [SSH_KEY]}),
    (['ssh', 'generate', '--title', 'k', '--group', 'SSH'], {'ok': True, **SSH_KEY}),
    (['ssh', 'env'], {}),
    (['ssh', 'env', '--shell', 'fish'], {}),
    (['ssh', 'env', '--shell', 'powershell'], {}),
    # ----- Android devices -----
    (['android', 'pair', SHORT], {**PAIR, 'code': SHORT}),
    (['android', 'pair', ID, '--no-register', '--site', 'https://A.test/', '--site', 'a.test', '--group', '/Web/'],
     {**PAIR, 'sites': ['a.test'], 'groups': ['Web']}),
    (['android', 'pair', ID, '--site', 'a.test/x'], PAIR),
    (['android', 'pair', ID, '--group', '/'], PAIR),
    (['android', 'pair', SHORT], {'ok': False, 'error': 'device must be 32 hexadecimal digits'}),
    (['android', 'pair', 'ABC'], PAIR),
    (['android', 'unpair', SHORT.lower().replace('-', ' ')], {'ok': True, 'device': ID, 'code': SHORT}),
    (['android', 'unpair', ID], {'ok': True, 'device': ID}),
    (['android', 'pairing-status', SHORT], STATUS),
    (['android', 'pairing-status', ID], STATUS),
    (['android', 'pairing-status', SHORT], {'ok': False, 'error': 'x'}),
    (['android', 'remote-pair', ID], PAIR),
    (['android', 'remote-pair', SHORT], PAIR),
    (['android', 'remote-pair', ID], {'ok': False, 'error': 'x' * 400}),
    (['android', 'remote', ID, 'status'], REMOTE_STATUS),
    (['android', 'remote', ID, 'status', 'b' * 32], {'ok': True, 'id': 'b' * 32, 'state': 'uncertain'}),
    (['android', 'remote', ID, 'status', 'b' * 32], {'ok': False, 'error': 'no request with this ID'}),
    (['android', 'remote', SHORT, 'status'], REMOTE_STATUS),
    (['android', 'remote', ID, 'press'], REMOTE_STATUS),
    (['android', 'remote', ID, 'view'], [*REMOTE_DONE, *({'ok': True, 'id': ID, 'part': part, 'parts': 3, 'data': data} for part, data in enumerate(SCREEN))]),
    (['android', 'remote', ID, 'apps'], [*REMOTE_DONE, {'ok': True, 'id': ID, 'part': 0, 'parts': 1, 'data': '{"apps": [{"package": "a.b", "name": "\\u00e9"}]}'}]),
    (['android', 'remote', ID, 'tap', '0a1b2c-1'], REMOTE_DONE),
    (['android', 'remote', ID, 'tap', '0a1b2c-1', 'anyway'], REMOTE_DONE),
    (['android', 'remote', ID, 'enter', '0a1b2c-1'], REMOTE_DONE),
    (['android', 'remote', ID, 'scroll', '0a1b2c-1', 'forward'], REMOTE_DONE),
    (['android', 'remote', ID, 'type', '0a1b2c-1', '--help'], REMOTE_DONE),
    (['android', 'remote', ID, 'type', '0a1b2c-1', '--', '--', 'anyway'], REMOTE_DONE),
    (['android', 'remote', ID, 'add', '0a1b2c-1', '-', 'anyway'], REMOTE_DONE, '\ufeffé "x"\nline 2\r\n'.encode()),
    (['android', 'remote', ID, 'add', '0a1b2c-1', '-'], REMOTE_DONE, b'\xff'),
    (['android', 'remote', ID, 'back'], REMOTE_DONE),
    (['android', 'remote', ID, 'home', 'x'], REMOTE_DONE),
    (['android', 'remote', ID, 'open', 'org.example.maps'], REMOTE_DONE),
    (['android', 'remote', ID, 'open', 'org.example.maps'], [REMOTE_DONE[0], {'ok': True, 'id': ID, 'state': 'unavailable'}]),
    *((['android', 'remote', ID, 'back'], [REMOTE_DONE[0], {'ok': True, 'id': ID, 'state': state}]) for state in sorted(android_remote.STATES - {'pending'})),
    (['android', 'remote', ID, 'home'], {'ok': False, 'error': 'the user allowed one app: home, apps and open need a session for the whole device'}),
    (['android', 'devices'], {'ok': True, 'devices': [{'name': 'phone'}]}),
    (['android', 'inspect', *ANDROID], {'ok': True, 'device': 'phone', 'app': 'x', 'fields': [], 'page_url': 'https://site.test/?secret'}),
    (['android', 'inspect', *ANDROID, '--page', ID[:16]], {'ok': True, 'pages': [{'page': ID[:16], 'origin': 'https://site.test'}]}),
    (['android', 'inspect', *ANDROID, '--page', ID], {'ok': True}),
    (['android', 'pin', *ANDROID, '--mode', 'password', '--field', 'f'], ANDROID_PIN),
    (['android', 'pin', *ANDROID, '--mode', 'login', '--field', 'f', '--username-field', 'u', '--page', ID[:16], '--app-site', 'https://site.test'],
     {**ANDROID_PIN, 'mode': 'login', 'android_delivery': WEBVIEW, 'site_source': 'webview', 'app_proof': 'approval', 'site_note': 'n'}),
    (['android', 'pin', *ANDROID, '--mode', 'login', '--field', 'f', '--username-field', 'u'],
     {**ANDROID_PIN, 'mode': 'login', 'android_delivery': WEBVIEW, 'site_source': 'webview', 'app_proof': 'asset-links'}),
    (['android', 'pin', *ANDROID, '--mode', 'login', '--field', 'f'], ANDROID_PIN),
    (['android', 'pin', *ANDROID, '--mode', 'identity', '--field', 'f', '--purpose', 'tel-national'], {**ANDROID_PIN, 'mode': 'identity'}),
    (['android', 'pin', *ANDROID, '--mode', 'identity', '--field', 'f', '--purpose', 'bday'], {**ANDROID_PIN, 'mode': 'identity'}),
    (['android', 'approve-app', HANDLE, *ANDROID], APPROVAL),
    (['android', 'approve-app', HANDLE, *ANDROID, '--valid-minutes', '10'], {**APPROVAL, 'expires_in': 600}),
    (['android', 'google-sign-in', HANDLE, *ANDROID, '--code'], {'ok': True, 'filled': ['email', 'password'], 'target_delivery': APP, 'stopped_at': 'code'}),
    (['android', 'google-sign-in', HANDLE, *ANDROID], {'ok': False, 'error': 'autofill not started: ' + 'x' * 100, 'delivery': 'not-started'}),
    (['android', 'fill', HANDLE, '--target', HANDLE, '--mode', 'login'], {'ok': True, 'filled': 'login', 'target_delivery': CHROME}),
    (['android', 'fill', HANDLE, '--target', HANDLE, '--mode', 'login'], fill_approvals.REFUSED),
    (['android', 'fill', HANDLE, '--target', HANDLE, '--mode', 'login'], {'ok': False, 'error': 'the value is hunter2'}),
    (['android', 'fill-totp', HANDLE, '--target', HANDLE, '--pending'], {'ok': True, 'filled': 'totp', 'target_delivery': APP}),
    (['android', 'wake', *ANDROID], {}),
    (['android', 'run', *ANDROID, '--', 'true'], {}),
    # ----- card processors -----
    (['processors', 'list'], {'ok': True, 'approved': [], 'builtin': ['https://pay.test']}),
    (['processors', 'key'], {'ok': True, 'public_key': 'x'}),
    (['processors', 'approve', '--origin', 'https://pay.test', '--shop', 'https://shop.test/pay'], {**PROCESSOR_PAGE, 'shop': 'https://shop.test'}),
    (['processors', 'approve', '--origin', 'https://pay.test', '--shop', 'https://shop.test/pay', '--valid-minutes', '9'],
     {**PROCESSOR_PAGE, 'shop': 'https://shop.test', 'expires_in': 540}),
    (['processors', 'send', '--origin', 'https://pay.test', '--remove'], {**PROCESSOR_PAGE, 'submission_action': 'remove'}),
    (['processors', 'open-pr', HANDLE], {'ok': True, 'state': 'pending'}),
    (['processors', 'open-pr', HANDLE], {'ok': True, 'submission_error': 'the page was cancelled'}),
    # ----- Namecheap -----
    (IP, CONTROLS),
    (IP, {'ok': False, 'reason': 'ip-panel-ambiguous'}),
    (KEY, {'ok': True, 'target': HANDLE, 'target_delivery': EXTENSION, 'expires_in': 30}),
    ([*KEY, '--top-url', namecheap.PAGES[2]], {'ok': False, 'reason': 'key-layout'}),
    (['namecheap-domains', '--client-ip', '192.0.2.1', HANDLE], {'ok': True, 'total': 12}),
    (['namecheap-domains', '--client-ip', '192.0.2.1', HANDLE], fill_approvals.REFUSED),
    (['lock-watch'], {}),
]
