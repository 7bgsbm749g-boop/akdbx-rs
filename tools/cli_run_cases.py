"""Commands and good answers for `cli_run_interop.py`. In an answer `ORIGIN` stands for the unlock origin.

A list of answers is for a command that sends several requests. A third part of a case is the standard input.
"""
from akdbx import android_route, extension_route, native_fields, passkeys, secrets_capture, target

HANDLE = 'a' * 64
WINDOW = target.DELIVERY
META = {'title': 'Site', 'username': 'me', 'url': 'https://site.test', 'group': 'Web'}
NAMED = ['--title', 'Site', '--username', 'me', '--url', 'https://site.test', '--group', 'Web']
RECEIPT = {'ok': True, 'state': 'pending', 'write_handle': HANDLE, 'private_url': 'ORIGIN/write?token=' + 'T' * 43,
           'expires_in': 300, 'expires_at': '2026-01-31T23:59:59Z'}
PLAIN = {key: value for key, value in RECEIPT.items() if not key.startswith('expires')}
OPERATION = '0123456789abcdef' * 2
PIN = ['--page-id', 'P', '--frame-id', 'F', '--top-url', 'https://site.test/login', '--selector', '#a']
PINNED = {'ok': True, 'target': HANDLE, 'expires_in': 30, 'target_delivery': 'chromium-password-dom-v1'}
FILLED = {'ok': True, 'filled': 'password', 'target_delivery': 'chromium-password-dom-v1'}
GENERATED = {'ok': True, 'write_handle': HANDLE, 'private_url': 'ORIGIN/write?token=x', 'state': 'pending',
             'fill_handles': {'password': 'b' * 64, 'confirmation': 'c' * 64}}
SINGLE = {'ok': True, 'write_handle': HANDLE, 'private_url': 'ORIGIN/write?token=x', 'state': 'pending',
          'fill_handles': {'password': 'b' * 64}, 'single_field': True}
FRAMES = {'ok': True, 'page_id': 'P', 'main_frame_id': 'F', 'frame_policy': 'same-site-chain-v1', 'truncated': False,
          'frames': [{'frame_id': 'F', 'parent_frame_id': None, 'depth': 0, 'origin': 'https://site.test',
                      'eligible': True, 'visible_fields': {'password': 1, 'text': 2}, 'out_of_process': False}]}
ADMITTED = {'ok': True, 'mode': 'admission', 'policy': 'snapshot-admission-v1', 'verification': 'native-containment-v1',
            'exact_bytes': True, 'group_verification': 'group-semantic-v1', 'group_protocol': 2,
            'group_tag_verification': 'raw-v1', 'group_selection': 'strict-v1', 'operation_id': OPERATION,
            'check': False, 'state': 'saved'}

CAPABILITIES = {
    'ok': True, 'version': '0.102.9', 'locked': False, 'unlock_blocked': True, 'lock_timeout_seconds': 3600,
    'unlock_link_protocol': 1, 'unlock_notifications_supported': True, 'unlock_notifications_protocol': 1,
    'unlock_notifications_until_unlock': True, 'unlock_notifications_blocked_event': True,
    'totp_supported': True, 'totp_protocol': 1, 'totp_capture_protocol': 1, 'totp_qr_capture_protocol': 1,
    'blank_entry_protocol': 1, 'save_page_lifetime_protocol': 1, 'save_page_max_minutes': 30,
    'generated_entry_protocol': 1, 'generated_single_field': True, 'identity_bday_protocol': 1,
    'password_frame_protocol': 1, 'password_frame_policy': 'same-site-chain-v1',
    'extension_protocol': 1, 'extension_delivery': 'extension-dom-v1', 'extension_paired': False,
    'extension_capture_protocol': 1, 'extension_capture_delivery': 'extension-dom-read-v1', 'extension_totp_protocol': 1,
    'default_fill_route': 'cdp', 'password_fill_protocol': 1, 'password_fill_delivery': 'chromium-password-dom-v1',
    'browser_totp_protocol': 1, 'password_purpose_protocol': 1, 'secret_capture_protocol': 1,
    'secret_capture_delivery': 'chromium-dom-read-v1', 'pin_explain_protocol': 1, 'pin_reason_protocol': 1,
    'password_autocomplete_off_protocol': 1, 'target_fill_required': True, 'target_fill_protocol': 1,
    'target_fill_delivery': WINDOW, 'target_slot_protocol': 1, 'browser_slot_protocol': 1,
    'native_field_protocol': 1, 'native_field_supported': True, 'android_generated_password': True,
    'sso_identity_supported': True, 'sso_identity_protocol': 1, 'sso_auth_methods': ['google', 'github', 'apple'],
    'passwordless_identity_supported': True, 'passwordless_identity_protocol': 1,
    'passwordless_auth_methods': ['email_code', 'passkey'], 'sso_auth_method_edit_protocol': 1,
    'cross_site_url_protocol': 1, 'cross_site_url_approval': 'private-page-master-password-v1',
    'additional_urls_protocol': 1, 'additional_urls_policy': 'kp2a-exact-origin-v1', 'entry_organize_protocol': 1,
    'entry_edit_protocol': 1, 'group_create_protocol': 1, 'merge_available': True, 'merge_refresh_target_supported': True,
    'merge_preserve_conflicts_supported': True, 'merge_preservation_policy': 'capsule-v1',
    'merge_active_verification': 'semantic-v1', 'admission_supported': True, 'admission_protocol': 1,
    'admission_policy': 'snapshot-admission-v1', 'admission_verification': 'native-containment-v1',
    'admission_group_verification': 'group-semantic-v1', 'admission_group_protocol': 2,
    'admission_group_verifiers': ['group-semantic-v1', 'group-tag-sequence-v1', 'native-group-selection-v1'],
    'admission_group_tags': 'keepassium-2.5.171-sequence-v1', 'admission_group_selection': 'keepassxc-2.7.10-selection-v1',
    'admission_group_diagnostics': 'group-categories-v1',
    'recovery_required': False, 'writes_available': True, 'secret_save_protocol': 1, 'secret_save_field': 'password',
    'secret_sink_protocol': 1, 'secret_sinks': ['api', 'web-1'], 'passkey_protocol': 1, 'fill_budget_protocol': 1,
    'fill_log_protocol': 1, 'native_field_delivery': native_fields.DELIVERY, 'native_field_modes': list(native_fields.MODES),
    'write_notifications_supported': True, 'write_notifications_protocol': 1, 'write_notifications_until_result': True,
    'pairing_notifications_supported': True, 'pairing_notifications_protocol': 1, 'pairing_notifications_until_paired': True,
}

SAVED_ENTRY = {'ok': True, 'state': 'saved', 'passwordless': True, 'metadata': META}
MOVED = {'ok': True, 'state': 'saved', 'changed': 'moved', 'metadata': META, 'group': 'New'}
URLS = {'ok': True, 'state': 'saved', 'metadata': META, 'additional_urls': ['https://b.site.test'], 'changed': 'added',
        'url': 'https://b.site.test/'}
EDITED = {'ok': True, 'state': 'saved', 'changed': 'edited', 'previous': META, 'metadata': {**META, 'title': 'New'}}
ENTRY = {'handle': HANDLE, **META}
SUBSCRIPTION = {'ok': True, 'subscription_id': OPERATION, 'state': 'subscribed', 'attempts': 0}
WRITE_WAIT = {**SUBSCRIPTION, 'result': None}
PAIRING_WAIT = {**SUBSCRIPTION, 'code': None, 'browser': None}
SPACED_DEVICE = '0123 4567-89AB cdef-' + OPERATION[16:]
PAIRED = {'ok': True, 'device': OPERATION, 'paired': True, 'pending': False, 'register': False, 'passwords': True}
CONTROLS = [{'control': 0, 'password': False, 'readonly': False, 'focused': False},
            {'control': 1, 'password': True, 'readonly': False, 'focused': True}]
NATIVE_LIST = {'ok': True, 'pid': 12, 'windows': [{'window': HANDLE, 'controls': CONTROLS}], 'expires_in': 30}
NATIVE_PIN = ['pin-native-target', '--window', HANDLE, '--control', '1', '--service-url', 'https://site.test']
NATIVE_PINNED = {**PINNED, 'target_delivery': native_fields.DELIVERY}
SESSION = 'fs-' + OPERATION[:16]
LINES = [{'id': 1, 'session': SESSION, 'title': 'Site'}, {'id': 2, 'session': None}, {'id': 4, 'session': 'fs-other'}, {'id': 7}]
LOG = {'ok': True, 'log_id': 'L', 'lines': LINES, 'more': False, 'label': 'x'}
LOG_PAGES = [{**LOG, 'more': True}, {**LOG, 'more': True, 'lines': [{'id': 9, 'session': SESSION}]},
             {'ok': True, 'log_id': 'L', 'label': 'last', 'lines': [{'id': 12, 'title': '\u00e9'}]}]
BUDGET = {'ok': True, 'enrolled': True, 'approvers': 1, 'approvers_here': 1, 'recent_days': 30, 'new_per_day': 3,
          'new_today': 0, 'approvals_total': 1, 'approvals': [{'label': 'x'}]}
PASSKEY = {'ok': True, 'state': 'signed', 'mode': 'get', 'rp_id': 'site.test', 'origin': 'https://site.test',
           'metadata': META, 'passkey_delivery': passkeys.DELIVERY}
PASSKEY_PIN = ['pin-passkey', '--page-id', 'P', '--frame-id', 'F', '--top-url', 'https://site.test/login', '--handle', HANDLE, *NAMED]
PASSKEY_PINNED = {'ok': True, 'target': 'T', 'mode': 'get', 'origin': 'https://site.test', 'expires_in': passkeys.PIN_TTL,
                  'passkey_delivery': passkeys.DELIVERY}
COMMITTED = {'ok': True, 'state': 'saved', 'replaced': False, 'metadata': META}
DISCARDED = {'ok': True, 'state': 'discarded', 'metadata': META}
CAPTURED = {'ok': True, 'state': 'saved', 'created': False, 'field': 'client_secret', 'length': 40, 'metadata': META,
            'capture_delivery': secrets_capture.CAPTURE_DELIVERY}
CAPTURE = ['capture-secret', '--target', HANDLE, '--field', 'client_secret', *NAMED]
DELIVERED = {'ok': True, 'state': 'delivered', 'sink': 'api', 'field': 'client_secret', 'restarted': True}
TOTP_CAPTURED = {'ok': True, 'state': 'pending', 'totp_configured': False, 'metadata': META,
                 'capture_delivery': extension_route.CAPTURE_DELIVERY}
STORED = {'ok': True, 'state': 'saved', 'saved': 'created', 'metadata': META}
SHOWN = {'ok': True, 'shown': 'Laptop', 'codename': 'Laptop', 'computer_name': 'box', 'codename_protocol': 1, 'version': '0.102.9'}
RELAY_STATE = {'ok': True, 'relay': {'connected': True, 'renewal_error': 'e' * 400, 'moved': ['a' * 300, 1, 'b', 'c', 'd']},
               'active_origin': 'https://abc.akdbx.link:8443'}

CASES = [
    (['status'], {'ok': True}),
    (['lock'], {'ok': True, 'locked': True}),
    (['search', 'site'], {'ok': True, 'entries': [ENTRY]}),
    (['search', 'site'], {'ok': True, 'entries': [ENTRY, ENTRY]}),
    (['search', 'site'], {'ok': True, 'entries': []}),
    (['subscribe-unlock', '--webhook-url-file', 'WEBHOOK'], {'ok': True, 'subscription_id': 'x'}),
    (['subscribe-unlock', '--webhook-url-file', 'WEBHOOK', '--ttl', '60', '--blocked-events'], {'ok': True}),
    (['subscribe-unlock', '--webhook-url-file', '/nonexistent'], {'ok': True}),
    (['unlock-subscription-status', 'x'], {'ok': True}),
    (['unsubscribe-unlock', 'x'], {'ok': True}),
    (['new-unlock-link', '--user-confirmed'], {'ok': True, 'unlock_url': 'ORIGIN/?token=new', 'locked': True}),
    (['create-entry'], {**RECEIPT, 'expires_in': 900}),
    (['create-entry', '--valid-minutes', '9'], {**RECEIPT, 'expires_in': 540}),
    (['create-entry', *NAMED], RECEIPT),
    (['generate-entry', *NAMED], GENERATED),
    (['generate-entry', *NAMED, '--single-field', '--length', '30', '--symbols', '!?'], SINGLE),
    (['create-sso-entry', *NAMED, '--auth-method', 'google'], {**SAVED_ENTRY, 'auth_method': 'google'}),
    (['create-passwordless-entry', *NAMED, '--auth-method', 'email_code'], {**SAVED_ENTRY, 'auth_method': 'email_code'}),
    (['update-password', HANDLE, *NAMED, '--valid-minutes', '30'], {**RECEIPT, 'expires_in': 1800}),
    (['generate-password', HANDLE, *NAMED], GENERATED),
    (['setup-totp', HANDLE, *NAMED], {**PLAIN, 'private_url': 'ORIGIN/totp?token=x'}),
    (['setup-totp', HANDLE, *NAMED, '--replace'], {**PLAIN, 'private_url': 'ORIGIN/totp?token=x'}),
    (['write-status', HANDLE], {'ok': True, 'state': 'pending'}),
    (['cancel-write', HANDLE], {'ok': True, 'state': 'cancelled'}),
    (['commit-password', HANDLE, '--site-accepted'], {'ok': True, 'state': 'saved'}),
    (['add-url', HANDLE, '--url', 'https://b.site.test'], URLS),
    (['remove-url', HANDLE, '--url', 'https://b.site.test/'], {**URLS, 'changed': 'removed', 'additional_urls': []}),
    (['add-url', HANDLE, '--url', 'https://b.site.test', '--cross-site'],
     {**RECEIPT, 'private_url': 'ORIGIN/url?token=' + 'T' * 43, 'url': 'https://b.site.test/', 'metadata': META}),
    (['add-url', HANDLE, '--url', 'https://b.site.test', '--cross-site', '--valid-minutes', '10'],
     {**RECEIPT, 'expires_in': 600, 'private_url': 'ORIGIN/url?token=' + 'T' * 43, 'url': 'https://b.site.test/', 'metadata': META}),
    (['add-url', HANDLE, '--url', 'https://b.site.test', '--valid-minutes', '10'], URLS),
    (['move-entry', HANDLE, '--to-group', 'New'], MOVED),
    (['delete-entry', HANDLE], {**MOVED, 'changed': 'deleted'}),
    (['edit-entry', HANDLE, '--title', 'New'], EDITED),
    (['edit-entry', HANDLE, '--title', 'New', '--auth-method', 'github'],
     {**EDITED, 'previous_auth_method': 'google', 'auth_method': 'github'}),
    (['edit-entry', HANDLE], EDITED),
    (['create-group', '--parent', 'A/B', '--name', 'C'], {'ok': True, 'state': 'saved', 'changed': 'created', 'group': 'A/B/C'}),
    (['create-group', '--name', 'C'], {'ok': True, 'state': 'saved', 'changed': 'created', 'group': 'C'}),
    (['pin-target', '--pid', '12', '--window', '0x2A'],
     {'ok': True, 'target': HANDLE, 'pid': 12, 'window': 42, 'expires_in': 30, 'target_delivery': WINDOW}),
    (['pin-target', '--pid', '12', '--window', '42', '--browser-slot', 'slot2'],
     {'ok': True, 'target': HANDLE, 'pid': 12, 'window': 42, 'expires_in': 30, 'target_delivery': WINDOW,
      'browser_slot': 'slot2'}),
    (['list-password-frames', '--top-url', 'https://site.test/login'], FRAMES),
    (['list-password-frames', '--top-url', 'https://site.test/login', '--page-id', 'P', '--route', 'extension'],
     {**FRAMES, 'route': 'extension', 'frames': [{key: value for key, value in FRAMES['frames'][0].items() if key != 'out_of_process'}]}),
    (['pin-password-target', *PIN], PINNED),
    (['pin-password-target', *PIN, '--mode', 'login', '--username-selector', '#u'], PINNED),
    (['pin-password-target', *PIN, '--mode', 'totp', '--route', 'extension'], {**PINNED, 'target_delivery': 'extension-dom-v1'}),
    (['pin-password-target', *PIN, '--mode', 'read', '--qr'], PINNED),
    (['pin-password-target', *PIN, '--mode', 'read', '--route', 'extension'], {**PINNED, 'target_delivery': 'extension-dom-v1'}),
    (['pin-password-target', *PIN, '--browser-slot', 'slot3', '--frame-origin', 'https://a.site.test'], PINNED),
    (['pin-password-target', *PIN, '--password-purpose', 'current-password', '--allow-autocomplete-off'], PINNED),
    (['pin-password-target', *PIN, '--explain'],
     {'ok': True, 'explain': True, 'pinned': False, 'reasons': ['page-focus'],
      'messages': ['the page does not have focus (bring the browser window to the front and show the tab)']}),
    (['capture-page-shape', *PIN, '--frame-url', 'https://site.test/f', '--kind', 'identity', '--field', 'bday'],
     {'ok': True, 'shape': {'target': None}, 'reasons': ['page-focus'], 'frame_origin': 'https://site.test',
      'top_origin': 'https://site.test'}),
    (['capture-page-shape', *PIN, '--frame-url', 'https://site.test/f', '--kind', 'identity', '--field', 'tel',
      '--phone-digit', '1', '--of-last', '4'],
     {'ok': True, 'shape': {'target': None}, 'reasons': [], 'frame_origin': 'https://site.test', 'top_origin': 'https://site.test'}),
    (['fill', HANDLE, '--mode', 'password', '--target', HANDLE], FILLED),
    (['fill', HANDLE, '--mode', 'username', '--target', HANDLE],
     {'ok': True, 'filled': 'username', 'target_delivery': WINDOW}),
    (['fill', HANDLE, '--mode', 'login', '--target', HANDLE], {**FILLED, 'filled': 'login', 'target_delivery': 'extension-dom-v1'}),
    (['fill', HANDLE, '--mode', 'password', '--target', HANDLE], {**FILLED, 'target_delivery': 'native-field-v1'}),
    (['fill-generated', HANDLE, '--target', HANDLE, '--target-url', 'https://site.test'], FILLED),
    (['fill-generated', HANDLE, '--target', HANDLE, '--target-url', 'https://site.test'],
     {**FILLED, 'target_delivery': 'android-chrome-verified-dom-v1'}),
    (['fill-totp', HANDLE, '--target', HANDLE, '--target-url', 'https://site.test'], {**FILLED, 'filled': 'totp'}),
    (['fill-totp', HANDLE, '--target', HANDLE, '--target-url', 'https://site.test', '--pending'],
     {'ok': False, 'error': 'wait', 'retry_after': 9, 'delivery': 'not-started'}),
    (['merge', '/tmp/a.kdbx'], {'ok': True, 'state': 'saved'}),
    (['merge', '~/a/../b.kdbx', '--check', '--refresh-target', '--preserve-conflicts', '--operation-id', OPERATION],
     {'ok': False, 'error': 'vault locked', 'unlock_blocked': True}),
    (['merge-status', OPERATION], {'ok': True}),
    (['admit', '/tmp/a', '--policy', 'snapshot-admission-v1', '--snapshot-dir', '/tmp/s', '--operation-id', OPERATION], ADMITTED),
    (['admit', '/tmp/a', '--policy', 'snapshot-admission-v1', '--snapshot-dir', '/tmp/s', '--operation-id', OPERATION, '--check',
      '--if-match', 'x', '--group-verification', 'native-group-selection-v1'],
     {**ADMITTED, 'check': True, 'state': 'checked', 'group_verification': 'native-group-selection-v1',
      'group_tag_verification': 'keepassium-2.5.171-sequence-v1', 'group_selection': 'keepassxc-2.7.10-selection-v1'}),
    # ----- approvals -----
    (['approver', 'enroll'], {'ok': True, 'private_url': 'ORIGIN/approver?token=x'}),
    (['approver', 'remove'], {'ok': True, 'private_url': 'ORIGIN/approver?token=x'}),
    (['approver', 'status'], BUDGET),
    (['approve', '--handle', HANDLE, '--handle', 'b' * 64, '--minutes', '30', '--label', 'task'],
     {'ok': True, 'private_url': 'ORIGIN/approve?token=x', 'entries': 2, 'minutes': 30}),
    # ----- subscriptions -----
    (['subscribe-write', HANDLE, '--webhook-url-file', 'WEBHOOK'], {**WRITE_WAIT, 'expires_in': None}),
    (['subscribe-write', HANDLE, '--webhook-url-file', '/nonexistent'], {**WRITE_WAIT, 'expires_in': None}),
    (['subscribe-write', HANDLE[1:], '--webhook-url-file', 'WEBHOOK'], {**WRITE_WAIT, 'expires_in': None}),
    (['write-subscription-status', OPERATION], {**WRITE_WAIT, 'state': 'delivered', 'attempts': 3, 'result': 'saved'}),
    (['unsubscribe-write', OPERATION], {**WRITE_WAIT, 'state': 'cancelled'}),
    (['unsubscribe-write', OPERATION], {'ok': False, 'error': 'unknown or expired write subscription'}),
    (['subscribe-pairing', '--webhook-url-file', 'WEBHOOK'], {**PAIRING_WAIT, 'expires_in': None}),
    (['subscribe-pairing', '--webhook-url-file', 'WEBHOOK', '--code', 'ABCD-EFGH', '--ttl', '60'],
     {**PAIRING_WAIT, 'expires_in': 60, 'code': 'ABCD-EFGH', 'browser': 'helium'}),
    (['subscribe-pairing', '--webhook-url-file', 'WEBHOOK', '--code', SPACED_DEVICE],
     [PAIRED, {**PAIRING_WAIT, 'expires_in': None, 'code': OPERATION}]),
    (['subscribe-pairing', '--webhook-url-file', '/nonexistent', '--code', OPERATION], [PAIRED]),
    (['subscribe-pairing', '--webhook-url-file', 'WEBHOOK', '--code', 'abcd-efgh'], PAIRING_WAIT),
    (['pairing-subscription-status', OPERATION], {**PAIRING_WAIT, 'code': 'ABCD-EFGH', 'browser': 'firefox', 'state': 'delivered'}),
    (['unsubscribe-pairing', OPERATION], {**PAIRING_WAIT, 'state': 'cancelled'}),
    (['unsubscribe-pairing', OPERATION],
     {'ok': False, 'error': 'subscription TTL must be 0 (until unlock/cancel) or 60\u20133600 seconds'}),
    # ----- native controls -----
    (['list-native-fields', '--pid', '12'], NATIVE_LIST),
    (['list-native-fields', '--pid', '12'], {**target.failure(), 'unlock_blocked': False}),
    ([*NATIVE_PIN, '--mode', 'password'], NATIVE_PINNED),
    ([*NATIVE_PIN, '--mode', 'login', '--username-control', '0'], NATIVE_PINNED),
    ([*NATIVE_PIN, '--mode', 'card', '--field', 'cc-number'], NATIVE_PINNED),
    ([*NATIVE_PIN, '--mode', 'code'], NATIVE_PINNED),
    ([*NATIVE_PIN, '--mode', 'login'], NATIVE_PINNED),
    # ----- fill log -----
    (['fill-session', 'start', '--label', 'task'], {'ok': True, 'fill_session': SESSION, 'log_id': 'L'}),
    (['fill-session', 'end', SESSION], LOG),
    (['fill-session', 'end', SESSION], LOG_PAGES),
    (['fill-session', 'end', SESSION], [LOG_PAGES[0], {**LOG_PAGES[2], 'log_id': 'M'}]),
    (['fill-session', 'end', SESSION[:-1]], LOG),
    (['fill-log'], LOG),
    (['fill-log', '--after', '5'], LOG_PAGES),
    # ----- passkeys -----
    ([*PASSKEY_PIN, '--mode', 'get'], PASSKEY_PINNED),
    ([*PASSKEY_PIN, '--mode', 'create', '--rp-id', 'site.test'], {**PASSKEY_PINNED, 'mode': 'create'}),
    ([*PASSKEY_PIN, '--mode', 'get'], {'ok': False, 'error': 'x' * 500}),
    (['passkey-result', '--target', 'T'], PASSKEY),
    (['passkey-result', '--target', 'T', '--timeout', '0'], {'ok': True, 'state': 'waiting', 'mode': 'get', 'expires_in': 9}),
    (['passkey-result', '--target', 'T'], {**PASSKEY, 'state': 'pending', 'mode': 'create', 'passkey_configured': False}),
    (['passkey-result', '--target', 'T'], {'ok': False, 'state': 'refused', 'mode': 'get', 'error': '\u00e9' * 600}),
    (['passkey-result', '--target', 'T'], {'ok': False, 'error': 'x' * 300}),
    (['passkey-result', '--target', 'T', '--timeout', '61'], PASSKEY),
    (['commit-passkey', '--handle', HANDLE, *NAMED, '--site-accepted'], COMMITTED),
    (['commit-passkey', '--handle', HANDLE, *NAMED, '--site-accepted', '--replace'], {**COMMITTED, 'replaced': True}),
    (['commit-passkey', '--handle', HANDLE, *NAMED, '--discard'], DISCARDED),
    (['commit-passkey', '--handle', HANDLE, *NAMED, '--discard', '--replace'], DISCARDED),
    # ----- captures -----
    ([*CAPTURE, '--handle', HANDLE], CAPTURED),
    ([*CAPTURE, '--handle', HANDLE, '--replace'], {**CAPTURED, 'capture_delivery': native_fields.READ_DELIVERY}),
    ([*CAPTURE, '--new'], {**CAPTURED, 'created': True, 'capture_delivery': android_route.READ_DELIVERY}),
    ([*CAPTURE, '--new', '--replace'], CAPTURED),
    (['deliver-secret', '--sink', 'api', '--field', 'client_secret', HANDLE], DELIVERED),
    (['deliver-secret', '--sink', 'web-1', '--field', 'client_secret', HANDLE], {**DELIVERED, 'sink': 'web-1', 'restarted': None}),
    (['deliver-secret', '--sink', 'other', '--field', 'client_secret', HANDLE], DELIVERED),
    (['deliver-secret', '--sink', '-api', '--field', 'client_secret', HANDLE], DELIVERED),
    (['deliver-secret', '--sink', 'api', '--field', 'Password', HANDLE], DELIVERED),
    (['capture-totp', '--target', HANDLE, '--handle', HANDLE, *NAMED], TOTP_CAPTURED),
    (['capture-totp', '--target', HANDLE, '--handle', HANDLE, *NAMED, '--qr'],
     {**TOTP_CAPTURED, 'capture_delivery': secrets_capture.CAPTURE_DELIVERY}),
    (['commit-totp', '--handle', HANDLE, *NAMED, '--site-accepted'], COMMITTED),
    (['commit-totp', '--handle', HANDLE, *NAMED, '--site-accepted', '--replace'], {**COMMITTED, 'replaced': True}),
    (['commit-totp', '--handle', HANDLE, *NAMED, '--discard'], DISCARDED),
    # ----- a secret from a file or standard input -----
    (['save-secret', *NAMED, '--stdin'], STORED, b'hunter2-hunter2\n'),
    (['save-secret', *NAMED, '--stdin'], STORED, 'p\u00e4ss "\\ \U0001f600\r\n'.encode()),
    (['save-secret', *NAMED, '--stdin', HANDLE], {**STORED, 'saved': 'updated'}, b'hunter2-hunter2'),
    (['save-secret', *NAMED, '--stdin'], {'ok': False, 'error': 'refused hunter2-hunter2'}, b'hunter2-hunter2'),
    (['save-secret', *NAMED, '--stdin'], {'ok': False, 'error': 'refused', 'unlock_blocked': False}, b'als'),
    (['save-secret', *NAMED, '--stdin'], STORED, b'x' * 32768 + b'\r\n'),
    (['save-secret', *NAMED, '--stdin'], STORED, b'\x7f"' * 9000),
    (['save-secret', *NAMED, '--stdin'], STORED, '\u20ac'.encode() * 10900),
    (['save-secret', *NAMED, '--file', 'SECRET'], STORED),
    (['save-secret', *NAMED, '--file', 'LINK'], STORED),
    (['save-secret', *NAMED, '--file', '/'], STORED),
    (['save-secret', *NAMED, '--file', '/dev/null'], STORED),
    # ----- codename and relay -----
    (['codename', 'show'], SHOWN),
    (['codename', 'set', 'Laptop'], SHOWN),
    (['codename', 'set', 'two  spaces'], {'ok': False, 'invalid': True, 'error': 'refused', 'codename_protocol': 1}),
    (['codename', 'clear'], {**SHOWN, 'codename': None}),
    (['relay', 'status'], RELAY_STATE),
    (['relay', 'status'], {'ok': True, 'relay': None, 'active_origin': 'https://a_b'}),
    (['relay', 'enable', '--relay', 'https://relay.akdbx.invalid'], RELAY_STATE),
    (['relay', 'rotate'], RELAY_STATE),
    (['relay', 'disable', '--forget'], RELAY_STATE),
]
