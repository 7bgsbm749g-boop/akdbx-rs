# Capture a shown-once secret and deliver it (0.20.0)

For shown-once secret operations on Android, see [Android pins and commands](android.md#additional-android-operations-0501).

For an authenticator (TOTP) setup key, use `capture-totp` instead: see
[automatic authenticator enrollment](totp-enrollment.md). It also reads a
setup QR code (`pin-password-target --mode read --qr`, `capture-totp --qr`);
`capture-secret` refuses such a QR read pin and uses it up.

Use this when a website shows a new secret once (an OAuth client secret, an API
key, a webhook signing secret) and the task needs it stored and later written
to a service configuration. The broker reads the page element itself, saves
the value as a protected KeePass field and writes it only to a sink that the
operator configured at broker start. The value never enters a tool response,
chat, argv, screenshot, log or evidence file.

Require from `akdbx status`: integer `secret_capture_protocol: 1`,
`secret_capture_delivery: "chromium-dom-read-v1"`, `password_browser_configured:
true` for capture on the CDP route, or (0.32.0+) `extension_capture_protocol: 1`
and a paired fill extension 0.4.0 for `--route extension`, and integer `secret_sink_protocol: 1` with the sink name in
`secret_sinks` for delivery. The CLI refuses an older broker before it sends
anything. A source or CLI update does not activate a running broker.

## Never look at the secret

After the site shows the secret, do not take a screenshot, accessibility
snapshot, page text dump, `innerText`/`value` read, clipboard copy or video of
that page. The secret stays visible until you navigate away, so plan the
selector before you generate it, then capture, then leave or reload the page.
Do not click the site's copy button: that puts the value on the clipboard.

Find the selector from structure only: the element's tag, `id`, classes,
attributes and position relative to fixed page text. A structural query may
return counts, tags, ids, class names, lengths and bounding boxes; it must not
return text content or values. If no selector without page text identifies one
element, stop and report that blocker.

## 1. Point at the element and pin it

Focus the element that shows the secret: a read-only text input, or an element
with `tabindex`. For an element that cannot take focus, a structural script may
set `element.tabIndex = -1` and call `element.focus()`, returning nothing. On
the extension route, fill extension 0.25.0 or newer
(`extension_read_focus_min_version`) focuses a non-editable text element
itself when it pins, so skip the focus step there. It never focuses a
read-only input (focusing one can select its text); the person focuses that. Do not
select, double-click or drag over the text: on X11, Chromium publishes any
selected text (also a scripted selection) to the PRIMARY selection, where other
programs can read it. Pins accept focus only and refuse while any text is selected, also inside the
focused input; focus by script rather than with Tab, which can select an input's
text. Then pin it, like a password
field, with the new read mode. If the pin says `the page does not have focus
(bring the browser window to the front and show the tab)` (0.61.9+; extension
route: fill extension 0.26.0+), the window is behind another app, the tab is
hidden or the address bar has the focus: fix that and pin again. That message
never depends on the selector, so do not change the selector for it:

```bash
akdbx pin-password-target --mode read --page-id PAGE_ID --frame-id MAIN_FRAME_ID \
  --top-url EXACT_HTTPS_URL --selector '#new-client-secret'
```

The receipt is `{"ok": true, "target": "...", "expires_in": 30, "target_delivery": "chromium-password-dom-v1"}`
(`"extension-dom-v1"` with `--route extension`, which reads through the paired
extension in the user's own browser; take the page and frame IDs from
`list-password-frames --route extension`). The extension route reads only in
the top document. It cannot verify the text's exact position and visibility
through padded or transformed iframe owners. Use the CDP route for a supported
same-site child frame.
The pin is single use and expires after 30 seconds. It refuses unless:

- the page has the exact HTTPS top URL, page ID and frame ID (a same-site child
  frame needs `--frame-origin` as described in the target-fill guide; a
  cross-site frame chain refuses);
- the selector uses only tag names, `#id`, `.class`, `:nth-of-type(n)` or
  `:nth-child(n)`, joined by spaces or `>` (attribute selectors and other
  pseudo-classes refuse, so a pin result cannot test the secret's value);
- the selector matches exactly one visible element in the viewport (not
  `visibility: hidden`, `opacity: 0`, `display: none`, `inert` or zero size);
- the page has focus and the element itself is focused;
- the element is a read-only text input or a leaf element that holds only text
  (no child elements), and not a password, textarea, select or editable element;
- its rendered text, trimmed of surrounding blanks, is one non-empty token of at
  most 4096 characters with no space, line break, control or invisible character;
- the text is on screen and uncovered. From 0.102.8 (fill extension 0.32.6) one
  line may be cut off at its end by its box, if a see-through layer with exactly
  the same text lies over it: the pin needs the start of the line, at least eight
  font sizes wide, and reads the whole value (CDP and extension; an Android pin
  still refuses it);
- the text is not a preview: a value with `…` or `•` refuses (0.102.8). A preview
  written with other characters (`sk-...AbCd`, `sk_live_****AbCd`) is saved as
  shown, because a real key can hold them: never pin a masked list row;
- it is a text read pin: a QR read pin (`--qr`) is for `capture-totp --qr` only.

**A key shortened in the middle ("start…end", 0.102.8).** Some pages draw two
cut-off copies of the whole key and lay a see-through full copy over them for
selection. Pin the leaf that draws the start: the first of the shortened copies,
whose box starts at the left edge of the field. A leaf is on the wrong layer when
its colour is transparent or a `clip-path` hides it.

A cut-off key without that layer refuses, because the box can hold only a part of
the key. Make the window wider or the page zoom smaller until the whole key is
visible, then pin again. Pages can also split a key into two boxes that are both
fully visible: the pin then saves only the box that you pinned. When a page draws
the key in more than one box, compare the receipt's `length` with the known length
of the site's keys before you use the saved value.

## 2. Capture into an explicit entry

New record (choose verified title, account, HTTPS URL and an existing group):

```bash
akdbx capture-secret --target TARGET --field client_secret --new \
  --title 'Example OAuth app' --username 'CLIENT_ID' \
  --url 'https://github.com/settings/applications/1234' --group 'Web'
```

Existing entry (fresh `search` handle and all four exact metadata values;
`--replace` is required if the field already exists):

```bash
akdbx capture-secret --target TARGET --field client_secret --handle HANDLE \
  --title TITLE --username USERNAME --url URL --group GROUP [--replace]
```

The page's (or child frame's) exact origin must equal the entry's main URL
origin or one of its additional URLs. The broker re-verifies the page, frame,
element, focus and value before it reads, then rereads the
encrypted file after the save. Any mutation of the element, navigation, focus
change, blur or value change after the pin refuses with
`nothing saved`. The receipt is only:

```json
{"ok": true, "state": "saved", "created": true, "field": "client_secret",
 "length": 40, "metadata": {...}, "capture_delivery": "chromium-dom-read-v1"}
```

On the extension route, `capture_delivery` is `"extension-dom-read-v1"`.

The field is a protected custom string. The entry records its name in
`akdbx.captured-fields`; `search` shows `captured_fields` and, for new records,
`secret_record: true`. A new secret record has no site password, so login and
password fills refuse it. Field names are letters, digits and underscores;
standard KeePass fields, `otp`, `TOTP*`, `KP2A_URL*` and `akdbx*` names refuse.

If capture refuses after the site showed the secret, do not read the page to
find out why. Fix the selector or pointing and pin again while the secret is
still shown. If the page has changed, generate a new secret on the site only if
the task authorizes it, and revoke the unused one.

## 3. Deliver to a configured sink

```bash
akdbx deliver-secret --sink repus-env --field client_secret -- HANDLE
```

Use a fresh `search` handle for the entry. The sink, not the caller, fixes the
file path, the `KEY` in its `KEY=VALUE` file, the owner, group, mode, the field
name, the required entry origin and an optional fixed restart command. The
agent cannot pass a path, key or command. The receipt is only:

```json
{"ok": true, "state": "delivered", "sink": "repus-env", "field": "client_secret",
 "restarted": true}
```

The receipt does not say whether the file already had this value. `restarted` is `true`
when the configured restart command succeeded, `false` when it failed and `null`
when the sink has none. Verify the service's non-secret outcome (for example a
health or status endpoint), never the file content.

Refusals write nothing: an unknown sink, a field other than the sink's field,
an entry not on the sink's origin, a field that capture did not save or that is
not protected, a value that an environment file cannot hold unquoted (only
`A-Z a-z 0-9 . _ + / = : @ % , ^ -`; a shell would expand `~`), a duplicated key, any quote or backslash
in the file, or a symlinked, hard-linked or
foreign-owned path. The handle is consumed either way.

Operators define sinks in a JSON file passed as `serve --secret-sinks PATH`
(or `AKDBX_SECRET_SINKS`). Sinks owned by another account use the root-owned,
socket-activated helper described in the repository's `docs/secret-sinks.md`.
Adding or changing a sink needs the operator and a broker restart; an agent
must not edit the sink file or helper to reach a new destination.

## Namecheap API Access (0.102.7)

Use this route for an existing production key. It needs an unlocked broker,
the current paired fill extension (0.32.5 or newer) and a verified Namecheap
login whose saved username is the API username. Check `akdbx status` for
`paired: true` and `version_status: current`. After pairing, search again.
Check the signed-in account before opening API Access. The login must already
allow the exact dashboard origin `https://ap.www.namecheap.com`. Follow the
normal approval procedure if it does not.

Keep DevTools off. Do not inspect the page with a screenshot, accessibility
tree, script, clipboard or text dump. Do not generate, reset or copy the key.
Use only the paired extension and desktop input. Start with the dashboard URL
below. The optional final slash must match the page exactly.

```bash
URL=https://ap.www.namecheap.com/settings/tools/apiaccess/
akdbx list-password-frames --route extension --top-url "$URL"
akdbx search Namecheap
akdbx namecheap-page --top-url "$URL" --page-id PAGE_ID --frame-id MAIN_FRAME_ID --pin-key
akdbx capture-secret --target TARGET --field namecheap_api_key --handle=HANDLE \
  --title TITLE --username USERNAME --url ENTRY_URL --group GROUP
```

Use the returned `page_id` and `main_frame_id`, the fresh read target and
the exact metadata of the selected login, including its own URL. Capture
within 30 seconds. The extension looks for one visible 32-digit hexadecimal
value beside an English API Key label or on the same line after `API Key:`.
It counts one label inside nested emphasis tags once and applies the usual focus and
visibility checks. The [API Access illustration](https://www.namecheap.com/support/knowledgebase/article.aspx/10502/2208/namecheap-terraform-provider/)
shows an update time and Reset beside the key. The extension can pin the key
when it is a separate first element followed only by the recognized English
timestamp, the Reset control or both. It never activates Reset.
It cannot focus a read-only input for you. A masked,
ambiguous or unsupported key must stay uncaptured. Do not probe for it.
API use requires the special pin and an existing entry. A generic capture
cannot enable API use or replace the bound key. Check for a saved field before any retry.

### Check one approved IPv4 address

```bash
akdbx namecheap-page --top-url "$URL" --page-id PAGE_ID --frame-id MAIN_FRAME_ID --client-ip IPV4
```

The command only observes the page. It can also inspect
`https://ap.www.namecheap.com/settings/tools/apiaccess/whitelisted-ips`
with or without a final slash. After navigation, set URL to the new exact
address and repeat the frame listing. Use only the same paired browser and
verified tab. Stop if the tab or account is uncertain.

On the separate list, Add IP, the IP form and the IP table can be outside the
heading wrapper. A failed check returns only a fixed reason. Treat a missing
control or a false `ip_listed` as unconfirmed. Never infer that an IP is absent.

* For `page-reload`, reload the verified tab after the extension update.
  For `page-inactive`, restore focus. For `page-unavailable`, check pairing
  and version. Get fresh frame IDs after each change.
* For `key-offscreen` or `ip-controls-unavailable`, check the viewport with
  desktop scrolling and repeat the same check. Do not guess coordinates.
* After one click on `add_ip`, wait about 4 seconds for the form to open, then
  run the same check again. The form can be a dialog, or an overlay that
  declares no dialog role (akdbx 0.102.7 or newer for the CLI and the broker). An
  overlay must lie in front of the covered Add IP button, start with the title
  Add IP and hold exactly one IP field, which must itself be in front. Ignore
  `ip_listed` while the form is open. Only controls in view are returned. Stop
  if a form is returned without `ip`, or if `save` is missing after the fields
  are filled.
* If the check returns `add_ip` again, or one of these codes, wait a few seconds
  and repeat the same check once. Then stop. Do not click `add_ip` again.
  `ip-dialog-frame` means a frame lies in front of the list.
  `ip-dialog-hidden` means the page marks the fields in front as hidden.
  `ip-dialog-unsupported` means the form is not confirmed as Add IP.
  `ip-dialog-obscured` means something covers the controls of a dialog.
  `ip-form-unrecognized` means a form or field is there, but no enabled field
  has a recognized IP address label.
  `ip-overlay-unrecognized` means something covers the Add IP button and no IP
  form was confirmed in front.
  `ip-controls-obscured` means a control in the viewport failed the hit test.
  Do not guess a point or submit.
* `key-label-ambiguous` means multiple possible labels or labelled lines.
  `key-ambiguous` means conflicting values or field associations.
  `key-field-layout` means the adjacent field contains unsupported content.
  Stop for all three. Never choose between candidates.
* For any other `key-*` or `ip-*` reason, stop that operation. Report only
  the reason and which of the two supported pages was in use. Do not inspect
  the page to diagnose it.

* Coordinates are centres in viewport CSS pixels. Use a known viewport origin
  and scale, such as full screen at 100% zoom and 1:1 display scale. Never
  guess a browser offset. Recheck after scrolling and before each action.
  The extension checks the IP heading’s own panel, one Add IP dialog or one Add IP overlay.
  On API Access it can also locate an Edit button immediately after a header
  if the section explicitly identifies that header’s unique title.
  It cannot infer associations across panels. Missing or duplicate controls
  give no usable point. A key must be the only value directly beside its
  label. Mixed text, such as a mask followed by another ID, cannot identify it.
* Only if authorized to add this address, use `edit`, then `add_ip`. Verify
  `focused` on `ip` and `description` before typing each non-secret value.
  Require `ip_entered: true` for the intended address before using `save`.
  If a password is required, focus `password`, check its focus, then use
  `akdbx pin-password-target --route extension --top-url "$URL" --page-id PAGE_ID --frame-id MAIN_FRAME_ID --mode password --password-purpose current-password --selector 'input[type=password]:focus'`
  and `akdbx fill --mode password --target TARGET -- HANDLE` with a fresh
  login handle. Never type the password. Stop on a failed pin or fill.
* After saving, reopen the list and require `ip_listed: true` for one visible
  matching IP column cell in a simple table with a single header row.
  Nested tables and spanning cells cannot confirm an address. False means
  unconfirmed. It does not establish
  absence. Do not submit again on that basis.

### Check the API from the approved host

```bash
akdbx search Namecheap
akdbx namecheap-domains --client-ip IPV4 -- HANDLE
```

Use a fresh handle for the same entry and the broker's approved public IPv4
address. The broker sends one HTTPS POST to the production
[domains.getList](https://www.namecheap.com/support/api/methods/domains/get-list/)
endpoint. Only the total count comes back. Check it against the expected
account. No sink file is needed. The normal fill budget applies. If the
broker requests approval, use `akdbx approve --handle=HANDLE` and follow the
private approval instructions. Never log a request body or raw API reply.

A failure returns one fixed `reason` (akdbx 0.102.9 or newer for the CLI and
the broker), and never text from the reply:

* `api-not-sent` and `api-login` mean that nothing was sent. For `api-not-sent`,
  search again and use a fresh handle. `api-login` means that the login does not
  allow the dashboard origin, has a username that the API does not accept, or
  holds no key captured for this username.
* `api-timeout` and `api-network` mean that no complete reply came.
  `api-http-status` gives a status other than 200 as `http_status`.
* `api-error` means that Namecheap refused the call. `error_number` is its number
  in the [error code list](https://www.namecheap.com/support/api/error-codes/).
  It is missing if the reply has no usable number.
* `api-reply-format`, `api-reply-command` and `api-reply-total` mean that a reply
  came but was not recognized: not a Namecheap XML reply, not the reply to this
  command, or without one valid total.

Report the reason and its number. If no reason is returned, check `akdbx status`.
Repeat the call once at most, and only after `api-not-sent`, `api-timeout` or
`api-network`.
