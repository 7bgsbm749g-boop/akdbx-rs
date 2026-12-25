# Save and fill identity details (0.18.2)

For identity field operations on Android, see [Android pins and commands](android.md#additional-android-operations-0501).

Require `identity_protocol: 1` from `akdbx status`. On the CDP route,
delivery also requires `identity_delivery: "cdp-identity-element-v1"` and
`identity_browser_configured: true`; the broker uses its configured password
browser profile, or the card browser profile if there is no password profile.
The extension route needs a paired extension, and native field and Android
pins need their own capabilities (see the
[support matrix](../../../docs/support-matrix.md)). A source or CLI update alone does not
activate an existing broker. Follow the skill's private unlock workflow if
the broker is locked.

## Save

First look for the user's existing identities:

```bash
akdbx search-identities ''
```

- One identity fits the task (for example the user's only personal record):
  add or change the missing field on it with `update-identity` (below).
  Do not create a duplicate.
- None fits: create a new one.
- Several could fit: ask the user which one to use, or whether to create a
  new one. Give only the titles and groups.

Search leaves out identities that share the same title and group. If the user
says a matching identity exists but search does not return it, ask the user
which title to use; do not create another one.

```bash
akdbx create-identity --title 'Home shipping' --group 'Personal' --fields tel
akdbx subscribe-write WRITE_HANDLE --webhook-url-file /private/temporary/url-file
akdbx write-status -- WRITE_HANDLE   # after the event
akdbx cancel-write -- WRITE_HANDLE
```

Before you give the user the page, register a one-shot write-result webhook
for its `write_handle` (0.53.0+, `write_notifications_protocol: 1`) and end
the turn: see [resume after a private save page](write-notifications.md). Do
not poll `write-status` while the user works on the page.

Ask only for the fields the task needs. Pass them with `--fields`, a
comma-separated list of the field keys in the fill table below (for example
`--fields tel` or `--fields tel,email`; `street-address` is a fill token, not a
saved field, so use `address-line1` and the other lines). The private page then
shows only those fields, and the broker accepts and stores only those fields.
Without `--fields`, the page shows the contact and address fields. A date
of birth appears only when you request `bday`. The three date parts are
fill tokens only. `--fields` needs
`identity_fields_protocol: 1` from `akdbx status` (0.28.2); the CLI refuses
before sending the request otherwise.

Supply a short non-secret label and an existing group path. Keep personal
details out of labels, arguments, notes and agent responses. Give the user the
returned `private_url` within the private task. The user enters and confirms
the details on that page. The form accepts trimmed, single-line values and
requires at least one value. Country code uses two letters (for example `DE`).
The save button shows a busy bar while saving. A save then ends on a small
`Success` screen (`Identity saved to vault`, and the title and group it was
saved as), the same as a card page; an error keeps the form with an error
state on the button (`Page expired`, `Not confirmed`). A correctable form
error keeps the page open with the message under the button. The page expires
after five minutes unless you ask for a longer lifetime (below).
Only `state: "saved"` from `write-status` confirms persistence; the
`akdbx.write-result` event tells you when to check it. Use `cancel-write` to cancel a pending page. The broker refuses a duplicate
identity label in the same group.

### The user may rename the identity on the page (0.52.1)

The page shows the title in a text field that the user may change. A new
title is saved in the same write as the fields. An unchanged or empty title
field keeps the title you gave. The page applies the `--title` rules (up to
4096 bytes, no line breaks or control characters) and refuses a title that
another identity in the same group already has; the form stays open with the
message. The group cannot be changed on the page. After the save,
`write-status` returns the saved `title` and `group` with `state: "saved"`.
Use that title, not the one you gave, to search for the identity again.

## Update an existing identity (0.28.3)

```bash
akdbx search-identities 'Home shipping' --exact --group 'Personal'
akdbx update-identity --title 'Home shipping' --group 'Personal' --fields tel -- HANDLE_FROM_SEARCH
akdbx subscribe-write WRITE_HANDLE --webhook-url-file /private/temporary/url-file
akdbx write-status -- WRITE_HANDLE   # after the event
```

Requires `identity_update_protocol: 1` from `akdbx status`. Pass a fresh
search handle and the exact title and group the search returned, and
`--fields` with only the fields to add or change. The broker refuses a used
or expired handle, a title or group that does not match, and a title and group
that more than one identity shares. The private page shows only those fields,
with empty inputs; it never shows the saved values. A field the user leaves
empty keeps its saved value, and at least one field must be filled in. Saving
changes only the filled-in fields, keeps the `akdbx.identity=v1` marker and the
protection on every field, and keeps the previous version in the entry
history. The receipt, `write-status` states, the write-result event,
`cancel-write`, page lifetime, title field and save button are the same as for
`create-identity`. A new title replaces the old one in the same write; the
entry history keeps the old title.

## Page lifetime (0.51.0)

```bash
akdbx create-identity --title 'Home shipping' --group 'Personal' --fields tel --valid-minutes 25
```

`create-identity` and `update-identity` take `--valid-minutes N`: the private
page stays valid for N whole minutes, from 1 to 30. Without it the page stays
valid for 5 minutes. Use a longer lifetime when the user cannot enter the
details at once, for example when the user asked for it or a page already
expired unsaved. The receipt reports `expires_in` (seconds) and `expires_at`
(UTC, for example `2026-11-26T12:30:00Z`), and the page shows the expiry time
in the viewer's time zone. Tell the user the expiry time with the link. A
longer lifetime changes nothing else: the page is still single use, still
needs its token, and still becomes invalid when the vault changes. A vault
lock (idle timeout, screen lock or `lock`) also ends the page, and opening
the page does not keep the vault open, so a lifetime cannot be longer than the
broker's `lock_timeout_seconds`; the default page is cut to it. The CLI
refuses a value outside 1 to 30 or longer than the lock timeout before
sending, and refuses `--valid-minutes` unless `akdbx status` shows
`save_page_lifetime_protocol: 1`; the broker refuses such a value too.

## Fill

Verify the exact HTTPS site and select the correct account or form. Inspect
the label, field type, selector and autocomplete token without reading input
values. For the configured password browser profile, `list-password-frames
--top-url EXACT_HTTPS_URL` provides tab and frame IDs. See [target discovery](target-fill.md)
for the retained browser target. By default the field frame must have the top page's
exact HTTPS origin. Supply the exact URL of each, including its path and any
query or fragment. The two URLs are identical for a main-frame field. If either
URL contains personal data or a private token, do not put it on the command
line and do not ask the user: write it to a mode-0600 file without printing
it, pass `--top-url-file FILE` or `--frame-url-file FILE` in place of the
plain flag, and delete the file after the pin. See
[exact URL with a private token](target-fill.md#exact-url-with-a-private-token).

For a user-authorized checkout only, when the processor hosts the address or
contact field, use `--address-processor` with the exact frame URL on
`pin-identity-target` or `capture-page-shape --kind identity` (0.78.0+).
Verify the shop, processor and intended recipient first. The processor must
be on the built-in or user-approved list. All ancestors must share the top
origin. A sibling domain alone does not qualify. Dates of birth, phone-digit
challenges and verification codes cannot use this option. On the extension route use fill
extension 0.30.0 or later. Use `--frame-url-file` for long URLs up to 256 KiB.
Keep the entire query and fragment.

Focus the intended field and use one fresh pin and search handle per field.

```bash
akdbx pin-identity-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --frame-url EXACT_HTTPS_FIELD_DOCUMENT_URL \
  --selector '#postal-code' --field postal-code
akdbx search-identities 'Home shipping' --exact
akdbx fill-identity --field postal-code --target TARGET_FROM_PIN -- HANDLE_FROM_SEARCH
```

Search returns the title, group path and handle for up to 20 case-insensitive
label matches, subject to the response size limit. Use `--exact` for the full
case-sensitive label and `--group EXACT_GROUP_PATH` for the group. These filters run before
the limits. Select the exact label and group. If more than one entry has the
same label and group path, the broker omits those entries. Search does not
inspect personal field values. A pin lasts 30 seconds. A search handle
lasts up to five minutes. Each is consumed on the first fill attempt.

Use the matching HTML autocomplete field token:

| Token | Saved detail |
| --- | --- |
| `name`, `given-name`, `additional-name`, `family-name` | Full name or the separately saved name part |
| `address-line1`, `address-line2`, `address-line3` | Individual postal address lines |
| `street-address` | Saved address lines joined with line breaks. Use a textarea for multiple lines. |
| `address-level2`, `address-level1` | City or locality and state, province or region |
| `postal-code` | Postcode |
| `country`, `country-name` | Two-letter code or separately saved name |
| `tel`, `email` | Phone number and email address |
| `tel-national` | National significant digits from the saved `tel`. Requires `--format national --calling-code CODE`. |
| `bday` | The complete date of birth for a date input or an ISO date text field. |
| `bday-day`, `bday-month`, `bday-year` | Only the requested part of `bday` for a separate field. |

Text inputs, compatible email and telephone inputs, and a street-address
textarea can receive values. Single-select country and region controls
require a unique enabled option whose value matches the stored text exactly.
An absent saved value or a conflicting token always refuses. A missing
autocomplete token can take an explicit field purpose (below), except for
`tel-national`.
The broker also refuses a hidden, unfocused, covered, ambiguous, or changed
field. A cover means one that takes pointer events at the field centre; from
0.61.4 no route refuses a click-through cover (`pointer-events: none`)
([visibility checks](https://docs.akdbx.org/security/#visibility-checks-what-they-stop)). It uses the retained DOM element and sends no keys, focus changes,
clipboard data or form submission. By default the fill sends no events.
For a form that tracks edits, use
`fill-identity --notify-page` to send bubbling `input` and `change` events
on the pinned field after setting its value. The page can validate, advance,
or submit the form in response. Check its non-secret state before continuing.
This option requires fill extension 0.9.0 or newer on the extension route.
It also works on Android Chrome pages; native controls and Android app fields
refuse it, because they have no page to notify.

### Field inside a clipped drawer or modal (0.36.3)

Card and identity pins refuse a field when the field or an ancestor has CSS
that can hide part of it: `clip`, masks, filters, `backdrop-filter`, a blend
mode, and `clip-path`. From 0.36.3, the extension route (fill extension 0.7.2)
accepts one `clip-path`: `inset(...)` with only `px` or `%` lengths, on an HTML
block or atomic inline element with one box, when the field's whole border box
lies inside the inset rectangle of that element's border box (each inset
widened by a 0.1% rounding margin). Side drawers and modals often use a
negative inset such as `inset(-32px 0px -32px -32px)` only to trim their own
shadow; it hides nothing inside the drawer, so the field pins. The pin checks
it again at the fill. This requires fill extension 0.11.1 or newer on Firefox.

The CDP route still refuses every `clip-path`: its in-page JavaScript cannot inspect
closed shadow roots. CDP itself can traverse shadow roots with
`DOM.getDocument` and `pierce: true`. The in-page check must refuse the inset
because it cannot exclude a hidden transform. A closed shadow wrapper that mirrors the drawer keeps
its size but swaps the edges the inset clips. For a field in such a drawer,
pin with `--route extension`:

```bash
akdbx pin-identity-target --route extension --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --selector '#recipient-add-input' \
  --field tel --field-purpose tel
```

### Field slotted into a shadow root (0.60.5)

A field in the page can be drawn through a component's shadow tree (it is
*slotted* into it). The style guard checks every element that draws the field,
so from 0.60.5 (fill extension 0.23.2) it also checks the wrappers of the shadow
root it is slotted into: an `opacity: 0`, a mask, a filter or a clip there
refuses the pin. This covers same-origin frame elements above the field and,
for a payment processor's card frame, the frame element on the merchant page.
The extension route sees closed shadow roots (`chrome.dom`) and checks their
wrappers too. The CDP route cannot see inside a closed shadow root, so it
refuses a field when one of those ancestors hosts a closed shadow root, at the
pin and again before and after the fill; pin such a field with
`--route extension`. The refusal is the same `target unavailable` as for any
other hidden field (issue #69).

The extension route still refuses:

- an inset that cuts any part of the field, before the pin or after it;
- `round` corners, `calc()`, a reference box keyword (`padding-box`), and every
  other shape (`polygon()`, `circle()`, `ellipse()`, `path()`, `url()`);
- an inset on an element that is not HTML, has more than one box, or is
  inline, a table or a list item;
- a scale, rotation, perspective, motion path or `zoom` on the clipping
  element or any element above it (a pure translation is accepted), an SVG
  element above it (a `foreignObject` viewport scales it), a rendered size
  that differs from its layout size, or the clipping element or an element
  above it slotted into an open or closed shadow tree.

A refusal is the usual `target unavailable, changed or unsupported`. Password
pins do not use this style check.

### Field without an autocomplete hint (0.35.1)

Many sites have phone, name and address inputs with no autocomplete token.
Require `identity_field_purpose_protocol: 1` from `akdbx status`. First verify
from the page itself that the field takes this detail: its label, placeholder,
`name`, `type` and the form around it. Then add `--field-purpose FIELD` with
the same value as `--field`:

```bash
akdbx pin-identity-target --route extension --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --selector 'input[name="phoneNumber"]' \
  --field tel --field-purpose tel
```

- With the purpose, the broker also accepts a field with no autocomplete
  attribute, an empty one, or only `on`.
- `autocomplete="off"` needs `--allow-autocomplete-off` as well (only
  together with `--field-purpose`).
- A token for another detail still refuses, for example `email` when you
  pin `tel`, and so does a sub-token such as `tel-national`. A purpose that
  differs from `--field` refuses before the request is sent.
- Every other guard stays: exact URL, permitted origin, unique selector, visible
  and uncovered field (as above), focus, compatible input type, 30-second single-use
  pin, and no value in any output. A hint that changes after the pin refuses
  the fill. Never add or rewrite page attributes to make a field eligible.
- The CDP and extension routes apply the same rules. The extension route
  needs fill extension 0.7.0 or newer (`extension_browsers` in `status`
  shows `version_status: "current"`); the broker refuses a purpose pin to an
  older extension.

### Date of birth (0.102.1)

Use `akdbx status` to check `identity_bday_protocol: 1`. Use the desktop
CDP route or a current paired fill extension (0.32.0 or later). The
extension works with DevTools off. Use the page's own HTTPS origin. The
toolbar popup, native apps, Android and `--address-processor` cannot fill
these fields.

Look for an existing identity first. Match the exact non-secret title and
group. Request just the missing detail on the private page.

```bash
akdbx search-identities ''
akdbx search-identities "$title" --exact --group "$group"
akdbx update-identity --title "$title" --group "$group" --fields bday -- "$handle"
akdbx subscribe-write "$write_handle" --webhook-url-file "$webhook_file"
akdbx write-status -- "$write_handle"   # once, after the event
```

Only if no identity fits, use `akdbx create-identity --title "$title"
--group "$group" --fields bday` in place of the update. Before sharing
the link, register the [write notification](write-notifications.md).
Only the user enters the date. Never ask for it in chat or put it in a
label, command, log or screenshot. The broker checks the calendar date and
rejects a future date. A saved receipt gives the title and group to use.

Verify the recipient, the date of birth label and the intended empty
control without reading any value. A browser can present one native date
input as three spinbuttons. For that input use `--selector 'input[type=date]:focus'`
and `--field bday` once. A single text input must accept `YYYY-MM-DD`.
For separate controls use the part that the control itself names. Number
inputs take integers. Text and telephone inputs take two digits for day
and month and four for year. Do not infer a part from position, size or
the spinbutton role alone. Verify the visible purpose even with a matching
token. Stop if a label describes a different date or period of validity.
The broker rechecks the nearest named fieldset or group. It cannot
interpret other headings or every language. Verify the page yourself.

For example, focus the verified Day input. Keep the exact page URL in an
owned mode-0600 file. Use the current frame ID from the listing. Use
`main_frame_id` only when the control is in the main document.

```bash
akdbx list-password-frames --route extension --top-url-file "$top_file"
akdbx pin-identity-target --route extension --top-url-file "$top_file" \
  --page-id "$page_id" --frame-id "$frame_id" --selector 'input:focus' \
  --field bday-day --field-purpose bday-day
akdbx search-identities "$title" --exact --group "$group"
akdbx fill-identity --field bday-day --target "$target" -- "$handle"
```

Use a fresh pin and a fresh search handle for Month (`bday-month`) and
Year (`bday-year`). Omit `--field-purpose` for a matching standard token.
When the field has no hint or only `on`, use the verified purpose as above.
Only add `--allow-autocomplete-off` with that purpose for `off`.
For CDP use `--route cdp` for both discovery and pinning, and add
`--frame-url-file "$frame_file"` on the pin. Use the appropriate
`--browser-slot` on a broker with browser slots.

From 0.102.4 (fill extension 0.32.3), a group called Date can contain
native text inputs named Date Day, Date Month and Date Year. First check
that the visible heading says Date of birth. The generic group cannot
prove that. For these inputs use the pin above with
`--selector 'input[type="text"][role="spinbutton"][aria-labelledby]:focus'`.
The references must identify one part in plain text. A separate title or
another independent label stops the fill. Use a fresh pin for each focused
part. Leave an occupied input alone, even if it appears to show a hint.

Some forms use editable numeric `role="spinbutton"` segments. These need
a matching `--field-purpose`, an unambiguous accessible label, an empty segment or
its own `DD`, `MM` or `YYYY` placeholder, and a stable selector such as
`[role="spinbutton"][aria-label^="day" i]`. Focus the segment first.
The segment can name itself or reference nonempty plain text. An external
label must have no child elements or separate ARIA name. An image, a form
control or a placeholder alone cannot identify a part.
Use `--notify-page` on the fill only when the site's edit handlers are
authorized to run. A segment receives one `beforeinput` event for that
part. The widget must consume it and show the same number in its text
and `aria-valuenow`. A display-only widget cannot be filled. Ordinary
inputs use `--notify-page` only if they need `input` and `change`.

The page can advance or submit on an edit. Check only its non-secret
state. Stop on an uncertain result and never retry automatically. Never
modify page attributes, type, paste or fill a hidden backing input.

### Phone number next to a country picker

Check the selected calling code and which part of the number the page asks
for. The broker does not inspect or change the picker. Confirm the phone's
country before supplying a code, especially for a saved number with a trunk
`0`. Never read the saved number or the filled field to do this.

**National field.** For a focused `tel` or `text` input marked
`autocomplete="tel-national"` (0.101.1+), require
`identity_tel_national_protocol: 1` and `national` in `identity_tel_formats`
in `status`. Use the same field on both commands. For example, with +44
selected and a UK phone number, use the current IDs, URLs and selector.

```bash
akdbx pin-identity-target --route cdp --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --frame-url EXACT_HTTPS_FIELD_DOCUMENT_URL \
  --selector '#phone' --field tel-national
akdbx search-identities 'Home shipping' --exact --group 'Personal'
akdbx fill-identity --field tel-national --format national --calling-code 44 \
  --target TARGET_FROM_PIN -- HANDLE_FROM_SEARCH
```

The pin needs the actual token. Omit `--field-purpose`, `--allow-autocomplete-off`
and all split-digit options. The fill requires both options shown. It uses
the saved `tel` and never falls back to the raw or international number.
Use `--notify-page` only when the page needs events and the possible effects
are authorized. If the result is uncertain, check non-secret page state
before any further action. Use a fresh pin and handle for each fill.
The extension route needs fill extension 0.30.3 or later. CDP and Android
Chrome need no extension. App controls and the popup cannot use this field.

**Whole phone field.** For `--field tel`, choose the format the page expects,
`--format national` or (from 0.36.1) `--format international`. Require
`identity_tel_formats` in `status` to contain the format you use:

```bash
akdbx fill-identity --field tel --format national --calling-code 44 \
  --target TARGET_FROM_PIN -- HANDLE_FROM_SEARCH
akdbx fill-identity --field tel --format international --calling-code 44 \
  --target TARGET_FROM_PIN -- HANDLE_FROM_SEARCH
```

- `national` fills the national significant number, digits only: no `+`,
  `00`, country calling code or trunk `0`. Spaces, hyphens, dots, slashes and
  brackets are dropped. `international` fills `+`, the calling code and that
  number (`+447...`). The saved value does not change.
- `--calling-code DIGITS` (no `+`) is the code the page's picker shows. A saved
  `+...` or `00...` number refuses unless it has that code, so a number of
  another country never goes next to the picker (for a `0...` number, see
  below). Check the picker shows the
  right country before you fill.
- A saved number in national form with one trunk `0` (`07...`, 0.36.1) works
  only with `--calling-code`, which tells the broker the country. The broker
  drops the `0` only for countries where the `0` is never part of the number
  (for example 44 UK, 49 Germany, 33 France, 61 Australia; the full list is
  `TRUNK_ZERO` in `crates/akdbx/src/identities`, from Google libphonenumber), and
  only for a number of a length that country uses. Other countries refuse: in
  Italy (39) the `0` is part of the number, Russia (7) uses `8`, Hungary (36)
  uses `06`, Argentina (54) and Brazil (55) put other digits next to it.
  Without `--calling-code` it refuses: the country is unknown. A bracketed
  area code (`(020) 7946 ...`) works too.
- For a `0...` number the broker cannot check the country: it takes
  `--calling-code` as the number's country, and a wrong code fills a wrong
  number. Give it only when the user told you the phone number's country, and
  set the picker to it. The identity's address `country` is not the phone's
  country (a French address can go with an Australian mobile); if you do not
  know, ask the user.
- For those trunk-0 countries a `0` after the calling code (`+44 07...`)
  refuses: it is the wrong number a page made from `07...` and a +44 picker.
- A `(0)` marker, letters or an extension refuse: the broker cannot split
  the number safely. If a fill refuses, ask the user to update the identity's
  phone number in international form with `update-identity --fields tel`.
- A refusal never shows the number. Only `--field tel` accepts both formats.

### Missing digits of the phone number in split boxes (0.55.0)

Some sign-up pages check the phone number before they send a code: "We'll
send a code to *********28. Enter the missing digits from the last four
digits of your number." They show one single-character box per digit; the
boxes for the known digits are disabled and already show them. Fill each
empty box with its own pin, one digit at a time:

```bash
akdbx pin-identity-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --frame-url EXACT_HTTPS_URL \
  --selector '#codeEntry-0' --field tel --phone-digit 1 --of-last 4
akdbx search-identities 'Phone (mobile)' --exact
akdbx fill-identity --field tel --notify-page --target TARGET_FROM_PIN -- HANDLE_FROM_SEARCH
# Then the next box: a fresh pin with --phone-digit 2 and a fresh search handle.
```

Require `identity_phone_digit_protocol: 1` from `akdbx status`. On the
extension route it needs fill extension 0.20.0 or newer; the broker refuses
the pin to an older one. Native field and Android pins do not take it.

- `--of-last M` is how many last digits the page names ("the last four
  digits": 4), from 2 to 8. The page must show one single-character box for
  each of those M digits, the known ones included (as disabled boxes).
  `--phone-digit N` is the box's place among them, counted from 1 on the left.
- If the page shows the known digits as text, or has boxes only for the
  missing digits, do not use a digit pin, and never lower M to the number of
  boxes: the broker would then fill the wrong digits and could not notice. The broker fills digit N of the last M digits of
  the saved `tel`, counted from the end of the number, and nothing else. Read
  N and M from the page's own text and box labels (`Enter code digit 1`);
  never read or type the digits yourself.
- Only ASCII digits of the saved value count. Spaces, a leading `+`,
  hyphens, dots, slashes and brackets are dropped. Letters, an extension or
  any other character refuse, and so does a number with fewer than M digits.
- The pinned box must be a focused, visible, enabled, editable `<input>` of
  type `text`, `tel` or `number` with `maxlength` 1 (`inputmode=numeric` is
  fine; any autocomplete value is accepted). The nearest element around it
  that holds another such box must hold exactly M of them, with the pinned box
  at place N. A disabled or read-only box, a wider box, a wrong place or a
  wrong box count refuses. The exact URL, same-origin frame, cover and
  30-second single-use pin checks are those of any identity pin.
- Known digits: before the write, every disabled or read-only box of the
  group that shows one digit must show the saved number's digit at its place.
  If one differs, the page asks about another phone number and the fill
  refuses with nothing written. The masked text (`*********28`) is not
  checked: its wording and place vary too much to read reliably. Check
  yourself that it names the number you expect to fill.
- `--field-purpose`, `--format` and `--calling-code` do not apply. A digit
  pin with `--format` refuses.
- Use `--notify-page` when the page must see the digit (most do); its handler
  may move the focus to the next box, and the fill still confirms. Pin the next
  box after the focus moved there.
- The receipt is the usual `{"ok": true, "filled": "tel", ...}`. The digit,
  the number and the masked text never appear in any output.

A receipt reports the field token and delivery outcome. Check the site's
non-secret state without reading the filled value. On an uncertain response
or timeout, check the destination before taking any further action. Use
fresh references for a deliberate retry.

## Extension route (0.21.0)

`pin-identity-target --route extension` pins the field through the paired akdbx
browser extension. Only frames of the top origin are accepted, and receipts
carry `identity_delivery: "extension-dom-v1"`. Read
[the extension route](extension.md).

## Toolbar popup (fill extension 0.15.0)

The user can fill an address with a click: focus an address field, open the
akdbx popup and choose the identity. From fill extension 0.15.0, the popup
applies the identity pin's own checks to the focused field and to each
partner field of the same form, section and address part (`shipping` or
`billing`): the autocomplete grammar and field table above, the input types,
the select rules, the style guard, the hit test, exact page URLs and only
frames of the top origin. It sends the `input` and `change` events of
`--notify-page`. It has no `--field-purpose` and no `--format`: a field
without a matching token stays empty. A `tel` field fills as saved. A
`tel-national` field stays empty because the popup has no calling code.
A field outside the visible part of the page stays empty. Details:
[user-click workflow](extension.md#user-click-workflow).
