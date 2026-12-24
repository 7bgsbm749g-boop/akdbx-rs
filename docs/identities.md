# Identity and address records (0.18.2)

`create-identity --title LABEL --group EXISTING_GROUP` returns a private HTTPS
save page for contact and postal details. The personal fields are protected
custom strings on a standard KDBX entry. `--fields tel,email` (0.28.2) limits
the page and the stored fields to the listed fields. The default page
shows the contact and postal fields. `update-identity HANDLE --title --group --fields` (0.28.3)
adds or changes the chosen fields of one existing identity, selected with a
fresh `search-identities` handle; its page never shows the saved values, and
the previous version stays in the entry history. From 0.52.1, the user may
rename the identity on either page (same title rules and duplicate check as
`--title`), and a saved `write-status` reports the saved `title` and `group`.
From 0.51.0, both commands
take `--valid-minutes N` (1 to 30, and not longer than the vault lock
timeout; default 5) for a page that stays valid longer, and report
`expires_in` and `expires_at` (UTC); the page shows the expiry time. A vault
lock still ends the page. From 0.53.0, `subscribe-write WRITE_HANDLE` sends one
event when the page is saved, fails, is cancelled or expires
([write-result notifications](notifications.md#write-result-notifications-0530)), so an agent
does not poll `write-status`. `search-identities LABEL` returns
only labels, group paths and single-use handles. Login search excludes these
records. `pin-identity-target` and `fill-identity` deliver one field to a
verified and focused DOM element (CDP, or the extension in a Chromium browser
or Firefox), a native field pin or an Android pin. The default fill is silent. For a
form that tracks edits, add `--notify-page` to `fill-identity` to send bubbling
`input` and `change` events. A page handler can submit the form in response.
From 0.35.1, `pin-identity-target --field-purpose FIELD` (with
`--allow-autocomplete-off` for `off`) pins a field that has no autocomplete
token after the agent verified its purpose; a token for another detail still
refuses (`identity_field_purpose_protocol: 1`, fill extension 0.7.0 on the
extension route). `fill-identity --field tel --format national
[--calling-code CODE]` removes the `+` and country calling code for a phone
input next to a separate country picker (`identity_tel_formats`). From
0.36.1, `--format international [--calling-code CODE]` fills `+`, the code
and the national number, and both formats accept a saved national number
with a trunk `0` (`07...`) when `--calling-code` names a country whose trunk
`0` is never part of the number (`TRUNK_ZERO`, from Google libphonenumber
metadata; `tools/trunk_zero_table.py` prints it). Other countries, such as
Italy, refuse instead of guessing.

From 0.101.1, use `--field tel-national` on both the pin and the fill for a
focused `tel` or `text` input marked `autocomplete="tel-national"`. Check the
selected country and the phone's country first. For a +44 picker, use
`fill-identity --field tel-national --format national --calling-code 44`.
The broker reads the saved `tel` and sends only the national significant
digits. It requires both options and checks the code of a saved international
number. It cannot check the picker or infer the country of a trunk-prefixed
number. A `tel` pin still refuses this token. No purpose override is available.

Check for `identity_tel_national_protocol: 1` in `status`. The extension
route needs fill extension 0.30.3 or later. CDP and Android Chrome can use
this field without an extension. Native controls and the toolbar popup
cannot fill it.

From 0.36.3 (fill extension 0.7.2), card
and identity pins on the extension route (Firefox requires fill extension 0.11.1+) accept an ancestor `clip-path: inset(...)` (only `px` or
`%` lengths, no `round`) when the field's whole border box lies inside the
inset rectangle and nothing from that ancestor up scales, rotates, zooms,
slots it into a shadow tree or puts it in an SVG viewport: a side drawer
whose negative inset only trims its shadow. Every other clip
shape, `clip`, masks, filters and `backdrop-filter` still refuse. The CDP
route still refuses every `clip-path`, because its page script cannot inspect closed shadow
roots. From 0.60.5 (fill extension 0.23.2; 0.60.3 and 0.60.4 were tagged but not published), the style guard also checks the wrappers of a
shadow root that a field (or a processor's card frame) is slotted into: the extension route sees
closed roots, and the CDP route refuses a card, identity or code field that a closed shadow root
draws, at the pin and at the fill. From 0.55.0, `pin-identity-target --field tel --phone-digit N
--of-last M` pins one single-character box (`maxlength` 1) of a split "enter
the missing digits from the last four digits of your number" challenge that
has one box for each of the last M digits, the known ones included; the
fill writes only digit N of the last M digits of the saved number, and refuses
when a disabled box of the group shows a digit that differs from the saved one
(`identity_phone_digit_protocol: 1`, fill extension 0.20.0 on the extension
route). See
[identity workflows](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/identities.md) for
supported fields, target discovery and example commands.

## Date of birth

From 0.102.1, use `--fields bday` with `update-identity` or `create-identity`.
The user enters one date on a blank private page. The broker checks the
calendar date, rejects future dates and saves one protected `YYYY-MM-DD`
value. Updating an existing record preserves its other fields and its
history. Search, write events and receipts omit the date.

Check `identity_bday_protocol: 1` in `akdbx status`. Use CDP or a paired
desktop fill extension 0.32.0 or later. Each pin must name one empty,
focused field on the top page's HTTPS origin. The button in the browser
toolbar, native apps, Android and payment processor frames cannot fill it.

| HTML autocomplete token | Destination | What the broker sends |
| --- | --- | --- |
| `bday` | One native date input or an ISO date text input | The complete date |
| `bday-day` | Day | Only the day |
| `bday-month` | Month | Only the month |
| `bday-year` | Year | Only the four-digit year |

Use the same token on `pin-identity-target` and `fill-identity`. Each field
needs a new pin and a new search handle. The browser receives only the
requested part on a split form. Text and telephone inputs get two digits
for day or month. Number inputs get the integer. A single native date input
can expose several spinbuttons to assistive technology. Fill that input
once with `bday`.

See [field rules](field-rules.md#date-of-birth) for verified purposes and
editable spinbuttons. The [agent instructions](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/identities.md#date-of-birth-01021)
give the private save and fill commands.
