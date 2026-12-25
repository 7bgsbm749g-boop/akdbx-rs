# Field rules and pin reasons

Every fill route asks the same two questions about a field before the broker
reads a secret: does this field take this detail, and can the user see it?
`crates/akdbx/src/field_rules.rs` holds one JavaScript copy of both rules. The
password, card, identity and code pin scripts run it on the CDP route, the fill
extension embeds the same scripts, and the toolbar popup uses it too, so a
field shape that one route takes is taken by the others.

## Which check applies to which kind

| Check | Username | Password | Card | Identity | Code |
| --- | --- | --- | --- | --- | --- |
| Element type (`field-kind`) | `text` or `email` input | `password` input | `text`, `tel` or `password` input, a `<select>` or a custom dropdown for an expiry month or year | `text` input (`email`, `tel` for those details), `<select>` for a country or region, `<textarea>` for a street address, [date controls](#date-of-birth) | `text`, `tel`, `number`, `password` input (code), `text`, `url` (webhook URL) |
| Autocomplete token names the detail (`token-conflict`) | `username` | `current-password` or `new-password` (or the named purpose) | `[section-*] [billing] cc-*` | `[section-*] [shipping\|billing] [home\|work\|mobile\|fax\|pager] field` | any value |
| No token or only `on` (`token-missing`) | refused (a username takes no purpose) | needs a named purpose | needs a named purpose | needs a named purpose | taken |
| `autocomplete=off` (`token-off`) | refused | needs a named purpose and its own flag | same | same | taken |
| Shown: enabled, not hidden, in view (`field-disabled`, `field-hidden`, `field-offscreen`; the popup's other fields of the form may be anywhere on the page) | yes | yes | yes | yes | yes |
| Not covered at its centre (`field-covered`) | yes | yes | yes | yes | yes |
| Style guard: no transform, clip, filter, mask or blend on the field or an element that draws it (`field-style`) | no | no | yes | yes | yes |
| Has the keyboard focus (`field-focus`) | with the password pin | yes | no | yes | yes |

The token grammar is the HTML `autocomplete` grammar: an optional section, an
optional address group, an optional contact kind for a phone or email, then
the detail. A named purpose is the agent's statement, after it checked the
page, that the field takes this detail (`--field-purpose`); in the popup it is
the user's choice. A purpose never overrides a token that names another
detail. A `tel-national` pin requires its own token on a `tel` or `text` input
even when the page has a separate country picker. Missing hints, `on`, `off`
and other phone tokens all refuse. Only a [national phone fill](identities.md)
with an explicit calling code can use this pin. The popup skips it.

The card, identity and code pins also run the style guard
(`card_processor.styleChain`: transforms, clips, filters and masks on every
element that draws the field) and check each same-origin frame element on its
parent page (shown, style guard, and the hit test at the field's centre mapped
through each frame: `frame-owner`). A card frame of another origin cannot see
its parents, so the broker checks its `<iframe>` element on the merchant page
and the browser's hit test at the field's mapped point (`frame-owner`). The broker checks
the request against the tab first: an HTTP page (`page-insecure`), another page
or frame (`page-changed`, `frame-changed`), and the frame rule (`frame-cross-site`
for an identity or code field outside the top page's origin, or below a frame
of another site; `frame-not-processor` for a card frame of another site that is
not a listed or approved processor). From 0.78.0, an identity pin with
`--address-processor` and an exact frame URL may also target a listed or
approved checkout processor below top-origin ancestors. Dates of birth
are excluded. The processor field still needs focus
and the owner checks. The extension route requires fill extension 0.30.0.
A box of a split phone-digit challenge
must be the digit's box in a group of that many boxes (`field-place`). A field
drawn through a closed shadow root is named `field-shadow` (0.69.0): the page
cannot see the root's wrappers, so the broker finds the root over CDP and
refuses, on the page and in a card frame of another origin. The fill extension
can see closed roots, so it checks their wrappers' styles instead. The few
checks that these codes cannot describe stay generic: the custom dropdown's
list, a closed-root check that cannot finish, and a frame walk that cannot
finish (a parent frame of another origin).

## Date of birth

The [date of birth tokens](identities.md#date-of-birth) apply only to
empty fields on the top page's origin. A complete date needs an HTML
`date` input or an ISO date `text` input. A separate part can use a
`number`, `text` or `tel` input. The pin checks the token, label and
constraints again at delivery. A different part, a conflicting token, an
expiry label, an existing value or a partially entered number or date
stops the fill. A cleared native input can still have a default value
that determines which steps are valid. The pin checks that value too.
On a text or telephone input an empty `pattern` rules out every
nonempty value. The pin tests this constraint before writing.

For a missing hint or `on`, verify the date of birth label and supply a
matching `--field-purpose`. For `off`, also supply `--allow-autocomplete-off`.
A split field without a token must identify the part, for example Day,
Month or Year. Width and position cannot distinguish a day from a month.

Check the visible purpose even with a matching token. A token can identify
a native input with a localized label. The broker cannot interpret all
languages. It refuses conflicting part names and English expiry or
validity cues such as `Valid through`. This can also refuse a legitimate
date field that uses the word `valid`. A native input with no other
label can take its name from its `title`. The pin checks the closest named
`fieldset` or `role="group"` and checks it again at delivery. It skips
unnamed wrappers and refuses if the search needs more than eight groups.
Other headings and CSS-generated text are outside this check.

From 0.102.4, a text input with `role="spinbutton"` can share a group
label of **Date**. Its `aria-labelledby` references must name just Day,
Month or Year, optionally preceded by Date. For example, two plain text
references can form **Date Day**. The date label alone does not identify
the part or the purpose. Verify the visible date of birth heading and use
the corresponding token or verified purpose. The pin checks past the
generic group for an enclosing named group or fieldset. A second independent
label, a title or a conflicting group stops the fill. A placeholder such as
`DD` is a hint only. Literal text in the input counts as an existing value.

An editable `span` or `div` with `role="spinbutton"`, numeric input mode
and an unambiguous accessible part label needs an explicit purpose and
`--notify-page`. The field must be empty or show its own placeholder.
The placeholder alone cannot label an editable segment. Use the segment's
own `aria-label` or an `aria-labelledby` reference to plain text. A
self-reference can include the segment's own label. Other references must
point to nonempty plain text with no child elements or separate ARIA name.
An image or a form control cannot supply this text. These
checks cannot reproduce every name a screen reader can compute.
The pin sends one
cancelable `beforeinput` event containing only that part. The widget must
consume the event and report the same number in its visible text and
`aria-valuenow`. If `aria-valuetext` still announces an empty field, the
result is uncertain. A display-only element or a hidden backing field cannot
receive a date. The page may advance focus to a sibling segment or submit
the form. If confirmation fails after dispatch, the result is uncertain.
Never retry that fill automatically.

## Reasons

A pin that refuses before any secret is read names its cause with one code from
`crates/akdbx/src/reasons.rs`, in the response's `reason` field. Each code describes
page or frame state that the agent can already see; no code depends on a saved
value. A refusal after the broker has read an entry (a value that does not fit,
the delivery, a fill-time check) stays generic.

`--explain` on `pin-password-target` runs every check, arms nothing and lists
each failed check in order, every failed check of a field included. It runs on
both routes with the same frame checks (the extension route needs fill
extension 0.28.0). For card,
identity and code pins the broker reads the first reason after the pin script
refused, with the same rules and style guard on the same page; `akdbx
capture-page-shape` (below) lists every reason for any kind and arms nothing.
From fill extension 0.29.0 a card, identity or code pin through the extension
names its reason too: the extension runs the same diagnosis in the field's
document after its pin script refused, and names a changed tab or frame and a
card frame whose owner on the merchant page fails; the broker names the frame
rule from the browser's frame chain. The broker passes on only a code of the
table, and only for these kinds.

## Page shapes

For a date of birth, a shape keeps only fixed control terms in the type,
role, input mode and autocomplete attributes. It omits free text from
the target and surrounding controls because a label can repeat a date.
The CLI checks for birth date protocol 1 before requesting this capture.
It also filters the attributes in replies from older brokers when
capturing other fields, since the same form can include a birth date.

When a rule refuses a field that it should take, the fix is a change to the
general rule with the field's structure as its test, never a branch for one
site. `akdbx capture-page-shape` takes the same page, frame, selector, kind and
field arguments as the pin and records, through the CDP route:

- the field, its ancestors and the other controls of its form: the tag, an
  allowlist of attributes (`id`, `name`, `type`, `autocomplete`, `role`,
  `data-testid`, `maxlength`, `pattern`, `inputmode`, `hidden`, `disabled`,
  `readonly`, `inert`, `tabindex` and the structural ARIA attributes such as
  `aria-label`, `aria-haspopup` and `aria-controls`, never `aria-valuenow` or
  `aria-valuetext`, which hold what a field shows), the computed styles that
  the guards read, and the geometry;
- the hit test at the field's centre, the focus, and whether the field is in
  the top frame;
- the reasons that a pin of that kind gives on this page, with the same
  `--field-purpose` and `--allow-autocomplete-off`, or `--phone-digit` and
  `--of-last` for a box of a split phone-digit challenge.

It reaches the frame the pin reaches, also a processor frame that the browser
runs in its own process, and runs that frame's merchant-side check, also when
the field itself has a reason (the hit test needs the field's point, so a
hidden, offscreen, covered or disabled field skips it; a style reason does not,
0.69.0). A page or
frame that no longer shows the named URL gives its reason (`page-changed`,
`frame-changed`, `frame-cross-site`) and no shape: another document is never
recorded. It prints the page's and the frame's origins, never a
full URL, because a path or query can hold a private token. It never reads a
value, reads no vault data and works while the vault is locked; while locked,
the user's approved processor list is not read, so a frame on it counts as
unlisted. A free-text attribute containing an email address or any digit
is replaced with `[redacted]`, including on other controls in the same form.
This protects short date parts when capturing an unrelated field. The
capture keeps numeric lengths, tab order and standard `address-line` and
`address-level` tokens. A section name with digits becomes `section-redacted`.
Numeric patterns and IDs lose detail. For replay, a reviewed fixture can
supply its own target ID to `render` if the original ID was redacted, and
the position of the target among the other controls for a digit challenge.
Computed styles that contain a URL are redacted. Fixture replay uses local
effects to reproduce the style refusal without loading the resource.
Names, ids and labels can still carry page text,
so a person reads every shape before it becomes a fixture: keep the raw capture
in the evidence store, remove anything personal, and commit only the reviewed
copy under `tests/page_shapes/` with a `request` and the expected `reasons`.
`tests/e2e/page_shape_render.py` builds a page from a shape, and
`tests/e2e/test_page_shapes.py` checks that each fixture has no values and that the rebuilt page gives the
same first reason to a pin of the fixture's own kind (card, identity, code,
password or username; 0.69.0).
