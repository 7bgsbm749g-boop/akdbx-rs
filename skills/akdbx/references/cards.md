# Card storage and field-bound delivery (0.14.2)

For card field operations on Android, see [Android pins and commands](android.md#additional-android-operations-0501).

Before using CDP, verify [client isolation](target-fill.md#operator-configuration).

Require CLI/broker card protocol 1: `cards_supported: true`, integer
`card_protocol: 1`, `card_delivery: "cdp-card-element-v1"`. `card_browser_configured`
must be true for filling. The CLI checks protocol capabilities before dispatch.
An edited checkout does not update the running broker. Do not restart or
reconfigure a shared browser or broker to work around a refused fill.

## Save or update

For an authorized save, run `create-card --title LABEL --group EXISTING_GROUP`.
For an authorized update, use `search-cards`, then `update-card HANDLE --title
EXACT_TITLE --group EXACT_GROUP`. Give the returned private URL to the user.
The user enters name, card number, two-digit expiry month, four-digit year and
optional security code directly into that page. Do not observe the form or put
card values in tool arguments, chat, files or screenshots.

The page prefills the title and group. The user can change the title. On a new
card, the user can choose another existing group (the KeePass folder the entry
is saved in; the page calls it the vault folder) from a list; the page does not create groups. An update keeps the
card's group. The page and the broker check the card number (Luhn checksum and
length for the detected brand), the expiry (01 to 12, not in the past) and the
security-code length; the broker refuses a bad form even if the page is
bypassed, and keeps the form open for correction. Do not tell the user a card
number is valid or invalid yourself; the page shows that.

The fields are protected custom strings in the encrypted KDBX entry, identified
by `akdbx.card=v1`. Existing cards in other clients need these explicit field
conventions; do not guess from arbitrary notes or extract the vault to import
them. `write-status WRITE_HANDLE` confirms `state: saved` and reports the final
non-secret `title` and `group` the user chose (0.28.1 and later); use those, not the values you
prepared, for later `search-cards` and `update-card`. `cancel-write`
cancels a pending page. A save page expires after five minutes; a vault revision
change invalidates it. A save receipt confirms vault persistence only.

From 0.51.0, `create-card` and `update-card` take `--valid-minutes N` (a whole
number from 1 to 30) when `akdbx status` shows `save_page_lifetime_protocol: 1`:
the page then stays valid for N minutes instead of five. Use it when the user
cannot enter the card at once, for example when the user asked for it or a page
already expired unsaved. The receipt reports `expires_in` (seconds) and
`expires_at` (UTC), and the page shows the expiry time in the viewer's time
zone; tell the user the expiry time with the link. The page is still single
use, still needs its token, and still becomes invalid when the vault changes
or locks. Opening the page does not keep the vault open, so N cannot be longer
than the broker's `lock_timeout_seconds`, and the default page is cut to it.
The CLI refuses a value outside 1 to 30 or longer than the lock timeout before
sending; the broker refuses one too.

Before giving the user a private save page, register an event-driven
notification so the authorized task can resume without asking the user to
report completion: `subscribe-write` (0.53.0+,
[write-result notifications](write-notifications.md), the same for every save
page) or `subscribe-card-save` ([card-save notification](card-save-notifications.md),
for older brokers; it still works). Require the advertised notification
protocol; installing a CLI alone does not update a running broker. Do not poll
`write-status`, create a polling schedule or give the subscription a waiting TTL.

### Fix the cardholder name (0.61.5)

To correct only the name on a saved card (for example a typo), do not open an
update page: run `search-cards`, then

```bash
akdbx edit-card HANDLE --title EXACT_TITLE --group EXACT_GROUP --name "NEW NAME"
```

with the fresh handle and the card's exact `title` and `group` from that
search. Check `card_edit_protocol: 1` in `akdbx status`; the CLI refuses an
older broker before it sends the request. The name is printed on the card, so
it is not a secret and may be an argument. The broker:

- changes only `akdbx.card.name` and keeps it a protected string; it never
  returns or changes the number, expiry or security code (it reads them only
  to check that the save kept them), and the command accepts no other card
  field. A card from another client without the optional security-code field
  keeps it absent; a card field that is not a protected string refuses;
- uses the private page's name rules: at most 128 characters, no control or
  format characters, not blank. The same name as now refuses;
- spends the handle on every request, also on a refusal, and refuses a wrong
  title or group, a login or identity entry, a locked vault, a vault that needs
  recovery, unavailable private writes and a future-dated entry (synchronize
  the clock);
- saves the previous version to the entry's KDBX History, sets a new
  modification time and verifies every card field before it replaces the vault.

The receipt is `{"ok": true, "state": "saved", "title": ..., "group": ...,
"name_changed": true}`. No receipt, error or log repeats the old or new name.

## Choose a card and destination

`search-cards QUERY` returns title, group, brand, last four digits and a
single-use, five-minute handle. Choose from these safe labels; resolve ambiguity
with the user instead of trying multiple cards. Login search excludes cards.

Verify the actual merchant, full HTTPS checkout URL, intended frame URL and
payment field through the browser's DOM tools. Get page/frame IDs and a unique
CSS selector without reading any filled values. Do not infer these identifiers
from an X11 window ID. Bring the actual field into view. A card field may be
in the main frame, in a frame of the merchant's own site, or in a frame of a
listed payment processor origin: one rule, with no vendor option (see
[Card frames: one rule](#card-frames-one-rule-0630)). In Firefox, choose `--route extension` and use the document ID
from `list-password-frames`. The broker checks the actual frame URL.
The native hit tests and Chrome out-of-process iframe checks described below
apply to the CDP route. The extension uses the DOM checks only. Neither route
refuses a click-through cover over a field from 0.61.4 ([Firefox covers](../../../docs/firefox.md#covers),
[visibility checks](https://docs.akdbx.org/security/#visibility-checks-what-they-stop)).
Frames of other sites, shadow DOM and unannotated fields must be refused,
except a field whose purpose you verified (see
[Field without an autocomplete hint](#field-without-an-autocomplete-hint-0540)).

```bash
akdbx pin-card-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url https://merchant.example/checkout \
  --frame-url https://merchant.example/checkout \
  --selector '#card-number' --field cc-number
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-number
```

If the checkout or frame URL contains a private token, do not put it on the
command line and do not ask the user. Write it to a mode-0600 file without
printing it, pass `--top-url-file FILE` or `--frame-url-file FILE` in place of
the plain flag, and delete the file after the pin. See
[exact URL with a private token](target-fill.md#exact-url-with-a-private-token).

From 0.78.0 a checkout `--frame-url-file` may hold up to 256 KiB (fill
extension 0.30.0+ on the extension route). Preserve the full URL, including
its fragment. For a processor-hosted address field, follow the
[identity pin instructions](identities.md#fill).

### Field without an autocomplete hint (0.54.0)

Some merchants build the card form themselves, in the main frame, with no
`cc-…` autocomplete tokens: plain inputs for the number and security code, and
expiry month and year as dropdown buttons that open a list. Require
`card_field_purpose_protocol: 1` from `akdbx status`. First verify from the
page itself that the field takes this detail: its label, `aria-label`,
placeholder, `id`, `name` and the form around it. Then add
`--field-purpose FIELD` with the same value as `--field`:

```bash
akdbx pin-card-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --frame-url EXACT_HTTPS_URL \
  --selector '#pidlInput_accountToken' --field cc-number --field-purpose cc-number
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-number
```

- `--field-purpose` takes `cc-number`, `cc-csc`, `cc-exp` (from 0.63.0),
  `cc-exp-month`, `cc-exp-year` or `cc-name`. With `cc-name` it also accepts
  the generic full-name token `name` (0.63.0; Amazon's name on card).
- With the purpose, the broker also accepts an input or select with no
  autocomplete attribute, an empty one, or only `on`. `autocomplete="off"`
  needs `--allow-autocomplete-off` as well (only together with
  `--field-purpose`).
- A token for another detail still refuses, for example `cc-csc` when you pin
  `cc-number`, and so does a token with a prefix the card grammar refuses
  (`shipping cc-number`). A purpose that differs from `--field` refuses
  before the request is sent.
- From 0.63.0 the purpose works in every frame the
  [card frame rule](#card-frames-one-rule-0630) accepts, processor frames included,
  for an `<input>` or `<select>`. A dropdown button (below) pins only in a
  document of the top page's own origin.
- Every other guard stays: exact URL, a frame the card frame rule accepts, unique
  selector, visible and uncovered field, input type `text`, `tel` or
  `password`, 30-second single-use pin, and no value in any output. A hint that
  changes after the pin refuses the fill. Never add or rewrite page
  attributes to make a field eligible.

#### Expiry month or year in a dropdown button

An expiry month or year that is a custom ARIA dropdown (not an `<input>` or
`<select>`) pins with `--field-purpose cc-exp-month` or
`--field-purpose cc-exp-year`. The pinned element must be one of:

- a `<button type="button">` with `aria-haspopup="listbox"` (and no role, or
  `role="combobox"`);
- an element with `role="combobox"` (and no `aria-haspopup`,
  `aria-haspopup="listbox"`, or, from 0.54.1, `aria-haspopup="true"` when the
  list it owns is not anything but a `role="listbox"`, as on Microsoft's card
  form; fill extension 0.18.1 on the extension route).

It must name exactly one list through `aria-controls` or `aria-owns` (both
only when they name the same id), must not be inside a link, button, label or
summary, and must not be `aria-disabled`. Any other button refuses at the pin.

```bash
akdbx pin-card-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url EXACT_HTTPS_URL --frame-url EXACT_HTTPS_URL \
  --selector '#pidlInput_expiryYear' --field cc-exp-year --field-purpose cc-exp-year
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-exp-year --format YYYY
```

The broker itself opens the dropdown with a DOM click, waits up to about
0.6 seconds for the list (an element with `role="listbox"` and the named id,
in the same document), and chooses the one enabled `role="option"` whose
visible text names the saved month (`MM` or `M`, for example `09` or `9`) or
year (`YYYY` or `YY`, for example `2031` or `31`). The year matches both forms
whichever `--format` you give. An option's `data-value` or `value` counts only
for a month, and only when its visible text is that month's English name or
three-letter abbreviation (`September` or `Sep` with `data-value="9"`): a list
that counts its values from 0 then refuses instead of choosing another month. It then confirms that
the button (or the label inside it) shows the choice, or that the option has
`aria-selected="true"`. No key is sent and no value is typed; the receipt is
the usual `ok` and field only.

- No matching option, more than one (for example both `9` and `09`), a
  disabled match, a list that does not appear, or an option that is a link,
  form control or submit button: the fill refuses with `card fill not
  started`. The broker closes the dropdown again if it opened it, and the
  selection stays as it was.
- A choice the page does not show within about 0.6 seconds is `uncertain`: do
  not retry automatically. Inspect the non-secret state of the dropdown
  (its visible text) instead.
- Month names alone (`September` with no value attribute, or in another
  language) do not match. Report such a form as missing support.
- The page's own handlers see the click, as they would for the user.

The CDP route supports both forms. The extension route applies the same DOM
checks and needs fill extension 0.18.0 or newer (`extension_browsers` in
`status` shows `version_status: "current"`); the broker refuses a card purpose
pin to an older extension.

### Card frames: one rule (0.63.0)

From 0.63.0 one rule decides which frame may take a card field: `akdbx status`
shows `card_frame_rule: "merchant-site-or-processor-origin-v1"`. It replaces
the vendor routes of older brokers (`--processor adyen|computop|stripe|amazon`,
with their path patterns and input tables). The CLI still accepts
`--processor` and ignores it; the broker refuses a request that carries the old
`processor` keys.

A card field may be in a document of:

1. the top page's own origin (the merchant's page, or a frame of its origin);
2. another HTTPS origin of the top page's own site: the same registrable domain
   under the Public Suffix List, the rule framed passwords use. Examples:
   `apx-security.amazon.co.uk` under `www.amazon.co.uk`, and `js.stripe.com`
   under Stripe-hosted Checkout on `checkout.stripe.com`. An IP address has no
   site, so it needs the exact top origin;
3. an exact HTTPS origin in the processor table, which `akdbx status` lists as
   `card_processor_origins`:

| Origin | Processor |
| --- | --- |
| `https://checkoutshopper-live.adyen.com` | Adyen secured fields |
| `https://js.stripe.com` | Stripe Elements, Checkout and Stripe's "habanero" card form |
| `https://www.computop-paygate.com` | Computop hosted card page |

The table is data, kept short and reviewed: the origin that receives the card
number decides, never the frame's path, so any page of a listed origin counts.
Another host of the same company (`m.stripe.network`,
`checkoutshopper-test.adyen.com`), a look-alike (`js.stripe.com.evil.test`),
HTTP, another port and a user name in the URL refuse. Every frame between the
top page and the card frame must have the top page's own origin: a listed
frame below a frame of another site refuses. This is stricter than framed
passwords: a frame of another origin of the same site between them refuses
too, because the visibility check maps the field through each frame above it
from the top page's own origin. An unlisted processor refuses until the user
approves it (0.64.0, below). Do not look for another workaround.

### The user's approved processors (0.64.0)

A processor origin that is not in the table can take card fields once the user
approves it, for every card and every shop. Require
`card_processor_approval_protocol: 1` in `status`.

```bash
akdbx processors approve --origin https://pay.example.com --shop "$CHECKOUT_URL"
```

`--origin` is the card frame's exact HTTPS origin (from the frame URL); `--shop`
is the checkout page where you met it. The receipt has `private_url` (path
`/processor`) and nothing is written yet. Give the user the link, register
`subscribe-write WRITE_HANDLE` (kind `processor`), and end the turn; never
poll. The page shows the processor's registrable domain, its exact origin
and the shop. Approve needs the vault passkey or master password, so you can never approve
your own request. After `state: "saved"` pin and fill as for a listed
processor. The approval is one line in the vault entry "akdbx: approved
payment processors"; `akdbx processors list` shows both lists. From 0.98.0
one approval covers the processor's whole site: every HTTPS host of the
approved origin's registrable domain on the default port (an approval of
`https://payments.example.com` also covers `https://hpp.example.com`). Do not
ask the user to approve an origin that the list already covers;
`processors approve` refuses it. An origin with a port is covered only by its
own exact approval, and an approved origin with a port covers only itself; the
built-in list stays exact. A trusted user
can also send an approved origin to the built-in list (see
[card processors](../../../docs/card-processors.md)); never send one unless
the user asks.

Inside an accepted frame the field binds as on the merchant's own page: by its
standard autocomplete token (`cc-number`, `cc-exp`, `cc-csc`, `cc-name`, ...,
with only a `billing` or `section-*` prefix), or by `--field-purpose` after
you verify the field on the page (see
[Field without an autocomplete hint](#field-without-an-autocomplete-hint-0540)).
There is no vendor input table: verify the field from its label, placeholder
and form, as on any page. Hidden fields and decoys refuse.

For a frame of another origin the merchant page's own isolated world checks the
`<iframe>` owner ([frame checks](#frame-checks)). Three owner shapes pass, for
every frame:

- the owner's `src` is the exact frame URL;
- the owner has no `src` (or `about:blank`) and a `name`, and its document has
  exactly one `<form method="post">` whose `target` is that name and whose
  `action` is the exact frame URL (Computop, the live Amazon checkout). The
  broker retains that form: a changed method, target or action, a second such
  form, a removed or moved form, or a changed iframe `name`, `src`, `srcdoc` or
  `sandbox` refuses the fill.
- extension route only (akdbx 0.97.1, fill extension 0.30.1): the hosted card
  page moved inside its iframe after it loaded (for example a Worldpay page
  that loads at `…/integration/wpg/corporate?OrderKey=…` and redirects to its
  `…/payment/start;jsessionid=…` session URL), so the owner's `src` no longer
  names the frame's document. The owner's `src` must then be an HTTPS URL on
  the same site (registrable domain) as the card frame's document (from akdbx
  0.98.0, fill extension 0.30.2; before, the same exact origin): for example
  a Worldpay page whose `src` is on `payments.worldpay.com` and whose session
  page is on `hpp.worldpay.com`. The extension's owner probe (a fresh nonce
  posted into each child window of the merchant page, which only the card
  frame's window hears) must name exactly one `<iframe>` of the merchant
  document. An `src` on another site, no `src`, a page that forwards a nonce,
  or no single owner refuses with `frame-owner`. The broker still applies the
  processor rules to the card frame's own document. The probe
  listener starts at `document_start`, so a checkout that was open before the
  extension loaded or updated refuses until it reloads: reload the payment
  page, then list the frames and pin again. The CDP route keeps the exact-`src`
  rule.

A moved dialog (a two-dimensional translation of the frame or an ancestor) is
accepted for every frame; rotation, scaling, perspective and covers refuse.
Keep the complete observed frame URL, query and fragment included.

The CLI refuses, before it sends the pin, a frame of another origin to a broker
without this rule. On the extension route a frame of another origin needs fill
extension 0.27.0 or newer; the broker never asks an older extension for one.

#### Examples

Stripe "habanero" (Stripe Checkout in setup mode, for example an invoice
payment in netcup's customer control panel): the iframe is
`js.stripe.com/v3/elements-inner-habanero-<hash>.html`, with the fields "Card
number", "Expiry (MM/YY)", "Security code" and "Name on card". The labels are
in the page's language; the tokens are not.

| Selector | Field |
| --- | --- |
| `#payment-numberInput` | `cc-number` |
| `#payment-expiryInput` | `cc-exp` (use the format the label shows, for example `--format MM/YY`) |
| `#payment-cvcInput` | `cc-csc` |
| `#payment-nameInput` | `cc-name` |

```bash
akdbx pin-card-target --page-id PAGE_ID --frame-id STRIPE_FRAME_ID \
  --top-url-file TOP_URL_FILE --frame-url-file FRAME_URL_FILE \
  --selector '#payment-expiryInput' --field cc-exp
akdbx fill-card SEARCH_HANDLE --target CARD_TARGET --field cc-exp --format MM/YY
```

- Stripe Payment Element (`elements-inner-accessory-target-<hash>.html`) and
  classic Card Element (`elements-inner-card-<hash>.html`): the same, by token.
  The Card Element's inputs have no ID; use `input[name="cardnumber"]`,
  `input[name="exp-date"]` and `input[name="cvc"]`.
- Adyen secured fields: by token, for example `input[autocomplete="cc-number"]`.
- Computop: the inputs say `autocomplete=off` and carry no card token. Verify
  each field from its label, then add `--field-purpose FIELD
  --allow-autocomplete-off`: `#creditCardHolder` (cc-name), `#_KKnr`
  (cc-number), `#expiry_date` (cc-exp) and `#cccvc` (cc-csc).
- Amazon (`apx-security.amazon.<domain>`, the storefront's own site): the
  number, expiry and security code bind by token
  (`input[data-testid="card-text-input"]`,
  `input[data-testid="date-expiration-text-input"]`,
  `input[data-testid="cvv-text-input"]`). The name on card has the generic
  `name` token: pin `input[data-testid="input-text-input"]` with
  `--field-purpose cc-name`. Amazon draws two click-through outlines over each
  input; the hit test skips them (0.61.4). The broker never clicks "Add and
  continue".

The user-click extension popup offers a card in every frame the rule accepts,
by the same tokens. It takes no field purpose, so Computop's fields and
Amazon's name on card need `pin-card-target`.

Pins have a maximum lifetime of 30 seconds; merchant verification uses part of
that lifetime. The fill deadline starts with the later fill request, so slow
verification does not consume its four-second dispatch budget. A pin that
expires during verification is refused instead of issued. Fill promptly.

### Frame checks

For a frame of another origin, the broker retains the actual input and the
merchant's iframe owner in separate isolated worlds. It checks the card input
in the write's JavaScript task,
and checks the exact merchant URLs, browser ancestry, retained iframe identity
and browser-native hit testing before and after dispatch. The native hit tests
skip click-through layers (`pointer-events:none`, from 0.61.4) and require the
retained input and iframe-owner nodes. A cover that takes pointer events, even a
transparent one, refuses.
Mask-box images and other unsupported CSS effects are refused. From 0.36.3 the
extension route (Firefox needs fill extension 0.11.1+) accepts an ancestor `clip-path: inset(...)` that holds the whole
input ([clipped drawer or modal](identities.md#field-inside-a-clipped-drawer-or-modal-0363));
the CDP route, other clip shapes and an inset on the merchant's iframe owner
still refuse. Cross-process parent and child
checks are separate operations; an interrupted or changed post-dispatch guard
returns an uncertain receipt, never proof that nothing was written. Do not
retry it automatically. No submit, keyboard, clipboard or agent-visible card
value is used. Use a fresh search handle and pin for every field.

Allowed field types: `cc-name`, `cc-number`, `cc-exp-month`, `cc-exp-year`,
`cc-exp`, `cc-csc`. For `cc-exp`, explicitly select `--format MM/YY` or
`--format MM/YYYY`; for `cc-exp-year`, select `--format YY` or `--format YYYY`
from the observed form. Do not guess the expiry format. Each field requires a
fresh search handle and fresh 30-second pin. The broker fills the retained DOM
element directly, regardless of keyboard focus. It sends no Tab or submit.

Never substitute `fill --mode password`, `pin-target`, X11 typing, clipboard or
agent-visible JavaScript values if the card transport is unavailable. Report
the unsupported field/frame or missing browser configuration instead. The
operator configures the existing browser's private local CDP connection through
`serve --card-browser-profile USER_DATA_DIR` or `AKDBX_CARD_BROWSER_PROFILE`,
or with one Chrome per agent desktop through `serve --browser-profile-root ROOT`;
this is deployment configuration, not an agent-selected endpoint or new profile.
With a root, `pin-card-target` names the desktop's slot with `--browser-slot SLOT`
(default `$AGENT_DESKTOP_SLOT`; see [agent desktop slots](target-fill.md#agent-desktop-slots)).
Before the WebSocket handshake, the broker checks the connected peer's reciprocal
established TCP tuple in bounded kernel metadata. Linux and macOS require the
socket owner UID. Windows requires the broker user, desktop session and integrity level and
rechecks the tuple while holding the owner process handle. Missing or ambiguous proof
refuses the connection. The verified socket is retained and redirects are refused.
Chrome's debugging port is a browser-control interface. Loopback alone does not
isolate it from other local users. The operator must provide host access controls
for trusted clients; profile ownership checks do not authenticate CDP clients.

## Verify without reading secrets

Only `ok`, the filled field type and transport enter a success receipt. Verify
non-secret UI validation or form progression; do not read the filled card value
back or capture it unmasked. A fill receipt does not prove merchant acceptance.
Refusals consume authorizations. After an uncertain response or connection
loss, stop and inspect non-secret form state; do not retry automatically.
Complete only the authorized task. Card fill alone never authorizes payment.

## Extension route (0.21.0)

`pin-card-target --route extension` pins the field through the paired akdbx
browser extension instead of a debugging port. `--frame-url` is optional on
this route; the broker uses the browser's own document URL. The
[card frame rule](#card-frames-one-rule-0630) is the same, and receipts carry `card_delivery:
"extension-dom-v1"`. Read [the extension route](extension.md).
