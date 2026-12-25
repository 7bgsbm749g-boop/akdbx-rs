# Payment cards (0.14.0)

Cards use ordinary KDBX entries with custom fields; no format extension is
needed. `akdbx.card=v1` identifies a card. Cardholder name, number, expiry month,
expiry year and optional security code use protected custom strings named
`akdbx.card.name`, `.number`, `.month`, `.year` and `.csc`. These field names are
akdbx conventions; other clients can display them as custom fields.

`create-card --title LABEL --group EXISTING_GROUP` opens a private card-save
workflow. Enter card values only on the returned private HTTPS page. Never
put them in command arguments, agent messages or notes. `update-card HANDLE
--title EXACT_TITLE --group EXACT_GROUP` prepares an update. Updates preserve
the previous entry in KDBX History. To fix only the cardholder name, broker
0.61.5 adds `edit-card HANDLE --title EXACT_TITLE --group EXACT_GROUP --name
"NEW NAME"` (`card_edit_protocol: 1`), with no private page: the name is
printed on the card, so the agent may send it. It never returns or changes
the number, expiry or security code (the broker reads them only to check that
the save kept them), and its receipt does not repeat the name. `write-status`, `cancel-write` and
`subscribe-write` (0.53.0) apply to these saves. Persistence reopens and verifies every protected field before
replacing the encrypted vault. A private page expires after five minutes.
From 0.51.0, `--valid-minutes N` (1 to 30, and not longer than the vault
lock timeout) keeps it valid for N minutes. The receipt reports `expires_in`
and `expires_at` (UTC), and the page shows the expiry time. The page stays
single use and tied to the vault revision, and a vault lock still ends it.

The page prefills `--title` and `--group`. The user can change the title, and
on a new card can choose another existing group (the KeePass folder) from a
list. The page does not create groups, and an update keeps the card's group.
Before saving, the page checks the number (Luhn checksum and length for the
detected Visa, Mastercard or American Express brand), the expiry (month 01 to
12, not in the past) and the security-code length for the brand. It shows the
detected brand and an error under each wrong field. The broker repeats the
same checks, so a request that bypasses the page is refused; a refused form
stays open for correction. The save button shows a busy state; a save then
ends on a small `Success` screen (0.52.1), and a final error shows `Page
expired`, `Vault changed`, `Cancelled` or `Not confirmed` on the button. A saved
`write-status` includes the final non-secret `title` and `group`.

`search-cards QUERY` returns only title, group, brand, last four digits and a
single-use handle. Ordinary login search excludes card entries; password
operations refuse card records. Expired cards cannot be filled.

On the CDP route, card delivery uses a retained DOM element in a private isolated JavaScript world
through Chrome DevTools Protocol. It never sends keyboard events, Tab or submit,
and cannot direct input into the browser address bar through keyboard focus.
The broker checks the exact HTTPS page/frame URLs, unique selector, matching
`autocomplete` card token, element identity, editability, visibility and
occlusion. It repeats input identity and local DOM checks in the same JavaScript
task as the native value setter. Separate browser-native hit tests before and
after dispatch skip click-through layers (`pointer-events: none`, from 0.61.4)
and require the exact retained input/iframe owner at the point. A focus change cannot select a different destination. Replacement,
navigation, expiry or unsupported markup refuses the fill. An interrupted
delivery is reported as uncertain and must not be retried automatically.
The extension, native field and Android routes have their own checks; see the
[support matrix](support-matrix.md).

Configure the broker with `serve DB --card-browser-profile /absolute/USER_DATA_DIR`
or `AKDBX_CARD_BROWSER_PROFILE`. This must be the existing, owned, mode-0700
Chrome **user-data directory**, containing an owned, non-symlink,
non-group/world-writable `DevToolsActivePort` file from a loopback debugging
port. The broker does not launch/restart Chrome, enable debugging, change
profiles or fall back to X11. Keep this directory and the debugging connection
private. An unconfigured/unsupported browser refuses fills; storage and search
remain available.

Before sending any WebSocket bytes, the broker verifies that its UID owns the
server side of the connected loopback TCP socket using Linux's bounded
/proc/self/net/tcp table (macOS: the kernel TCP record; Windows: the owner
process's user, session and integrity level). It keeps that exact socket and refuses redirects.
Missing or ambiguous ownership data refuses the connection, including stale
port files that point to another user's listener.

Chrome's debugging port grants browser control. Loopback binding alone does
not restrict it to one OS user. Use a host environment that restricts access
to trusted clients; the private profile-directory checks do not provide network
authentication for CDP. Do not enable a debugging port as an automatic workaround
for a refused fill.

After independently verifying the merchant and payment form, obtain the page
and frame IDs through your browser's DOM inspection tools, bring the intended
field into view, and pin its exact selector and autocomplete field type:

```bash
akdbx search-cards 'Personal Visa'
akdbx pin-card-target --page-id PAGE_ID --frame-id FRAME_ID \
  --top-url https://merchant.example/checkout \
  --frame-url https://merchant.example/checkout \
  --selector '#card-number' --field cc-number
akdbx fill-card CARD_HANDLE --target CARD_TARGET --field cc-number
```

Pins have a maximum lifetime of 30 seconds and are consumed on the first fill attempt. Use a fresh
search handle and pin for each field. Supported types are `cc-name`, `cc-number`,
`cc-exp-month`, `cc-exp-year`, `cc-exp` and `cc-csc`. Combined expiry requires
`--format MM/YY` or `MM/YYYY`; expiry year requires `--format YY` or `YYYY`.
Month/year selects are supported when the value matches an unambiguous option.
From 0.54.0, `pin-card-target --field-purpose FIELD` (with
`--allow-autocomplete-off` for `off`) pins a card field with no autocomplete
token (from 0.63.0 in every frame the card frame rule accepts, and also for
`cc-exp`) after the agent verified its purpose; a token
for another detail still refuses. With `cc-exp-month` or `cc-exp-year` it also
pins an ARIA dropdown button that owns one listbox (`aria-controls` or
`aria-owns`): the broker opens it and chooses the one option that names the
saved month or year, or refuses and leaves the selection as it was
(`card_field_purpose_protocol: 1`, fill extension 0.18.0 on the extension route).
Main frames and same-origin iframes are supported. Version 0.14.0 adds the
explicit `--processor adyen` pin option, gated by integer
`card_processor_frames_protocol: 1` and `adyen` in `card_processors`.
Only production HTTPS `checkoutshopper-live.adyen.com` secured-field iframes
attested by Chrome to the selected merchant tab are accepted. All intermediate
merchant frames must be same-origin with the top page. The broker retains
the input and iframe-owner elements in isolated worlds, refuses unsupported CSS
transforms, motion paths, filters, masks (including Chromium mask-box images) and clip shapes (from 0.36.3 the extension route accepts an
ancestor `clip-path: inset(...)` that holds the whole input), and checks exact URLs,
frame ancestry, identity and occlusion before and after dispatch, and preserves
the single-use pin, deadline and receipt-only contract. Child input checks run
in the write task; cross-process ancestor checks run separately. A changed or
lost post-dispatch guard is uncertain and must not be retried automatically.
Version 0.14.2 also supports explicit `--processor computop` when `computop`
is advertised in `card_processors`. Only `https://www.computop-paygate.com/payssl.aspx`
with no query/fragment and its four exact hosted card id/name pairs are accepted.
Those fields use `autocomplete=off`; this does not allow off on default or Adyen
routes. Computop expiry requires MM/YY. Every existing processor ancestry,
retained-node, visibility, native hit-test and receipt guard remains. POST-loaded
blank frames additionally require the retained unique merchant POST form, exact
processor action and matching target name.
Version 0.18.1 supports `--processor stripe` for the Stripe Payment Element
iframe used by Cloudflare. It accepts only the Stripe card-entry endpoint and
its exact card number, combined expiry (MM/YY) and security code inputs.
Version 0.24.0 also accepts Stripe's classic Card Element iframe
(`js.stripe.com/v3/elements-inner-card-<hash>.html`) under the same
`--processor stripe`, advertised as `stripe_card_element: true`. The frame path
selects the input set: only the `cardnumber`, `exp-date` (MM/YY) and `cvc`
inputs with no id and the matching autocomplete token; decoy inputs refuse.
The Card Element fills only through `pin-card-target --processor stripe`; the
extension popup refuses that frame.
Version 0.61.1 adds `--processor amazon` (`amazon` in `card_processors`) for
Amazon's own card form at checkout: the HTTPS `apx-security.amazon.<domain>`
iframe directly under the same storefront's `www.amazon.<domain>` page, from a
fixed list of Amazon storefronts. Chrome usually draws it in the merchant's own
process; both that and an out-of-process frame fill. Only the inputs with the
exact `data-testid` and `autocomplete` pairs for card number, expiry (MM/YY),
security code and name on card are accepted. The popup refuses that frame.
Version 0.61.2 also accepts the live checkout's shape: an iframe with no `src`
that one `<form method="post">` loads by its `name`, with the exact frame URL
as `action` (as for Computop). From 0.61.2 every Amazon pin on the extension
route needs fill extension 0.24.1. Version 0.61.4 fixes the CDP route on the
live form, which 0.61.2 and 0.61.3 refused: Amazon draws each input's outline
as two click-through divs over the input (`outline-outer`, `outline-inner`,
`pointer-events: none`). From 0.61.4 every CDP hit test (card, address and code
fields, processor frames, Android) skips click-through layers, as
`elementFromPoint` and the extension route do, so no click-through cover
refuses a pin or a fill. A cover that takes pointer events still refuses.

Version 0.63.0 replaces these vendor routes with one rule for every card frame
(`card_frame_rule: "merchant-site-or-processor-origin-v1"`). A card field may
be in a frame of the top page's origin, in another HTTPS origin of the top
page's own site (the same registrable domain under the Public Suffix List, the
rule framed passwords use: Amazon's `apx-security` frame, Stripe-hosted
Checkout), or in an exact HTTPS origin from a short, reviewed table of payment
processors, kept as data and listed in `status` as `card_processor_origins`:
`https://checkoutshopper-live.adyen.com`, `https://js.stripe.com` (Stripe
Elements, Checkout and its "habanero" card form) and
`https://www.computop-paygate.com`. Every frame above the card frame must have
the top page's origin. Inside the frame, fields bind by their standard
autocomplete token or the agent's `--field-purpose`, as on the merchant's own
page; the per-vendor path patterns, input tables and expiry-format rules are
gone. A POST-loaded blank frame and a moved (translated) dialog pass the owner
guard for every frame. `--processor` is accepted and ignored. DOM-bound
delivery, top-page origin binding, visibility and hit tests, single-use pins
and receipts are unchanged. Frames of other sites, shadow DOM and unrecognised
fields remain unsupported. Native applications use native field pins (0.44.0+). Merchant verification uses part of the pin's
lifetime, while the four-second fill deadline starts with the fill request.
An already expired pin is not issued.

From 0.78.0, `pin-identity-target --address-processor` can fill a focused
checkout contact or address field in an exact listed or user-approved payment
processor origin. It requires the exact frame URL. Other identity pins still
require the top origin. The broker checks approval again at fill. For card
and identity pins, `--frame-url-file` accepts up to 256 KiB. The CLI sends
only the origin and SHA-256 of a long URL. The browser route checks every
byte, including the fragment. These options also work with
`capture-page-shape`. The extension route needs fill extension 0.30.0 for
the new pin options.
See the skill's card guide for the
card frame rule, the processor table and independent merchant verification
requirements.

From 0.64.0 a processor origin that is not on the built-in list can still take
card fields once the user approves it (`card_processor_approval_protocol: 1`).
`akdbx processors approve --origin https://pay.example.com --shop
CHECKOUT_URL` returns a private page; it writes nothing. The page shows the
processor's registrable domain in large type, its exact origin and the shop
where the agent met it. Approve needs the vault passkey or master password, so an agent never
approves its own request. Then one line goes into one vault entry,
"akdbx: approved payment processors", for every card and every shop; the
user can read and delete lines there in KeePassXC. It syncs and stays
encrypted with the vault, and is never a settings file. A trusted user can
also send an approved origin to the built-in list: a box on the same page, or
`akdbx processors send`, signs a submission with a dedicated vault key used
only inside that approval, and `akdbx processors open-pr WRITE_HANDLE` opens
the pull request with only the origin, the date and the signature. See
[card processors](card-processors.md).

The success receipt contains only the field type and transport, never a card
value. It confirms the element accepted the value at dispatch; it does not
prove merchant acceptance or authorize a purchase. The intended page receives
the card values. A malicious page, compromised browser or process with the same
OS-user privileges remains outside this boundary. Do not read filled card values
back through browser tools or capture unmasked fields in screenshots.
