# Browser extension route (0.21.0; origin trust 0.29.0)

The extension route is a second delivery route next to the Chrome DevTools
Protocol (CDP) route. A browser extension in the user's everyday browser
fills the field, reached through a native-messaging host:

```text
CLI/agent -> broker -> native-messaging host -> akdbx extension -> retained DOM element
```

Prefer this route whenever the extension is paired. It needs no
remote-debugging port, which would give every process of the same user full
control of the browser profile. It also runs in the user's real browser, with
its normal history and sessions. Anti-bot and anti-fraud checks often misfire
on a debugging-port browser and refuse genuine use (in practice: Cloudflare's
sign-in check failing, and Stripe returning `generic_decline` for a valid card
before the bank saw it). The same tasks pass in the user's own browser. When a
check like that blocks the CDP route for the user's own account and data, stop
retrying there and use this route.

The extension is the user's browser, not a disguise. Do not use it to
impersonate anyone, to get past a block a site applied to this user or account
on purpose, or with someone else's account or card.

Windows, Linux and macOS support Helium, Google Chrome, Microsoft Edge and
Firefox 153+ (0.47.0+). From 0.49.0, the installer also accepts Chromium and
Brave. See `extension_host_browsers` in broker status. The Chromium family uses the fixed ID `jjoamaejjkldcjcpgncoomoaagdfimhg`;
Firefox uses `akdbx@akdbx.org`. Both use host name `org.akdbx.extension`.
See [Firefox setup and installation limits](../../../docs/firefox.md). From
fill extension 0.19.0 (0.55.0) the extension is one generic build for
every user, and Firefox can run the release's permanently installed add-on
that Mozilla signed ([signed Firefox add-on](#signed-firefox-add-on-fill-extension-0190)).

## Capabilities

Require these values in `status` before you use the route:

| Key | Value |
| --- | --- |
| `extension_protocol` | `1` |
| `extension_delivery` | `"extension-dom-v1"` |
| `fill_routes` | contains `"extension"` |
| `extension_connected` | `true`: a host is attached |
| `extension_paired` | `true`: the user approved this browser session |

`default_fill_route` is `"cdp"` unless the operator started the broker with
`serve --default-fill-route extension` (or `AKDBX_DEFAULT_FILL_ROUTE`).
On macOS it defaults to `"extension"`, with CDP available for configured Chromium profiles from 0.50.1.
`extension_browsers` lists attached browsers and whether each is paired.
Each item also has the extension version that browser loaded and how it
compares with this broker (see [Extension version](#extension-version)).
While a browser is not paired, `extension_pairing` gives its code and private
pairing link. The existing `password_fill_delivery`, `card_delivery`,
`identity_delivery` and `code_delivery` values still describe the CDP route;
receipts of this route carry `"extension-dom-v1"` in the same keys.

## Passkeys and security keys (extension 0.22.0+)

The extension also answers WebAuthn (`navigator.credentials.create` and
`get`) for one `pin-passkey` pin in one top document, so an agent can add and
use a security key or passkey for the user's own account. Require
`passkey_protocol: 1` and a browser at `extension_passkey_min_version` or
newer. Nothing changes in any page without such a pin. See
[passkeys](passkeys.md).

## Hardware key on the browsing computer (extension 0.21.0+)

An unlock page for a vault with a hardware key asks the extension on the
computer where the user opened it, when the broker's own computer has no key.
The native host asks the key over USB or a smart card reader (it needs no
broker on that computer); the user touches it. The extension answers its own
broker's origin at once. For another akdbx broker it checks the signed
identity that the page carries, asks the user once in its own window right
after their click, and remembers the answer for that identity key. Nothing for the agent to do: give the unlock link as usual, and
tell the user to open it on the computer with the key. See
[Key file and hardware key](../../../docs/private-pages.md#key-file-and-hardware-key).

## Extension version

The extension has its own version (from 0.1.0), separate from the akdbx
package version. `status` shows:

| Key | Value |
| --- | --- |
| `extension_version_expected` | The version this akdbx build writes, for example `"0.7.1.12345"` (0.35.2+; before: `"0.7.0"`) |
| `extension_browsers[].version` | The version the loaded extension reported, or `null` |
| `extension_browsers[].version_status` | `"current"`, `"outdated"` (older, or no version), `"newer"`, or from 0.35.2 `"stale"` (an old worker beside newer files) and `"mismatch"` (another build than this broker's) |

From akdbx 0.35.2 (extension 0.7.1) `akdbx extension build` adds a fourth
version part from the built contents: `MAJOR.MINOR.PATCH.N`, where N is the
first 16 bits of SHA-256 over the built files (config.js excluded). Only
MAJOR.MINOR.PATCH orders versions; N names the contents. `extension build`
and `extension info` print the four-part version, and chrome://extensions
shows it. A broker or host launcher from akdbx 0.35.1 or earlier refuses the
four-part hello (the popup says the broker is not reachable): restart the
broker on the updated akdbx, and run `akdbx extension refresh` (or
`install`) from it.

From fill extension 0.19.0 the release's Mozilla-signed Firefox add-on is
the same generic build, with the same four-part version, so `status` shows it
as `"current"` like a local build. A Firefox add-on that the removed
`akdbx extension sign` (0.53.0 to 0.54.x) signed has its own nine-digit
fourth part (for example `0.18.0.116789001`); a broker from 0.55.0 shows it
as `"outdated"` (an older MAJOR.MINOR.PATCH): install the release's XPI over
it.

An extension built by akdbx 0.21.2 or earlier reports no version. It still
attaches and works, with `version: null` and `version_status: "outdated"`.
akdbx 0.21.3 shipped the extension as 1.0.0; from 0.21.4 the numbering starts
again at 0.1.0, so a browser that still runs the 1.0.0 copy shows `"newer"`.
In both cases, build the extension again and reload it. The popup shows the
version in its footer (**akdbx extension 0.1.0**); an extension without that
footer was built by akdbx 0.21.2 or earlier. `akdbx extension build` and
`akdbx extension info` also print `extension_version`.

When a browser shows `outdated`, the unpacked copy in that browser is stale
after an akdbx update. Tell the user; do not reload it for them. The user
rebuilds into the same folder and reloads:

1. `akdbx extension build --output SAME_FOLDER_AS_BEFORE`
2. In `chrome://extensions`, click the reload button on the akdbx card.
3. Pair again from the popup if it asks.

`newer` means the broker is older than the extension: restart the broker on
the updated akdbx.

### Stale service worker (0.35.2+)

**A worker from before fill extension 0.8.0 stays until one reload** (seen
1 December 2026, Google Chrome 158 stable, agent slot profile). Chrome kept a
fill extension 0.5.0 worker registered through every later update and full
restart; the profile's `extensions.settings.<id>.service_worker_registration_info`
still said `0.5.0`. That old worker reports `getManifest().version`, the new
manifest on disk, so `status` showed `version_status: "current"` while the
worker answered new pins (passkeys) with a bare refusal. Workers from 0.8.0 on
reload themselves when the files change; 0.5.0 cannot. Fix: open
`chrome://extensions` and click the reload icon on the akdbx card once, then
pair again. Editing that preference with the browser stopped does not help.


Chrome keeps a registered extension service worker, with the scripts it
imported, until the manifest `version` changes or the extension reloads. A
browser restart alone does not replace it. Content scripts and injected
files come from disk. So when a build with other contents but the same
version went into the loaded folder (a development or worktree build), the
browser ran the old worker beside the new content script. Seen on
23 November 2026 with extension 0.5.0 in Chrome 153: `pin-password-target
--route extension` worked, then every `fill` and `fill-generated` returned
`autofill not started: target unavailable, changed or unsupported; pin
again`, while `status` showed `version_status: "current"`.

From 0.35.2:

- The content stamp (fourth version part) changes the version for any other
  contents, so a browser restart loads the new worker.
- The worker reports the version from its own config.js, which Chrome caches
  with it, not the manifest on disk. The broker shows `version_status:
  "mismatch"` when that version has the same MAJOR.MINOR.PATCH as its own
  build but another (or no) fourth part: the browser loads other contents
  than this akdbx builds.
- Before each frame list and pin, the worker reads manifest.json on disk. If
  the folder holds a newer build, it answers `stale` and reloads itself once
  for that build (`chrome.runtime.reload()`). If the worker after that reload
  still runs old code, it does not reload again and tells the broker
  (`stale: true` in its hello).
- A stale or mismatched worker gets no frame list and no pin. A frame list
  without `--page-id` still lists the page in another paired browser when
  only that browser has the URL open; if the refused browser has it open
  too, the list fails with the refusal, never with the other browser's tab.
  A stale worker
  (`version_status: "stale"`) gets `extension route unavailable: the browser
  runs an older akdbx extension service worker than the extension files on
  disk (stale build); restart the browser, or reload akdbx on
  chrome://extensions, then pair it again`. A mismatched one gets `…the
  browser runs akdbx extension X, another build than this broker's Y; rebuild
  the folder the browser loads with this akdbx (\`akdbx extension build
  --output FOLDER\`), or restart the broker if akdbx was updated; then reload
  akdbx on chrome://extensions and pair it again. A signed Firefox add-on:
  install the signed XPI from the release of this broker's akdbx version`.

Fix: restart the browser, or click reload on the akdbx card in
`chrome://extensions`. Keep Developer mode on there: with it off, Chromium
blocks an unpacked extension when it reloads ("blocked by Chromium"), also
after the worker's own reload. Then pair again: a reload, also the worker's own
reload, ends the pairing, because the pairing key lives in session storage.
So expect a new pairing after every rebuild that the browser loads. The saved
broker trust (address and key) stays: fill extension 0.19.0 is a generic
build with no build ID. The one exception is the update from a
per-deployment build (0.18.x and earlier): its saved trust is not used, and
the popup asks once for the first-use confirmation. A content-identical
rebuild gets the same version, so a restart keeps the running worker, but a
reload still needs a pairing. Rebuild only when `extension info` shows
another `extension_version` than the folder's manifest.

## Pairing

The extension keeps an ECDH P-256 key pair in browser session memory only and
sends only the public key. The broker keeps only a digest of that public key,
for its own lifetime. A browser restart or a broker restart needs a new
pairing. Pairing is the user's step:

1. The user clicks the akdbx extension button. The popup shows a code such as
   `ABCD-EFGH`, computed from its own public key, and an **Open the pairing
   page** button.
2. The private page (`/extension/pair?token=...` on the unlock origin) shows
   the same code. After checking the code, the user can select **Pair with a passkey** (0.101.0+) or enter the master password. When the broker is locked,
   the same entry also unlocks it.

You can give the user the `extension_pairing` link from `status`, as you give
an unlock link. Never ask for the master password, and never open or operate
the pairing page for the user. After a successful pairing the page heading is
**Successfully paired** (0.33.0).

Do not ask the user to say "paired". From 0.33.0, register a one-shot webhook
with `subscribe-pairing --code CODE` (in T3: a webhook task bound to the
current thread) and end the turn. The broker posts `akdbx.extension-paired`
when that browser is paired and connected. Follow the
[pairing notifications](pairing-notifications.md) steps. Pairing does not
renew search handles or pins. Verify the paired browser in `status`, then
search again and verify the same account before pinning a field for a fill.

### Reconnects and what ends a pairing

The pending link and the pairing belong to the extension's key, not to one
native-host connection. The key stays in browser session memory while the
extension's service worker stops and starts again. So:

| Event | Pending link | Established pairing |
| --- | --- | --- |
| The service worker goes idle and restarts, or the host reconnects | Still works, same code and link | Kept: the next connection is paired |
| The user pairs while the extension is not connected | Works; the extension is paired when it reconnects, and the pairing event comes then | - |
| One hour passes (ten minutes in 0.60.1 and earlier) | Expires; the popup gives a new link with the same code | Kept |
| The broker restarts | Ends | Ends; the code stays the same, the user pairs again |
| The browser restarts (or a slot's Chrome stops) | Ends | Ends; the popup shows a new code |
| The unlock link is blocked or replaced | Ends | Kept |

While the native port is open, Chrome keeps the service worker running, so an
idle extension stays connected. When `status` shows
`extension_connected: false`, the browser has no host connection at this
moment: it reconnects by itself (after a broker restart, within about 30
seconds), or when the user clicks the toolbar button. A missing
`extension_pairing` entry during that gap does not mean the link stopped
working. Check whether the broker or the browser restarted before you ask the
user to use a new link. A vault that has only a key file and no master
password cannot be paired from an unlocked broker; restart it locked and pair
with the unlock.

Failed authentication attempts on the pairing page count toward the unlock
link's three (0.25.0+). After the third, the pairing page also refuses
attempts, every pairing link made before stops working, and `status` reports
`unlock_blocked: true`, even when the vault is unlocked. Follow the skill's
"Blocked unlock link" steps; after a new link, open a new pairing page from
the extension.

## Origin trust

From extension 0.3.0 (akdbx 0.29.0) an origin change needs no rebuild, no
reload and no approval. This covers a relay port move, `akdbx relay rotate`,
`relay enable` or `disable`, and another `--unlock-origin`.

- The broker has a persistent ECDSA P-256 identity key, one per broker
  endpoint, in `${XDG_STATE_HOME:-~/.local/state}/akdbx/broker-identity/`
  (Windows: `%LOCALAPPDATA%\akdbx\broker-identity\`), with the relay folder's
  private-file checks. At each start it signs `{"type": "akdbx-origin", "v": 1,
  "origin": ..., "seq": ..., "key_id": ...}`; `seq` goes up by one each time
  the origin changes. It sends the statement in the `identity` field of its
  `attached` and `state` messages. `status` shows `extension_trust`
  (`key_id`, `origin`, `seq`) and `broker_name` (`shown`: the computer name
  or the user's `akdbx codename`, which the pairing and approval pages show
  as "akdbx on NAME"; page text only, never a check; `computer_name` is
  `null` with no host name).
- **First use (fill extension 0.19.0, a generic build with no address).**
  With no saved trust, the popup shows the origin that the native host's
  signed statement names ("This extension does not trust a broker address
  yet") and **Trust this address**. No pairing or unlock link opens, nothing
  is read from that origin, and no captured secret is sealed (reads refuse)
  until a real click confirms it; the worker saves it only while the host
  still names that exact origin. Check it first: it must equal
  `extension_trust.origin` in `akdbx status`. In your own slot browser you
  may click it after that check, with a real (pixel or CDP input) click; in
  the user's browser, tell the user the origin to expect and let them click.
  On a mismatch, click nothing and report both origins: a replaced native
  host proposes its own origin only at this step, and this check is the
  guard. The update from a per-deployment build (0.18.x and earlier) leads
  to this question once: its saved trust is not used, because such a build
  could leave the record of a broker that a later rebuild replaced.
- After the confirmation the trusted origin is the one stored after a
  verified binding or a signed change. The extension never stores a key that
  only the native host sent: when an `attached` or `state` message brings
  the statement, its service worker reads
  `GET <trusted origin>/.well-known/akdbx-identity` over HTTPS and stores the
  public key, origin and `seq` only when that statement verifies, names the
  trusted origin and has the host's key. A failed read stores nothing new;
  the next statement or popup tries again. The popup shows the origin next to
  the pairing code.
- Later, it accepts a new origin only when the stored key signed it, the key
  id matches, `seq` is higher than the stored one, and the origin is an HTTPS
  origin without path, query or credentials. Otherwise it keeps the stored
  origin and the popup says why. Each statement is checked when it arrives and
  a higher `seq` is saved at once. A replaced host can relay statements but
  cannot sign one.
- Another broker key (a new computer, a deleted identity file) is never
  accepted by itself, and no pairing or unlock link opens while it differs.
  If it names the trusted origin, the popup shows **Reset broker trust…** and
  then **Reset and pair again**. Only the user clicks these; never do it for
  them, and tell the user: if you did not set up this broker again yourself,
  do not reset and do not enter your master password. The reset clears only
  the stored key and `seq` and keeps the trusted origin; the new key is
  accepted only from that origin's HTTPS identity page.
- A broker that names another origin with no signature by the stored key
  (moved by hand, or set up again elsewhere) gets no reset. The popup says
  which origin it names and which one the extension trusts, and offers
  **Forget this broker…** and then **Forget and confirm again**. Only the
  user clicks these, after checking that they moved the broker themselves;
  the next popup then asks to confirm the new origin (first use). A rebuild
  no longer changes the trusted origin.

After an origin change, the user does nothing in the browser: at the next
connection the popup says that the broker moved. If it shows a trust warning instead, give
the user its text and the steps above; do not rebuild to get around it.

## Agent workflow

The model is the CDP model. The browser reports tabs, documents and URLs. A
30-second single-use target pin binds the tab, document, origin and retained
element. A fresh search handle authorizes each fill. Receipts never contain a
value.

```bash
akdbx list-password-frames --top-url EXACT_HTTPS_URL --route extension
akdbx pin-password-target --route extension --page-id PAGE_ID --frame-id MAIN_FRAME_ID \
  --top-url EXACT_HTTPS_URL --selector '#password' --mode password
akdbx fill HANDLE_FROM_SEARCH --mode password --target TARGET_FROM_PIN
```

- `page_id` has the form `CHANNEL.TAB` and `frame_id` is the browser's
  document ID, from `list-password-frames --route extension`. The listing has
  the CDP listing's fields (without `out_of_process`) plus `route: "extension"`.
  It never contains frame URLs or values.
- Password, login and username pins keep every CDP rule: exact top URL,
  focused field, autocomplete tokens, `--password-purpose`,
  `--allow-autocomplete-off`, and for child frames `--frame-origin` with the
  same-site chain policy. The field document's origin must equal the
  credential's main URL origin or one of its additional URLs.
- TOTP: `pin-password-target --mode totp --route extension`, then
  `fill-totp HANDLE --target-url EXACT_CHALLENGE_URL --target PIN [--pending]`.
  Require `browser_totp_protocol: 1`, `extension_totp_protocol: 1` and fill
  extension 0.10.0+. One retained whole-code field only; password/TOTP pins
  cannot cross modes. A field whose `pattern` alternates a whole-code digit
  pattern with another format (GitHub's sudo box: TOTP or recovery code) needs
  fill extension 0.25.1+ (`extension_totp_alternation_min_version`); an older
  build refuses it at the fill. The exact challenge URL and authorized entry origin
  must match the field document before OTP access. Deadlines and format checks
  run in the renderer too; no keyboard fallback. This is the CLI/agent route,
  supported on Linux/Windows/macOS.
  See [TOTP](totp.md), including child frames and pending enrollment.
- `fill-generated` and `commit-password` work unchanged with a password-mode extension pin.
- Cards: `pin-card-target --route extension` takes the same options. `--frame-url`
  is optional on this route: the broker uses the browser's own URL for the
  document. From fill extension 0.30.0, the browser binds long checkout URLs
  (up to 256 KiB) by SHA-256 even when it discovers the URL itself.
  Cards go only to a frame of the merchant's own site or of a listed
  processor origin, below frames of the top origin: the
  [card frame rule](cards.md#card-frames-one-rule-0630) (0.63.0). A frame of
  another origin needs fill extension 0.27.0 or newer; the broker never asks
  an older extension for one. `--processor` is ignored.
- SMS codes (fill extension 0.13.0+): `pin-code-target --route extension`, then
  `fill-sms-code MESSAGE_ID --target PIN`. Require `extension_code_protocol: 1`
  and a paired browser in `extension_browsers` whose version is at least
  `extension_code_min_version`; the CLI refuses before it sends otherwise. The
  pin takes the CDP code pin's options and its DOM checks: one focused,
  visible, enabled `text`, `tel`, `number` or `password` input for
  `--field one-time-code`, or a `text` or `url` input for `--field webhook-url`
  (`sms-add-source NAME --kind KIND --target PIN`). `--frame-url` is required
  and must be the document's exact URL; every document from the top page to
  the field must have the top page's exact origin. The code goes sealed to the
  pinned element, once; it never reaches the agent or the keyboard. Receipts
  carry `code_delivery: "extension-dom-v1"`. The CDP code pin is the other
  page route (on macOS from 0.50.1, with a configured profile). See [SMS](sms.md).
- Identities: `pin-identity-target --route extension`, same rules as the CDP
  route. Use the top origin by default. With akdbx 0.78.0 and fill extension
  0.30.0 or later, a focused address field at a trusted checkout processor
  requires `--address-processor` and the exact `--frame-url` or
  `--frame-url-file`. For [dates of birth](identities.md#date-of-birth-01021)
  use a paired fill extension 0.32.0 or later and the top page's origin.
  Each date part needs its own focused pin. The toolbar popup cannot fill it.
  See [identity pins](identities.md#fill).
- No focus (0.61.9+, fill extension 0.26.0, `extension_focus_refusal_min_version`):
  a `pin-password-target` pin in any mode (`password`, `username`, `login`,
  `totp`, `read`, `read --qr`) in a tab whose page has no focus or is hidden
  refuses with `autofill not started: the page does not have focus (bring the
  browser window to the front and show the tab); pin again`. The extension
  checks the tab's top document (`document.hasFocus()`, true while the focus is
  anywhere in the page, also in a child frame, and `document.visibilityState`)
  first, before any selector query, so the message depends only on the browser
  window and the tab, never on the page's elements or a secret. Typical causes:
  the person's browser is behind another app, another tab is in front, or the
  focus is in the address bar. Every other refusal stays generic (`target unavailable, changed or
  unsupported`): a wrong selector with focus gives that message, not this one.
  An older extension gives the generic message for this case too. Card,
  identity and code pins keep the generic message.
- Secret capture (0.32.0+, fill extension 0.4.0): `pin-password-target --mode read
  --route extension`, then `capture-secret` as on the CDP route. The read pin
  has the CDP read pin's rules (structural selector only, focus and no
  selection, one visible single-line text), and it reads only in the top
  document: a frame route (`--frame-origin`) refuses. Use the CDP route for a
  secret shown in a child frame. From fill extension 0.25.0
  (`extension_read_focus_min_version`) a read pin, text or QR, focuses its
  element itself before those checks, as the agent's script does on the CDP
  route: when the selector matches exactly one element that is not focused yet
  and can be what the pin reads (QR: an `<img>`, `<canvas>` or outermost
  `<svg>`; text: a non-editable leaf element), in a focused, visible top
  document with no selection (also none in the focused input), the pin focuses
  it (`preventScroll`), giving it `tabindex="-1"` first only when it has no
  tabindex. It never focuses a form control: focusing a read-only input can
  select its text (some sites select a token on focus), and X11 publishes a
  selection to PRIMARY before any check could refuse, so a read-only input still
  needs the person's focus. This happens before the pin starts
  watching for focus and DOM changes, so neither change taints it; a refused pin
  removes the tabindex it added. So a setup key `<div>` or a QR `<img>`,
  `<canvas>` or `<svg>` pins with no script focus step, also in the person's own
  browser. An older extension needs the element already focused. The broker
  seals the read request with the pin's facts; the extension seals the value
  to the broker under a second key (`akdbx-extension-capture-v1`), bound to
  that pin. The native host relays the broker's per-connection key, so the
  broker signs that key and the extension's key with its identity key
  (`channel_signature`); the extension reads only for a connection that the
  identity key it learned over HTTPS at its first pairing signed. Before that
  first binding, `capture-secret` refuses and saves nothing (the read pin itself
  can still succeed). A connection keeps the broker key of its
  first `attached` message, so a host cannot swap keys during a read. The
  receipt says
  `capture_delivery: "extension-dom-read-v1"`.
  Without `--route`, a read pin takes the broker's default route when the
  broker advertises `extension_capture_protocol: 1`, else the CDP route.
- Authenticator enrollment (0.35.0+): the same read pin feeds `capture-totp`
  ([automatic enrollment](totp-enrollment.md)). Fill extension 0.6.0 also reads
  a setup key printed in space-separated Base32 groups; 0.5.0 and older read
  only a key printed as one token.
- A setup QR code (`pin-password-target --mode read --qr --route extension`,
  then `capture-totp --qr`; broker `totp_qr_capture_protocol: 1`) needs fill
  extension 0.14.0 or newer (`extension_qr_capture_min_version`) in a
  Chromium-family browser (Helium, Chrome, Edge, Chromium or Brave), or 0.14.2
  or newer in Firefox (`extension_qr_capture_firefox_min_version`, after akdbx
  0.51.0). For that pin the service worker injects the bundled jsQR
  (`jsQR.js`, shipped with its licence) into the page's isolated world, and
  the content script decodes the pinned `<img>`, `<canvas>` or inline `<svg>`
  there with the CDP route's checks. An image URL must be on the page's own
  origin or be a `data:` URL, checked before anything is drawn, and from fill
  extension 0.15.1 an image that is not a `data:` URL must load without CORS
  (no `crossorigin` attribute). A CORS-mode image that redirects to another
  origin which allows the read stays origin-clean, so it could show that
  origin's code. The pin also
  decodes only a canvas that passes `convertToBlob`'s origin-clean check. A
  Firefox content script with `<all_urls>` host access (fill extension 0.5.0
  to 0.15.x could ask for it, and Firefox keeps that grant through an update;
  see [Removed: Enhanced security](#removed-enhanced-security)) reads another
  origin's pixels from a tainted canvas, also for an `<img>` whose URL on the
  page's origin redirects to another origin, and that check stops it. The
  decoded value goes to the broker sealed, like a text read; no pixel leaves
  the page. An older extension refuses a QR read pin with `target
  unavailable`; text reads are unchanged.
- Identity pins with `--field-purpose` (0.35.1) need fill extension 0.7.0 or
  newer. An older extension gets no such pin: rebuild and reload it
  (`version_status` in `extension_browsers`).
- A [national phone field](identities.md#phone-number-next-to-a-country-picker)
  needs fill extension 0.30.3 or newer and akdbx 0.101.1 or newer.
  The broker refuses the pin before contacting an older extension.
- Card pins with `--field-purpose`, including expiry dropdown buttons
  (0.54.0+), need fill extension 0.18.0 or newer. An older extension gets no
  such pin.
- A card or identity field under an ancestor `clip-path: inset(...)` that holds
  the whole field (a side drawer that trims its shadow) pins from fill
  extension 0.7.2 on Chromium, or 0.11.1 on Firefox: the CDP route’s page script cannot inspect
  closed shadow roots and refuses it. An older extension also refuses it as
  `target unavailable, changed or unsupported`
  ([clipped drawer or modal](identities.md#field-inside-a-clipped-drawer-or-modal-0363)).
- Read pins in the top document and password pins in a child frame need fill
  extension 0.4.0 or newer. Use CDP for supported same-site child-frame reads. Build
  the extension again and reload it. From 0.4.0 both sealing keys bind the
  version the extension reports, so a host that reports another version makes
  every sealed message fail.

## User-click workflow

The user clicks into a field, then opens akdbx with the toolbar button, the
**Fill with akdbx…** context-menu item or the shortcut (default Alt+Shift+K).
The popup asks the broker which entries match the focused field's frame and
shows metadata only (title, username, card brand and last four digits, or an
address label). The fill happens only after a trusted click in the popup.
Logins fill the focused field and its partner field in the same form.
From fill extension 0.30.3, a password's partner can have no hint, `on`,
`off`, or a username or email hint. A conflicting hint leaves that field
empty. Cards and addresses fill the recognised visible fields of the same form. Hidden,
disabled and detached fields never receive a value.

Addresses (fill extension 0.15.0 or later) use the agent identity pin's own
checks on every field the popup fills: the build copies the identity pin
script into the extension, and only its focus check is left out, because the
popup holds the window focus and fills the focused field's partners too. The
focused field itself must stay the page's active element. So, as for
`pin-identity-target`:

- A field needs its autocomplete token in the identity grammar: an optional
  `section-*`, then `shipping` or `billing`, then for `tel` and `email` one of
  `home`, `work`, `mobile`, `fax` or `pager`, then the field
  ([field table](identities.md#fill)). Other token lists refuse. The popup has
  no `--field-purpose`: a field without a matching token stays empty.
- Input types: `text` for every field, `email` only for `email`, `tel` only
  for `tel`; a `<select>` only for `country`, `country-name` and
  `address-level1`; a `<textarea>` only for `street-address`.
- Partners come from the focused field's own form, section and address part:
  a `billing` field never gets a value when you focus a `shipping` field.
- Each field must pass the pin's style guard (no filter, mask, clip or blend
  on it or an ancestor, apart from an accepted `clip-path: inset()`), be
  enabled and editable, and pass the hit test at its centre, through every
  frame up to the top. A field outside the visible part of the page, or under
  a cover that takes pointer events, stays empty: scroll to it, focus it and
  open akdbx again. The hit test skips a click-through cover, as the CDP
  route's does from 0.61.4.
- Only documents whose frames up to the top all have the top page's origin.
  The popup keeps each field's element from when it opened. Just before it
  writes a field, it pins that element again with all these checks, and the
  element's type, autocomplete value, ID, name and form must be the same as
  when the popup opened. A field that fails before the first write refuses
  the whole fill; a field that the page changes while the popup fills the
  others makes the result "fill incomplete".
- Values: the saved value as saved. `street-address` gets the address lines
  joined with line breaks, and a single-line input refuses a multi-line
  address. A select needs exactly one enabled option with the saved value; a
  country select also takes the one option whose shown name is the saved
  name. The popup fills `tel` as saved and skips `tel-national`. For a separate country picker, use
  the agent route with `fill-identity --format` and `--calling-code`.
- Events: the popup sends bubbling `input` and `change` events on each field,
  as `fill-identity --notify-page` does, and checks after them that each
  field kept its value; a page that changes one gets "fill incomplete".

Before 0.15.0 the popup took the last autocomplete token only, any text,
email or telephone input for any address field, and had no style guard or
hit test: it could fill a field outside the viewport or under a hidden
ancestor, or mix two address parts. Rebuild and reload an older extension.

In fill extension 0.12.0 or later, the popup can fill a saved authenticator
code on the top HTTPS page. Require `extension_popup_totp_protocol: 1`. Focus
an input marked `autocomplete="one-time-code"` and select the matching account.
The popup closes to return focus to the field before delivery. Framed
challenges use a TOTP pin with retained frame owners. Before fill extension
0.14.1, a chosen code was sometimes refused ("field changed or hidden; nothing
filled") when the code reached the page before the browser gave focus back to
the field. Rebuild and reload an older extension.

For the same focused one-time-code field, fill extension 0.15.0 or later also
lists the texts in the broker's SMS inbox (`extension_popup_sms_protocol: 1`,
`extension_popup_sms_min_version`): the sender, the masked preview, the code
length and the age, never the code. akdbx cannot tell which site sent a text,
so the popup lists every unexpired text, and the user picks the one this site
sent. When the user clicks one, the popup closes and gives the focus back to
the page. Then the agent code pin's checks (`pin-code-target`) pin the field:
one focused, visible, enabled `text`, `tel`, `number` or `password` input that
passes the hit test, in the top document only. Only then does the broker spend the text, once,
and seal its code to that pin; if nothing reached the field, the extension
puts the text back with a token sealed inside that release. See
[SMS](sms.md#fill-from-the-toolbar-popup-fill-extension-0150).

From 0.63.0 (fill extension 0.27.0) the popup offers a card in every frame
the [card frame rule](cards.md#card-frames-one-rule-0630) accepts, Stripe's
Card Element and "habanero" form included, by the fields' autocomplete tokens;
the broker checks the frame chain again at release. The popup takes no field
purpose: fields without a card token (Computop, Amazon's name on card) need
`pin-card-target`.

## Security model

- Origin and frame identity come from the browser (`tabs`,
  `webNavigation` and injection results), never from page content.
- The host is launched by the browser for the fixed extension ID only. It
  connects to the broker's private socket or named pipe with the CLI's peer
  checks, relays bounded messages (64 KiB) and stores nothing.
- Every value is sealed with AES-256-GCM under a key that the broker's
  per-connection ECDH key and the extension's private key agree, and bound to
  the pin or popup selection it answers. The host, or a process that replaces
  the host registration, relays only ciphertext and never receives a value.
  The sealed payload also carries the tab, document, frame chain and kind the
  broker authorized, and the extension fills only when they equal its own
  browser facts. If someone replaces the host while the user pairs, the page
  shows a different code from the popup's; the user then does not approve. The
  popup opens pairing and unlock links only on the trusted origin (see
  [Origin trust](#origin-trust)), never on an origin the host sends unsigned.
- Values exist only in the broker, the relay, extension memory and the field.
  There is no clipboard and no logging. Extension storage holds only the
  pairing key (session memory) and the broker trust record (public key, origin,
  sequence number); never a value. The content
  script runs in the extension's isolated world; it uses the CDP route's own
  checks, which the build step copies in.
- Frame owners (0.32.0+): the browser names a child frame's parent document
  but not its `<iframe>` element. The parent's isolated world posts a fresh
  nonce into each child window: those `window.frames` lists and those of every
  `iframe`, `frame` and `object` element, also in shadow roots (a document with
  an `embed` refuses). The child's isolated world reports the nonces its parent
  window sent; exactly one names the owner, so a page that forwards another
  frame's nonce makes the child hear two, which refuses. The listener starts at
  `document_start` (`early.js` marks that start; a script injected later
  refuses), also in `about:blank` frames, and stops every probe, so a page
  neither sees nor stops one. In a page that was open before the extension
  loaded, child-frame password pins refuse until the page reloads. That owner
  then gets the CDP route's owner guard (connected, visible, no `srcdoc`, safe
  `sandbox`, no attribute change), checked at pin and again before the fill or
  read.
- Hit tests: there is no browser-native hit test. The checks use
  `elementFromPoint` in the isolated world, which skips click-through covers
  (`pointer-events: none`, `inert` content, a popover's `::backdrop`). For card,
  address and code fields the CDP route also runs `DOM.getNodeForLocation`,
  which from 0.61.4 skips them too. Read
  pins use the same `elementFromPoint` check on both routes, and password pins
  have no hit test on either. What each check stops, and what it cannot stop:
  [Visibility checks](https://docs.akdbx.org/security/#visibility-checks-what-they-stop).

### Removed: Enhanced security

Fill extension 0.5.0 to 0.15.x (akdbx 0.34.0 to 0.52.0) had an experimental
**Enhanced security** setting, off by default, on a settings page (the cog in
the popup). With it on, card, address, code and read pins also needed the
browser's occlusion test (`IntersectionObserver` with `trackVisibility`, in
Chromium) and a pixel check: a user-origin style painted the target in a random
colour, a tab screenshot (`tabs.captureVisibleTab`) had to show that colour at
sampled points, and the check needed the optional `<all_urls>` host access.

Fill extension 0.16.0 (after akdbx 0.52.0) removes the setting, the settings
page, the cog, the `<all_urls>` request and both checks:

- A page could beat the pixel check. It can read the check's colour from the
  target's computed style and remove its cover while the colour shows (a
  covered secret was read and a covered card field filled this way on 0.15.1),
  and it can cover the text between the sampled points. A check of every pixel
  refused ordinary pages.
- The occlusion test alone refused ordinary pages: a floating label, a copy
  button, a cookie banner elsewhere on the page and a transparent layer (5 of
  9 test pages). Firefox has no such test.
- The page that receives a value can read it anyway, so no cover check can
  keep a value from it ([Visibility checks](https://docs.akdbx.org/security/#visibility-checks-what-they-stop)).

The DOM checks and the frame-owner checks stay; they are the checks that run
with the setting off, which was the default. An extension that had the setting
on keeps working: 0.16.0 ignores the stored setting, and its fills and reads
are the same as with the setting off. `akdbx extension build` removes the old
settings page files from the build folder. The broker never saw the setting,
so no `status` field changes.

The extension does not remove an `<all_urls>` access that a user granted to an
older build: in Chrome, `permissions.remove` of `<all_urls>` also withholds the
required `https://*/*` access. Tested: Chrome for Testing 153 no longer applies
the access once the 0.16.0 manifest no longer lists it. Firefox 161 still grants
it after the update, until the temporary add-on is removed (when Firefox
exits). 0.16.0 never uses it, and the Firefox QR check above still refuses a
tainted canvas with it.

## Setup

See [docs/windows.md](../../../docs/windows.md#browser-extension-route) and the
[extension guide](https://docs.akdbx.org/extension/) for install commands. In short:

```bash
akdbx extension install --browser helium   # all three desktops: chrome, edge, helium, chromium, brave or firefox
akdbx extension build --output /path/to/akdbx-extension
```

From fill extension 0.19.0 the build is generic: the same files for every
user (no broker address, no build ID), so the release's ZIP or XPI works as
well. `extension build` prints `confirm_origin`, the origin this CLI expects
the broker to serve, which the popup asks the user to confirm on first use
([Origin trust](#origin-trust)). Then load the folder as an unpacked
extension (`chrome://extensions`, **Developer mode**, **Load unpacked**). Run
`akdbx extension uninstall --browser NAME` to remove the host registration.
`akdbx extension pack --browser chrome|firefox --output FILE.zip` writes the
release's archive of the same build (an existing file with other contents is
never replaced).

### Signed Firefox add-on (fill extension 0.19.0)

Each GitHub release attaches `akdbx-extension-firefox-VERSION.xpi`, the
generic Firefox build that Mozilla signed (AMO, unlisted channel) in the
Release workflow, in `SHA256SUMS` and with a build-provenance attestation. A
release without it says so in its notes (the owner's AMO key was not set);
then the unsigned `akdbx-extension-firefox-VERSION.zip` loads as a temporary
add-on. A release can also publish while Mozilla is still reviewing the add-on
(from 0.61.3): its notes say **the Mozilla-signed Firefox add-on of this
release is not available yet**, and it has no `.xpi` asset until Mozilla signs
it (later, with its own `.xpi.sha256` file). Before you tell a user to install
the XPI, check that the release lists it:
`gh release view vX.Y.Z --repo 7bgsbm749g-boop/akdbx --json assets --jq '.assets[].name'`.
If it is not there yet, tell the user that the updated Firefox add-on is not
available yet; the broker update itself is complete, and an older signed
add-on keeps working where its version still meets the broker's needs (for
example, Amazon card pins need fill extension 0.24.1). Tell the user to install the XPI: `about:addons`, gear menu,
**Install Add-on From File…**, after removing a temporary akdbx add-on. Then
confirm the broker address once (first use) and pair as usual. After an akdbx
update that changes the extension (`version_status: "outdated"`), install the
XPI of the broker's release; the saved trust stays. Never handle AMO
credentials: only the release workflow uses them.

`akdbx extension sign` (0.53.0 to 0.54.x) is removed, with the broker's
`firefox_signing_*` status fields and the `sign-firefox-extension` action: it
signed a per-deployment build that worked with one broker only. See
[Firefox setup](../../../docs/firefox.md#permanent-install-the-releases-mozilla-signed-xpi-0190).

### Host launcher (0.31.1+)

`extension install` writes one launcher per browser
(`~/.local/share/akdbx/extension-host/BROWSER.sh` on Linux) and a manifest that
names it. On Linux and macOS the launcher runs
`PYTHON -I -c BOOTSTRAP AKDBX_SOURCE --browser NAME`: it puts the folder of the
akdbx that ran `install` first on `sys.path`, so the host runs that same akdbx
even when the interpreter's own site-packages hold another akdbx (a wrapper
deployment that adds a release folder to `sys.path`). Before it writes
anything, `install` starts the interpreter the same way and refuses one that
cannot import this akdbx's host (`cannot start`, `cannot run the akdbx
extension host`, `runs another akdbx`). The install output shows
`akdbx_source`. On Windows the launcher still runs `python -I -m
akdbx.extension_host`, so the interpreter must have this akdbx installed.

- `--python PATH` chooses the interpreter; the default is the CLI's own
  (`sys.executable`). The check above applies to it.
- `akdbx extension refresh [--python PATH]` rewrites every launcher that akdbx
  wrote for this user so that it runs the akdbx that runs `refresh`. It keeps
  each launcher's socket and never touches manifests or registrations, so it
  also covers every `--manifest-dir` profile. It refuses, and changes nothing,
  when a launcher there was not written by akdbx. Run it after an update moves
  akdbx to another folder (a new release folder).
- `akdbx extension info` shows `launcher_state` per browser: `current`,
  `stale` (another akdbx folder, an older `-m` launcher on Linux, or a missing
  interpreter: run `refresh`), `foreign` (not written by akdbx) or `missing`.

**Windows custom manifest location.** Use `extension install --browser NAME
--manifest-dir DIR` to put the manifest in a chosen directory. The browser
looks up the absolute path in HKCU for all its profiles. Use the same directory
with `uninstall` before moving the registration. Chromium and Helium share a
registration on Windows. Brave uses Chrome’s registration on Windows and macOS.
Install, refresh and uninstall affect the shared host. The `registration_browser`
in the install result identifies the launcher and its label in broker status.
A Chromium-branded browser can prefer an existing Chromium key over Chrome’s key.

**Linux and macOS Chromium profiles.** Each slot's Chrome uses its own user-data folder
`<browser_profile_root>/<slot>`, and Chrome reads native-messaging manifests
from that folder. Install the host once per slot whose Chrome loads the
extension:

```bash
akdbx extension install --browser chrome \
  --manifest-dir "$ROOT/$AGENT_DESKTOP_SLOT/NativeMessagingHosts"
```

`$ROOT` is `browser_profile_root` from `akdbx status`. All slot manifests of one
browser name the same launcher, so one `refresh` updates every slot.
`uninstall --manifest-dir` removes that slot's manifest and also the shared
launcher; reinstall the other slots afterwards.

## Agent desktop slot without DevTools

This is the `no_devtools` layer of the
[site-access database](site-access.md#3-after-a-refusal-add-one-layer-reset-first):
use it when the site's lookup shows that it is needed, or after a refusal
that the earlier layers did not fix. A page that loads in a Chrome with an
open DevTools connection can be flagged ("use of developer or inspection
tools"), and some checks remember the profile afterwards. Every route that
needs that connection is off while it lasts: the CDP route, the `browser_*`
tools and `browser_prepare`.

### Host parts

Two parts depend on the host. Use the host's own tools for them; its agent
guidance names them. Without such tools, use the user's everyday browser.

- **Browser without DevTools:** restart only the slot's browser without
  `--remote-debugging-port`, and keep it so until you finish.
- **Home IP route (the `residential_ip` layer, only when the database calls
  for it or after a refusal with DevTools off; never instead of the browser
  without DevTools):** send only the slot's browser traffic out through
  the user's home (residential) internet connection, for example an SSH
  SOCKS tunnel (`ssh -N -D 127.0.0.1:PORT HOME_HOST`) and Chrome
  `--proxy-server=socks5://127.0.0.1:PORT` with
  `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`. Make it fail
  closed: if the tunnel stops, the browser must get no connection, never the
  datacenter IP. A home connection is slow: tell slow, hung and refused apart
  ([site-access](site-access.md#3-after-a-refusal-add-one-layer-reset-first)).

### Steps

1. **Reset** the profile and prove it when it holds data from a refused
   attempt (`akdbx site-access reset`, browser stopped;
   [Reset](site-access.md#reset-remove-all-traces)). Do not reset after a
   pass: the passed check's cookie helps the next visit.
2. **Restart the browser first, pair after.** Pairing lasts only until the
   browser restarts, and the host changes restart the slot's browser.
   Before you load or pair the extension, restart the slot's browser without
   DevTools (and with the home IP route if that layer is on). Check the exit
   IP (for example `https://api.ipify.org`) with desktop input before the
   real page. A host tool that restarts the browser for one layer can bring
   another back to the default (for example DevTools on again): check every
   layer after the last restart. If the browser restarts later, set all the
   layers again and pair again; never go on with only the layers that need
   no pairing.
3. **Desktop input only.** From now on use only `vps_computer` desktop
   actions on the browser window (`list_windows` for the new pid and window
   id, `get_window_state`, `click`, `type_text`, `press_key`, `hotkey`,
   `drag`), with `delivery_mode: "foreground"`; background input does not
   reach an unfocused Chromium. Never call `browser_*`, `browser_prepare` or
   any CDP script on this slot.
4. **Load the extension once per slot profile.** Build it and register the
   native host for that profile's own folder (a custom `--user-data-dir` reads
   `NativeMessagingHosts` inside it):

   ```bash
   akdbx extension build --output ~/.local/share/akdbx/extension-chrome
   akdbx extension install --browser chrome \
     --manifest-dir ~/.local/share/agent-desktops/profiles/"$SLOT"/NativeMessagingHosts
   ```

   Then, with desktop input: `ctrl+L`, type `chrome://extensions`, Enter;
   switch on **Developer mode**; **Load unpacked**; in the folder dialog
   `ctrl+L`, type the build folder, and select it. The extension stays in the
   slot profile; later runs need only pairing.
5. **Pair.** Click the akdbx toolbar button. On the profile's first use the
   popup shows a broker address and **Trust this address**: compare it with
   `extension_trust.origin` in `akdbx status`, and click it with desktop input
   only on an exact match ([Origin trust](#origin-trust)). `akdbx status`
   must show `extension_connected: true`. If it stays `false`, check which akdbx the
   host launcher (`path` in the profile's `org.akdbx.extension.json`)
   imports: it must be the release the broker runs. A launcher whose Python
   imports an older akdbx (for example an old editable checkout) cannot reach
   the broker. With 0.31.1+, `akdbx extension info` shows
   `launcher_state: "stale"` for it; run `akdbx extension refresh` (see
   [Host launcher](#host-launcher-0311)). With an older akdbx, repair it in
   akdbx ([repair thread](repair-thread.md)), then run the `install` command again. Give the user the `extension_pairing` link and
   the code from the popup, then wait for "paired"
   ([Pairing](#pairing)).
6. **Do the page by hand**, with the behaviour the database shows passing
   (for example the home page first, then a click to the form). Type names
   and emails with `type_text`. For a slider check, drag it once like a
   person: a slow movement in several uneven steps, then check the result.
   Fill the password only through the extension: `list-password-frames`,
   `pin-password-target` and `fill`/`fill-generated` with
   `--route extension`. Do not look at the field. Dismiss the browser's own
   "Save password?" prompt; save the entry in akdbx.
7. **If it is refused,** reset again and add the next layer
   ([site-access](site-access.md#3-after-a-refusal-add-one-layer-reset-first)).
   Never repeat a refused setup. Keep going until it passes or the site
   states a block on this user or account on purpose.
8. **Record** each attempt
   ([site-access](site-access.md#4-record-every-attempt)).
9. **Clean up.** Remove the home IP route, restart the slot's browser with
   DevTools again (the pairing ends), delete any temporary profile you made,
   then `end_session`. Do not hand the sign-up to the user while a layer is
   left to try
   ([Automate first](../SKILL.md#automate-first-do-not-give-the-work-back-to-the-user)).

## Errors

| Observed result | Next step |
| --- | --- |
| `frame list unavailable` or `target unavailable` with `extension_connected: false` | The browser is closed, the extension is not loaded, or the host is not installed for that browser. |
| The same with `extension_paired: false` | Give the user the `extension_pairing` link. Wait for the pairing; do not retry in a loop. |
| `autofill outcome uncertain` | The browser did not confirm the fill. Check the page; do not retry automatically. |
| Popup: "This broker signs with another identity key…" | The broker's identity key changed. Ask the user whether they set up the broker again (another computer, deleted state). Only then may the user click **Reset broker trust…** and pair again; otherwise they must not reset or enter the master password. |
| Popup: "…but this extension trusts…" with **Forget this broker…** | The broker names another origin than the trusted one, with no signature by the trusted key. Ask the user whether they moved the broker or set it up again at that address themselves. Only then may the user click **Forget this broker…** and **Forget and confirm again**, and then confirm the new origin after checking it against `akdbx status`; otherwise they must not forget it or enter the master password. A rebuild changes nothing (fill extension 0.19.0 holds no address). |
| Popup: "This extension does not trust a broker address yet" and **Trust this address** | First use of the generic build. Compare the shown origin with `extension_trust.origin` in `akdbx status`. Equal: the user confirms it (or you, in your own slot browser, with a real click). Different: confirm nothing, report both origins; a replaced native host may be proposing its own page. |
| Popup: "The broker sent no signed address…" | The broker is older than 0.29.0 or started without its identity file (`extension_trust` missing in `status`). Update or fix the broker; nothing can be confirmed until it signs its origin. |
| Popup: "The broker page at … names another identity than the native host sent" | The native host and the broker's HTTPS page disagree about the broker key, so the extension learned nothing. Tell the user not to enter the master password; check that the broker on that origin and the installed native host (`akdbx extension install`) are the user's own. |
| `version_status: "stale"` in `extension_browsers`, or a pin or frame list fails with `…older akdbx extension service worker…` | The browser runs an old worker beside newer files ([stale service worker](#stale-service-worker-0352)). Restart the browser, or reload akdbx in `chrome://extensions`, then pair again. |
| `version_status: "mismatch"`, or a pin or frame list fails with `…another build than this broker's…` | The loaded folder holds another build than this broker's. Run `akdbx extension build --output FOLDER` with the broker's akdbx (the saved broker trust stays), or restart the broker if akdbx was updated in place; then the user reloads the extension and pairs again. A signed Firefox add-on: install the XPI of the broker's release. |
| `version_status: "outdated"` in `extension_browsers` | The loaded extension is older than this akdbx build. Ask the user to rebuild into the same folder and reload it in `chrome://extensions`. |
| `pin-code-target --route extension` refuses with `no paired akdbx fill extension 0.13.0 or newer is connected` | No paired browser runs fill extension 0.13.0 or newer (`extension_code_min_version`). Rebuild the folder the browser loads with `akdbx extension build`, reload it and pair it; or pair the browser first if `extension_paired` is false. |
| `pin-code-target --route extension` refuses with `the paired akdbx extension runs a stale build or another build…` | Every suitable paired browser has `version_status` `"stale"` or `"mismatch"`: follow the `version_status: "stale"` or `"mismatch"` row above, then pin again. |
| Right after an update, the popup says the broker is not reachable and `status` shows `extension_connected: false` | The broker, or the Python that the host launcher runs, is older than the extension and refuses its hello: akdbx 0.21.2 or earlier for any versioned extension, akdbx 0.35.1 or earlier for an extension built by 0.35.2 or later (four-part version). Restart the broker on the new version. If the launcher points to another Python, run `akdbx extension install --browser NAME` again from the updated installation. |
| The popup says the broker is not reachable and the broker is running; `extension info` shows `launcher_state: "stale"`, or the launcher fails with `No module named 'akdbx.extension_host'` | The launcher runs another akdbx than the CLI: an older release folder, or (before 0.31.1) the interpreter's own akdbx. Run `akdbx extension refresh` with the current CLI; with an akdbx before 0.31.1 on Linux, update first. Then reopen the popup. |
