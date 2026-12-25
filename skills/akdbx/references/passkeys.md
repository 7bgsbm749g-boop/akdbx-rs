# Passkeys and security keys (0.57.0, fill extension 0.22.0)

akdbx can be the security key or passkey of the user's own website
accounts. An agent can add **security-key two-factor sign-in** (or a passkey)
to an account and use it later at sign-in and at "verify it's you" prompts.
Nobody touches a device. The credential is saved in the account's vault entry
in **KeePassXC's passkey format**, so the user's other KeePass apps can use it
too. The private key never leaves the broker. The agent gets only receipts.

Use this when the site offers only a security key or passkey for a task that
the user authorized, for example npm's two-factor setup, which offers only
**Security key**. Do not give the security-key step back to the user.

The same rules as [authenticator enrollment](totp-enrollment.md) apply:
adding a key changes the account's security settings, so do it only when the
task authorizes it for this account, and never remove another two-factor
method, a recovery option or another key to finish.

## Requirements

`akdbx status` must show:

| Key | Value |
| --- | --- |
| `passkey_protocol` | `1` |
| `passkey_routes` | contains `"extension"` |
| `extension_passkey_min_version` | `"0.22.0"`: the paired browser must run fill extension 0.22.0 or newer (`extension_browsers[].version`) |
| `extension_passkey_page_methods_min_version` | `"0.25.2"`: for sites that replace the credential's `toJSON` (GitHub's security key registration). An older build gives the page read-only methods, and the site fails with "Security key registration failed." After the extension updates, reload a site tab that was already open before you pin: the page keeps the copy it loaded with. |
| `extension_capture_protocol` | `1`, and `extension_paired: true`; the browser must also have confirmed the broker's address in its popup (**Trust this address**) and still trust its identity key, or a pin is refused with `untrusted` |

Browsers: Helium, Google Chrome, Microsoft Edge, Chromium, Brave and Firefox
153+, on Linux, Windows and macOS. In an agent desktop slot, the slot's
Chrome **without DevTools** works; use desktop (pixel) input only, as for every
bot-checked site ([Agent desktop slot without DevTools](extension.md#agent-desktop-slot-without-devtools)).
Passkey pins take no `--browser-slot`: the extension route is paired to one
browser.

This extension route does not cover: the CDP route, child frames (only the top
document of a tab), native apps, Android and Safari. On Android, the separate
akdbx Android credential-provider app answers passkeys as the device Credential
Manager in verified app WebViews, over an HTTPS-paired device rather than this
browser extension (see [Passkeys through the Android credential-provider
app](android.md#passkeys-through-the-android-credential-provider-app)).

## Two ways to approve: an agent pin, or the person's window

The same passkeys, in the same KeePassXC attributes, are approved in one of
two ways:

- **Agent pin** (0.57.0, this page): `pin-passkey` arms one document for one
  call. Agents use only this.
- **Passkey window** (0.60.0+, fill extension 0.23.0, `passkey_window_protocol:
  1`): for the person using the paired extension in their own browser, as with
  any password manager that keeps passkeys. With no armed pin and the vault
  unlocked, a page's `navigator.credentials` call opens a small **akdbx
  passkey** window, whether or not the vault has something for the site, so
  the site cannot learn what the vault holds. The window lists the accounts
  with a passkey for the site (sign-in), or offers to add the new passkey to
  a login entry for the site (one that has none yet) or to save it as a new
  entry (registration); with nothing to offer it says so. **Use another
  device or security key** gives the call to the browser's own WebAuthn
  unchanged, and **Cancel**, Escape, closing the window, closing or leaving
  the tab, or the page's own abort refuses it. A locked vault, an unpaired
  extension, options that only the browser can check (an RP ID from related
  origins) and a registration that asks for a roaming security key go to the
  browser with no window. A credential that the site excluded is checked only
  after the click (`InvalidStateError`). A registration from the window is
  saved at once (no `commit-passkey`), as KeePassXC does; the entry's old
  values stay in its history.

**Agents: never click in the passkey window.** It is the person's approval.
Pin first (below), then click the site's button: an armed pin always answers
before the window. If a window opens because you clicked without a pin, press
its **Cancel** and pin. An agent desktop slot's browser shows the same window.

## How it stays safe

- **Nothing signs without an approval.** A registration or sign-in needs a
  pin from `pin-passkey`, or the person's click in the passkey window. A pin
  binds one tab's top document, its exact HTTPS origin, the mode (`create` or `get`) and the selected entry (fresh search handle and
  exact metadata). For a pin, the page origin must be the entry's URL origin or one of its
  additional URLs. A sign-in pin also binds the relying party ID saved with the
  entry's passkey; a registration pin binds `--rp-id` when you pass it.
- A pin answers **one** matching call in that document within **60
  seconds**. From fill extension 0.23.0 the extension wraps
  `navigator.credentials` in every top-level HTTPS document from its start;
  a call with no pin goes to the passkey window (vault unlocked) or to the
  browser's own WebAuthn unchanged. Child frames and conditional
  (autofill) requests always go to the browser.
- The broker builds `clientDataJSON` itself from the origin that the browser
  reports for the pinned document, never from the page. It checks the
  relying party ID with the WebAuthn rule: the origin's host, or a registrable
  suffix of it that is not a public suffix (`npmjs.com` for
  `https://www.npmjs.com`, never `com`).
- The request goes to the broker sealed under the extension's capture key, and
  the answer comes back sealed to the extension: the native host relays only
  ciphertext. The extension checks the sealed facts (tab, document, pin) against
  its own browser facts before the page gets the answer.
- A locked vault refuses the pin. A lock ends every pin (then `passkey-result`
  says `vault locked`), and after a broker restart the page gets a refusal.
- The private key, the credential ID and the signatures never appear in CLI
  output, receipts or logs.

## What the website sees

- A new ES256 (P-256) credential with `none` attestation and akdbx's own
  AAGUID (provider ID) `dc7e23c2-babe-49f3-a060-9b92e818e504`, from broker
  0.95.0 and the Android provider of the same version. A site that looks
  provider IDs up in FIDO's Metadata Service can show the name akdbx when that
  list has this ID. A site can also use the ID to recognise akdbx passkeys and
  refuse them (some company accounts keep a list of allowed or blocked
  provider IDs). With `none` attestation there is no certificate, so akdbx
  makes no claim to be a certified device model: a site that demands
  attestation from a known key model refuses it. A passkey made by an older
  broker or Android app keeps the all-zero ID at its website.
- Flags: user present, user verified, backup eligible and backed up, as
  KeePassXC sets them. A passkey in the Android device vault, or one made from
  a paired phone, is backup eligible but not backed up. The vault is open and
  an agent pin approved this one request.
- The signature counter is always 0, as in KeePassXC and synced passkeys. A
  counter that akdbx raised would make the next KeePassXC sign-in with the same
  passkey look like a cloned key to a site that checks counters.
- `authenticatorAttachment` is the one the site asked for, else `platform`;
  transports `["internal"]`.

## Storage: KeePassXC's format

A registration saves the new credential as the entry's **pending** passkey (one
protected field, `akdbx.pending-passkey`). The entry's passkey does not change
until `commit-passkey --site-accepted`. Then the entry gets the attributes
that KeePassXC (src/core/EntryAttributes.cpp) reads and writes:

| Attribute | Value | Protected |
| --- | --- | --- |
| `KPEX_PASSKEY_USERNAME` | the account name the site sent (`user.name`) | no |
| `KPEX_PASSKEY_CREDENTIAL_ID` | credential ID, unpadded base64url | yes |
| `KPEX_PASSKEY_PRIVATE_KEY_PEM` | unencrypted PKCS#8 PEM private key | yes |
| `KPEX_PASSKEY_RELYING_PARTY` | relying party ID | no |
| `KPEX_PASSKEY_USER_HANDLE` | user handle, unpadded base64url | yes |
| `KPEX_PASSKEY_FLAG_BE`, `KPEX_PASSKEY_FLAG_BS` | `1` | no |

The entry also gets the tag `Passkey`. The old values stay in the entry's
encrypted history. One entry holds one passkey (KeePassXC's rule). A passkey
that KeePassXC or StrongBox saved signs too, also with an Ed25519 or RSA key.
`search` shows `passkey_configured: true` for an entry with a passkey and
`passkey_pending: true` while a registration waits for its commit. While a
registration is pending, a new `create` pin for that entry is refused: commit or
discard the pending passkey first, so a commit always saves the key the site
accepted.

## Commands

```bash
akdbx pin-passkey --mode create|get --page-id PAGE_ID --frame-id MAIN_FRAME_ID \
  --top-url 'EXACT_HTTPS_URL' --handle HANDLE --title TITLE --username USERNAME --url URL --group GROUP \
  [--rp-id RP_ID]
akdbx passkey-result --target TARGET [--timeout SECONDS]
akdbx commit-passkey --handle HANDLE --title TITLE --username USERNAME --url URL --group GROUP \
  --site-accepted [--replace] | --discard
```

`pin-passkey` receipt: `{"ok": true, "target": "...", "mode": "create",
"origin": "https://www.npmjs.com", "expires_in": 60, "passkey_delivery":
"extension-webauthn-v1"}`. Use `--top-url-file` when the URL holds a token.

`passkey-result` waits up to `--timeout` seconds (0 to 60, default 30) for the
page's request and gives one of these states:

| `state` | Meaning |
| --- | --- |
| `waiting` | The pin is armed and the page has not asked yet (`expires_in`), or the broker is still answering the page's request (saving the new key). Click the site's button if you have not, then ask again. |
| `pending` | `create`: the site got the new key, and the vault holds it as pending. Receipt has `rp_id`, `origin`, `passkey_configured` (the entry already had a passkey) and `metadata`. |
| `signed` | `get`: the site got a signature from the entry's passkey. |
| `refused` | The broker refused the page's request; `error` says why (relying party ID, entry changed, the site asked for another credential). The page got a `NotAllowedError`, `SecurityError`, `InvalidStateError`, `NotSupportedError` or `TypeError`. |
| `expired` | The pin ended (after 60 seconds) before the page asked. Nothing changed. After a navigation the new document has no pin: pin again. |

## Enroll security-key two-factor sign-in

1. Select the account's entry: `akdbx search npmjs.com`. Note its exact title,
   username, URL and group. The entry needs a title, a username and an HTTPS
   URL on the site's origin; add the site's origin with `add-url` if the page
   is on another origin of the same account.
2. Sign in to the site and open the security-key step. npm: **Account >
   Two-Factor Authentication** (`https://www.npmjs.com/settings/USERNAME/tfa`),
   then **Security key**. Type a key name if the page asks (for example
   `akdbx`).
3. Before you click the button that starts the browser's security-key prompt,
   read the exact page URL, list the frames and pin:

   ```bash
   akdbx list-password-frames --route extension --top-url 'EXACT_HTTPS_URL'
   akdbx pin-passkey --mode create --page-id PAGE_ID --frame-id MAIN_FRAME_ID \
     --top-url 'EXACT_HTTPS_URL' --handle FRESH_HANDLE --title TITLE --username USERNAME --url URL --group GROUP
   ```

   Add `--rp-id RP_ID` when you know the site's relying party ID; without it,
   the broker accepts any ID that WebAuthn allows for the page origin and
   reports the one it saved.
4. Within 60 seconds, click the site's button (for example **Add security
   key**). The browser shows no dialog: the extension answers.
5. Read the result:

   ```bash
   akdbx passkey-result --target TARGET --timeout 30
   ```

   `state: pending` means the site has the new key. Then check the site's
   non-secret result (the key is listed, or the site moves to its next step).
6. When the site shows the key as added:

   ```bash
   akdbx commit-passkey --handle FRESH_HANDLE --title TITLE --username USERNAME --url URL --group GROUP --site-accepted
   ```

   Receipt: `{"ok": true, "state": "saved", "replaced": false, "metadata": {...}}`.
   An entry that already has a passkey needs `--replace`; the old one stays in
   history. Replace only when the task says the old key is no longer used.

If the site refused the key, do not commit: discard it with `commit-passkey
--discard` (same handle and metadata options) and start the site's step again
with a fresh pin. If a receipt is lost, search the entry (`passkey_pending`,
`passkey_configured`) before any retry. If the site accepted the key but the
commit failed, the key is still pending in the vault: run `commit-passkey
--site-accepted` again. Do not register the key on the site again because of a
lost receipt.

Recovery codes that the site shows next are secrets: the rules of
[authenticator enrollment](totp-enrollment.md#recovery-codes-and-other-steps)
apply.

## Passkey-only accounts (0.96.0)

Some sites have no password, no SSO provider and no emailed code: the account
signs in only with a passkey. `pin-passkey` registers only into an existing
entry, so make the entry first, with no password:

```bash
akdbx create-passwordless-entry --auth-method passkey \
  --title 'VERIFIED_SITE_TITLE' --username 'ACCOUNT_NAME' \
  --url 'https://verified.example.test/login' --group 'EXACT_EXISTING_GROUP'
```

Require `passwordless_identity_supported: true`, integer
`passwordless_identity_protocol: 1` and `passkey` in `passwordless_auth_methods`
(broker 0.96.0+). The CLI checks them before it sends; an older broker is
refused with "require broker 0.96.0 or newer", and an older broker that gets the
request directly answers "passwordless auth_method must be email_code" and saves
nothing. Receipt: `{"ok": true, "state": "saved", "metadata": {...},
"auth_method": "passkey", "passwordless": true}`. Search shows the entry with
`passwordless: true` and `auth_method: "passkey"`. Password and login fills,
password updates and generation refuse it; username-only fill works (for a
sign-in form that asks for the account name before the passkey).

Then search again for a fresh handle and register as in
[Enroll](#enroll-security-key-two-factor-sign-in): `pin-passkey --mode create`
with the entry's exact title, username, URL and group, click the site's button
(at sign-up, or **Add passkey** in its settings), `passkey-result`, and after
the site accepts it `commit-passkey --site-accepted`. The first commit needs no
`--replace`. Later sign-ins use `pin-passkey --mode get`. If the site refuses
the registration, `commit-passkey --discard`; the entry stays, ready for a new
pin. Use the account name that the site will show as the entry's username.

## Sign in, or confirm "verify it's you"

When the site asks for the security key (at sign-in after the password, or at
a later "verify it's you" or "confirm access" prompt) and the entry has
`passkey_configured: true`:

1. Read the exact page URL, list the frames and pin a sign-in:

   ```bash
   akdbx pin-passkey --mode get --page-id PAGE_ID --frame-id MAIN_FRAME_ID \
     --top-url 'EXACT_HTTPS_URL' --handle FRESH_HANDLE --title TITLE --username USERNAME --url URL --group GROUP
   ```

   A `get` pin needs no `--rp-id`: it binds the ID saved with the passkey.
2. Click the site's button (for example **Use security key**), then run
   `akdbx passkey-result --target TARGET --timeout 30`. `state: signed` means
   the site got the signature; check the site's non-secret result.

A command-line tool that confirms through the browser works the same way. For
example `npm publish --auth-type=web` (and `npm login --auth-type=web`) prints
a URL and waits. Open that URL in the paired browser (in an agent desktop
slot: the slot's Chrome without DevTools), sign in if asked, and answer the
security-key prompt with a `get` pin as above. The command then continues.
Pass the URL to the browser without printing it into notes or reports when it
holds a token.

## Pin refusal reasons (0.58.0; every check named from 0.60.0, untrusted from 0.60.1, fill extension 0.23.1)

When the broker or the extension cannot arm the document, `pin-passkey` says
which check failed: `passkey pin refused (REASON): ...`. The reason is a code
made of fixed words, never page content or a browser message:

| Reason | What to do |
| --- | --- |
| `no-browser` | No paired browser has this page ID now (the extension reconnected or the browser closed). List frames again. |
| `channel-closed` | The browser's connection closed during the pin. List frames and pin again; if it repeats, report it with this code. |
| `tab-url` | The tab no longer shows `--top-url` (a redirect or a client-side step change). Read the address bar, list frames and pin again. |
| `document` | The frame ID is not the tab's current top document. List frames again and pin the main frame. |
| `frame-id` | The frame ID or URL is malformed: use the values `list-password-frames` gave. |
| `old-extension` | The browser runs a fill extension older than 0.22.0. Update it. |
| `refused` | The extension's service worker answered without a reason. If `extension_browsers[].version` is older than 0.23.1 (an older extension can do that), update the extension. Fill extension 0.23.1 and later never do that for a passkey pin, so with 0.23.1 or newer the browser runs older worker code than the extension's files. Seen in a Chrome profile that kept a 0.5.0 worker registered through every update and restart, while `extension_browsers[].version` showed the new manifest version. Fix: open `chrome://extensions`, click the reload icon on the akdbx card once, pair again, and pin again. A restart does not fix it; the reload does, and later updates then reload the worker by themselves. |
| `op` | The extension does not know the pin operation. Update it. |
| `untrusted` | Paired, but the extension cannot verify this broker's connection: its address is not confirmed yet (first use, or the update from an older per-deployment build), or the broker's identity key changed. It could never send the page's request to the broker. In that browser open the akdbx toolbar popup and follow its trust message: click **Trust this address** only if the address equals `extension_trust.origin` in `status`; for an identity warning, follow the popup's steps ([origin trust](extension.md#origin-trust)). Then pin again. |
| `busy`, `pins-full` | Too many open pins. Wait 60 seconds. |
| `timeout` | The extension did not answer within 20 seconds. Pin again; restart the browser if it repeats. |
| `no-access`, `relay-no-access`, `page-no-access` | The browser does not let the extension script this page (its site access, or a browser policy). |
| `frame-gone`, `relay-frame-gone`, `page-frame-gone`, `error-page` | The document went away or the tab shows an error page. Reload, list frames and pin again. |
| `relay-inject`, `relay-result`, `page-inject`, `page-result`, `install`, `exception-...`, `tab-...`, `document-...`, `arm-...`, `call-...` | The browser refused or lost the extension's scripts, or the extension hit an internal error. The prefix names the step (tab check, document check, arm, or the call around it). Report it with this code. |
| `page-no-webauthn` | The top document has no `navigator.credentials`. |
| `page-locked` | The page made its WebAuthn functions read-only, so akdbx cannot answer there. The page is unchanged. Report the site. |
| `spec`, `reply`, `reply-chain` | The extension and the broker disagree. Update both. |

A page that only freezes `CredentialsContainer.prototype` still works: the
extension then wraps that document's `navigator.credentials` itself.

## The browser's own dialog opened first

Some pages start WebAuthn as soon as they load, before you can pin. The
browser then shows its own security-key dialog. Cancel it (Escape or the
dialog's **Cancel**), pin, and click the page's retry button (for example
**Try again** or **Use security key**). The pin does not change a call that
the browser's own dialog already has.

## Detection and limits

- In every top-level HTTPS document (fill extension 0.23.0) the wrapped
  `create` and `get` are not the browser's own functions
  (`Function.prototype.toString` shows it), as with other password managers
  that keep passkeys. Child frames are not changed. A page that locks
  `navigator.credentials` in its own script still gets answers, because the
  wrapper is there first; `page-locked` remains possible only in a document
  that loaded before the extension was installed or updated.
- The extension is the user's browser acting for the user. Use passkeys only
  for the user's own accounts. Never use them to sign in to someone else's
  account or to get around a block the site applied on purpose.

## Why the extension route

Two designs were possible:

1. **Browser extension** (built): the fill extension answers WebAuthn in the
   page, as KeePassXC-Browser does for passkeys. It works in the Chromium
   family and Firefox on Linux, Windows and macOS, in a slot Chrome without
   DevTools (which bot-checked sites such as npm need), and it reuses the
   broker's existing pin model: exact origin, entry origin match, single use,
   short life, sealed values.
2. **Virtual USB security key** (not built): a CTAP2 HID device over
   `/dev/uhid` that every browser and native app sees as a real key. It is
   Linux only, needs root setup and a udev rule for the `hidraw` node on each
   host, and every process that can open that node could ask it for
   signatures, so it needs its own approval model at the device layer. It
   stays an option for native apps that only accept a USB key.
