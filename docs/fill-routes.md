# Fill routes

Web fills reach the page through one of two routes. Both use the same search,
pin, fill and receipt model. Agents choose with `--route extension|cdp`, and
`status` reports `fill_routes` and `default_fill_route`. Native apps use native
field pins or window pins, and Android devices use `akdbx android`; the
[support matrix](support-matrix.md) compares all five routes. A
[broker in its own account](security.md#broker-in-its-own-account-linux-0730) (Linux)
has the extension route and, from 0.77.0, the CDP route: your CLI connects to
Chrome and passes the connection to the broker. It refuses window pins, native
field pins and Android devices over adb (not the Android credential provider,
which pairs over HTTPS). On Windows (0.79.0,
[docs/windows.md](windows.md#broker-in-its-own-account-0790)) it has the CDP
route from 0.84.0, where the CLI lends the connection; on macOS (0.87.0,
[docs/macos.md](macos.md#broker-in-its-own-account-0870)) from 0.93.0, where
the CLI passes it as on Linux.

| | Extension route (0.21.0+) | CDP route |
| --- | --- | --- |
| Browser | The user's everyday Helium, Chrome, Edge, Chromium, Brave or Firefox 153+, with the akdbx extension | A Chromium profile started with `--remote-debugging-port` |
| Connection | Native-messaging host; values sealed to the extension (AES-256-GCM) | Chrome DevTools Protocol over loopback |
| Setup | Install the host, load the extension, pair once per browser session | Configure the profile at broker start |
| Sites see | The user's normal browser | A browser with a debugging port, which anti-bot checks often flag |
| Also | The user can click the extension to fill a login, authenticator code, card or address; secret capture from 0.32.0 | Secret capture; works without an extension |

**Prefer the extension route.** A debugging port gives every process of the same
OS user full control of that browser profile, and anti-bot and anti-fraud checks
often treat such a browser as a bot. In practice, Cloudflare's sign-in check
failed and Stripe declined a valid card (`generic_decline`) on the CDP route.
The same sign-in and card save worked first time through the extension in the
user's own browser. The CDP route stays for setups without the extension.

From 0.32.0 (fill extension 0.4.0) the extension route also captures
shown-once secrets shown in the top document, and it holds a child frame's
`<iframe>` owner with the CDP route's owner guard (found with a nonce
handshake). Top-document read pins and child-frame password pins require fill
extension 0.4.0 or newer. Use CDP for supported same-site child-frame reads. Both
routes skip a click-through cover (`pointer-events: none`, `inert` or a popover
backdrop) in their hit tests, as the CDP route does from 0.61.4. See
[Visibility checks](security.md#visibility-checks-what-they-stop).

Fill extension 0.5.0 to 0.15.x (akdbx 0.34.0 to 0.52.0) had an experimental,
opt-in **Enhanced security** setting: a pixel check with tab screenshots for
covers over card, address, code and read targets. From 0.53.0 (fill extension
0.16.0) that setting, its settings page and its `<all_urls>` permission request
are removed. A page could beat the check, and the page that gets a value can read
it anyway. Fills and reads work as with the setting off; a stored setting is
ignored. See [Visibility checks](security.md#visibility-checks-what-they-stop) and
[the extension route](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/extension.md#removed-enhanced-security).

From 0.35.0 (fill extension 0.6.0) read pins on both routes also accept an
authenticator setup key printed in space-separated Base32 groups, for
`capture-totp`. `capture-secret` still refuses any value with a space.

From 0.61.9 (fill extension 0.26.0, `extension_focus_refusal_min_version`;
`pin_focus_refusal_protocol: 1`) a `pin-password-target` pin in any mode,
also `--mode read [--qr]` and `--mode totp`, says when it refused because the
page has no focus or is hidden: `autofill not started: the page does not have
focus (bring the browser window to the front and show the tab); pin again`. Both
the CDP route and the extension route check the tab's top document first
(`document.hasFocus()`, true while the focus is anywhere in the page, also in a
child frame, and `document.visibilityState`), before any frame or selector
query, so this message
depends only on the window and the tab, never on the page's elements, the
selection or a secret. Every other refusal stays generic. The Android route
already refused such a page with its own message (`no single visible, focused
page; bring the page to the front and try again`; before 0.64.0 it said
"Chrome tab"). Card, identity and code
pins keep the generic message.

From 0.61.8 (fill extension 0.25.2), a security key or passkey that the akdbx
extension answers keeps writable methods (`toJSON`, `getClientExtensionResults`,
and the response's `getTransports`, `getAuthenticatorData`, `getPublicKey`,
`getPublicKeyAlgorithm`), as the browser's own credential does. GitHub's
WebAuthn code assigns `credential.toJSON` in strict mode, so with 0.25.1 and
earlier "Register new security key" failed with "Security key registration
failed." Data such as `id`, `rawId` and `response` stays read-only
(`extension_passkey_page_methods_min_version`).

From 0.103.0 (fill extension 0.33.0, `extension_totp_split_min_version`)
`fill-totp` fills a code that a page takes in one box per digit, on the CDP and
extension routes. Pin the first box. The nearest ancestor that holds 6 or 8
inputs with `maxlength="1"` is the group, and it must have one box per digit of
the code, in one row in document order. Every box must pass the code field
rules, be visible and editable, and have no `pattern` or one that takes a decimal
digit only, so boxes for a recovery code with letters refuse. The digits go in
one at a time, each with its `input` and `change` events, because a page that
keeps the code in its own state redraws the boxes after each one. If the page
takes a box away, closes it or changes the URL before the last digit, the fill
stops and its outcome is uncertain. The extension popup still needs one
whole-code field.

From 0.61.7 (fill extension 0.25.1, `extension_totp_alternation_min_version`)
`fill-totp` fills a field whose `pattern` has top-level `|` alternatives when
one of them is exactly a supported whole-code digit pattern for the code's
length (`\d+`, `[0-9]+`, or those with `{6}`, `{8}` or `{6,8}`), alone or in one
group. GitHub's sudo authenticator box,
`pattern="([0-9]{6})|([0-9a-fA-F]{5}-?[0-9a-fA-F]{5})"` (a TOTP or a recovery
code), refused before. A browser matches a pattern as `^(?:pattern)$`, so that
alternative admits the code whatever the others are; akdbx only parses the
pattern and never runs it against a code. A pattern over 128 characters, an
unbalanced group or class, a nested group, a lookaround, a named group, a
modifier or a backreference still refuses. The same check runs on the CDP
route, the extension route and the extension popup (which offers codes only
for `autocomplete="one-time-code"` fields). See [TOTP](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/totp.md).

From 0.61.6 (fill extension 0.25.0, `extension_read_focus_min_version`) an
extension read pin, text or QR, focuses its element itself before its checks,
as the agent's script does on the CDP route. A setup key `<div>` or a QR
`<img>`, `<canvas>` or `<svg>` is often not focusable, and in the person's own
browser nobody can run that script, so these pins could not be made there
before. The pin focuses only one exact match that it could read (a QR `<img>`,
`<canvas>` or `<svg>`, or a non-editable text leaf, never a form control) in a
focused, visible top document with no selection, adds `tabindex="-1"` only to an
element with no tabindex, and then makes every check as before. A read-only
input still needs the person's focus: focusing it could select its text, which
X11 publishes to PRIMARY. See
[the extension route](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/extension.md).

From 0.44.0, native apps can use **native field pins** for passwords, combined logins,
generated passwords, usernames, TOTP codes, cards, addresses and read-only
secret capture, and from 0.49.0 for SMS codes. Linux uses retained AT-SPI controls on X11 or Wayland; Windows
uses exact Unicode Win32 Edit controls. From 0.50.1, the Windows backend also
supports WinForms TextBox and retained WPF TextBox and PasswordBox controls. On macOS (0.50.1+), native fields
use Accessibility with permission granted to the broker. From 0.52.0, password,
combined login and generated-password modes also work on macOS: a stock AppKit
secure field has no character count, so the broker checks the length of its
masked value. Native read pins
cannot feed `capture-totp`, because the OS cannot verify the website origin. Native apps have no browser origin:
the service URL is a caller assertion and is matched to login/capture origins,
not claimed as OS URL verification. See [Native desktop fields](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/native-fields.md)
for supported controls, explicit field selection and limits.

Legacy numeric window pins (`pin-target`) use X11 or XWayland on Linux and HWNDs on
Windows for usernames, TOTP and SMS codes. They never receive a password. A native
Wayland surface has no window ID, and macOS has no window pins. Browser
pages keep using the CDP or Extension route with tab, URL and DOM verification.
