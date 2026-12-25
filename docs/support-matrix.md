# Support matrix

This page is the one list of what each fill route does on each platform. It
comes from the code: the `status` capability fields, the broker's refusals and
platform checks, and the CI jobs that prove each cell. Where
another page disagrees with this one, this page is correct; please report the
other page. A change that adds, removes or proves a cell updates this page in
the same pull request.

Check the running broker, not this page, before you act: `akdbx status` lists
the routes and modes that this broker offers now (`fill_routes`,
`target_fill_modes`, `native_field_modes`, `sms_fill_routes`,
`android_fill_modes` and the `*_protocol` fields).

## How to read a cell

| Mark | Meaning |
| --- | --- |
| ✅ `0.x.0` · `job` | Supported from release `0.x.0`. `job` is the CI job that runs a real browser or app test of this operation on this platform. |
| ✅ `0.x.0` · contract test (`job`) | Supported, but `job` tests it only with a simulated control, window, browser, extension port or device, not a real app. |
| ✅ `0.x.0` · no CI | Supported by the same code as the other platforms, but no CI job tests it on this platform. Treat it as unproven there. |
| ⛔ by design | The broker refuses it on purpose. The note gives the reason. |
| ◼ inherent | The platform or route cannot do it safely. The note gives the reason. |
| ✗ not built | Nobody has built or proved it yet. The note says what is missing. |
| — | The operation does not exist on this route. |

`<0.16` means the feature shipped before the first release tag (`v0.16.0`).
`after 0.50.1` and `from 0.52.0` mean merged on `main` for the next release after that version.
`v0.50.0` was tagged but never published (its release checks failed), so the
features of PRs #81–#96 first ship in 0.50.1, together with key-file and
hardware-key unlock (#98).
Letters such as (A) point to the [notes](#notes). `ext 0.x.y` is the fill extension version that the operation needs.

CI jobs (all in `.github/workflows/tests.yml`):

| Job | What it runs |
| --- | --- |
| `linux` | Every Rust test and every Node.js test on Ubuntu. With them: the CDP route in a real Chrome (`crates/akdbx/tests/browser_chrome.rs`) and a GTK app on an X server and accessibility bus of its own (`crates/akdbx/tests/linux_fields.rs`) |
| `windows` | The Rust and Node.js tests on Windows: named pipes, protected files and process checks of the real system |
| `windows-isolated` | `akdbx isolate` with a real second account, service and trust file: unlock, save, a moved vault and the undo |
| `macos` | The Rust and Node.js tests on macOS: the lock helper, and an AppKit app through Accessibility where the runner permits it (`crates/akdbx/tests/macos_fields.rs`) |
| `linux-browser`, `windows-browser`, `macos-browser` | `tests/e2e`: the built program with a synthetic vault in Chrome for Testing (Google Chrome on Windows): unlock, private pages, logins, generated passwords, codes, cards on the page and in one processor frame, identities, secret and setup-key capture, the QR importer. On Linux and macOS also the built extension: first use, pairing, a password fill and a secret read |
| `linux-package`, `windows-package`, `macos-package` | The wheel and the npm package, built as the release builds them, installed into clean folders and run |
| `android` | The provider app, the helper and the web view fixture |

Where a card cell lists several processors, the browser jobs fill the frame of
one of them; `linux` tests the rule for a listed origin in a real Chrome.

## Overview

| Route | Linux X11 | Linux Wayland | Windows 10/11 | macOS |
| --- | --- | --- | --- | --- |
| [Window pin](#window-pin-pin-target) (`pin-target`) | ✅ 0.9.0: usernames, TOTP, SMS codes | ✅ XWayland windows only (0.49.0); ◼ native Wayland surfaces (D) | ✅ 0.17.0, HWND: usernames, TOTP, SMS codes | ◼ unavailable (E) |
| [Native field](#native-field-pin-native-target) (`pin-native-target`) | ✅ 0.44.0, AT-SPI | ✅ 0.44.0, AT-SPI | ✅ 0.44.0 Win32 Edit; 0.50.1 WinForms, WPF | ✅ 0.50.1, Accessibility; passwords from 0.52.0 (F) |
| [CDP](#cdp-route) (`--route cdp`) | ✅ <0.16 | ✅ <0.16 | ✅ 0.17.0 | ✅ 0.50.1 |
| [Extension, Chromium family](#extension-route-chromium-family) | ✅ 0.21.0 | ✅ 0.21.0 | ✅ 0.21.0 | ✅ 0.43.0 (P) |
| [Extension, Firefox 153+](#extension-route-firefox) | ✅ 0.47.0 | ✅ 0.47.0 | ✅ 0.47.0 | ✅ 0.47.0 |
| [Android](#android-route-akdbx-android) (`akdbx android`) | ✅ 0.36.0 | ✅ 0.36.0 | ✅ 0.50.1 (T) | ✅ after 0.50.1, attached devices only (AE) |
| Safari | — | — | — | ✗ not built (W) |

The CDP and extension routes talk to the browser, not to the display server,
so their Linux cells are the same on X11 and Wayland. CI runs those browsers
headless or under Xvfb (X11).

## Window pin (`pin-target`)

A window pin sends key events to one verified, focused window
(`x11-send-event-v1` on Linux, `win32-char-v1` on Windows). It carries no
DOM, tab or origin proof.

| Operation | Linux X11 | Linux Wayland | Windows | macOS |
| --- | --- | --- | --- | --- |
| Username | ✅ 0.9.0 · `linux` | ✅ XWayland (fixed 0.49.0) · contract test (`linux`); ◼ native (D) | ✅ 0.17.0 · contract test (`windows`) (G) | ◼ (E) |
| Password, login, generated password | ⛔ (A) | ⛔ (A) | ⛔ (A) | ◼ (E) |
| TOTP | ✅ 0.10.0 · contract test (`linux`) | ✅ XWayland (0.49.0) · contract test (`linux`); ◼ native (D) | ✅ 0.17.0 · contract test (`windows`) (G) | ◼ (E) |
| Card, identity | ⛔ (B) | ⛔ (B) | ⛔ (B) | ◼ (E) |
| Card processor iframes, child-frame login, notify-page, popup | — | — | — | — |
| Secret read, `capture-totp` (text or QR) | ◼ (C) | ◼ (C) | ◼ (C) | ◼ (E) |
| SMS code (split boxes) | ✅ 0.40.0 · contract test (`linux`) (H) | ✅ XWayland (0.49.0) · contract test (`linux`); ◼ native (D) | ✅ 0.49.0 · contract test (`windows`) | ◼ (E) |
| Agent desktop slot window | ✅ 0.35.3 · contract test (`linux`) | ✅ 0.35.3 (the slot has its own X display) | ✗ (I) | ◼ (E) |

## Native field (`pin-native-target`)

A native field pin retains one exact control of a native app: AT-SPI on
Linux, Win32 messages and UI Automation on Windows, Accessibility on macOS.
Native apps have no browser origin, so `--service-url` is the caller's
assertion. Check `native_field_modes` in `status`.

| Operation | Linux X11 | Linux Wayland | Windows | macOS |
| --- | --- | --- | --- | --- |
| Username | ✅ 0.44.0 · `linux` | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 Edit, 0.50.1 WinForms and WPF · contract test (`windows`) (J) | ✅ 0.50.1 · `macos` |
| Password, login | ✅ 0.44.0 · `linux` | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 Edit, 0.50.1 WinForms TextBox and WPF PasswordBox · contract test (`windows`) (J) | ✅ from 0.52.0 · `macos` (F) |
| Generated password | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 · contract test (`windows`) | ✅ from 0.52.0 · `macos` (F) |
| TOTP | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 · contract test (`windows`) | ✅ 0.50.1 · `macos` |
| Card | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 · contract test (`windows`) | ✅ 0.50.1 · `macos` |
| Identity | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 · contract test (`windows`) | ✅ 0.50.1 · `macos` |
| Card processor iframes, child-frame login, popup, slots | — | — | — | — |
| notify-page | ⛔ (K) | ⛔ (K) | ⛔ (K) | ⛔ (K) |
| Secret read (`capture-secret`) | ✅ 0.44.0 · `linux` | ✅ 0.44.0 · contract test (`linux`) | ✅ 0.44.0 Edit, 0.50.1 WinForms and WPF · contract test (`windows`) | ✅ 0.50.1 · `macos` |
| `capture-totp` (text or QR) | ⛔ (L) | ⛔ (L) | ⛔ (L) | ⛔ (L) |
| SMS code | ✅ 0.49.0 · contract test (`linux`) | ✅ 0.49.0 · contract test (`linux`) | ✅ 0.49.0 Win32 Edit · contract test (`windows`); WinForms and WPF: no test (M) | ✅ 0.50.1 · `macos` |

## CDP route

The broker drives a Chromium profile that the operator started with
`--remote-debugging-port=0`. Every platform checks the owner of the
connection before the WebSocket handshake.

| Operation | Linux (X11 or Wayland) | Windows | macOS |
| --- | --- | --- | --- |
| Username, password, login | ✅ <0.16 · `linux`, `linux-browser` | ✅ 0.17.0 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| Generated password | ✅ <0.16 · `linux-browser` | ✅ 0.17.0 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| TOTP | ✅ 0.45.0 · `linux`, `linux-browser` | ✅ 0.45.0 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| Card | ✅ 0.14.0 · `linux`, `linux-browser` | ✅ 0.17.0 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| Card frames of another origin: the merchant's own site or a listed processor origin (one rule from 0.63.0; before it, vendor routes); from 0.64.0 also a processor origin the user approved on a private page (contract test, `linux`) | ✅ 0.63.0 rule with Adyen, Computop, Stripe (Payment Element, Card Element, habanero), Amazon and Stripe-hosted Checkout, refusals for unlisted, look-alike and HTTP origins, a wrong top page and hidden fields · `linux`, `linux-browser` | ✅ 0.63.0 rule: Adyen, Computop, Stripe Payment Element and habanero, Amazon, unlisted-origin refusal · `windows-browser` | ✅ 0.63.0 rule: Adyen, Computop, Stripe Card Element and habanero, Amazon, unlisted-origin refusal · `macos-browser` |
| Identity | ✅ 0.18.2 · `linux`, `linux-browser` | ✅ 0.18.2 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| Child-frame login | ✅ 0.16.0 · `linux`, `linux-browser` | ✅ 0.17.0 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| notify-page (identity) | ✅ 0.41.0 · contract test (`linux`) | ✅ 0.41.0 · contract test (`windows`) | ✅ 0.50.1 · contract test (`macos`) |
| Identity phone digit in a split box (`--phone-digit`) | ✅ 0.55.0 · `linux` | ✅ 0.55.0 · contract test (`windows`) | ✅ 0.55.0 · contract test (`macos`) |
| Secret read (`capture-secret`), also in child frames | ✅ 0.20.0 · `linux`, `linux-browser` | ✅ 0.20.0 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| `capture-totp`, text key | ✅ 0.35.0 · `linux`, `linux-browser` | ✅ 0.35.0 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| `capture-totp`, QR code | ✅ 0.50.1 · `linux`, `linux-browser` | ✅ 0.50.1 · `windows-browser` | ✅ 0.50.1 · `macos-browser` |
| SMS code | ✅ 0.40.0 · `linux` | ✅ 0.40.0 · contract test (`windows`) | ✅ 0.50.1 · contract test (`macos`) |
| Refuses a click-through cover over a card, address or code field (AG) | ◼ removed in 0.61.4 (AG) | ◼ removed in 0.61.4 (AG) | ◼ removed in 0.61.4 (AG) |
| Popup human click | — | — | — |
| Agent desktop slots (`--browser-slot`) | ✅ 0.30.0 · contract test (`linux`) | ✅ 0.30.0 · contract test (`windows`) | ✅ 0.50.1 · contract test (`macos`) |
| Broker in its own account (`serve --client-uid`, `--client-sid`): the CLI passes or lends the Chrome connection (AM) | ✅ 0.77.0 · contract test (`linux`) | ✅ 0.84.0 · contract test (`windows`) | ✅ 0.93.0 · contract test (`macos`) |

## Extension route, Chromium family

The paired akdbx extension in Helium, Chrome, Edge, Chromium or Brave
(installer names in `extension_host_browsers`). Chromium and Brave hosts
install from 0.49.0.

| Operation | Linux (X11 or Wayland) | Windows | macOS |
| --- | --- | --- | --- |
| Username, password, login | ✅ 0.21.0 · `linux-browser` | ✅ 0.21.0 · contract test (`windows`) | ✅ 0.43.0 · `macos-browser` |
| Generated password | ✅ 0.21.0 · contract test (`linux`) (Q) | ✅ 0.21.0 · contract test (`windows`) (Q) | ✅ 0.43.0 · contract test (`macos`) (Q) |
| TOTP | ✅ 0.45.0 (ext 0.10.0) · contract test (`linux`) | ✅ 0.45.0 · contract test (`windows`) | ✅ 0.45.0 · contract test (`macos`) |
| Card | ✅ 0.21.0 · contract test (`linux`) | ✅ 0.21.0 · contract test (`windows`) | ✅ 0.43.0 · contract test (`macos`) |
| Card frames of another origin (one rule from 0.63.0, ext 0.27.0; agent pin and popup) | ✅ 0.63.0 (ext 0.27.0): Stripe Payment Element, Card Element and habanero, Amazon · contract test (`linux`) | ✅ 0.63.0 (ext 0.27.0) · contract test (`windows`) | ✅ 0.63.0 (ext 0.27.0) · contract test (`macos`) |
| Identity | ✅ 0.21.0 · contract test (`linux`) | ✅ 0.21.0 · contract test (`windows`) | ✅ 0.43.0 · contract test (`macos`) |
| Child-frame login | ✅ 0.32.0 (ext 0.4.0) · contract test (`linux`) | ✅ 0.32.0 · contract test (`windows`) | ✅ 0.43.0 · contract test (`macos`) |
| notify-page (identity) | ✅ 0.41.0 (ext 0.9.0) · contract test (`linux`) | ✅ 0.41.0 · contract test (`windows`) | ✅ 0.43.0 · contract test (`macos`) |
| Identity phone digit in a split box (`--phone-digit`) | ✅ 0.55.0 (ext 0.20.0) · contract test (`linux`) | ✅ 0.55.0 · contract test (`windows`) | ✅ 0.55.0 · contract test (`macos`) |
| Secret read, top document | ✅ 0.32.0 (ext 0.4.0) · `linux-browser` | ✅ 0.32.0 · contract test (`windows`) | ✅ 0.43.0 · `macos-browser` |
| Secret read, child frame | ⛔ (O) | ⛔ (O) | ⛔ (O) |
| `capture-totp`, text key (top document) | ✅ 0.35.0 (ext 0.6.0 for grouped keys) · contract test (`linux`) | ✅ 0.35.0 · contract test (`windows`) | ✅ 0.43.0 · contract test (`macos`) |
| `capture-totp`, QR code (top document) | ✅ 0.50.1 (ext 0.14.0) · contract test (`linux`) | ✅ 0.50.1 · contract test (`windows`) | ✅ 0.50.1 · contract test (`macos`) |
| SMS code | ✅ 0.50.1 (ext 0.13.0) · contract test (`linux`) | ✅ 0.50.1 · contract test (`windows`) | ✅ 0.50.1 · contract test (`macos`) |
| Passkey and security key (`pin-passkey`, top document) | ✅ 0.57.0 (ext 0.22.0) · contract test (`linux`) (AJ) | ✅ 0.57.0 · contract test (`windows`) (AJ) | ✅ 0.57.0 · contract test (`macos`) (AJ) |
| Passkey window: the person registers or signs in with a click, no pin (AJ) | ✅ 0.60.0 (ext 0.23.0) · contract test (`linux`) | ✅ 0.60.0 · contract test (`windows`) | ✅ 0.60.0 · contract test (`macos`) |
| Refuses a click-through cover over a field | ◼ (AG) | ◼ (AG) | ◼ (AG) |
| Popup human click | ✅ login and card 0.21.0, TOTP 0.49.0 (ext 0.12.0); address with the identity pin's checks and texted (SMS) code from 0.52.0 (ext 0.15.0) · contract test (`linux`) (R) | ✅ same · contract test (`windows`) (S) | ✅ login and card 0.43.0, TOTP 0.49.0; address and texted code from 0.52.0 · contract test (`macos`) (R) (S) |
| Agent desktop slots | — (U) | — (U) | — (U) |
| First use: the user confirms the broker origin; nothing opens before (generic build, AI) | ✅ 0.55.0 (ext 0.19.0) · `linux-browser` | ✅ 0.55.0 · contract test (`windows`) | ✅ 0.55.0 · `macos-browser` |
| Release assets: generic Chrome ZIP, `SHA256SUMS`, attestation | ✅ 0.55.0 · Release workflow `extension` job; Chrome Web Store: ✗ not built (follow-up) | same | same |

## Extension route, Firefox

Firefox 153 or newer, with its own host and build (`--browser firefox`). It
runs as a temporary add-on, or as a permanently installed XPI that Mozilla
signed: from fill extension 0.19.0 (0.55.0) the release's one generic
build (AH). `akdbx extension sign` (0.53.0 to 0.54.x), which signed a
per-deployment build, is removed. See [Firefox setup](firefox.md).

| Operation | Linux (Firefox 153 and 161) | Windows (Firefox 161) | macOS (Firefox 161) |
| --- | --- | --- | --- |
| Username, password, login | ✅ 0.47.0 · contract test (`linux`) | ✅ 0.47.0 · contract test (`windows`) | ✅ 0.47.0 · contract test (`macos`) |
| Generated password | ✅ 0.47.0 · contract test (`linux`) | ✅ 0.47.0 · contract test (`windows`) | ✅ 0.47.0 · contract test (`macos`) |
| TOTP (main and child frame) | ✅ 0.47.0 · contract test (`linux`) | ✅ 0.47.0 · contract test (`windows`) | ✅ 0.47.0 · contract test (`macos`) |
| Card (clipped drawers: ext 0.11.1) | ✅ 0.47.0 · contract test (`linux`) | ✅ 0.47.0 · contract test (`windows`) | ✅ 0.47.0 · contract test (`macos`) |
| Card frames of another origin (Adyen, Computop, Stripe, Stripe Card Element; one rule from 0.63.0, ext 0.27.0) | ✅ 0.47.0, rule 0.63.0 · contract test (`linux`) | ✅ 0.47.0, rule 0.63.0 · contract test (`windows`) | ✅ 0.47.0, rule 0.63.0 · contract test (`macos`) |
| Identity, notify-page | ✅ 0.47.0 · contract test (`linux`) | ✅ 0.47.0 · contract test (`windows`) | ✅ 0.47.0 · contract test (`macos`) |
| Identity phone digit in a split box (`--phone-digit`) | ✅ 0.55.0 (ext 0.20.0) · contract test (`linux`) | ✅ 0.55.0 (ext 0.20.0) · contract test (`windows`) | ✅ 0.55.0 (ext 0.20.0) · contract test (`macos`) |
| Child-frame login | ✅ 0.47.0 · contract test (`linux`) | ✅ 0.47.0 · contract test (`windows`) | ✅ 0.47.0 · contract test (`macos`) |
| Secret read, top document | ✅ 0.47.0 · contract test (`linux`) | ✅ 0.47.0 · contract test (`windows`) | ✅ 0.47.0 · contract test (`macos`) |
| Secret read, child frame | ⛔ (O) | ⛔ (O) | ⛔ (O) |
| `capture-totp`, text key | ✅ 0.47.0 · contract test (`linux`) | ✅ 0.47.0 · contract test (`windows`) | ✅ 0.47.0 · contract test (`macos`) |
| `capture-totp`, QR code (top document) | ✅ from 0.52.0 (ext 0.14.2) · contract test (`linux`) (V) | ✅ from 0.52.0 · contract test (`windows`) (V) | ✅ from 0.52.0 · contract test (`macos`) (V) |
| SMS code | ✅ 0.50.1 (ext 0.13.0) · contract test (`linux`) | ✅ 0.50.1 · contract test (`windows`) | ✅ 0.50.1 · contract test (`macos`) |
| Passkey and security key (`pin-passkey`, top document) | ✅ 0.57.0 (ext 0.22.0) · contract test (`linux`) (AJ) | ✅ 0.57.0 · contract test (`windows`) (AJ) | ✅ 0.57.0 · contract test (`macos`) (AJ) |
| Passkey window: the person registers or signs in with a click, no pin (AJ) | ✅ 0.60.0 (ext 0.23.0) · contract test (`linux`) | ✅ 0.60.0 · contract test (`windows`) | ✅ 0.60.0 · contract test (`macos`) |
| Refuses a click-through cover over a field | ◼ (AG) | ◼ (AG) | ◼ (AG) |
| Popup human click | ✅ login 0.47.0; address and texted (SMS) code from 0.52.0 (ext 0.15.0) · contract test (`linux`); TOTP, card: no Firefox test (R) | ✅ login, address, texted code · contract test (`windows`) | ✅ login, address, texted code · contract test (`macos`) |
| Agent desktop slots | — (U) | — (U) | — (U) |
| First use: the user confirms the broker origin; nothing opens before (generic build, AI) | ✅ 0.55.0 (ext 0.19.0) · contract test (`linux`) | ✅ 0.55.0 · contract test (`windows`) | ✅ 0.55.0 · contract test (`macos`) |
| Permanent install: the release's AMO-signed XPI | ✅ 0.55.1 · Release workflow `extension` job; contract test (`linux`) (AH) | ✅ 0.55.0 · contract test (`windows`) (AH) | ✅ 0.55.0 · contract test (`macos`) (AH) |

## Android route (`akdbx android`)

The columns are the computer that runs the broker. The device is an Android
device or emulator reached through adb. Chrome pages use Chrome's DevTools
socket; app fields use the akdbx accessibility helper. Check
`android_fill_modes` and `android_managed_emulators` in `status`. A macOS
broker takes attached devices only (after 0.50.1).

| Operation | Linux host (X11 or Wayland) | Windows host | macOS host |
| --- | --- | --- | --- |
| Username, password, login | ✅ 0.36.0 · contract test (`linux`) | ✅ 0.50.1 · contract test (`windows`) (T) | ✅ after 0.50.1 · contract test (`macos`) (AE) |
| Generated password | ✅ 0.50.1 · contract test (`linux`) | ✅ 0.50.1 · contract test (`windows`) (T) | ✅ after 0.50.1 · contract test (`macos`) (AE) |
| TOTP | ✅ 0.36.0 · contract test (`linux`) | ✅ 0.50.1 · contract test (`windows`) (T) | ✅ after 0.50.1 · contract test (`macos`) (AE) |
| Card, identity | ✅ 0.50.1 · contract test (`linux`) | ✅ 0.50.1 · contract test (`windows`) (T) | ✅ after 0.50.1 · contract test (`macos`) (AE) |
| Card processor iframes, child-frame login | ✗ (Z) | ✗ (Z) | ✗ (Z) |
| notify-page (identity) | ✅ 0.50.1 Chrome pages · contract test (`linux`); ⛔ app fields (K) | ✅ 0.50.1 · contract test (`windows`) (T); ⛔ app fields (K) | ✅ after 0.50.1 Chrome pages · contract test (`macos`) (AE); ⛔ app fields (K) |
| Secret read, `capture-totp` text key | ✅ 0.50.1 Chrome pages · contract test (`linux`) | ✅ 0.50.1 Chrome pages · contract test (`windows`) (T) | ✅ after 0.50.1 Chrome pages · contract test (`macos`) (AE) (AF) |
| `capture-totp`, QR code | ✗ not built | ✗ not built | ✗ not built |
| SMS code | ✅ 0.50.1 · contract test (`linux`) | ✅ 0.50.1 · contract test (`windows`) (T) | ✅ after 0.50.1 · contract test (`macos`) (AE) |
| Sign-in (login, username, password, TOTP) in an app's own web view (AB) | ✅ 0.64.0 · contract test (`linux`): proof over the web view's DevTools socket, and the user's one-time app approval (X) | ✅ 0.64.0 · contract test (`windows`) | ✅ 0.64.0 · contract test (`macos`) (AE) |
| Card, identity, SMS code, read in an app's own web view | ◼ (AB) | ◼ (AB) | ◼ (AB) |
| Managed on-demand emulator (`android setup --create`) | ✅ 0.37.0 (x86-64, KVM, systemd 254+) | ✗ Linux only (AA) | ✗ Linux only (AA) |
| Popup human click, agent desktop slots | — | — | — |

## Platform services

| Feature | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Guided setup (`akdbx setup`) | ✅ 0.27.0 | ✅ 0.27.0 | ✅ 0.49.0; it does not set up the CDP route (AC) |
| Start at login | systemd user unit | logon task | LaunchAgent, 0.49.0 |
| Desktop lock locks the vault | logind; Hyprland | session lock and suspend | screen lock and sleep, 0.49.0 |
| Loopback HTTPS private page | ✅ 0.23.0 | ✅ 0.17.0 | ✅ 0.43.0 |
| Unlock with a key file chosen on the page (0.50.1), a hardware key, or no master password (0.56.0) (AD) | ✅ · contract test (`linux`) | ✅ · contract test (`windows`) | ✅ · contract test (`macos`) |
| Unlock with a security key or passkey after one unlock (WebAuthn PRF) (AL) | ✅ 0.61.0 · contract test (`linux`) | ✅ 0.61.0 · contract test (`windows`) | ✅ 0.61.0 · contract test (`macos`) |
| Tailscale Serve to a Unix socket | ✅ | ◼ Tailscale Serve cannot proxy to a Unix socket on Windows | ✅ 0.43.0 |
| akdbx relay | ✅ 0.26.0 | ✅ 0.26.0 | ✅ 0.43.0 |
| Secret sinks (`deliver-secret`) | ✅ 0.20.0 files; root helper for other accounts | ✅ 0.48.0 private named pipe; 0.85.0 with a broker in its own account (`akdbx isolate --secret-sinks`) | ✅ same-user files and ACL checks; ◼ no root helper (needs systemd and Linux peer credentials) |
| Private authenticator QR importer | ✅ 0.12.0 Chromium, 0.48.0 Firefox · `linux-browser` (Chromium) | ✅ 0.22.0 Chromium, 0.48.0 Firefox · `windows-browser` (Chromium; the private page) | ✅ 0.48.0 · `macos-browser` (Chromium) |
| Merge and snapshot admission | ✅ 0.8.0 | ✅ 0.17.0 | ✅ 0.46.0 |
| SSH agent for vault keys, `ssh-add -L` and `ssh-keygen -Y sign` (`serve --ssh-agent`, AK) | ✅ 0.59.0 · `linux` | ✅ 0.59.0, named pipe with the Windows OpenSSH client · `windows` | ✅ 0.59.0 · `macos` |
| Git commit signing (`ssh git-setup`, AK) | ✅ 0.59.0 · `linux` | ✅ 0.59.0, Git for Windows with the Windows OpenSSH client · `windows` | ✅ 0.59.0 · `macos` |

## What no CI job tests

- A real Firefox. The extension's files run under Node.js, and the host and
  the broker with simulated browsers.
- A real Android device or emulator (note X).
- Real WinForms, WPF and Win32 apps, and the keys of a window pin on Windows.
- Qt apps, and native fields on a Wayland compositor.
- A second operating-system account made by `akdbx isolate`.
- A physical hardware key, security key or phone.
- A deployed relay server, Let's Encrypt and Cloudflare. The tests of
  [the relay server](relay/README.md) use local stand-ins.

A test for one operating system runs in that system's job. A test that needs a
program which the computer does not have says so and does nothing.

## Notes

- **A** Refused by design: a browser's address bar shares its page's window,
  so a window pin cannot prove that a password field has focus. Saved and
  generated passwords need a DOM pin, a native field pin or an Android pin.
- **B** Refused by design: card and address values go only to a verified DOM,
  native or Android field, never to key events.
- **C** Inherent: a window pin sends key events; it has nothing to read.
- **D** Inherent: a native Wayland surface has no X window ID, and Wayland has
  no window-directed keyboard input. Use a native field pin for native Wayland
  apps. The broker refuses with a message that says so.
- **E** Inherent: `CGEventPostToPid` directs input to a process, not a field,
  and Secure Event Input blocks synthesized keys. `status` reports
  `target_fill_delivery: "unavailable"` and empty `target_fill_modes`.
- **F** A stock AppKit secure field (`NSSecureTextField`) has no character
  count, visible range or text for a range. Its Accessibility value has one
  mask character (U+F79A, or U+200B when the field shows no bullets) for each
  UTF-16 unit. The broker accepts only a wholly masked value and compares its
  length with the written text; a stock field never gives the password back.
  A field that cuts or rejects the text gives an uncertain result. A secure
  field that already shows text is refused before the write; an empty one that
  shows text after the write gives an uncertain result. From 0.50.1 to 0.51.0
  the broker refused these pins.
- **G** The Windows tests use simulated windows. A real-app check is the manual
  [desktop acceptance check](windows.md#desktop-acceptance-check-for-window-pins).
- **H** The tests check the exact key events: only the pinned window gets them,
  once. A missing `--target-url` or a changed focus sends no key and keeps the
  text.
- **I** Not built: slot window pins find the slot Chrome's X display, and
  Windows has none. The broker refuses with `browser slot window pins need
  Linux X11`.
- **J** Win32 Edit and WinForms TextBox use Win32 messages; WPF TextBox and
  PasswordBox use UI Automation (`native_field_windows_uia: true`). UWP, WinUI
  and Qt on Windows are not proven, and the broker refuses other UI
  Automation providers.
- **K** Refused: a native control or an Android app field has no page to
  notify; `--notify-page` refuses before delivery. From 0.52.0 the refusal
  names the option (`--notify-page needs a web page, and an app field has
  none`); before, it was the generic `target unavailable` refusal.
- **L** Refused by design: the caller asserts the service URL, and the OS
  cannot verify that a website at that origin showed the setup key. The
  broker consumes the pin and saves nothing.
- **M** The broker accepts code pins on WinForms and WPF controls, but no test
  sends an SMS code to them.
- **O** Refused by design: the extension cannot map a child frame's text
  position exactly through every parent document (padding, transforms). Use
  the CDP route for a secret or setup key in a same-site child frame.
- **P** The browser tests use Chrome for Testing because Google Chrome 137 and
  later ignore `--load-extension`; the extension, its host and the broker are
  the same in Google Chrome, Helium, Edge, Chromium and Brave.
- **Q** The tests fill the new-password and confirmation fields, check that a
  spent handle fills nothing, and save the encrypted vault.
- **R** From fill extension 0.15.0 the popup fills an address with the agent
  identity pin's checks on each field (autocomplete grammar, input types,
  style guard, hit test through same-origin frames, one section and address
  part) and the events of `--notify-page`; it has no `--field-purpose` and no
  phone `--format`. It also lists the SMS inbox's texts for a focused
  top-page one-time-code field and fills the chosen code with the agent code
  pin's checks, once. akdbx cannot tell which site sent a text, so the user
  picks it by its sender and masked preview.
- **S** Fill extension 0.14.1 fixed a race in which a popup TOTP code reached
  the page before the closing popup gave the focus back to the field. The fix
  is not proven in a headed Windows or macOS browser. If a popup TOTP fill
  reports `field changed or hidden; nothing filled`, focus the field and choose
  the account again.
- **T** `akdbx android setup` refuses on Windows, so the operator writes the
  device file by hand (private DACL and trusted folders required; 0.50.1 added
  that check). No test fills a real device from a Windows broker.
- **U** The extension runs in the user's own browser. `--browser-slot` applies
  only to the CDP route, and the broker refuses it with `--route extension`.
- **V** A Firefox content script with `<all_urls>` host access (fill extension
  0.5.0 to 0.15.x could ask for it, and Firefox keeps the grant through an
  update) reads another origin's pixels from a tainted canvas,
  also for an `<img>` whose URL on the page's origin redirects to another
  origin. Fill extension 0.14.2 decodes only a canvas that passes
  `convertToBlob`'s origin-clean check, which that access does not skip
  (`extension_qr_capture_firefox_min_version`). The broker refuses a QR read
  pin from an older Firefox build with `target unavailable`. The pin
  takes a same-origin `<img>`, `<canvas>` and inline `<svg>`, and refuses another
  origin's image (with or without CORS), the redirect and a tainted canvas,
  with and without `<all_urls>`. Two codes or a changed element refuse, and so
  does a code that is not TOTP. From fill extension 0.15.1 (and on the CDP route
  from 0.52.0), an `<img>` that is not a `data:` URL and loads in CORS mode
  refuses on every route. After a redirect to another origin that allows the
  read, its canvas stays origin-clean. A canvas tainted after the pin refuses
  even with identical pixels.
- **W** Safari needs a containing Apple app, a Safari native-messaging adapter
  and Apple signing.
- **X** CI checks the Android route with a simulated device. A check on a real
  emulator with a Google Play image needs KVM and runs by hand: open the pages of
  the web view fixture (`android/webview-fixture`) or a synthetic site in Chrome,
  and pin and fill each kind of field.
- **Y** Right after a cold boot, the helper's typed check takes 5 to 10 seconds
  (about 1 second warm). With Android devices configured, the fill commands wait
  up to 60 seconds for the broker's answer, as `android fill` does. Login,
  password, generated-password and TOTP pins fill right after a cold boot
  because the start deadline bounds only the first key. Card, identity, SMS-code
  and read pins must finish the whole check within the 4-second start deadline,
  so right after a cold boot they may be refused `not-started` with nothing
  filled or read; make a new pin 10 seconds later.
- **Z** Not built: Android fields in frames are refused.
- **AA** Not built: the managed emulator uses systemd user units and KVM.
  On macOS and Windows, setup and `android wake` refuse it, and `status`
  reports `android_managed_emulators: false`.
- **AB** A page inside an app's web view shows its site only through the web
  view's debugging connection, which the app must turn on. From 0.64.0 the
  broker uses it when it is there (and proves it with typed keys); because
  the app controls its own web view, that page's site counts only when the
  site's Digital Asset Links name the app or the user approved the app for
  the login. Otherwise
  only a login the user approved for that exact app (package and signing
  certificate) on a private page fills, and only sign-in values. Card,
  identity, SMS code and read pins there stay refused. Chrome tabs and Custom
  Tabs work.
- **AC** `akdbx setup --cdp-profile` refuses on macOS. To use CDP there, start
  the broker yourself with `--password-browser-profile` as
  [macOS Chromium CDP](macos.md#chromium-cdp) describes.
- **AD** The unlock page and, while the vault is locked, the extension pairing
  page take a key file and a hardware key on every access route (loopback,
  Tailscale, relay), and unlock a vault with no master password. The key file
  field is hidden when the broker runs with `--keyfile`, and then an empty
  password is refused. A hardware key is HMAC-SHA1 challenge-response for a
  KDBX 4 vault with an Argon2 KDF, over USB (YubiKey, OnlyKey) or a smart card
  or NFC reader (YubiKey, Nitrokey 3, Fidesmo, VivoKey Apex, FlexSecure),
  written in-house with the OS libraries. The broker asks a key on its own
  computer, or the akdbx extension (0.21.0+) asks one on the browsing
  computer. CI has no physical key: the tests use simulated keys, and a vault
  that another application locked with a hardware key opens with the recorded
  response. See
  [Key file and hardware key](private-pages.md#key-file-and-hardware-key).
- **AE** Attach mode only (`android setup --attach`, or a device file written
  by hand). The tests use a simulated device. A macOS broker with a real device
  or emulator was not tested.
- **AF** The jobs test the Android read pin and its refusals with a simulated
  device: an unverified DevTools peer, a QR capture, another site, a used pin, a
  changed value or key, covered text, an editable field, prose. The broker
  refuses a read pin on an app field, so reads work on Chrome pages only.
- **AG** The CDP and extension routes refuse a hidden, transparent,
  zero-size, off-screen or inert target. Card, address and code pins also refuse a clipped field and a
  cover that takes pointer events at the field centre, and a read pin a cover
  over its text (a see-through layer with the same text is no cover); password pins have no hit test. No route refuses a
  click-through cover (`pointer-events: none`, `inert`, a popover
  `::backdrop`): the DOM hit test skips it, and from 0.61.4 so does the CDP
  route's native hit test (`DOM.getNodeForLocation`). akdbx 0.16.0 to 0.61.3
  refused one on the CDP route; it refused Amazon's live card form, whose
  input outlines are click-through layers. Fill
  extension 0.5.0 to 0.15.x had an opt-in pixel check for covers; from 0.53.0
  it is removed, because a page could beat it and the page gets the value
  anyway. A read pin uses the DOM hit test on both routes. See
  [Visibility checks](security.md#visibility-checks-what-they-stop).
- **AH** From fill extension 0.19.0 the Release workflow signs the one
  generic Firefox build per release (`akdbx firefox-signing-program`, with
  the GitHub Actions secrets `AMO_JWT_ISSUER` and `AMO_JWT_SECRET`) and
  attaches the XPI. The tests run that step against a simulated AMO: its token
  checks, status codes and messages, a review that outlasts the step and a
  re-run of the same tag that resumes it without a second upload, network
  errors, a tampered or unsigned download, a redirect that must get no token,
  and no secrets (exit 3). No CI job calls Mozilla, and none tests Firefox's
  check of Mozilla's signature. The add-on ID is fixed (`akdbx@akdbx.org`), so
  only the AMO account that owns it can sign (✗ not built: a fork signing under
  its own add-on ID).
- **AI** Fill extension 0.19.0 is one generic build with no broker address.
  On first use the popup shows the origin that the native host names and
  saves it only after the user's real click, while the host still names it;
  then the key is bound through that origin's HTTPS page as before. Tests:
  `tests/test_fill_extension.js` (decisions, the click, Forget, a
  per-deployment build's saved trust replaced by one confirmation, two
  brokers), and `tests/e2e/test_extension.py` in Chrome for Testing. A native
  host replaced before the first confirmation can propose its own origin; the
  user's check is the guard
  ([Browser extension trust](private-pages.md#browser-extension-trust)).
- **AJ** akdbx answers WebAuthn (`navigator.credentials.create` and `get`)
  for one agent pin in one top document, through the paired extension
  ([passkeys](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/passkeys.md)). The credential is
  saved in KeePassXC's passkey attributes. From 0.60.0 (fill extension 0.23.0)
  the same passkeys can be approved by the person in the extension's passkey
  window, with no pin. The tests check the authenticator data, the attestation
  object, the signatures and the storage without a real browser.
  Not supported on this extension route: the CDP route, child frames, native
  apps, Android, Safari. On Android, the separate akdbx credential-provider app
  answers passkeys as the device Credential Manager in verified app WebViews
  (over HTTPS pairing, not a browser fill route); see
  [AKDBX for Android](android-provider.md).
  ✗ not built: a virtual USB security key (CTAP2 over `/dev/uhid`) for apps
  outside the browser.
- **AK** Keys in KeeAgent format (`KeeAgent.settings` and a key attachment;
  an encrypted key opens with the entry password). The agent refuses keys with
  confirmation, destination or lifetime constraints, keys not added at
  database open, recycle-bin entries and RSA under 2048 bits, and adding
  or removing keys through the agent. See
  [SSH keys and Git signing](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/ssh.md).
- **AL** After an unlock, the page sets up a FIDO2 security key or a passkey
  through WebAuthn PRF; the broker saves the vault's unlock keys encrypted
  with the key's secret in its private state folder, and the next unlock page
  opens the vault with a touch. The vault file does not change. Needs a
  host name (relay, Tailscale name or `localhost`), not an IP address.
  See [Unlock with a security key or passkey](private-pages.md#unlock-with-a-security-key-or-passkey).
- **AM** A broker in its own account cannot open the desktop user's Chrome
  profile. For each CDP pin request, the user's CLI connects to Chrome and
  passes the connected socket with the request; the broker checks the socket
  and does the handshake itself. On Windows the CLI lends the socket:
  for that request it lets the broker account copy the handle from the CLI's
  process. On macOS (0.93.0) the CLI passes the socket as
  on Linux, and both sides check the owner of the server side in Darwin's
  kernel TCP table. The tests use a DevTools server and a second account that
  are simulated. Window pins, native field pins and
  Android devices over adb refuse with such a broker (the Android credential
  provider pairs over HTTPS and is not part of that refusal). See
  [Broker in its own account](security.md#broker-in-its-own-account-linux-0730).
