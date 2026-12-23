# Support matrix (0.50.1)

This page is the one list of what each fill route does on each platform. It
comes from the code for 0.50.1: the `status` capability fields, the broker's
refusals and platform checks, and the CI jobs that prove each cell. Where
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
| ✅ `0.x.0` · contract test (`job`) | Supported, but `job` tests it only with a simulated control, window or device, not a real app. |
| ✅ `0.x.0` · real emulator test | Supported. `tests/test_android_emulator.py` proves it on a real Android emulator through the real broker and CLI. That test needs KVM, so it runs by hand on a Linux host, not in CI (note X). |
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

CI jobs (all in `.github/workflows/`):

| Job | Workflow | What it runs |
| --- | --- | --- |
| `linux` | `tests.yml` | Unit and contract suites on Ubuntu, including Android with a simulated device, the X11 key-event transport, and window-pin SMS code fills to real windows of an isolated Xvfb display |
| `linux-native-fields` | `tests.yml` | Real GTK and Qt apps on X11, XWayland and native Wayland (Weston), including window-pin usernames and SMS codes to a GTK entry |
| `native-merge` | `tests.yml` | Merge, admission, recovery and key-file suites with full Git history and a pinned KeePassXC 2.7.10 as the independent reference, with no skips; the full-cost admission deadlines |
| `linux-extension-browser` | `tests.yml` | Chrome for Testing 153 with the built extension: fills, TOTP, QR capture, passkey registration and sign-in checked by python-fido2's relying party, hidden-field and cover refusals; the generic build's first-use origin confirmation (a real popup click), Forget, one confirmation after the update from a per-deployment build, two brokers on one build |
| `macos-extension-browser` | `tests.yml` | Chrome for Testing 153 (arm64) with the built extension on macOS 15: the extension suite, TOTP, and QR capture on the CDP and extension routes |
| `firefox-extension-browser` | `tests.yml` | Firefox 161 on Ubuntu, Windows and macOS 15, and Firefox 153 on Ubuntu, with the built extension: fills, TOTP, secret reads, QR capture (also with `<all_urls>`), SMS codes, the generic build's first-use origin confirmation (a real popup click in every session), two brokers on one archive, the release archive that AMO signs; on Ubuntu with Firefox 161, Mozilla's `addons-linter` checks that archive |
| `windows` | `tests.yml` | Named pipe, real Win32, WinForms and WPF apps, Chrome and Edge CDP, QR capture |
| `windows-isolated` | `tests.yml` | A real broker in a second local account serves the runner's account through the trust file's pipe; a third account and a pipe of the desktop user are refused; `akdbx isolate` signs with its SSH agent, fills a headless Chrome over the lent CDP connection, delivers to a secret sink, and moves the vault into the account and back |
| `macos-isolated` | `tests.yml` | A real broker in a hidden second account on macOS 15 serves the runner's account through the trust file in `/private/etc/akdbx`; another account gets no byte; a lock watch of the runner locks the broker; `sudo akdbx isolate` makes the account, the LaunchDaemon, the trust file and the lock watch from this build's wheel with a root-owned python.org Python, changes nothing on a second run, and takes them down with `--undo`; the runner's CLI passes its connection to a fake DevTools server, over which the broker account lists frames, and a connection to a port of `nobody` gets no byte; with `--vault-place keep`, the broker account saves the vault in the runner's folder through macOS ACL entries, the runner opens the saved vault, and `--undo` removes the entries |
| `windows-extension-browser` | `tests.yml` | The extension suite in Edge, with Chrome CDP; TOTP delivery through Chrome CDP and Edge extension pins |
| `package` | `tests.yml` | The wheel and the npm package, built as the release builds them, installed into clean Linux and Windows environments and run (the release also checks macOS) |
| `macos-broker` | `tests.yml` | macOS 15: AppKit fields, Darwin IPC and TLS, Chrome CDP (logins, identities, SMS codes, cards on the page and in Adyen, Computop and Stripe frames) with a foreign-user listener, key-file and hardware-key unlock, guided setup and LaunchAgent, Android attach host checks with a simulated device |
| `card-safety` | `card-safety.yml` | Real Chrome CDP: cards, processor frames, identities, SMS codes, agent desktop slots |
| `synthetic-password-fields` | `password-fields.yml` | Real Chrome CDP: passwords, child frames, secret capture, TOTP, QR capture, slot window pins |
| `synthetic-import` | `private-import.yml` | The private authenticator QR importer |

## Overview

| Route | Linux X11 | Linux Wayland | Windows 10/11 | macOS |
| --- | --- | --- | --- | --- |
| [Window pin](#window-pin-pin-target) (`pin-target`) | ✅ 0.9.0: usernames, TOTP, SMS codes | ✅ XWayland windows only (0.49.0); ◼ native Wayland surfaces (D) | ✅ 0.17.0, HWND: usernames, TOTP, SMS codes | ◼ unavailable (E) |
| [Native field](#native-field-pin-native-target) (`pin-native-target`) | ✅ 0.44.0, AT-SPI | ✅ 0.44.0, AT-SPI | ✅ 0.44.0 Win32 Edit; 0.50.1 WinForms, WPF | ✅ 0.50.1, Accessibility; passwords from 0.52.0 (F) |
| [CDP](#cdp-route) (`--route cdp`) | ✅ <0.16 | ✅ <0.16 | ✅ 0.17.0 | ✅ 0.50.1 |
| [Extension, Chromium family](#extension-route-chromium-family) | ✅ 0.21.0 | ✅ 0.21.0 | ✅ 0.21.0 | ✅ 0.43.0 (P) |
| [Extension, Firefox 153+](#extension-route-firefox) | ✅ 0.47.0 | ✅ 0.47.0 | ✅ 0.47.0 | ✅ 0.47.0 |
| [Android](#android-route-akdbx-android) (`akdbx android`) | ✅ 0.36.0 | ✅ 0.36.0 | ✅ 0.50.1 · no CI (T) | ✅ after 0.50.1, attached devices only (AE) |
| Safari | — | — | — | ✗ not built (W) |

The CDP and extension routes talk to the browser, not to the display server,
so their Linux cells are the same on X11 and Wayland. CI runs those browsers
under Xvfb (X11).

## Window pin (`pin-target`)

A window pin sends key events to one verified, focused window
(`x11-send-event-v1` on Linux, `win32-char-v1` on Windows). It carries no
DOM, tab or origin proof.

| Operation | Linux X11 | Linux Wayland | Windows | macOS |
| --- | --- | --- | --- | --- |
| Username | ✅ 0.9.0 · `linux-native-fields` | ✅ XWayland (fixed 0.49.0) · `linux-native-fields`; ◼ native (D) | ✅ 0.17.0 · contract test (`windows`) (G) | ◼ (E) |
| Password, login, generated password | ⛔ (A) | ⛔ (A) | ⛔ (A) | ◼ (E) |
| TOTP | ✅ 0.10.0 · `synthetic-password-fields` | ✅ XWayland (0.49.0); ◼ native (D) | ✅ 0.17.0 · contract test (`windows`) (G) | ◼ (E) |
| Card, identity | ⛔ (B) | ⛔ (B) | ⛔ (B) | ◼ (E) |
| Card processor iframes, child-frame login, notify-page, popup | — | — | — | — |
| Secret read, `capture-totp` (text or QR) | ◼ (C) | ◼ (C) | ◼ (C) | ◼ (E) |
| SMS code (split boxes) | ✅ 0.40.0 · `linux`, `linux-native-fields` (H) | ✅ XWayland (0.49.0) · `linux-native-fields`; ◼ native (D) | ✅ 0.49.0 · `windows` | ◼ (E) |
| Agent desktop slot window | ✅ 0.35.3 · `synthetic-password-fields` | ✅ 0.35.3 (the slot has its own X display) | ✗ (I) | ◼ (E) |

## Native field (`pin-native-target`)

A native field pin retains one exact control of a native app: AT-SPI on
Linux, Win32 messages and UI Automation on Windows, Accessibility on macOS.
Native apps have no browser origin, so `--service-url` is the caller's
assertion. Check `native_field_modes` in `status`.

| Operation | Linux X11 | Linux Wayland | Windows | macOS |
| --- | --- | --- | --- | --- |
| Username | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 Edit, 0.50.1 WinForms and WPF · `windows` (J) | ✅ 0.50.1 · `macos-broker` |
| Password, login | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 Edit, 0.50.1 WinForms TextBox and WPF PasswordBox · `windows` (J) | ✅ from 0.52.0 · `macos-broker` (F) |
| Generated password | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 · no CI | ✅ from 0.52.0 · `macos-broker` (F) |
| TOTP | ✅ 0.44.0 · contract test (`linux-native-fields`) | ✅ 0.44.0 · contract test (`linux-native-fields`) | ✅ 0.44.0 · contract test (`windows`) | ✅ 0.50.1 · `macos-broker` |
| Card | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 · contract test (`windows`) | ✅ 0.50.1 · `macos-broker` |
| Identity | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 · contract test (`windows`) | ✅ 0.50.1 · `macos-broker` |
| Card processor iframes, child-frame login, popup, slots | — | — | — | — |
| notify-page | ⛔ (K) | ⛔ (K) | ⛔ (K) | ⛔ (K) |
| Secret read (`capture-secret`) | ✅ 0.44.0 · `linux-native-fields` (GTK, Qt) | ✅ 0.44.0 · `linux-native-fields` | ✅ 0.44.0 Edit, 0.50.1 WinForms and WPF · `windows` | ✅ 0.50.1 · `macos-broker` |
| `capture-totp` (text or QR) | ⛔ (L) | ⛔ (L) | ⛔ (L) | ⛔ (L) |
| SMS code | ✅ 0.49.0 · `linux-native-fields` | ✅ 0.49.0 · `linux-native-fields` | ✅ 0.49.0 Win32 Edit · `windows`; WinForms and WPF: no test (M) | ✅ 0.50.1 · `macos-broker` |

## CDP route

The broker drives a Chromium profile that the operator started with
`--remote-debugging-port=0`. Every platform checks the owner of the
connection before the WebSocket handshake.

| Operation | Linux (X11 or Wayland) | Windows | macOS |
| --- | --- | --- | --- |
| Username, password, login | ✅ <0.16 · `synthetic-password-fields` | ✅ 0.17.0 · `windows` | ✅ 0.50.1 · `macos-broker` |
| Generated password | ✅ <0.16 · `synthetic-password-fields` | ✅ 0.17.0 · `windows` | ✅ 0.50.1 · `macos-broker` |
| TOTP | ✅ 0.45.0 · `synthetic-password-fields` | ✅ 0.45.0 · `windows`, `windows-extension-browser` | ✅ 0.50.1 · `macos-broker` |
| Card | ✅ 0.14.0 · `card-safety` | ✅ 0.17.0 · `windows` | ✅ 0.50.1 · `macos-broker` |
| Card frames of another origin: the merchant's own site or a listed processor origin (one rule from 0.63.0; before it, vendor routes); from 0.64.0 also a processor origin the user approved on a private page (contract test, `linux`) | ✅ 0.63.0 rule with Adyen, Computop, Stripe (Payment Element, Card Element, habanero), Amazon and Stripe-hosted Checkout, refusals for unlisted, look-alike and HTTP origins, a wrong top page and hidden fields · `card-safety` (vendor routes: Adyen 0.14.0, Computop 0.14.2, Stripe 0.18.1, Stripe Card Element 0.24.0, Amazon 0.61.1) | ✅ 0.63.0 rule: Adyen, Computop, Stripe Payment Element and habanero, Amazon, unlisted-origin refusal · `windows` (Edge) | ✅ 0.63.0 rule: Adyen, Computop, Stripe Card Element and habanero, Amazon, unlisted-origin refusal · `macos-broker` |
| Identity | ✅ 0.18.2 · `card-safety` | ✅ 0.18.2 · `windows` | ✅ 0.50.1 · `macos-broker` |
| Child-frame login | ✅ 0.16.0 · `synthetic-password-fields` | ✅ 0.17.0 · `windows` | ✅ 0.50.1 · `macos-broker` |
| notify-page (identity) | ✅ 0.41.0 · `card-safety` | ✅ 0.41.0 · `windows` | ✅ 0.50.1 · `macos-broker` |
| Identity phone digit in a split box (`--phone-digit`) | ✅ 0.55.0 · `card-safety` | ✅ 0.55.0 · no CI | ✅ 0.55.0 · no CI |
| Secret read (`capture-secret`), also in child frames | ✅ 0.20.0 · `synthetic-password-fields` | ✅ 0.20.0 · `windows` | ✅ 0.50.1 · `macos-broker` |
| `capture-totp`, text key | ✅ 0.35.0 · `synthetic-password-fields` | ✅ 0.35.0 · `windows` | ✅ 0.50.1 · `macos-broker` |
| `capture-totp`, QR code | ✅ 0.50.1 · `synthetic-password-fields` | ✅ 0.50.1 · `windows` | ✅ 0.50.1 · `macos-extension-browser` (Chrome for Testing) |
| SMS code | ✅ 0.40.0 · `card-safety` | ✅ 0.40.0 · `windows` (Edge) | ✅ 0.50.1 · `macos-broker` |
| Refuses a click-through cover over a card, address or code field (AG) | ◼ removed in 0.61.4 (AG) | ◼ removed in 0.61.4 (AG) | ◼ removed in 0.61.4 (AG) |
| Popup human click | — | — | — |
| Agent desktop slots (`--browser-slot`) | ✅ 0.30.0 · `card-safety` | ✅ 0.30.0 · no CI | ✅ 0.50.1 · `macos-broker` |
| Broker in its own account (`serve --client-uid`, `--client-sid`): the CLI passes or lends the Chrome connection (AM) | ✅ 0.77.0 · `linux` | ✅ 0.84.0 · `windows-isolated` | ✅ 0.93.0 · `macos-isolated` |

## Extension route, Chromium family

The paired akdbx extension in Helium, Chrome, Edge, Chromium or Brave
(installer names in `extension_host_browsers`). Chromium and Brave hosts
install from 0.49.0.

| Operation | Linux (X11 or Wayland) | Windows | macOS |
| --- | --- | --- | --- |
| Username, password, login | ✅ 0.21.0 · `linux-extension-browser` | ✅ 0.21.0 · `windows-extension-browser` (Edge) | ✅ 0.43.0 · `macos-extension-browser` |
| Generated password | ✅ 0.21.0 · `linux-extension-browser` (Q) | ✅ 0.21.0 · `windows-extension-browser` (Q) | ✅ 0.43.0 · `macos-extension-browser` (Q) |
| TOTP | ✅ 0.45.0 (ext 0.10.0) · `linux-extension-browser` | ✅ 0.45.0 · `windows-extension-browser` | ✅ 0.45.0 · `macos-extension-browser` |
| Card | ✅ 0.21.0 · `linux-extension-browser` | ✅ 0.21.0 · `windows-extension-browser` | ✅ 0.43.0 · `macos-extension-browser` |
| Card frames of another origin (one rule from 0.63.0, ext 0.27.0; agent pin and popup) | ✅ 0.63.0 (ext 0.27.0): Stripe Payment Element, Card Element and habanero, Amazon · `linux-extension-browser` | ✅ 0.63.0 (ext 0.27.0) · `windows-extension-browser` | ✅ 0.63.0 (ext 0.27.0) · `macos-extension-browser` |
| Identity | ✅ 0.21.0 · `linux-extension-browser` | ✅ 0.21.0 · `windows-extension-browser` | ✅ 0.43.0 · `macos-extension-browser` |
| Child-frame login | ✅ 0.32.0 (ext 0.4.0) · `linux-extension-browser` | ✅ 0.32.0 · `windows-extension-browser` | ✅ 0.43.0 · `macos-extension-browser` |
| notify-page (identity) | ✅ 0.41.0 (ext 0.9.0) · `linux-extension-browser` | ✅ 0.41.0 · `windows-extension-browser` | ✅ 0.43.0 · `macos-extension-browser` |
| Identity phone digit in a split box (`--phone-digit`) | ✅ 0.55.0 (ext 0.20.0) · `linux-extension-browser` | ✅ 0.55.0 · `windows-extension-browser` | ✅ 0.55.0 · `macos-extension-browser` |
| Secret read, top document | ✅ 0.32.0 (ext 0.4.0) · `linux-extension-browser` | ✅ 0.32.0 · `windows-extension-browser` | ✅ 0.43.0 · `macos-extension-browser` |
| Secret read, child frame | ⛔ (O) | ⛔ (O) | ⛔ (O) |
| `capture-totp`, text key (top document) | ✅ 0.35.0 (ext 0.6.0 for grouped keys) · `linux-extension-browser` | ✅ 0.35.0 · `windows-extension-browser` | ✅ 0.43.0 · `macos-extension-browser` |
| `capture-totp`, QR code (top document) | ✅ 0.50.1 (ext 0.14.0) · `linux-extension-browser` | ✅ 0.50.1 · `windows` | ✅ 0.50.1 · `macos-extension-browser` |
| SMS code | ✅ 0.50.1 (ext 0.13.0) · `linux-extension-browser` | ✅ 0.50.1 · `windows-extension-browser` | ✅ 0.50.1 · `macos-extension-browser` |
| Passkey and security key (`pin-passkey`, top document) | ✅ 0.57.0 (ext 0.22.0) · `linux-extension-browser` (AJ) | ✅ 0.57.0 · `windows-extension-browser` (Edge) (AJ) | ✅ 0.57.0 · `macos-extension-browser` (AJ) |
| Passkey window: the person registers or signs in with a click, no pin (AJ) | ✅ 0.60.0 (ext 0.23.0) · `linux-extension-browser` | ✅ 0.60.0 · `windows-extension-browser` (Edge) | ✅ 0.60.0 · `macos-extension-browser` |
| Refuses a click-through cover over a field | ◼ (AG) | ◼ (AG) | ◼ (AG) |
| Popup human click | ✅ login and card 0.21.0, TOTP 0.49.0 (ext 0.12.0); address with the identity pin's checks and texted (SMS) code from 0.52.0 (ext 0.15.0) · `linux-extension-browser` (R) | ✅ same · `windows-extension-browser` (S) | ✅ login and card 0.43.0, TOTP 0.49.0; address and texted code from 0.52.0 · `macos-extension-browser` (R) (S) |
| Agent desktop slots | — (U) | — (U) | — (U) |
| First use: the user confirms the broker origin; nothing opens before (generic build, AI) | ✅ 0.55.0 (ext 0.19.0) · `linux-extension-browser` | ✅ 0.55.0 · `windows-extension-browser` (Edge) | ✅ 0.55.0 · `macos-extension-browser` |
| Release assets: generic Chrome ZIP, `SHA256SUMS`, attestation | ✅ 0.55.0 · Release workflow `extension` job; Chrome Web Store: ✗ not built (follow-up) | same | same |

## Extension route, Firefox

Firefox 153 or newer, with its own host and build (`--browser firefox`). It
runs as a temporary add-on, or as a permanently installed XPI that Mozilla
signed: from fill extension 0.19.0 (0.55.0) the release's one generic
build (AH). `akdbx extension sign` (0.53.0 to 0.54.x), which signed a
per-deployment build, is removed. See [Firefox setup](firefox.md).

| Operation | Linux (Firefox 153 and 161) | Windows (Firefox 161) | macOS (Firefox 161) |
| --- | --- | --- | --- |
| Username, password, login | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` |
| Generated password | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` |
| TOTP (main and child frame) | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` |
| Card (clipped drawers: ext 0.11.1) | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` |
| Card frames of another origin (Adyen, Computop, Stripe, Stripe Card Element; one rule from 0.63.0, ext 0.27.0) | ✅ 0.47.0, rule 0.63.0 · `firefox-extension-browser` | ✅ 0.47.0, rule 0.63.0 · `firefox-extension-browser` | ✅ 0.47.0, rule 0.63.0 · `firefox-extension-browser` |
| Identity, notify-page | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` |
| Identity phone digit in a split box (`--phone-digit`) | ✅ 0.55.0 (ext 0.20.0) · no CI | ✅ 0.55.0 (ext 0.20.0) · no CI | ✅ 0.55.0 (ext 0.20.0) · no CI |
| Child-frame login | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` |
| Secret read, top document | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` |
| Secret read, child frame | ⛔ (O) | ⛔ (O) | ⛔ (O) |
| `capture-totp`, text key | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` | ✅ 0.47.0 · `firefox-extension-browser` |
| `capture-totp`, QR code (top document) | ✅ from 0.52.0 (ext 0.14.2) · `firefox-extension-browser` (V) | ✅ from 0.52.0 · `firefox-extension-browser` (V) | ✅ from 0.52.0 · `firefox-extension-browser` (V) |
| SMS code | ✅ 0.50.1 (ext 0.13.0) · `firefox-extension-browser` | ✅ 0.50.1 · `firefox-extension-browser` | ✅ 0.50.1 · `firefox-extension-browser` |
| Passkey and security key (`pin-passkey`, top document) | ✅ 0.57.0 (ext 0.22.0) · `firefox-extension-browser` (AJ) | ✅ 0.57.0 · `firefox-extension-browser` (AJ) | ✅ 0.57.0 · `firefox-extension-browser` (AJ) |
| Passkey window: the person registers or signs in with a click, no pin (AJ) | ✅ 0.60.0 (ext 0.23.0) · `firefox-extension-browser` | ✅ 0.60.0 · `firefox-extension-browser` | ✅ 0.60.0 · `firefox-extension-browser` |
| Refuses a click-through cover over a field | ◼ (AG) | ◼ (AG) | ◼ (AG) |
| Popup human click | ✅ login 0.47.0; address and texted (SMS) code from 0.52.0 (ext 0.15.0) · `firefox-extension-browser`; TOTP, card: no Firefox test (R) | ✅ login, address, texted code · `firefox-extension-browser` | ✅ login, address, texted code · `firefox-extension-browser` |
| Agent desktop slots | — (U) | — (U) | — (U) |
| First use: the user confirms the broker origin; nothing opens before (generic build, AI) | ✅ 0.55.0 (ext 0.19.0) · `firefox-extension-browser` | ✅ 0.55.0 · `firefox-extension-browser` | ✅ 0.55.0 · `firefox-extension-browser` |
| Permanent install: the release's AMO-signed XPI | ✅ 0.55.1 · Release workflow `extension` job; contract test (`linux`) against a fake AMO; `firefox-extension-browser` loads and fills through the release archive (AH) | ✅ 0.55.0 · contract test (`windows`); `firefox-extension-browser` (AH) | ✅ 0.55.0 · contract test (`macos-broker`); `firefox-extension-browser` (AH) |

## Android route (`akdbx android`)

The columns are the computer that runs the broker. The device is an Android
device or emulator reached through adb. Chrome pages use Chrome's DevTools
socket; app fields use the akdbx accessibility helper. Check
`android_fill_modes` and `android_managed_emulators` in `status`. A macOS
broker takes attached devices only (after 0.50.1).

| Operation | Linux host (X11 or Wayland) | Windows host | macOS host |
| --- | --- | --- | --- |
| Username, password, login | ✅ 0.36.0 · contract test (`linux`); Chrome pages: real emulator test (X) | ✅ 0.50.1 · no CI (T) | ✅ after 0.50.1 · contract test (`macos-broker`) (AE) |
| Generated password | ✅ 0.50.1 · contract test (`linux`); Chrome pages: real emulator test, also right after a cold boot (X) (Y) | ✅ 0.50.1 · no CI (T) | ✅ after 0.50.1 · no CI (AE) |
| TOTP | ✅ 0.36.0 · contract test (`linux`); Chrome pages: real emulator test (X) | ✅ 0.50.1 · no CI (T) | ✅ after 0.50.1 · contract test (`macos-broker`) (AE) |
| Card, identity | ✅ 0.50.1 · contract test (`linux`); Chrome pages: real emulator test (X) | ✅ 0.50.1 · no CI (T) | ✅ after 0.50.1 · contract test (`macos-broker`) (AE) |
| Card processor iframes, child-frame login | ✗ (Z) | ✗ (Z) | ✗ (Z) |
| notify-page (identity) | ✅ 0.50.1 Chrome pages · real emulator test (X); ⛔ app fields (K) | ✅ 0.50.1 · no CI (T); ⛔ app fields (K) | ✅ after 0.50.1 Chrome pages · no CI (AE); ⛔ app fields (K) |
| Secret read, `capture-totp` text key | ✅ 0.50.1 Chrome pages · real emulator test (X) (AF) | ✅ 0.50.1 Chrome pages · no CI (T) | ✅ after 0.50.1 Chrome pages · no CI (AE) (AF) |
| `capture-totp`, QR code | ✗ not built | ✗ not built | ✗ not built |
| SMS code | ✅ 0.50.1 · contract test (`linux`); Chrome pages: real emulator test (X) | ✅ 0.50.1 · no CI (T) | ✅ after 0.50.1 · contract test (`macos-broker`) (AE) |
| Sign-in (login, username, password, TOTP) in an app's own web view (AB) | ✅ 0.64.0 · contract test (`linux`): proof over the web view's DevTools socket, and the user's one-time app approval; real emulator test with the synthetic `android/webview-fixture` app (X) | ✅ 0.64.0 · contract test (`windows`) | ✅ 0.64.0 · contract test (`macos-broker`) (AE) |
| Card, identity, SMS code, read in an app's own web view | ◼ (AB) | ◼ (AB) | ◼ (AB) |
| Managed on-demand emulator (`android setup --create`) | ✅ 0.37.0 (x86-64, KVM, systemd 254+) | ✗ Linux only (AA) | ✗ Linux only (AA) |
| Popup human click, agent desktop slots | — | — | — |

## Platform services

| Feature | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Guided setup (`akdbx setup`) | ✅ 0.27.0 | ✅ 0.27.0 | ✅ 0.49.0 · `macos-broker`; it does not set up the CDP route (AC) |
| Start at login | systemd user unit | logon task | LaunchAgent, 0.49.0 |
| Desktop lock locks the vault | logind; Hyprland | session lock and suspend | screen lock and sleep, 0.49.0 |
| Loopback HTTPS private page | ✅ 0.23.0 | ✅ 0.17.0 | ✅ 0.43.0 |
| Unlock with a key file chosen on the page (0.50.1), a hardware key, or no master password (0.56.0) (AD) | ✅ · `linux` (virtual USB key on a real hidraw device), `linux-extension-browser` | ✅ · `windows` (vault store and device listing; no key on the runner) | ✅ · `macos-broker` (device listing; no key on the runner) |
| Unlock with a security key or passkey after one unlock (WebAuthn PRF) (AL) | ✅ 0.61.0 · `linux`, `synthetic-password-fields` (virtual authenticator in Chromium) | ✅ 0.61.0 · `windows` (setup file and vault store) | ✅ 0.61.0 · same page code; no macOS CI |
| Tailscale Serve to a Unix socket | ✅ | ◼ Tailscale Serve cannot proxy to a Unix socket on Windows | ✅ 0.43.0 |
| akdbx relay | ✅ 0.26.0 | ✅ 0.26.0 | ✅ 0.43.0 · `macos-broker` |
| Secret sinks (`deliver-secret`) | ✅ 0.20.0 files; root helper for other accounts | ✅ 0.48.0 private named pipe; 0.85.0 with a broker in its own account (`akdbx isolate --secret-sinks`) · `windows-isolated` | ✅ same-user files and ACL checks · `macos-broker`; ◼ no root helper (needs systemd and Linux peer credentials) |
| Private authenticator QR importer | ✅ 0.12.0 Chromium, 0.48.0 Firefox · `linux-extension-browser`, `firefox-extension-browser` | ✅ 0.22.0 Chromium, 0.48.0 Firefox · `windows` (registration and pipe) | ✅ 0.48.0 · `macos-broker` (registration and socket) |
| Merge and snapshot admission | ✅ 0.8.0 | ✅ 0.17.0 | ✅ 0.46.0 |
| SSH agent for vault keys, `ssh-add -L` and `ssh-keygen -Y sign` (`serve --ssh-agent`, AK) | ✅ 0.59.0 · `linux` | ✅ 0.59.0, named pipe with the Windows OpenSSH client · `windows` | ✅ 0.59.0 · `macos-broker` |
| Git commit signing (`ssh git-setup`, AK) | ✅ 0.59.0 · `linux` | ✅ 0.59.0, Git for Windows with the Windows OpenSSH client · `windows` | ✅ 0.59.0 · `macos-broker` |

## Tests that CI skips

Every `tests/test_*.py` file is in at least one CI job. Some cases skip in a
job, for the reason given. Only `test_relay_integration.py` and `test_android_emulator.py` run in no job.

| Cases | Reason |
| --- | --- |
| `test_relay_integration.py` (skipped in `linux`) | It needs the akdbx-relay server from its own repository, which this CI does not install. |
| `test_android_emulator.py` (every case skipped in `linux`) | They need KVM, an Android SDK with a Play system image and a running emulator or device; they run by hand on a Linux host (note X). |
| The KeePassXC case of `test_unlock_keys.py` (skipped in `linux`, left out in `macos-broker`) | It needs `/usr/bin/keepassxc-cli`. `native-merge` installs KeePassXC 2.7.10 and runs it, with the KeePassXC cases of the merge files. |
| Cases for one operating system in a shared file | They run in that system's job. |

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
  shows text after the write gives an uncertain result. On real macOS 15.8 and
  26.7 runners, the masked length matched in every random write (300 of 300 on
  each), with Secure Event Input on. From 0.50.1 to 0.51.0 the broker refused
  these pins.
- **G** `windows` sends a window-pin SMS code to a real Win32 Edit control over
  the same `win32-char-v1` transport. Usernames and TOTP have contract tests
  with simulated windows only; a real-app check is the manual
  [desktop acceptance check](windows.md#desktop-acceptance-check-for-window-pins).
- **H** The `linux` job sends the code through a window pin to a real window
  of an isolated Xvfb display and checks the exact key events: only the
  pinned window gets them, once. A missing `--target-url` or a changed focus
  sends no key and keeps the text. The `linux-native-fields` job types the
  code into a real GTK entry on X11 and on XWayland.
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
- **P** The `macos-extension-browser` job loads the built extension in
  Chrome for Testing 153 on macOS 15 and runs the same suite as Linux, with
  no skips. CI uses Chrome for Testing because Google Chrome 137 and later
  ignore `--load-extension`; the extension, its host and the broker are the
  same in Google Chrome, Helium, Edge, Chromium and Brave.
- **Q** The real-browser test generates an entry, fills the new-password and
  confirmation fields through the extension, checks that a spent handle
  fills nothing, and saves the encrypted vault. Before this test, only
  Firefox ran a real-browser generated-password fill.
- **R** From fill extension 0.15.0 the popup fills an address with the agent
  identity pin's checks on each field (autocomplete grammar, input types,
  style guard, hit test through same-origin frames, one section and address
  part) and the events of `--notify-page`; it has no `--field-purpose` and no
  phone `--format`. It also lists the SMS inbox's texts for a focused
  top-page one-time-code field and fills the chosen code with the agent code
  pin's checks, once. akdbx cannot tell which site sent a text, so the user
  picks it by its sender and masked preview.
  Real-browser tests: Chrome for Testing and headless Edge
  (`test_extension_browser.py`), Firefox 153 and 161 on Linux, Windows and
  macOS (`test_firefox_browser.py`).
- **S** Fill extension 0.14.1 fixed a race in which a popup TOTP code reached
  the page before the closing popup gave the focus back to the field. The
  Linux job forces that order and proves the fix. The Windows job runs
  headless Edge, where the page keeps its focus while the popup is open, so
  the race cannot happen there: the fix is not proven in a headed Windows
  browser. The macOS job runs headless Chrome for Testing and checks the
  order as the Windows job does: it forces the race only when the popup
  takes the page's focus, so the fix is not proven in a headed macOS browser
  either. If a popup TOTP fill reports `field changed or hidden; nothing
  filled`, focus the field and choose the account again.
- **T** `akdbx android setup` refuses on Windows, so the operator writes the
  device file by hand (private DACL and trusted folders required; 0.50.1 added
  that check). A real Windows host refused an unsafe device file, but no test
  fills a device from a Windows broker.
- **U** The extension runs in the user's own browser. `--browser-slot` applies
  only to the CDP route, and the broker refuses it with `--route extension`.
- **V** A Firefox content script with `<all_urls>` host access (fill extension
  0.5.0 to 0.15.x could ask for it, and Firefox keeps the grant through an
  update) reads another origin's pixels from a tainted canvas,
  also for an `<img>` whose URL on the page's origin redirects to another
  origin. Fill extension 0.14.2 decodes only a canvas that passes
  `convertToBlob`'s origin-clean check, which that access does not skip
  (`extension_qr_capture_firefox_min_version`). The broker refuses a QR read
  pin from an older Firefox build with `target unavailable`. Real Firefox
  tests capture a same-origin `<img>`, `<canvas>` and inline `<svg>` through
  `commit-totp`. They also show that the pin refuses another origin's image
  (with or without CORS), the redirect and a tainted canvas, with and without
  `<all_urls>`. Two codes or a changed element refuse, and so does a code that
  is not TOTP. From fill extension 0.15.1 (and on the CDP route from 0.52.0),
  an `<img>` that is not a `data:` URL and loads in CORS mode refuses on every
  route. After a redirect to another origin that allows the read, its canvas
  stays origin-clean. A canvas
  tainted after the pin refuses even with identical pixels.
- **W** Safari needs a containing Apple app, a Safari native-messaging adapter
  and Apple signing.
- **X** CI checks the Android route with a simulated device. From 0.52.0,
  `tests/test_android_emulator.py` also proves every Chrome-page operation
  on a real Android 15 Google Play emulator (Chrome 124) through the real
  broker, CLI and helper: login, generated password through commit, TOTP,
  card, identity with and without `--notify-page`, SMS code, `capture-secret`
  through save, text-key `capture-totp` through `commit-totp`, and their
  refusals. It needs KVM, so it runs by hand on a Linux host and is not in
  CI. App fields have no real-device test.
- **Y** Fixed from 0.52.0. Right after a cold boot, the helper's typed check
  takes 5 to 10 seconds (about 1 second warm), and `fill-generated` waited
  only 5 seconds for the broker's answer. Each fill then ended with
  `autofill outcome uncertain: connection lost after request` (6 of 6 cold
  boots before the fix), and the broker stopped before the value because
  its caller had left. With Android devices configured, the fill commands
  now wait up to 60 seconds, as `android fill` does; 10 of 10 cold boots
  filled and saved. Login, password, generated-password and TOTP pins fill
  right after a cold boot because the start deadline bounds only the first
  key. Card, identity, SMS-code and read pins must finish the whole check
  within the 4-second start deadline, so right after a cold boot they may
  be refused `not-started` with nothing filled or read (3 of 5 identity
  fills in the lab); a new pin 10 seconds later filled each time.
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
  computer. CI has no physical key: the `linux` job creates a virtual USB key
  through `/dev/uhid`, and `linux-extension-browser` unlocks with it through
  the real extension and native host. The smart card transport and the
  Windows and macOS USB transports are tested only up to device listing. See
  [Key file and hardware key](private-pages.md#key-file-and-hardware-key).
- **AE** Attach mode only (`android setup --attach`, or a device file written
  by hand). The `macos-broker` job proves the host side on macOS: the kernel
  owner check of the loopback adb server and of the DevTools forward,
  `android setup --attach` against a stand-in adb, the route suite with a
  simulated device, and a stand-in owned by another account (`_www`) that
  receives zero bytes. Inherent: no device or emulator runs in that CI,
  because GitHub's arm64 macOS runners have no nested virtualization. A macOS
  broker with a real device or emulator was not tested.
- **AF** The `linux` and `macos-broker` jobs test the Android read pin and
  its refusals (an unverified DevTools peer, a QR capture, covered text)
  with a simulated device. From 0.52.0 the real emulator test (X) completes
  `capture-secret` from pin through save and a text-key `capture-totp`
  through the pending code and `commit-totp`, with the CDP route's refusals:
  another site, a used pin, a changed value or key, covered text, an
  editable field, prose. The broker refuses a read pin on an app field, so
  reads work on Chrome pages only.
- **AG** The CDP and extension routes refuse a hidden, transparent,
  zero-size, off-screen or inert target (`linux-extension-browser`,
  `card-safety`). Card, address and code pins also refuse a clipped field and a
  cover that takes pointer events at the field centre, and a read pin a cover
  over its text; password pins have no hit test. No route refuses a
  click-through cover (`pointer-events: none`, `inert`, a popover
  `::backdrop`): the DOM hit test skips it, and from 0.61.4 so does the CDP
  route's native hit test (`DOM.getNodeForLocation`). akdbx 0.16.0 to 0.61.3
  refused one on the CDP route; it refused Amazon's live card form, whose
  input outlines are click-through layers. `card-safety` tests that all three
  kinds of cover pass on a card field and `pointer-events: none` on a code
  field. Fill
  extension 0.5.0 to 0.15.x had an opt-in pixel check for covers; from 0.53.0
  it is removed, because a page could beat it and the page gets the value
  anyway. A read pin uses the DOM hit test on both routes. See
  [Visibility checks](security.md#visibility-checks-what-they-stop).
- **AH** From fill extension 0.19.0 the Release workflow signs the one
  generic Firefox build per release (`python -m akdbx.firefox_signing`, with
  the GitHub Actions secrets `AMO_JWT_ISSUER` and `AMO_JWT_SECRET`) and
  attaches the XPI. `tests/test_firefox_signing.py` runs that step against a
  fake AMO over loopback TLS in the `linux`, `windows` and `macos-broker`
  jobs: the real signing child process, AMO's documented token checks, status
  codes and messages (another account's add-on ID, validation errors,
  rejection, a deleted version, a review that outlasts the step and a re-run
  of the same tag that resumes it without a second upload, a missing source
  archive, network errors and 5xx retries, a tampered or unsigned download, a
  redirect that must get no token, no secrets: exit 3). It also rebuilds the
  upload byte for byte from the source archive. No CI job calls Mozilla. The
  `firefox-extension-browser` job loads the release archive into real
  Firefox and fills through it, and Mozilla's `addons-linter` 10.16.0 must
  find no error in it. The first real signature of the generic build happens
  in the first release after the owner sets the two secrets; until then a
  release says that it has no signed add-on. Firefox's check of Mozilla's
  signature itself is not tested in CI. The add-on ID is fixed
  (`akdbx@akdbx.org`), so only the AMO account that owns it can sign (✗ not
  built: a fork signing under its own add-on ID).
- **AI** Fill extension 0.19.0 is one generic build with no broker address.
  On first use the popup shows the origin that the native host names and
  saves it only after the user's real click, while the host still names it;
  then the key is bound through that origin's HTTPS page as before. Tests:
  `tests/test_fill_extension.js` (decisions, the click, Forget, a
  per-deployment build's saved trust replaced by one confirmation, two
  brokers), and real-browser tests on a
  broker at a fresh loopback origin in Chrome for Testing (Linux, macOS),
  Edge (Windows) and Firefox 153 and 161. A native host replaced before the
  first confirmation can propose its own origin; the user's check is the
  guard ([Browser extension trust](private-pages.md#browser-extension-trust)).
- **AJ** akdbx answers WebAuthn (`navigator.credentials.create` and `get`)
  for one agent pin in one top document, through the paired extension
  ([passkeys](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/passkeys.md)). The credential is
  saved in KeePassXC's passkey attributes. Tests: `tests/test_passkeys.py`
  (authenticator data, the `none` attestation object, ES256, EdDSA and RS256
  signatures and KeePassXC storage, each checked by python-fido2's relying
  party and a real KDBX file), and real-browser registration and sign-in
  through the built extension in Chrome for Testing (Linux, macOS), Google
  Chrome stable (Linux, extension loaded over the DevTools pipe; also a page
  with a nonce-only CSP, Trusted Types, COEP and COOP, and pages that freeze or
  lock WebAuthn), Edge (Windows) and Firefox 153 and 161, each answer checked
  by python-fido2.
  From 0.60.0 (fill extension 0.23.0) the same passkeys can be approved by
  the person in the extension's passkey window, with no pin. Tests:
  `tests/test_passkey_window.py` (candidates, saving into a login entry or a
  new entry, the browser's answer when akdbx has nothing to offer, cancel,
  fallback, an excluded credential and a lock, each checked by python-fido2),
  and a real click in the window in Chrome for Testing and Firefox 153 and 161
  (`test_a_person_registers_and_signs_in_with_a_click_in_the_passkey_window`,
  `test_firefox_passkey_window_registers_and_signs_in_with_a_real_click`).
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
  or removing keys through the agent. `tests/test_ssh_agent.py` runs the real
  `ssh-add` and `ssh-keygen -Y sign/verify`, a real `git commit` signed
  through `git-setup` and checked with `git verify-commit`, and a commit on a
  locked vault that fails at once with the akdbx hint (Windows' `ssh-keygen`
  would otherwise wait for a passphrase on the console). See
  [SSH keys and Git signing](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/ssh.md).
- **AL** After an unlock, the page sets up a FIDO2 security key or a passkey
  through WebAuthn PRF; the broker saves the vault's unlock keys encrypted
  with the key's secret in its private state folder, and the next unlock page
  opens the vault with a touch. The vault file does not change. Needs a
  host name (relay, Tailscale name or `localhost`), not an IP address. CI has
  no physical key: Chromium's virtual authenticator gives a real PRF answer.
  See [Unlock with a security key or passkey](private-pages.md#unlock-with-a-security-key-or-passkey).
- **AM** A broker in its own account cannot open the desktop user's Chrome
  profile. For each CDP pin request, the user's CLI connects to Chrome and
  passes the connected socket with the request; the broker checks the socket
  and does the handshake itself. CI runs a real broker in a second system
  account with a fake DevTools server. On Windows the CLI lends the socket:
  for that request it lets the broker account copy the handle from the CLI's
  process. CI runs `akdbx isolate` and fills a headless Chrome of the runner
  through the broker account. On macOS (0.93.0) the CLI passes the socket as
  on Linux, and both sides check the owner of the server side in Darwin's
  kernel TCP table; CI runs a real broker in a hidden account with a fake
  DevTools server. Window pins, native field pins and
  Android devices over adb refuse with such a broker (the Android credential
  provider pairs over HTTPS and is not part of that refusal). See
  [Broker in its own account](security.md#broker-in-its-own-account-linux-0730).
