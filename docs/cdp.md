# CDP route: install and run

CDP works on Linux with X11 or Wayland, on Windows (0.17.0+) and on macOS (0.50.1+). The examples below are for Linux; see
[Windows setup](windows.md#configure-the-browser-for-password-and-card-fills) and
[macOS Chromium CDP](macos.md#chromium-cdp). On Linux only numeric window pins need an X11 or XWayland target, X-Resource 1.2 local PID support and EWMH active-window metadata. Set `AKDBX_UNLOCK_ORIGIN` in your private local environment to the private page's HTTPS origin before starting the broker or using the CLI, and create its certificate as [Private HTTPS pages](private-pages.md) describes. `https://localhost:9443` is the default:

```bash
npm install -g akdbx   # or another way from the quick start
akdbx --unlock-origin "$AKDBX_UNLOCK_ORIGIN" \
  serve /absolute/path/to/passwords.kdbx \
  --tls-cert ~/.config/akdbx/tls/localhost.pem --tls-key ~/.config/akdbx/tls/localhost-key.pem \
  --password-browser-profile /absolute/path/to/chrome-user-data
```

Keep the broker process running. Open its private unlock page (on this computer for a loopback origin, or from a tailnet device for a Tailscale origin) and enter the master password there. The broker needs no terminal input and can run in a persistent agent PTY that the user cannot access. After unlocking, use another shell—or an agent—to search, focus the destination, and explicitly fill:

```bash
akdbx search github.com
akdbx pin-password-target --page-id PAGE_ID --frame-id MAIN_FRAME_ID \
  --top-url VERIFIED_EXACT_HTTPS_URL --selector '#password' --mode password
akdbx fill HANDLE_FROM_SEARCH --mode password --target TARGET_FROM_PIN
```

Before enabling remote debugging, verify that only trusted clients can reach the browser’s loopback TCP port. Use an isolated host or VM if other local users can access that port. Then choose the private Chrome user data directory shown above (or set `AKDBX_PASSWORD_BROWSER_PROFILE`). Configure that browser's startup with `--user-data-dir=/absolute/path/to/chrome-user-data --remote-debugging-port=0` so Chrome writes its selected port and browser endpoint to `DevToolsActivePort`. [Chrome 136 and later require a non-default user data directory](https://developer.chrome.com/blog/remote-debugging-port); explicitly naming Chrome's default directory with `--user-data-dir` does not enable remote debugging there. This concerns the user-data root, not a profile name such as `Default`. A fixed debugging port does not provide `DevToolsActivePort` for this transport. The broker does not start or change Chrome. The profile must be owned, mode 0700, without symlink components; launch Chrome with `umask 077` so `DevToolsActivePort` is not writable by other users. On Linux and macOS the kernel must identify the broker UID on the reciprocal established connection (a broker in its own account checks the UID of the user that it serves; see [Broker in its own account](security.md#broker-in-its-own-account-linux-0730)). On Linux the browser must accept the connection within 2 seconds. The UID that Linux gives to unknown users (`kernel.overflowuid`, normally 65534, `nobody`) proves nothing: when the broker, or the user that it serves, has this UID, each connection is refused. macOS also refuses extended allow ACLs on profile paths and the port file. On Windows the owner PID must belong to the same user, desktop session and integrity level. These checks precede the WebSocket handshake. An unavailable or ambiguous ownership check refuses; redirects and reconnection are forbidden. No profile means password fills refuse. Treat CDP as a privileged local interface.

## Several agent desktops: one Chrome per slot

A host can run several agent desktops at the same time. Each desktop is a *slot* (`slot1`, `slot2`, …) with its own display and its own Chrome. Start the broker with a profile root instead of a single profile:

```bash
akdbx serve /absolute/path/to/passwords.kdbx --browser-profile-root /absolute/path/to/profiles
# or: AKDBX_BROWSER_PROFILE_ROOT=/absolute/path/to/profiles
```

Each slot `ROOT/slotN` is one Chrome user data directory, started as above (`--user-data-dir=ROOT/slotN --remote-debugging-port=0 --remote-debugging-address=127.0.0.1`, `umask 077`). Slot names match `slot[1-9][0-9]?`. The root replaces `--password-browser-profile` and `--card-browser-profile` for password, card and identity fills; the broker refuses to start with both. The single-profile options work as before when no root is set.

With a root, every CDP pin names its slot: `pin-password-target`, `list-password-frames`, `pin-card-target` and `pin-identity-target` take `--browser-slot SLOT`, and default to the `AGENT_DESKTOP_SLOT` environment variable (sent only to a broker that reports a root, so a single-profile broker keeps working in an agent desktop shell). The request field is `browser_slot`; the broker advertises `browser_slot_protocol: 1` (0.30.0+).

A window pin of a slot's Chrome (`pin-target`, for username, TOTP and SMS code fills) needs `--browser-slot SLOT` too (0.35.3+, `target_slot_protocol: 1`), because that Chrome runs on the slot's own X display. Pass it explicitly; a window pin does not take `AGENT_DESKTOP_SLOT`, so a native app on the broker's display keeps a plain pin. The broker takes the slot Chrome's PID from its profile lock, finds the X display where that PID is a client, and sends that X server's cookie only to a Unix-socket peer of the same user. `--pid` must be that Chrome.

```bash
akdbx pin-password-target --browser-slot slot2 --page-id PAGE_ID --frame-id MAIN_FRAME_ID \
  --top-url VERIFIED_EXACT_HTTPS_URL --selector '#password' --mode password
```

The broker takes only the slot name, never a path, and applies every profile check above to that exact directory `ROOT/SLOT`. It refuses an invalid name (including any path), an unknown slot, a slot request when no root is configured, and a pin with no slot when a root is configured; that refusal names the slots that exist. A pin keeps the browser connection it was made with, so a pin made in one slot never fills another slot's Chrome. The extension route takes no slot. `akdbx status` shows `browser_profile_root`, `browser_slots` (slot folders) and `browser_slots_live` (slots with a valid `DevToolsActivePort`; status does not connect, so a Chrome that stopped and left its file still shows here, and a pin then refuses). A broker in its own account cannot read the slot folders: your `akdbx status` lists them and checks each `DevToolsActivePort` as you, and your CLI reads the slot's `DevToolsActivePort` at each pin.

`--top-url` is the exact observed URL, query and fragment included. When that URL contains a private token (a reset or activation code), give it with `--top-url-file FILE` instead: a mode-0600 file that holds only the URL. The CLI reads it, sends the URL unchanged and never prints it. `list-password-frames`, `pin-identity-target` and `pin-card-target` accept the same file form, plus `--frame-url-file` where `--frame-url` applies. See [exact URL with a private token](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/target-fill.md#exact-url-with-a-private-token).

Focus the password input before pinning. For `login`, pin with `--mode login --selector PASSWORD_SELECTOR --username-selector USERNAME_SELECTOR` and focus the username first. Username inputs require autocomplete field token `username`; password inputs require `current-password` or `new-password`. Valid ordered lists such as `current-password webauthn` and optional section/address prefixes are supported; malformed or conflicting tokens refuse. Delivery never rewrites the page's autocomplete attributes. Login fills both retained nodes with native DOM setters, without Tab or focus changes. Both saved and generated passwords require this path; a legacy X11 pin refuses them. HTTPS main-frame standard inputs are supported. Shadow DOM, custom controls, and ambiguous or changed fields refuse.

Broker 0.16.0 adds child-frame (iframe) delivery with integer `password_frame_protocol: 1` and `password_frame_policy: "same-site-chain-v1"`. The read-only `akdbx list-password-frames --top-url EXACT_HTTPS_URL` returns the tab's `page_id`, frame IDs, exact frame origins and visible field counts, without URLs or values, so callers need no raw CDP. Pin with `--frame-id CHILD_FRAME_ID --frame-origin https://login.example.com` added to `pin-password-target`; `--top-url` stays the exact top-level URL. The broker resolves the frame chain itself (in-process and out-of-process iframes) and requires every document from the top page to the field frame to be HTTPS, non-opaque and on one registrable domain as Chrome computes it. The field frame's origin must equal `--frame-origin` and the saved credential's origin. Each iframe owner is retained and must stay connected, visible and unchanged, without `srcdoc` or a script-less sandbox. A frame sandboxed without `allow-same-origin` has an opaque origin and is refused as `frame-owner`, whose text names the frame's element on its parent page. A hostile page around a real login frame, a hostile frame in a real page, and any navigation refuse. See [child frames](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/target-fill.md#child-frames-iframes). The broker sends no submit key and does not use the clipboard.

Broker 0.18.0 adds KeePassXC/KeePass2Android additional URLs (`additional_urls_protocol: 1`, `additional_urls_policy: "kp2a-exact-origin-v1"`). Custom string fields `KP2A_URL`, `KP2A_URL_1`, … each add one exact HTTPS origin where the credential may fill, besides the main URL's origin; search shows them as `additional_urls`. The field document's origin must still equal one of these origins exactly, and every frame-chain and DOM check is unchanged. The metadata-only `akdbx add-url --url https://secure.example.com/ -- HANDLE` and `akdbx remove-url --url ORIGIN -- HANDLE` change one such field through the normal verified encrypted save without reading out or changing the password; `add-url` accepts only origins on the saved URL's site (same registrable domain under the vendored Public Suffix List). See [additional URLs](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/password-writes.md#additional-urls-0180).

Broker 0.62.0 adds cross-site additional URLs (`cross_site_url_protocol: 1`, `cross_site_url_approval: "private-page-master-password-v1"`). `akdbx add-url --cross-site --url https://login.example-panel.net/ [--valid-minutes N] -- HANDLE` stages one exact HTTPS origin on another site and returns a private approval page; it writes nothing. The page shows the entry title, username, saved URL, group and the new origin. Decline takes one click. Approve also needs the vault unlock passkey or master password, because the agent holds the link and must never approve its own request; only then is the `KP2A_URL*` field saved, through the same verified save as `add-url`. The page is single use, has the save page lifetime (default 5 minutes, at most 30), and stops when the vault locks, another write makes it stale, or the unlock link is blocked or replaced. A same-site origin, an IP address (allowed only as the first site of an entry saved without one), a public suffix, or an entry whose title, username, URL and group match another entry refuses. See [cross-site URLs](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/password-writes.md#cross-site-urls-0620).

Broker 0.38.0 adds `akdbx move-entry` and `akdbx delete-entry` (`entry_organize_protocol: 1`). With a fresh search handle, `move-entry --to-group GROUP` moves a login entry into another existing group, and `delete-entry` moves it into the vault's existing KeePass recycle bin (never a permanent delete). Both are metadata-only: they keep the password and fields, save the previous version to history and set new modification and `LocationChanged` times, so a later `akdbx merge` keeps the newer location. On KDBX 4.1 the previous group is recorded for KeePassXC's Restore. See [move or delete an entry](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/password-writes.md#move-or-delete-an-entry-0380).

Broker 0.61.5 adds `akdbx edit-card` (`card_edit_protocol: 1`). `edit-card HANDLE --title EXACT_TITLE --group EXACT_GROUP --name "NEW NAME"` changes only the cardholder name of the card that a fresh `search-cards` handle selects. It uses the private card page's name rules (at most 128 characters, no control or format characters, not blank), keeps the previous version in KDBX History, refuses when the vault is locked, writes are unavailable or the title and group do not match, and returns only `ok`, `state`, `title`, `group` and `name_changed: true`. See [fix the cardholder name](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/cards.md#fix-the-cardholder-name-0615).

Broker 0.39.0 adds `akdbx edit-entry` (`entry_edit_protocol: 1`) and `akdbx create-group` (`group_create_protocol: 1`). `edit-entry --title/--username/--url -- HANDLE` changes a login entry's title, username or main URL and never its password; a new URL must be HTTPS on the same site as the saved URL, the `add-url` rule. `create-group --parent PATH --name NAME` makes one empty group. See [edit an entry or create a group](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/password-writes.md#edit-an-entry-or-create-a-group-0390).

Broker 0.19.0 adds `save-secret` (`secret_save_protocol: 1`, `secret_save_field: "password"`) to store a secret that already exists in a file, such as a service key, without anyone seeing it: `sudo cat KEYFILE | akdbx save-secret --stdin --title T --username U --url URL --group G` (or `--file PATH`; add `-- HANDLE` to replace a selected entry's password). The CLI checks the capability, lock state and write availability before it reads input, removes exactly one trailing line ending, and sends the value only over the private broker socket. The broker stores it in the protected Password field through the normal verified encrypted save; receipts and errors never contain it. See [secret save](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/password-writes.md#save-an-existing-secret-from-a-file-or-stdin-0190).

Some login forms omit semantic autofill hints or use `autocomplete="on"`.
When `status` advertises integer `password_purpose_protocol: 1`, callers who
independently verified a password-only field can pin it with
`--password-purpose current-password` (or `new-password` for an authorized
creation/change). The default remains strict. The option does not support
username/login modes or override `off`, malformed hints or a conflicting
password purpose; exact page, origin, retained input, focus and expiry checks
remain mandatory. It never edits site attributes or enables keyboard passwords.
See [the field-purpose contract](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/target-fill.md#password-inputs-without-semantic-autofill-hints).

Broker 0.14.1 adds integer `password_autocomplete_off_protocol: 1`. A verified
password-only input with `autocomplete="off"` additionally requires explicit
`--allow-autocomplete-off` together with `--password-purpose`. Neither default
pins nor purpose declarations alone accept `off`. Unknown or conflicting hints
still refuse; the page's attributes are retained unchanged and all normal DOM
target and focus checks apply to saved and generated passwords.

There are no per-fill approval prompts. `--yes-on-fill` is a deprecated compatibility no-op; it emits a deprecation warning. All fill commands now require `--target`. Omit `--yes-on-fill` from new commands. `--web-unlock` remains accepted for clarity; private web unlock is now the default and only unlock method, even when the flag is omitted. The former hidden terminal master-password prompt has been removed.
