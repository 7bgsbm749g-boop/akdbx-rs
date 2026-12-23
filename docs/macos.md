# macOS broker (0.43.0)

The macOS broker runs locally as your normal user with Python 3.11 or newer.
It uses the shared encrypted KeePass vault, metadata search, private HTTPS
pages, password writes, paired extension protocol and non-secret receipts.
The native host supports Chrome, Edge, Helium and Firefox 153+. From 0.49.0,
use `--browser chromium` for Chromium or `--browser brave` for Brave. Brave
reads Chrome’s host folder, so both use one launcher and registration.

The [support matrix](support-matrix.md) lists each operation on macOS next to
Linux and Windows, with the CI job that proves it.

Safari requires a containing app, a Safari native-messaging adapter and
signatures for the app and extension. Direct macOS distribution also requires
Developer ID signing and notarization. See Apple’s [packaging guide](https://developer.apple.com/documentation/safariservices/packaging-a-web-extension-for-safari)
and [distribution guide](https://developer.apple.com/documentation/safariservices/distributing-your-safari-web-extension).

## Install and run

Install the same release wheel as Linux and Windows. The platform dependency
markers select the PyObjC ApplicationServices bridge on macOS. This single
framework package supplies managed Accessibility and Core Foundation references. Use a virtual environment:

On Intel Macs (x86-64), pip builds the cryptography dependency from source.
This also applies to the first run of the npm launcher. Install the Xcode
Command Line Tools (`xcode-select --install`), Rust and OpenSSL 3 before
installing akdbx. With Homebrew, run `brew install rust openssl@3`.
[Upstream build instructions](https://cryptography.io/en/latest/installation/#building-cryptography-on-macos).

```sh
python3 -m venv .venv
.venv/bin/python -m pip install /path/to/akdbx-VERSION-py3-none-any.whl
```

Use an existing local KDBX file in a directory owned by your user, without
symlink components or writable ancestors owned by other users. Vaults and
private keys must be regular private files (mode 0600); the vault must have
one hard link. Extended allow ACLs on private files or their trusted path components are refused, including inherited grants; deny-only ACLs are accepted, and a folder above a private path may have allow entries that only let one account (not a group) list and search it. A broker in its own account also accepts allow entries for its account and the desktop user on the vault, its folders and its key file (see [Broker in its own account](#broker-in-its-own-account-0870)). Keep other editors and sync writers away during saves, as on
Linux. The broker never changes permissions on an existing vault for you.
Do not use a path through `/tmp` or `/var`, which are symlinks on macOS; use
the actual home directory or the physical path returned by `pwd -P`.

Configure a browser-trusted HTTPS certificate for `localhost` and its private
key as [Private HTTPS pages](private-pages.md) describes. Installing a local
certificate authority is a separate setup decision. Then start the broker:

```sh
.venv/bin/akdbx --unlock-origin https://localhost:9443 serve /absolute/path/to/vault.kdbx \
  --tls-cert /absolute/path/to/localhost.pem --tls-key /absolute/path/to/localhost-key.pem \
  --default-fill-route extension
```

The first launch creates and verifies missing default runtime parents with mode 0700. The default socket is `~/Library/Application Support/akdbx/run/s`, with mode
0600 in an owned mode-0700 runtime directory. `akdbx status` discovers that
same socket without XDG environment variables. An explicit global `--socket`
selects another private endpoint; macOS socket paths must be shorter than
104 bytes. Each accepted RPC is checked before reading a request. Every client connection checks the actual peer's effective user through
Darwin `getpeereid` and its kernel-reported PID. Socket path resolution uses
`F_GETPATH` on the validated directory descriptor and checks its ancestry and
identity again. Same-user compromise remains outside the broker's boundary.

Open the private unlock link and enter the master password there. It never
passes through the CLI, shell or agent. Chrome or Edge can use the existing
extension route:

```sh
.venv/bin/akdbx extension install --browser chrome
.venv/bin/akdbx extension build --output /absolute/path/to/extension
```

Load the built extension (the same generic build as the release's Chrome
ZIP), confirm the broker address that its popup shows on first use
(`https://localhost:9443` here; `akdbx status` shows it as
`extension_trust.origin`) and pair it as
[Extension route](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/extension.md) describes. Chrome's host manifest is under
`~/Library/Application Support/Google/Chrome/NativeMessagingHosts`; Edge's is
under `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts`.
Pairing and sealed values use the same protocol as Linux and Windows.

Firefox 153+ is supported from 0.47.0 with its own native host and extension
build. See [Firefox setup](firefox.md); its macOS host manifest goes under
`~/Library/Application Support/Mozilla/NativeMessagingHosts`.

For user-started authenticator QR import, use the separate 1.1.0+ importer.
The default capture socket is `~/Library/Application Support/akdbx/run/u`.
From 0.49.0 the importer also accepts `--browser chromium|brave` and uses the
fill extension host's folders. Brave reads Chrome's folder, so Chrome's importer
registration already serves Brave.
See [private import](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/private-import.md) for browser builds and registration.

## Guided setup and login

From 0.49.0, run `akdbx setup` in your macOS login session. For example:

```sh
akdbx setup --yes --vault /absolute/path/to/vault.kdbx \
  --tls-cert /absolute/path/to/localhost.pem --tls-key /absolute/path/to/localhost-key.pem \
  --browser chrome --start-at-login
```

Setup configures the extension route only: it refuses `--cdp-profile` on
macOS. To add CDP, see [Chromium CDP](#chromium-cdp).

Use `--dry-run --json` to check the plan. The login stage installs
`~/Library/LaunchAgents/org.akdbx.broker.plist`. It uses the selected Python and
vault, starts locked, and suppresses the unlock link in service output. Setup
checks the selected RPC socket before starting a broker. If the vault already has a
broker, use its socket and origin. The LaunchAgent preserves `AKDBX_LOCK_TIMEOUT`
as an explicit timeout in seconds. Changes to a loaded job apply at next login.
Use `akdbx status` to get the private link and check that
`lock_event_sources.macos` is `listening`. The broker listens for screen lock,
sleep and wake in the GUI login session. Losing a listening helper locks the vault.

## Private pages and phone codes

- For the relay, select `--access relay` in setup. Check `relay.connected` in
  broker status. TLS terminates at the broker. CI exercises a local test relay.
- For Tailscale Serve, setup prints the verified HTTPS loopback mapping. The
  broker also accepts a Serve backend on its private Unix socket. With the
  default RPC path the backend is `~/Library/Application Support/akdbx/run/u`.
  Use the root-run open-source Tailscale daemon for a filesystem socket. See
  [private pages](private-pages.md#tailscale-serve-unix-socket-linux-and-macos).
- One-shot unlock webhooks use `unlock_notifications_protocol: 1`. SMS ingest
  uses `sms_protocol: 1`; the phone or SMS provider needs access to the
  configured HTTPS origin. See [SMS sources](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/sms.md).
- SMS codes fill web pages through the paired extension (fill extension
  0.13.0+, `extension_code_protocol: 1`): `pin-code-target --route extension`,
  then `fill-sms-code`. Without a CDP profile, status reports
  `sms_fill_routes: ["extension", "native"]` and
  `code_browser_configured: false`. The extension applies the CDP code pin's
  field, focus, origin, single-use and expiry checks, and the code never
  reaches the agent. CI proves this route on macOS in Firefox.
- For a Chromium QR capture host, select `--capture-host --capture-browser
  chrome|edge|helium|chromium|brave` and supply `--capture-extension-id ID` after
  loading the capture extension. Setup runs the importer's `install-host
  --browser BROWSER` with the default capture socket. The importer uses that
  browser's `NativeMessagingHosts` folder and creates it when it is missing;
  Brave uses Chrome's folder. For Firefox, run `install-host --browser firefox`
  yourself. The host requires `totp_import_protocol: 1`. A
  capture still needs confirmation on the private page before a save.

## Chromium CDP

Versions from 0.50.1 support CDP on macOS. The extension remains the default,
and guided setup does not configure CDP: start the broker with the options
below yourself. Before enabling CDP, verify that only trusted
clients can reach the browser’s loopback TCP listener. For example, run Chrome
and the broker inside a dedicated VM that only you can access, with no port
forwarding. On a shared Mac, keep using the extension unless you have verified
equivalent isolation. Any local process that can reach the debugger can read
filled fields. A private profile and the broker’s socket UID check do not
restrict incoming connections to Chrome.

Once client isolation is in place, start Chromium with a dedicated
mode-0700 user-data directory and `--remote-debugging-port=0` under `umask 077`.
Give the broker that physical path with `--password-browser-profile` for
credentials and read pins and `--card-browser-profile` for cards. Identities
and SMS codes use the password profile when set, otherwise the card profile. Use `--browser-profile-root` to select a named slot at pin time.
Select `--route cdp` or configure `serve --default-fill-route cdp`. Check
`fill_routes` and the relevant `*_browser_configured` fields in `status`.

Before sending a WebSocket handshake, the broker checks the exact reciprocal
established IPv4 loopback connection in Darwin's kernel TCP table. The socket
owner must match the broker UID; with a broker in its own account (below), it
must be your UID, and your CLI checks it too. The broker (with a broker in its
own account, your CLI) checks the profile ancestry, directory and port file for
extended allow ACLs: keep the profile yours, and give the broker account no
access to it. An unverifiable peer or path
refuses delivery. See [browser pins](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/target-fill.md).

## Android devices (after 0.50.1)

A macOS broker drives an attached Android device or emulator with the same
checks as Linux. You run the device and its adb server; akdbx never starts or
stops them. Register it with:

```sh
akdbx android setup --attach SERIAL --adb-port 5037
```

`--adb` defaults to `adb` on `PATH`, then `platform-tools/adb` in `--sdk`,
`ANDROID_HOME`, `ANDROID_SDK_ROOT` or `~/Library/Android/sdk`. Setup stores
that path as given, without following links, so Homebrew's
`/opt/homebrew/bin/adb` keeps working after an upgrade. Setup checks
that the device is online on that server and turns off spoken passwords. It
writes `~/.config/akdbx/android-devices.json` (or `AKDBX_ANDROID_DEVICES`) as a
mode-0600 file in a folder that only you can write. On macOS that file must
have one hard link, and neither the file nor its folder may have an allow ACL
entry; deny-only entries are accepted. The broker reads the file at each
request, so it needs no restart.

Before it sends a byte to the adb server, or a WebSocket handshake to Chrome's
forwarded DevTools port, the broker finds that exact loopback connection in
Darwin's kernel TCP table and requires your UID as the owner of the server
side. The same Chrome typed check, site rules and single-use pins apply as on
Linux. See [Android devices](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/android.md).

adb's loopback server accepts a client from any local account, and adb gives
that client full control of the device. akdbx checks the server's owner, not
its other clients. On a Mac with other user accounts, protect the adb port as
you would a browser debugging port.

The managed emulator (`android setup --create` or `--manage-avd`, `android
wake`) needs Linux with systemd and KVM. On macOS these commands refuse, and
`akdbx status` reports `android_managed_emulators: false`. To use an
emulator, start it yourself (for example from Android Studio) and attach it.

## Broker in its own account (0.87.0)

A program that runs as your user can stop a broker of your user, change the
files that start it, and start a fake broker that shows a fake unlock page. To
stop this, run the broker in its own hidden account, as on Linux (see
[Broker in its own account](security.md#broker-in-its-own-account-linux-0730)).
Programs of your user then cannot read its memory or its files, change its
code or settings, or take its socket. From 0.88.0, `sudo akdbx isolate` sets it
up. It needs macOS 13 or newer: the CLI opens the broker's socket folder for
search only, which macOS 13 added (on an older Mac the CLI refuses the trust
file with that reason). The examples are for the desktop user `alice` (UID
501).

First install a Python 3.11 or newer whose files only root can change. The
broker account runs it, so a file of it that another user can change would run
that user's code in the broker. The python.org installer lets the `admin` group
change its framework, and Homebrew's Python belongs to your user. Install
Python from python.org. Then install its root certificates (this Python does
not use the macOS keychain, and relay access needs them), and only after that
make its framework root's only: the certificate step makes the certificate
file group-writable. Use the folder of the version that you installed:

```sh
sudo "/Applications/Python 3.12/Install Certificates.command" &&
  sudo chown -R root:wheel /Library/Frameworks/Python.framework &&
  sudo chmod -R go-w /Library/Frameworks/Python.framework
```

`akdbx isolate` checks each file and folder of that Python before it runs it,
and names the first one that does not belong to root or that a group or other
users can write. Then, as `alice`:

```sh
sudo "$(command -v akdbx)" isolate --access tailscale --tailscale-name NAME.TAILNET.ts.net
```

or `--access relay` for the akdbx relay. If you set up a broker in its own
account by hand (0.87.0), undo those steps first. The command refuses a
LaunchDaemon and a lock watch that it did not write, and it copies the vault
from your folder, so put the broker's current vault back over your older file:

```sh
launchctl bootout gui/$(id -u)/org.akdbx.lock-watch
rm ~/Library/LaunchAgents/org.akdbx.lock-watch.plist
sudo launchctl bootout system/org.akdbx.alice
sudo rm /Library/LaunchDaemons/org.akdbx.alice.plist /private/etc/akdbx/client-501.json
sudo cp /private/var/akdbx/alice/home/vault.kdbx ~/vault.kdbx
sudo cmp /private/var/akdbx/alice/home/vault.kdbx ~/vault.kdbx && echo same
```

Run the command only when `cmp` prints `same`. `cp` keeps your file's owner. Without the old trust file, `--undo` does not
write it back. If the broker made merge records (folders
`.vault.kdbx.akdbx-merge-*` beside its vault), copy them beside your file too
and make them yours (`sudo chown -R alice`). Keep the old copy in
`/private/var/akdbx/alice/home` until the command works and the broker shows
your newest entries, then remove it.
Values come from the flags, then from
the last run, then from the answers that `akdbx setup` saved for you (in the
config folder that its LaunchAgent names). `--dry-run` shows the planned
changes and makes none; `--json` prints a summary. The command:

1. Makes the hidden account `_akdbx-alice` and its group, with the highest ID
   below 500 that no account or group has, no shell and no password.
2. Installs akdbx for it in `/opt/akdbx/alice/venv` with
   `/Library/Frameworks/Python.framework/Versions/Current/bin/python3` (or
   `--python`), from the release wheel checked against the release's
   `SHA256SUMS` (or `--wheel`).
3. Stops your own broker (the LaunchAgent `org.akdbx.broker` of `akdbx setup`)
   and keeps it from starting at your next login. When that LaunchAgent
   exists, run the first command while you are logged in: if launchd cannot
   show its login setting (for example while you are logged out), the command
   stops before any change. Later runs, after one that completed, also work
   while you are logged out.
4. Copies the vault, its key file and its merge records into
   `/private/var/akdbx/alice/home` (`--vault-place move`, the default). The
   broker uses only that copy: do not edit your old file, which is not used
   until `--undo` copies the vault back. With `--vault-place keep` (0.92.0),
   the vault stays in your folder: the command gives `_akdbx-alice` macOS ACL
   entries (list and search on your folders above the vault that other
   accounts cannot list and search; list, add, rename and remove files in the
   vault folder, and read and write on the files that you make there; read and
   write on the vault; read on its key file) and the vault's akdbx files
   (`.vault.kdbx.akdbx…`). Each vault that the broker saves belongs to
   `_akdbx-alice` and gets an entry that gives you read and write access, so
   KeePassXC and sync tools can still open and save it. A program that moves
   in a file made in another folder (for example KeePassXC's alternative
   saving method, which makes the file in the temporary folder) leaves the
   broker without access to the vault: run the command again, which gives the
   account its entry on the new file. The broker account can read and write
   each file that you make in the vault folder, so keep the vault in a folder
   of its own: the command refuses a vault directly in your home folder.
   macOS privacy protection keeps the broker account out of Desktop,
   Documents, Downloads, iCloud Drive and `~/Library/CloudStorage`, so the
   command refuses to keep a vault or key file there. A vault with a bound
   snapshot folder (`admit --snapshot-dir`) is refused in both places.
5. With `--access relay`, enables the relay registration of the broker account.
6. Writes and starts the LaunchDaemon
   `/Library/LaunchDaemons/org.akdbx.alice.plist`, which runs the broker as
   `_akdbx-alice` for your UID. Its log is `/private/var/akdbx/alice/broker.log`
   (`sudo cat` it).
7. Writes the trust file `/private/etc/akdbx/client-501.json` (`/etc` is a
   symbolic link on macOS). Your CLI, the browser extension host and the QR
   capture host then use the broker's socket, require its UID on each
   connection, and trust its unlock origin, as on Linux.
8. Writes the lock watch LaunchAgent
   `~/Library/LaunchAgents/org.akdbx.lock-watch.plist` and loads it in your
   login session (without a login session, it starts at your next login).

Run it again to update the install or the settings: a run with no new setting
restarts nothing (`--wheel` installs that wheel again, and the broker restarts). `sudo akdbx isolate --undo` removes the lock watch and the
LaunchDaemon, puts the trust file back as it was, copies the broker's vault,
merge records and backups back to your folder (your old file is kept beside it
when it differs) or, with `--vault-place keep`, gives the vault and its akdbx
files back to you, puts the vault's ACL back as it was and removes the ACL
entries that it added, and starts your own broker again if it ran before. When
it cannot remove its entry from a file in the vault folder (for example a file
that Finder locked), it stops and keeps its record: remove the cause and run it
again. The account, its folder and the install stay; `--undo` prints the
commands that remove them.

The socket folder `/private/var/akdbx/alice/run` has mode `0711` and the
sockets mode `0666`. Each socket reads no byte from a peer other than you and
the broker account; the private page socket (`u`) also accepts root, which
tailscaled uses. With Tailscale access, point Tailscale Serve at that socket
(`sudo tailscale serve --bg --https=9443 unix:/private/var/akdbx/alice/run/u`
with the open-source `tailscaled`, which runs as root); the command prints the
exact line. Do not use the local HTTPS page: when the broker is stopped, a
program of your user can serve a fake page on its loopback port.

The broker runs outside your session, so it cannot hear its screen lock, sleep
and wake notifications. The lock watch (`akdbx lock-watch`, from the root-owned
install) listens for them as you and holds one connection to the broker. The
broker locks at each event, and also when the watch stops or your session ends.
It attaches only after the session notifications are ready. `akdbx status`
shows `lock_event_sources.macos`: `listening` while a watch is attached, else
`unavailable`. A program of your user can stop the watch (the broker then
locks), or hold a fake one that never reports a lock (the broker then locks
only after its idle time).

A macOS broker in its own account fills web pages over the paired extension
route. From 0.93.0 it also takes CDP pins, as on Linux. Guided setup saves no
CDP profile on macOS, so name your private Chrome profile (see
[Chromium CDP](#chromium-cdp)) with `sudo akdbx isolate --cdp-profile DIR`;
later runs keep it, and `--no-cdp-profile` removes it. The broker only names
that folder: its account cannot open it. For each CDP pin request your `akdbx`
CLI 0.93.0 or newer reads `DevToolsActivePort` of that profile (or of your
slot), applies the profile checks of the CDP route, connects to Chrome's
loopback port, and checks in Darwin's kernel TCP table that the server side of
that connection belongs to you. Then it passes the connected socket with the
request (`SCM_RIGHTS` on the broker socket) and closes its own copy. The
broker takes a socket only from you, and only with a CDP pin request. Before
its first byte it checks that the socket is a connected IPv4 TCP socket between
two loopback ends and, in the same kernel table, that you own the other end.
Then it does the WebSocket handshake and writes each value to Chrome itself.
`akdbx status` shows `cdp_handoff_protocol: 1` and the profile of each pin
request. Pins use the CDP route by default, except when setup paired the
extension: then use `--route cdp`. A LaunchDaemon that you wrote yourself
takes CDP pins when it names `--password-browser-profile` and
`--card-browser-profile` (or `--browser-profile-root`); without them its pins
use the extension route. A CLI older than 0.93.0 sends no connection: the
broker refuses the pin ("browser connection missing ... CLI 0.93.0 or
newer"), and the card and identity commands of such a CLI show that refusal
only as an unconfirmed outcome. Update the CLI. A CLI of 0.93.0 refuses a CDP pin to an older broker in its own
account (0.87.0 to 0.92.0, which refuses CDP pins) before it sends it. The
broker refuses native field pins and Android devices over adb, with a clear
message before any vault access. The SSH agent works with `--ssh-agent`; its
socket accepts you and the broker account only.

## Limits

- Native field protocol 1 (0.50.1+) supports retained Accessibility text
  controls in the frontmost native app. In System Settings → Privacy & Security →
  Accessibility, grant access to the process macOS identifies for the broker.
  Check `native_field_accessibility_granted: true` in `akdbx status`. The broker
  checks permission without prompting. It can operate only on fields that
  pass the [native field checks](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/native-fields.md).
- From 0.52.0, password, combined login and generated-password pins fill a
  stock AppKit secure field (`NSSecureTextField`). This field reports no
  character count. Its Accessibility value has one mask character for each
  UTF-16 unit of the text, so the broker compares that length with the written
  password. A stock field never gives the password back. If the field holds a
  different length after the write (for example, the app cuts the text at a
  maximum length), the result is uncertain, never success. A secure field that
  already shows text instead of mask characters is refused before the write.
  If an empty field shows text only after the write, the result is uncertain.
  Status lists `password` and `login` in `native_field_modes`.
- Numeric window pins remain unavailable. `CGEventPostToPid` directs input to a
  process and cannot bind a keyboard event to a field. Secure Event Input also
  restricts synthesized keyboard input. Status reports
  `target_fill_delivery: "unavailable"` and an empty `target_fill_modes` list.
- From 0.46.0, `merge`, `admit` and `merge-status` use the built-in
  engine and the same encrypted snapshot and recovery protocol as Linux.
- Screen lock and the LaunchAgent need the user's GUI login session. There is
  no sleep-delay inhibitor. CI tests delivery of the lock notification in that
  session; a physical sleep/wake cycle and a live tailnet are outside this test.
- Safari needs a signed Apple browser wrapper. The fill extension and the
  separate QR capture extension use Chromium or Firefox native messaging, so
  neither runs in Safari.
- SMS ingest is available. SMS codes fill web pages through the paired extension,
  or through a CDP code pin once a browser profile is configured (`sms_fill_routes`
  then lists `cdp`). From 0.50.1 they also fill native app fields with
  `pin-native-target --mode code`, so status lists `native` too. A window pin has no SMS route on macOS.
- Android: attached devices only. The managed emulator requires a Linux host
  with systemd and KVM. CI has no Android device or emulator on macOS:
  GitHub's arm64 macOS runners have no nested virtualization, so the emulator
  cannot start there. The macOS proof covers the host side (see Validation).
- The Linux privileged secret-sink helper requires Linux peer credentials and
  systemd; same-user file sinks use the shared POSIX code, with no macOS CI.
- iOS and iPadOS cannot run this Python broker. This is macOS support only.

## Validation

The `Native macOS broker` CI job uses a real Darwin runner for Unix peer
credentials, private socket RPC, encrypted save/reopen, checked TLS loading
and unlock, the extension protocol tests, and native field tests against a
separate AppKit application. The native field tests require the runner’s existing
Accessibility grant and fail if it is missing. It also installs and removes the
native host for each supported browser, runs guided setup with the
LaunchAgent, the capture host and lock notifications in the runner's GUI
session, and runs peer checks and DOM fills in Chrome, including cards on the
page and in Adyen, Computop and Stripe frames, and key-file and hardware-key
unlock on the private page. It runs the Android
route suite with a fake device. A real loopback adb server stand-in and a
DevTools forward owned by the runner user pass the kernel owner check.
`android setup --attach` runs the real check and a stand-in adb, then writes
the private device file. A stand-in owned by `_www` receives zero bytes from
setup, probes, helper runs and the DevTools handshake. The `firefox-extension-browser` job runs
the real Firefox extension on macOS 15. The `macos-extension-browser` job loads
the built Chromium extension in Chrome for Testing 153 on macOS 15 and runs the
extension suite, TOTP, and QR capture on the CDP and extension routes, with no
skips (Google Chrome 137 and later ignore `--load-extension`). The broker job installs the same wheel in the release workflow. Linux simulations are not evidence of native macOS
behavior. Safari application signing, installation and live browser behavior
belong to the separate Safari extension delivery.
