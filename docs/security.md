# Security model

- The unlocked database and plaintext secrets stay in the foreground broker process.
- The API has no reveal, clipboard, export, or arbitrary-field operation.
- Search returns a random authenticated handle and login metadata, including
  title, username, URL, group, additional HTTPS origins, Android app approvals
  and sign-in method flags.
- Handles expire after five minutes and are consumed on the first fill attempt.
- The Unix socket and its directory are mode `0600` and `0700`. The CLI rejects
  symlinked or incorrectly owned runtime paths and verifies the server's Unix
  peer UID before sending a request.
- The broker starts locked. The user enters the master password only on the private HTTPS unlock page, never in chat, terminal input, arguments, or environment variables. The page is HTTPS on `127.0.0.1` with the broker's own certificate, or (Linux or macOS) a Unix socket behind Tailscale Serve; it never binds the LAN or tailnet and never serves plain HTTP over TCP. Through the optional akdbx relay, TLS still ends in the broker: the relay forwards only encrypted bytes, and the broker trusts no name, certificate or header from it without checking.
- After unlock, browser password fills go to a retained DOM password input, through the extension route or an explicitly configured Chromium CDP connection. Native field pins use retained masked native controls (on macOS from 0.52.0). Neither path sends password keys or Tab. Unsupported targets refuse delivery without terminal approval.
- Errors are deliberately generic after the typing boundary.
- Other programs of your OS user cannot read or change the broker's memory on
  Linux and Windows (0.66.0). The broker sets this block at start, before the
  vault opens; a broker that cannot set it does not start. On macOS the broker
  sets no block and checks nothing: it relies on the macOS debugging policy
  (see below).
  - Linux: the broker is not dumpable (`PR_SET_DUMPABLE` 0). Only root can
    attach to it or read `/proc/PID/mem`, and a crash writes no core file.
  - Windows: the access lists of the broker process and of its threads give
    SYSTEM full access (an administrator with the debug privilege can also
    open any process). Your user can only identify the broker, wait for it
    and stop it (`akdbx status`, `taskkill`, Task Manager); it cannot read or
    write its memory, start or change a thread in it, or copy its handles. An
    OWNER RIGHTS entry removes the owner's right to rewrite the lists. The
    broker also restricts each thread that it starts later, before the thread
    does any work (a broker that cannot do this stops); a thread that Windows
    itself starts later (for example for UI Automation) keeps the default
    list. The broker loads no global window hook, AppInit or legacy IME DLL,
    and it receives no window messages, so a window hook on one of its threads
    never runs: a helper process (the same program) receives the
    screen lock and sleep messages and tells the broker. The helper holds no
    secret; a program of your user can stop it or keep it silent, and the
    broker locks the vault when the helper stops.
    A process that reads a command line from memory (for example
    `Get-CimInstance Win32_Process`) gets none for the broker.
  - macOS: no block by the broker. On macOS, a program of your user gets the
    task port of another process (`task_for_pid`), and with it the memory,
    only as a debugger: it needs the debugger entitlement, and macOS can ask
    an administrator to authorize it. Exceptions: an authorization from the
    last 10 hours can still be valid; with Developer Tools access enabled
    (`DevToolsSecurity`), members of the admin or `_developer` group can use
    Apple-signed debuggers without a prompt; root has other rules. The akdbx
    program has no hardened runtime, which could refuse debuggers even then. Do
    not approve a "Developer Tools Access" prompt that you did not start, and
    keep Developer Tools access disabled where the broker runs unless you
    need it.
  - Limits (Linux and Windows). The block starts when the broker starts: a program of your user
    that was already running then can open the broker before the block and
    keep what it opened, so restart the broker after you remove such a
    program. On Windows, a new thread keeps the default list until its first
    step. On Windows, start the broker with the logon task that setup makes: a
    terminal, or the npm launcher, that starts `akdbx serve` keeps a handle to
    the broker, and a program of your user can copy that handle.
- The broker keeps a log of every fill that it makes for a CLI request (0.72.0): the time, the entry
  title and site, the kind of fill, the route and whether it was filled; never a secret. The log is only
  in the broker's memory, which the memory block above protects; no request can change or delete a line,
  and a restart starts a new, empty log with a new ID. An agent opens a fill session at the start of a
  task (`akdbx fill-session start`), names it on its fills (`AKDBX_FILL_SESSION`), and at the end
  (`akdbx fill-session end`) checks the session's fills and the fills that named no session. It tells you
  about any fill that it did not ask for. This finds the misuse of fills by another program of your user
  after the fact; it does not stop it. Fills that you start in the extension popup are not in the log.
  Each password, code or passkey sign-in that a paired Android phone receives is in the log, with the
  route `android-phone` (0.89.0).
- The fill budget (0.91.0, off until you set up an approval passkey with `akdbx approver enroll`): a fill
  of an entry that was not filled in the last 30 days needs your approval with the passkey of your phone or
  a security key, after 3 new entries in 24 hours. The broker checks the passkey's signature itself, so a
  program that can only reach the broker's socket cannot fill the whole vault. With the broker in its own
  account, no program of your user can change the passkey's record or the budget. See
  [docs/fill-approvals.md](fill-approvals.md).

This prevents accidental disclosure into chat, command output, logs, process arguments, and agent RPC responses. It does **not** fully protect against a malicious process running as your OS user: the broker's memory block on Linux and Windows stops it from reading the unlocked vault out of a running broker, and on macOS the debugging policy stops it unless a debugger is authorized (see the exceptions above); it can still read the encrypted vault file, record the master password when you type it on that computer, show a fake unlock page, or change the files that start the broker and wait for the next start. It also does not protect against a compromised target application, screen/key logging, or an agent that can redirect focus or inspect a filled web page. Browser password fills require a short-lived DOM target pin; see [the target contract](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/target-fill.md). The broker verifies the exact HTTPS page, main frame and retained editable password input. Window pins (X11, XWayland or HWND) refuse password/login delivery. Application acceptance remains a caller check; malicious pages and compromised local processes are outside this boundary. Python cannot guarantee memory zeroization.

## Broker in its own account (Linux, 0.73.0)

Windows (0.79.0; the vault in place from 0.80.0, a Windows service from 0.81.0, `akdbx isolate` from 0.82.0, its SSH agent from 0.83.0, CDP pins from 0.84.0, secret sinks from 0.85.0, `--vault-place move` from 0.86.0): see [docs/windows.md](windows.md#broker-in-its-own-account-0790).

macOS (0.87.0; `akdbx isolate` from 0.88.0, with a copy of the vault in the broker account; the vault in place with `--vault-place keep` from 0.92.0, CDP pins from 0.93.0): see [docs/macos.md](macos.md#broker-in-its-own-account-0870).

A program that runs as your OS user can stop a broker of that user, change the files that start it, and start
a fake broker that shows a fake unlock page. To stop this, run the broker in its own system account. Programs of
your user then cannot read its memory or its files, change its code or settings, or take its socket.

- `akdbx serve --client-uid UID` (env `AKDBX_CLIENT_UID`) runs the broker for the desktop user with that UID. Its
  socket folder gets mode `0711` (other users can pass through it, but cannot list or change it) and its sockets
  mode `0666`. Each socket reads no byte from a peer other than that user and the broker account; the Tailscale
  Serve socket also accepts root, which tailscaled uses. The session-lock watch follows that user's session.
- The administrator writes `/etc/akdbx/client-UID.json` for the desktop user, as root, mode `0644`:
  `{"version": 1, "broker_uid": BROKER_UID, "socket": "/run/akdbx-USER/akdbx.sock", "unlock_origin": "https://..."}`.
  The file and its folders must belong to root and be writable by root only. The CLI and the browser extension host
  of that user then use that socket, require that broker UID on each connection, and trust that unlock origin.
  The authenticator capture host uses `capture_socket` (optional; by default the unlock socket beside `socket`,
  for example when the broker runs with `--unlock-socket` elsewhere) and that origin, whatever its registration
  names. `akdbx-browser-import install-host` then needs no `--origin` or `--socket`, and refuses other values.
  An extension launcher that was installed with an explicit `--socket` keeps that socket: update it with
  `akdbx --socket TRUSTED_SOCKET extension refresh`. Only an explicit `--socket`, `--broker-uid` or `--unlock-origin`
  changes them; `AKDBX_BROKER_UID` and `AKDBX_UNLOCK_ORIGIN` do not. Without the file, the CLI works as before.
- Install akdbx for the broker account in a folder that only root can change, and keep the broker's state (TLS
  key, relay, broker identity, SMS sources) in that account's home.
- `sudo "$(command -v akdbx)" isolate` (0.75.0) does all of these steps for the user who runs sudo (or `--user
  NAME`). It stops your own broker, creates the system account `akdbx-USER` (home `/var/lib/akdbx/USER`, mode
  `0700`), installs akdbx for it in `/opt/akdbx/USER/venv` (one install for each user, so an update for one user
  does not change the broker of another) from the release wheel (checked against the release's `SHA256SUMS`;
  `--wheel FILE` installs another build), gives that account the vault, writes and starts the system unit
  `akdbx-USER.service`, and writes the trust file. It takes the vault, key file and access from `--vault`,
  `--keyfile` and `--access`, then from its last run, then from the answers that `akdbx setup` saved (it asks
  your service manager for your `XDG_CONFIG_HOME`). `--dry-run` shows each change and makes none. It checks the
  paths, the unit and the wheel
  before it stops your broker, and it refuses while your user runs
  `akdbx serve` outside its login service (stop that broker first). It keeps a record
  (`/etc/akdbx/isolated-UID.json`) and writes each change to it before it makes the change, so `--undo` also
  reverses a run that stopped part way; a broker that cannot open the vault stops the run. Run it again to change
  any setting or to repair the install; each `akdbx` installs its own version, so to update the broker, run the
  newer `akdbx` as root (or pass `--wheel` with a newer wheel). `--python` is accepted for older scripts and has no effect. A new vault, key file or vault place first stops the broker account's unit and gives
  the old placement back, as `--undo` does. `--undo` stops and removes the unit, puts the trust file back as it
  was (or removes it), gives the vault back (ownership, the vault file's mode and ACL as they were before the
  first run, the other ACL entries as they were, the last change first, or a copy of the moved vault), and enables and starts your own broker again if it was enabled and running
  before; it then checks that your broker keeps running, and keeps its record until it does. The account, its
  home and the install stay. It prints the `tailscale serve` commands that remove the broker account's routes or
  point the page back at your own broker (check `tailscale serve status` first). A run after an `--undo` that
  stopped part way starts a new placement from your vault file.
  - `--access tailscale`: the page opens at `https://NAME:PORT` through Tailscale Serve to the broker's Unix socket
    `/run/akdbx-USER/akdbx-unlock.sock`, which only root can reach. Isolate prints the `tailscale serve` command,
    and the command that removes the old route when the port or the access changes. Check `tailscale serve status`
    first: if the port serves another user's broker or another service, choose another `--tailnet-port`.
  - `--access relay`: the broker account gets its own relay registration, so the page gets a new address. The old
    address is no longer used. Later runs keep the last `--relay-url` that worked; another relay host is refused,
    as for any broker (`akdbx relay disable --forget` as the broker account first). When the broker moves to the
    relay's new port at a start while isolate waits, isolate writes the new origin to the trust file. If it moves
    at a later start (a reboot), the unlock link fails until you run isolate again, which writes the new origin.
  - Local access is refused: when the broker is stopped, a program of your user can serve a fake page on its
    loopback port, with a certificate from your own mkcert authority.
  - `--vault-place keep` (default) makes the ACL and ownership changes of the next item, without following
    symbolic links. `--vault-place move` copies the vault and its merge records into `/var/lib/akdbx/USER/vault/`
    and its key file into `/var/lib/akdbx/USER/key/`; the broker then uses only that copy, so do not edit your
    old file. `--undo` copies the broker's vault, merge records and backups back; if your old file differs, it
    stays beside the vault as `NAME.before-akdbx-undo-TIME.kdbx`. A new move keeps an earlier copy as
    `vault.previous-TIME` (and `key.previous-TIME`).
  - Pending unlock notifications are kept in the account's home, so they outlive a restart of the broker.
  - A restart of the unit keeps the open vault and the paired browser extensions (0.99.0). At SIGTERM the broker
    closes its socket, finishes the requests it took, locks, and gives the unlock keys (the master password, the
    key material and the result of the key derivation) and the digests of paired extension keys to systemd's file descriptor store (`FileDescriptorStoreMax=1`,
    `KillMode=mixed`; isolate writes them in the unit). Only PID 1 and the broker account can reach that store, and
    only root can change the unit or the install, so no program of your user can read the session or become the next
    broker. The next broker removes the session from the store before it does anything else, and opens the vault
    with it only when its own lock watch is running at most 10 seconds after the hand-off, the computer did not
    sleep, no login session of yours is locked, no lock request came first, the idle time is not over, and the vault
    and key file are the ones the old broker had open. The idle timer goes on from where it was. Otherwise it starts
    locked. A lock request the broker receives after the hand-off (`akdbx lock`, the idle timer, a
    lock event) takes it back out of the store; the old broker's lock watch runs until its servers are down, and
    `akdbx lock` tries again while the unit stops or starts. `systemctl stop`, a failed unit that systemd does not
    restart and a reboot drop it, and a broker that crashes gives nothing. It needs systemd 246 or later
    (`BARRIER=1`); with an older systemd a restart locks, as before. While the new broker opens the vault,
    `akdbx status` shows `"restoring": true`. A locked status is final only without it.
    Between the old lock watch stopping and the new one starting, the broker can miss a lock signal or a screen
    lock followed by an unlock. The vault can then stay open. This gap usually lasts one or two seconds. The
    broker refuses a hand-off older than 10 seconds. A broker of your own account never gives or takes a session.
    Run `sudo akdbx isolate` again after an update to 0.99.0 to write the new unit; the restart that this run makes
    still locks.
  - The broker account has its own state: its own broker identity key and its own SMS sources (none at its first
    start: add them again). The browser extension trusts one broker key, so pair it again after the first run
    and after `--undo`: in its popup, **Reset broker trust…** when the address stays the same, or **Forget this
    broker…** when it changes (see [private pages](private-pages.md)). An extension launcher that you
    installed with `--socket` needs `akdbx --socket /run/akdbx-USER/akdbx.sock extension refresh`.
  - sudo runs the `akdbx` that you name as root. After the first run, use the root-owned install for a change of
    settings: `sudo /opt/akdbx/USER/venv/bin/akdbx isolate`.
- The vault can stay in your folder (0.74.0). Stop your own broker first. Then, with POSIX ACLs, give the broker
  account read and search access to each folder above the vault folder, read, write and search access to the
  vault folder, and read and write access to the vault (and read access to a key file); and give it the vault's
  akdbx files in their places (the write lock, backups, merge records and snapshot-admission locator, all named
  `.VAULT_NAME.akdbx…`, and a bound snapshot folder). For a vault `~/Sync/vault.kdbx`, run
  `setfacl -m u:BROKER:rx ~`, `setfacl -m u:BROKER:rwx,d:u:BROKER:rw,d:u:$USER:rw ~/Sync`,
  `setfacl -m u:BROKER:rw ~/Sync/vault.kdbx` and
  `sudo find ~/Sync -maxdepth 1 -name '.vault.kdbx.akdbx*' -exec chown -R BROKER {} +`. If you bound a snapshot
  folder (`admit --snapshot-dir`), also run `sudo chown -R BROKER SNAPSHOT_FOLDER`, and give the broker account
  read and search access to each folder above it (`setfacl -m u:BROKER:rx FOLDER`).
  A broker with `--client-uid` then accepts you as the owner of the vault and its folders, and accepts an ACL
  that lets only you and the broker account change the vault folder (a group or another user that can write
  still stops saves). Each vault that it saves there belongs to the broker account and gets an ACL that gives
  you read and write access, so KeePassXC and sync tools can still open and save it. A program that replaces
  the vault with a file that has no entry for the broker account (for example, mode `0600`, or a file moved in
  from another folder) takes the broker's access away until you run `setfacl -m u:BROKER:rw VAULT` again; the
  default entries (`d:`) cover a new file that a program creates in the vault folder. On a file system without
  POSIX ACLs the broker refuses each save: the vault stays unchanged, and a backup copy beside it may remain.
- CDP pins work with a broker in its own account (0.77.0). The broker account cannot open your Chrome profile, so
  for each CDP pin request your `akdbx` CLI does the first step as you. It reads `DevToolsActivePort` of the
  profile that the broker names (or of the slot that you chose), applies the profile checks of the CDP route,
  connects to Chrome's loopback port, and checks with the kernel that the server side of that connection belongs
  to you. Then it passes the connected socket with the request (`SCM_RIGHTS` on the broker socket) and closes its
  own copy at once. The CLI writes nothing on that socket and never receives a value: the broker does the
  WebSocket handshake itself, writes each value to Chrome directly and keeps every check of the CDP route. The pin
  keeps that connection until its fill. This works for `pin-password-target`, `list-password-frames`,
  `pin-card-target`, `pin-identity-target`, `pin-code-target` and `capture-page-shape`, with one profile or with
  slots. `isolate` gives the broker the CDP profile that `--cdp-profile DIR` names (0.93.0; later runs keep it, and
  `--no-cdp-profile` removes it), else the one that `akdbx setup` saved; the broker only names it. The
  profile checks run as you, so the profile and its `DevToolsActivePort` must be yours, not the broker account's.
  A folder above the profile may give the broker account write access with its ACL entry (`isolate` gives it the
  vault folder); a folder that any other user or a group can write still refuses. On Windows (0.84.0) the CLI
  lends the connection instead: it lets the broker account copy its socket handle for that request (see
  [docs/windows.md](windows.md#broker-in-its-own-account-0790)). On macOS (0.93.0) it passes the socket as here;
  the owner checks use Darwin's kernel TCP table (see [docs/macos.md](macos.md#broker-in-its-own-account-0870)).
- The broker takes a passed socket only from you, only with one of those requests on the CDP route, and only one
  for each request. Before its first byte, it checks that the socket is a connected TCP socket between two
  loopback ends, and that the kernel names you as the owner of the other end. It closes a socket that no pin
  takes. A broker that runs as your own user takes no socket: the kernel closes a passed socket, and a request
  that names a DevTools path is refused. The CDP route stays a privileged local interface: the broker cannot tell
  a fake DevTools server of your user from your Chrome, as with a broker of your own user.
- Window pins (X11 and XWayland), native field pins (AT-SPI) and Android devices over adb (`akdbx android`) need
  your display, your session bus or your adb server. This does not cover the
  [Android credential provider](android-provider.md): it pairs with the broker over HTTPS, not adb. A broker in its own account does not offer them in `akdbx status` (for example
  `native_field_supported` is false), and refuses them with a clear message before any vault access, also when it
  is locked.
  Use the browser extension route (`--route extension`) or the CDP route for these sites.

## AKDBX Remote

[AKDBX Remote](android-remote.md) shows a phone to the agent, and the agent taps, scrolls and types on it.
It is a separate app with its own pairing.

- The pairing gives no vault access. Remote's key signs only Remote requests, and the broker refuses them on every
  other route. The key needs no unlock of the phone and has no attestation, because a session asks the broker for
  work all the time and Remote also runs on emulators.
- Only the phone can start a session. The owner allows it once, for one app or for the whole device, and for at most
  60 minutes. After that nothing asks before an action, so text on the screen that misleads the agent can cause a tap
  or a message.
- The app on the phone decides what is in the session, not the broker. For the whole device, that is the home screen and
  the apps with an icon, except AKDBX, Android settings, and apps that can install others or grant permissions without a
  question from Android. Each other window pauses the session, so the agent cannot answer a permission request, an
  install or a passkey prompt. The list of recent apps also pauses it, when the home screen app is based on Android's
  own. The agent can leave such a window with Back or Home. An agent that can open each app can read
  sign-in codes and reset the password of an account, so the owner must trust it as a person who holds the unlocked phone.
- The agent, and the service that runs it, receive what the app shows. Remote covers the password fields that Android
  reports, and keeps a field that it saw covered when the app shows its text in the same field. It lists nothing that is
  inside such a field, because Android does not tell a label from a part that shows a character. It cannot recognize a
  password that becomes visible before the agent's first view of it, or that the app shows in another field. The
  same applies to a PIN pad that an app draws itself, and to a field that an app hides from accessibility services. The
  Allow page tells the owner to stop the session before they show a password. The agent can also tap an eye icon.
- The broker holds the last screen in memory only, and a vault lock ends the session and the pairing. The `view` command
  saves the last picture in `akdbx/remote` in the private state folder, with the same checks as the relay key.

## Visibility checks: what they stop

The broker checks the exact HTTPS origin before a fill or a read. The page at
that origin is the destination: its scripts can read a filled value at once,
and it decides which text a secret shows. No check of covers or pixels can keep
a value from that page, so akdbx does not try. The agent must verify the site
and the field before it fills.

The visibility checks stop the classic hidden-field autofill harvest: a form
shows one field and hides others (an address, a phone number, a card, a
password) so that the user does not see what it receives. Each pin is for one
field that the agent chose, and that field must be one the user can see.

| Check | Route | What it stops | Can a page that targets it get past it? |
| --- | --- | --- | --- |
| DOM checks. Every pin: `display: none`, `visibility`, `opacity: 0`, zero size, off-screen, `inert`; focus (every pin except card pins); visible owners of child frames. Card, address and code pins: the style guard (filter, mask, clip, blend; only an ancestor `clip-path: inset()` that holds the whole field) and the `elementFromPoint` hit test at the field centre, through each parent frame. Read pins: the hit test at the start, centre and end of each line of the secret's text (of the box for a text input; nine points along the shown part for one line under a see-through layer with the same text), or a 5 x 5 grid over a QR code. | CDP and extension | Hidden, transparent, zero-size, off-screen and inert targets; for card, address and code fields also clipped fields and an opaque cover that takes pointer events; a hidden login frame | Yes: a cover with a hole at the tested points, or a click-through cover. |
| CDP native hit test (`DOM.getNodeForLocation`) for card, address and code fields, at the pin and before and after the write, in the browser's own coordinates through every frame | CDP | A cover that takes pointer events at the field centre, also over an out-of-process frame | Yes: a cover with a hole at the tested point, or a click-through cover. |
| Click-through cover refusal (removed in 0.61.4) | CDP | An opaque `pointer-events: none` cover at the field centre | It refused real checkouts (Amazon draws each card input's outline as a click-through layer over the input), a cover with a hole beat it, the extension route never had it, and the page that holds the field gets the value anyway. |
| `IntersectionObserver` v2 occlusion test (removed in 0.53.0) | Extension, Chromium, with Enhanced security | Any box over the element | It refused ordinary pages (5 of 9 test pages: a floating label, a copy button, a cookie banner elsewhere), Firefox has no such test, and it ran only beside the pixel check. |
| Pixel check with tab screenshots (removed in 0.53.0) | Extension, with Enhanced security (opt-in) | A cover over the sampled points | Yes: a page can read the check's colour from its own style and remove its cover while the check runs, or cover the text between the sampled points. It needed the `<all_urls>` permission. |

Password pins have no style guard and no hit test, on both routes: a cover
over a visible, focused password field does not stop its fill. Read pins
(`capture-secret`, `capture-totp`) have no style guard. A cover over a secret
does not change the text that akdbx saves: the page shows that text itself.
From 0.102.8 a read pin also takes text that a box with hidden or scrolled
overflow cuts off at its end, and saves the whole text, also the part that is
not on screen. It does so only under a see-through layer with exactly the same
text, which pages lay over a shortened key so that a person can select all of
it. The layer and its boxes must have no visible text, background, border, outline,
shadow, stroke, decoration or generated content, and nothing else that takes pointer
events may lie between it and the text. Other ways to hide the text under the layer
(for example a clip-path on it, a negative z-index, `::first-line`) are not seen;
the saved text is still the whole text of the layer. Cut-off text without such a layer refuses,
because the box can hold only the start of a key whose end is in the next box, and
so does text cut off at its start or by the window's edge. A fully visible box is
saved as it is, also when it holds only a part of the key.
The toolbar popup's login, card and TOTP fills check that the focused field and
its form partners are visible (no style guard, no hit test); its address and
texted-code fills use the agent pin checks. Native field and Android pins have
their own checks ([support matrix](support-matrix.md)).

From 0.67.0 the agent pins and the popup (fill extension 0.28.0) share one
field rule ([field rules](field-rules.md)). When the focused field has no
card token, the popup asks which card detail it takes and fills only after the
user picks one. The choice applies to that field only; card fields of the same
form that carry their own card token fill with it, as in every popup card fill.
From fill extension 0.29.0 the popup also offers the card details beside another
guessed action, for example a cardholder field marked `autocomplete=name` or a
masked field with no hint. A CDP pin that
refuses before any entry is read names its cause in `reason`, also a field
drawn through a closed shadow root (`field-shadow`, 0.69.0); from fill extension
0.29.0 a card, identity or code pin through the extension names it too.
`pin-password-target --explain` (both routes) and `capture-page-shape` (any
kind, read-only, values never read, origins only) list every failed check
without arming a pin.
