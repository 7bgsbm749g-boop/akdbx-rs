# Windows backend

Use native 64-bit Python 3.11 or newer on Windows 10/11 with an interactive
desktop. WSL does not supply the native Windows backend. Install the same project;
`pywin32` is installed on Windows and `python-xlib` is installed only on Linux.

From 0.17.0 the Windows backend supports password, login and
generated-password fills through the Chromium DOM route, the full password-write
workflow, cards, merge, snapshot admission and durable unlock notifications.
The checks that prove each of these are in
[Validation before production use](#validation-before-production-use). Three
checks still need a person or a second account; see [desktop checks](#checks-that-need-a-person-or-a-second-account). From
0.22.0 Windows also supports
[unlock from another device](#unlock-from-another-device) through Tailscale
Serve and the [browser native host for authenticator capture](#authenticator-capture-native-host).

## Supported operations

- Unlock through the local HTTPS page, and metadata search.
- **Password, login and username fills to a verified, retained Chromium DOM
  input.** Windows uses the same `chromium-password-dom-v1` contract as Linux:
  exact HTTPS URL, page ID, main-frame ID (or a same-site child-frame route),
  selector, autocomplete token rules and a single-use 30-second target token.
  The broker must start with `--password-browser-profile`.
- CDP TOTP fills to a pinned one-time-code field, including pending enrollment.
  An explicit password purpose and `--allow-autocomplete-off` permit a password
  field whose autocomplete attribute is exactly `off`.
- Identity and address fills to retained DOM fields. `--notify-page` sends the
  input and change events after an identity fill. SMS codes can fill a pinned
  code field on the CDP route.
- Read pins for `capture-secret` and `capture-totp`. Secret sinks use a
  named pipe of your user: a broker of your user must have your session and
  integrity level; a broker in its own account (0.85.0) gets client access from
  the trust file. See [Secret sinks](secret-sinks.md#windows-named-pipe).
- Username, TOTP and SMS code fills to a pinned window (`win32-char-v1`). A window pin
  never receives a password: a browser's address bar shares its page's
  top-level HWND and focus identity, so an HWND pin cannot prove that a
  password field has focus. `--mode password`, `--mode login` and
  `fill-generated` to a window pin are refused before the broker reads the
  password.
- The password-write workflow: `generate-entry`, `generate-password`,
  `fill-generated`, `commit-password`, `write-status`, `cancel-write`,
  `create-entry`, `update-password`, `setup-totp`, `create-sso-entry` and
  `create-passwordless-entry`, with verified encrypted persistence.
- Cards: `create-card`/`update-card` through the private HTTPS page,
  `search-cards`, `pin-card-target` and `fill-card` through the
  `cdp-card-element-v1` DOM route, and card-save notifications. The broker must
  start with `--card-browser-profile`.
- `merge` (including `--check`, `--refresh-target` and `--preserve-conflicts`),
  `admit` and `merge-status`, with the built-in merge engine. See [Merge and admission](#merge-and-admission).
- Fills through the paired akdbx browser extension in Helium, Chrome, Edge, Chromium, Brave or Firefox 153+,
  with no debugging port (`extension-dom-v1`). See
  [Browser extension route](#browser-extension-route).
- Unlock webhook subscriptions that survive a broker restart.
- Private password and authenticator imports through the HTTPS page.
- Unlock and private pages from another tailnet device, through Tailscale Serve
  (`--local-port`). See [Unlock from another device](#unlock-from-another-device).
- Unlock and private pages from any device through the akdbx relay (0.26.0+),
  with no open port. See [Unlock from the internet](#unlock-from-the-internet).
- Authenticator capture from a website's setup QR through the browser native
  host (`akdbx-browser-import`). See
  [Authenticator capture native host](#authenticator-capture-native-host).

## Limits

- The HTTPS listener binds `127.0.0.1` only. Other devices reach it only
  through Tailscale Serve. The broker does not trust the `Tailscale-User-Login`
  header on the loopback page (Linux or Windows), because any local process can
  send headers to a loopback port; the one-time URL token and tailnet access
  control protect the page. Windows has no Unix-socket route like Linux's:
  Tailscale Serve proxies to Unix sockets only on Linux, macOS and BSD.
- Use a local NTFS volume with restrictive DACLs. UNC paths, junctions, symlinks,
  other reparse points, hard-linked vaults and alternate data streams are refused.
  OneDrive placeholder paths can be reparse points and are not supported.
- Vault reads and saved candidates are limited to 128 MiB; key files to 1 MiB.
  Write artifacts must fit 255 UTF-16 units per filename and the 260-unit Win32
  path budget. Recovery scans stop at 10,000 matching vault artifacts;
  unrelated files do not consume this budget.
- The broker, CLI, browser and target app must run as the same Windows user in
  the same desktop session, except a
  [broker in its own account](#broker-in-its-own-account-0790). Run normally, without elevation. Secure desktop/UAC
  prompts and apps at a higher integrity level are not supported. Services
  without an interactive desktop cannot fill applications.
- Windows CI exercises Adyen, Computop and Stripe processor frames with Edge CDP.
  The extension suite includes a Stripe frame.
- The managed Android emulator requires a Linux KVM host. Hyprland lock and
  agent-desktop slot window pins require a Linux desktop.
- The extension route (0.32.0+, fill extension 0.4.0) holds child-frame
  `<iframe>` owners and captures secrets in the top document, as the CDP route
  does. Neither route refuses a click-through cover (from 0.61.4). The experimental Enhanced
  security pixel check of fill extension 0.5.0 to 0.15.x is removed after
  0.52.0 ([visibility checks](security.md#visibility-checks-what-they-stop)).
  Pairing is held in memory only: a
  browser or broker restart needs a new pairing.

## Broker in its own account (0.79.0)

A program that runs as your Windows user can stop a broker of that user, change
the files that start it, and start a fake broker that shows a fake unlock page.
A broker in its own Windows account stops this, as on Linux
([Broker in its own account](security.md#broker-in-its-own-account-linux-0730)):
programs of your user cannot open its process or its files, and they can use
its pipes only as clients (from 0.83.0 they can add an instance of its SSH
agent pipe, which reaches no key: see `--ssh-agent` below). 0.79.0
adds the pipe and trust-file parts, 0.80.0 lets the vault stay in your
folder, 0.81.0 runs the broker as a Windows service that locks the vault
with your session, 0.82.0 adds `akdbx isolate`, which sets all of this up
(the first part below), 0.83.0 adds its SSH agent (`--ssh-agent`),
0.84.0 its CDP pins, 0.85.0 its secret sinks (`--secret-sinks`), and
0.86.0 a vault copy of the broker account (`--vault-place move`). The
parts after it describe what it does, for a setup by hand.

- `akdbx isolate` (0.82.0), in a terminal that you opened with **Run as
  administrator**:

  ```powershell
  akdbx isolate --python 'C:\Program Files\Python313\python.exe'
  ```

  It serves the user at the console (or `--user NAME`), with the vault and
  key file that `akdbx setup` saved for that user (or `--vault` and
  `--keyfile`). It creates the local account `akdbx-USER` (a random password
  that it does not keep; hidden from the sign-in screen; **Log on as a
  service**), installs akdbx for it in
  `%ProgramFiles%\akdbx\akdbx-USER\lib` from the release wheel (checked
  against the release's SHA256SUMS) or `--wheel`, stops and disables your
  logon task `akdbx-broker`, gives the account the vault in place (the access
  entries of the next parts), enables the account's relay registration
  (`--relay-url` names another relay), creates and starts the service
  `akdbx-USER` with the pipe `\\.\pipe\akdbx-USER`, and writes the trust
  file. Run it again to update the install or the settings (a new vault
  gets the old one back to you first; in place, a new key file alone keeps
  the vault and its akdbx files with the broker, and a moved vault is copied
  back and moved again with it); `--dry-run` shows the changes that
  a run would make, `--json` prints a summary. A running broker holds its
  relay registration: to move it to another port of the same relay, stop
  the service first (`Stop-Service -Name SERVICE`, with the service name
  that the command reported; `--json` prints it as `service`), then run the
  command with the new `--relay-url`. `--ssh-agent` (0.83.0; or the answer
  that `akdbx setup --ssh-agent` saved, and later the last run's) adds the
  broker's [SSH agent](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/ssh.md) on the pipe
  `\\.\pipe\akdbx-USER-ssh` (`--json` prints it as `ssh_auth_sock`; with
  the Windows OpenSSH client, `akdbx ssh env --shell powershell` and
  `akdbx ssh git-setup` use it); `--no-ssh-agent` removes it. Windows OpenSSH
  opens that pipe with write access, which on a pipe also lets a program of
  your user add an instance of it: such a program can ask the agent to sign
  anyway (as with any ssh-agent), and no instance of its own reaches a key.
  The broker's other pipes keep the narrower client access. From 0.84.0 the
  service also gets the CDP profile that `--cdp-profile DIR` names (0.93.0;
  later runs keep it, and `--no-cdp-profile` removes it), else the one that
  `akdbx setup` saved for you (only
  its path: the broker account never opens it) and the default fill route,
  as on Linux: the CDP route when setup saved a CDP profile and no browser
  for the extension, else the extension route (see the CDP pins below). A
  run without saved setup answers keeps the routes of the last run.
  `--secret-sinks FILE` (0.85.0; later the last run's file) gives the broker
  your [secret sinks](secret-sinks.md#windows-named-pipe): the command checks
  the sink configuration and copies it to
  `%ProgramFiles%\akdbx\akdbx-USER\sinks.json`, which administrators change
  and the broker account only reads, so a program of your user cannot change
  which field goes to which file between runs (a run that copies the file
  names each sink, its field and its file: check them). A changed copy
  restarts the broker. Keep the sink helper running as you, in your desktop
  session (each run prints its command line; one helper at a time); after each
  change of your file, run the command again and restart the helper.
  `--no-secret-sinks` removes the copy. A record under
  `%ProgramFiles%\akdbx\isolated` lets `akdbx isolate --undo` reverse a run,
  also an interrupted one: it removes the service, its copy of the sink
  configuration and the trust file (or puts back the one that was there), copies a moved vault back (below),
  takes the account's access entries away,
  gives the files that the broker made (a saved vault, backups, save and
  merge records, and admission snapshots in the snapshot folder that the
  vault's locator binds) back to your user (a saved vault gets its earlier
  owner and access list), and enables and starts your logon task again when
  akdbx setup made it for you (its mark) and it is still yours. A logon task
  named `akdbx-broker` that setup did not make is left as it is. The account
  and the install stay. It changes access entries in your folder only through
  handles that follow no link and lead to the path that it means, so a
  program of your user cannot point a change at another file.
  - The Python must be installed for all users in a folder that only
    administrators can change (the python.org installer's "Install for all
    users" puts it under Program Files); a Python of your user or of the
    Microsoft Store is refused, because a program of your user could change
    the code that the broker account runs. The default is the Python of the
    `akdbx` that you run. The service runs `python -I -S`, with only the
    install folder added, not the site-packages of that Python.
  - Only relay access: a Tailscale route and a loopback origin end at a
    loopback port, which a program of your user can take while the broker is
    stopped.
  - `--vault-place keep` (the default) gives the account access to the vault
    in place. The vault must then be in a folder of its own: the account gets
    change access to the vault folder. Merge or admission sources and snapshot
    folders outside it need the access of the next part.
  - `--vault-place move` (0.86.0; later runs keep the last place) copies the
    vault, its merge and save records and its snapshot locator into the
    folder `vault` of the account's profile (`C:\Users\akdbx-USER\vault`),
    and its key file into `key` there. The account owns the copies; SYSTEM and
    administrators keep access, your user has none, and no access entry
    changes in your folders. The broker then uses only that copy, so do not
    edit your old file. `--undo` copies the broker's vault, merge records and
    new backups back (administrators get access to the merge folders that it
    fills, so that an administrator who is not you can write them); if your
    old file differs, it stays beside the vault as
    `NAME.before-akdbx-undo-TIME.kdbx`. A read-only vault stays read-only in
    the copy (the broker does not save it, as in place). A new move keeps an earlier copy as
    `vault.previous-TIME` (and `key.previous-TIME`). A change between keep and
    move, or a new vault or (moved) key file, gives the old placement back
    first, as `--undo` does. Snapshot folders outside the vault folder need
    the access of the next part, as with keep.
  - It runs in a desktop session (it starts the account's commands with
    `CreateProcessWithLogonW`). When your desktop user is an administrator, it
    says so and recommends User Account Control "Always notify" (see below).

- `akdbx serve --client-sid SID` (env `AKDBX_CLIENT_SID`), run as the broker
  account, serves the desktop user with that SID (`whoami /user` shows it; write
  it as Windows does). The SID must name another user account on this computer.
  Give the broker a fixed pipe name: the default name has the broker account's
  session number, which can change. For example, as the broker account, with a
  vault, TLS certificate and key in that account's own folders:

  ```powershell
  akdbx --socket \\.\pipe\akdbx-alice serve "$env:LOCALAPPDATA\akdbx\vault.kdbx" `
    --tls-cert CERT.pem --tls-key KEY.pem --client-sid S-1-5-21-...-1001
  ```

  The broker's pipes (RPC and authenticator capture) then let in only that user,
  the broker account and SYSTEM. The desktop user gets read and write only (`0x12008B`), not
  `FILE_APPEND_DATA`, which on a pipe is the right to create an instance: no
  program of that user can add an instance of the broker's pipe and answer its
  clients while the broker runs. The pipe's access list is the identity check;
  the broker does not compare the client's desktop session.
- An administrator writes `%ProgramFiles%\akdbx\trust\client-SID.json` for the
  desktop user (SID is that user's):
  `{"version": 1, "broker_sid": "BROKER_SID", "pipe": "\\\\.\\pipe\\akdbx-NAME", "unlock_origin": "https://..."}`.
  The file and every folder above it must belong to SYSTEM, Administrators or
  TrustedInstaller, and no other account may change them (only adding a
  subfolder is allowed, as on `C:\`). akdbx finds Program Files with the
  known-folder API, not the `ProgramFiles` variable. The CLI and the browser
  extension and capture hosts of that user then use that pipe (the capture
  pipe is its name plus `-capture`) and that unlock origin, and check on each
  connection that the broker account owns the pipe. A pipe that a program of
  your user created while the broker was stopped belongs to your user: the CLI
  refuses it and sends nothing. While the file is there, the CLI uses only that
  broker (Windows has no `--broker-uid`). Without it, the CLI works as before.
  An extension launcher that was installed with an explicit `--socket` keeps
  that pipe, as on Linux: update it with
  `akdbx --socket \\.\pipe\akdbx-NAME extension refresh`. The capture host
  uses the trust file's capture pipe, whatever its registration names:
  `akdbx-browser-import.exe install-host` then needs no `--origin` or
  `--socket`, and refuses other values. The trust file is JSON in UTF-8 (a
  byte order mark is allowed) or UTF-16, so `>` and `Set-Content -Encoding UTF8`
  of Windows PowerShell 5.1 both work.
- The vault can stay in your folder (0.80.0). Stop your own broker first.
  Then, as your user, give the broker account read access to each folder
  above the vault folder from your user folder down (`C:\Users` and `C:\`
  already let every user read), change access to the vault folder and to the
  files that programs create in it, change access to the vault (and read
  access to a key file), and full access to the vault's akdbx files (the write
  lock, backups, save and merge records and the snapshot-admission locator,
  all named `.VAULT_NAME.akdbx…`). For a vault
  `%USERPROFILE%\Sync\vault.kdbx` and a broker account `akdbx-broker`, in
  PowerShell:

  ```powershell
  icacls "$env:USERPROFILE" /grant 'akdbx-broker:(RX)'
  icacls "$env:USERPROFILE\Sync" /grant 'akdbx-broker:(OI)(CI)M'
  icacls "$env:USERPROFILE\Sync\vault.kdbx" /grant 'akdbx-broker:M'
  Get-ChildItem -Force "$env:USERPROFILE\Sync" -Filter '.vault.kdbx.akdbx*' |
    ForEach-Object { icacls $_.FullName /grant 'akdbx-broker:F' /T }
  ```

  A key file needs `icacls KEY_FILE /grant 'akdbx-broker:R'`, and so does
  each merge or admission source (`merge SOURCE`, `admit SOURCE`); when one of
  them is outside the vault folder, also give `(RX)` on each folder above it,
  as above. For a snapshot folder (`admit --snapshot-dir`), one that you bound
  before or one that you will give to your first `admit`, also run
  `icacls SNAPSHOT_FOLDER /grant 'akdbx-broker:F' /T` before the broker uses
  it, and give read access to each folder above it as above. `M` on the vault includes the delete right
  that a save needs to replace it.
  A broker with `--client-sid` then accepts your user as the owner of the
  vault, its folders and these files, and accepts access entries for your
  user, the broker account, SYSTEM and Administrators. An entry for a group or
  another user that can change the vault folder, or open the vault, still
  stops it. Each vault that it saves in a folder of your user (one that your
  user owns or can change) belongs to the broker
  account and gives your user full control, so KeePassXC and sync tools can
  still open and save it; in a folder of the broker account it stays private
  to that account. The other files that it creates there (backups, save and
  merge records) stay private to the broker account; the files of your earlier
  broker keep your access, and the broker goes on using that write lock. A program that replaces the vault with a file
  that has no entry for the broker account (for example, a file moved in from
  another folder) takes the broker's access away until you run the
  `vault.kdbx` line again; the inherited entry (`(OI)`) covers a new file that
  a program creates in the vault folder. Your user is trusted only for the
  vault and its files: the broker's own files (TLS key, relay settings, broker
  identity, notifications) stay private to the broker account. `merge-status`
  reports only a merge record that the broker account wrote: a record that
  your user owns or can change (also one of your own earlier broker) gets
  "merge receipt not written by this broker account; do not infer success".
  A failed merge names the source's SHA-256 only after the broker opened it as
  a vault.
- Run the broker as a Windows service (0.81.0). It then starts with the
  computer, and it locks the vault when a session of your user locks or ends,
  and when the computer goes to sleep and wakes again (before sleep it waits
  up to 25 seconds for the lock, but Windows can sleep after about 2 seconds;
  the lock on waking covers that). A service has no window, so no window hook
  of a program of your user can reach the broker account. As an
  administrator, install Python for all users and akdbx in folders that only
  administrators can change (a program of your user that could change them
  would run its code as the broker account), and use that `python.exe`, not
  the `python.exe` of a virtual environment (it starts a second process).
  Give the broker account the **Log on as a service** right (the Services
  console gives it when you set the account on the **Log On** tab, or use
  Local Security Policy). Then create the service with the broker's command
  line after `-m akdbx.windows_service`. Give absolute paths: a service starts
  in `C:\Windows\System32`. The broker account must be able to open the
  vault, certificate and key; for example, in its own folder:

  ```powershell
  $python = 'C:\Program Files\Python313\python.exe'
  $state = 'C:\Users\akdbx-broker\AppData\Local\akdbx'
  New-Service -Name akdbx-alice -StartupType Automatic -Credential .\akdbx-broker -BinaryPathName (
    "`"$python`" -E -P -m akdbx.windows_service --socket \\.\pipe\akdbx-alice serve `"$state\vault.kdbx`" " +
    "--tls-cert `"$state\cert.pem`" --tls-key `"$state\key.pem`" --client-sid S-1-5-21-...-1001")
  Start-Service akdbx-alice
  ```

  The service runs only `serve`. It adds `--no-print-unlock-link` (get the
  link with `akdbx status`) and writes the broker's messages to
  `%LOCALAPPDATA%\akdbx\service.log` of the broker account. It locks the
  vault when a session of the user of `--client-sid` locks or ends, and when
  it cannot read the user of the session; a lock of another user's session
  does not lock it. To read the user of another user's session, the broker
  account needs the Query Information permission of Remote Desktop Services;
  without it, a lock of any other session also locks the vault. `akdbx status`
  then shows `"lock_event_sources": {"windows_service": "listening"}`, or
  `signals-only` when Windows refused the suspend callback that Modern Standby
  computers need (the service log says so; session locks still lock the
  vault). `Stop-Service` ends the broker.
- In an isolated setup the relay settings belong to the broker account: run
  `akdbx relay enable` or `relay rotate` as that account. After a rotation or
  another origin change, an administrator writes the new origin into
  `unlock_origin` of the trust file; until then the desktop user's CLI refuses
  the new unlock link.
- A broker in its own account refuses, with a clear message, before it asks for
  an unlock or uses a search handle: window pins, native field pins and Android
  devices over adb (as on Linux). CDP pins work from 0.84.0 (0.79.0 to 0.83.0
  refused them), as on Linux, for the same requests and with one profile or
  with slots. For each CDP pin request your `akdbx` CLI 0.84.0 or newer reads
  `DevToolsActivePort` of the profile that the broker names (or of your
  slot), applies the profile checks of the CDP route, connects to Chrome's
  loopback port, and checks that a process of your user, desktop session and
  integrity level owns the server side of that connection. Windows passes a
  socket only to a process that the sender may open, and your user may not
  open the broker. So for that one request the CLI gives the broker account
  the right to copy the handles of the CLI's own process (an access entry
  that it removes when the reply comes) and names the socket's handle. The
  broker copies the socket from the process that Windows names as the
  pipe's client, checks that it is a connected loopback TCP socket with one
  server side, does the WebSocket handshake and writes each value to Chrome
  itself. The CLI never reads or writes that socket. The broker account
  cannot open your processes, so the check of the server side's owner is
  your CLI's. A CLI older than 0.84.0 sends no connection: the broker
  refuses the pin ("browser connection missing ... CLI 0.84.0 or newer"),
  and the card and identity commands of such a CLI show that refusal only as
  an unconfirmed outcome. Update the CLI. A CLI of 0.84.0 refuses a CDP pin
  to an older isolated broker before it sends it. Its SSH agent
  (`--ssh-agent`, 0.83.0) gives the desktop user write access to the agent pipe
  only, because Windows OpenSSH asks for it (see `akdbx isolate` above). Its
  secret sinks work from 0.85.0 (0.79.0 to 0.84.0 refused `--secret-sinks`
  and `deliver-secret`; a CLI of 0.85.0 shows that refusal of an older broker
  before it asks for an unlock). The sink helper runs as the desktop user
  and reads the broker account from the trust file: its pipe belongs to the
  desktop user, and the broker account gets client access only. The broker
  sends a value only to a helper pipe that the desktop user owns. The sink
  definitions come from the administrators' copy (see `akdbx isolate`
  above), so a program of your user that takes the helper's pipe name gets
  only values that the configuration sends to your user's files anyway.
- The unlock page: the desktop user's browser must trust the broker's
  certificate, and the key of the CA that signed it must stay out of that
  user's reach. Make the CA and the certificate as the broker account
  (`mkcert -install` there keeps `rootCA-key.pem` in that account's profile),
  copy only the public `rootCA.pem` to the desktop user, and add it there with
  `certutil -user -addstore Root rootCA.pem`. A loopback origin still protects
  less than a relay origin: while the broker is stopped, a program of your
  user can listen on its port, and it can show a trusted certificate if your
  user can read the key of any CA that your browser trusts, for example from an
  earlier `mkcert -install` as your user (remove it with `mkcert -uninstall`
  and delete its `mkcert -CAROOT` folder). The relay origin of the broker
  account (`serve --relay`, as `akdbx isolate` uses on Linux) has no loopback
  port to take.
- An administrator can take ownership of any file, pipe or process, so a program
  that runs elevated gets past this. The first account of a Windows computer is
  an administrator. If your desktop user is one, set User Account Control to
  "Always notify" (the top position), so that no program can use the
  auto-elevation of Windows tools to become administrator without a prompt on
  the secure desktop; a standard account for daily work is better.
- The [memory block](security.md#security-model) of 0.66.0 applies in the broker account as well.
- CI (`windows-isolated`) starts a real broker in a second local account with
  `--client-sid` of the runner's account, which unlocks and searches through the
  trust file's pipe. The same user without administrator rights (the token that
  User Account Control gives a program) runs status and search, opens the
  pipes as both browser hosts do (a ping through the extension host, the
  capture pipe with its owner check), and cannot read the broker's memory or
  vault. `akdbx isolate` on the runner (with a CDP profile in the runner's
  setup answers) also fills a password into a headless Chrome of the runner
  through the broker account, over the connection that the runner's CLI
  lends. A third account cannot
  open the pipes, the desktop user cannot add an instance of the RPC or
  capture pipe or ask for `GENERIC_WRITE` there (the SSH agent pipe gives it
  the write access that Windows OpenSSH asks for), and a pipe of the desktop user's left after the broker stops
  is refused. A second broker account saves a vault in the runner's folder
  after the `icacls` steps above, as on Linux: without `--client-sid` it
  refuses, and with an unshared snapshot folder it refuses the save; then the
  runner reads the saved vault, an editor replaces it, and the broker saves it
  again.

## Native desktop field pins

Native field protocol 1 supports passwords, combined login, generated passwords,
usernames, TOTP, SMS codes, cards, addresses and read-only secret capture in Unicode Win32
Edit controls. The 0.50.1 backend adds WinForms TextBox and WPF TextBox
and PasswordBox. Look for `native_field_windows_uia: true` in status.
WinForms retains the Edit HWND and its mask and style checks. WPF uses the
Windows-only comtypes binding to the system UIAutomationCore library. This
provides typed COM interfaces without a separate automation toolkit. The
broker checks the process, window, retained element, runtime ID, mask and
focus. A WPF app gets up to 2 seconds to answer its first UI Automation
request, because WPF builds its provider at that point; each later request
gets 500 ms. Any UI Automation failure ends in the fixed target error.
Read pins require visible, read-only unmasked text. WPF accepts
single-line values only. Password fields must remain masked; login pins name both controls and
never use Tab. CI sends SMS codes to a real Win32 Edit control only; no test
sends one to a WinForms or WPF control yet. UWP, WinUI and Qt controls are not
proven. Legacy numeric HWND pins support usernames, TOTP and SMS codes.
Browser pages keep using DOM delivery. The caller asserts the service used by
the native app; an HWND cannot attest a tab, URL or DOM field. See
[Native desktop fields](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/native-fields.md).

## Install and prepare private files

From the checkout in PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e '.[test]'

$private = Join-Path $env:LOCALAPPDATA 'akdbx'
New-Item -ItemType Directory -Path $private
$account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $private /inheritance:r /grant:r "${account}:(OI)(CI)F" 'SYSTEM:(OI)(CI)F'
```

A release wheel installs the same way; see [Releasing akdbx](releasing.md).
Choose a new directory for this setup. Do not replace permissions on an existing
shared directory. Put a **synthetic test KDBX** in this directory as
`synthetic.kdbx`. The vault, optional key file, HTTPS key and HTTPS certificate
must have restrictive access. Inherited permissions from this new private folder
are suitable. The broker checks existing permissions; it does not silently change
permissions on a production vault. Administrators and SYSTEM remain trusted, as
root is trusted on Linux.

## Guided setup

`akdbx setup` (0.27.0+) runs the steps of this page in order and asks before
each change: the system check, the vault and key-file checks, the
certificate, the access method, a logon task, the extension host and build,
the capture host and the skill junction. It works the same way as on Linux;
see [Quick start: akdbx setup](quick-start.md#quick-start-akdbx-setup).

```powershell
.\.venv\Scripts\akdbx.exe setup
.\.venv\Scripts\akdbx.exe setup --yes --json --vault "$private\synthetic.kdbx" --create-cert `
  --start-at-login --browser helium --link-skill
```

Windows differences:

- Run it as your normal user, without elevation. The system check reports an
  elevated shell.
- The vault and key file get the broker's handle, DACL, reparse-point and size
  checks; setup never reads them.
- The default certificate pair is `%LOCALAPPDATA%\akdbx\localhost.pem` and
  `localhost-key.pem`, in a folder private to you and SYSTEM. `mkcert -install`
  stays your step.
- **Start at login** writes `%LOCALAPPDATA%\akdbx\akdbx-broker.task.xml` and
  registers it with `schtasks /Create /TN akdbx-broker /XML FILE`: a logon
  trigger for your user only, an interactive token and the least privilege.
  It runs `pythonw.exe -m akdbx.cli serve ... --no-print-unlock-link` from the
  same environment, so no console window opens and no task output keeps the
  link; `akdbx status` gives the unlock link. With the relay the task runs
  `serve --relay`, which ignores an inherited `AKDBX_UNLOCK_ORIGIN`; setup
  warns when that variable names another origin. Setup starts the
  task with `schtasks /Run` only when no broker answers on your pipe, and never
  replaces a task named `akdbx-broker` that it did not create. Remove it with
  `schtasks /Delete /TN akdbx-broker`.
- **Agent skill** creates directory junctions, which need no elevation, in
  `%USERPROFILE%\.claude\skills` and `%USERPROFILE%\.codex\skills`.

## Configure the private HTTPS page

The private HTTPS page works the same way on Linux and Windows; the shared
rules are in [Private HTTPS pages](private-pages.md). The broker serves HTTPS
directly on `127.0.0.1`. Use a certificate trusted by the local browser for
`localhost` (or `127.0.0.1`), plus its unencrypted PEM private key. A local development CA such
as [mkcert](https://github.com/FiloSottile/mkcert) can issue this certificate:

```powershell
mkcert -install
mkcert -cert-file "$private\localhost.pem" -key-file "$private\localhost-key.pem" localhost 127.0.0.1
```

Installing a local CA changes browser trust and is a user setup step. Protect its
CA private key. An existing certificate from your own trusted CA also works; mkcert
is not a runtime dependency. Do not bypass certificate errors or use HTTP. The
server requires a certificate/key, a loopback HTTPS origin, and a port from 1024 to
65535. The certificate must match the configured hostname. No listener binds to
the LAN or tailnet. TLS handshakes and private requests share bounded
worker/deadline limits.

## Configure the browser for password and card fills

The DOM routes use the Chrome DevTools Protocol of one browser profile that the
operator selects at broker startup. No RPC or CLI request can select it.

1. Start Chrome, Edge or another Chromium browser with its own user-data
   directory and a local debugging endpoint:

   ```powershell
   $profile = Join-Path $env:LOCALAPPDATA 'akdbx-browser'
   & 'C:\Program Files\Google\Chrome\Application\chrome.exe' `
     "--user-data-dir=$profile" --remote-debugging-port=0
   ```

   Chromium 136 and newer ignore `--remote-debugging-port` for the default
   user-data directory, so the directory must be a non-default one. The browser
   writes `DevToolsActivePort` in that directory. Port `0` lets it choose a free
   loopback port. Do not use `--remote-debugging-address` or
   `--remote-allow-origins`.
2. Start the broker with that directory:

   ```powershell
   $env:AKDBX_UNLOCK_ORIGIN = 'https://localhost:9443'
   .\.venv\Scripts\akdbx.exe serve "$private\synthetic.kdbx" `
     --tls-cert "$private\localhost.pem" --tls-key "$private\localhost-key.pem" `
     --password-browser-profile $profile --card-browser-profile $profile
   ```

   `AKDBX_PASSWORD_BROWSER_PROFILE` and `AKDBX_CARD_BROWSER_PROFILE` set the same
   options. `status` then reports `password_browser_configured: true` and
   `card_browser_configured: true`.

The broker reads the port from `DevToolsActivePort` and refuses a profile it
cannot trust: every ancestor must resist replacement by another user, and the
profile directory and port file must grant no access outside this user, SYSTEM
and administrators. It connects to `127.0.0.1` only. Before it sends any byte,
it finds the process that owns the server side of that exact TCP connection in
the kernel's connection table, and requires the same Windows user, desktop
session and token integrity level as the broker. It holds a process handle and reads the table a second time, so a
reused PID or a different listener on a stale port receives nothing.

A local debugging endpoint gives full control of that browser profile to every
process of the same Windows user. This is the same boundary as Linux: no
platform backend protects from a malicious process running as the same user or
an administrator. Keep the profile for work that the broker may fill.

Open the broker-provided one-time HTTPS link in a Windows browser. Enter the
synthetic master password there. The CLI and agent do not receive it. Host and
Origin checks reject cross-origin requests. No Tailscale identity header is trusted
on the loopback page. The URL token is secret, allows three failed attempts in total
([Failed attempts block the link](private-pages.md#failed-attempts-block-the-link))
and is rotated on successful unlock.
Stopping the broker invalidates its links. TLS protects a stale link if another
local user later takes the port; keep the certificate key private.

### Unlock from another device

From 0.22.0 the private pages can open on any device in your tailnet. Tailscale
Serve on the Windows computer proxies its HTTPS name to the broker's loopback
listener. The listener still binds `127.0.0.1` only. From 0.23.0 Linux uses the
same steps; see [Private HTTPS pages](private-pages.md#unlock-from-another-device).

1. Install Tailscale on the Windows computer and enable HTTPS certificates for
   the tailnet. Find the computer's name, for example
   `node.tailnet.ts.net`.
2. Make the Tailscale service trust the CA that issued the broker's
   certificate. Tailscale runs as SYSTEM and does not read your user
   certificate store, where `mkcert -install` puts the CA. As the broker's
   user (not elevated), find the CA file:

   ```powershell
   Join-Path (mkcert -CAROOT) 'rootCA.pem'
   ```

   Then, in an elevated PowerShell, add that exact path to the computer's
   trusted roots. Do not run `mkcert -CAROOT` in the elevated shell: with a
   separate administrator account it names that account's CA.

   ```powershell
   certutil -addstore -f Root 'C:\Users\YOU\AppData\Local\mkcert\rootCA.pem'
   ```

   This is a change to the trust of the whole computer. Keep the CA private key
   (`rootCA-key.pem`) private.
3. Pick a free loopback port for the broker, for example `9444`, and proxy a
   tailnet HTTPS port to it with a **verified** `https://` target:

   ```powershell
   tailscale serve --bg --https=9443 https://127.0.0.1:9444
   ```

   Tailscale Serve then checks the broker's certificate for `127.0.0.1` on
   every connection. Never use an `https+insecure://` or `http://` target. The
   Serve proxy stays configured when the broker stops, and another local user
   can then take the free port. With a verified target, Serve refuses that
   listener, because it has no certificate from your CA. With an unverified
   target, Serve would show that user's fake unlock page at your trusted
   tailnet name, and could collect the master password.
4. Start the broker with the Tailscale origin and the loopback port. Use the
   same origin for every CLI command, and confirm it in the extension popup
   on first use:

   ```powershell
   $env:AKDBX_UNLOCK_ORIGIN = 'https://node.tailnet.ts.net:9443'
   .\.venv\Scripts\akdbx.exe serve "$private\synthetic.kdbx" --local-port 9444 `
     --tls-cert "$private\localhost.pem" --tls-key "$private\localhost-key.pem"
   ```

The broker then gives links on the Tailscale origin. Open them on any tailnet
device, including the Windows computer itself. The page accepts a request only
when its `Host` and `Origin` match the configured origin; Tailscale Serve keeps
both. A remote origin must be a DNS name, not an IP address, and needs
`--local-port` from 1024 to 65535. A loopback origin keeps its own port and
needs no `--local-port`. Limit access to the Serve port with tailnet access
controls. `tailscale funnel` publishes the page to the internet instead: read
[Unlock from the internet](private-pages.md#unlock-from-the-internet) first.
When you stop using remote unlock, remove the proxy with
`tailscale serve --https=9443 off`.

### Unlock from the internet

The choices and their order are the same as on Linux; see
[Unlock from the internet](private-pages.md#unlock-from-the-internet). The
akdbx relay needs no certificate, port or proxy setup:

```powershell
.\.venv\Scripts\akdbx.exe relay enable
.\.venv\Scripts\akdbx.exe serve "$private\synthetic.kdbx"
.\.venv\Scripts\akdbx.exe relay status
```

The relay folder is `%LOCALAPPDATA%\akdbx\relay`, next to the notification
state: only this user and SYSTEM can open it and its files. Do not set
`AKDBX_UNLOCK_ORIGIN`, `--tls-cert`, `--tls-key` or `--local-port` with the
relay; the CLI finds the relay origin by itself.

The relay origin is `https://<id>.akdbx.link`, with no port. A broker that
registered before 0.28.0 has the old `https://<id>.akdbx.link:8443` origin; it
moves to the new port by itself at its next start (the broker task's next
run), as [The relay moved from port 8443 to 443](private-pages.md#the-relay-moved-from-port-8443-to-443)
describes. A paired extension at version 0.3.0 or later follows the new origin
by itself; an older extension needs `akdbx extension build` again and a reload.

To get a new relay name, stop the broker task, run
`.\.venv\Scripts\akdbx.exe relay rotate`, then start the task again and unlock
the vault on the new origin. For a [broker in its own account](#broker-in-its-own-account-0790),
run these steps as the broker account, and an administrator then writes the new
origin into `unlock_origin` of the trust file. See
[Rotate the relay name](private-pages.md#rotate-the-relay-name) for what it
costs and how an interrupted rotation finishes.

### Authenticator capture native host

From 0.22.0 the Chromium native host that captures a website's authenticator
setup QR also runs on Windows. The extension and the review flow are the same
as on Linux; see the skill's
[private import reference](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/private-import.md).

The broker serves a separate capture pipe whose name is its RPC pipe name plus
`-capture` (for example `\\.\pipe\akdbx-SID-SESSION-capture`). The pipe
accepts one message type, which stages one captured setup for private review.
It never returns a key, cannot unlock the vault, and is not part of the agent
RPC. Like the RPC pipe, it accepts only clients of this Windows user and
desktop session, and the host connects only to a pipe server of the same user
and session. A [broker in its own account](#broker-in-its-own-account-0790)
admits its desktop user by the pipe's access list instead, and the host checks
that the broker account owns the pipe.

Build the extension, load it unpacked, then register the host for one browser
with its extension ID and the broker's unlock origin:

```powershell
.\.venv\Scripts\akdbx-browser-import.exe build-extension "$private\capture-extension"
.\.venv\Scripts\akdbx-browser-import.exe install-host --browser chrome `
  --extension-id EXTENSION_ID --origin $env:AKDBX_UNLOCK_ORIGIN
```

For Chromium use `--browser chrome|edge|helium`. From 0.49.0, `--browser
brave` uses Chrome's registration and `--browser chromium` uses Helium's, as for
the fill extension host; uninstalling either browser of a pair removes the shared
registration. For Firefox 153+ use
importer 1.1.0+, pass `--browser firefox` to both commands, load the
temporary add-on and omit `--extension-id`. Firefox uses a separate
`browser-import-firefox.json` and the Mozilla native messaging registry key.
Without `--socket` the host uses
the capture pipe of this user's default broker; give `--socket` with the
`-capture` pipe when the broker runs with its own `--socket`. With the trust
file of a [broker in its own account](#broker-in-its-own-account-0790), the
host uses that file's origin and capture pipe: omit `--origin` and `--socket`,
or give the same values. The installer
writes `%LOCALAPPDATA%\akdbx\browser-import.json` (private to this user, SYSTEM
and administrators), a manifest under `%LOCALAPPDATA%\akdbx\browser-import`, and
one `HKEY_CURRENT_USER` registry value. The manifest starts the installed
`akdbx-browser-import.exe` of this environment directly. Without `--socket`
the host finds the default pipe of the current desktop session each time it
starts. It never replaces another registration. A second Chromium browser must use the
same extension ID, origin and pipe. `install-host` reads no vault and starts no
browser. `uninstall-host --browser NAME` removes that browser's registry value
and manifest. When it removes the last browser of that format, it also removes its
configuration; to change the origin, extension ID or pipe, uninstall every
browser and install again.

## Browser extension route

From 0.21.0 the broker can also fill through the akdbx browser extension in
your everyday Helium, Chrome, Edge, Chromium, Brave or Firefox 153+, without a remote-debugging port. A
debugging port gives every process of the same user full control of that
profile; the extension route removes that need. Agents use it with
`--route extension`, and you can click the extension yourself to fill a
focused field. See the skill's [extension route](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/extension.md)
for the commands, capabilities and security model.

From 0.49.0, `--browser chromium` shares Helium’s registry registration and
`--browser brave` uses Chrome’s registration. A Chromium-specific key can take
precedence over Chrome’s fallback key. A shared host reports its launcher’s
browser name. Removing that registration affects all browsers that use it.
Use `--manifest-dir DIR` with install and uninstall to choose where the JSON file
lives. Windows uses one HKCU value per host name and browser key, across all
profiles. For Firefox use the [Firefox build and loading steps](firefox.md).

### Install in Helium

1. Start the broker as described above. The extension route needs no
   `--password-browser-profile` or `--card-browser-profile`. To make it the
   default for pins that name no route, add `--default-fill-route extension`.
2. Register the native-messaging host for this user, in a second PowerShell
   window with the same unlock origin:

   ```powershell
   .\.venv\Scripts\akdbx.exe extension install --browser helium
   ```

   This writes a launcher and a host manifest in
   `%LOCALAPPDATA%\akdbx\extension-host\` and sets
   `HKEY_CURRENT_USER\Software\Chromium\NativeMessagingHosts\org.akdbx.extension`.
   Helium is a Chromium-branded build: it reads Chromium's key, then Google
   Chrome's key, and not `Software\imput\Helium` (Chromium's
   `launch_context_win.cc`; confirmed with Helium 144.0.7559.109). Use
   `--browser chrome` (`Software\Google\Chrome\...`) or `--browser edge`
   (`Software\Microsoft\Edge\...`) for those browsers. Add the global
   `--socket \\.\pipe\akdbx-NAME` before `extension` only for a custom pipe.
3. Write the unpacked extension to the folder you load extensions from:

   ```powershell
   .\.venv\Scripts\akdbx.exe extension build --output "$env:LOCALAPPDATA\HeliumExtensions\akdbx"
   ```

   Run the same command again after an upgrade; it updates only a folder that
   already holds this extension. It prints the `extension_version` it wrote and
   `confirm_origin`, the broker origin this CLI expects (`AKDBX_UNLOCK_ORIGIN`,
   or `--unlock-origin` before `extension`; on Windows the default is
   `https://localhost:9443`). From fill extension 0.19.0 the build is generic,
   the same for every user, with no origin in it; you can also unzip the
   release's `akdbx-extension-chrome-VERSION.zip` there instead. The popup
   opens pairing and unlock links only on a trusted origin, so a replaced
   native host cannot send you to a look-alike master-password page. From
   extension 0.3.0 you do not rebuild after an origin change: see
   [Extension trust](#extension-trust).
4. In Helium open `chrome://extensions`, turn on **Developer mode**, choose
   **Load unpacked** and select that folder. The extension ID must be
   `jjoamaejjkldcjcpgncoomoaagdfimhg`; its manifest key keeps it fixed.
5. Click the akdbx toolbar button. On first use the popup shows the broker
   address that the native host names: check that it equals `confirm_origin`
   above (or `extension_trust.origin` in `akdbx status`) and click **Trust
   this address**. The popup then shows a code. Choose **Open the
   pairing page**, check that the page shows the same code, then use your
   vault passkey or master password. If the broker is locked, this also unlocks it.
   Pairing lasts until the browser or the broker restarts. The popup footer
   shows the extension version, for example **akdbx extension 0.3.0**.

### Extension trust

From extension version 0.3.0 the extension follows the broker's origin by
itself, with no rebuild, reload or approval. The rules are the same on Linux;
see [Browser extension trust](private-pages.md#browser-extension-trust).

- **First use (fill extension 0.19.0).** The generic build trusts no origin
  until you confirm the one the popup shows; nothing opens before that click.
  Then the extension reads the broker's signed statement over HTTPS from that
  origin (`/.well-known/akdbx-identity`) and stores the broker's identity
  key, origin and sequence number in its local storage only when that page
  confirms the key that the native host sent. If the page cannot be read, it
  stores nothing new and tries again at the next connection or popup. The
  popup shows the pairing page's origin next to the code. A native host that
  another program of your user replaced before this first confirmation could
  propose its own origin: the check of the shown origin is the guard. After
  the update from an older build the popup asks once too.
- **Signed changes.** After a relay port move, `relay rotate`, `relay enable`
  or `disable`, or another `--unlock-origin`, the broker signs the new origin
  with the same key at its next start. The extension accepts it only with the
  stored key and a higher sequence number. A wrong key, an older or a changed
  statement, or an invalid origin keeps the stored origin, and the popup says
  why.
- **Reset.** A broker with another key (a new computer, or a deleted
  `%LOCALAPPDATA%\akdbx\broker-identity` folder) is never accepted by itself,
  and the popup opens no link meanwhile. The popup shows **Reset broker
  trust…**; click it, then **Reset and pair again**. The reset keeps the
  trusted origin: the new key is accepted only from that origin's HTTPS
  identity page. If you did not set up this broker again yourself, do not
  reset and do not enter your master password.
- **Forget.** A broker that names another origin with no signature by the
  stored key gets no reset. If you moved the broker yourself, click **Forget
  this broker…**, then **Forget and confirm again**, and confirm the new
  origin. A rebuild no longer changes the trusted origin.

The broker keeps its identity key in
`%LOCALAPPDATA%\akdbx\broker-identity\`, that only this user and SYSTEM can
open: `identity-default.json` for the default pipe (its name changes with the
logon session, the identity does not) and `identity-<hash>.json` for each other
`--socket` pipe. `akdbx status` shows its
`extension_trust` (`key_id`, `origin`, `seq`), never the key.

### Update the extension

The extension has its own version, separate from the akdbx version. After you
update akdbx:

1. Restart the broker on the new version, as described above.
2. Run the same `extension build --output` command into the same folder.
3. In `chrome://extensions`, click the reload button on the akdbx card. Pair
   again if the popup asks.

An origin change alone needs none of these steps for an extension at 0.3.0 or
later: restart the broker, and the extension follows its signed origin.

`akdbx status` then shows `version_status: "current"` for the browser in
`extension_browsers`, and `version` equal to `extension_version_expected`.
`"outdated"` means the browser still runs the old copy: check that you built
into the folder Helium loads, then reload again.

To fill, click into a login, card or address field, then click the akdbx
button, use **Fill with akdbx…** in the context menu, or press Alt+Shift+K, and
choose an entry. `.\.venv\Scripts\akdbx.exe extension uninstall --browser helium`
removes the host registration, manifest and launcher; remove the extension in
`chrome://extensions`.

Google Chrome 137 and later still load an unpacked extension through
**Load unpacked**, but ignore the `--load-extension` switch. The automated
checks therefore run in Helium and Edge.

## Search and fill

In a second PowerShell window, with the same unlock origin:

```powershell
$env:AKDBX_UNLOCK_ORIGIN = 'https://localhost:9443'
.\.venv\Scripts\akdbx.exe status
.\.venv\Scripts\akdbx.exe search example.test
```

Password, login and username fills to a web page use a DOM pin. Verify the site
and field with the authorized browser tool, focus the field, then:

```powershell
.\.venv\Scripts\akdbx.exe list-password-frames --top-url EXACT_HTTPS_URL
.\.venv\Scripts\akdbx.exe pin-password-target --page-id PAGE_ID --frame-id MAIN_FRAME_ID `
  --top-url EXACT_HTTPS_URL --selector PASSWORD_SELECTOR --mode password
.\.venv\Scripts\akdbx.exe fill SEARCH_HANDLE --mode password --target TARGET_PIN
```

`list-password-frames` returns `page_id` and `main_frame_id`, so no raw CDP call
is needed. If the URL contains a private token, pass `--top-url-file FILE` in
place of `--top-url`; the file must be a private file of the current user. Login pins add `--mode login --username-selector USERNAME_SELECTOR`
with the username focused. The skill's
[password field delivery](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/target-fill.md) and
[password writes](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/password-writes.md) references
apply without change. The CLI checks `status` first and refuses a
password-bearing request before dispatch when the broker has no password
browser profile.

To use a window pin for a username or TOTP fill:

```powershell
.\.venv\Scripts\akdbx.exe pin-target --pid VERIFIED_PID --window VERIFIED_TOP_LEVEL_HWND
.\.venv\Scripts\akdbx.exe fill SEARCH_HANDLE --mode username --target TARGET_PIN
```

Focus the intended field before pinning. `--window` takes the independently
verified top-level HWND, in decimal or `0x` notation. Focus must belong to that
window and process. TOTP fills use the same fresh-pin contract as Linux. Never
inspect a filled real credential to confirm delivery; check the application's
nonsecret outcome.

The default endpoint is `\\.\pipe\akdbx-USER_SID-SESSION_ID`. `--socket` accepts a
custom local `\\.\pipe\akdbx-NAME` endpoint for isolated tests. Remote named pipes
are refused. The pipe DACL restricts access to the user and SYSTEM, remote clients
are disabled, and each peer's user/session is checked from its native PID before
RPC data is sent or dispatched (a
[broker in its own account](#broker-in-its-own-account-0790) uses its pipe's
access list and the pipe owner instead). Clients use identification-level security to avoid
granting a malicious pipe server impersonation rights. A first-instance check and
a continuously retained pipe instance prevent endpoint replacement during a run.
`--broker-uid` applies only to Linux and is rejected by the Windows client.

## Delivery contract

`status` advertises `password_fill_protocol: 1`, `password_fill_delivery:
"chromium-password-dom-v1"`, `password_browser_configured`, `cards_supported`,
`card_delivery: "cdp-card-element-v1"`, `card_browser_configured`,
`target_fill_delivery: "win32-char-v1"` and `target_fill_modes: ["username", "totp", "sms-code"]`.
Linux and Windows list the same window operations: `fill --mode username`,
`fill-totp` and `fill-sms-code`. A [broker in its own account](#broker-in-its-own-account-0790)
refuses window pins, so its `target_fill_modes` is `[]`.

DOM pins retain the actual elements, the native value setter and the document in
an isolated world. The broker never resolves a replacement by selector at fill
time, never sends a key, Tab or clipboard content, and never reads a value back.
Navigation, a focus change, a hidden page, a moved or removed field and an
expired token refuse delivery.

Window pins bind the native process creation time, user/session, top-level HWND,
focused HWND, GUI thread and window classes. The backend checks foreground/focus,
held keys/buttons and identity before and through dispatch. Unicode `WM_CHAR`
messages go only to the pinned HWND via bounded `SendMessageTimeoutW`. It never
uses global `SendInput`, clipboard contents, keystroke grabs, or text readback.
It refuses Tab sequences before sending a prefix. A failure after dispatch starts
is uncertain: do not retry automatically.

A receipt proves guarded dispatch, not application acceptance. Apps may ignore
synthetic messages, and a page may reject a value. A target application can
change its own internal destination; Windows metadata is not protection from a
malicious process running as the same user. Held process handles prevent PID
reuse during a capture/delivery, but no platform backend provides protection
from administrators or same-user compromise.

## Persistence contract

Saves hold trusted directory handles, reject reparse paths and unsafe DACLs, lock
the vault, recheck encrypted snapshots and optional key-file contents, reopen and
verify the candidate, retain an encrypted backup, and replace using
`MoveFileEx(REPLACE_EXISTING | WRITE_THROUGH)`. Only encrypted KDBX files and
nonsecret recovery receipts are staged. A `prepared` receipt around replacement
blocks use after an uncertain save, including after restart. Preserve the target,
backup and receipt for recovery; do not simply delete a blocking receipt.
Unlock's final recovery scan and readiness checks use the same nonblocking lock
as saves and merges. The private folder must allow the broker's lock file. A
busy save makes writes temporarily unavailable or delays unlocking until a
retry, and does not mark recovery as failed. Malformed or oversized receipts
leave the broker in recovery-required state after a valid unlock; they are not
reported as an incorrect master password.
Keep other editors and sync writers away during
the entire save; advisory locks do not control them. The final snapshot check and
replacement are separate operations. An external edit between them can be lost,
and the retained backup may not contain that edit. This is not a claim of
power-loss safety on every storage device.

Unlock and card-save subscriptions are saved in
`%LOCALAPPDATA%\akdbx\PIPE_NAME.unlock-notifications.json`, or the file named by
`--notification-state`. The broker creates a missing folder for this user and
SYSTEM only, when it saves the first subscription. It refuses an existing
folder or file that another user can access, and it never repairs their
permissions.

## Merge and admission

`merge`, `admit` and `merge-status` follow the Linux contract in the skill's
[merge](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/merge.md) and
[snapshot admission](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/snapshot-admission.md)
references: the same request checks, receipts, verification order and failure
states. Snapshot admission keeps its review status: read that reference before
any use.

- **Engine.** From version 0.46.0 the broker merges in process. Status reports
  `merge_engine: "akdbx-native-v1"` and `merge_available`.
- **Secrets.** The broker opens the encrypted inputs with the master password
  and key-file bytes it holds in memory.
- **Files.** Each operation keeps its encrypted inputs, candidate and receipt
  in a private folder `.NAME.kdbx.akdbx-merge-ID` beside the vault, or in the
  bound snapshot folder for admission. Checked handles and DACLs replace the
  Linux descriptor checks. `MoveFileEx(WRITE_THROUGH)` replaces rename plus
  fsync.
- **Recovery.** An interrupted merge or admission blocks use after restart.
  A merge folder that this backend cannot read and verify, including one whose
  permissions another user could change, also blocks use. The admission
  locator beside the vault binds the snapshot folder; a missing or changed
  folder blocks use.

## Validation before production use

Run the native automated checks on the prepared Windows machine. Use a fresh,
short test path directly under `LOCALAPPDATA`. The broker checks permissions on
every parent directory, and some Windows installations allow other accounts to
modify the default `TEMP` directory. Pytest owns the directory passed to
`--basetemp` and clears it before starting.

```powershell
$testRoot = Join-Path $env:LOCALAPPDATA ('akdbx-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
.\.venv\Scripts\python.exe -m pytest -q -rs tests/test_protocol.py tests/test_windows_target.py `
  tests/test_windows_unlock.py tests/test_windows_native.py tests/test_windows_browser.py `
  tests/test_windows_chromium.py tests/test_windows_merge.py --basetemp "$testRoot"
```

`test_windows_chromium.py` starts Chrome or Edge headless with a new private
profile. It does not take the foreground and does not read an existing profile.
`test_windows_merge.py` exercises the built-in engine with synthetic vaults.

Recorded result (2026-11-19, Windows 11 Home build 26200, Python 3.11.9, akdbx
0.17.0, Chrome 157.0.8103.80, KeePassXC CLI 2.7.10): 223 of 224 cases passed
and one was skipped. The skipped case runs a separate broker process and needs
the external engine used by that historical release.

| Area | Covered by the automated checks | Result |
| --- | --- | --- |
| DOM fills | Password, username and login fills to the pinned fields of a real page; untrusted `input` events only; focus unchanged; no key or Tab | Pass |
| DOM refusals | Wrong URL, scheme, fragment, page ID or frame ID; ambiguous, missing or non-password selector; missing or contradicting autocomplete hint; unfocused field; reused or expired token; focus, navigation, removal or type change after the pin; credential of another site | Refused; every field stayed empty |
| Child frames | Same-site iframe listed, pinned by its exact origin and filled; a login frame in a page of another site | Filled; cross-site chain refused |
| Window pins | Password and login fills to a window pin | Refused before the password is read |
| Account creation | `generate-entry`, two `fill-generated` fills, `commit-password --site-accepted`, then a login fill with the saved entry, in-process and through the installed CLI, named pipe and HTTPS unlock | Saved and reopened; digests match; no secret in CLI output or broker log |
| Rejected reset | Cancelled write, wrong target site, reused fill reference, commit without both fills or without site acceptance | Nothing filled; vault bytes unchanged |
| Cards | Private-page save with protected fields, then number, name, expiry and security code fills; non-card and password fields; login fill of a card | Filled only the pinned field; others refused |
| Browser endpoint | Malformed, oversized or missing port file; profile, file or parent that another user can change; hard link, junction, alternate stream, UNC path | Refused |
| Browser peer | Peer found before `accept`, in any table position; missing, duplicate, listener-only, client-only, closing or non-loopback rows; another user or session; reused PID; unavailable, oversized or slow table | Verified, or refused with no byte sent |
| Merge | Preview, save, repeat, receipt reuse, deletions, history, attachments, same-second conflict, `--refresh-target`, `--preserve-conflicts`, key file, races, faults at every stage, lock contention, interruption and restart | Pass; faults never claimed success |
| Admission | Exact-byte preview and save, external snapshots, locator binding, refusals with fixed diagnostics, unsafe or changed snapshot folder, interruption and restart | Pass |
| Notifications | Until-unlock subscription across a restart; public folder or file, malformed and oversized state | Restored and delivered; unsafe state refused, not repaired |
| Saves and pipe | Named pipe, DACL checks, encrypted saves, recovery receipts (unchanged from 0.15.0) | Pass |
| Extension route (0.21.0) | `test_extension_browser.py` in a disposable Helium 144 and Edge profile: host found through the browser's own registry key, agent list/pin/fill of password and login, Stripe processor frame, user-click popup fill; refusals for wrong origin, cross-site frame, hidden field, processor markup on another host, locked broker. `test_extension_route.py`: pairing, policy, framing and size limits | Pass |

Hosted Windows CI runs Chrome CDP and Edge CDP with separate disposable profiles.
It exercises browser TOTP on Chrome CDP and the Edge extension, CDP read capture,
TOTP enrollment, autocomplete-off and identity notifications on Chrome, and
processor frames and SMS code fills on Edge. The sink suite runs the native pipe
and checks private file delivery and refusal cases.
The `Win32, WinForms and WPF native fields` step also sends an SMS code
through a window pin to a real Win32 Edit control. It does not prove that
other native applications accept directed window messages. The
[support matrix](support-matrix.md) lists the CI job for each Windows cell.

### Desktop acceptance check for window pins

The window-pin route did not change in 0.17.0. Its check takes the foreground
for about three minutes and fills a native Win32 window, then Chrome and Edge in
temporary profiles. Run it from an interactive, unlocked desktop; it asks for
OK first. Fixtures report only SHA-256 digests, and the JSON report contains no
credential values. It removes its private test directories when it finishes.

```powershell
.\.venv\Scripts\python.exe tests\windows_desktop_check.py --report evidence\windows-desktop.json
```

Last recorded result (2026-11-18, Windows 11 Home build 26200, Python 3.11.9,
akdbx 0.15.0, Chrome 157.0.8103.80, Edge 157.0.4341.60): 46 of 46 checks
passed. It has not been run again on 0.17.0. One check changed with this
version: a login fill on a broker without a password browser profile is now
refused by the CLI's capability check instead of by a platform rule.

| Checklist item | Covered by the desktop check | Result (0.15.0) |
| --- | --- | --- |
| 1. Fills | Usernames into a Win32 `EDIT` (ASCII, punctuation, non-ASCII), Chrome and Edge DOM fields; TOTP into all three | Pass |
| 1. Password refusal | Password fills to the same HWND pins, including emoji and punctuation values | Refused before any character; fields stayed empty |
| 2. Focus changes | Foreground switch to another app after pinning; focus moved to another field | Refused before any character |
| 3. Pins and targets | Background, wrong-PID and child-HWND pins; reused and expired pins; reused search handle; hung window; target exit | Refused; hung target reported `uncertain` and received no characters |
| 4. Saves | Private HTTPS password import with an independent reopen; generated password staged, its fills to HWND pins refused, commit refused and cancelled | Import saved with history and unrelated entries preserved; vault unchanged by the generated flow |
| 6. Secrecy | CLI output, broker log, receipts and lock file scanned for every synthetic secret | No secret found |

A TOTP fill near the end of a code period is refused with `retry_after` and
sends nothing. The check honours that response once, with a new search handle and
pin.

### Checks that need a person or a second account

These remain pending. Use only synthetic credentials:

1. Hold a key or mouse button during a window-pin dispatch. Check refusal or an
   uncertain result, with no automatic retry.
2. Pin an elevated window or a UAC prompt. Check refusal before any character.
3. Test with a second standard Windows user (checklist item 5): the pipe, the
   private files, the browser profile and the browser's debugging endpoint must
   be inaccessible or refused. Native CI covers unsafe DACLs, junction and
   alternate-stream refusal, external edits, concurrent writers and
   interrupted-save recovery for one user, and simulates a peer of another
   user; it does not replace this second-user test.
4. Fill each additional application or website you plan to use, and check its
   nonsecret outcome. Applications can ignore synthetic window messages, and a
   page can reject a value.
5. Run one DOM fill in the visible browser window that you will use. The
   automated checks use a headless browser, where the page always has focus. A
   visible browser must be the active window when a field is pinned and filled.

Record the Windows version, Python version and application versions with results.

API references: [named pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights),
[GetGUIThreadInfo](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getguithreadinfo),
[SendMessageTimeoutW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendmessagetimeoutw),
[GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable),
and [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw).
