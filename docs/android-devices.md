# Android devices (0.36.0)

**Optional on-demand emulator (0.37.0+, Linux only).** Run `akdbx android setup --create`
on an x86-64 Linux host with KVM, a systemd user session and a Java runtime.
Setup uses Google's SDK to create a persistent Google Play virtual device.
Android operations start it when needed. It stops three minutes after its
last operation. Apps, their sign-ins and notification settings stay on disk.
To connect a device you already run, use `akdbx android setup --attach SERIAL`.
This also works on macOS (after 0.50.1), where `akdbx status` reports
`android_managed_emulators: false`: run the emulator or device yourself. See
[macOS Android devices](macos.md#android-devices-after-0501).

For a service that offers mobile sign-in confirmation, such as GitHub Mobile,
sign in to its app once and enable its notifications. When a login you started
offers mobile confirmation, run `akdbx android wake --device android`
**before requesting the push**. Match the request in the app to that login.
A sleeping emulator cannot wake itself on an incoming push. Vault TOTP and
ordinary browser fills work while the emulator is off.
[Setup, device ownership and approval procedure](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/android.md#on-demand-emulator-0370)

`akdbx android inspect | pin | fill | fill-totp | google-sign-in` reach a
device through adb. For a managed emulator the broker uses a Unix socket in
its private runtime directory. For an attached device it checks, in the
kernel's TCP table (Linux, Windows and macOS), that the broker user owns the
server side of its own loopback adb connection before it sends a byte. It binds each pin to
the device (adb serial and boot), the focused app (package, signing
certificate, activity, task) and the field. For login entries it fills only an entry whose URL
or additional URL is the verified site:

- **Chrome tabs and Custom Tabs** (Google-signed Chrome): the exact origin of
  the one visible, focused tab, matched to Chrome's own address bar. The
  broker reads and fills the page through Chrome's DevTools socket. Managed
  devices use a private adb stream. Attached devices use a temporary forward. Before a value moves, an on-device helper
  types a random check string as key events that Android delivers only to
  Chrome's windows, and the pinned element must show it: that proves the
  connection is Chrome's and the field has focus.
- **Google account sign-in** in Google Play services: `akdbx android
  google-sign-in` opens a new sign-in itself and fills a consumer (`@gmail.com`)
  account's email, password and code on the pages Google's flow shows, in one
  helper run. Its web view shows no page URL, so separate password and code
  pins there are refused.
- **Other apps** (native fields): the site the agent names with
  `--app-site`, only when that site's Digital Asset Links share its
  credentials (`get_login_creds`) with the app's package and current signing
  certificate.
- **A sign-in page in an app's web view** (0.64.0, sign-in values only:
  login, username, password, code). One rule for every app: prove first,
  otherwise approve once. When the app turned on web contents debugging, the
  broker reads the page through that web view's own DevTools socket
  (`@webview_devtools_remote_PID`, of a process with the focused app's user
  id) and proves the connection as for Chrome, with typed keys that only the
  pinned app's windows receive. An app controls its own web view, so the
  page's exact origin must be the login's site and the app must be proven
  for that site: its Digital Asset Links name the app's package and signing
  certificate, or the user approved the app for that login as below
  (`site_source: "webview"`, `android-webview-verified-dom-v1`). Otherwise
  `akdbx android approve-app --device NAME -- HANDLE` gives a private page
  where the user uses the vault passkey or master password to allow this app
  (package and signing certificate) to receive this one login. akdbx saves
  that as a KeePass2Android `androidapp://PACKAGE` additional URL plus the
  field `akdbx.android-app-signer.PACKAGE` (the certificate's SHA-256).
  Before requesting approval, search for the login or run
  `akdbx search 'androidapp://PACKAGE'`. Each `android_app_approvals` item
  gives the app origin and `signer_sha256`. If both match the app shown by
  `akdbx android inspect` for the intended login, reuse the approval. Pins
  of that app's web fields then fill that login through the helper
  (`site_source: "app-approval"`). The app can read what goes into its own
  web view, as if the user typed it there; the page says so.

App fields and Google sign-in use the same helper (`crates/akdbx/assets/android_assets`,
built reproducibly from [`android/helper`](https://github.com/7bgsbm749g-boop/akdbx-rs/tree/main/android/helper)), which finds the
exact field through Android's accessibility API and sets the value there. A
value travels only on the helper's standard input: never an argument, typed
by the agent, on the clipboard, in a response or in a log. The broker refuses
while the device lets accessibility read password text.

Setup, the agent procedure, Google Play and GitHub Mobile steps and the
limits are in [Android devices](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/android.md).
