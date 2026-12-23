# AKDBX for Android

Android 14 or later can use AKDBX as a credential provider and an autofill service.
An Android 15 emulator works with a device vault only: a paired broker checks
that the phone's secure hardware made its key, and an emulator has no such
hardware. Set a screen lock first. Use a passkey on a
test account before relying on it for access. Keep another way to sign in.

AKDBX follows the phone's light or dark theme by default. Tap the half-filled
circle on the **Your credentials** screen to choose **Light**, **Dark**, or
**Use device theme**. Android controls the appearance of its system picker.

Install the APK named `akdbx-android-VERSION.apk` from the
[GitHub release](https://github.com/7bgsbm749g-boop/akdbx/releases).
Check its file hash against the release's `SHA256SUMS`. The official signing
certificate has this SHA-256 fingerprint, shown by
`apksigner verify --print-certs FILE.apk`.

```text
3b523259efe1de5602c5849b16e9418bcad6809b63265c7bab8ca71764f70c64
```

Choose where the vault lives in the AKDBX app.

| Mode | What the phone keeps | New passkeys | Works offline |
| --- | --- | --- | --- |
| Paired broker | Broker address, TLS public key pin, device code and an Android Keystore signing key that needs your biometric or screen lock | Broker vault when approved | No |
| Device vault | A password-protected KDBX and, optionally, an encrypted snapshot of another file | Device KDBX | Yes in Chrome. Native apps and WebViews need a network connection for verification. |

## Use the broker

1. Start an AKDBX broker with HTTPS, such as `akdbx serve --relay`. Use the app
   and the broker of the same release: from 0.89.0 the broker checks the
   attestation of the phone's key, which older apps do not send.
   Use **Connect to a broker** in the app. Enter the broker's public HTTPS
   origin, including any nonstandard port. Keep the private link on the broker side.
   Android must trust the certificate. TLS must terminate at the broker using
   the same public key the phone sees. The AKDBX relay supports this. The
   Tailscale Serve socket and TLS proxies with a different public key do not.
2. On the broker computer run `akdbx android pair DEVICE_CODE` with the
   8-character code from the phone, such as `ABCD-EFGH`. The app sends its
   public key to the broker when it shows the code, and the broker finds the
   phone by that code for 30 minutes (and refuses a code that two phones
   show). After a broker restart, select **Show device code** again. An app or
   broker older than 0.97.0 uses the full 32 hexadecimal digits, which the
   command still takes. By default, approval lets the phone use
   and create passkeys and receive passwords and current authenticator codes.
   To restrict access, add `--no-register` to block new passkeys or
   `--no-passwords` to block passwords and codes. Creating passkeys requires
   a writable broker vault. To change an existing approval, pair again.
   To limit the phone, add `--site example.com` (the site and its subdomains;
   a host name or an HTTPS origin, with no path) or `--group Internet/Shopping`
   (entries in that group and its subgroups; the full path of exactly one
   group), once for each site or group. The phone then gets nothing on other
   sites and does not see other entries. A phone limited to groups saves the
   passkeys that it creates in the first group named. The broker holds each
   group by its identity, so a later rename or move keeps the limit. If a path
   names no group, or more than one (an ancestor with no name, or a name with a
   `/`), the command or the private page refuses it: rename the groups in your
   vault app and pair again. The private page shows the limits. The limits need
   a broker from 0.90.0; the command refuses an older broker.
3. Open the returned private link yourself within ten minutes. Check the broker,
   code and permissions. Tick the box and select **Pair with a passkey** or
   enter the master password and any required key. This also unlocks a locked broker. Select **Check approval**
   in the app and unlock with your biometric or screen lock: the app sends the
   attestation of its key, and the broker answers nothing before it. Use
   **Show device code** to pair again after a lock or restart. After an update
   from an older version, the app asks you to pair again.
4. On the broker, run `akdbx android unpair DEVICE_CODE` to revoke a phone.
   **Forget this broker** removes the device key on the phone. After a change of
   broker address or TLS public key, forget the old connection and pair again.

Use `akdbx android pairing-status DEVICE_CODE` to check the current grant.
`paired` reports an active approval. `register` and `passwords` report its
rights. `pending` means a new approval is still open. Both `paired` and
`pending` can be true when you change permissions. The phone updates its
copy of the rights when you select **Check approval**.

An agent can [resume on approval](notifications.md#pairing-notifications-0330)
with `akdbx subscribe-pairing --code DEVICE --webhook-url-file FILE`.
Use the 32 hexadecimal digits in the `device` field returned by `android pair`.
A short code in this command selects a browser.
If your CLI lacks `pairing-status`, update the CLI and broker together.
On older CLIs, add `--register --passwords` for full access.

**Approve only a device and app you trust with every matching account.** The
app verifies callers and asks for a biometric or the device credential. The
broker trusts that decision. A malicious paired client could request signatures
for any site and, with the default permissions, obtain passwords and codes
or register new passkeys, on the sites and in the groups that its pairing
allows. Android may keep a password in a filled field after
you revoke the device.

The app makes its device key in the phone's secure hardware (the TEE), and each
use of the key needs your biometric or screen lock, for 60 seconds. The broker
checks the key's attestation once per pairing: a certificate chain from
Google's attestation roots shows that the secure hardware holds the key, that
the key needs your unlock, that it was made for this broker, and that it
belongs to the official AKDBX app (its package and signing certificate). A
program on the phone, or the app's own process, therefore cannot sign a request
without you. The attestation does not prove that the phone's system is intact:
a rooted phone with a leaked attestation key can describe a key falsely, and
the broker does not check Google's revocation list. The debug APK has another
package and certificate, so the broker refuses its key.

Each password, authenticator code or passkey sign-in that the phone receives
adds a line to the broker's fill log, with the route `android-phone`. An agent
that reviews its fills sees these lines among the fills that named no session.

The private page and the phone bind the device code to both the broker's TLS
public key and the phone's public signing key. The short code is the first 40
bits of the full device hash. Another phone can make a key with the same short
code only by trying about 2^40 keys in its secure hardware, and the broker
answers nothing to a key without that attestation. The broker checks each signed
operation with a one-use challenge. It checks the selected account again before
use. The app receives an assertion, registration response, or selected field
value. The vault file, private passkey and authenticator seed stay at the broker.
The existing relay carries the HTTPS connection. No new relay account or file
service is needed. This provider does not use the desktop browser extension.

## Use a device vault

Choose **Create a device vault** for a new KDBX, or **Open a KeePass file** for
a trusted password-only KDBX up to 16 MiB. Enter the master password on the
phone. Imports with a key file, hardware key or excessive key derivation costs
are unsupported. Only import files you trust. The app may need substantial
memory to decrypt and expand a database with attachments.

The imported file stays read-only. New passkeys go into a separate encrypted
device vault with the same password. Choose **Refresh encrypted copy** and
select the updated source to replace the snapshot. Its root group and password
must still match. Refresh is manual and one-way. Pick the latest version since
a stale source could restore an old password. There is no background sync or
automatic merge. If a refresh brings a device passkey back from a desktop
merge, AKDBX shows it once. It hides conflicting keys for the same credential
ID until you reconcile them in KeePass and refresh the copy.

Use **Export device KDBX** to save a backup of device-created passkeys to a
new file. Use the desktop merge tools if you want them in another database.
Keep the original imported vault too. Android backup is disabled. Uninstalling
or clearing app storage removes the device vault and snapshot.

## Enable and use

1. Choose **Enable passkeys** and make AKDBX your preferred service under
   Android's passwords, passkeys and accounts settings. Enable **form
   autofill** too. For Chrome form fields, open Chrome settings, select
   **Autofill and passwords → Autofill settings → Autofill using another
   service**, and restart Chrome when prompted.
2. Create or use a passkey from the site or app. Choose AKDBX in Android's
   chooser. If needed, use **Save another way** or **Sign-in options**.
   Check the displayed site and account. Unlock the device vault with its
   password or approve access to the paired broker. For sign-in, select the
   account. The provider offers a generic choice before unlock so the chooser
   cannot reveal account names. Some sites may have no matching account.
3. For a login or one-time code, focus the field and choose **AKDBX login** or
   **AKDBX code**. On a Chrome form Android supplies the hostname and
   protocol but omits the port. AKDBX asks for permission each time before
   offering a login or code saved for the default HTTPS port (443). Approving
   allows delivery to **any HTTPS port** on the displayed host for that fill.
   If you clear a field and select AKDBX again, approve the new fill and
   select the account again. AKDBX generates a fresh code on each request.
   Cancel if different services on this host are not equally trusted. This
   limitation applies to form autofill. Credential Manager supplies the
   browser origin for passkeys and password requests.

   AKDBX fills saved entries only. It does not save a typed
   password or fill payment cards.

The browser allowlist covers Google-signed stable Chrome. Passkeys use the
site's relying party ID. New keys use ES256 and KeePassXC passkey fields.
For native apps AKDBX checks the exact package and signer in the website's
HTTPS `/.well-known/assetlinks.json` for `delegate_permission/common.get_login_creds`.
For a native password request, enter the associated domain when prompted.
If the association cannot be verified, AKDBX refuses. Other browsers and
ambiguous forms are unsupported.

### Passkeys in an Android WebView

An app can use AKDBX to create and use passkeys for a website it owns.
The host must enable [WebView authentication for the app](https://developer.android.com/identity/sign-in/credential-manager-webview)
with `WEB_AUTHENTICATION_SUPPORT_FOR_APP`. Use an explicit passkey action.
WebView does not support conditional mediation.

Credential Manager identifies the host app. AKDBX uses the same checks as for
a native app. For both operations the exact relying party (RP) domain must
[authorize the package and current signing certificate](https://developer.android.com/identity/credential-manager/prerequisites)
in its own Digital Asset Links file. It must return HTTP 200 and
`Content-Type: application/json` over HTTPS without a redirect. The server must
accept `android:apk-key-hash:HASH`, where `HASH` is the unpadded base64url
encoding of the SHA-256 hash of the APK signing certificate.

The WebView URL cannot grant access to a site's passkeys. If a third-party
identity provider does not authorize the app, use a supported
[browser sign-in flow](https://developer.android.com/identity/passkeys/architecture#webview)
such as Auth Tab. This support covers passkeys through Credential Manager.
It does not enable form autofill inside a WebView.

## Build and test

Use JDK 17, Gradle 8.11.1 and Android SDK 35. From the repository root run

```sh
gradle -p android/provider --no-daemon testDebugUnitTest lintDebug assembleDebug assembleDebugAndroidTest assembleRelease
python -m pytest -q tests/test_mobile.py
```

The debug APK has a separate application ID and data directory. Use it only
on a test device with synthetic credentials. The lab runner in the Android
test APK is separate from the provider. It can capture the empty setup view,
prepare a synthetic device vault, and supply that vault's test password for
example.com requests. Never run it against a personal installation.

For the provider side of WebView app mode, install the debug APKs on an
isolated test emulator. Set `ANDROID_SERIAL` to its serial. Run the following
commands from the repository root.

```sh
apk=android/provider/build/outputs/apk
adb install "$apk/debug/AKDBX-debug.apk"
adb install -t "$apk/androidTest/debug/AKDBX-debug-androidTest.apk"
runner=org.akdbx.provider.debug.test/org.akdbx.provider.Lab
adb shell am instrument -w -e case webview-passkeys "$runner"
```

Expect `INSTRUMENTATION_CODE: -1`. This case uses the signed debug app,
AndroidX request bundles, synthetic Digital Asset Links and a temporary KDBX.
It checks registration, the signed assertion and rejection of a browser origin
claimed by the app. It leaves provider settings unchanged. Test the web page,
system chooser and server separately.

For repeat fills, use a fresh test emulator with stable Chrome. Set
`ANDROID_SERIAL` to its serial and run these commands from the repository root.
Use `setup-refill` on first launch. It refuses an existing vault, enables lab
mode and links a synthetic example.com entry with a 30-second code. A normal
import cannot enable lab mode.

```sh
apk=android/provider/build/outputs/apk
adb install "$apk/debug/AKDBX-debug.apk"
adb install -t "$apk/androidTest/debug/AKDBX-debug-androidTest.apk"
runner=org.akdbx.provider.debug.test/org.akdbx.provider.Lab
adb shell am instrument -w -e case setup-refill "$runner"
```

Check for `INSTRUMENTATION_CODE: -1`. Enable AKDBX form autofill in Android
and Chrome as described above. Open https://example.com in Chrome. Use the
DevTools Elements panel for that emulator tab to replace the body locally
with the following test form. Never submit the form.

```html
<body>
  <form onsubmit="return false">
    <input type="text" id="verifyotp" autocomplete="one-time-code" placeholder="Authenticator code">
  </form>
</body>
```

Start the check in the same shell before you focus the field.

```sh
adb shell am instrument -w -e case refill "$runner"
```

Select **AKDBX code** within 90 seconds, approve and choose the lab account.
Clear the field without leaving the page. After the next 30-second boundary,
select AKDBX again. Check that the field stays empty until you approve again
and select the account. Verify the new code against the public RFC 6238
SHA-1 test key with six digits. The runner expects two requests and reports
`INSTRUMENTATION_CODE: -1` on success.

To run the Android Keystore integration test, install both debug APKs on a fresh
test emulator. Set `AKDBX_PROVIDER_LAB_ADB` to an executable that runs adb with
that emulator's serial. Run `python -m pytest -q tests/test_mobile.py` again.
The fixture connects the app to a temporary TLS listener with its own test
certificate and KDBX. No phone-wide trust settings change.
