# Browser extension route (0.21.0)

The broker can also fill through the akdbx browser extension in the user's
everyday Helium, Chrome, Edge, Chromium, Brave or Firefox (0.47.0+), reached through a native-messaging host. The
browser then needs no remote-debugging port, which would give every process
of the same user full control of that profile. Agents add `--route extension`
to `list-password-frames`, `pin-password-target`, `pin-card-target` and
`pin-identity-target`; the list, single-use pin, fresh handle and receipt model
of the CDP route is unchanged, with `extension-dom-v1` receipts. The user can
also click the extension (toolbar button, context menu or Alt+Shift+K) and
pick a saved login, authenticator, card or address, or (fill extension 0.15.0+) a
texted code from the SMS inbox, for the focused field; the popup shows
metadata only. `status` advertises `extension_protocol: 1`, `fill_routes`,
`default_fill_route` (`serve --default-fill-route`), `extension_connected`,
`extension_paired`, and `extension_version_expected`. Each `extension_browsers`
item shows the `version` that browser loaded and a `version_status`
(`current`, `outdated`, `newer`, or from 0.35.2 `stale` and `mismatch`; see
the skill's extension reference).

The extension has its own semantic version, starting at 0.1.0, separate from
the akdbx version; the popup shows it in its footer. After an akdbx update,
`version_status: "outdated"` means the unpacked copy is stale: run
`extension build` into the same folder again, then click reload on the akdbx
card in `chrome://extensions`. An extension built by akdbx 0.21.2 or earlier
reports no version; it still works and shows as outdated.

From fill extension 0.19.0 (akdbx 0.55.0) the extension is one generic
build, the same for everyone who downloads akdbx, like any browser extension:
it holds no broker address and no per-user ID. `akdbx extension build` writes
those same files, and every GitHub release attaches them: a Chrome ZIP
(`akdbx-extension-chrome-VERSION.zip`, unzip it and load it unpacked), an
unsigned Firefox ZIP and, when the release could sign it, the same Firefox
build signed by Mozilla (`akdbx-extension-firefox-VERSION.xpi`, a permanent
install), all in `SHA256SUMS` with build-provenance attestations. When
Mozilla's review outlasts the release run, the release publishes first and
says so in its notes; the signed XPI is added later with its own `.xpi.sha256`
file and attestation. On first
use the popup shows the broker address that the native host names and opens
no pairing or unlock page until you confirm it; see
[Browser extension trust](private-pages.md#browser-extension-trust).
The Chrome Web Store listing is a follow-up.

```bash
akdbx extension install --browser helium   # chrome, edge, helium, chromium, brave or firefox on all three desktops
akdbx extension refresh                    # 0.31.1+: after an update moves akdbx to another folder
akdbx extension build --output /path/to/akdbx-extension   # then Load unpacked; or unzip the release's Chrome ZIP
akdbx extension pack --browser firefox --output akdbx-firefox.zip   # the release's ZIP format (Snap/Flatpak Firefox)
```

Firefox 153+ uses `extension install --browser firefox` and a separate build
with `extension build --browser firefox --output FOLDER` (0.47.0+). For a
permanent install, use the release's Mozilla-signed XPI: the Release workflow
signs the generic Firefox build once per release on addons.mozilla.org
(unlisted channel), with the owner's AMO API key in GitHub Actions secrets.
`akdbx extension sign` (0.53.0 to 0.54.x), which had each broker sign its own
per-deployment build, is removed. See [Firefox setup](firefox.md) for
temporary add-on loading, the signed XPI and updates, and native host
locations.

The extension pairs its ECDH public key with the broker once per browser
session: the popup shows a code computed from that key, and the broker's
private page shows the same code. Check the code and tick the box. From
0.101.0, select **Pair with a passkey** to use your vault unlock passkey or
security key. You can still use the master password. Every value
is sealed with AES-256-GCM to the extension, so the native host relays only
ciphertext. This adds `cryptography` as a runtime dependency. Origin
and frame identity come from the browser, never from page content; cards go
only to a frame of the merchant's own site or of a processor origin on the
built-in list or the user's approved list, below frames of the top page's origin. On
Linux, Chromium-family hosts use the browser’s `NativeMessagingHosts` folder.
Run `akdbx extension info` to see each location. From 0.49.0,
`extension_host_browsers` in `status` lists the supported installer names. From 0.31.1 the Linux and macOS launcher names the folder
of the akdbx that installed it, so the host runs that akdbx even when the
interpreter has another one; see [host launcher](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/extension.md#host-launcher-0311).
See [the extension route](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/extension.md)
and [Windows setup](windows.md#browser-extension-route). The real-browser
checks (`tests/test_extension_browser.py`) run on Windows in CI and on Linux
with a Chromium that loads unpacked extensions (`AKDBX_TEST_EXTENSION_BROWSER`,
for example Chrome for Testing).

Install steps for Windows and Helium are in
[Windows setup](windows.md#browser-extension-route). Pairing lasts until the
browser or the broker restarts. After a browser restart the popup shows a new
code; after a broker restart the code stays the same and the user pairs again.
A restart of a broker in its own account on Linux keeps the pairing and the
open vault (0.99.0; see
[Broker in its own account](security.md#broker-in-its-own-account-linux-0730)).
The pending link and the pairing belong to the extension's key, so they survive
an idle service worker or a host reconnect.

From extension 0.3.0 (akdbx 0.29.0), an origin change needs no rebuild, no
reload and no approval. The broker keeps a persistent identity key and signs
its current origin with a sequence number at each start. The extension learns
the key from the broker's HTTPS page on the trusted origin
(`/.well-known/akdbx-identity`), never from the native host alone, then follows only
origin changes that key signed with a higher sequence number. A changed broker
key is refused until the user clicks **Reset broker trust…** in the popup; the
reset keeps the trusted origin, and the new key must again come from that
origin's HTTPS page.

**First use (fill extension 0.19.0).** The generic build trusts no origin
until you confirm one. The popup shows the exact origin that the native host
names and asks **Trust this address**; check it against `akdbx status`
(`extension_trust.origin`) or what `akdbx setup` printed. Nothing opens before
that click, and after it the key is bound through that origin's HTTPS page as
above. What changes in the threat model: earlier builds took the first origin
from a local `akdbx extension build`, so the native host never chose it. Now a
native host that a same-user attacker replaced *before* your first
confirmation can propose its own origin, and your check of the shown origin is
the guard. After the first confirmation nothing changes: a replaced host still
cannot move the origin or change the key by itself. A broker that names
another origin without a signature by the trusted key gets **Forget this
broker…** (two clicks), after which the popup asks for a confirmation again.
After an update from an earlier per-deployment build, the popup asks for this
confirmation once: the generic build cannot tell whether that build's saved
trust was still current.
See [Browser extension trust](private-pages.md#browser-extension-trust).
