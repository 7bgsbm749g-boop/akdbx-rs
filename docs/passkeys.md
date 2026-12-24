# Passkeys and security keys (0.57.0, fill extension 0.22.0)

akdbx can be the security key or passkey of the user's own website accounts,
through the paired browser extension in the Chromium family or Firefox 153+
on Linux, Windows and macOS. An agent pins one tab document with `akdbx
pin-passkey --mode create|get`; the extension then answers that page's next
WebAuthn call (and only that one, within 60 seconds) from the broker. The
broker builds `clientDataJSON` from the browser's own origin facts, checks the
relying party ID with the WebAuthn rule and the page origin against the
entry, and signs with a key that never leaves it. A new credential is saved
in the entry in KeePassXC's passkey format (`KPEX_PASSKEY_*` attributes),
first as pending and then, after `commit-passkey --site-accepted`, as the
entry's passkey, so KeePassXC and other KeePass apps can use it too.
`passkey-result` gives the receipt. From 0.95.0 a new passkey carries
akdbx's own provider ID (AAGUID `dc7e23c2-babe-49f3-a060-9b92e818e504`), so a
site that names passkey providers can show akdbx for it. Status:
`passkey_protocol: 1`. Details:
[passkeys](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/passkeys.md).

From 0.96.0 an account whose only sign-in is a passkey gets its entry from
`create-passwordless-entry --auth-method passkey` (no password; search shows
`passwordless: true`, `auth_method: "passkey"`), and then its passkey from
`pin-passkey --mode create`. Status: `passkey` in `passwordless_auth_methods`.
See [passwordless accounts](passwordless.md#passkey-only-accounts-0960).

From 0.60.0 (fill extension 0.23.0) the person using the paired extension in
their own browser approves the same passkeys without an agent: with no armed
pin and the vault unlocked, a page's passkey call opens a small **akdbx
passkey** window (always, so a site cannot learn what the vault holds). The
person picks the account, adds the new passkey to the site's login entry or
saves it as a new entry, or chooses **Use another device or security key**
(the browser's own WebAuthn) or **Cancel**. A locked vault, an unpaired
extension and a registration that asks for a roaming security key go to the
browser with no window. Passkeys from both ways, and from KeePassXC, are the same
attributes. Status: `passkey_window_protocol: 1`.
