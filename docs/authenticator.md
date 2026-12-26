# Authenticator codes (0.10.0)

`akdbx` can import TOTP authenticator keys and directly fill the current code
without returning the key or code to the agent. It supports RFC 6238 SHA-1,
SHA-256 and SHA-512, six or eight digits, and periods from 15 to 120 seconds.
The default for a manual Base32 key is SHA-1, six digits and 30 seconds.
Other settings require an `otpauth://totp/` URI. HOTP and Steam codes are not
supported. There is no code-reveal or key-export command.

Version 0.12.0 adds [private QR/Google transfer import and Chrome native capture](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/private-import.md).
The private setup page can decode QR images on the user's device, review a
complete Google export batch, and save one explicitly selected account to an
existing entry. It copies the existing key without removing phone accounts or
changing website 2FA. The separate importer (1.1.0+) for Chromium and Firefox 153+ on Linux, Windows and macOS sends one selected
site's setup QR directly to a local native host/broker; private confirmation is
still required before any save. The agent receives only receipts, never keys,
codes or QR images. Authy/Microsoft export restrictions are not bypassed.
Require `totp_import_supported: true` and integer `totp_import_protocol: 1` in
the running broker. Installation does not activate an already-running broker.

Check that `status` advertises `totp_supported: true`, integer `totp_protocol: 1`,
and the existing target-fill protocol. New CLI commands refuse old brokers.
Updating source or pushing a commit does not update a running broker: install
the tested version and coordinate its normal restart/private unlock first.

For one-time import, select an existing account entry with `search`, then pass
its fresh handle and all four exact metadata fields:

```bash
akdbx setup-totp HANDLE --title 'Example' --username 'alice@example.com' \
  --url 'https://example.com/login' --group 'Web'
```

This returns a private `/totp?token=...` page. The user enters the site's setup
key or otpauth URI there and confirms the displayed account. Never put keys,
URIs or generated codes in CLI arguments, environment variables, chat, logs,
screenshots or notes. The page uses the existing Tailscale private-write
transport; it accepts no secrets through agent RPC. Register
`subscribe-write WRITE_HANDLE` before sharing the page and resume on its
`akdbx.write-result` event (0.53.0), then check
`write-status -- WRITE_HANDLE` for `state: saved`. A cancelled, expired or stale request cannot
save; an existing OTP field requires explicit `setup-totp ... --replace`.
Private imports save to KeePass only: they do not enable or change site 2FA.
This version attaches authenticators to existing entries, including managed
passwordless identities; it does not create standalone TOTP-only records.

The key is stored in the standard protected KDBX `otp` field. The broker
reopens the encrypted candidate and verifies the exact protected field before
replacing the vault. Existing passwords, notes and other fields are preserved;
replacing a key keeps the previous entry in encrypted history. No existing key
is exposed on the import page. Keep recovery methods under your own control.
Storing passwords and TOTP keys on the same host reduces their independence;
the broker does not protect against a malicious process sharing its OS account.

After import, search returns `totp_configured: true` for that entry. Verify the
site and account, focus the whole-code input, then pin and fill using fresh
single-use references. Browser TOTP (0.45.0+) requires `browser_totp_protocol: 1`:

```bash
akdbx list-password-frames --route extension --top-url 'https://example.com/challenge'
akdbx pin-password-target --route extension --page-id PAGE_ID --frame-id MAIN_FRAME_ID \
  --top-url 'https://example.com/challenge' --selector '#otp' --mode totp
akdbx search example.com
akdbx fill-totp FRESH_SEARCH_HANDLE --target-url 'https://example.com/challenge' \
  --target FRESH_TARGET_PIN
```

Use `--route cdp` for the configured CDP browser on Linux, Windows or macOS. The paired
extension route works on Linux/Windows/macOS, including the native macOS broker,
and requires fill extension 0.10.0+ and `extension_totp_protocol: 1`. For a
human-click fill, focus a top-page input marked `autocomplete="one-time-code"`
and choose the account in the popup. This needs extension 0.12.0+ and
`extension_popup_totp_protocol: 1`. From extension 0.15.0
(`extension_popup_sms_protocol: 1`) the popup also lists the texts in the SMS
inbox for that field; see the skill's SMS reference.
One focused visible editable `text`, `tel`, `number` or `password` input is
supported, with stable metadata and no conflicting password/card hints. From
0.103.0 (fill extension 0.33.0, `extension_totp_split_min_version`) a code split
over one box per digit fills too: focus and pin the first box. Unsupported format
constraints refuse. Six/eight digit
codes preserve leading zeros and must fit `maxlength`. Password and TOTP pins
cannot cross modes. Neither browser route uses keyboard, Tab or clipboard input.

The asserted challenge URL must exactly equal the pinned field document URL,
and its ASCII HTTPS origin must be authorized by the entry before the broker
reads OTP configuration. Child frames use the existing same-site route:
`--frame-id CHILD_FRAME_ID --frame-origin EXACT_CHILD_ORIGIN`; `--top-url` stays
the top URL, while `fill-totp --target-url` names the exact child challenge URL.
See [TOTP delivery](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/totp.md) for format limits and examples.
Current Window (`pin-target`) and Android keep their existing TOTP workflows;
a window pin's URL is a caller assertion, not a DOM origin attestation.
The receipt contains only `ok`, `filled: totp` and `target_delivery`.
The broker refuses a code with less than eight seconds remaining, returning
a non-secret `retry_after` delay. Wait for the next period, then search and pin
again. Keep the host clock synchronized. Never retry an uncertain/partial
dispatch automatically or read back a filled code; verify the site's outcome.
This handles standard authenticator challenges, not push approvals, SMS
(see phone verification texts above), security keys and passkeys (see
below), recovery checks or organization-specific device requirements.

Algorithm references: [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) and
[Google's Key URI format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format).

## Automatic enrollment (0.35.0)

When the user authorizes adding an authenticator app to a website account (for
example GitHub's two-factor setup), the agent can enroll it with no private
page and no user step. The broker reads the setup key from the site's page
through a single-use CDP or extension read pin. Native controls cannot verify
the enrollment site's origin. For the browser pin checks, see
[secret capture](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/secret-capture.md):

```bash
akdbx pin-password-target --mode read --page-id PAGE --frame-id FRAME --top-url URL --selector '#setup-key'
akdbx capture-totp --target TARGET --handle HANDLE --title T --username U --url URL --group G
akdbx pin-target --pid CHROME_PID --window CHROME_WINDOW [--browser-slot SLOT]   # 0.35.3+: a slot's own X display
akdbx fill-totp HANDLE --pending --target-url URL --target TOTP_PIN   # use --mode totp for a browser code field
akdbx commit-totp --handle HANDLE --site-accepted --title T --username U --url URL --group G
```

`capture-totp` saves the key as the entry's pending authenticator (a protected
`akdbx.pending-otp` field); the entry's `otp` field does not change until
`commit-totp --site-accepted`, so a failed or repeated enrollment never removes
an existing authenticator. An existing `otp` needs `--replace` and stays in the
entry history; `commit-totp --discard` removes a pending key. The page must be
on the entry's origin, and the value must be a supported Base32 key (one token
or space-separated groups) or `otpauth://totp/` URI. Search shows
`totp_pending: true` while a key is pending. Require `totp_capture_protocol: 1`.
Details: [automatic authenticator enrollment](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/totp-enrollment.md).

When the enrollment page shows only a QR code and no text key, pin the QR
element and pass `--qr` to both commands (`totp_qr_capture_protocol: 1`):

```bash
akdbx pin-password-target --mode read --qr --page-id PAGE --frame-id FRAME --top-url URL --selector '#qr' [--route extension]
akdbx capture-totp --qr --target TARGET --handle HANDLE --title T --username U --url URL --group G
```

The browser decodes the `<img>`, `<canvas>` or inline `<svg>` itself with the
bundled jsQR (the CDP pin's isolated world, or the fill extension content
script: 0.14.0+ in a Chromium-family browser, 0.14.2+ in Firefox). The
key goes only to the vault; pixels and the decoded value never reach the agent,
a receipt or a log. An image from another origin (also behind a redirect), a
canvas that drew one, no code or two codes, a code
that is not an `otpauth://totp/` URI, and a change after the pin refuse with
nothing saved. `capture-secret` never takes a QR pin.
