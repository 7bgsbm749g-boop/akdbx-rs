# Phone verification texts (SMS) (0.40.0)

For SMS code operations on Android, see [Android pins and commands](android.md#additional-android-operations-0501).

akdbx can receive the verification texts that sites send to a phone number and
fill the code straight into the challenge field. You see only a masked preview
(plain words only: no digits, no links), the sender and the code length. You
never see the code, the webhook token or the text itself.

Require broker 0.40.0 or newer and `status` field `sms_protocol: 1`.
On brokers that report `sms_fill_routes`, `cdp` requires a configured browser
profile, `extension` requires a paired akdbx fill extension 0.13.0 or newer
(`extension_code_protocol: 1`; see `extension_paired` and
`extension_browsers`), `native` requires platform support for native controls,
and `window` requires a supported window backend (Linux X11 or XWayland, or
Windows). Every desktop broker that reports `extension_code_protocol: 1` lists
`extension`. A 0.50.1 macOS broker reports `["extension", "native"]`, and
`cdp` first when a browser profile is configured; it never lists `window`.
Only a 0.49.x macOS broker reports an empty list: its inbox works, but it has
no desktop SMS fill route. Android `--mode sms` pins are not
in this list: check `android_fill_modes` and `android_devices_configured`. The
local target still needs to pass its pin checks.
`sms_sources_configured` counts configured sources. It cannot show whether
an iPhone automation is enabled.

## Two kinds of phone number

| Source kind | What it is | Works with |
| --- | --- | --- |
| `shortcut` (**recommended**) | The user's real iPhone number. An iOS Shortcuts automation forwards matching texts. | Sites that accept the number and send a text that matches a filter. |
| `twilio` | A virtual Twilio number. Twilio posts each text to akdbx. | Only sites that accept VoIP numbers. |
| `webhook` | Any other service that can POST each text. | Depends on the number. |

**Use the real number by default.** Google, many banks, WhatsApp and some other
sites reject VoIP numbers, so a virtual number does not always work. Use a
virtual number only for a site that accepts it, or when the user wants a number
that is not their own. Never use public "free SMS" websites: anyone can read
their codes.

## Add a source (one time)

```bash
akdbx sms-add-source iphone --kind shortcut
```

The receipt has a `private_url` setup page (one hour). Send it to the user
privately (`send_to_user`); they open it on the iPhone and follow its steps.
To resume when the user's test text arrives, register `subscribe-sms --source
NAME --any-text` before you run `sms-add-source` (0.53.0+,
[setup and test pages](sms-notifications.md#setup-and-test-pages-0530)), then
end the turn. Do not poll `sms-sources`.
The page shows the webhook URL (tap to copy) and the Shortcuts steps for the
iPhone's iOS version: it detects the version from the browser and offers the
other versions (iOS 27 and later, iOS 17 to 26, iOS 16 and earlier) in a list.
The page guides the user through two **Message** triggers, one for `code`
and one for `OTP`. Both use the same address in **Get Contents of URL**
with POST and a JSON body. The `text` field takes the **Message** or
**Shortcut Input** variable (choose **Content** if offered). The optional
`from` field takes **Sender**. After saving each automation the user checks
that it is on and receives the matching sample from another phone.

A text with neither word (for example `código`, or one that says only `PIN`)
is not forwarded, and `sms-wait` stays empty. The broker's reader still
decides which forwarded text holds a code.

For a virtual number, type the webhook URL straight into the provider's
console field instead, so the URL never reaches your output:

```bash
akdbx pin-code-target --page-id PAGE --frame-id FRAME --top-url-file TOP \
  --frame-url-file TOP --selector '#sms-url' --field webhook-url --browser-slot slotN
akdbx sms-add-source twilio-us --kind twilio --target FRESH_PIN
```

In the Twilio Console the field is **Phone Numbers > Active numbers > (number)
> Messaging Configuration > A message comes in** (Webhook, HTTP POST). Save the
configuration and check that Twilio shows it saved. If the fill does not
finish, the receipt has a `private_url` fallback page. In the paired browser,
pin the console field with `--route extension` and the extension's page and
document IDs instead (see below).

A free Twilio trial is only for tests. It accepts texts only from its verified
phone numbers, never from site short codes, so it cannot take real
verification texts. A "Limited trial" (no card) has no Active numbers: its
webhook field is **Try out SMS > Receive an SMS > Custom**, and its trial
number can differ for each verified number. Add a verified number with
`fill-identity --field tel --format national --calling-code CC` (0.36.1+)
when the console has a country picker; a saved `0…` value without the
format becomes a wrong `+CC0…` number, and Twilio then drops that phone's
texts without a log entry.

`akdbx sms-sources` lists source names, kinds and the last accepted submission.
The broker keeps `last_result` in memory. For iPhone sources it saves
`last_received` on receipt when possible.
Older versions could show a stale timestamp after restart. Neither field
ties a submission to a site or a request. If the address leaked, replace it
with `sms-add-source NAME --kind KIND --replace`. The old URL stops working
at once. `sms-remove-source NAME` removes the source.

## Check an existing iPhone source

Use `akdbx sms-test-page NAME` to test without showing or rotating its webhook
URL. Give the private page only to the user. Register the
[any-text wait](sms-notifications.md#setup-and-test-pages-0530) before sharing
the page. Use the page's harmless sample. There is no need to request a
sign-in code to test forwarding.

The user checks **Shortcuts → Automation** on the receiving iPhone. Reopen
the saved rule, check that it is on and that the message filter matches.
Leave the sender filter blank. On iOS 27 turn off **Confirm Before Run**.
On iOS 17–26 select **Run Immediately**. On older versions the user may need
to tap a notification. A manual **Play** can have no message input and does
not test the trigger. The broker cannot inspect or enable it remotely.

The setup page checks each filter separately. The test-only page passes
on any fresh code from that source. Test one filter at a time. The result
cannot identify the automation that ran.

## Interpret an empty wait

Check that both the CLI and the broker are 0.102.6 or later and that
broker status reports `sms_wait_diagnostics: true`.
When supported, an empty `sms-wait` for a shortcut with
`--source NAME` and `--since UNIX_TIME` or `--recent SECONDS` includes
`last_request`. It covers the latest request recorded for that source in the
specified window during the current broker run. Do not attribute the result
to a particular message. An older CLI can show the broker flag without
requesting diagnostics. An older broker or an unscoped wait may also omit
`last_request`. Its absence gives no evidence about delivery.

- `none-observed` means no such request was recorded. Check activation,
  filters, connection permission and reachability. A connected relay alone
  does not prove delivery.
- `empty` means blank text. `missing-text` means a missing or unusable text
  field. Check the input variable. `too-long` means the message exceeds 2,048 characters.
- `invalid-request` can mean an incomplete request, a timeout or an invalid
  body. Try again. If this repeats, check POST and the JSON body.
- `limited` means the source reached its rate limit. Wait at least a minute
  before testing again.
- `no-code-word`, `no-code` and `several-codes` mean the reader could not
  select one supported code. `code` with an empty inbox can mean the code
  expired or was already used. Only fill an available, matching row.

## Complete a phone challenge

1. Note the time, then let the site send the text (the user's standing
   authorization for sign-in codes covers this; do not resend more than
   needed).
2. Wait for it. This is an event wait on the broker's inbox, not polling:

   ```bash
   akdbx sms-wait --source NAME --since UNIX_TIME --timeout 120
   ```

   Use the source for this phone and the time from step 1. If the text can
   take longer, or the user must act first, register a
   one-shot webhook instead and end the turn:
   [SMS notifications](sms-notifications.md) (`subscribe-sms`).

   Each row has `id`, `source`, `sender`, `preview`, `code_length`,
   `received_at` and `age_seconds`. The preview shows only plain words.
   `[code]` stands in the place of the code that akdbx will fill. Each digit
   of any other number is `•`. `[link]` and `[hidden]` stand for links, for
   words that are not only letters, and for a word in the place of a code
   that akdbx does not know as an ordinary word.

   Pick the newest row whose sender and preview match this site and this
   attempt. Then make these two checks before you fill:
   - `[code]` stands in the place of the verification code, not in the place
     of a card number, an amount or a reference;
   - `code_length` is the number of digits that the page asks for.

   If a check fails, do not fill that row. If no row matches,
   [check the wait result](#interpret-an-empty-wait). Never ask for the
   message, code or webhook URL in chat.
3. Focus the code field, pin it and fill once:

   ```bash
   akdbx pin-code-target --page-id PAGE --frame-id FRAME --top-url-file TOP \
     --frame-url-file TOP --selector '#code' --browser-slot slotN
   akdbx fill-sms-code MESSAGE_ID --target FRESH_PIN
   ```

   The DOM pin accepts one focused, visible, enabled `text`, `tel`, `number`
   or `password` input on an exact HTTPS page, in the top document or in a
   frame whose documents up to the top all have the top page's exact origin.

   Through the paired browser extension (fill extension 0.13.0+; the default
   route on macOS), take the page and document IDs from
   `list-password-frames --route extension` and add `--route extension`:

   ```bash
   akdbx list-password-frames --route extension --top-url-file TOP
   akdbx pin-code-target --route extension --page-id CHANNEL.TAB --frame-id DOCUMENT \
     --top-url-file TOP --frame-url-file TOP --selector '#code'
   akdbx fill-sms-code MESSAGE_ID --target FRESH_PIN
   ```

   Require `extension_code_protocol: 1`; the CLI refuses before it sends when
   the broker lacks it or no paired extension is at least
   `extension_code_min_version`. Without `--route`, the broker's
   `default_fill_route` applies. The extension pin applies the same field
   checks; `--browser-slot` does not apply to it. The code travels sealed
   from the broker to the pinned element and fills it once.

   For six one-digit boxes, use
   a window pin (on Linux this requires X11 or XWayland; on Windows use an HWND): `pin-target --pid ... --window ...`, then
   `fill-sms-code MESSAGE_ID --target WINDOW_PIN --target-url-file URL_FILE`
   (a mode-0600 file with the verified challenge URL; use `--target-url URL`
   only for a URL that holds no token).
   In a native app, pin the focused, editable, unmasked whole-code control
   with `pin-native-target --mode code --service-url HTTPS_URL`, then run
   `fill-sms-code MESSAGE_ID --target NATIVE_PIN`. Verify the app and service
   independently. If supplied, `--target-url` must match the asserted origin.
4. Check the site's result (signed-in page, next step), not the field.

Each code is filled once. A fill that never started (expired or refused pin)
puts the text back, so pin again and retry. After an uncertain fill, do not
retry automatically; check the page. Texts expire after 10 minutes. If the
site rejects the code, request one new text; stop after two rejected fresh codes.

## Fill from the toolbar popup (fill extension 0.15.0)

The user can also fill a texted code with a click. Require
`extension_popup_sms_protocol: 1` and a paired fill extension at
`extension_popup_sms_min_version` or newer. The user clicks into a top-page
input marked `autocomplete="one-time-code"` and opens akdbx (toolbar button,
**Fill with akdbx…** or Alt+Shift+K). Below the saved authenticator codes for
that site, the popup lists up to eight unexpired texts from the inbox, newest
first: "Text from" the sender, the masked preview, the code length and the
age. It never shows the code.

- akdbx cannot tell which site sent a text: a text names no origin that akdbx
  can verify. The popup says so and lists every unexpired text. The user
  picks the one that this site sent, as when reading the text on the phone.
- A field that cannot take a code of the listed length (its `maxlength` or
  `minlength`, or an input type other than `text`, `tel`, `number` or
  `password`) refuses while the popup is still open, and the text stays.
- After the click the popup closes, so the browser gives the focus back to the
  field. Then the same checks as `pin-code-target --route extension` pin it:
  one focused, visible, enabled `text`, `tel`, `number` or `password` input on
  the exact page, under no cover that takes pointer events at its centre. A
  field in a frame refuses: use an agent pin for it.
- Only after that pin holds does the broker take the text from the inbox. Its
  code goes sealed to the extension and only into the pinned field. A text is
  used once, by the popup or by `fill-sms-code`, whichever comes first.
- When nothing reached the field (the field changed, was covered or hid before
  the fill), the extension puts the text back with a token that was sealed in
  the same release; a relaying host cannot. After an uncertain fill the text
  stays used.

The choice lasts 30 seconds from opening the popup. A field that changes
before the click needs a new popup.

## Rules

- Never print, log, screenshot or save a code, webhook URL or setup link.
  Never paste a webhook URL yourself.
- The webhook token in the URL is the only credential. akdbx stores only its
  SHA-256 hash, in a private file (`--sms-sources`, default beside
  `--notification-state` or in the per-user state folder).
- Give each active broker its own SMS source file. On Linux and macOS the
  broker locks an existing file during updates. Sharing can still undo an
  edit if both brokers create the file at once or a hard link keeps an old
  copy accessible.
- If another broker changed the file and an edit fails, make sure only one
  broker uses the file. Restart that broker to reload it. Then check
  `akdbx sms-sources` and retry only if needed. Listing sources alone reads
  the in-memory copy. A failed timestamp save leaves text processing active.
  After a restart the saved time can be old.
- If the broker warns that a source change may not survive a system crash,
  the change is active. Check storage and verify after a restart. Repeating
  a rotation issues a new URL.
- The broker keeps only texts with exactly one verification code, in memory.
  When two numbers can be the code, it does not choose: it drops the text.
  It also drops a text that gives its code in letters or in a form other
  than 4 to 8 digits, even when the text has another number.
  It drops all other texts at once and never stores message bodies.
- Inbound texts need an HTTPS origin that the phone or provider can reach:
  the akdbx relay (or another public origin). Tailscale-only origins work
  only for a phone on the tailnet.
- After a broker restart, codes are gone, but sources keep working.
