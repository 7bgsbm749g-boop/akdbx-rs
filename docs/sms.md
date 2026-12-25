# Phone verification texts (0.40.0)

akdbx can receive the verification texts that sites send to a phone number and
fill the code into the challenge field. The agent sees only a masked preview
(every digit and link replaced), the sender and the code length; never the
code, the text or the webhook token.

A **source** is one phone number that forwards its texts to the broker's HTTPS
origin (the akdbx relay, or another origin the phone or provider can reach):

- `shortcut` (**recommended**) uses the user's own iPhone number. A Shortcuts
  **Message** automation sends matching texts with **Get Contents of URL**.
  It uses POST with a JSON body. The `text` field holds the message content.
  The optional `from` field holds its sender.
- `twilio`: a Twilio virtual number whose "A message comes in" webhook posts
  to akdbx (form fields `Body` and `From`; akdbx answers with empty TwiML).
  Google, many banks, WhatsApp and some other sites reject VoIP numbers, so a
  virtual number does not always work.
  A free Twilio trial has more limits: it receives texts only from its
  verified phone numbers (not from site short codes), and a "Limited trial"
  has a shared trial number set up under **Try out SMS > Receive an SMS >
  Custom** instead of Active numbers. Use a paid number for real sites.
- `webhook`: any other service that can POST JSON or a form.

```bash
akdbx sms-add-source iphone --kind shortcut            # private setup page for the phone
akdbx sms-test-page iphone                            # check the saved setup without changing its URL
akdbx sms-add-source twilio-us --kind twilio --target PIN   # type the URL into a pinned console field
akdbx sms-sources                                      # names, kinds and receipt metadata
akdbx sms-wait --recent 120 --timeout 120              # masked previews of received codes
akdbx pin-code-target --page-id P --frame-id F --top-url URL --frame-url URL --selector '#code' [--route extension]
akdbx fill-sms-code MESSAGE_ID --target PIN            # fills the code; returns no code
akdbx sms-remove-source iphone
akdbx subscribe-sms --source iphone --recent 120 --webhook-url-file FILE  # one-shot event for the next code
```

`subscribe-sms` registers a one-shot HTTPS webhook, like `subscribe-unlock`:
the broker posts `akdbx.sms-received` with only the source and the message id
when the next text with a code arrives, so an agent can end its turn and
resume on the text. From 0.53.0, `subscribe-sms --source NAME --any-text`
waits for the next accepted submission from that source
(`sms_notifications_any_text: true`). Its event adds the text's `result`
(`code`, `no-code-word`, `no-code`, `several-codes` or `empty`) and has a
message id only when a code was kept. A blank submission or the first of
two samples can trigger this event before setup is complete. Check the
result and register a new one-shot wait before the next sample if needed.

## Save and test iPhone forwarding

1. Set up two **Message** automations, one for `code` and one for `OTP`.
   Use the same private address for both. Leave **Sender** blank. Shortcuts
   requires all [trigger conditions](https://support.apple.com/guide/shortcuts/communication-triggers-apdd711f9dff/ios)
   to match. Texts with neither phrase, such as a text that says only `PIN`,
   will not start either automation.
2. In each action, set the JSON field `text` to the blue **Message** or
   **Shortcut Input** variable. Choose **Content** if available. Typing the
   variable name sends the same words every time.
3. Save the automation. Reopen **Shortcuts → Automation** and check that
   each rule is on. On iOS 27, check the [Turned On list](https://support.apple.com/en-euro/guide/shortcuts/apdfbdbd7123/ios)
   and turn off **Confirm Before Run**. On iOS 17–26, choose **Run Immediately**.
   If you see [Enable This Automation](https://support.apple.com/guide/shortcuts/enable-or-disable-a-personal-automation-apd602971e63/9.0/ios/26),
   switch it on. On iOS 16 or earlier you may have to tap a notification.
4. Wait for the page to show the sample. Have another phone send that sample
   to the iPhone. Allow the connection only if the destination is correct.
   **Play** can run without message input and does not test the trigger.
   A real sign-in code is unnecessary.

Each setup test checks for a new code with just its own filter phrase.
A skipped test stays unconfirmed. For an existing source, use
`sms-test-page NAME`. This page neither shows nor changes the webhook URL.
It accepts any new code from that source, including one with both phrases.
Open a fresh test for the other filter. A shared URL cannot identify which
automation ran or whether iOS has disabled one.

## When no code appears

Use akdbx 0.102.6 or later for **both the CLI and the broker**. Check
for `sms_wait_diagnostics: true` in broker status. An older CLI can show
this flag but omit `last_request`. A missing field tells you nothing about
delivery.

To check forwarding without exposing message text, use
`sms-wait --source NAME --since UNIX_TIME` with the time just before the
request. You can also use `--recent SECONDS`. If there are no matching codes
for an iPhone source, `last_request` describes the latest request recorded
for that source in the specified window during the current broker run.

| Result | What to check |
| --- | --- |
| `none-observed` | No request was recorded in that window. Check that the phone received the text, the automation is on, the filter matches and the saved address is reachable. |
| `empty` | The request had blank text. A manual run or a missing input variable can cause this. |
| `missing-text` | The request lacked a usable text field. Check the JSON field name, type and variable. |
| `invalid-request` | The request was incomplete, timed out or had an invalid body. Try again. If this repeats, check the POST body format and size. Use JSON for Shortcuts. |
| `too-long` | The text exceeded 2,048 characters. Send only the message content. |
| `limited` | The source reached the rate limit. Wait a minute before another test. |
| `no-code-word`, `no-code`, `several-codes` | Text arrived. The reader could not select a single supported code. |
| `code` | The reader identified a code. It may have expired or been used. |

The private page keeps listening after an input warning. It reports a
connection failure separately. No result identifies a particular site's message.
`sms-sources` shows the last accepted submission, including blank text.
Its `last_result` and the any-text event both use `empty` for blank or
oversized text. For iPhone sources the broker saves `last_received` on receipt
when possible. On older brokers it could be stale after a restart.
The extraction result, request diagnostics,
test pages and codes are cleared on restart. A rejected POST does not change
`last_received` or send a text notification.

## Storage and delivery

Each source has its own random 256-bit token in its webhook URL
(`/sms/in/TOKEN`). The broker saves the token's SHA-256 hash with the source
name, kind and timestamps in a private file (mode 0600). Use
`serve --sms-sources` to set the path. By default the file is beside
`--notification-state` or in the per-user state folder.

Use a separate SMS source file for each active broker. On Linux and macOS
the broker locks an existing file during an update. Sharing a file can
still undo a saved change, especially if two brokers create it at the same
time or a hard link keeps an older copy accessible.

If an edit fails after another broker changed the file, first make sure
only one broker uses it. Restart that broker to reload the file. Then run
`akdbx sms-sources` and retry the edit only if you still need it. Listing
sources alone shows the broker's in-memory copy.

If the broker warns that a change may not survive a system crash, the
change is already active. Check the storage and verify the source after
a restart before you rely on it. Repeating a rotation issues a new URL.

If the broker cannot save a receipt time, it still processes the text.
After a restart the saved time can be out of date.

A request needs the exact Host of the origin
and no `Origin` header, so a web page cannot post texts. Each source accepts
at most 20 texts a minute.

The broker keeps a text only if it holds exactly one verification code (a
verification word and one 4 to 8 digit group, or 3+3 / 4+4 split digits). It
keeps that code and the masked preview in memory for 10 minutes, and drops
every other text at once. Each code fills once; a fill that never started
returns it to the inbox. `pin-code-target` pins one focused, visible, enabled
`text`, `tel`, `number` or `password` input on an exact HTTPS page (the
card transport's same-origin, hit-tested DOM guards). It uses the CDP route
or, with `--route extension` (fill extension 0.13.0+, `extension_code_protocol: 1`),
the paired browser extension, which applies the same checks on Linux,
Windows and macOS. For six
one-digit boxes, `fill-sms-code` also takes a `pin-target` token (on Linux, an X11 or XWayland window; on Windows, an HWND) with
`--target-url`, or `--target-url-file` for a challenge URL that holds a token.
For a native app, use `pin-native-target --mode code` and the same
`fill-sms-code` command. Status lists supported SMS destinations in
`sms_fill_routes`. Only a 0.49.x macOS broker reports an empty list: it can
receive texts but has no supported desktop fill route. An Android `--mode sms` pin is a separate
destination: check `android_fill_modes` and `android_devices_configured`.
See [the SMS workflow](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/sms.md).
