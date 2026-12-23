# Notifications

## Write-result notifications (0.53.0)

Every private save page can resume the agent task through a one-shot HTTPS
webhook: the password page of `create-entry` and `update-password`, the
authenticator page of `setup-totp` (with its QR, export and browser-capture
import), the identity page of `create-identity` and `update-identity`, and the
card page of `create-card` and `update-card`. Register before sharing the
page; the agent ends its turn and does not poll `write-status`:

```bash
.venv/bin/akdbx subscribe-write WRITE_HANDLE --webhook-url-file /private/url-file
.venv/bin/akdbx write-subscription-status SUBSCRIPTION_ID
.venv/bin/akdbx unsubscribe-write SUBSCRIPTION_ID
```

The callback URL is read only from a private mode-0600 file and never printed.
Require `write_notifications_supported: true`, `write_notifications_protocol:
1` and `write_notifications_until_result: true` from the running broker;
`write_notification_kinds` lists the page kinds. Waits have no subscription
TTL. The event is `{"event": "akdbx.write-result", "state": "saved", ...}`
with only the result state (`saved`, `failed`, `cancelled`, `expired` or
`interrupted`) and opaque subscription and event IDs: no values, metadata,
page URL or write handle. The page deadline sends `expired`; a cancel, a
stale page (another vault change) and a failed save send their results; a
correctable mistake on the page sends nothing. Waits survive a restart in the
notification-state file plus `.writes`, which holds only a hash of the write
handle; a page that was still open reports `interrupted`. Delivery makes at
most three attempts. Generated passwords have no page and take no
subscription. See the
[write-result notification workflow](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/write-notifications.md).

## Card-save notifications

From 0.53.0, `subscribe-write` also covers card pages. The card-save commands
below keep working unchanged.

Private card forms can resume the same agent task through a one-shot HTTPS
webhook, with the same bounded sender and private persistent storage used by
unlock notifications. Register before sharing the form; no completion message
or polling schedule is needed:

```bash
.venv/bin/akdbx subscribe-card-save WRITE_HANDLE --webhook-url-file /private/url-file
.venv/bin/akdbx card-save-subscription-status SUBSCRIPTION_ID
.venv/bin/akdbx unsubscribe-card-save SUBSCRIPTION_ID
```

Require `card_save_notifications_protocol: 1` and
`card_save_notifications_until_result: true` from the running broker. Waits have
no subscription TTL. The existing form deadline emits `expired`; cancellation,
invalidation and persistence failure also emit terminal results. A validation
typo leaves the form pending. Callbacks contain only `akdbx.card-save`, a result
state and opaque event/subscription IDs. Card values, metadata, form tokens and
write handles are excluded. Pending callbacks survive restart in the configured
notification-state file plus `.card-saves`; an unfinished form reports
`interrupted` because private form contents are never restored. See the
[card-save notification workflow](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/card-save-notifications.md)
for host registration, verification, duplicate handling and cleanup.

## Pairing notifications (0.33.0)

For Android, run `akdbx android pair CODE` first. Before sharing the link,
run `akdbx subscribe-pairing --code DEVICE --webhook-url-file FILE` with the
32 hexadecimal digits from the `device` field in the pairing receipt. Short
codes select browsers. On `akdbx.android-paired`, check the grant with
`akdbx android pairing-status DEVICE`. The event confirms approval on the
broker. The phone still needs **Check approval** to prove its device key.

An agent that gives the user an extension pairing link can register a one-shot
webhook and end its turn, instead of asking the user to type "paired":

```bash
.venv/bin/akdbx subscribe-pairing --code ABCD-EFGH --webhook-url-file /private/url-file
.venv/bin/akdbx pairing-subscription-status SUBSCRIPTION_ID
.venv/bin/akdbx unsubscribe-pairing SUBSCRIPTION_ID
```

`--code` is the code from `status` (`extension_pairing[].code`); without it,
any paired browser fires the event. The event comes when the browser is paired
and connected, so it can fill: a pairing approved while the extension is not
connected sends it when that browser reconnects. It is
`{"event": "akdbx.extension-paired", "browser": "chrome", ...}` with opaque
subscription and event IDs only. A browser that is already paired and
connected at registration queues the event at once. Waits have no TTL by default and are
saved in the notification-state file plus `.pairings`. Require
`pairing_notifications_supported: true`, `pairing_notifications_protocol: 1`
and `pairing_notifications_until_paired: true`. See the
[pairing notification workflow](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/pairing-notifications.md).

## Unlock notifications (0.11.0)

Agents can subscribe to a one-shot unlock webhook and end their turn. In T3,
create a webhook task bound to the current thread, register its returned URL,
and let T3 resume the thread when the broker posts the unlock event. No “unlocked”
chat reply, active agent wait or polling schedule is needed. Other agent hosts
can use their own incoming webhook/event adapters.

```bash
.venv/bin/akdbx subscribe-unlock --webhook-url-file /private/url-file
.venv/bin/akdbx unlock-subscription-status SUBSCRIPTION_ID
.venv/bin/akdbx unsubscribe-unlock SUBSCRIPTION_ID
```

The URL file must be an owned mode-0600 regular file. The URL is private and is
never echoed in receipts. Events contain only `event: "akdbx.unlocked"`,
`locked: false` and opaque subscription/event IDs. Registration cannot miss a
racing unlock; an already-unlocked broker queues the event immediately. Delivery
runs outside the unlock request, uses verified HTTPS without redirects, and
retries at most three times with the same event ID. Subscriptions wait until
unlock or explicit cancellation by default. Pending
callbacks survive restarts through the configured private notification-state
file; choose persistent storage outside `/run` for host reboot survival. Only an
explicitly requested time-limited wait uses `--ttl 60..3600`. Delivery attempts
and the number of stored subscriptions remain bounded. The agent must remove
the host trigger and recheck broker readiness before continuing.

Require the running broker's `unlock_notifications_supported: true` and integer
`unlock_notifications_protocol: 1`; source/CLI updates alone do not activate a
running broker. See [the notification workflow](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/unlock-notifications.md)
for exact T3 registration, cleanup and recovery.

From 0.25.0, a subscription can opt in with `blocked_events: true` (the CLI
sends it with `subscribe-unlock --blocked-events` when the broker advertises
`unlock_notifications_blocked_event: true`). When the unlock link is blocked after three failed attempts, each such
waiting subscription also gets `{"event": "akdbx.unlock-blocked", "locked":
true, "unlock_blocked": true, ...}` with a new event ID. The subscription stays
`subscribed` and later sends the normal `akdbx.unlocked` event to the same URL.
Subscriptions without the opt-in get only `akdbx.unlocked`. The block itself
is saved, so a restarted or rebooted broker stays blocked and sends the blocked
event again to waiting opted-in subscriptions.
