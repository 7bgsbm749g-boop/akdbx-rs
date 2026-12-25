# Fill budget and passkey approvals (0.91.0)

An agent fills secrets from your vault through the broker's socket. Another
program of your user can use that socket too. The [fill log](security.md)
shows such fills after the fact. The fill budget stops most of them before they
happen: a program cannot fill the whole vault, one entry at a time, without
your approval.

The budget is off until you set up an approval passkey. It protects only when
no other program of your user can change akdbx itself: use it with the broker in
its own account ([Linux](security.md#broker-in-its-own-account-linux-0730),
[Windows](windows.md#broker-in-its-own-account-0790),
[macOS](macos.md#broker-in-its-own-account-0870)).

## The rule

With an approval passkey set up, a fill of a vault secret (`fill`, `fill-totp`,
`fill-card`, `fill-identity` and `android google-sign-in`) runs without a
question when:

- its entry was filled in the last 30 days, or
- fewer than 3 new entries were filled in the last 24 hours (the fill then
  counts as one of them), or
- you approved its entry, and the approval has not expired.

Any other fill is refused before anything is filled, and the agent asks you for
an approval. A fill that delivers nothing (for example a missing field) does
not count. A sign-in on your [paired Android phone](android-provider.md)
counts as a fill of its entry, but the budget never refuses it: each one
already needs your biometric or screen lock on the phone.

## Set up the passkey

```bash
akdbx approver enroll
```

The command prints a private link that works for ten minutes. Open it, confirm the change with your vault unlock passkey or master password,
then select **Create the approval passkey**. Use the passkey
of your phone or a security key, with its biometric or PIN. Do not save it in
akdbx, in the akdbx browser extension or in the AKDBX Android app: the broker
refuses a passkey that its own vault holds, because it could then approve its
own fills.

The passkey belongs to the broker's address (its host name). After a change of
address (for example `akdbx relay rotate`), set it up again. A broker address
that is an IP address cannot have a passkey.

## Approve a task

When a fill is refused, the agent runs:

```bash
akdbx approve --handle HANDLE --label 'sign in to example.com' [--minutes 60]
```

with the handle of the refused fill (repeat `--handle` for up to 32 entries).
It gives you the private link. The page names the entries (the kind, title and
group; the account and site of a login; the brand and last four digits of a
card), the task and the time. Approve only a task that you asked for: select
**Approve with your passkey** and confirm on the phone or the key. The broker
checks the passkey's signature over a one-time challenge of that page, its
address, and that you confirmed it (user verification). Then the agent fills
again. An approval lasts the minutes that it names (at most 24 hours), or
until the broker restarts. It covers each entry as the page showed it: if an
entry changes (its title, group, account, site or card), the approval no
longer covers it, and the agent asks again.

## Status and removal

`akdbx approver status` shows whether a passkey is set up, how many new entries
were filled in the last 24 hours, and the open approvals. `akdbx approver
remove` prints a private link that needs your vault unlock passkey or master password. It removes every
approval passkey of the vault, and fills then have no budget.

The passkey and the budget belong to one vault file. A broker started with
another vault has no budget until you set up a passkey for that vault, and it
keeps the setup of the first vault.

The broker keeps the passkey's public key and which entries it filled and when
(the entry IDs, no titles and no secrets) in its private state folder, beside
the [quick unlock](unlock.md) setups.
