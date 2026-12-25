# Password writes (0.2.0)

`akdbx --version` reports the CLI version. Broker `status` reports its own
`version`, `writes_available` and `recovery_required`; require an unlocked,
write-capable broker version 0.12.0 or newer before changing a website password.
Password fills also require integer `password_fill_protocol: 1`,
`password_fill_delivery: "chromium-password-dom-v1"`, and
`password_browser_configured: true` in the running broker's status.

- `create-entry` or `create-entry --title TITLE --username ACCOUNT --url SITE --group GROUP`
- `update-password SEARCH_HANDLE --title TITLE --username ACCOUNT --url SITE --group GROUP`
- `generate-password SEARCH_HANDLE --title TITLE --username ACCOUNT --url SITE --group GROUP [--length 24] [--symbols '!@#$%*-_+=?'] [--single-field]`
- `fill-generated --target-url VERIFIED_RESET_URL --target TARGET_FROM_FRESH_PIN -- SINGLE_USE_FILL_HANDLE`
- `commit-password --site-accepted -- WRITE_HANDLE`
- `write-status -- WRITE_HANDLE`
- `cancel-write -- WRITE_HANDLE`
- `subscribe-write WRITE_HANDLE --webhook-url-file FILE` (0.53.0): one event when a private page has a result

Put options before `--` and the returned handle after it. This also accepts
opaque handles from older running brokers that start with `-`.

Update/generation requires all exact search metadata and consumes the fresh
search handle. Creation checks the destination group and rejects duplicate
site/accounts. Create/update returns a private confirmation page where the user
reviews metadata and enters/repeats a chosen password; secrets never pass
through the CLI. With `blank_entry_protocol: 1`, run `create-entry` without
options to let the user enter the title, choose an existing vault group (the top
level by default), then enter the username, password (once) and an optional site URL on the private page (`x.com`
is saved as `https://x.com/`; with no site, `add-url --cross-site` and the
user's approval set the first one later). That page works 15 minutes by default;
`create-entry` and `update-password` take `--valid-minutes N` (1 to 30). Supply all four options for a
prefilled, read-only destination review. Generated reset passwords remain in broker memory: two
single-use references fill password and confirmation fields on the verified
broker desktop, then explicit site acceptance permits saving the same secret.
With `--single-field` (0.31.0+, status `generated_single_field: true`), a form
with one new-password field and no confirmation field gets one `password`
reference, and the commit needs that one fill plus site acceptance.
Generated resets require the entry and asserted target URLs to use ASCII HTTPS
spelling (punycode for internationalized hosts). The target origin must be the
entry's main URL origin or, from 0.31.2 (status `generated_additional_urls:
true`), one of its exact additional URL origins; a new entry has only its main
URL. The pinned field document must have exactly the target origin.
No operation exports, shows, logs or copies passwords.

Writes expire after five minutes and vanish on restart. Site rejection requires
cancellation, not a vault overwrite. Saves serialize against fills/searches,
check on-disk conflicts, preserve history and unrelated vault data, verify the
encrypted candidate, retain mode-0600 encrypted backups and replace atomically.
Failed or uncertain saves never return success. Successful writes become
immediately searchable/fillable and invalidate previous selection handles.
The advisory disk lock does not constrain uncooperative external editors;
arrange exclusive vault editing during saves.

See [password workflows and recovery](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/password-writes.md)
for reset coordination, policy constraints, focus/origin checks, cancellation,
conflicts, backup recovery and activation. Installing new code does not replace
a running broker: coordinate restart and private re-unlock with its owner after
any live interaction ends.
