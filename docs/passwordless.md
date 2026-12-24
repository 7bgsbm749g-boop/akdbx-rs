# Passwordless accounts

## Passkey-only accounts (0.96.0)

`create-passwordless-entry --title TITLE --username ACCOUNT --url SITE --group GROUP
--auth-method passkey` saves an account whose only sign-in is a passkey (no
password, no SSO provider, no emailed code). The entry has an empty Password
field, `akdbx.passwordless: "v1"` and `akdbx.auth-method: "passkey"`; search
returns `passwordless: true` and `auth_method: "passkey"`. Password and login
fills, password updates and generation refuse it; username-only fill works.
Register the passkey into it with `pin-passkey --mode create`, then
`passkey-result` and `commit-passkey --site-accepted` (the first commit needs no
`--replace`); sign in with `pin-passkey --mode get`. See [passkeys](passkeys.md).
Require `passkey` in `passwordless_auth_methods` (broker 0.96.0+); the CLI checks
it before it sends, and an older broker refuses the method and saves nothing.

## Passwordless email-code identity records (0.9.1)

`create-passwordless-entry --title TITLE --username ACCOUNT --url SITE --group GROUP
--auth-method email_code` saves an authorized account verified through the site's
native emailed-code sign-in. It saves an empty Password field, not the one-time
code. It neither labels the account as SSO nor creates/copies a password.
Require CLI/broker 0.9.1 or newer, `passwordless_identity_supported: true`, integer
`passwordless_identity_protocol: 1`, and `email_code` in
`passwordless_auth_methods`. The CLI checks these capabilities before dispatch;
an older running broker is refused even if new CLI help is present.

This separate action reuses SSO's metadata validation, duplicate checks,
verified encrypted persistence, backups and recovery rules. The entry has
`akdbx.passwordless: "v1"` and `akdbx.auth-method: "email_code"`; search returns
`passwordless: true` and `auth_method: "email_code"`. Password/login fills and
password updates/generation refuse it. Username-only fill still requires the
existing fresh target pin. Empty or incomplete managed markers fail closed.
Google/GitHub remain on the unchanged SSO protocol 1 and `create-sso-entry`.
See [email-code save and parent activation](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/password-writes.md#passwordless-email-code-identity-records-091).

## Passwordless SSO identity records (0.8.1)

`create-sso-entry --title TITLE --username ACCOUNT --url SITE --group GROUP
--auth-method google` saves an explicitly authorized Google SSO account with
an empty Password field and clear provider/no-separate-password markers.
`--auth-method github` is also supported, and from 0.61.9 `--auth-method apple`
(Sign in with Apple; an older broker refuses it before the CLI sends). From
0.61.9, `edit-entry --auth-method PROVIDER -- HANDLE`
(`sso_auth_method_edit_protocol: 1`) moves an entry that `create-sso-entry`
saved to another SSO provider; it refuses ordinary logins and email-code entries. It never generates, copies, accepts
or exports a password, opens a password form, or types credentials. Require
CLI/broker 0.8.1 or newer, `sso_identity_supported: true`, integer
`sso_identity_protocol: 1` and the selected provider in `sso_auth_methods`.
The CLI checks the running broker before dispatch. Existing group selection,
same-origin/account duplicate checks, write safety, conflicts, recovery refusal,
verified encrypted persistence and backups are reused. Search reports provider
and passwordless flags; login/password fills and password writes refuse these
records, while username-only fill remains available. The ordinary chosen-
password workflow below still requires private confirmation and a nonempty
password. Read [the exact SSO workflow and activation requirements](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/password-writes.md#passwordless-sso-identity-records-081).
