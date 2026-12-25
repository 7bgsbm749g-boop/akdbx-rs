# AKDBX documentation

![AKDBX [RUST EDITION] — AUTOMATE EVERYTHING](akdbx.svg)

`akdbx` is a local KeePass (`.kdbx`) autofill broker for AI agents. The broker
holds the unlocked vault. Agents search non-secret metadata, choose an opaque,
short-lived handle, and tell the broker which exact field to fill. The broker
puts the password, card number, code or address straight into that field and
returns only a receipt. The agent never receives the secret.

[Quick start :material-arrow-right:](quick-start.md){ .md-button .md-button--primary }
[How it works](how-it-works.md){ .md-button }

## Features

It covers logins (including SSO and emailed-code accounts), authenticator
codes, payment cards, addresses, password changes and generated passwords,
secrets that a site shows once, and merging encrypted vaults.

## Install and update

Source and issue tracker: [7bgsbm749g-boop/akdbx-rs](https://github.com/7bgsbm749g-boop/akdbx-rs).
Releases are on [GitHub Releases](https://github.com/7bgsbm749g-boop/akdbx-rs/releases):
one wheel for each platform (Linux and macOS on x86-64 and arm64, Windows on
x86-64), with `SHA256SUMS` and a build-provenance attestation. A wheel holds
the built programs, so akdbx needs no Python to run. Each release is also on
[npm](https://www.npmjs.com/package/akdbx) (`npm install -g akdbx`). See
[Releasing akdbx](releasing.md) to cut a release or upgrade a broker.

## Android

**Android 14 and later (0.76.0+).** [AKDBX for Android](android-provider.md)
can create and use passkeys and fill saved logins and authenticator codes.
From 0.77.1, apps that use Android Credential Manager can also use passkeys
in an embedded WebView when the website verifies the app and signing certificate.
Keep the database on a paired broker or use an encrypted KDBX on the device.
This is a user-facing Android credential provider. The existing
`akdbx android` device controls still work independently.

## Platform support

**What works where:** the [support matrix](support-matrix.md) lists every
operation for each fill route (window pin, native field, CDP, extension,
Android) on Linux X11, Linux Wayland, Windows and macOS, with the release that
shipped it, the CI job that proves it, and the reason for each gap.
