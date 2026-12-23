# akdbx

`akdbx` is a local KeePass (`.kdbx`) autofill broker for AI agents. The broker
holds the unlocked vault. Agents search non-secret metadata, choose an opaque,
short-lived handle, and tell the broker which exact field to fill. The broker
puts the password, card number, code or address straight into that field and
returns only a receipt. The agent never receives the secret.

This npm package installs the same akdbx release that GitHub Releases
publishes, for Linux, macOS and Windows.

## Install

You need Node.js 18 or newer, and nothing else.

```sh
npm install -g akdbx
akdbx setup
```

`akdbx setup` takes you from install to a working broker. See the
[quick start](https://github.com/7bgsbm749g-boop/akdbx#quick-start-akdbx-setup).

## How the package works

akdbx is a built program. The package contains the release wheel of each
platform, and the SHA-256 that the release recorded for it. A wheel is a ZIP
archive. At the first run, the `akdbx` command checks the wheel for this
computer against that SHA-256 and unpacks its programs and the agent skill into
a private folder. It downloads nothing. Later runs start akdbx at once.

| System | Processors |
| --- | --- |
| Linux with glibc 2.17 or newer | x86-64, arm64 |
| macOS 11 or newer | Apple silicon, Intel |
| Windows 10/11 | x86-64 |

For another system, such as Linux with musl,
[build akdbx from its source](https://docs.akdbx.org/development/).

There is one fixed folder per user:

| System | Folder |
| --- | --- |
| Linux | `$XDG_DATA_HOME/akdbx/npm` (default `~/.local/share/akdbx/npm`) |
| macOS | `~/Library/Application Support/akdbx/npm` |
| Windows | `%LOCALAPPDATA%\akdbx\npm` |

Set `AKDBX_NPM_HOME` to an absolute path to use another folder.

## Update

```sh
npm install -g akdbx@latest
akdbx --version
```

The first run after an update puts the new programs in the same places. The
broker service, browser extension launchers and agent skill link that
`akdbx setup` made keep their paths. Restart a running broker to use the new
version; a restart locks the vault until you unlock it again.

Versions up to 0.102.6 installed more files into the same folder. They stay
there, because a broker service of such a version still uses them. Run
`akdbx setup` once to register the service with the new program. To go back to
such a version, remove the folder first.

## Verify

Each version is published from the akdbx release workflow with npm
provenance. Compare the wheel with the GitHub release:

```sh
npm audit signatures
gh attestation verify "$(npm root -g)/akdbx/wheels/akdbx-VERSION-py3-none-PLATFORM.whl" --repo 7bgsbm749g-boop/akdbx
```

Source, documentation and issues:
[7bgsbm749g-boop/akdbx](https://github.com/7bgsbm749g-boop/akdbx).
