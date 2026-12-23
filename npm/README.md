# akdbx

`akdbx` is a local KeePass (`.kdbx`) autofill broker for AI agents. The broker
holds the unlocked vault. Agents search non-secret metadata, choose an opaque,
short-lived handle, and tell the broker which exact field to fill. The broker
puts the password, card number, code or address straight into that field and
returns only a receipt. The agent never receives the secret.

This npm package installs the same akdbx release that GitHub Releases
publishes, for Linux, macOS and Windows.

## Install

You need Node.js 18 or newer and Python 3.11 or newer with the `venv` module
(on Debian and Ubuntu: `sudo apt install python3 python3-venv`). On Intel Macs,
install the Xcode Command Line Tools, Rust and OpenSSL 3 before the first run.
[macOS installation](https://github.com/7bgsbm749g-boop/akdbx/blob/main/docs/macos.md#install-and-run).

```sh
npm install -g akdbx
akdbx setup
```

`akdbx setup` takes you from install to a working broker. See the
[quick start](https://github.com/7bgsbm749g-boop/akdbx#quick-start-akdbx-setup).

## How the package works

akdbx is a Python program. The package contains the release wheel and the
SHA-256 that the release recorded for it. At the first run, the `akdbx`
command makes a private Python virtual environment, checks the wheel against
that SHA-256, and installs it with pip (pip downloads the Python dependencies
from PyPI). Later runs start akdbx at once.

The environment is in one fixed folder per user:

| System | Folder |
| --- | --- |
| Linux | `$XDG_DATA_HOME/akdbx/npm` (default `~/.local/share/akdbx/npm`) |
| macOS | `~/Library/Application Support/akdbx/npm` |
| Windows | `%LOCALAPPDATA%\akdbx\npm` |

Set `AKDBX_NPM_HOME` to an absolute path to use another folder, and
`AKDBX_PYTHON` to choose the Python that makes the environment.

## Update

```sh
npm install -g akdbx@latest
akdbx --version
```

The first run after an update installs the new wheel into the same
environment. The broker service, browser extension launchers and agent skill
link that `akdbx setup` made keep their paths. Restart a running broker to use
the new version; a restart locks the vault until you unlock it again.

## Verify

Each version is published from the akdbx release workflow with npm
provenance. Compare the wheel with the GitHub release:

```sh
npm audit signatures
gh attestation verify "$(npm root -g)/akdbx/python/akdbx-VERSION-py3-none-any.whl" --repo 7bgsbm749g-boop/akdbx
```

Source, documentation and issues:
[7bgsbm749g-boop/akdbx](https://github.com/7bgsbm749g-boop/akdbx).
