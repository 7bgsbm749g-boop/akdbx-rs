# Quick start: akdbx setup

Install akdbx, then run one guided command (0.27.0+; also available on macOS
from 0.49.0):

```sh
npm install -g akdbx
akdbx setup
```

akdbx is a built program for Linux (x86-64 and arm64, glibc 2.17 or newer), macOS 11
or newer (Apple silicon and Intel) and Windows 10/11 (x86-64). Choose one way to
install it:

| Way | Command | Needs |
| --- | --- | --- |
| [npm](https://www.npmjs.com/package/akdbx) | `npm install -g akdbx` | Node.js 18 or newer. The package holds the release wheels, and its first run unpacks the programs of your platform into a private folder; see [npm/README.md](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/npm/README.md) |
| pipx, uv or pip | `pipx install ./WHEEL`, `uv tool install ./WHEEL` or `pip install ./WHEEL` with the wheel of your platform from the [release](https://github.com/7bgsbm749g-boop/akdbx-rs/releases) | A Python with that tool for the installation only: the wheel holds built programs and has no Python dependencies |
| Source | `cargo build --release --workspace` in a checkout, then `target/release/akdbx` | Rust and a C compiler; see [Development](development.md) |

Keep the three programs `akdbx`, `akdbx-browser-import` and
`akdbx-extension-host` in one folder: the two small ones start the `akdbx`
beside them.

It asks a few questions with defaults and takes you from install to a working
broker. The broker is the only required part; every other stage is optional
and can be skipped (`--skip STAGE`):

1. **System check**: the desktop (Linux X11/Wayland, macOS or Windows), and optional
   tools (mkcert, Tailscale, Chromium browsers). It
   reports gaps and installs no system software.
2. **Vault**: your existing `.kdbx` file and key file, checked with the
   broker's own path and permission rules. Setup never creates, copies, opens
   or reads the vault, and never asks for the master password.
3. **Local page**: the certificate for the private HTTPS page. Setup checks an
   existing pair, or issues one with mkcert after you ran `mkcert -install`
   yourself (that command changes which certificates your computer trusts).
4. **Access**: local only; a private proxy such as Tailscale Serve
   (recommended for remote use; setup prints the `tailscale serve` command
   and never inspects or changes Tailscale); the akdbx relay (`akdbx relay enable`);
   another public tunnel that does not decrypt (instructions only); or a proxy
   that decrypts HTTPS, which setup warns about and does not configure. See
   [Unlock from the internet](unlock.md#unlock-from-the-internet).
5. **Start at login**: a systemd user service on Linux, a macOS LaunchAgent, or a logon
   task on Windows. Setup checks the selected RPC endpoint before it starts the service. Use the same
   socket as any broker that already serves this vault. The service runs
   `akdbx serve --no-print-unlock-link`, so the journal or task output never
   keeps the unlock link: run `akdbx status` to get it.
6. **Fill route**: the browser extension (`akdbx extension install` and
   `build`; the build is the same generic extension for every user, and the
   popup asks you once to confirm the broker address that setup prints)
   and/or the CDP route (Linux and Windows; on macOS, setup refuses
   `--cdp-profile` and CDP is set up by hand).
7. **Optional features**: the authenticator capture host, unlock notifications
   and merge.
8. **Agent skill**: links `~/.claude/skills/akdbx` and `~/.codex/skills/akdbx`
   to the installed skill (a junction on Windows). It never replaces an
   existing folder or a different link.
9. **Final check**: `status`, the private unlock link if the vault is locked,
   and what remains for you.

Each stage detects what is already done and shows each change before it makes
it, so you can run setup again at any time. Every answer is also a flag.
`--yes` never asks, and only the flags of that run select a change: start at
login, the relay, browsers, a CDP profile, the capture host and the skill link.
Your earlier answers give only values such as paths and ports. `--dry-run` changes nothing, and `--json` prints a summary for
scripts and agents:

```sh
akdbx setup --yes --json --vault ~/vaults/passwords.kdbx --create-cert \
  --access tailscale --start-at-login --browser chrome --link-skill
```

Setup saves its answers (paths and choices, never a secret) in a private file:
`~/.config/akdbx/setup.json` on Linux and macOS, `%LOCALAPPDATA%\akdbx\setup.json` on
Windows. `akdbx setup --help` lists every flag.
