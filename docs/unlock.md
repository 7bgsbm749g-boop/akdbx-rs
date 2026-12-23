# Unlock your vault

## Private unlock page

Start the broker without entering the master password locally, as above. The
broker starts locked. `status` and `search` responses provide a one-time
unlock link under your configured HTTPS origin. Open it, enter the KDBX master
password, and then use the broker normally. The page and URL are
non-cacheable, request logging is disabled, and the URL token is replaced
after a successful unlock.

Each link allows three failed authentication attempts in total (0.25.0+).
The third failure blocks the link at once, and time never expires it. While
it is blocked, `status` reports `unlock_blocked: true` without a link, and
waiting unlock notifications that opted in get an `akdbx.unlock-blocked`
event. A broker restart keeps the block. Only
`akdbx new-unlock-link --user-confirmed` replaces a blocked link, after the
user confirms that the failures were theirs; see
[Failed attempts block the link](private-pages.md#failed-attempts-block-the-link).

Linux, macOS and Windows serve the same page. [Private HTTPS pages](private-pages.md)
describes its setups:

- **Loopback HTTPS page** (`--tls-cert`, `--tls-key`): the broker serves HTTPS
  on `127.0.0.1` with your certificate. Open the link on the broker's
  computer. No Tailscale or other proxy is needed.
- **Unlock from another device** (add a Tailscale origin and `--local-port`):
  Tailscale Serve proxies the tailnet name to the loopback listener through a
  verified `https://127.0.0.1:PORT` target.
- **The akdbx relay** (`akdbx relay enable`, 0.26.0+): the page opens on any
  device at a random `https://<id>.akdbx.link` name (from 0.28.0 with no port
  in the address; brokers registered earlier used `:8443` and move by
  themselves at their next start). The relay forwards the encrypted connection
  and cannot read it; see [Unlock from the internet](unlock.md#unlock-from-the-internet).
- **Tailscale Serve Unix socket** (Linux or macOS, no TLS options): the earlier
  Linux route. The backend listens only on a Unix-domain socket in the
  broker's private runtime directory, and Tailscale Serve supplies HTTPS and
  the authenticated identity header. Windows has no such route, because
  Tailscale Serve proxies to Unix sockets only on Linux, macOS and BSD.

The CLI independently trusts that HTTPS origin; it rejects broker responses
containing an HTTP, malformed, credential-bearing, or different-origin unlock
link. Every deployment must configure the client with the intended origin
using global `--unlock-origin HTTPS_ORIGIN` (or `AKDBX_UNLOCK_ORIGIN`) before the
subcommand. On Linux, the `unlock_origin` of an isolated setup's trust file comes
before `AKDBX_UNLOCK_ORIGIN` (not for `serve`). With none of these, the CLI uses the origin of an enabled akdbx relay
(0.26.0+), then `https://localhost:9443`. The same setting configures the broker's private-page origin at startup; the built-in default is `https://localhost:9443` on every platform (before 0.23.0, Linux used a non-routable example). Existing deployments must set their current trusted origin before updating the CLI or restarting the broker. Keep real hostnames and deployment paths in private configuration, outside Git. For a broker that runs in its own
account, see [Broker in its own account](security.md#broker-in-its-own-account-linux-0730).

The master password travels inside the HTTPS connection directly to the local broker. It is never returned to the CLI or agent. Run `akdbx lock` to lock immediately and keep the broker available for a fresh private unlock.
By default the broker locks after one hour of vault inactivity. Set `serve --lock-timeout SECONDS`
or `AKDBX_LOCK_TIMEOUT` to a positive number of seconds. Successful vault operations renew the timer.
Checking broker status does not. A lock lets admitted operations finish, discards pending writes,
handles and fill targets, and keeps the saved database and paired browsers. Completed write receipts
remain available after a fresh unlock until their original expiry. Get the new link with
`akdbx status`. Unlocking the desktop leaves the vault locked. A broker restart locks the vault, except a
restart of a Linux broker in its own account, which keeps the open vault and the paired browsers (0.99.0; see
[Broker in its own account](security.md#broker-in-its-own-account-linux-0730)).

On macOS the login session reports screen lock, sleep and wake (`lock_event_sources.macos`). A macOS broker in its own
account (0.87.0) runs outside that session: `akdbx lock-watch`, which the desktop user runs, reports them to it.
On Windows the broker listens for session-lock and suspend/resume messages in its desktop session; a broker in a
Windows service (0.81.0) gets them from Windows for the sessions of the user it serves (`lock_event_sources.windows_service`).
On Linux it listens to systemd-logind through `/usr/bin/gdbus` for the user's session lock and system sleep. With `systemd-inhibit` installed and logind's
sleep-delay permission, the broker holds a bounded delay while it locks. It also locks on resume.
On Hyprland it also subscribes directly to the compositor's lock notification. Run the broker with
the desktop's `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR` and either `XDG_CURRENT_DESKTOP=Hyprland` or
`HYPRLAND_INSTANCE_SIGNATURE` for that route. Run setup from that desktop session when creating or updating the login service. The Wayland unit starts with
`graphical-session.target` and inherits the environment for each login. The systemd user manager
supplies `XDG_RUNTIME_DIR`. If standalone Hyprland does not start this target, run this command from the compositor’s login hook after configuring the session environment:

```sh
for name in WAYLAND_DISPLAY DISPLAY XAUTHORITY HYPRLAND_INSTANCE_SIGNATURE XDG_CURRENT_DESKTOP XDG_SESSION_TYPE; do
    if [ -n "$(printenv "$name")" ]; then
        systemctl --user import-environment "$name" || exit 1
    else
        systemctl --user unset-environment "$name" || exit 1
    fi
done
systemctl --user start akdbx.service
```

For a standalone session that keeps its systemd user manager after logout, run
`systemctl --user stop akdbx.service` from its logout hook.
The `lock_event_sources` field in `akdbx status` shows which listeners are ready. For logind, `signals-only` means the broker receives
events without a confirmed sleep delay.
For a locker that reports neither event, configure its lock hook to run `akdbx lock`.

Key-file databases are supported with `serve DB --keyfile KEY`, or without it by choosing the key file on the private unlock page, which keeps it in memory only. A hardware key (HMAC-SHA1 challenge-response on USB, a smart card or NFC: YubiKey, OnlyKey, Nitrokey 3 and others) unlocks on the same page with a touch, through a key on the broker's computer or through the akdbx extension on the browsing computer. Vaults with no master password are supported. See [Key file and hardware key](private-pages.md#key-file-and-hardware-key). After one unlock, a FIDO2 security key or a passkey can unlock with a touch instead of the master password; see [Unlock with a security key or passkey](private-pages.md#unlock-with-a-security-key-or-passkey). Only the page after a master-password unlock offers that setup (for a vault with no master password, an unlock with all the keys that the vault needs, one of them brought by the page): to add a backup key, unlock with the master password (0.68.0; before, the page after a security-key unlock offered it too). If a key that can replace the master password does not fit your threat model, select **Do not show security key setup again** on the **Vault unlocked** page (0.68.0). The broker keeps that choice after locks, restarts and new releases. To set up a key later, select **Show security key setup after this unlock** on the unlock page and unlock with the master password. Ctrl-C stops the broker and removes its socket. Explicit password writes and merges can modify the database; ordinary unlock, search and fill remain read-only.

## Unlock from the internet

Linux, macOS and Windows have the same choices. In order of recommendation:

1. **Local only**: the loopback HTTPS page on the broker's computer.
2. **A private proxy** such as Tailscale Serve: only your tailnet can reach the
   page. This is the most secure remote option; use it first.
3. **The akdbx relay** (0.26.0+): one command and no open port, router change
   or VPN. The relay forwards the encrypted connection; TLS ends in the broker
   with a key that never leaves it, so the relay cannot read the master
   password. Trust point: the relay operator controls the `akdbx.link` DNS
   and could get a second certificate for your broker's name, which the
   public Certificate Transparency logs would show.
4. **Another public tunnel that does not decrypt traffic**, such as Tailscale
   Funnel: available, but not recommended. On Linux it needs the loopback
   HTTPS page, not the Unix-socket route.
5. **A proxy that decrypts HTTPS**, such as Cloudflare Tunnel: STRONGLY
   DISCOURAGED. The proxy operator can read the master password.

The relay setup:

```sh
akdbx relay enable                     # register, get the certificate, save it privately
akdbx serve /absolute/path/to/passwords.kdbx   # no --unlock-origin, --tls-cert, --tls-key or --local-port
akdbx relay status                     # name, origin, certificate expiry, connected; never the secret
akdbx relay rotate                     # 0.29.0: a new name and certificate; stop the broker first
akdbx relay disable [--forget]         # stop using it (keep the files, or delete them)
```

`serve` then opens the private pages at the broker's relay origin, keeps one
connection to the relay, renews the certificate, and loads the new one without
a restart. Every akdbx command uses the relay origin by itself; an explicit
`--unlock-origin` or `AKDBX_UNLOCK_ORIGIN` still wins, except for
`serve --relay`, which ignores `AKDBX_UNLOCK_ORIGIN` and refuses another
`--unlock-origin`. In an isolated setup (Linux, or Windows from 0.79.0), the trust file comes before
`AKDBX_UNLOCK_ORIGIN` (not before `--unlock-origin`); the relay settings then
belong to the broker's account, `akdbx relay status` shows only the running
broker's relay state, and the other `akdbx relay` commands run as that account.
After `akdbx relay rotate` or another origin change, the administrator writes
the new origin into `unlock_origin` of the trust file; `akdbx status` of the
desktop user then shows the new unlock link again.

On a public route (3, 4 or 5), anyone on the internet can reach the page: the
secret link and the three-attempt block are the only protections.
[Unlock from the internet](private-pages.md#unlock-from-the-internet) has
the details and the relay's files and checks.
