# Private HTTPS pages

The broker starts locked. The user unlocks it on a private HTTPS page, and
uses the same page to save passwords, authenticators, cards and identities.
The master password and other secrets go only into that page, never into chat,
the CLI, arguments or the environment.

Linux, macOS and Windows serve this page the same way: the broker terminates HTTPS
itself on `127.0.0.1`. Linux also keeps its earlier Tailscale Serve
Unix-socket route for existing deployments.

| Route | Platforms | Where the page opens | Setup |
| --- | --- | --- | --- |
| [Loopback HTTPS page](#loopback-https-page) | macOS, Linux (0.23.0+), Windows | The broker's computer | A certificate and private key |
| [Unlock from another device](#unlock-from-another-device) | macOS, Linux (0.23.0+), Windows (0.22.0+) | Any device in your tailnet, including the broker's computer | The loopback page, plus Tailscale Serve to a verified `https://127.0.0.1:PORT` target |
| [Tailscale Serve Unix socket](#tailscale-serve-unix-socket-linux-and-macos) | Linux and macOS | Any device in your tailnet | Tailscale Serve to the broker's Unix socket; no certificate |
| [The akdbx relay](#the-akdbx-relay) | Linux, macOS, Windows | Any device | `akdbx relay enable`; no certificate, port or proxy to set up |
| [Unlock from the internet](#unlock-from-the-internet) | Linux, macOS, Windows | Any device | The loopback page, plus a public route; read the section before you choose one |

Every route has the same limit on failed attempts: see
[Failed attempts block the link](#failed-attempts-block-the-link).
Every route also takes a key file and a hardware key on the page, and a vault
with no master password: see [Key file and hardware key](#key-file-and-hardware-key).
After one unlock, a security key or a passkey can unlock with a touch: see
[Unlock with a security key or passkey](#unlock-with-a-security-key-or-passkey).

On every route, a page's form must reach the broker whole within 15 seconds.
After that the broker has up to two minutes for its own work, such as the wait
for the vault, the key check and the encrypted save (0.65.1). On a busy computer the page then still
shows the saved result, not "not confirmed".

A page that loses the reply to its form asks the broker for the result again
(0.67.1). This happens when the network drops, when a proxy or the relay ends the
connection, or when the broker's work takes longer than its two minutes. The page
script sends a random request ID with each form (`X-Akdbx-Request`), and the
broker keeps its reply to that request for 10 minutes, in memory only. The page
then asks with its own link and the same ID (`X-Akdbx-Result`) and shows the
real result: the saved, approved, paired or unlocked page, or the broker's
refusal. While the work still runs, the broker holds each ask for up to 10
seconds, and the page asks again. If the request stopped before any work (its
form did not arrive whole, or its deadline ended first), the page says that
nothing changed. The page says that the result is not confirmed only when the
broker cannot say: it never got the request, it restarted, or the page cannot
reach it for a minute after its last answer (0.69.0: never later). A kept reply
is bound to its page link, route and caller, and to an ID that only the page
knows. This applies to the unlock page, the save pages (password,
authenticator, card, identity), the approval pages (`/url`, `/processor`,
`/app`), the extension pairing page and, from 0.69.0, the security key buttons
of the **Vault unlocked** page and the authenticator import page. The broker
keeps a reply only for a request whose link token it issued and that can still
do work (a save that is done or cancelled keeps no new reply), so requests with
made-up or spent tokens cannot push real replies out of its store (0.69.0). A save form that the broker cannot read (400) says that nothing
was saved and keeps the page usable.

`akdbx setup` (0.27.0+) sets up the loopback page and one access route in
the order of [Unlock from the internet](#unlock-from-the-internet). It checks
the certificate with the broker's own load and requires the host name that
the route needs (`localhost` or `127.0.0.1` for a loopback origin, `127.0.0.1`
behind Tailscale). It issues a certificate with mkcert only after you ran
`mkcert -install`, runs `akdbx relay enable` for the relay, and does not
configure a proxy that decrypts HTTPS. It never inspects or changes
Tailscale: from the tailnet name and port (or an explicit origin) it prints
the exact `tailscale serve --bg --https=PORT https://127.0.0.1:LOCALPORT`
command (or the Funnel commands) for you to run, and the check:
`tailscale serve status` must show that mapping, marked tailnet only, and no
Funnel. The access stage stays `todo`; the broker itself works on loopback,
so the login stage still runs.

For a broker that runs as a service (a systemd unit, a logon task, any
supervisor that keeps its output in a log), start it with
`akdbx serve --no-print-unlock-link`. It then prints only that the vault is
locked; get the private link with `akdbx status`. This is the recommended
setting for every service: a log such as the systemd journal keeps the link's
secret token. The units and tasks that `akdbx setup` writes use it.

`--tls-cert` and `--tls-key` select the loopback HTTPS page. An enabled
[akdbx relay](#the-akdbx-relay) selects the same page with the relay's
certificate. Without either, Linux uses the Unix-socket route and Windows
refuses to start.

## Loopback HTTPS page

The broker listens on `127.0.0.1` only, never on the LAN or tailnet, and
serves only HTTPS (TLS 1.2 or newer). It needs a certificate that the browser
trusts for `localhost` or `127.0.0.1`, and the unencrypted PEM private key of
that certificate. A local development CA such as
[mkcert](https://github.com/FiloSottile/mkcert) can issue it. mkcert is a setup
tool, not a runtime dependency; a certificate from your own trusted CA also
works.

Linux:

```bash
mkcert -install
umask 077
mkdir -p ~/.config/akdbx/tls
mkcert -cert-file ~/.config/akdbx/tls/localhost.pem \
  -key-file ~/.config/akdbx/tls/localhost-key.pem localhost 127.0.0.1

export AKDBX_UNLOCK_ORIGIN=https://localhost:9443
akdbx serve /absolute/path/to/passwords.kdbx \
  --tls-cert ~/.config/akdbx/tls/localhost.pem \
  --tls-key ~/.config/akdbx/tls/localhost-key.pem
```

Windows (PowerShell, in the private folder from
[Install and prepare private files](windows.md#install-and-prepare-private-files)):

```powershell
mkcert -install
mkcert -cert-file "$private\localhost.pem" -key-file "$private\localhost-key.pem" localhost 127.0.0.1

$env:AKDBX_UNLOCK_ORIGIN = 'https://localhost:9443'
akdbx serve "$private\synthetic.kdbx" `
  --tls-cert "$private\localhost.pem" --tls-key "$private\localhost-key.pem"
```

`mkcert -install` changes which certificates the browser and the computer
trust. It is a user setup step. Keep the CA private key (`rootCA-key.pem` in
`mkcert -CAROOT`) private. On Linux, Chrome and Firefox read the CA from their
own NSS store, which mkcert fills only when `certutil` (package `libnss3-tools`
or `nss-tools`) is installed.

Rules for both platforms:

- The origin is `https://localhost:PORT` or `https://127.0.0.1:PORT`, with a
  port from 1024 to 65535. `https://localhost:9443` is the default. The
  certificate must match its host name. The same origin must be set for every
  CLI command (global `--unlock-origin` or `AKDBX_UNLOCK_ORIGIN`). The browser
  extension (0.19.0+) holds no origin: confirm this one in its popup on first
  use.
- The private key must be readable by the broker's user only. Linux requires a
  regular file that this user owns with mode `0600` or stricter, opened
  without following a symbolic link. Windows requires a restrictive DACL on a
  trusted local NTFS path. An encrypted key is refused rather than prompting.
- The page accepts a request only when its `Host` header is the configured
  origin's host and port, and its `Origin` header, if present, is the
  configured origin. It trusts no proxy identity header such as
  `Tailscale-User-Login`, because any local process can send headers to a
  loopback port. The one-time URL token protects the page. It allows three
  failed attempts in total and is replaced after a successful unlock.
- No other process can share the port while the broker runs. When the broker
  stops, another local user can take the port, but cannot show a page that the
  browser trusts without the private key. Do not bypass certificate warnings
  or use HTTP.

The broker prints the private link when it starts, and `status` returns it
while the vault is locked. Open it in a browser on the broker's computer.

The browser native host that captures an authenticator setup QR does not use
this listener. On Windows it uses a capture pipe. On Linux the broker also
opens its private Unix unlock socket (`akdbx-unlock.sock` beside the broker
socket, `agentic-kdbx-unlock.sock` beside a legacy `agentic-kdbx.sock`, or
`--unlock-socket`), which on this route answers only the native
host's capture request from the same user. It serves no page and cannot
unlock the vault. Register the native host with that socket on both Linux
routes. On macOS register the capture socket `~/Library/Application Support/akdbx/run/u`
for the default broker. See [private import](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/private-import.md).

## Unlock from another device

Tailscale Serve on the broker's computer can proxy its tailnet HTTPS name to
the loopback listener. The page then opens on any device in your tailnet. The
listener still binds `127.0.0.1` only.

1. Install Tailscale and enable HTTPS certificates for the tailnet. Find the
   computer's name, for example `node.tailnet.ts.net`.
2. Make the Tailscale service trust the CA that issued the broker's
   certificate. Tailscale checks the backend certificate against the
   computer's trusted roots, not the browser's.
   - **Linux:** `mkcert -install` already adds the CA to the system trust
     store. `tailscaled` reads that store once when it starts, so restart it:
     `sudo systemctl restart tailscaled`. The restart briefly drops tailnet
     connections, including an SSH session over Tailscale. Without mkcert,
     add the CA to the system store (on Debian and Ubuntu, copy it to
     `/usr/local/share/ca-certificates/NAME.crt` and run
     `sudo update-ca-certificates`) and then restart `tailscaled`.
   - **Windows:** Tailscale runs as SYSTEM and does not read your user
     certificate store. Import the CA into the computer's trusted roots as
     [docs/windows.md](windows.md#unlock-from-another-device) describes.
3. Pick a free loopback port for the broker, for example `9444`. Proxy a
   tailnet HTTPS port to it with a **verified** `https://` target:

   ```sh
   tailscale serve --bg --https=9443 https://127.0.0.1:9444
   ```

   On Linux, run this as root or as the Tailscale operator user. Tailscale
   Serve then checks the broker's certificate for `127.0.0.1` on every
   connection. Never use an `https+insecure://` or `http://` target. The Serve
   proxy stays configured when the broker stops, and another local user can
   then take the free port. With a verified target, Serve refuses that
   listener, because it has no certificate from your CA. With an unverified
   target, Serve would show that user's fake unlock page at your trusted
   tailnet name, and could collect the master password.
4. Start the broker with the Tailscale origin and the loopback port. Use the
   same origin for every CLI command, and confirm it in the extension popup
   on first use:

   ```bash
   export AKDBX_UNLOCK_ORIGIN=https://node.tailnet.ts.net:9443
   akdbx serve /absolute/path/to/passwords.kdbx --local-port 9444 \
     --tls-cert ~/.config/akdbx/tls/localhost.pem \
     --tls-key ~/.config/akdbx/tls/localhost-key.pem
   ```

   On Windows, use the same options with `akdbx.exe`.

The broker then gives links on the Tailscale origin. Tailscale Serve keeps the
browser's `Host` and `Origin`, and the page accepts only the configured
origin. A remote origin must be a DNS name, not an IP address, and needs
`--local-port` from 1024 to 65535. A loopback origin keeps its own port and
needs no `--local-port`. Limit access to the Serve port with tailnet access
controls. `tailscale funnel` publishes the page to the internet instead: read
[Unlock from the internet](#unlock-from-the-internet) before you use it.
To stop remote unlock, remove the proxy with `tailscale serve --https=9443 off`.

## Unlock from the internet

Choose the route that exposes the page to the fewest people. Linux, macOS and
Windows have the same choices, in this order of recommendation:

1. **Local only** (most secure). Use the [loopback HTTPS page](#loopback-https-page)
   and open the link on the broker's computer. Nothing outside that computer
   can reach the page.
2. **A private proxy** such as [Tailscale Serve](#unlock-from-another-device)
   (the most secure remote option; recommended first). Only devices in your
   tailnet can reach the page, and tailnet access controls can limit them
   further. TLS ends on the broker's computer, so no third party sees the
   password.
3. **The akdbx relay** (0.26.0+): one command, no open port, no router change
   and no VPN. The relay forwards the encrypted connection; TLS ends in the
   broker, with a key that never leaves the broker's computer, so the relay
   cannot read the master password. Anyone on the internet can reach the page.
   See [The akdbx relay](#the-akdbx-relay) for the setup and its one trust
   point.
4. **Another public tunnel that does not decrypt the traffic** (available, not
   recommended), such as Tailscale Funnel. Funnel publishes the page at the
   computer's tailnet name to the whole internet. The Funnel relays pass the
   TLS connection through without decrypting it; TLS still ends on the
   broker's computer. Use the loopback page with a verified target, the same
   way as Serve. Funnel accepts only ports 443, 8443 and 10000:

   ```sh
   tailscale funnel --bg --https=8443 https://127.0.0.1:9444
   export AKDBX_UNLOCK_ORIGIN=https://node.tailnet.ts.net:8443
   ```

   Then start the broker with `--local-port 9444` and the TLS options, as in
   [Unlock from another device](#unlock-from-another-device). The Linux
   [Unix-socket route](#tailscale-serve-unix-socket-linux-and-macos) does not work
   through Funnel: Funnel sends no tailnet identity header, so the page
   refuses every request. Remove the route with
   `tailscale funnel --https=8443 off`.
5. **Proxies that decrypt HTTPS** (STRONGLY DISCOURAGED). Services such as
   Cloudflare Tunnel end TLS on the provider's servers and open a new
   connection to your computer. The proxy operator, and anyone who controls
   that proxy, can read the master password and every secret you enter on the
   page. Do not use them for akdbx.

On a public route (3, 4 or 5), anyone on the internet can reach the page.
Only two things protect the vault there: the secret token in the link, and
the [three-attempt block](#failed-attempts-block-the-link). Keep the link
private, and use a strong master password. Stop the public route when you do
not need it. Private save pages (passwords, authenticators, cards, identities)
and the extension pairing page are reachable on the same route and are
protected by their own secret links.

### The akdbx relay

The relay at `relay.akdbx.link` gives the broker a random public name such as
`https://k3x7q2mbn5vd.akdbx.link`. A browser that opens that name connects
to the relay, and the relay passes the connection, still encrypted, to the
broker through a WebSocket that the broker opened. The broker answers with its
own certificate for that name, from a key that only the broker has. The relay
sees the name and encrypted bytes, never the page or the password.

```
phone --TLS for <id>.akdbx.link--> relay :443 (reads the name only)
      --encrypted bytes over the broker's WebSocket--> broker
      --> the broker's own HTTPS page on 127.0.0.1 (TLS ends here)
```

Set it up once (Linux, macOS and Windows, the same commands):

```sh
akdbx relay enable
akdbx serve /absolute/path/to/passwords.kdbx
```

`relay enable` registers the broker, creates an ECDSA P-256 key and a
certificate request for the broker's name only, gets the certificate from
Let's Encrypt through the relay, and saves everything in a private folder. It
prints the broker's public origin and what to do next. Run it again to finish
an interrupted setup; it keeps the same name. `--relay URL` selects another
relay (default `https://relay.akdbx.link`). A broker registered with the old
default, `https://relay.akdbx.link:8443`, is registered with the same relay:
`relay enable` accepts either URL for it.

#### The relay moved from port 8443 to 443

Until 0.28.0 the relay served the pages at `https://<id>.akdbx.link:8443` and
its control API at `https://relay.akdbx.link:8443`. It now uses port 443, so
the address has no port, and it still accepts port 8443 for a while for older
brokers. A broker saves the relay URL and its public port in `relay.json`, so a
broker that registered earlier keeps the `:8443` origin until it learns the
new port. From 0.28.0 the broker learns it by itself: at each `serve` start
with the relay, and in `relay enable`, it asks the relay for this broker's
current public port and control URL (an authenticated `GET /api/v1/broker`,
with the same TLS checks, redirect refusal, size limit and timeout as the other
relay calls). It accepts the answer only when it names exactly this broker,
the port is 1 to 65535, and a control URL is HTTPS on the same host as the
saved one (only the port may differ). It then saves the change in
`relay.json` and prints it, for example `akdbx relay: relay moved the public
port from 8443 to 443`; `relay enable` shows it in `moved`, and `relay status`
in `public_port` and `broker.moved`. An older relay (HTTP 404), no network or
an answer that fails a check keeps the saved values, with one warning; the
broker still starts.

If the saved URL cannot be reached (the relay already closed the old port),
the broker asks once more at the default relay URL on the same host, and
`relay enable --relay URL` asks at that URL; the same checks apply.

After the move the origin changes, so links of the old origin stop working at
the broker's first start on the new port. A paired browser extension at version
0.3.0 or later follows the new origin by itself (see
[Browser extension trust](#browser-extension-trust)); an older extension needs
`akdbx extension build` again and a reload. Unset or update an
`AKDBX_UNLOCK_ORIGIN` or `--unlock-origin` that names the old origin.

`serve` then uses the relay by itself: the relay origin, the relay certificate
for the loopback page, and a free loopback port. Do not give `--tls-cert`,
`--tls-key` or `--local-port` with the relay; `serve` refuses them. `serve
--relay` requires the relay and refuses to start without it. The broker opens
one control WebSocket to the relay, reconnects after a failure (1 s, doubling
to 60 s, with jitter), and opens one WebSocket per browser connection. It
renews the certificate when less than a third of its lifetime is left, and
loads the new certificate without a restart; open connections are not
dropped. Only one broker can use a relay registration at a time: it holds the
lock file `.relay.lock` in the relay folder open while it runs (Linux: an
exclusive `flock`; Windows: share mode 0, which every logon session sees).

Every akdbx command finds the relay origin by itself, so you do not copy it.
The CLI and `serve` choose the trusted origin in this order:

1. `--unlock-origin` (before the subcommand);
2. `AKDBX_UNLOCK_ORIGIN`;
3. the origin of an enabled relay (`akdbx relay enable`) whose files pass the
   private-file checks;
4. `https://localhost:9443`.

So an `AKDBX_UNLOCK_ORIGIN` that you set for Tailscale keeps the broker on
Tailscale even with the relay enabled; `relay enable` and `relay status` warn
about it. Unset it to use the relay. `serve --relay` is the exception: it
always uses the relay origin, ignores `AKDBX_UNLOCK_ORIGIN`, and refuses an
`--unlock-origin` (or `--unlock-url`) that names another origin. The units and
tasks that `akdbx setup` writes for the relay use `serve --relay`, so an
inherited variable cannot change them; setup warns when the variable names
another origin, because the other commands still use it.

```sh
akdbx relay status            # name, origin, certificate expiry, running broker's relay state; no secret
akdbx relay disable           # use no relay from the next broker start; files are kept
akdbx relay enable            # use it again, with the same name
akdbx relay rotate            # register a new name and certificate (stop the broker first)
akdbx relay disable --forget  # also delete the name, secret, key and certificate
```

Restart a running broker after `disable` to stop using the relay. A running
broker's `status` has a `relay` object with `connected`, `name`, `origin`,
the certificate dates and, after a [port move](#the-relay-moved-from-port-8443-to-443)
at its start, `moved`. `relay status` asks the running broker for its relay
state and the origin of its private page with a separate, peer-checked
request that holds no private URL, so it also works after `disable`, when the
CLI already expects another origin. Its `broker.running` is `true`, `false`
(no broker listens) or `"unknown"` (a socket, peer or answer check failed;
the broker may still run). After you enable or disable the relay, a paired
browser extension at version 0.3.0 or later follows the new origin at its next
connection; an older extension needs `akdbx extension build` again and a reload.

The relay folder holds `relay.json` (relay URL, name, port, origin and the
bearer secret that authorizes this broker at the relay) and `tls.pem` (the
private key, then the certificate chain). akdbx never prints or logs the
secret or the key.

- **Linux:** `${XDG_STATE_HOME:-~/.local/state}/akdbx/relay/`, folder mode
  `0700`, files mode `0600`, below folders owned by you or root that group and
  others cannot write. Files are opened without following symbolic links.
- **Windows:** `%LOCALAPPDATA%\akdbx\relay\`, a folder and files that only this
  user and SYSTEM can open, on a local NTFS path.

If the folder or a file fails these checks, `serve` refuses to start and names
what to fix, and the CLI does not use the relay origin. akdbx never repairs the
permissions itself. `relay disable --forget` is the repair for untrusted or
malformed files: it checks only the folder, never reads the files, and deletes
`relay.json`, `tls.pem`, `rotate.json` and the lock file by name.

The broker trusts nothing that the relay sends. It checks the name, the port
and the certificate the relay returns (exactly the broker's name, and the
broker's own key), and the page keeps every check: the one-time token,
`Host` and `Origin` equal to the relay origin, and the three-attempt block. No
header from the relay counts as an identity. The WebSocket upgrades follow no
redirect (a redirect would resend the bearer secret to another address) and
accept only HTTP 101; anything else is a failed attempt with the normal
backoff. The broker reads each WebSocket frame header first and aborts the
connection before it reads a message over the protocol limits: 4 KiB on the
control connection, 256 KiB and 256 fragments on a stream.

**Trust point.** The relay operator controls the `akdbx.link` DNS zone. With
it, the operator could get a second certificate for your broker's name and
serve a fake page there. Every publicly trusted certificate is written to the
public Certificate Transparency logs, so such a certificate would be visible,
for example on [crt.sh](https://crt.sh/?q=%25.akdbx.link). Tailscale Serve
(option 2) has no such point outside your tailnet. The relay's
[source](https://github.com/7bgsbm749g-boop/akdbx-rs/tree/main/crates/relay) and [protocol](relay/PROTOCOL.md) are
public, and you can [run a relay of your own](relay/README.md).

Limits: the relay accepts a few registrations per network address each day
and a few certificates per broker each week. When a limit is reached,
`relay enable` and `relay rotate` wait for a short `retry_after` (up to five
minutes in total) and otherwise say when to try again. A failed renewal keeps the current
certificate and tries again later; `relay status` shows the error.

#### Rotate the relay name

`akdbx relay rotate` gives the broker a new public name, for example when the
old name was shared too widely. Stop the broker first: `rotate` refuses while a
broker holds `.relay.lock`, because a running broker keeps the name it started
with.

```sh
# stop the broker, then:
akdbx relay rotate
akdbx serve /absolute/path/to/passwords.kdbx   # unlock the vault on the new origin
```

`rotate` registers a new name with the saved relay (`POST /api/v1/register`),
creates a new key and gets a certificate for the new name only (the same code
and checks as `relay enable`), and then replaces `tls.pem` and `relay.json`.
It prints the new `origin`, the `previous_origin` and the certificate dates,
never the secret or the key. It keeps the enabled or disabled state. The old
name is no longer used; the relay has no call to delete it, and it expires
unused.

The new registration is saved in `rotate.json` in the relay folder before the
certificate request. If the request fails or the relay limits it, the current
name stays in use and `rotate` says when to try again; run `rotate` again to
finish, without another registration. Until then `relay enable` refuses and
`relay status` shows `rotation_pending`. Each write is a private temporary file
and a rename; after an interruption between the two writes, the next `rotate`
only finishes the switch. `relay disable --forget` also deletes `rotate.json`.

Costs of one rotation:

- one new registration and one new certificate, which count toward the
  relay's daily registration and weekly certificate limits (see Limits above);
- a new entry in the public Certificate Transparency logs, which shows the new
  name to anyone who reads the logs;
- a broker restart, which locks the vault: unlock it again on the new origin;
- links of the old origin stop working. A paired extension at 0.3.0 or later
  follows the new origin by itself; an older extension needs a rebuild and a
  reload.

## Which broker a page belongs to

Each broker serves its pages from its own origin, so two brokers (for example
a laptop and a server) can show the same kind of page. From 0.94.0, the
extension pairing page, the Android pairing page, the approval pages and the
fill approval pages show the broker's name above their title, for example
"akdbx on **DESKTOP-AB12**". The unlock page names it in its first line, and
the hardware key and passkey texts use it too. A page shows the name only when
a valid link opened it: a not-found or invalid-request page, which anyone who
knows the origin can open, names no computer.

The name is the computer name, or a codename that you set:

```sh
akdbx codename set "Laptop"   # pages show "akdbx on Laptop" at once
akdbx codename show           # shown name, codename and computer name
akdbx codename clear          # back to the computer name
```

A codename has 1 to 40 letters, numbers, punctuation marks, symbols and single
spaces, after NFC normalization. Combining marks (accents, vowel signs, the
emoji keycap) must follow a visible character, and one emoji presentation
selector may follow a visible character, as emoji pickers type it. Control,
bidi, other format (such as zero-width joiners) and separator characters are
refused, and so are invisible ones (the combining grapheme joiner, other
variation selectors, fillers and blank glyphs), so a name cannot hide text.
Pages clip the name line, so stacked marks cannot cover the page title, and
pages isolate the name from the text around it, so a right-to-left name cannot
reorder that text.

The running broker saves the codename in its own account, as `codename.json`
in its broker identity folder (see below), with the same folder and file
checks; every broker of that account shows it. So the command also works for a
broker in its own account (`akdbx isolate`, on every platform). With no broker
running, `akdbx codename` saves the file of your account, which a broker of
your account shows at its next page (an isolated broker must be running). A
broker older than 0.94.0 shows no name: the command then saves the file and
says to restart the broker. A
file that fails a check is not shown: pages fall back to the computer name, and
`akdbx codename show` and the `broker_name` field of `akdbx status` (`shown`,
`codename`, `computer_name`, and `error` when the file cannot be used) say why;
`computer_name` is `null` when the computer has no host name.
The passkey label of a quick unlock is saved when the key is set up, so a new
codename changes only labels of keys set up after it. With no computer name
(an empty host name), pages say "the broker computer".

Any client that the broker accepts can set the codename, also a process of
your desktop account when the broker runs in its own account. That gives no
access: the name is page text, never a check, and any page can copy it. The origin, which
the extension checks, and the pairing code stay the checks.

## Browser extension trust

The browser extension opens pairing and unlock links only on one trusted
origin, so a replaced native host cannot send you to a look-alike
master-password page. From extension version 0.3.0 (akdbx 0.29.0), an origin
change needs no rebuild, no reload and no approval. From fill extension 0.19.0
(akdbx 0.55.0) the extension is one generic build, the same for every
user and every release asset: `config.js` holds only its version, with no
broker address and no build ID.

1. **First use: you confirm the origin.** With no saved trust, the extension
   takes the origin that the native host's signed statement names only as a
   proposal. The popup shows that exact origin, says that this extension does
   not trust a broker address yet, and offers **Trust this address**. It opens
   no pairing or unlock page, reads nothing from that origin and seals no
   captured secret to any broker key until you click it. Confirm only your
   broker's address: `akdbx status` on the computer with the broker shows it
   as `extension_trust.origin`, and `akdbx setup` and `akdbx extension build`
   (`confirm_origin`) print it. The service worker saves the origin only if
   the native host, at that moment, still names exactly the origin you saw in
   a statement that verifies; then it binds the key (step 2). A script in the
   popup cannot confirm: the click must be a real one. A broker older than
   0.29.0 sends no statement and gets no proposal.
2. **First key, bound to HTTPS.** Each broker has a persistent identity key
   (ECDSA P-256). At each start it signs a statement with its current origin
   and a sequence number. When the extension has no stored key, it does not
   take the key from the native host alone. For a trusted origin with no key
   (just confirmed, or kept by a reset), when the native host sends the
   statement (at the connection, not only when the popup opens), the
   extension's service worker reads
   `GET <trusted origin>/.well-known/akdbx-identity` over HTTPS (no
   redirects, no cookies, no cache, a three-second limit). It stores the
   broker's public key, origin and sequence number in `chrome.storage.local`
   only when that statement verifies, names the trusted origin, and has the
   same key as the statement from the native host. If the read fails, the
   extension stores nothing new, keeps the trusted origin, and tries again at
   the next statement or popup. The popup shows the origin next to the
   pairing code: check it before you open the page.
3. **Signed changes.** When the origin changes (a relay port move, `relay
   rotate`, `relay enable` or `disable`, another `--unlock-origin`), the broker
   adds 1 to the sequence number and signs the new origin. The extension
   accepts it only when the stored key verified the signature, the key id
   matches, the sequence number is higher than the stored one, and the origin
   is an HTTPS origin with no path, query or credentials. The extension
   checks each statement when it arrives and saves the new sequence number at
   once; an older statement never replaces a newer saved one. The popup then
   says that the broker moved from the old origin to the new one, also when
   the move arrived while the popup was closed. Anything else keeps the
   stored origin and shows why.
4. **Reset.** The extension never accepts another broker key by itself, and
   it opens no pairing or unlock page while the key differs. If the broker's
   key changed (a new computer, or deleted akdbx state) and it names the
   trusted origin, the popup shows **Reset broker trust…**. Click it, read the
   note, and click **Reset and pair again**. The extension forgets the stored
   key and sequence number, keeps the trusted origin, and makes a new pairing
   key. It then accepts a new key only when
   `GET <trusted origin>/.well-known/akdbx-identity` over HTTPS returns a valid
   statement for that origin with that key. If you did not set up this broker
   again yourself, do not reset and do not enter your master password.
5. **Forget.** A broker that names another origin than the trusted one, with
   no signature by the stored key (moved by hand to a new address, or set up
   again elsewhere), gets no reset. The popup says which origin the broker
   names and which one the extension trusts, and offers **Forget this
   broker…**. Its second click (**Forget and confirm again**) deletes the
   saved trust and the pairing; the next popup asks you to confirm the
   origin that the broker names now (step 1). The service worker forgets only
   while the broker still names another origin without the trusted key's
   signature. This replaces the rebuild of earlier builds: they started over
   from a new `config.js`. If you did not move the broker yourself, do not
   forget it and do not enter your master password.
6. **Update from a per-deployment build.** Fill extension 0.18.x and earlier
   wrote the CLI's origin and a random build ID into `config.js` and saved
   the build ID with the stored trust. When such an extension is rebuilt with
   this akdbx (or replaced by a release asset with the same extension ID) and
   reloads, the generic build trusts none of that stored trust: the popup
   asks once for the first-use confirmation (step 1), and the confirmation
   binds the key through the confirmed origin's HTTPS page again. Such a
   build ignored the record of an earlier build but left it in storage until
   it bound a new key, so a stored record may belong to a broker that a later
   rebuild replaced, and the generic build cannot see which build was
   installed last. A broker statement cannot settle it: statements are
   public and carry no freshness, so a replaced native host could replay an
   old broker's. Firefox removes a temporary add-on's storage when Firefox
   quits, so a temporary add-on asks at each first use.

The broker sends the statement in the `identity` field of its `attached` and
`state` messages to the extension. Its private HTTPS page server (the
loopback listener, the relay route to it, and the legacy Tailscale socket)
also serves it at `GET /.well-known/akdbx-identity` as `application/json`
(`public_key`, `statement`, `signature`; `Cache-Control: no-store`). This
route needs no token because it holds only public data. It keeps the `Host`
check (and, on the Tailscale socket, the Tailscale login header) and accepts
no `Origin` other than the page's own or the akdbx extension's, so a web page
on another origin cannot read it. It answers `404` when the broker has no
identity and `405` for a method other than `GET`. The exact encoding is in
`crates/akdbx/src/broker_identity.rs`. `akdbx status` shows `extension_trust` (`key_id`,
`origin`, `seq`; no key). The identity file is per broker endpoint:
`${XDG_STATE_HOME:-~/.local/state}/akdbx/broker-identity/identity-<hash>.json`
on Linux (folder `0700`, file `0600`, the relay folder's checks) and
`%LOCALAPPDATA%\akdbx\broker-identity\` on Windows (this user and SYSTEM only).
akdbx never prints the private key. If the file fails a check, `serve` warns
and starts without a statement; extensions then keep the origin they trust.
Deleting the file makes a new key, which every paired extension refuses until
the user resets it. On Windows the default broker pipe name contains the logon
session id, which changes at each sign-in; the default broker therefore keeps
one file, `identity-default.json`, and every other `--socket` pipe has its own
`identity-<hash>.json`.

**Trust point.** Every key, also the one after a reset, must come from the
broker's HTTPS page on the trusted origin, which the browser checks with TLS
and the broker checks with `Host`. A replaced native host can send its own key
for the trusted origin, but the extension refuses it when the page has another
key, so the host cannot sign a move off the trusted origin. After the first
key, a replaced host can no longer change the trusted origin or key; the popup
shows a key change or an unsigned move as a warning and opens no link. The
native host cannot click in the popup, so it can neither confirm an origin nor
forget a broker.

**What the generic build changes.** Earlier builds took the first trusted
origin from a local `akdbx extension build`, so the native host never chose
it. In the generic build the native host proposes the first origin and you
confirm it. A same-user process that replaced the native host *before* your
first confirmation (also the one after the update from a per-deployment
build, or after you chose Forget) can therefore propose an origin
it controls and serve a matching statement there; your check of the shown
origin against `akdbx status` is the only guard at that point. This is the
trust on first use that earlier builds did not have, limited to the moment you
confirm. akdbx does not protect against a malicious process of your own OS
user in general (see [Security model](security.md#security-model)); such a
process could also have rewritten an unpacked extension folder before. Every
check after the confirmation is unchanged.


## Key file and hardware key

Key file 0.50.1; hardware key touch and vaults with no master password 0.56.0.

The unlock page and the extension pairing page have a **Key file or hardware
key** section under the master password. A vault with no master password
unlocks with an empty password field and a key that the page brings: a key
file you choose, or a hardware key on the computer where you opened the page.
The broker's own key file (`--keyfile`) and a hardware key plugged into the
broker's computer never replace the master password, so the link alone never
opens a vault. The pairing page also accepts these keys while the vault is
open and has no master password: it checks them against the keys the open
vault holds, without reading the vault file, and the open vault stays as it
is.

- **Key file.** Choose the vault's key file. The browser sends it in the
  same form as the password, over the page's HTTPS connection. On the relay
  route, TLS ends at the broker, so the relay sees only encrypted bytes. The
  broker keeps the file in memory for later saves and never writes it to
  disk. The field is not shown when the broker was started with
  `--keyfile`: that key file stays on the broker's computer, and an uploaded
  one is refused. Upload limit: 1 MiB.
- **Hardware key.** HMAC-SHA1 challenge-response, as other KeePass apps use
  it for a KDBX 4 vault with an Argon2 KDF. Select **Use my hardware key**,
  then **Unlock**, and touch the key when it flashes. akdbx talks to the key
  with its own code and the operating system's libraries, over USB (YubiKey,
  OnlyKey) or a smart card or NFC reader (YubiKey, Nitrokey 3, Fidesmo,
  VivoKey Apex, Dangerous Things FlexSecure). It asks slot 2, then slot 1.

A web page cannot reach this function of a key in any browser (pages get
security keys only through WebAuthn, a different function). So the page
uses one of two routes, and says which:

1. **The broker's computer.** When a key with a challenge-response applet or
   a USB key is plugged into the computer that runs the broker, the page lets
   you choose it or the key on your computer. The broker asks its own key
   after you select **Unlock**, together with the master password. If it
   finds no usable key there, the page selects your computer's key for the
   next try; after a late touch or a wrong password it keeps the broker's.
2. **The browsing computer.** Otherwise the page asks the akdbx browser
   extension (0.21.0+) on the computer where you opened it. The extension's
   native host asks the key there, and the page sends the response to the
   broker inside the same HTTPS request as the password. The native host
   needs no broker on that computer. The extension answers at once for its
   own broker's origin. For another akdbx broker (for example your server's
   page opened on your laptop), the page carries that broker's signed
   identity and a fresh signature by the same key for this vault's challenge
   (valid for an hour). The extension checks both without a request to the
   site and, right after you select **Unlock**, asks you once in its own
   window, which the page cannot draw or click. It remembers your answer for
   that identity key at that address. Each later request needs a new
   signature by that key, so a server that takes over the address and copies
   the public identity gets nothing, and another key there is a new
   question. A page learns that the extension is installed only when it
   carries a valid, fresh akdbx signature and you click on it.

A response is a key secret: the broker keeps it in memory only, like the
password. A key that is not found, not touched in time or not set up for
challenge-response gets a `409` page that says so, and the attempt does not
count; nor does a search that ran out of time before every slot answered. A
USB YubiKey is also a smart card reader: akdbx matches the two by serial
number, so the key flashes only once. On Linux, the user who runs akdbx needs
access to the key's `hidraw` device (the udev rule that the key's maker
ships); on macOS, a key on USB needs Input Monitoring for the app that runs
akdbx.

A vault keeps its KDF seed when the broker saves it; the master seed, the IVs
and the key of the protected fields still change on every save. For a vault
unlocked with a hardware key this seed is the challenge: with a new one every
save would need a new touch of the key, and the broker holds only the
response. Other KeePass apps then open the saved vault with the same key. For
every other vault it makes a save fast: the slow key derivation runs at the
unlock, and after that only for a file with another seed. Before a save, the
broker checks that the key in its memory still opens the file on the disk. A
merge source must open with the same keys, so a merge from a vault with
another challenge is refused. If the vault file changed after the page opened
(another app saved it with a new challenge), the page asks for the key again
and the attempt does not count. A KDBX 3 or AES-KDF vault shows no hardware
key field: those mix the response in another way.

## Unlock with a security key or passkey

0.61.0. Any FIDO2 security key (YubiKey 5, Google Titan, Feitian, SoloKey,
Nitrokey 3 and others), or a passkey on a phone or computer, can unlock with
a touch instead of the master password. The browser must support the WebAuthn
PRF extension: Chrome and Edge 116+, Safari 18+ and Firefox 135+, and on a
phone the platform passkey of Android or iOS 18+. The vault file does not
change, so other KeePass apps still open it with its own keys.

1. Unlock once as usual, with the master password and any key file or
   hardware key the vault needs.
2. The **Vault unlocked** page after a master-password unlock shows **Set up
   a security key**. Select it and
   touch the key, or confirm the passkey. The browser creates a credential
   for this page's address and gives the page the key's PRF secret for a
   random salt. The page sends the secret and the credential's public key to
   the broker in one HTTPS request, with a one-time token that only this page
   has (valid for 10 minutes).
3. The broker encrypts the open vault's unlock keys (the master password and
   the key material, including a hardware key response) with AES-256-GCM,
   under a key derived with HKDF-SHA256 from that secret, and saves only the
   ciphertext, the credential ID, the salt and the public key. The encrypted
   part also holds the result of the vault's key derivation (Argon2 or AES),
   so an unlock with the key does not wait for that slow step. This gives
   nobody a faster way to guess the master password: a person who can decrypt
   the result has the master password from the same ciphertext.
4. The next unlock page for that address shows **Unlock with a security
   key** above the password field. Touch the key: it signs a one-time
   challenge from the broker and gives the secret again. The broker checks
   the signature with the saved public key, and that the key signed for this
   exact page origin (scheme, host name and port) with a touch. Only then does
   it decrypt the keys and open the vault. A touch on another page, even one
   on the same host name such as another `localhost` port, opens nothing.
   When another program saved the vault with a new seed, or an older version of
   akdbx made the setup, the broker does the key derivation once and saves the
   new result in the setup. It does the derivation at each touch when the setup
   is from before the broker got its own key file (`--keyfile`): such a setup
   never gets the key file or a result that depends on it. Remove that setup and
   set the key up again.

**Pair and approve with the same key (0.101.0).** On the same broker address,
check the pairing code and any permissions, tick the confirmation box, then
select **Pair with a passkey**. This works for the browser extension and
Android. It also unlocks a locked vault. If the vault is already open, the
broker checks the saved credentials against the open vault in memory.

You can also select **Approve with a passkey** to approve another website,
an Android app or a payment processor. **Continue with a passkey** lets you
set up or remove a [fill approval passkey](fill-approvals.md). Fills above the
budget still require that separate approval passkey. Each touch works once,
only for the request on that page. To change the keys that unlock the vault,
use the original vault credentials as described below.

The secret is like the password: it travels only inside the page's HTTPS
request (on the relay route, TLS ends at the broker) and is never saved.
Without the key, the saved file is useless; without the file, the key
unlocks nothing. An invalid signature or a wrong origin for a current
challenge counts as a failed attempt, like a wrong password. In the following
cases the broker returns `409` and does not count an attempt.

- A key is not set up for this vault at this address.
- The challenge belongs to another request, was already used, is older than
  10 minutes or predates a lock or unlock. Reload the page.
- The saved keys differ from those of the open vault. The broker keeps the
  setup because it has not checked the vault file.
- The signature is valid but the secret cannot open the setup. The browser
  computed the PRF secret differently from the browser that set the key up
  (Safari 26.4 did so for external security keys, WebKit bug 311099), or the
  key asked for its PIN at one time and not the other (a key gives another
  secret with its PIN, for example after a PIN was set). Unlock with the
  password and set the key up again.
- The saved keys no longer open the vault file. Its password or keys changed,
  or, for a vault with a hardware key, another app saved it with a new
  challenge. Only then does the broker remove that setup. Unlock with the password and set
  the key up again.

Only the page after a master-password unlock shows the setup (0.68.0). The
page after a security-key unlock never does: a key that someone holds must not
add more keys that replace the master password. To add a backup key, unlock
with the master password. A vault with no master password has none to type:
there, the setup shows after you unlock with all the keys that the vault needs,
one of them brought by the page. **Set up another security key** adds a backup key
or a passkey on another device, up to 8 for one vault at one address.

**Remove one security key** (0.100.0). After a master-password unlock, the
page lists each registration with a short ID and the time you set it up in
UTC. With two or more registrations, select **Identify a key**, then touch
the key or confirm the passkey. The browser marks the registration that
answered as **Matched**. This check stays in the browser. A device can hold
several registrations, and copies of a synced passkey share a registration.
The broker has no device names.

Select **Remove** next to the registration and confirm its ID. You can
remove a lost key without touching it. Only that registration stops working
for this vault at this address. If you set up the key more than once, remove
each registration you want to revoke, including any on other brokers or
addresses. **Remove all … security keys set up here** clears the list for
this vault at this address. If you cannot tell which registration belongs to
a lost key, clear the list and set up the keys you still have.

A broker keeps up to
64 setups in all; when setups for other vaults or old addresses (for example
before a relay name change) fill them, the page offers **Remove all security
keys of this broker**. A setup belongs to one
vault file: a broker started with another vault does not offer it, and keeps
it for the first vault.

**Hide the setup** (0.68.0). A key that can replace the master password does
not fit every threat model. Under the setup, the **Vault unlocked** page has
the box **Do not show security key setup again**. Select it, and the pages
after later unlocks show only "The AKDBX broker is ready", as before 0.61.0.
The page that you are on keeps the setup until you close it. The broker
saves the choice in its private state folder (`quick-unlock-offer-<socket>`,
or `<state file>.quick-unlock-offer` with `--notification-state`), so it
stays after a lock, a broker restart and a new release. On Windows, the
broker on the default pipe keeps it in
`%LOCALAPPDATA%\akdbx\quick-unlock-offer-default.json`, because the default
pipe's name changes with the logon session. It applies to every vault and
address of the broker. A choice that the broker cannot read counts as hidden.
If the page loses the reply, it does not say that the choice was saved: the
page after your next master-password unlock shows it. A key that is already set up still
unlocks: remove it if you do not want it.

To set up or remove a key after you hid the setup, select **Show security key
setup after this unlock** under the password field of the unlock page, and
unlock with the master password (and the key file or hardware key that the
vault needs). The page after that unlock shows the setup, and the box under it
stays selected. Clear the box to show the setup after every master-password unlock again. The
security-key unlock form has no such box.

The setup stays safe. Whoever has a setup token can add a key that opens the
vault, so the token goes only to the page of a master-password unlock that the
user made (for a vault with no master password: an unlock with all its keys,
one of them brought by the page). The unlock link alone does not get it: without the master password,
the box changes nothing, and a page for a vault that is already unlocked has
no setup. No `akdbx` command or broker action shows the setup or changes the
choice. The box under the setup uses the same one-time token as the setup
(valid once, for 10 minutes); each answer gives the page a new token. A lock
ends every setup token (0.69.0): a page from before the lock changes nothing
after a later unlock.

A WebAuthn credential belongs to a host name, so the setup works only on a
page with a host name: the relay (`<id>.akdbx.link`), a Tailscale name or
`localhost`. A page on an IP address (`127.0.0.1`, a Tailscale IP) offers no
setup, and a setup on one address does not appear on another. The setups
are saved next to the [link block](#failed-attempts-block-the-link), in the
same private folder with the same checks (`quick-unlock-<socket>`, or
`<state file>.quick-unlock` with `--notification-state`). On Windows, the
broker on the default pipe keeps them in
`%LOCALAPPDATA%\akdbx\quick-unlock-default.json` (0.69.0), because the default
pipe's name changes with the logon session; it still reads the setups of the
old files of every logon session, and its next save moves them into the one
file. When the setups are too large for one file (a setup holds the vault's key
file), each old file keeps its own setups. A broker with no private state folder offers no setup.

Two brokers can use the same setups file, for example those of two logon
sessions on Windows. So a change holds a lock from the read to the write: a lock
on the folder on Linux and macOS, and the file `NAME.lock` beside the setups on
Windows.

## Failed attempts block the link

Each unlock link allows three failed authentication attempts in total. Time
does not reset the count, and a link never expires because of time. The third
failure blocks the link at once: its token stops working, even with the right
password, and the page says that the link is blocked and that you must ask
your agent for a new one. Failed attempts on the extension pairing page count
toward the same three, and a block or a new link invalidates every pairing
link made before it. Parallel requests cannot exceed the limit: the broker
reserves each attempt before it starts the key derivation. Only a wrong
password, key file, hardware key or security key counts: an empty or malformed form gets
`400`, a hardware key that gives no response (or one for an old challenge)
gets `409`, and a vault file or store error gets a "could not open the
vault" page; none of these uses an attempt.

The block is saved in a private file, so a broker restart, a logout or a
reboot keeps it. On Linux the file is in
`${XDG_STATE_HOME:-~/.local/state}/akdbx/` (folder mode `0700`, file mode
`0600`), one file per broker socket; with `--notification-state FILE` it is
next to that file instead. On Windows it is next to the notification state in
`%LOCALAPPDATA%\akdbx` (this user and SYSTEM only). If a saved block file,
its folder, or a folder above it fails these checks, `serve` refuses to start
and names the folder and the permissions it needs; fix them, or use
`--notification-state FILE` in a private folder. With no saved block, `serve`
starts: if the folder cannot hold a block (on Linux, for example a
group-writable `~/.local/state` from umask `002`), it prints a warning that
names the folder and the `chmod` that fixes it. If the broker cannot save the
block, the block still holds until the broker stops: the broker logs it and
`status` adds `unlock_block_saved: false`. If it cannot save the cleared block,
`new-unlock-link` refuses and the link stays blocked. A broker that starts
blocked prints no unlock link, only how to get a new one.

While the link is blocked, `status` and locked responses report
`unlock_blocked: true` and contain no unlock link; `status` names only the
link's origin (`unlock_origin`), which the CLI checks before it asks for a new
link. The broker sends an `akdbx.unlock-blocked` event to each waiting
[unlock notification](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/unlock-notifications.md)
subscription that opted in; the subscription keeps waiting and later sends
the normal unlock event.

Only an explicit command makes a new link, and only while the current link is
blocked:

```sh
akdbx new-unlock-link --user-confirmed
```

It creates a fresh token with three new attempts and prints the new private
link after the same origin check as every unlock link. The broker cannot check
who asks for it. An agent must first ask you whether the three failures were
yours and whether you want a new link. If they were not yours, someone else
has the link: do not create a new one until you know how it leaked. A broker
restart does not replace a blocked link.

## Tailscale Serve Unix socket (Linux and macOS)

Before 0.23.0 this was the only Linux route, and existing deployments can keep
it. Start the broker with a tailnet origin and without `--tls-cert`,
`--tls-key` or `--local-port`:

```bash
export AKDBX_UNLOCK_ORIGIN=https://node.tailnet.ts.net:9443
akdbx serve /absolute/path/to/passwords.kdbx
```

The broker serves plain HTTP on a Unix socket, `akdbx-unlock.sock`, in its
private runtime directory (mode `0700`; the socket is mode `0600`). It opens no
TCP port. Root maps a tailnet HTTPS port to that socket with Tailscale 1.98.9
or newer (older versions had a Unix-socket Serve authorization flaw):

```bash
sudo tailscale serve --bg --https=9443 "unix:${XDG_RUNTIME_DIR}/akdbx/akdbx-unlock.sock"
```

For macOS with the open-source `tailscaled`, substitute
`"unix:${HOME}/Library/Application Support/akdbx/run/u"` for the Linux target.
Use the HTTPS loopback target when the daemon cannot access the socket.

Tailscale Serve supplies HTTPS and the `Tailscale-User-Login` header. The page
requires that header and the one-time token. Only `tailscaled`, which runs as
root, can reach the socket, so the header cannot come from another local
process. The filesystem permissions stop another local user from replacing a
stopped backend, so this route needs no certificate.

The page on this route opens only through Tailscale, not on a plain loopback
origin: a loopback origin on Linux requires `--tls-cert` and `--tls-key`.
Windows has no such route, because Tailscale Serve on Windows cannot proxy to a
Unix socket. See the [setup reference](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/vps-setup.md#tailscale-web-page)
for checks and migration.
