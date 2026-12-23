# VPS setup and recovery

Read this when ordinary broker calls cannot proceed or when the user asks to connect a database. This is a portable setup guide, not a record of a particular server. Obtain real CLI paths, HTTPS origins, service names and desktop settings from private local configuration. Do not reconfigure a working broker to match an example.

## CLI and socket discovery

```bash
/absolute/path/to/akdbx/.venv/bin/akdbx --help
/absolute/path/to/akdbx/.venv/bin/akdbx status
```

The CLI chooses `${XDG_RUNTIME_DIR}/akdbx/akdbx.sock` when `XDG_RUNTIME_DIR` is set. Without it (for example in a non-interactive `ssh host 'akdbx status'`), CLI 0.20.1 and newer first use an existing broker socket (canonical name, then legacy name) under the login runtime directory `/run/user/UID`, but only when that directory is owned by the current user and is not group- or world-writable; otherwise the CLI uses `/tmp/akdbx-UID/akdbx.sock`. A broker started without `XDG_RUNTIME_DIR` still creates its socket under `/tmp/akdbx-UID`. An explicit `--socket` always wins, and the usual socket ownership, mode and peer checks apply to every choice. For a runtime-based deployment, the unlock backend is `${XDG_RUNTIME_DIR}/akdbx/akdbx-unlock.sock`. If the caller and broker have different environments, pass the broker's known socket explicitly. `--socket` is a global option and must precede the subcommand:

```bash
/absolute/path/to/akdbx/.venv/bin/akdbx --socket ${XDG_RUNTIME_DIR}/akdbx/akdbx.sock status
```

Use the same socket on subsequent search/fill commands. Do not unlink a socket or launch a duplicate broker to work around a connection failure. `serve` refuses a live endpoint, recovers only an unchanged owned stale socket, and holds a persistent per-socket lifecycle lock across startup and shutdown. It validates the runtime directory without changing its permissions, and anchors socket lifecycle operations to the verified directory. Custom sockets must already live in (or name a new) dedicated private directory below trusted, non-symlinked ancestry, not a shared project directory. Root-owned sticky ancestors such as `/tmp` are allowed for the per-UID fallback; other group- or world-writable ancestors are rejected.

During the rebrand, an existing deployment may keep its legacy
`${XDG_RUNTIME_DIR}/agentic-kdbx/agentic-kdbx.sock` endpoint and private vault
path. The CLI automatically uses that legacy endpoint only when the canonical
socket is absent, then applies the same security checks. Use the existing
socket; do not restart an unlocked broker just to rename storage. Existing
vault, admission and recovery paths must stay unchanged so saved receipts
remain valid. Preserve an existing protected Serve backend until a coordinated
migration is authorized.

Before connecting, the CLI requires that dedicated directory to be owned by the configured broker UID with mode `0700`, requires the socket to be owned by that UID with mode `0600`, rejects symlinked path components, and verifies the connected process using Unix peer credentials. The expected UID defaults to the caller's UID. A broker that runs in its own account ([Broker in its own account](https://docs.akdbx.org/security/#broker-in-its-own-account-linux-0730), 0.73.0) has a socket folder of mode `0711` and a socket of mode `0666`, and the administrator's root-owned `/etc/akdbx/client-UID.json` names its socket, UID and unlock origin. Otherwise configure the broker's numeric identity independently with global `--broker-uid UID` or `AKDBX_BROKER_UID`; do not derive it from a server response.

Broker-provided unlock links are shown only when they use HTTPS and match the independently configured expected origin. The built-in default is `https://localhost:9443` on Linux and Windows (0.23.0+; earlier Linux CLIs used the non-routable `https://unlock.example.invalid:9443`). Set `AKDBX_UNLOCK_ORIGIN` in the private environment to the real deployment origin, or put global `--unlock-origin https://host[:port]` before the subcommand. This setting also configures the broker's private-page origin at startup. The legacy `serve --unlock-url` override remains supported; clients must still independently configure the same trusted origin. Existing deployments must configure their current origin before updating the CLI or restarting the broker. The configured value must be an origin only, without credentials, path, query, or fragment.

This client is a CLI; no MCP server is supplied. `akdbx setup --start-at-login` (0.27.0+) can write a systemd user unit, `~/.config/systemd/user/akdbx.service`, that runs `akdbx serve --no-print-unlock-link` with the chosen settings, so the journal never keeps the unlock link (get it with `akdbx status`; use the same flag for any broker that you run as a service); setup enables it only after confirmation and starts it only when no broker answers. Do not install it on a host whose broker another workflow manages. The repository's `.buildtmp` KDBX files were synthetic test fixtures. Do not treat them as the user's database. If the real database path is unknown, ask for its location, never its master password or key-file contents.

If the existing virtual environment is missing and installation is part of the task, the [quick start](https://docs.akdbx.org/quick-start/) describes installation. Avoid dependency reinstalls for an ordinary login.

A deployment may run the CLI through a wrapper script: a virtual environment's Python whose script puts a release folder first on `sys.path` and then imports `akdbx.cli`. That environment's own site-packages can hold an older akdbx. For the browser extension host on such a host (0.31.1+):

- `akdbx extension install --browser chrome [--manifest-dir DIR]` writes a launcher that names the release folder the wrapper loaded (`akdbx_source` in its output) and checks that the interpreter runs it. Use `--python PATH` only when the launcher must use another interpreter that has akdbx's dependencies.
- A deployment that moves the wrapper to a new release folder must also run `akdbx extension refresh` through the updated wrapper, then check `akdbx extension info` shows `launcher_state: "current"` for each installed browser. A launcher left on the old folder keeps running the old release's host. Restarting the broker does not change the launcher, and a running browser starts the launcher again on its next connection.
- For agent desktop slots, install one manifest per slot profile with `--manifest-dir <browser_profile_root>/<slot>/NativeMessagingHosts`; see the extension reference, section "Host launcher".

## Existing X11 desktop

Reuse the host's existing X11 desktop and window manager. Read `DISPLAY`,
`XAUTHORITY`, `DBUS_SESSION_BUS_ADDRESS` and other desktop environment settings
from the owning account's private configuration or managed service. Do not
assume a display number, account name, authorization-file path or service name.
Keep the Xauthority contents private. Verify the configured display with
`xdpyinfo` in that environment before starting desktop components; an unset
`DISPLAY` is not evidence that a second Xvfb is needed.

For actual GUI interaction, use the available GUI skill/tools and verify the
exact target. A browser running on another device, another display, or in a
separate preview is not a destination the local broker can automatically fill.
Remote unlock on a phone only unlocks the host's broker; it does not type on
that phone.

## Start with remote unlock

Reuse an existing broker whenever possible. To start a new one, use the real database path supplied by the user and a persistent process/PTY with the configured desktop environment and `AKDBX_UNLOCK_ORIGIN` set. Keep that session alive after the agent turn; terminating it locks the database. The user does not need access to its terminal: master-password entry is private web-only and fills require no terminal input.

```bash
/absolute/path/to/akdbx/.venv/bin/akdbx \
  --socket ${XDG_RUNTIME_DIR}/akdbx/akdbx.sock \
  serve /absolute/path/to/the-users-vault.kdbx --web-unlock
```

This starts the [Tailscale Serve Unix-socket route](#tailscale-web-page), which existing deployments use. With an enabled akdbx relay (0.26.0+, `akdbx relay enable`) and no `AKDBX_UNLOCK_ORIGIN`, the same command uses the relay instead: see [akdbx relay](#akdbx-relay). From 0.23.0 Linux can instead serve the same loopback HTTPS page as Windows: add `--tls-cert` and `--tls-key` (and `--local-port` for a Tailscale origin). [Private HTTPS pages](../../../docs/private-pages.md) describes both setups. A loopback origin without `--tls-cert` and `--tls-key` is refused. Do not change the route of a working deployment unless that change is authorized.

For a database requiring a key file, either append `--keyfile /absolute/path/to/keyfile` (the key file must already be on the broker host; never print its contents) or let the user choose the key file on the unlock page, which sends it over the page's HTTPS connection and keeps it in broker memory only. A vault with a hardware key needs no option: the user selects the hardware key on the page and touches the key, which is plugged into the broker host or into the browsing computer with the akdbx extension (see [Key file and hardware key](../../../docs/private-pages.md#key-file-and-hardware-key)). The page never uploads the KDBX. A vault with no master password unlocks only with a key that the page brings (a chosen key file, or a hardware key on the browsing computer through the akdbx extension); the broker's `--keyfile` and a key plugged into the broker host never replace the password.

Private web unlock is always enabled. `--web-unlock` remains accepted for command compatibility and clarity; omitting it has the same behavior. The former hidden terminal master-password prompt has been removed.

After web unlock, an explicit `fill` with a fresh handle and a fresh `--target` pin delivers to the pinned target: a DOM pin (CDP or extension) or a native field pin for passwords, and an X11 or XWayland window pin only for usernames, TOTP and SMS codes. Read [target-pinned delivery](target-fill.md); window pins require target protocol 1 and `x11-send-event-v1` in broker status. The user has authorized removal of all per-fill terminal approval. Do not ask for another fill approval. `--yes-on-fill` is a deprecated compatibility no-op that emits a warning; omit it from new commands. Focus and verify the target before invoking `fill`, and keep focus stable through completion. Unlock and search never type on their own. Each fill has a short start deadline: `autofill not started` guarantees no key was sent, while a timeout or lost connection remains potentially partial and must not be retried automatically.

For a broker started before this change, the originating login workflow must stop the old process before running the startup command above, preserving its database/key-file paths, socket, and desktop environment. Do not approve an old pending terminal prompt: stopping that broker discards the pending request. Then request a fresh private web unlock and search for a new handle. Updating source or invoking a new CLI does not replace code already loaded by the running broker. A repair thread scoped to source changes must leave the live broker, socket, vault, and desktop alone.

The database is held in memory until the vault locks or the broker stops. Successful broker writes and merges replace it with the verified saved vault. External file changes are not automatically reloaded and cause write conflicts. Password workflows are documented in [password writes](password-writes.md); version 0.6.0 adds semantic active verification to explicit equal-time preservation and external-target reconciliation in [encrypted merges](merge.md). After coordinated activation, verify the new process's reviewed build identity through the [activation checklist](merge.md#activation-by-the-originating-workflow). Compare broker status `version` with the deployed CLI invoked by its discovered absolute path (`/absolute/path/to/akdbx/.venv/bin/akdbx --version`), and use that same path for `status` and `serve`; PATH can select another installation. Require `writes_available: true`, `locked: false` and `recovery_required: false`; merges also require `merge_available: true` and `merge_protocol: 1`; external reconciliation also requires `merge_refresh_target_supported: true`; `--preserve-conflicts` requires `merge_preserve_conflicts_supported: true` and exact `merge_preservation_policy: "capsule-v1"`, plus `merge_active_verification: "semantic-v1"` and result `active_verification: "semantic-v1"`. Fixed refusal categories are documented in [active verification](selection-verification.md). CLI help alone does not prove activation. Stopping the broker (Ctrl-C in its own terminal) requires a fresh unlock next time. There is no stored master password or automatic unlock after reboot.

## Tailscale web page

This section covers the Linux Unix-socket route. For the loopback HTTPS page
and for Tailscale Serve to a verified `https://127.0.0.1:PORT` target (the
same setup as Windows), see [Private HTTPS pages](../../../docs/private-pages.md).
There, the page trusts no identity header and needs the certificate key to be
private (mode `0600`).

Example runtime-based deployment (substitute your private configuration):

- Public-to-the-tailnet HTTPS base: the HTTPS origin in `AKDBX_UNLOCK_ORIGIN`
- Local backend: HTTP over `unix:${XDG_RUNTIME_DIR}/akdbx/akdbx-unlock.sock`
- Live URL: the base plus `/?token=...`, returned by the running broker.

The backend only runs while a `serve --web-unlock` process is alive. Both sockets live in the dedicated `${XDG_RUNTIME_DIR}/akdbx` directory, which is owned by the configured broker UID and mode `0700`; the broker also validates its non-symlinked ancestry and rejects replaceable ancestors instead of weakening permissions. This prevents a different local UID from creating a replacement backend while the broker is stopped. An installed Tailscale proxy alone does not mean a vault is connected or the page is available.

Read-only checks:

```bash
tailscale serve status
test -S "${XDG_RUNTIME_DIR}/akdbx/akdbx-unlock.sock"
/absolute/path/to/akdbx/.venv/bin/akdbx status
```

Only if migration or setup is authorized, first verify `tailscale version` is **1.98.9 or newer** and inspect the existing mappings. Tailscale requires root to configure filesystem/Unix-socket targets. Then replace only the mapping for the configured unlock port with the protected socket backend (9443 is an example); do not reset or disturb other services:

```bash
sudo tailscale serve --bg --https=9443 "unix:${XDG_RUNTIME_DIR}/akdbx/akdbx-unlock.sock"
tailscale serve status
```

Use Serve. Do not enable Funnel or other public exposure for the unlock page unless the user explicitly chooses it after reading [Unlock from the internet](../../../docs/private-pages.md#unlock-from-the-internet); Funnel works only with the loopback HTTPS page. Preserve mappings for other applications; do not reset the entire Serve configuration. Do not retain or restore a plain-HTTP loopback TCP mapping or an `https+insecure://` target: a persistent mapping to a reclaimable high TCP port does not authenticate the backend while the broker is stopped. A verified `https://127.0.0.1:PORT` target to the broker's own HTTPS listener does authenticate it, by its certificate. Starting new application code cannot change an existing Tailscale configuration, so remote unlock must remain unavailable until this migration is completed.

Tailscale versions before 1.98.9 must not be used for this socket mapping because TS-2026-005 allowed a non-root Tailscale operator to configure privileged Unix-socket proxy targets. Upgrade Tailscale through the host's managed package process before configuring the mapping. The broker's socket mode is `0600`; `tailscaled` normally runs as root and can reach it without making the socket accessible to other users.

The handler requires both the token and a nonempty Tailscale identity header supplied by Serve. It does not contain a per-owner allowlist: reachability is governed by the tailnet's access rules. Do not spoof identity headers or use a direct backend POST to bypass the intended user unlock workflow. Tagged devices may lack the required identity header.

If the page fails:

- `404`: check broker status and the exact current tokenized URL. Successful unlock invalidates the old URL. Missing identity also causes `404`.
- Proxy/backend unavailable: check that the broker and Unix socket are present and inspect the existing Serve mapping.
- `Unlock failed`: let the user retry on the page. If needed, check only the configured database/key-file paths and file accessibility; do not solicit or test passwords yourself.
- `403` "Unlock link blocked": the link used its three failed attempts (0.25.0+). Follow the skill's "Blocked unlock link" steps; never run `new-unlock-link` without the user's two clear yes answers.
- `429`: another attempt on this link is still running. Let the user wait for its result.

## akdbx relay

The relay (0.26.0+) reaches the private pages from any device with no Tailscale and no open port. Use it only when the user chose it after reading [Unlock from the internet](../../../docs/private-pages.md#unlock-from-the-internet); do not replace a working Tailscale route with it.

- Files: `${XDG_STATE_HOME:-~/.local/state}/akdbx/relay/` (`relay.json` with the relay secret, `tls.pem` with the private key and chain). Folder `0700`, files `0600`, ancestors not group- or world-writable. Never print, copy or commit them. `serve` refuses a folder or file that fails the checks; fix the permissions instead of deleting the files.
- `serve` with the relay needs no `--tls-cert`, `--tls-key`, `--local-port` or `AKDBX_UNLOCK_ORIGIN`, and refuses `--tls-cert`, `--tls-key` and `--local-port`. An `AKDBX_UNLOCK_ORIGIN` in the broker's environment wins over the relay, except with `serve --relay`, which ignores it and refuses an `--unlock-origin` that is not the relay origin. Only one broker can hold the relay; a second one refuses to start.
- Checks: `akdbx relay status` (`broker.connected: true`), `akdbx status` (`relay.connected`, and `unlock_url` on the relay origin). The broker logs `akdbx relay: connected`, connection losses and renewals on stderr; it never logs the secret.
- The relay endpoint is outbound HTTPS and WebSocket to `relay.akdbx.link` (port 443; brokers registered before 0.28.0 use port 8443 until their next start moves them, see the skill's relay section). A firewall that blocks that outbound port stops it: `relay status` then shows `connected: false`, and the broker retries every minute at most.
- Certificate renewal is automatic. A failed renewal keeps the current certificate and shows `renewal_error`; it is retried with backoff.
- `akdbx relay rotate` (0.29.0+) gives the broker a new name and certificate. Run it only on the user's request, after you stop the broker service; it refuses while the broker holds `.relay.lock`. It costs one public certificate (a Certificate Transparency entry, counted in the relay's weekly budget), a restart and an unlock on the new origin. A paired extension at 0.3.0 or later follows the new origin by itself; see the extension reference, section "Origin trust".

## Sources for implementation-specific questions

- Usage: [AKDBX documentation](https://docs.akdbx.org/)
- CLI defaults and arguments: [`src/akdbx/cli.py`](../../../src/akdbx/cli.py)
- Broker and keyboard delivery: [`src/akdbx/broker.py`](../../../src/akdbx/broker.py)
- Unlock page: [`src/akdbx/web_unlock.py`](../../../src/akdbx/web_unlock.py); loopback HTTPS listener: [`src/akdbx/local_https.py`](../../../src/akdbx/local_https.py); relay client: [`src/akdbx/relay.py`](../../../src/akdbx/relay.py)

Consult source when observed behavior differs from this skill. Reading implementation is fine; using it to extract the user's vault secrets is not part of the login workflow.

Version 0.8.1 adds [passwordless SSO identity creation](password-writes.md#passwordless-sso-identity-records-081).
Require the running broker's SSO protocol 1 before dispatch; the originating
workflow owns coordinated restart/private unlock with unchanged configuration.
Version 0.8.0 adds a separately reviewed [snapshot admission prototype](snapshot-admission.md).
Preserve its external recovery locator/storage; do not downgrade to a broker
that cannot scan those receipts.
