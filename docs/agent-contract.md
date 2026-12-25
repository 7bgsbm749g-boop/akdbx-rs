# Agent contract

The agent skill is [skills/akdbx/SKILL.md](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/SKILL.md). Install it by
linking your agent's skills directory to that folder, so it stays in sync with
the checkout (`akdbx setup --link-skill` does this; a wheel install also ships
the skill); agents can then invoke it as `$akdbx`. It explains route choice,
unlock, account selection, pinning, fills, writes and recovery, and links a
reference file for each workflow. The [setup reference](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/vps-setup.md)
covers the Linux desktop, socket discovery, startup and Tailscale configuration
with portable examples.

An agent should:

1. Before loading a website for login, run `akdbx site-access lookup SITE --action sign_in`.
   Check the returned action and completion count. Without a default setup,
   read `task_completed` in each [site-access result](site-access.md#read-api-no-account).
   Run `akdbx status`, then `akdbx search <site-or-app>`. Match the site,
   username and sign-in method to the intended account. Search order has
   no priority. If non-secret evidence cannot distinguish the accounts,
   ask which one to use. Never try each account.
2. Verify the destination, pin the exact field (preferably through the extension
   route), and fill it once with a fresh handle. The user has authorized fills,
   so no per-fill approval is needed.
   The agent acts for the user, so it also solves the human-verification checks
   (checkbox, CAPTCHA, puzzle) of the user's own sign-ins, sign-ups and
   checkouts itself; see [Terms of use](terms.md#terms-of-use-the-agent-acts-for-you).
3. Never ask for the master password, and never read, log, copy or inspect a
   filled field.
4. After pairing, unlocking or waiting, discard old search handles and
   field pins. Search again, match the same account and pin the current
   field before filling. `autofill not started` means nothing was
   sent. A timeout or lost connection can mean the value was already delivered,
   so check the page and never retry automatically.

A running broker keeps its loaded code until it restarts. The workflow that owns
it stops the old broker, starts the new version with the same database, key
file, socket and desktop environment, and asks the user for a fresh private
unlock. Old handles do not survive a restart. See the
[VPS setup reference](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/vps-setup.md) for the deployment
command.

Remote unlock requires Tailscale Serve to proxy HTTPS either to the broker's
Unix socket (Linux or macOS) or to the broker's own HTTPS listener through a verified
`https://127.0.0.1:PORT` target (Linux, macOS and Windows). Never map it to plain
HTTP on a loopback TCP port or to an `https+insecure://` target: another local
user could take that port while the broker is stopped. Root must install a
Unix-socket mapping with Tailscale 1.98.9 or newer (older versions had a
Unix-socket Serve authorization flaw). Starting an updated broker does not
migrate an existing Serve mapping; follow the setup reference when deployment
changes are authorized.
