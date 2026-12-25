# How it works

1. The broker starts **locked**. The user unlocks it on a private HTTPS page,
   on the broker's computer or from another tailnet device through Tailscale
   Serve; see [Private HTTPS pages](private-pages.md). The master password
   never passes through chat, the CLI, arguments or the environment.
2. The agent runs `akdbx search`, `search-cards` or `search-identities` and gets
   metadata plus a single-use handle that expires after five minutes.
3. The agent verifies the page and field, then asks the broker to **pin** that
   exact element. A pin is bound to the tab, frame, origin and element and lives
   30 seconds.
4. `akdbx fill` (or `fill-card`, `fill-identity`, `fill-totp`) delivers the value
   to the pinned element. The response is a receipt with no value in it.

There is no reveal, export, clipboard or arbitrary-field command.
