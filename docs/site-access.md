# Site-access database: API and server

The public service is `https://data.akdbx.link`. The server is
`akdbx.site_access_server` in this package; the schema both sides check is
`akdbx.site_access`. Agents use it through the CLI (`akdbx site-access`) or
the MCP endpoint; the skill reference
[site-access.md](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/site-access.md) describes the
agent workflow.

## Records

One record is one attempt. Fields (all required; `akdbx site-access schema`
or `GET /v1/schema` lists every allowed value):

| Field | Values |
| --- | --- |
| `schema` | `2` (the server also accepts `1`: records from akdbx before schema 2, which have no `sign_in`) |
| `site` | a registrable domain (the server normalizes a host or URL with the Public Suffix List). A name under a shared private suffix (`someone.github.io`) is refused: its first label can name a person |
| `action` | `sign_in` for an existing account, `sign_up` to create an account, `checkout` to pay |
| `date` | `YYYY-MM-DD`, the day only |
| `check` | `vendors` (list of vendor codes), `challenge`, `message` (a code; never the page's own words), `stage` |
| `outcome` | `result` (`passed`, `challenge_passed`, `challenge_failed`, `challenge_shown`, `hard_block`, `hung`: the bot check's result), `task_completed`, `task_blocker` (why the task stopped when the check was not the cause) |
| `sign_in` | `route` (`direct`, `identity_provider`), `provider` (`none` for direct; `github`, `google`, `apple`, `microsoft`, `facebook`, `gitlab`, `other`), `provider_session` (`not_applicable` for direct; `existing_session`, `fresh_sign_in`, `unknown`) |
| `setup.network` | IP type, route, earlier block on that IP, speed class, time zone vs IP country, WebRTC policy |
| `setup.browser` | family, channel, major version, current or not, profile state, akdbx extension, launch flags |
| `setup.automation` | DevTools port, CDP-driven, input methods, `navigator.webdriver` |
| `setup.display` | display server, resolution, colour depth, window manager, panel, GPU/WebGL class, audio output, font class, renderer accessibility |
| `setup.locale` | IANA time zone (from a packaged list, `site_access_zones.txt`), language tag |
| `setup.behaviour` | navigation, slider drag, attempts on the site in the last 24 hours |
| `client` | `{"akdbx": "X.Y.Z"}` |

There is no free-text field, so a record cannot carry personal data or an
instruction to an agent. The site is the one value a contributor spells: it
must have a known public suffix and a first label of at most 32 characters
and 3 hyphens. A new message, vendor or launch flag needs a new code
in `crates/akdbx/src/site_access` (and a server update); until then agents use `other`.

Setups group by their environment (every group except `behaviour`) and
their sign-in route: `setup_id` is the first 16 hex characters of the
SHA-256 of the environment in canonical JSON, so one environment reached
on two routes is two setups with the same `setup_id`, each with its
`sign_in`. A setup is `confirmed` when two or more installs report the
same verdict for it.

A sign-in through an identity provider with a session that the browser
already had (`provider_session` `existing_session` or `unknown`) does not
show that a fresh sign-in works. Each setup and attempt in a lookup has `full_sign_in`:
`true` for `direct` or `fresh_sign_in`, `false` for those, `null` for
schema 1 records (whose `sign_in` the lookup shows as all `unknown`). A
setup with `full_sign_in: false` is never recommended:
`recommendation.provider_session_passes` lists up to 5 such working setups
apart, each with its `setup`, and among setups with the same verdict they rank last.

Schema 2 is a clean step: the CLI of this version sends only schema 2, and
the server accepts schema 1 and 2 and stores each as sent, so older akdbx
versions keep submitting and their stored records keep their `record_id`.
A schema 2 record sent to a server from before schema 2 is refused (422),
so the service is updated before or with the clients.

A refused payment counts as a refusal, whatever the bot check's result: a
payment processor's risk refusal before any bank step (message
`processor_risk_refusal`, task blocker `payment_risk_refused`) or any other
decline, from the bank or from a source not shown (message `card_declined`,
task blocker `payment_declined`). A setup with a refused payment is never
recommended, and one equal to the default is listed in `default_refused`.

## Read API (no account)

Each site lookup requires one action from version 0.78.0. This applies to
GET, POST and MCP `lookup_site`. Counts, recommendations and recent attempts
cover only that action. Check the top-level `action` even for an empty result.
The nested `sign_in` field describes the route for any action. The directory and global statistics still cover all actions.

From 0.100.1, each setup shows `last_pass_day`, the date of its latest
passing check, or `null` if none passed. A refusal or an untried check can
advance `last_day` without changing `last_pass_day`. The verdict describes
the check and `full_sign_in` describes the route. Neither proves completion.

Each setup and selected recommendation show `task_completed` (the number of
attempts with `outcome.task_completed: yes`), `last_completed_day` (latest
completion or `null`) and `task_blockers` across attempts. The counts apply
to one setup and route. For `sign_in`, eligible setups with a completion
rank first, then `works` before `mixed`, then the latest completion. A later
incomplete pass cannot advance the completion date. If none completed, the
recommendation identifies the fallback. Fallbacks, sign-ups and checkouts
rank by verdict then latest pass. Ties favor earlier layers, fewer changes,
then a confirmed result.

| Request | Answer |
| --- | --- |
| `GET /v1/sites/SITE?action=ACTION&attempts=N` | setups (verdict `works`, `refused`, `mixed` or `untried`; confirmed, counts, vendors, messages, behaviours), at most 20, and N (at most 50) recent attempts |
| `POST /v1/lookup` `{"site", "action", "default_setup"?}` | the same, plus `changes_from_default`, `not_compared` (fields the default does not give) and `layers` (the setup layers it adds, in the schema order) per setup, and a `recommendation` with the selected setup's `last_pass_day`, `sign_in` and `full_sign_in`, plus `provider_session_passes`. A setup that adds a security-lowering change (`lowers_security`, for example `no_sandbox`), has a refused payment (`payment_refusals`), adds `residential_ip` with DevTools still open (`out_of_order`) or passed only through an existing provider session (`full_sign_in: false`) is never recommended |
| `GET /v1/sites?vendor=datadome&limit=200` | sites with counts |
| `GET /v1/schema`, `GET /v1/stats`, `GET /healthz` | schema; record, site and install counts; health |
| `POST /mcp` | MCP over streamable HTTP (JSON responses, no session): `lookup_site`, `list_sites`, `get_schema`, `get_stats` |

Reads are limited to 240 a minute per client. The server answers one request per connection
(HTTP/1.0, `Connection: close`) and refuses `Transfer-Encoding`.

## Write API (signed)

`POST /v1/attempts` with:

```json
{"payload": {"v": 1, "record": {...}, "nonce": "<32 hex>", "submitted_at": <unix seconds>},
 "public_key": "<base64 Ed25519 public key, 32 bytes>",
 "signature": "<base64 Ed25519 signature, 64 bytes>"}
```

The signature covers `akdbx-site-access-v1\n` followed by the payload as
canonical JSON (sorted keys, no spaces, ASCII). The server refuses a payload
more than 10 minutes from its clock, a nonce it has seen from the same key,
and a record that does not fit the schema. The same record from the same
install is stored once.

`akdbx site-access submit` makes the key on first use
(`site-access-key.pem` in the akdbx config folder, mode 0600) and signs.
Limits: 60 writes an hour per client IP, 200 a day per install key, 5 new
install keys a day per client IP.

### Withdraw

`POST /v1/withdraw` with the same envelope and a payload
`{"v": 1, "withdraw": ["<record_id>", ...], "nonce", "submitted_at"}` (1 to
20 ids) removes records that the same install key sent, all or none. The
signature covers `akdbx-site-access-withdraw-v1\n` followed by the payload,
so a signed submission can never count as a withdrawal. The answer holds the
removed records. The server keeps a copy of a withdrawn record only to
answer a retry from the same install whose answer was lost; no lookup
shows it. It deletes the copy at its first start, lookup or write on or
after the seventh day after the withdrawal, before it answers: no answer
holds a copy that is 7 days old. `akdbx site-access withdraw RECORD_ID [--save FILE]` signs
it; send a corrected record with `submit`. Withdrawals count toward the same
write limits.

## Privacy

The server stores the record, a keyed hash (HMAC-SHA-256 with a random server
key) of the install's public key, the nonce for two days, and a withdrawn
record until its first start, lookup or write on or after the seventh day
after the withdrawal ([Withdraw](#withdraw)). It does not
store client IP addresses: rate limits keep a salted hash in memory only. The
public answers never include the key or its hash, only counts of installs.

## Run a server

```sh
akdbx site-access-server --db /var/lib/akdbx-data/site-access.sqlite3 --listen 127.0.0.1:8775
```

The server is part of the `akdbx` program. Put it behind a TLS proxy that sets
`X-Forwarded-For` to the client address (the rate limits use the first value).
Back up the SQLite file with `sqlite3 FILE ".backup OUT"`; the server key that
hashes install keys is in its `meta` table. Clients use another server with
`--service URL` or `AKDBX_SITE_ACCESS_URL`.
