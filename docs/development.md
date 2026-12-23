# Development and compatibility

## Development

```bash
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest -q
```

Card browser tests skip locally if Chrome/Chromium, Xvfb or openssl is missing.
The foreign-UID listener test requires an explicit opt-in and passwordless
`sudo -n -u nobody` (`_www` on macOS). It runs the listener from `/` with an
empty environment, using the first Python that account can execute, and fails
with each candidate's error when none can. To require both native checks
locally, install those dependencies and run:

```bash
AKDBX_REQUIRE_CARD_CHROMIUM=1 AKDBX_TEST_FOREIGN_UID=1 \
  .venv/bin/pytest tests/test_cards.py tests/test_card_target.py tests/test_card_chromium.py -q
```

Card CI enables both requirements and rejects any skipped case.

Merge integration tests run with the package dependencies. Some compatibility
tests also compare synthetic output with KeePassXC 2.7.10 when installed.
Tests generate synthetic KDBXs under pytest's temporary directory, with isolated
RPC and HTTP Unix sockets. Keep temporary fixtures outside every synced vault;
store retained evidence in the project's gitignored `evidence/` directory, outside
synced vaults.
Most fixtures use a reduced KDF cost. `test_full_argon2d_41_profile` separately
uses KDBX 4.1/AES-256/Argon2d with I=119, M=67108864, P=2, V=19. The suite
includes the installed CLI, broker, native engine, encrypted replacement, reopen,
private HTTP form handling, restart receipts and regression boundaries. Its
test-only identity headers do not test the deployed Tailscale HTTPS proxy,
native browser input, real vaults, synchronization services, or mobile editors.

## Exact-byte snapshot admission (0.8.0 review prototype)

**NEEDS PARENT POLICY REVIEW before activation.** Existing capsule-v1 merge
defaults remain unchanged. The separate `admit` operation saves exact incoming
encrypted bytes only after proving the required active state and existing
capsules survive. Complete encrypted originals are retained outside canonical;
new per-upload capsules are not required. Ordinary-history versions can remain
only in those encrypted backups. Conservative group/settings conflicts refuse.

```bash
akdbx admit /absolute/private-staging/upload.kdbx --policy snapshot-admission-v1 \
  --snapshot-dir /absolute/private-backups/one-vault-admission --check
```

Read the [full admission contract](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/snapshot-admission.md)
before use, including capability/result checks, retention differences, real
conflict recovery, deadline limits, and coordinated restart/private unlock.
Synthetic transport evidence does not establish native iPhone compatibility.
Version 0.8.0 adds explicit `--group-verification group-tag-sequence-v1` and
`--group-verification native-group-selection-v1` profiles. Read the
[group contract and remaining limits](https://github.com/7bgsbm749g-boop/akdbx/blob/main/skills/akdbx/references/group-selection.md)
before selecting either. The old default `group-semantic-v1` remains narrower.
New CLI requires group protocol 2 and checks the exact requested profile in
capabilities and durable results; old 0.7.0/0.7.1 processes are rejected before
dispatch. Recovery locators/old receipts need no migration and gain no new
certification. Noncanonical tag separators can be admitted when the ordered
case-sensitive sequence, including duplicates, is unchanged. Native group
selection admits only already-complete selected properties/locations. Pure
entry moves/recycle deletes and root modification propagation remain conflicts;
this patch does not prove unrestricted native phone sync. No production or
native iPhone test is claimed.

## Password destination regression checks

`tests/test_browser_password.py` uses synthetic credentials, temporary Chrome
profiles, loopback HTTPS pages and separate Xvfb desktops (never the shared
desktop). It reproduces the former X11 omnibox delivery and checks direct DOM
saved/generated fills, login without Tab, wrong-field/selector/type changes,
replacement, focus restoration, tab changes, navigation and commit refusal.
`tests/test_password_endpoint.py` checks endpoint configuration and pin cleanup.
Existing native X11 tests cover the remaining window-pin transport.
Optional browser tests require Xvfb, Chromium, OpenSSL, xdotool and ImageMagick;
record skips explicitly. Store test output and temporary files outside project
checkouts, for example with pytest `--basetemp` in a private evidence directory.
Run heavy batches through the configured resource-manager queue.

## Rename from agentic-kdbx (0.9.2)

The project, Python distribution, Python package and agent skill are named
`akdbx`. The command remains `akdbx`; new integrations import `akdbx` and invoke
`$akdbx`. The old `agentic_kdbx` import remains a compatibility alias.

New brokers use `akdbx/akdbx.sock` under `XDG_RUNTIME_DIR`, or
`/tmp/akdbx-UID/akdbx.sock` without it. Without `XDG_RUNTIME_DIR` (for example
over non-interactive SSH), the CLI first uses an existing broker socket under
the user's own private `/run/user/UID` directory. When the new socket is absent, the CLI
can connect to an existing `agentic-kdbx.sock` using the same path, ownership
and peer checks. This lets an unlocked broker finish its session without a
restart. Explicit `--socket` remains supported. Existing encrypted vaults,
recovery directories, admission locators and receipts must retain their paths;
the rebrand does not migrate or rewrite private vault data.

## Build the documentation

Use a separate Python environment for the static site. From the repository root, run

```sh
python -m venv .buildtmp/docs
.buildtmp/docs/bin/python -m pip install 'mkdocs==1.6.1' 'mkdocs-material==9.6.23'
.buildtmp/docs/bin/mkdocs build --strict
```

The output goes to `build/site/`. On Windows, use `Scripts` in place of
`bin`. Edit Markdown files in `docs/` and list new pages in `mkdocs.yml`.
Use relative Markdown links for other pages in the guide and full GitHub
URLs for files outside the site. The strict build checks links and headings.
