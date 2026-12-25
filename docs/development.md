# Development and compatibility

## Development

akdbx is a Rust workspace. `crates/akdbx` has the library and the program,
`crates/launchers` the two small programs that start it for a browser, and
`crates/relay` the separate [relay server](relay/README.md), which is not in the
wheels or the npm package. You need the current stable Rust and a C compiler.

```bash
cargo build --release -p akdbx -p akdbx-launchers   # target/release/akdbx and the two launchers
cargo test
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
```

On Linux, two groups of tests use real applications and do nothing when one of
them is missing: the page tests need Google Chrome or Chromium, Xvfb and
openssl; the native field tests need GTK 3 with PyGObject, Xvfb, a D-Bus session
and the AT-SPI bus. The packages are in the `linux` job of
`.github/workflows/tests.yml`.

The other tests:

```bash
node --test tests/*.js                          # extension and page scripts, npm launcher, repository rules
python -m unittest discover -s tests -p 'test_*.py'   # tools of the release
python -m unittest discover -s tests/e2e        # the built program with a real browser
```

They need Node.js 22 and Python 3.11 or newer, without other packages.
[tests/e2e/README.md](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/tests/e2e/README.md) names their settings.

Every test makes its own private folder with synthetic vaults, sockets and
browser profiles, and uses no broker, browser or display that exists already.
When you start the program by hand, give it a `--socket` of its own. Keep
temporary fixtures outside every synced vault.

### Build for another platform

```bash
cargo zigbuild --release -p akdbx -p akdbx-launchers --target x86_64-unknown-linux-gnu.2.17
python tools/build_wheel.py target/x86_64-unknown-linux-gnu/release manylinux_2_17_x86_64 dist
```

[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) links against an
older glibc, so the program also starts on older systems. `build_wheel.py`
refuses a program that needs a newer glibc than the wheel's name promises. For
your own computer, use `target/release` and `linux_x86_64`.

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

Read the [full admission contract](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/snapshot-admission.md)
before use, including capability/result checks, retention differences, real
conflict recovery, deadline limits, and coordinated restart/private unlock.
Synthetic transport evidence does not establish native iPhone compatibility.
Version 0.8.0 adds explicit `--group-verification group-tag-sequence-v1` and
`--group-verification native-group-selection-v1` profiles. Read the
[group contract and remaining limits](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/group-selection.md)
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

## Rename from agentic-kdbx (0.9.2)

The project, package, command and agent skill are named `akdbx`.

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
