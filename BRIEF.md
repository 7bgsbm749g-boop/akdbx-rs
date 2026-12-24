# Porting brief: akdbx, Python to Rust

Goal: a drop-in Rust replacement of the Python program akdbx (a KeePass autofill broker that never
reveals secrets). Same commands, flags, JSON, error texts, socket protocol, state file formats, HTTP
pages and vault bytes. Existing Python state and vaults must keep working.

Paths
- Specification: `/home/ubuntu/.cache/akdbx-rs-ref/akdbx` (tag v0.102.6). READ ONLY. Source `src/akdbx/*.py`,
  tests `tests/test_*.py`, documents `docs/*.md`.
- Never touch `/home/ubuntu/projects/akdbx`, the running akdbx broker, `~/.config/akdbx`, `~/.local/state/akdbx`,
  real vaults, real browsers, real phones or real network services. Everything you test is synthetic, local
  and in temporary folders.
- Python with every library, for differential checks:
  `PYTHONPATH=/home/ubuntu/.cache/akdbx-rs-ref/akdbx/src /home/ubuntu/projects/akdbx/.venv/bin/python`
  (run it, never install into it).
- Rust: `export PATH=$HOME/.cargo/bin:$PATH`. Work only in your own checkout.

Read first: `crates/akdbx/src/{lib,json,clock,random,protocol,reasons,runtime,vault_lock,unlock_keys,versions}.rs`,
`persistence/`, `crates/kdbx/src/vault.rs`. Use them; do not write second versions of the same helpers.

Rules for the port
1. Each Python module `x.py` becomes `crates/akdbx/src/x.rs` (the empty file and the `pub mod` line exist).
   A big module may become a folder `x/mod.rs`. Port ALL behaviour of your modules, on all platforms:
   `#[cfg(target_os = ...)]` for Linux, macOS and Windows parts. If your module has a large Windows or macOS
   part, put it in its own file `x/windows.rs` or `x/macos.rs`. When a platform crate is needed
   (`windows`, `objc2`...), do not add it: leave that function returning the module's normal "not available"
   error, and list it in your report. Linux must be complete.
2. Keep every error text, JSON key, constant, limit, order of checks and lock order. Error texts are API.
   Python `except Exception` answers a generic error: do the same, and never put details in it.
3. Secrets: hold them in `zeroize::Zeroizing`, never in `Debug`, logs, errors or panics. Compare them in
   constant time. No `unwrap`/`expect`/index panic on input from a peer, page, file or device.
4. Time: `clock::Clock` (f64 seconds) where Python takes `clock`/`wall_clock`. Threads and blocking I/O like
   the Python; no async runtime. Locks: `parking_lot` (never take one lock twice in one expression).
5. JSON values: `json::Value`/`Object`; text through `json::compact`, `spaced`, `indented`... pick the function
   that gives the same bytes as the Python call when the text is signed, hashed, stored or shown.
6. Where Python takes `broker`, `vault` or another module that is not in the crate yet: take what is needed
   as plain arguments, closures or a small trait in your module. Say so in the report. Do not write stubs of
   other modules.
7. Page scripts (JavaScript strings), HTML and other data: copy them byte for byte into
   `crates/akdbx/assets/` and `include_str!` them. Never rewrite them.
8. Comments say what the code does and the technical reason. NEVER mention Python, a port, a rewrite, an
   agent, a user request, a review or a date in code, comments, test names or tracked files (tools/ that
   compare with the other implementation may say so).
9. Idiomatic Rust: enums for states, `Result`, small functions, `pub` only for what other modules need.
   Clippy clean (ignore the unused-dependency warnings), `cargo fmt` done.
10. Tests: port the Python tests that cover your modules (the behaviour, not the mocks), as unit tests in the
   module or as `crates/akdbx/tests/x.rs`. `testing::private_folder()` gives a private temp folder. For
   parsers, crypto, canonical texts and file formats ALSO compare with the Python on many inputs: a script in
   `tools/` plus an example in `crates/akdbx/examples/`, as `tools/capsule_interop.py` does. Run the
   Python's own table data through Rust where a test has a table.
11. Dependencies are all in Cargo.toml. Do not edit Cargo.toml or lib.rs unless you cannot avoid it; say so.
12. `cargo test -p akdbx NAME` for your modules only. Limit builds to `-j 4`. Commit on your branch, conventional
   titles, ending with the line `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`. Do not push, open a
   PR, start subagents, or merge.

Report (short): branch and commit; public functions and types that other modules will call; what you compared
with the Python and the counts; every behaviour that is missing or differs; anything in the specification that
looks like a bug (keep the behaviour, only report it).

Shared helpers added after the first commit (branch `feat/rust-port` of `/home/ubuntu/.t3/projects/akdbx-rs`; all
checkouts share one git store, so `git merge feat/rust-port` in yours gets them):
- `site_url.rs`: `UrlParts::parse` (= urlsplit, with `hostname()`/`port()`), `site_origin`, `https_origin` (= totp.https_origin),
  `canonical_origin` (= password_frames.canonical_origin), `normalize_site_url`, `is_ip`, `ends_in_number`, type `Origin` (Display gives the
  serialized origin). Do not write a second URL parser and do not use the `url` crate for security decisions.
- `text.rs`: `strip`, `is_space`, `casefold`, `is_control`, `is_other` (category C*), `category`, `nfc`/`nfkc`, `truncate`.

Second set of modules (broker components). Read `broker/{mod,dispatch,search,session}.rs`, `writes/{mod,login,approvals,organize}.rs`,
`entries.rs`, `failure.rs` first; they are the pattern to follow.
- `Broker` is one struct that owns one struct per component. A component's methods take `&self, broker: &Broker`. Lock order:
  unlock link, vault session, vault lock (`broker.lock_vault()`, reentrant), then short locks. Never hold a short lock (your
  component's own `Mutex`) while you call another component.
- `broker.vault()` gives an `Arc<OpenVault>` snapshot; an `EntryRef` is an entry in one snapshot. `broker.resolve(handle)` uses up a
  handle. A save is `broker.commit(mutate, verify)` and then `broker.writes.invalidate_revision(broker, current)`.
- `Failure` / `Outcome` / `refuse`: `Refused(text)` is a text the caller sees (WriteError, SaveError, TotpError...), `Invalid` is a
  Python ValueError with a per-action text, `Other` is every other exception. `error.answer("generic text")` makes the answer.
- Private pages: `Writes::prepared_page`, `Writes::attempt`, `Kind`, `Write`. Secrets that a page's save needs stay inside `writes/`.
- `tools/broker_interop.py` with `crates/akdbx/examples/broker_requests.rs` sends the same random requests to the Python broker and to
  this one and compares every answer and the saved vaults. Extend the script (new requests, new page calls) for your operations; run it
  with `~/.cache/akdbx-rs-ref/interop.sh` as a model (it uses the main checkout; make your own copy for yours). It finds real differences.
- Do not edit `broker/dispatch.rs` or `broker/mod.rs` more than to add your component's field and its `match` arms. Say so in the report.

Command modules (`x_cli.py` -> `crates/akdbx/src/cli/x.rs`). Read `cli/{mod,general,output,receipt,lifetime,files,request}.rs` first; `general.rs` is
the pattern.
- Options are parsed already: `cli/commands/x.rs` builds them. `args::Matches` gives the values by their Python `dest` name (`args.text`, `word`,
  `flag`, `int`, `path`, `texts`, `is_set`). `args` also holds `socket` (path) and `broker_uid` (int).
- A module gives `pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32>` and is called from the `match` in `cli/mod.rs::run` (add your arm).
  `broker.request(json!({...}))` sends one request, `broker.ping()` asks the capabilities once per command, `broker.call(payload, Call{timeout,
  before_send, handoff})` has options. `RequestError` separates the Python exceptions: `NotRunning` = FileNotFoundError/ConnectionRefusedError.
- Print only with `output::{say, warn, answer, answer_line, refuse, stop}`: `answer` = `json.dumps(.., indent=2)`, `answer_line` = `json.dumps(..)`,
  `refuse` = `{"ok": false, "error": ..}` with status 1, `stop` = a line on standard error with status 2.
- `receipt::Fields` has typed reads of an answer (`is_true`, `number`, `string`, `items`, `has_protocol`).
- Protocol numbers, delivery names, error lists and field lists belong to the module of the component. When that module is in the crate, make its
  constant `pub` and use it. When it is not, put the constant in your file, and say so in the report.
- `tools/cli_run_interop.py` runs both command lines against one scripted broker with random answers and compares output, error text, status and
  requests. Add your commands with good answers to `tools/cli_run_cases.py` (capabilities too), run it with
  `--only 'your-command|...' --count 3000` and two seeds until there is no difference. An unhandled Python exception only needs a status that is not 0.

Third set (December, after most components exist). More shared parts:
- `Broker::start(Settings)`, `Broker::new(..)` (`Arc<Broker>`), `broker.link()` (`broker/link.rs`: the unlock link, its attempts, `quick` = QuickUnlock,
  `results` = PageResults), `broker.fill_approvals`, `broker.sms`, `broker.merges`, `broker.ssh`, `broker.cards`, `broker.identities`, all notification managers.
  `testing::Bench` is a broker on a synthetic saved vault with clocks that a test moves.
- `field_targets.rs` is the common trait of card, identity and code pins.
- Cross-compile checks: `~/.cache/akdbx-rs-ref/cross.sh windows|macos check|clippy|test ARGS` (cargo with zig as the C compiler, targets
  `x86_64-pc-windows-gnu` and `aarch64-apple-darwin`). `wine` 10 is installed: Windows test programs can run with it (use an own WINEPREFIX in a
  temporary folder; `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine`). macOS code can only be compiled here, not run.
- The computer is shared and busy: `-j 3`, long time limits, no polling loops.
