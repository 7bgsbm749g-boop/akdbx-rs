# Merge encrypted KeePass databases (0.8.0)

Use the broker that owns the destination vault. The command is authorization
for this scoped merge. No GUI, second unlock service, key export, or per-step
approval is needed. Never use a real vault for development tests.

For native KeePassium consecutive saves, read the separate
[exact-byte admission prototype](snapshot-admission.md). A transformed merge
does not satisfy that byte contract. Admission requires retention-policy review;
capsule-v1 remains unchanged.

## Normal path

Use the installed CLI's absolute path from private deployment configuration.
Global socket and trusted unlock-origin options go before the subcommand;
`AKDBX_UNLOCK_ORIGIN` can supply the origin for all calls.

```bash
akdbx --version
akdbx status
akdbx merge /absolute/path/to/other.kdbx
akdbx merge /absolute/path/to/other.kdbx --refresh-target --preserve-conflicts
```

Require CLI and broker version `0.8.0` or newer, `merge_protocol: 1`,
`merge_available: true`, `locked: false`, and `recovery_required: false`.
`merge_engine` reports the detected engine. An older broker's missing capability
is not permission to extract its held key or patch its memory. Coordinate
activation with its owner after any pending login/reset has ended.

The basic merge remains compatible with 0.3.0. External-change reconciliation
requires 0.4.0 and `merge_refresh_target_supported: true`; the new CLI checks
that capability before sending an opt-in request to a broker. The protocol
version stays 1 because the options are additive. Version 0.5.0 adds
`--preserve-conflicts`; require `merge_preserve_conflicts_supported: true` and
exact `merge_preservation_policy: "capsule-v1"`. The CLI checks both before
sending the request. A raw RPC integration must perform the same check before
using boolean `preserve_conflicts: true`; an old broker can ignore unknown fields.
Version 0.6.0 additionally requires `merge_active_verification: "semantic-v1"`
and advertises `merge_diagnostics: "categories-v1"`. The new CLI rejects 0.5.0
before sending a preservation merge. It sends `active_verification: "semantic-v1"`;
the broker refuses unsupported requested verifiers. Existing raw preservation
requests without that field remain supported by 0.6.0, with semantic verification
always enabled. Integrations must check the capability and the exact
`active_verification` in the durable result. Capsule-v1 identity, payload bytes
and preservation semantics have not changed; this is a separate active verifier.

The already-unlocked broker reuses its password and key-file bytes privately.
The agent receives status, counts, encrypted-file SHA-256 hashes, an operation ID,
and a receipt path. Entry titles, passwords, plaintext XML, and native engine
output are never merge responses. Search remains a separate authorized metadata
operation. The source file is unchanged.

If locked, the command returns the existing private HTTPS `unlock_url` and a
continuation. Give that exact link to the user. After private unlock, repeat the
same command with the reported ID:

```bash
akdbx merge /absolute/path/to/other.kdbx --refresh-target --preserve-conflicts --operation-id OPERATION_ID
```

Keep the original command's options when continuing. The ID is 32 lowercase
hexadecimal characters. The CLI prints it to stderr
before sending the request. Keep it to recover from a lost connection. No work
is queued behind a locked response. Unlock alone does not authorize a later
automatic merge without the repeated explicit command.

Both databases must use the same master password and, if configured, the same
key file. Different source credentials, key-file-only databases and hardware keys
are unsupported. Master passwords can contain line breaks. Spaces,
punctuation, Unicode and emoji are preserved without trimming or normalization.
An unreadable source does not establish that the user's password is wrong.
Do not troubleshoot by requesting secrets in chat, arguments, or environment
variables. This release does not add a separate source-password form.

## Preview and receipts

```bash
akdbx merge /absolute/path/to/other.kdbx --refresh-target --preserve-conflicts --check
akdbx merge-status OPERATION_ID
```

`--check` performs the full encrypted staging, engine merge and reopen checks;
it does not replace the destination or refresh/invalidate broker state. It
retains encrypted evidence and a `checked` receipt. A later real merge performs
fresh checks and needs a new ID. A check is not a reservation against external
changes. A merge with no native/deletion changes returns `unchanged` without
replacing the target. A source that still contains tombstoned entries can cause
native add/delete work again; the logical records remain unchanged but
the encrypted candidate can be saved again. Reuse of an existing ID retrieves
the prior receipt; never reuse an ID
for a different source, mode, or intended operation.

Each accepted operation creates a mode-0700 directory beside the target:
`.TARGET.kdbx.akdbx-merge-ID/`. It retains `target.kdbx`, `source.kdbx`, and the
verified `candidate.kdbx` (all encrypted, mode 0600) plus a nonsecret
`receipt.json` (0600). Some early failures cannot create every snapshot. Files
are not automatically pruned. Exclude these hidden recovery directories from
cross-device synchronization if the vault directory is synced. Account for disk
space for both originals, the candidate and the replacement staging file.

Receipts survive broker restart and can be queried while locked. `saved` means
replacement, target-directory fsync, encrypted readback, in-memory refresh, and
receipt fsync completed. Previous selection handles are cleared; pending
password writes fail as stale and generated secrets/references are discarded.
Get fresh search handles after a saved merge.

## Reconcile an externally replaced target

An external editor or sync writer can replace the target with an older branch
that lacks entries previously saved by this broker. The default command still
refuses a stale target. Do not restart/reload simply to discard that broker
state. Explicitly authorize reconciliation with:

```bash
akdbx status
akdbx merge /absolute/path/to/other.kdbx --refresh-target --preserve-conflicts --check
akdbx merge /absolute/path/to/other.kdbx --refresh-target --preserve-conflicts
```

Require `merge_refresh_target_supported: true`, `merge_available: true`,
`locked: false` and no recovery block. A compatible unlocked broker needs no
additional private unlock for this operation. The option is authorization to
reconcile these inputs; it does not weaken the path, key-file, race or recovery
checks. An older broker cannot provide this behavior merely because a new CLI
is installed. Raw RPC callers must also check the capability before sending
boolean `refresh_target: true`; an older broker may ignore unknown fields.

The broker retains its last verified encrypted image on unlock and after every
durable password save or merge. Under the target lock, reconciliation snapshots
all three encrypted inputs: `broker.kdbx` is that verified broker image,
`target.kdbx` is the current disk file, and `source.kdbx` is the requested input.
It privately opens the current target with held credentials, merges the broker
image into the current target with the native engine, reopens/checks that stage,
then merges the requested source and reopens/checks again. `reconciled.kdbx`
retains the first native stage when distinct. Destination settings come from the
current disk target. No stage is a plain reload that discards broker-only data.

Deletion records from all three inputs are applied only after both native
merges. Newer surviving edits can therefore keep history from the earlier
stages. Without preservation, equal-second conflicts and history/field/entry
loss fail closed. With preservation, all original entry versions are verified
in encrypted capsules, including records removed by valid live deletions. All
three snapshots are retained before private target/source open or native merge.
The existing deletion and metadata policies below still apply.

The receipt adds `refresh_target`, `target_refreshed`, `broker_sha256` and
`disk_before` counts. `target_refreshed` means the target identity differed from
the broker's last verified revision. `--check` leaves the broker vault, verified
image, expected file identity, pending writes and handles unchanged. A real
successful reconciliation updates them and invalidates old handles/pending
writes. If the current target already contains all inputs, `unchanged` can still
mean the broker adopted a new external revision after file/directory fsync and
race checks. Get new handles after this result too. A final receipt failure
after adoption is uncertain and blocks further vault use.

Wrong current-file credentials, missing/inconsistent verified broker images,
changed key files, concurrent file changes, or incomplete prior receipts never
cause an automatic reset. The held broker state stays available after an
ordinary pre-save failure; an uncertain/interrupted operation remains blocked.
Use `merge-status` and the retained encrypted files for recovery. There is no
security override flag.

For explicit reconciliation of a retained upload, use both
`--refresh-target --preserve-conflicts` and require the exact durable policy and
verifier before reporting merge success. A transformed merge cannot be
acknowledged as seamless native KeePassium PUT: it changes the client's cached
encrypted-byte representation. Read [snapshot admission](snapshot-admission.md)
for the separately reviewed conditional byte-preserving policy. Never use
unconditional PUT, plain reload, pending-work acknowledgement or an automatic
slow-merge fallback. These commands do not provide WebDAV transport themselves.

## Preserve equal-second versions

Same-second differences can occur in active entries, histories, or both. They
do not prove separate live edits. The default now normalizes benign indentation,
known field order, empty defaults and equivalent boolean representations, while
keeping password whitespace, custom fields, unknown ordered metadata and
attachment bytes distinct. It still refuses genuine collisions.

`--preserve-conflicts` authorizes a different, explicit preservation policy:

- Keep the native UUID-based merge and its newest-active-value rule. Active
  ties prefer the current disk target, then the verified broker image, then the
  incoming source. A two-input merge prefers the target. Verify this selection
  after reopening. No original record timestamp is changed to invent an order.
- Before native merging, collect every distinct original active/history entry
  version from all inputs and all existing preservation records. Retain original
  UUIDs, all original times, fields/flags, custom metadata, original grouping
  context, attachment bytes and referenced custom icon data in structured
  capsules. These are opaque binary attachments **inside the encrypted KDBX**,
  with deterministic container UUIDs in a reserved managed group. They do not
  require another password or unlock service. No plaintext file is exported.
- Restore and verify every capsule byte after each encrypted native stage and
  after final encrypted save/reopen. Timestamp-keyed native History and history
  limits may collapse/prune versions; complete originals remain in capsules.
  The generic container records have fixed bookkeeping times; embedded original
  times remain exact. Native active records are never replaced by title matches.
- Live deletions still apply. Capsules deliberately retain original versions of
  deleted entries, without reviving them as active logins. They are excluded from
  broker search/fill, duplicate checks and password-write destinations, and marked
  nonsearchable/non-autotypable for native clients. Subsequent supported writes,
  repeated merges and reconciliation validate and retain them. Identical logical
  versions deduplicate; new versions consume additional encrypted space/memory.

Receipts identify `preserve_conflicts`, `preservation_policy: "capsule-v1"` and
`preserved_versions`. Counts separate active `entries` from `archived_versions`.
The full policy composes with `--check` and `--refresh-target`; previews retain
their staged capsules but adopt no broker state. Reuse an operation ID only for
that same request. Uncertain/incomplete receipt rules remain unchanged.

There is no capsule restore/view/export or purge command in this release. Native
History alone must not be treated as the complete preservation ledger. Do not
edit the managed group or extract capsule contents with an ad hoc agent script.
The [capsule format](preservation-format.md) documents the internal recovery
representation and checks. Capsule corruption, reserved UUID collisions,
unreadable protected fields or an unverified active selection fail closed. This
policy preserves original entry records; it does not independently reconcile
all competing database/group settings, which still follow native semantics.

Read [active verification and safe diagnostics](selection-verification.md) for
the exact semantic-v1 rules and fixed refusal categories. Active standard/custom
values and attachment bytes remain exact; native serialization and independent
location changes are checked separately. Do not accept a wrong active result
merely because its capsule ledger retained originals.

## Semantics and dependencies

akdbx 0.46.0 and later use the built-in `akdbx-native-v1` engine on Linux, macOS and
Windows. All three platforms reuse the unlocked broker's credentials in memory.
Install the Python package and its dependencies with `pip install .`. The
preservation verifier uses the bundled dependency on PyKeePass 4.2.0. No
KeePass or KeePassXC program is required.

The merge matches entries and groups by UUID. It
preserves the newer entry's value, fields and modification time, and merges
older values into history. Group moves use `LocationChanged`; newer group
properties follow the native engine's rules. Without `--preserve-conflicts`,
equal-second conflicting entry or history values are refused before the engine
can discard one. A post-merge
check refuses loss of any surviving entry version, history, field or attachment
content, including native history-limit pruning. Such a failure leaves the
target unchanged. Use the explicit preservation policy when complete original
versions must survive native history limits or timestamp collisions. Its
capsule verification replaces the default history-membership check; active
selection and deletion checks still apply. In both modes the destination keeps its
recycle-bin settings. The merge refuses if a surviving entry under another input’s
recycle bin would become available for autofill in the destination.

After merging all input branches, the broker reconciles their deletion records. It will
union deletion UUIDs, use the earliest deletion time per UUID (KeePassXC
Synchronize convention), delete entries whose modification time is not later
than that time, and delete old empty groups from the bottom up. Newer edits and
groups with surviving children remain. All consolidated deletion records are
retained, including obsolete records, to avoid silently dropping tombstones.
There is no title matching, plaintext export, or entry-XML concatenation.

Destination database identity, name, settings and encryption credentials remain
authoritative. The broker copies missing custom icons and database CustomData
keys. For an existing icon UUID it keeps the target icon. For an existing
CustomData key it uses the source value only when both items have modification
times and the source is newer. An item without its own clock uses its
database dictionary clock when available. Imported keys retain their effective
modification times. An empty target dictionary can inherit the clock of the first
imported keys. Otherwise, it keeps its clock. Each database keeps its own random slug.
The encrypted snapshots retain both originals.
The broker keeps the target cipher and KDF. When importing a newer KDBX 4
minor version into a changed KDBX 4 target, it retains the higher minor version.
A KDBX 3 target refuses changes that need KDBX 4 or 4.1, including entry or
group plugin data, per-item metadata clocks, and group tags. A restore location
for a moved entry or group requires a 4.1 output so KeePassXC retains it across
saves. The broker upgrades a 4.0 target when needed. Conflict
preservation stores plugin data and therefore needs a KDBX 4 destination.

## Failures and recovery

- `vault locked`: share the returned private link, then repeat the scoped merge.
- `merge unavailable`: inspect version/capabilities, dependency and target path
  safety. Installing new source does not update a running broker.
- Source cannot open: retain both inputs, confirm which encrypted source was
  selected and whether its credential/key-file requirements match. This is not
  proof of an incorrect password. Different-source-key merges are unsupported.
- Stale target: the default refuses it. Use the explicit `--refresh-target`
  path above to combine the verified broker image, current target and incoming
  file without another unlock on 0.4.0. Do not discard broker-only data by reload.
- Conflicting same-second records or native history pruning: retain inputs and
  use a new operation ID with `--preserve-conflicts` on verified 0.6.0/capsule-v1.
  Include `--refresh-target` when reconciling external changes. This authorizes
  encrypted capsule preservation and the documented active tie preference.
- Changed key file or wrong current-file key: retain all inputs and reconcile
  the cause privately. The option does not reset the broker or bypass key checks.
- Stale source: preserve its latest bytes. Review the retained input snapshot,
  select a stable source, and start a new operation.
- Busy: the operation did not start. Check the known ID first. Let the active
  save finish before a deliberate new request.
- Failure before replacement: the receipt says `failed`; the original target
  remains. Fix the reported cause and use a new ID.
- Active verification refusal: use only the fixed `verification_diagnostics`
  categories documented in the reference above. Retain encrypted inputs and
  the receipt. Confirm semantic-v1 capabilities and requested/result verifier.
  Do not restart/re-unlock merely to repeat unchanged code, inspect decrypted
  records, or infer an incorrect master password from a metadata refusal.
- Timeout/disconnect: do not repeat blindly. Use `merge-status ID`. `checked`,
  `unchanged`, or `saved` describe that operation only. A missing receipt is not
  proof that the request never ran; wait for broker health and inspect again.
- `uncertain`, `preparing`, `prepared`, missing/corrupt receipt in an existing
  bundle, or failed durability: stop writes and automatic retries. The target
  may already have changed. Compare encrypted target/candidate hashes and the
  retained originals. Do not infer success from file presence. The current
  broker blocks vault use after an uncertain replacement; a fresh unlock also
  blocks if incomplete merge bundles remain. After an authorized recovery has
  established the intended encrypted target, archive the entire uncertain
  bundle outside the target directory, then restart and privately unlock.
  No automatic rollback or recovery override is exposed.

The existing advisory `.TARGET.akdbx.lock` serializes cooperative broker saves.
Source/target inode, timestamps and checksums are checked before replacement;
target-directory identity and key-file digest are checked too. Symlinked source
files/ancestry, wrong owners, multiple hard links, nonregular files and unsafe
directory ancestry are rejected. Do not edit or sync-replace either input while
merging: an advisory lock cannot constrain an uncooperative external editor or
eliminate the final check-to-rename race. Pause competing editing/sync through
its authorized owner when needed; merge itself does not alter sync services.

## Activation by the originating workflow

Do this only after the source repair thread has finished and its exact tested
commit/report has been reviewed. The development thread does not activate code
or merge real vaults.

1. Install the reviewed, tested package/commit into the broker's environment. For a
   source checkout, select the tested commit and run `.venv/bin/pip install -e .`.
   Keep the native dependency above available. Preserve existing uncommitted
   work; do not reset a checkout or force-push.
   Resolve the absolute CLI path from private deployment configuration. Verify
   that its interpreter imports `akdbx` from the reviewed installation. For an
   editable installation, verify the reviewed checkout commit and confirm that
   the loaded source has no unreviewed changes;
   for a packaged installation, verify the reviewed artifact. A matching version
   and capability set alone do not establish code identity.
2. End pending fills/resets with the broker's owner. Before stopping an older
   broker, preserve its latest durable encrypted state and receipt. If external
   replacement has removed it from disk, identify its retained encrypted saved
   candidate before proceeding. Do not stop a broker whose latest state exists
   only in memory. This option preserves state within a compatible running
   broker; it does not transfer an older process's memory to the new process.
   Coordinate a normal restart and private re-unlock for version activation.
   Never extract a key, hot-patch memory, or start a second unlock service.
3. Start the installed CLI with the intended target, original socket, key-file
   option (if any), desktop environment and existing private HTTPS mapping:
   `/VERIFIED/DEPLOYMENT/.venv/bin/akdbx --socket /KNOWN/PRIVATE/broker.sock serve /INTENDED/base.kdbx`.
   Replace the CLI placeholder with the verified absolute path; do not resolve
   this startup command through PATH. The CLI does not create a launch receipt.
   The owner must create one as part of this launch, before accepting work.
   In the owner's private deployment state directory (mode `0700`), create a
   new mode-`0600` JSON file with the following nonsecret fields: absolute CLI
   path, interpreter path, imported module root, verified commit/artifact digest,
   intended socket path, broker UID, kernel boot ID, actual broker PID and its
   kernel start-time ticks. Obtain the PID from the launcher or supervisor for
   the newly started broker; do not use a shell/wrapper PID or select a process
   by name. On a VPS, use its supported session/supervisor launch workflow.

   On Linux, read the boot ID from `/proc/sys/kernel/random/boot_id`, interpreter
   path from `/proc/PID/exe`, and start-time ticks from field 22 of `/proc/PID/stat`.
   Parse the stat fields after the final `)` of the process name; the start time
   is index 19 in that remaining whitespace-separated list. Record the code
   identity verified immediately before this launch, while the installation is
   held stable. Do not infer it from a version string or record an old process
   against files changed after it started.

   To check this record, validate the original private socket with the verified
   CLI's `status`, then connect to that same socket as its owner and read Linux
   `SO_PEERCRED` using `struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET,
   socket.SO_PEERCRED, struct.calcsize('3i')))`. The returned PID and UID must
   match the recorded broker PID and configured UID. Close this diagnostic
   connection without sending any request. Read the recorded PID's boot ID,
   start-time ticks and interpreter path again and require exact matches.
   A mismatch or a missing record requires a new coordinated, verified launch;
   do not create a retrospective receipt for an unverified running process.
   Retain the receipt privately for this process's lifetime.
   Checking source files after an older process started does not prove which
   code that process loaded. Keep the verified installation stable while it runs.
   No additional unlock service is required.
4. Give the returned private unlock link to the user. Check that CLI and broker
   versions match the tested deployment and are 0.8.0 or newer. Confirm the broker's code
   identity against the launch receipt from step 3. Use the same absolute CLI
   for `--version` and `status`, rather than another installation on PATH. Check merge
   capabilities, including `merge_refresh_target_supported: true`,
   `merge_preserve_conflicts_supported: true` and exact policy `capsule-v1`.
   Also require `merge_active_verification: "semantic-v1"`, and verify
   `active_verification: "semantic-v1"` in the durable result. Install the final
   tested version before one coordinated restart/private unlock. A currently
   unlocked older process cannot acquire new code without restart; later
   compatible merges reuse held credentials. Do not extract keys or hot patch.
   Run the authorized merge command above; keep its receipt. Later compatible
   external replacements can be reconciled without a new unlock or restart.
5. Verify `saved`/`unchanged`, checksums and expected nonsecret results before
   resuming the separate synchronization workflow. Synthetic tests do not
   establish real-vault behavior or iPhone/Android editor adoption.
