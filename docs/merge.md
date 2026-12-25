# Encrypted vault merge (0.8.0)

```bash
akdbx status
akdbx merge /absolute/path/to/other.kdbx --check
akdbx merge /absolute/path/to/other.kdbx
akdbx merge /absolute/path/to/other.kdbx --refresh-target
akdbx merge /absolute/path/to/other.kdbx --refresh-target --preserve-conflicts --check
akdbx merge /absolute/path/to/other.kdbx --refresh-target --preserve-conflicts
akdbx merge-status OPERATION_ID
```

Require broker 0.8.0 or newer, `merge_protocol: 1`, `merge_available: true` and no recovery
block. The broker privately reuses its held password and key file. Locked
operation returns the existing private HTTPS unlock link and a clear command
continuation. Different source credentials are not supported in this release.

From akdbx 0.46.0, the broker merges KDBX files directly on Linux, macOS and Windows.
No KeePass or KeePassXC installation is required. The built-in engine matches
entries by UUID, keeps the newer entry version and combines
history. A broker deletion pass applies timestamped UUID tombstones; newer edits
survive. Default mode refuses genuine equal-second conflicts and loss of surviving
history/fields. Explicit `--preserve-conflicts` retains every distinct original
active/history entry version in opaque preservation attachments inside the encrypted
KDBX, including original timestamps, fields, attachment bytes and referenced icons.
Newest active values win; equal-time active ties prefer the current disk target,
then broker image, then source. No original timestamp is changed. Native History
can still collapse or prune versions; the verified preservation records retain
them across repeats, reconciliation and history limits. These managed records are
excluded from broker search/fill and password destinations. There is no capsule
restore/view/export command in this release. See the workflow for the documented
format and limits. Destination database settings remain authoritative;
source custom icons/CustomData follow native engine rules. See the workflow for
metadata conflict details and unsupported credential types.

The default still refuses externally changed targets. Explicit
`--refresh-target` requires `merge_refresh_target_supported: true` and combines
the last verified encrypted broker image, the current disk target and the
incoming source. It privately reuses held credentials, retains all three inputs,
checks both native merge stages, then applies all deletion records. Broker-only,
external-only and incoming-only entries survive according to the conflict and
deletion rules. `--check` also works with this option and adopts no state.
Successful reconciliation refreshes the broker and invalidates handles even if
the disk file already held the full result. Bad current keys, incomplete receipts
and races remain failures. This is not a plain reload or a security override.
For the preservation option require `merge_preserve_conflicts_supported: true`
and `merge_preservation_policy: "capsule-v1"`. Use both options for explicit authorized
reconciliation. A transformed merge does not satisfy an unmodified KeePassium
consecutive-save byte contract. The CLI checks the exact policy before sending
the request; raw RPC integrations must do the same. Version 0.6.0 also requires
`merge_active_verification: "semantic-v1"`. It verifies active values separately
from native serialization and independent entry location changes, while keeping
the capsule-v1 format and exact original payloads unchanged. Standard/custom
values, protection against downgrade, attachments, active times/expiry and
native location selection remain checked. Known tag/default/protection/settings
and CustomData clock transformations are documented in the workflow. Refusals
add only fixed aggregate `verification_diagnostics` categories; they expose no
record identities, field names/values or secret digests. Status advertises
`merge_diagnostics: "categories-v1"`. Raw callers must require these capabilities
and verify `active_verification: "semantic-v1"` in saved/check receipts.
PyKeePass is pinned to the
tested 4.2.0; another version disables this policy. `--check` supports both options.
The basic command remains compatible with 0.3.0; the new CLI rejects unsupported
brokers before sending an opt-in. Activating 0.8.0 in place of an older running
process still requires a coordinated restart/private unlock with its latest
encrypted state retained; future external saves need no additional unlock.

Both encrypted originals and a reopened encrypted candidate are retained in a
private recovery directory beside the target. The source stays unchanged.
Replacement uses the existing advisory lock, change checks, restrictive
permissions, fsync and atomic rename. Success refreshes the active broker and
invalidates old selection/write handles. Responses contain only status, counts,
encrypted checksums and durable receipt paths. No plaintext password or raw engine output
is returned or written to disk. A lost response must be resolved with
`merge-status`, not an automatic retry. Incomplete receipts block use after
restart until authorized recovery. Keep competing editors/sync writers away
from the inputs during merge; filesystem advisory locks cannot constrain them.

Read [the supported merge workflow](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/merge.md)
for the normal command path, exact semantics, recovery and activation. A source
update does not replace a running broker. Development uses synthetic vaults and
isolated sockets only; it does not access or restart the production broker.
