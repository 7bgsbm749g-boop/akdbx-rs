# Card processors

A card field may be in a frame of another site only when that frame's exact
HTTPS origin belongs to a payment processor that akdbx trusts. There are two
lists, and the rule is one: an origin on either list may take card fields on
any shop, for every card. Each fill still goes only to the checkout page that
the agent verified, below frames of that page's origin (`card_frame_rule:
"merchant-site-or-processor-origin-v1"`).

| List | Where it lives | Who changes it |
| --- | --- | --- |
| Built-in | `crates/akdbx/assets/card_processors.json`, listed in `status` as `card_processor_origins` | A reviewed pull request, or a trusted user's signed submission |
| The user's | One vault entry, "akdbx: approved payment processors" | Only the user, on a private page with vault credentials |

An approval on the user's list covers the processor's whole site (0.98.0): the
approved origin and every other HTTPS origin of its registrable domain on the
default port, so a processor that moves its card page between its own hosts
(for example from a payment host to a session host) needs one approval. An
approved origin with a port covers only itself, and a host on another
registrable domain needs its own approval (IP addresses and public suffixes are
never approvable). Built-in origins stay exact. To withdraw a site, delete
every line of that site: two approved hosts of one site (from an older release,
or two list entries after a sync) each cover it. A list created before 0.98.0
keeps its old header line until the next approval replaces it. A trusted user may send any
origin that the list covers to the built-in list; the submission stays exact.

A processor origin is an exact serialized HTTPS origin on a registrable domain:
no path, query, user name or trailing slash, lower case, port 443 left out, a
DNS name that is not an IP address, a wildcard or a public suffix
(`card_processor.processor_origin`).

## Approve a processor (`card_processor_approval_protocol: 1`)

```sh
akdbx processors approve --origin https://pay.example.com --shop https://shop.example.net/checkout
```

The command writes nothing. It prints a private page link (`/processor`) for
the user. The page shows the processor's registrable domain in large type, its
exact origin and the shop where the agent met it (as the agent reports it).
Decline takes one click. Approve needs the vault unlock passkey or master password (for a vault with
no master password, its key file or hardware key, as on every private page:
whoever holds that key can open the whole vault anyway): the agent holds the
link, so it must never approve its own request. Then akdbx adds one line to the
vault entry, as a new version of it (a strictly newer modification time, so a
vault merge keeps it):

```text
https://pay.example.com  (approved 2026-12-08, first seen on https://shop.example.net)
```

The user can read and delete lines in KeePassXC; the first word of each line is
the origin, and akdbx ignores any line that is not one. The entry syncs and
stays encrypted with the vault; akdbx never keeps the list in a settings file.
While the vault is locked, no vault origin is trusted. If two entries carry the
list (two brokers approved before their vaults synced), the origins of both
count, and new approvals extend the older one. Agent commands never move,
delete, restore or edit this entry or the submission key (`move-entry`,
`delete-entry`, `edit-entry`, `add-url` refuse them): only this page or the
user in KeePassXC changes them, so a list the user moved to the recycle bin
stays withdrawn. The page refuses an origin on the shop's own site (it needs no
approval), one already on either list or on the site of an approved origin, and anything that is not a processor
origin. It is single use, has the save page lifetime (default 5 minutes, at
most 30), and stops when the vault locks or the unlock link is blocked or
replaced.

`akdbx processors list` prints both lists and the public part of the user's
submission key, never a secret.

## Send a processor to the built-in list (`card_processor_submission_protocol: 1`)

A trusted user can send an origin from their own list to the built-in list,
for every akdbx user, or ask to remove one.

1. Once: `akdbx processors key` makes a dedicated Ed25519 key in the vault
   ("akdbx: card processor submission key") and prints only its public key. A
   maintainer adds it to `crates/akdbx/assets/card_processor_submitters` (OpenSSH
   allowed signers, `namespaces="akdbx-card-processor"`) in a reviewed pull
   request. akdbx uses this key only inside a private approval: it is
   not a KeeAgent SSH key, so the SSH agent never offers it.
2. To send: tick "Also send it to akdbx's built-in list" on the approval page
   (shown only when this release trusts the vault's key), or run
   `akdbx processors send --origin ORIGIN` (`--remove` to ask for a removal;
   the repository's list decides, so an addition that merged after the user's
   release can be withdrawn before it ships) and approve its page with the
   vault unlock passkey or master password. akdbx signs this text with
   OpenSSH's signature format (`ssh-keygen -Y sign`, SHA-512):

   ```text
   akdbx card processor list v1
   add
   https://pay.example.com
   2026-12-08T12:00:00Z
   ```

3. `akdbx processors open-pr WRITE_HANDLE` opens the pull request with `gh`
   (a branch in the repository, or in the user's fork without push access). It
   changes only `card_processors.json`, by one record: the origin, the time and
   the signature. It never names the shop or anything about a purchase.

The `Card processor submission` workflow runs from the base branch with
`pull_request_target`; it never checks out or runs the pull request's code. It
fixes the base branch's commit, reads the one changed file of the pull
request's head commit through the API and checks, with that base commit's
`tools/processor_submission.py` and submitters file:

- from where its branch starts to its head commit, the pull request changes
  only the list file, which stays a regular file, by exactly one record in the
  canonical format; the default branch may have moved since, but not its list
  file (otherwise update the branch);
- the signature verifies with `ssh-keygen -Y verify` against a trusted key in
  the namespace `akdbx-card-processor`; one trusted signature is enough;
- the origin is a processor origin (exact HTTPS, no IP address, Public Suffix
  List rules);
- an addition is not listed yet; a removal is listed;
- the time is not in the future and not older than 30 days, and is newer than
  the last removal (or addition) of the same origin, so an old signature cannot
  be sent again.

Then a separate job runs the same checks again with the default branch's
commit at that moment (its list, tools and trusted keys), and makes a merge
commit of exactly that commit and the checked head. Just before the push it
checks that the pull request is still open, not a draft, and on the same base
and head (a draft is checked again when it is marked ready). The push names that
commit as the branch's expected old value, so GitHub refuses it if anything
landed in between, and the check must run again; `main` stays equal to the
default branch.
Only a submission that passed the checks waits for that job, in order and one
at a time, so no submission replaces a waiting one. An addition ships in the next normal release. A removal ships
at once: the workflow raises the patch version, tags it and starts the Release
workflow. The origin stays on the sender's vault list either way.
