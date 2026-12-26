# Releasing akdbx

Each version has one GitHub release for every platform. It holds one binary wheel
per platform:

| Wheel | For |
| --- | --- |
| `akdbx-VERSION-py3-none-manylinux_2_17_x86_64.whl` | Linux on x86-64, glibc 2.17 or newer |
| `akdbx-VERSION-py3-none-manylinux_2_17_aarch64.whl` | Linux on arm64, glibc 2.17 or newer |
| `akdbx-VERSION-py3-none-macosx_11_0_arm64.whl` | macOS 11 or newer on Apple silicon |
| `akdbx-VERSION-py3-none-macosx_11_0_x86_64.whl` | macOS 11 or newer on Intel |
| `akdbx-VERSION-py3-none-win_amd64.whl` | Windows 10/11 on x86-64 |

A wheel is a ZIP archive with the three built programs, the agent skill and the
licenses. pip, pipx and uv can install it, but the programs do not need Python.
The npm package and `akdbx isolate` unpack the same wheels. Do not make separate
releases for one platform: the CLI and broker check each other's version and
capabilities, and one version must mean the same code everywhere.

`main` is the release line. `master` must stay equal to `main`; do not merge
pull requests into it separately.

## Cut a release

1. On a branch from `main`, set the new version in `Cargo.toml`
   (`[workspace.package]`) and write it into the lock file:

   ```sh
   cargo update --workspace
   ```

   Add a short entry for user-visible changes where the documentation or skill
   references describe versioned capabilities.

   The browser extension has its own version, independent of akdbx releases:
   see [Extension version](#extension-version).
2. Merge the pull request into `main` when GitHub's merge requirements are
   met. Optional checks can finish after the merge. Fast-forward `master`
   to the same commit.
3. Tag the merge commit and push only the tag:

   ```sh
   git switch main && git pull --ff-only
   git tag -a v1.2.3 -m "akdbx 1.2.3"
   git push origin v1.2.3
   ```

The `Release` workflow then:

- refuses a tag that is not `vX.Y.Z`, that does not match the
  version in `Cargo.toml`, or whose commit is not on `main`;
- runs the `Tests` workflow on the tagged commit, except when CI already passed it on exactly that
  code (`tools/release_ci.py`): the push run on `main` for the tagged commit, or the pull request
  run for the merged head whose test merge (read from its checkout log) has the tagged commit's
  tree. The newest such finished run decides, so a newer failure runs the workflow again; if the
  lookup fails, the workflow runs. A failed, cancelled or timed-out workflow stops the release.
  Merge an up-to-date pull request and tag at once, and the release starts building in a minute;
- builds the programs of each platform in `programs.yml` (Linux with `cargo zigbuild` against glibc 2.17, macOS and
  Windows on their own runners), packs each set into its wheel (`tools/build_wheel.py`), adds the
  source archive `akdbx-VERSION-source.tar.gz`, writes `SHA256SUMS`, and installs the wheel of
  each platform into a clean Linux, macOS and Windows environment (`tools/check_install.sh`,
  which the `package` jobs of `Tests` also run for every pull request, so an install failure
  shows before the tag);
- installs the Linux wheel once more and writes the generic browser extension
  (fill extension 0.19.0+, the same files for every user) as release assets:
  `akdbx-extension-chrome-VERSION.zip` and the unsigned
  `akdbx-extension-firefox-VERSION.zip` (`akdbx extension pack`, where
  VERSION is the built extension version);
- has Mozilla sign that Firefox ZIP on addons.mozilla.org (unlisted channel)
  as `akdbx-extension-firefox-VERSION.xpi`, with the API key in the GitHub
  Actions secrets `AMO_JWT_ISSUER` and `AMO_JWT_SECRET` (only that step sees
  them; see [Firefox: how the release signs](firefox.md#how-the-release-signs));
- adds the extension files to `SHA256SUMS` and records a GitHub
  build-provenance attestation for every file;
- if Mozilla is still reviewing the Firefox build after 20 minutes, publishes
  without the signed XPI, says so in the release notes, and lets the
  `firefox-signature` job add the XPI (with its own `.sha256` file and an
  attestation) and update the notes when Mozilla signs it; re-run that job if
  it also ends first;
- publishes the release with the platform table from
  `.github/release-notes.md` and generated change notes;
- builds the npm package around the same wheels
  (`tools/build_npm_package.py`), installs it on Linux, Windows and macOS and
  runs it, and after the GitHub release publishes it to npm with provenance.

## macOS jobs

GitHub's macOS runners are scarce, so the macOS jobs of `Tests` run only for a
change that is specific to macOS (`tools/ci_macos.py`): a file in `crates` with
`macos` in its name, or a line that names macOS or Darwin in `crates`,
`Cargo.toml` or `tools/check_install.sh`. A pull request is compared with its
base branch, and a tag with the previous version tag. In other pull requests
these jobs are skipped, and nothing waits for them. A release still builds and
installs the macOS wheels every time, because each platform has its own
programs.

## npm

The npm package `akdbx` (`npm/`) holds the five release wheels and their SHA-256.
Its launcher (`npm/lib/launch.js`) needs only Node.js. At the first run it
unpacks the programs and the skill for this computer into one private folder
per user, and then runs the akdbx command. An npm update puts the new programs
in the same places, so the service, extension launchers and skill link from
`akdbx setup` stay valid. `node --test tests/test_npm_package.js` tests it with
stand-in wheels. To build the package from the wheels that a folder has:

```sh
python tools/build_npm_package.py dist build/npm --partial
npm pack ./build/npm
```

The `Publish to npm` job uses npm trusted publishing: no npm token is stored
in GitHub. The package settings on npmjs.com name this repository and the
workflow file `release.yml` as the trusted publisher. If you rename the
workflow, change that setting in the same change.

If the GitHub release is published but the npm job fails, fix the cause and
rerun only the failed job: the tarball is the workflow's `npm` artifact. Do not
publish a version by hand that differs from the release wheels. npm does not
allow a version to be published twice.

If any step fails, nothing is published. Fix the problem with a new version;
do not move or reuse a published tag. Two exceptions concern only Mozilla's
signature:

- Without the two secrets the signing step reports `state: "unsigned"`, and
  the release still publishes everything else with a line in its notes that
  it has no signed Firefox add-on.
- AMO review can take minutes, sometimes hours. The signing step stops after
  20 minutes. If AMO has the version and only the review is still running,
  the step reports `state: "pending"` and the release publishes everything
  else, with a paragraph in its notes that the signed Firefox add-on is not
  available yet. The `firefox-signature` job then waits up to 5.5 hours more
  for the same version, adds the signed XPI (with its own `.xpi.sha256` file
  and an attestation) and changes that paragraph. If that job also ends first,
  re-run it (only it): it finds the version on AMO and waits again, without a
  second upload. Any other time-out (before AMO has the version, or while
  the step attaches the source archive or downloads the signed file) still
  fails the run: re-run the failed jobs.
- A version that AMO rejected, disabled or deleted cannot be used again: bump
  the fill extension version and cut a new release. If that happens after a
  pending release was published, the `firefox-signature` job fails and
  changes the notes to say that this release has no Mozilla-signed add-on.

The owner sets the secrets in the repository's Actions settings
(`AMO_JWT_ISSUER` is the AMO JWT issuer, `AMO_JWT_SECRET` the JWT secret, from
<https://addons.mozilla.org/en-US/developers/addon/api/key/>). Only the AMO
account that owns the add-on ID `akdbx@akdbx.org` can sign.

## Extension version

The fill extension's version is `"version"` in
`crates/akdbx/assets/fill_extension/manifest.json`. `akdbx extension build` keeps it
and adds a fourth part from the built contents (0.35.2+, so Chrome loads a
new service worker for other contents); it does not copy the akdbx version.
That four-part version is also the version of the release's Firefox add-on
that Mozilla signs, and AMO accepts each version string only once: a release
with the same extension contents reuses the signed version that AMO already
has. Bump it in the same pull request as any
change to the files the build writes (every file except `config.js`, which
holds only that version; this
includes the generated `content.js`, which copies the CDP route's DOM checks,
so a change to those checks also changes the extension):

- patch (`0.1.1`) for fixes;
- minor (`0.2.0`) for features;
- major (`1.0.0`) for a protocol break that needs a matching broker.

`tests/fill_extension_fingerprint.json` records a SHA-256 fingerprint of the
built files with the version. `tests/e2e/test_extension.py` fails when the
contents change but the version did not. After the bump, build akdbx and
record the new fingerprint:

```sh
cargo build --release
cd tests/e2e
AKDBX_UPDATE_EXTENSION_FINGERPRINT=1 python -m unittest test_extension.ExtensionFiles
```

The test writes the record only when the version is higher than the recorded
one. The extension version is not tied to an akdbx release: a release can ship
the same extension version, and one release can include several extension
bumps.

## Install or upgrade a broker from a release

Download the assets from the release and verify them before use:

```sh
gh release download v1.2.3 --repo 7bgsbm749g-boop/akdbx-rs
sha256sum --check SHA256SUMS
gh attestation verify akdbx-1.2.3-py3-none-manylinux_2_17_x86_64.whl --repo 7bgsbm749g-boop/akdbx-rs
gh attestation verify akdbx-extension-chrome-*.zip --repo 7bgsbm749g-boop/akdbx-rs   # likewise each extension file
```

The extension files need no rebuild on the broker: they are the same generic
build that `akdbx extension build` writes, for every user. Unzip the Chrome
ZIP into the folder that the browser loads (or rebuild it there), and install
the signed Firefox XPI over the old add-on.

Install the wheel of the platform, or unpack its programs into a new release
folder if the host's private deployment notes use one. Keep the three programs
in one folder. Keep the previous release folder for rollback.

To set up a new broker after the install, run `akdbx setup` (0.27.0+); see
[Quick start: akdbx setup](quick-start.md#quick-start-akdbx-setup). It finds the
skill that the wheel ships under `share/akdbx/skills/akdbx`, beside the folder
of the programs.

Restarting a broker locks its vault. Use the host's existing restart procedure
and browser-control lease, confirm that exactly one broker runs the new
version, and give the user the broker's private unlock link. Record the
deployment in the host's private evidence store. Host names, paths, vaults and
service names belong in private deployment notes, not in this repository.

## Android provider and Remote

The provider and [AKDBX Remote](android-remote.md) take their version from
`Cargo.toml`. The release build creates two unsigned APKs.
Only the publication job receives signing secrets. Set
`AKDBX_ANDROID_KEYSTORE` to a single-line base64 encoding of a single-key
PKCS12 store and `AKDBX_ANDROID_PASSWORD` to its password. Use the same
password for the store and key. Keep a protected backup. Retain the original
signer for every update so Android preserves users' local databases.

When both secrets are absent the workflow omits both APKs. When configured it
signs, verifies and includes `akdbx-android-VERSION.apk` and
`akdbx-android-remote-VERSION.apk` in the checksums and
provenance alongside the other release files. A partial or invalid signing
configuration fails publication. Never publish an APK signed with a debug key.
