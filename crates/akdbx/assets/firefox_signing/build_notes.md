# Source of the akdbx Firefox add-on {version}

akdbx {package} generated this add-on (https://github.com/7bgsbm749g-boop/akdbx).
This archive holds the exact akdbx package that built it (`akdbx/`), without
compiled files and without the Android helper binary, which the add-on does not
use. The add-on is the same generic build for every user: it holds no broker
address and no per-user value.

- `akdbx/fill_extension/` holds the add-on's files as written. No minifier,
  bundler or transpiler runs.
- `content.js` is generated: `akdbx/extension_host.py` (`_content_script`)
  replaces each `__MARKER__` placeholder in `fill_extension/content.js` with a
  JavaScript constant from `browser_password.py`, `browser_card.py`,
  `browser_code.py`, `browser_identity.py`, `card_processor.py` and
  `password_frames.py`.
- `manifest.json`: `_manifest_for('firefox', ...)` adds the Firefox fields and
  the version {version} (the source version and a fourth part from the
  contents, `built_version`).
- `config.js` holds only that version.
- `jsQR.js` and `jsQR.LICENSE`: jsQR 1.4.0, unmodified
  (`akdbx/import_assets/VENDOR.txt` names the npm package and its integrity).

Rebuild with Python 3.11 or newer, in the folder that holds this file:

    python -m pip install {requirements}
    python rebuild.py OUT

`rebuild.py` calls `extension_host.build_files('firefox')` and writes every
file of the add-on to OUT and the archive to OUT.xpi. Each file equals the
submitted one, and OUT.xpi equals the uploaded archive byte for byte
(SHA-256 {sha256}).
