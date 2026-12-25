# Source of the akdbx Firefox add-on {version}

akdbx {package} (https://github.com/7bgsbm749g-boop/akdbx-rs) built this add-on.
It is the same generic build for every user: it holds no broker address and no
per-user value. No minifier, bundler or transpiler runs.

- `fill_extension/` holds the add-on's files as written
  (`crates/akdbx/assets/fill_extension/` in the repository). The build copies
  all of them unchanged, except the next two.
- `content.js`: the build replaces each `__NAME__` mark with the text of
  `parts/NAME.js`. These are the checks of a page that the akdbx broker also
  runs through the browser's debugging protocol. They come from
  `crates/akdbx/assets/page_scripts/`; the program joins and adapts them with
  plain text replacements (`content_parts` in
  `crates/akdbx/src/extension_host/build.rs`), and `parts/` holds the result.
- `manifest.json`: the build sets the version {version} and the Firefox fields.
  `rebuild.py` shows each change. The last part of the version is a number
  from a hash over the contents.
- `config.js` is generated and holds only that version.
- `jsQR/`: jsQR 1.4.0, unmodified. `VENDOR.txt` names the npm package and its
  integrity. The add-on has `jsQR.js` and `jsQR.LICENSE`.

Rebuild with Python 3.9 or newer, in the folder that holds this file. Nothing
else is needed:

    python rebuild.py OUT

This writes every file of the add-on to the new folder OUT, and the archive to
OUT.xpi. Each file equals the submitted one, and OUT.xpi equals the uploaded
archive byte for byte (SHA-256 {sha256}). The script
fails when it does not.
