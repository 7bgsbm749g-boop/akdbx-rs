# End-to-end tests

These tests start the built `akdbx` with a synthetic vault, one headless browser and one local HTTPS site, and use it
as a user and an agent do: through its commands, its private pages and the pages of the site. They need Python 3.10 or
newer (standard library only), `openssl` and a Chromium browser.

```bash
cargo build --release
python3 -m unittest discover -s tests/e2e
```

| Variable | Meaning |
| --- | --- |
| `AKDBX_PROGRAM` | The program under test. Default: `target/release/akdbx` |
| `AKDBX_TEST_BROWSER` | The browser. `test_extension.py` needs Chrome for Testing or Chromium, because Google Chrome loads no extension from its command line |
| `AKDBX_TEST_BROWSER_NO_SANDBOX=1` | For a computer without user namespaces |
| `AKDBX_UPDATE_EXTENSION_FINGERPRINT=1` | Write the record of the fill extension after a change of its version |

Each test class makes one new private folder and removes it at the end. The vault, the settings, the sockets and the
browser profile are in this folder, and the program gets the folder as its home. The tests use no user's browser,
profile, display or broker. Every command of a test names its own socket.

`vault.kdbx` is a small vault with synthetic entries. Its master password is in `lab.py`. The other values are in
`lab.py` and `pages.py`. `Lab.run` fails when a command prints the master password or a saved secret.
