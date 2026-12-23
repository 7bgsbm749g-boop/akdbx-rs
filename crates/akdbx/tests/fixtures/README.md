# Test fixtures

`hardware-key-kdbx4.kdbx` is `resources/YubiKey4.kdbx` from
[kdbxweb](https://github.com/keeweb/kdbxweb): a KeePassXC KDBX 4 vault with the
password `demo` and a YubiKey HMAC-SHA1 challenge-response. kdbxweb's tests
give the key's response to its challenge. Its licence:

```text
Copyright (C) 2021-2025 Antelle

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

`android-attestation-tee.pem` is the attestation chain of an EC key in a
phone's TEE, `src/test/resources/pem/algorithm_EC_SecurityLevel_TEE/cert0.pem`
to `cert3.pem` from
[android-key-attestation](https://github.com/google/android-key-attestation)
(Copyright Google LLC, licensed under the
[Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)).
`android-attestation-roots.json` is Google's list of attestation root
certificates from <https://android.googleapis.com/attestation/root>.
