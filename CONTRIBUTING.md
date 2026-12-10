# Contributing

Issues and pull requests are welcome.

## Your contribution's license

TunnelDeck is source available under the [TunnelDeck License](LICENSE),
which is not an open source license. Contributions come in under the BSD
Zero Clause License (0BSD), below (section 10 of the license): anyone may
use them for any purpose, which lets TunnelDeck keep one license for all of
its code.

Sign off each commit (`git commit -s`), with your real name and e-mail. The
`Signed-off-by` line certifies the Developer Certificate of Origin 1.1,
below, for that commit. A pull request with a commit that is not signed off
cannot be merged.

## Before a pull request

- `cargo test --workspace` and
  `cargo clippy --workspace --all-targets -- -D warnings`, also with
  `--no-default-features` for `tunneldeck-client` and `tunneldeckctl` (the
  build without the license check);
- the app and its tests: `cmake --build build` and
  `ctest --test-dir build --output-on-failure`;
- tests, fixtures and documents use made-up data only: documentation
  addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or made-up
  private ones, names under `example.com` or `.example`, never a real
  gateway, user or item;
- what the app says is written in English, and translated in
  `app/i18n/tunneldeck_pt_BR.ts`;
- commit messages in English, on one line: `type(scope): what it does`.

## Developer Certificate of Origin 1.1

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

## BSD Zero Clause License

```
Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE
FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER
IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```
