<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Contributing to tiny-crypto-c

Contributions are welcome. The project is distributed under GPL-2.0-or-later with the ESP-IDF
linking exception at the top of [LICENSE](LICENSE).

## Contributor agreement

tiny-crypto-c adopts the
[Mistial Developer Contributor Copyright Assignment, version 1.0](https://gist.github.com/mistial-dev/d3697027c54c3c8c3545a580287a6912).
Every contributor must accept it before a contribution can be merged.

Accept the agreement through [CLA Assistant](https://cla-assistant.io/mistial-dev/tiny-crypto-c),
the service provided by SAP. On your first pull request, the CLA Assistant check links to the
agreement and records your acceptance. The check must pass before merge. One acceptance covers
later pull requests under the same agreement version.

- If an employer or other organization owns your contribution, an authorized signer must accept
  the agreement for that organization.
- Identify third-party material and its license in the pull request.
- Disclose every AI tool and model used in the pull request and commit body, each on a
  separate `AI assistance: ...` line. Do not use AI `Co-authored-by` trailers.
- To contribute outside GitHub, email [opensource@mistial.dev](mailto:opensource@mistial.dev)
  before sending the change.

## Development checks

Install the formatting hook in each clone.

```sh
python3 -m pip install pre-commit==4.6.2
pre-commit install
```

The commit message hook checks Git author and committer identities and co-author
credits. Record AI assistance in the message body. CI checks every commit reachable
from the proposed merge, including side branches.

The formatting hook formats staged first-party C and C++ files with clang-format 22.1.8 and Markdown with
mdformat 1.0.0 and its GitHub Flavored Markdown plugin. It also fixes trailing whitespace and final
newlines in project text files. Stage its edits and commit again. To format C or C++ files by hand,
use the same version.

```sh
python3 -m pip install clang-format==22.1.8
clang-format -i path/to/file.c
```

Run the read-only CI formatting check.

```sh
pre-commit run --all-files --hook-stage manual
```

Use `make check` for quick feedback and `make verify` to include affected tests.
For a staged change, `make verify-staged` prints the author and committer and checks that
the working tree matches the index. For AI-assisted commits, add `MESSAGE=/path/to/message`
to check the disclosure in the proposed commit body.

Run `make test` while developing. Before submitting or marking a pull request ready, run
both full host suites. Use `make test-full` for C and C++ and run the
[extended Rust suite](docs/rust-testing.md#run-the-extended-tests). For FFI changes, run the
[installed ABI smoke tests](docs/ffi.md#interop-examples) in enabled, disabled and full configurations. Record the
commands and results in the pull request. Routine CI runs the fast checks. The pre-release
workflow runs the extended and sanitizer suites. [Testing guide](docs/testing.md)

## Design rules

Keep the library suitable for small firmware.

- Keep code readable in clear blocks, with descriptive names and straightforward control flow.

- Use idiomatic C, C++, Rust, and FFI interfaces. Document public APIs and non-obvious
  contracts inline, including ownership, lifetimes, limits, and failure behavior.

- Use test-driven development for behavior changes. Add or update a focused test before
  changing behavior, and extend existing tests when they already cover the same contract.

- Carry each behavior and API change through every affected binding. Review C, C++, safe Rust,
  and FFI clients, and cover each exposed boundary. When a binding shares native behavior,
  test that shared path instead of duplicating the same test.

- Allocate no dynamic memory.

- Keep optional algorithms and modes behind compile-time switches.

- Check length arithmetic before reading or writing buffers.

- Compare authentication tags with `TC_ct_equal`.

- Wipe secret state with `TC_secure_zero` on every return path.

- Comment where a security contract, lifetime rule or embedded tradeoff is easy to miss. Skip
  comments that repeat the code.

- Return the shared [`TC_result`](docs/api.md#result-model) from fallible APIs.

CMake owns the build logic. The Makefile stays a thin frontend that forwards `TINY_CRYPTO_*`
options. A new feature gets a `config.h` macro with its default and dependency rules, and one entry
in [`cmake/features.json`](cmake/features.json) that names the macro and the sources it compiles.
The CMake option follows from the macro name.

Generated vectors belong under `tests/vectors/` and their generators under `tools/`. Preserve
third-party copyright and license notices.
