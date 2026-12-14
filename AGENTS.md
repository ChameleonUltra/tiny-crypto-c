<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Working on tiny-crypto-c

Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [library guide](docs/README.md).
Run commands from the repository root. Use Git and your preferred search tools to
trace a public declaration through its implementation, callers, bindings and tests.

```sh
git status --short
git grep -n 'TC_SHA256_digest' -- src ffi bindings tests examples
```

## Making changes

- Preserve unrelated work and separately produced fixtures. Keep planning notes
  outside the source tree. Record unresolved work in the relevant issue or pull request.
- Add a focused regression test before changing behavior. Use munit for C and
  doctest for C++. Cover valid inputs, rejection, resource limits and output on failure.
- Separate structural refactoring from behavior changes. Keep related logic together.
  Share algorithms, policy and validation where the semantics match. Keep protocol
  differences explicit. Prefer focused functions and small public interfaces.
- Give locals and parameters distinct names that describe their roles. A nested
  declaration can hide an outer result or input. Keep shadow diagnostics enabled
  for every build profile.
- Keep C99 and C++11 interfaces idiomatic. Check safe Rust, Rust FFI, Python and
  .NET clients for each affected operation. Exercise each exposed boundary and
  reuse native tests for shared behavior.
- Update callers, examples and documentation with API changes. For draft APIs,
  prefer a clear contract over compatibility with earlier drafts.
- Explain ownership, lifetimes, mutability, overlap, workspace sizing, initialization,
  status values and cleanup. Keep signed bytes stable. Prefer borrowed spans and
  reuse scratch space when lifetimes permit. Measure stack, flash, RAM and repeated
  parsing on the affected embedded targets.
- Separate parsing, authentication and trust decisions. Unsupported operations
  and exhausted limits must never produce successful validation.
- Review PIV changes against TWIC Legacy and NEXGEN. TSA TWIC Part 2, Card
  Specification v5 (2025), section 6 lists the PIV and TWIC identifier pairs that
  readers accept from either application. Share exact mappings across CMS, certificate
  usage, policy and identifier checks. Preserve encoded identifiers. Require explicit
  selection of TWIC policy and BER compatibility at the application boundary.
  Verify any additional alias against an authoritative source.
- Explain invariants and standards requirements close to the code. Keep longer
  guidance in the [documentation](docs/README.md). Describe the current API and its
  limits. Include buildable public examples with error handling and cleanup.
  Keep test dependencies and corpora out of shipped libraries.

## Verification

For routine changes, run the relevant fast checks. See the [native test guide](docs/testing.md)
and [Rust test guide](docs/rust-testing.md) for prerequisites and focused runs.

```sh
make test
cargo +stable test --locked --workspace --all-features
```

Before submitting a pull request or marking it ready, run both full suites.
The full native suite uses the OpenSSL 3 development files.

```sh
make test-full
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo +stable test --locked --workspace --all-features -- --include-ignored
```

For host ABI changes, run the [installed client matrix](docs/ffi.md).

```sh
python3 tests/ffi/matrix.py
```

For Flipper changes, follow the [port instructions](ports/flipper/AGENTS.md)
and [resource checks](docs/flipper-resources.md). The SDK check builds one
`tc_probe` application separately for each preset.

## Commits and pull requests

- Use descriptive names. Avoid `agent` and `codex` prefixes for branches, tags,
  commits, pull requests and identifiers.
- Record the commands and results in the pull request. Review API usability,
  duplication, documentation and examples alongside the test results.
- If you used AI assistance, disclose each tool and model on a separate
  `AI assistance: ...` line in the commit body and pull request. Reserve author
  and co-author credit for people.
