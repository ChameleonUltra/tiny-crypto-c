<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Test Tiny-Crypto-Rust on a host or Pico

## Run the host checks

From the repository root, test [Tiny-Crypto-Rust](rust.md) with the minimum supported
compiler, check a mixed-feature build and generate the API documentation.

```sh
cargo +1.85.0 test --locked --workspace --all-features
cargo +1.85.0 test --locked -p tiny-crypto-rust --features aes128-cmac-generate,aes256-cmac-verify
cargo +1.85.0 doc --locked -p tiny-crypto-rust --all-features --no-deps
```

The mixed CMAC test exercises AES-128 generation and AES-256 verification.
Its compile-fail doctest checks that the AES-128 verifier stays out of the build.

Run `python3 tests/rust/check_feature_union.py` with the dependencies cached
to test manifest selection and [native tuning](rust-reference.md#tune-native-implementations).
The DES test checks the same block under the default, `constant-time` and
`fast` S-box settings. It checks the build report and expanded key size
when switching settings in one Cargo target directory.

### Review binding coverage

Run `python3 tests/test_binding_parity.py --report` to compare the all-enabled C
declarations with the checked-in inventory. The sys allowlist records public
names selected by bindgen. Safe Rust evidence has three categories.

- **Literals** are source references, including macro arguments the checker
  cannot resolve. Comments and strings are excluded.
- **Macros** identify a public function passed by position to a local macro
  that calls the corresponding parameter through the sys crate.
- **Shims** identify reviewed alternative entry points. The checker requires
  each adapter to appear in the sys allowlist and the safe crate. Clang must
  also find the shared implementation in both native paths. Split exchanges
  require every listed step. For APDU, the two `Channel` exchange methods
  share the manual begin and resume operations. The `apdu_channel` consumer
  tests check their different responses to procedure status words.

The report combines these categories when listing missing Rust operations.
Review the routes in `tests/bindings/rust_adapters.py` when changing a shim.
Use consumer tests to check feature selection, argument handling and results.

### Check the raw Rust exports

Run these commands from the repository root with a native C toolchain and
`nm` available.

```sh
cargo fetch --locked
python3 tests/rust/check_native_archive.py --family raw
cargo test --locked -p tiny-crypto-c-sys --features full --lib
```

The archive check compares the functions in the generated Rust declarations
with the symbols in the linked C archive. It enables runtime AES tables in
the full build to include `TC_AES_init_sbox`. Separate builds check each
raw cipher family and confirm that a narrow CBC selection keeps the C
context operations out of the archive. The unit test calls the raw modes,
including inverse CBC and all three DES feedback widths.

### Check packaged crates

Run `python3 tests/rust/check_packages.py` from a clean checkout with the locked
dependencies cached. It packages both crates offline, checks that the archives
exclude integration tests and vector fixtures, and builds the unpacked crates.
It then adds the checkout's `ec_extended` test to the temporary manifest with
`TINY_CRYPTO_VECTOR_ROOT` pointing to the checkout's `tests/vectors` directory.

The routine P-521 and Brainpool test checks key derivation, validation and
agreement with built-in generator points. The package check also runs the
extended signature test against one Wycheproof vector per curve. That test
requires the vector root and fails if any selected file is missing. Each curve
also rejects a zero signature. Run `python3 tests/rust/check_packages.py --full`
to exercise all 14,338 supported Wycheproof ECDSA cases against the unpacked
crates. Pre-release CI enables this replay.

### Run the extended tests

The routine suite covers feature selection, borrowing, buffer bounds,
streaming, errors, and small known-answer tests. Run it alongside the
checked-in corpora and RSA-4096 key generation from a full checkout. The
ECDSA, X.509 and TLV replays use the shared corpus readers. Install `python3`
on Unix or `python` on Windows. The Rust checks cover 3,326 certificate parser
cases, 1,547 DER framing cases and nine ISO card-verifiable certificate TLVs.

The `validation_corpora` integration test shares the native path verdicts and
runs 260 PKITS scenarios, 421 x509-limbo paths, 44,015 Unicode name comparisons
and four certificate slots on each of 55 ICAM inventories. For card 25 the
captured empty Discovery Object fails parsing. A separate missing-object response
lets the test exercise all four certificate slots. Keep that control distinct
from the captured result.

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo +stable test --locked --workspace --all-features -- --include-ignored
```

Run only the extended tests with the command used by pre-release CI.

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo +stable test --locked -p tiny-crypto-rust --all-features --tests -- --ignored
```

In GitHub Actions, choose **CI → Run workflow**, select the branch, and
enable `pre_release`. The full suite runs the extended Rust tests on Linux,
macOS, and Windows. Version tags run the routine Rust checks.

Use a test filter when you only need one corpus. The AES-EAX replay uses the
same Wycheproof vectors as the C tests. It checks sealing, opening, and
output cleanup after tag failure at all three key sizes.

```sh
TINY_CRYPTO_VECTOR_ROOT="$PWD/tests/vectors" \
  cargo +stable test --locked -p tiny-crypto-rust --all-features \
  --test aes_mode_vectors aes_eax_appendix_g_and_wycheproof -- --ignored
```

Use `nist_aes_kw_kwp_vectors` as the filter for the CAVP wrap and unwrap
vectors for KW and KWP at all three AES key sizes.

## Run AES-128 on Pico or Pico 2

The firmware example calls the Rust AES-128 known-answer check from the Pico SDK's startup
code. The onboard LED stays lit on success and blinks on a mismatch. UART0 also reports the
result on GPIO 0 at 115200 baud. Use a Pico or Pico 2 with a GPIO LED.

Install the Pico SDK, the matching cross compiler, `picotool`, CMake, and libclang. Set
`PICO_SDK_PATH` to the SDK checkout. Choose the board, SDK platform, and Rust target below.
The Pico SDK uses the soft-float calling convention on RP2350 Arm. [Pico SDK](https://github.com/raspberrypi/pico-sdk)

| Board   | SDK platform   | Rust target                    |
| ------- | -------------- | ------------------------------ |
| `pico`  | `rp2040`       | `thumbv6m-none-eabi`           |
| `pico2` | `rp2350-arm-s` | `thumbv8m.main-none-eabi`      |
| `pico2` | `rp2350-riscv` | `riscv32imac-unknown-none-elf` |

For Hazard3, set `PICO_TOOLCHAIN_PATH` to the RP2350 RISC-V toolchain's `bin` directory.
Export `PICO_GCC_TRIPLE=riscv32-pico-elf` so the SDK selects that compiler.
Set `CC_riscv32imac_unknown_none_elf` and `CXX_riscv32imac_unknown_none_elf` to the full paths of
its `riscv32-pico-elf-gcc` and `riscv32-pico-elf-g++`. [Pico toolchain releases](https://github.com/raspberrypi/pico-sdk-tools/releases)

From the repository root, set the first three variables to match your board.

```sh
board=pico
platform=rp2040
target=thumbv6m-none-eabi
build="build-pico-rust/$platform"

rustup target add "$target"
cargo build --locked -p tiny-crypto-rust --release --target "$target" --target-dir target \
  --no-default-features --features aes128-block-encrypt --example pico-aes128
cmake -S bindings/rust/safe/examples/pico -B "$build" \
  -DPICO_BOARD="$board" -DPICO_PLATFORM="$platform" \
  -DTC_RUST_ARCHIVE="$PWD/target/$target/release/examples/libpico_aes128.a"
cmake --build "$build"
picotool uf2 convert "$build/tiny-crypto-rust-pico.elf" \
  "$build/tiny-crypto-rust-pico.uf2" --family "$platform"
```

Add `--abs-block` to the conversion command on RP2350 to include the SDK's RP2350-E10
workaround. Copy the UF2 to a development board in BOOTSEL mode and check the LED after it
restarts. Pre-release CI links the three firmware configurations and checks the linked
AES-128 entry point. [Pico SDK UF2 packaging](https://github.com/raspberrypi/pico-sdk/blob/master/tools/CMakeLists.txt)

## RP2040 and RP2350 link probes

Install the corresponding Rust target, Arm GNU Toolchain, CMake, and libclang. From the
repository root, build the probe with either `thumbv6m-none-eabi` (RP2040) or
`thumbv8m.main-none-eabihf` (RP2350 Arm).

```sh
cargo rustc -p tiny-crypto-rust --release --target thumbv6m-none-eabi \
  --no-default-features --features aes128-block-encrypt --example aes128-link -- \
  -C "link-arg=-T$PWD/bindings/rust/safe/examples/aes128-link.ld"
```

The probe links an AES-128 encryption known-answer check at the board's XIP address.
Use a board runtime or debugger to set up the stack before calling its entry point.
CI checks a 416-byte entry frame limit for each Arm AES-128 probe and a 144-byte
limit for the Cortex-M4F KBKDF probe. The check counts register saves and local
stack allocation in the named Rust function. Budget callees, the caller, and
interrupt handlers separately.

For RP2350 Hazard3, use the `riscv32imac-unknown-none-elf` Rust target. Point
`CC_riscv32imac_unknown_none_elf` and `CXX_riscv32imac_unknown_none_elf` at the RP2350
toolchain's `riscv32-pico-elf-gcc` and `riscv32-pico-elf-g++`. Replace the Arm target in the
command with the RISC-V target. [Raspberry Pi toolchain releases](https://github.com/raspberrypi/pico-sdk-tools/releases)

On a development host, run `gcm-mixed-link` to check AES-128 sealing and
AES-256 opening against known answers.

```sh
cargo run -p tiny-crypto-rust --features aes128-gcm-seal,aes256-gcm-open --example gcm-mixed-link
```

Pre-release CI checks the linked probe against an 8 KiB flash ceiling and a
zero static RAM ceiling. The Arm build enables Rust link-time optimization
for this probe to remove unused panic formatting code across crates.
Use the same settings to reproduce the size check.

```sh
target=thumbv6m-none-eabi
CARGO_PROFILE_RELEASE_LTO=true cargo +1.85.0 rustc --locked -p tiny-crypto-rust \
  --release --target "$target" --features aes128-gcm-seal,aes256-gcm-open \
  --example gcm-mixed-link -- -C "link-arg=-T$PWD/bindings/rust/safe/examples/aes128-link.ld" \
  -C link-arg=-e -C link-arg=tc_gcm_mixed_probe
python3 tests/rust/check_probe_link.py --profile gcm-mixed \
  "target/$target/release/examples/gcm-mixed-link"
```

For RP2350 Arm set `target=thumbv8m.main-none-eabihf`. For Hazard3 use
`target=riscv32imac-unknown-none-elf`, omit `CARGO_PROFILE_RELEASE_LTO=true`
and pass `--tool-prefix "$PICO_TOOLCHAIN_PATH/riscv32-pico-elf-"` to the checker.

Run `kbkdf-counter-link` on the host to check fixed-input encoding and one
HMAC-SHA-256 counter-mode derivation.

```sh
cargo run -p tiny-crypto-rust --features kbkdf-hmac-sha256-counter,kbkdf-fixed-input --example kbkdf-counter-link
```

To link it on either RP chip or Cortex-M4F (`thumbv7em-none-eabihf`), use
those features and the example in the `cargo rustc` command and append
`-C link-arg=-e -C link-arg=tc_kbkdf_counter_probe`. Pre-release CI checks
the 8 KiB flash ceiling, zero static RAM, and linked native symbols.

## Check stack use on Cortex-M4

Pre-release CI runs AES, GCM, KBKDF, DRBG, P-256 verification, and RSA probes
in QEMU. The runner fills unused stack with a pattern and checks the deepest
write by each probe and its callees. It measures the exercised paths with
interrupts disabled. Include unwritten reservations and your application's
call and interrupt paths when sizing a device stack.

For a local run, install the Arm GNU Toolchain, `qemu-system-arm` and the
`thumbv7em-none-eabihf` target for Rust 1.85.0.

```sh
RUSTUP_TOOLCHAIN=1.85.0 python3 tests/rust/check_probe_stack.py
```

Use `qemu-system-riscv32` and the Hazard3 toolchain above to check the
RP2350 RISC-V build. QEMU runs the AES-128 and P-256 known answers on a
generic RV32 machine. Use the Pico firmware example for a board test.

```sh
RUSTUP_TOOLCHAIN=1.85.0 python3 tests/rust/check_probe_stack.py --rv32
```
