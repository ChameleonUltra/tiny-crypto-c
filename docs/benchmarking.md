<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Reproduce the embedded measurements

Use a full [checkout](building.md#choose-a-source-package). The
[resource report](benchmarks.md) combines two independent inputs. The board builds
measure linked flash and static memory. The Cortex-M4 program counts instructions in an
emulator. Neither procedure needs a connected board.

## Uno and Pico 2 resource measurements

Use Linux for byte-for-byte comparisons with the published report. The macOS build of
the AVR compiler can produce different linked sizes. In a Python virtual environment,
install the tools and check out the Pico SDK at the revision used by
[the measurement script](../tools/benchmark_report.py).

```sh
python3 -m pip install platformio==6.1.19
pio pkg install --global --tool platformio/toolchain-gccarmnoneeabi@1.120301.0
git clone https://github.com/raspberrypi/pico-sdk.git build-tools/pico-sdk
git -C build-tools/pico-sdk checkout --detach 079c6f39023649b154152db30f1d781e884879bc
make benchmark-report-check
```

For an existing Pico SDK 2.3.1 checkout, set `PICO_SDK_PATH` to its root. For an existing
Arm GCC 12.3.Rel1 installation, set `PICO_TOOLCHAIN_PATH` to its `bin` directory.
PlatformIO installs the Uno platform and AVR packages during measurement.

Use `make benchmark-report` to update the report. Both Make targets validate the fixtures
on the host, build the board programs and render the stored Cortex-M4 counts.
To render saved board measurements without cross-compiling, use a `resources.json`
from the same revision and write the preview to a separate path.

```sh
python3 tools/benchmark_report.py --input build-benchmark-report/resources.json \
  --output build-benchmark-report/preview.md
```

## Cortex-M4 instruction counts

Use Arm GNU 13.3.Rel1 and QEMU 11.0.2. The host needs a C compiler, matching QEMU plugin
headers, `pkg-config` and GLib development headers. The [runner](../tools/sbox_benchmark.py)
uses `-mcpu=cortex-m4 -mthumb -Os`, section garbage collection and no LTO. It runs the
`mps2-an386` machine and compares every ciphertext with a stored OpenSSL reference.

Run `python3 tools/sbox_benchmark.py` to compare all modes with the
[recorded counts](../benchmarks/cortex_m4/instructions.json). To replace the counts and
refresh the report, run the following commands with both toolchains available.

```sh
python3 tools/sbox_benchmark.py --write
make benchmark-report
```
