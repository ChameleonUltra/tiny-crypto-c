#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reproduce the Cortex-M4 CBC instruction table with Arm GNU and QEMU."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

import feature_registry

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "benchmarks/cortex_m4"
RESULTS = FIXTURE / "instructions.json"
FEATURES = feature_registry.features()
MODES = {cipher: {value["name"]: value["value"]
                  for value in FEATURES[f"TC_{cipher}_SBOX_MODE"]["values"]}
         for cipher in ("AES", "DES")}
# SHA-256 of OpenSSL enc -nopad output for the ascending-byte fixture.
EXPECTED = {
    "AES": "4672986c7200263f107afaea5382fe45d87a1c0a03ee2ed49e356ced3581e64b",
    "DES": "5b0b5ec66aeb2b8f99b6d208433cf3967f0ee24248fba5f03db0c2d0dbf1c1be",
}


def rows(counts):
    if not isinstance(counts, dict) or set(counts) != set(MODES):
        raise ValueError("Expected both AES and DES measurements")
    result = []
    for cipher, modes in MODES.items():
        if not isinstance(counts[cipher], dict) or set(counts[cipher]) != set(modes):
            raise ValueError(f"Incomplete or unexpected {cipher} modes")
        name = "AES-128" if cipher == "AES" else "Three-key 3DES"
        option = feature_registry.option_name(f"TC_{cipher}_SBOX_MODE")
        for mode in modes:
            value = counts[cipher][mode]
            if type(value) is not int or not 0 < value < (1 << 64):
                raise ValueError(f"Invalid instruction count for {cipher} {mode}")
            result.append(f"| {name} | `-D{option}={mode}` | {value:,} |")
    return result


def plugin(directory):
    path = directory / "count.so"
    flags = shlex.split(subprocess.check_output(["pkg-config", "--cflags", "glib-2.0"], text=True))
    if sys.platform == "darwin":
        flags += ["-undefined", "dynamic_lookup"]
        flags += ["-I", Path(shutil.which("qemu-system-arm")).parent.parent / "include"]
    subprocess.run(["cc", "-O2", "-fPIC", "-shared", *flags, FIXTURE / "count.c", "-o", path],
                   check=True)
    return path


def measure(counter, cipher, mode):
    elf = counter.parent / "cbc.elf"
    base = cipher.lower()
    options = [f"-DTC_ENABLE_AES={int(cipher == 'AES')}", f"-DTC_ENABLE_DES={int(cipher == 'DES')}",
               "-DTC_ENABLE_SHA256=0", f"-DTC_{cipher}_ENABLE_CBC=1",
               f"-DTC_{cipher}_ENABLE_ECB=1", f"-DTC_{cipher}_ENABLE_CTR=0",
               f"-DTC_{cipher}_SBOX_MODE={MODES[cipher][mode]}"]
    if cipher == "DES":
        options.append("-DTC_DES_ENABLE_TDES=1")
    sources = [ROOT / "src" / f"{unit}.c" for unit in ("common", "block_modes", base, base + "_modes")]
    subprocess.run(["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-Os", "-std=c99",
                    "-ffunction-sections", "-fdata-sections", "-nostartfiles", "--specs=nosys.specs",
                    "-Wl,--gc-sections,--undefined=vectors,--section-start=.vectors=0",
                    "-Wl,-Ttext=0x1000,-Tdata=0x20000000,-e,reset", "-I", ROOT / "src",
                    *options, FIXTURE / "cbc.c", *sources, "-o", elf], check=True)
    symbols = subprocess.check_output(["arm-none-eabi-nm", elf], text=True)
    pc = {name: address for address, name in
          re.findall(r"^([0-9a-f]+) [tT] (measure|finish)$", symbols, re.M)}
    result = subprocess.run(["qemu-system-arm", "-M", "mps2-an386", "-nographic",
                             "-semihosting", "-kernel", elf,
                             "-plugin", f"{counter},{pc['measure']},{pc['finish']}"],
                            stderr=subprocess.PIPE, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(result.stderr)
    output, = re.findall(r"^[0-9a-f]{512}$", result.stderr, re.M)
    if hashlib.sha256(bytes.fromhex(output)).hexdigest() != EXPECTED[cipher]:
        raise ValueError(f"Incorrect {cipher} {mode} ciphertext")
    count, = re.findall(r"^instructions=(\d+)$", result.stderr, re.M)
    return int(count)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Replace the recorded counts")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        counter = plugin(Path(tmp))
        counts = {cipher: {mode: measure(counter, cipher, mode) for mode in modes}
                  for cipher, modes in MODES.items()}
    print("\n".join(rows(counts)))
    if args.write:
        for executable, version in (("arm-none-eabi-gcc", "13.3.Rel1"), ("qemu-system-arm", "11.0.2")):
            banner = subprocess.check_output([executable, "--version"], text=True).splitlines()[0]
            if version not in banner:
                raise SystemExit(f"Recording requires {executable} {version}, found {banner}")
        RESULTS.write_text(json.dumps(counts, indent=2) + "\n", encoding="utf-8")
    else:
        recorded = json.loads(RESULTS.read_text(encoding="utf-8"))
        rows(recorded)
        if counts != recorded:
            raise SystemExit("Instruction counts differ from the recorded build")


if __name__ == "__main__":
    main()
