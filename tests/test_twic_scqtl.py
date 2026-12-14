# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline SC QTL capture checks. Only the installed library supplies crypto."""

import argparse
import csv
import hashlib
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from munit_runner import run_reader


TESTS = Path(__file__).resolve().parent
ROOT = TESTS / "vectors/twic/scqtl"
PINS = {
    "cards.tsv": "0636aa38f16290d12c43fe081db2c905c25d9e96d4a237c4f3e9ce5e0e7564a3",
    "SHA256SUMS.upstream": "bfe02e54f33b3782efc0d7065081f20ac36ec60e8a2a99c181e3f7404507587b",
    "pmo/tc23.bin": "0c3f963c36efc0b542d3c90ed285e028b4b5979a4e1be680495d80d06beacc1e",
    "pmo/tc23.csv": "4d0c78b35efad212d6629518a3acd8e7220c60b1cf3a40feab6f35b450e7026d",
}


def check(path, digest):
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"SC QTL checksum mismatch: {path.relative_to(ROOT)}")


def verify():
    for name, digest in PINS.items():
        check(ROOT / name, digest)
    expected = set()
    for line in (ROOT / "SHA256SUMS.upstream").read_text().splitlines():
        digest, name = line.split("  ", 1)
        path = ROOT / name
        if path.name == "SHA256SUMS":
            path = path.with_suffix(".upstream")
        check(path, digest)
        expected.add(path)
    actual = {path for path in (ROOT / "captures").rglob("*") if path.is_file()}
    if expected != actual:
        raise ValueError("Unexpected SC QTL capture inventory")
    with (ROOT / "cards.tsv").open(newline="") as stream:
        cards = list(csv.DictReader(stream, delimiter="\t"))
    if len({row["card"] for row in cards}) != 32:
        raise ValueError("Expected all 32 SC QTL cards")
    return cards


def scripts(directory, legacy):
    """Keep the first TWIC read and proof, plus the complete PIV transaction."""
    steps = []
    piv = []
    reading = False
    for line in (directory / "apdu.txt").read_text().splitlines():
        if line.startswith("#"):
            continue
        command, response = map(bytes.fromhex, line.split())
        ins = command[1]
        step = f'{{.command="{command.hex()}", .response="{response.hex()}"}}'
        if piv or (ins == 0xA4 and steps):
            piv.append(step)
            continue
        if ins != 0xC0:
            reading = (
                not steps
                or (ins == 0xCB and len(steps) == 1)
                or (ins == 0x87 and not legacy)
            )
        if reading:
            steps.append(step)
    if not steps or not piv:
        raise ValueError(f"Incomplete application transcript in {directory.name}")
    return steps, piv


def install(work, cc):
    """Build the public TWIC profile in a clean, isolated prefix."""
    build = work / "build"
    prefix = work / "install"
    subprocess.run([
        "cmake", "-S", TESTS.parent, "-B", build, "-DTINY_CRYPTO_TARGET=twic",
        "-DTINY_CRYPTO_BUILD_TESTS=OFF", "-DCMAKE_BUILD_TYPE=Release",
        "-DCMAKE_INSTALL_LIBDIR=lib", *([f"-DCMAKE_C_COMPILER={cc}"] if cc else []),
    ], check=True)
    subprocess.run(["cmake", "--build", build, "--config", "Release", "--parallel",
                    os.environ.get("CMAKE_BUILD_PARALLEL_LEVEL") or "4"], check=True)
    subprocess.run(["cmake", "--install", build, "--config", "Release", "--prefix", prefix],
                   check=True)
    return prefix


def replay(cards, prefix, pmo, cc=None):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        if prefix is None:
            prefix = install(work, cc)
        # Generate only escaped hex pairs from the checksummed corpus. The shared
        # scripted transport compares every emitted command byte, including Le.
        with (work / "scqtl.inc").open("w") as output:
            for row in [
                *cards,
                {"directory": "captures/PR-01-le-ff", "profile": "diagnostic"},
            ]:
                name = Path(row["directory"]).name
                if not re.fullmatch(r"[A-Za-z0-9-]+", name):
                    raise ValueError("Unexpected card name")
                legacy = row["profile"] == "legacy"
                print(f'{{"{name}", {int(legacy)},', file=output)
                for pairs in scripts(ROOT / row["directory"], legacy):
                    steps = ",\n".join(pairs)
                    print(
                        f"(const tc_script_step[]){{{steps}}}, {len(pairs)},",
                        file=output,
                    )
                print("},", file=output)
        support = TESTS / "support"
        binary = work / "scqtl"
        subprocess.run(
            [
                *([cc] if cc else shlex.split(os.environ.get("CC", "cc"))),
                "-std=gnu11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                prefix / "include",
                "-I",
                support,
                "-I",
                work,
                TESTS / "twic/scqtl.c",
                support / "scripted_transport.c",
                support / "cavp.c",
                support / "munit.c",
                prefix / "lib/libtiny-crypto-c.a",
                "-o",
                binary,
            ],
            check=True,
        )
        run_reader(
            [binary, *(["--pmo"] if pmo else [])],
            cwd=ROOT / "captures",
            expected=12 if pmo else 7,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check", action="store_true", help="verify the capture inventory only"
    )
    mode.add_argument("--prefix", type=Path, help="installed static twic target prefix")
    mode.add_argument("--build", action="store_true", help="install a temporary TWIC build")
    parser.add_argument("--cc", help="C compiler executable")
    parser.add_argument(
        "--pmo",
        action="store_true",
        help="include PMO scenarios and the synthetic TC-23 CCL",
    )
    args = parser.parse_args()
    if args.pmo and args.check:
        parser.error("--pmo requires --prefix or --build")
    cards = verify()
    print(
        f"Verified {len(cards)} SC QTL captures, diagnostic and support files",
        flush=True,
    )
    if not args.check:
        replay(cards, args.prefix.resolve() if args.prefix else None, args.pmo, args.cc)


if __name__ == "__main__":
    main()
