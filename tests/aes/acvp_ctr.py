# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run NIST ACVP-AES-CTR-1.0 vectors across 128-, 192-, and 256-bit AES readers."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from munit_runner import run_reader

EXPECTED_BYTE_ALIGNED = {128: 32, 192: 33, 256: 33}
EXPECTED_BIT_GRANULAR = 52


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--reader", action="append", required=True, metavar="BITS:PATH")
    args = parser.parse_args()
    readers = {int(pair.split(":", 1)[0]): Path(pair.split(":", 1)[1]) for pair in args.reader}
    if set(readers) != {128, 192, 256}:
        raise AssertionError("Expected 128, 192, and 256-bit AES-CTR readers")
    prompt = json.loads((args.vectors / "prompt.json").read_text())
    expected = json.loads((args.vectors / "expectedResults.json").read_text())
    answers = {(g["tgId"], t["tcId"]): t for g in expected["testGroups"] for t in g["tests"]}
    by_bits = {128: [], 192: [], 256: []}
    bit_granular = 0
    for group in prompt["testGroups"]:
        if group["testType"] != "AFT":
            continue
        bits = group["keyLen"]
        direction = group["direction"]
        for test in group["tests"]:
            if test.get("payloadLen", 0) % 8 != 0:
                bit_granular += 1
                continue
            ans = answers[(group["tgId"], test["tcId"])]
            iv = test.get("iv") or ans["iv"]
            inp = test["pt"] if direction == "encrypt" else test["ct"]
            out = ans["ct"] if direction == "encrypt" else ans["pt"]
            by_bits[bits].append(
                f"{group['tgId']}:{test['tcId']} {test['key']} {iv} "
                f"{inp or '-'} {out or '-'}")
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-acvp-ctr-") as td:
        for bits, reader in sorted(readers.items()):
            if len(by_bits[bits]) != EXPECTED_BYTE_ALIGNED[bits]:
                raise AssertionError(
                    f"ACVP AES-{bits}-CTR vector count changed: "
                    f"{len(by_bits[bits])} != {EXPECTED_BYTE_ALIGNED[bits]}")
            fixture = Path(td) / f"ctr_{bits}.txt"
            fixture.write_text("\n".join(by_bits[bits]) + "\n", encoding="ascii")
            run_reader([reader, "--vectors", fixture], expected_records=len(by_bits[bits]))
    if bit_granular != EXPECTED_BIT_GRANULAR:
        raise AssertionError(
            f"ACVP AES-CTR bit-granular vector count changed: "
            f"{bit_granular} != {EXPECTED_BIT_GRANULAR}")
    print("Checked NIST ACVP-AES-CTR-1.0:",
          ", ".join(f"AES-{b}={len(by_bits[b])}" for b in (128, 192, 256)),
          f"({bit_granular} bit-granular vectors skipped)")


if __name__ == "__main__":
    main()
