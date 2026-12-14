# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Parse and execute the supported prime-field Appendix A vectors from RFC 6979."""
import argparse
import hashlib
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from munit_runner import run_reader

CURVE_SECTIONS = {"3": 192, "5": 256, "6": 384, "7": 521}
HASH_IDS = {"SHA-1": "sha1", "SHA-224": "sha224", "SHA-256": "sha256",
            "SHA-384": "sha384", "SHA-512": "sha512"}


def parse_rfc6979(path):
    text = path.read_text(encoding="ascii")
    text = re.sub(r"\nPornin\s+Informational.*?\x0c\nRFC 6979.*?\n", "\n", text, flags=re.S)
    sections = re.split(r"\nA\.2\.([3567])\.\s+ECDSA,\s+\d+\s+[Bb]its\s+\(Prime\s+Field\)\n", text)
    lines = []
    for i in range(1, len(sections), 2):
        bits = CURVE_SECTIONS[sections[i]]
        width = (bits + 7) // 8
        body = sections[i + 1].split("\nA.2.")[0]
        x_match = re.search(r"private key:\s*\n\s*x\s*=\s*([0-9A-Fa-f\s]+?)\n\s*public key:", body, re.S)
        if not x_match:
            raise AssertionError(f"Could not parse private key for P-{bits}")
        priv = re.sub(r"\s+", "", x_match.group(1)).zfill(2 * width).lower()
        blocks = re.findall(
            r"With\s+(SHA-\d+),\s+message\s*=\s*\"([^\"]+)\":\s*\n(.*?)(?=\n\s*With\s+SHA-|\Z)",
            body, re.S)
        for sha, msg, blk in blocks:
            if sha not in HASH_IDS:
                continue
            r_m = re.search(r"\br\s*=\s*([0-9A-Fa-f\s]+?)\n\s*s\s*=", blk, re.S)
            s_m = re.search(r"\bs\s*=\s*([0-9A-Fa-f\s]+?)(?:\n\s*\n|\Z)", blk, re.S)
            if not (r_m and s_m):
                raise AssertionError(f"Missing r/s for P-{bits} {sha} {msg}")
            r_hex = re.sub(r"\s+", "", r_m.group(1)).zfill(2 * width).lower()
            s_hex = re.sub(r"\s+", "", s_m.group(1)).zfill(2 * width).lower()
            digest = hashlib.new(HASH_IDS[sha], msg.encode("ascii")).hexdigest()
            lines.append(f"{bits} {HASH_IDS[sha]} {priv} {digest} {r_hex}{s_hex}")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rfc6979", type=Path, required=True)
    parser.add_argument("--reader", type=Path, required=True)
    args = parser.parse_args()
    lines = parse_rfc6979(args.rfc6979)
    if len(lines) != 40:
        raise AssertionError(f"Expected 40 RFC 6979 P-192/P-256/P-384/P-521 vectors, got {len(lines)}")
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-rfc6979-") as td:
        fixture = Path(td) / "rfc6979.txt"
        fixture.write_text("\n".join(lines) + "\n", encoding="ascii")
        run_reader([args.reader, "--rfc6979-vectors", fixture], expected_records=len(lines))
    print(f"Checked all {len(lines)} RFC 6979 Appendix A P-192/P-256/P-384/P-521 vectors")


if __name__ == "__main__":
    main()
