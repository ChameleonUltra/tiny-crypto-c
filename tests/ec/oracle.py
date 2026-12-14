# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check EC public keys and ECDH against cryptography or NIST CAVP answers."""
import argparse
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from munit_runner import run_reader
from tools.cavp_rsp import records


def check(readers, bits, scalar, public, peer, shared, label):
    for reader in readers:
        try:
            run_reader([reader, "--capture", f"secp{bits}r1", scalar, public, peer, shared], echo=False)
        except AssertionError as error:
            raise AssertionError(f"{label}: {error}") from error


def field(value, bits):
    # P-521 inputs use 68-byte padded integers. SEC 1 uses 66-byte coordinates.
    width = 2 * ((bits + 7) // 8)
    if len(value) != width and (bits != 521 or len(value) != 136 or not value.startswith("0000")):
        raise ValueError(f"unexpected P-{bits} field encoding")
    return value[-width:]


def cavp(directory, readers):
    # NIST ECCCDH Primitive Test Vectors. The source is recorded in
    # tests/vectors/nist_ecccdh/README.md.
    text = (directory / "KAS_ECC_CDH_PrimitiveTest.txt").read_text(encoding="ascii")
    counts = {"P-192": 0, "P-256": 0, "P-384": 0, "P-521": 0}
    for curve, record in records(text):
        if curve not in counts or "ZIUT" not in record:
            continue
        bits = int(curve[2:])
        scalar, x, y, px, py, shared = (field(record[name], bits) for name in
                                         ("dIUT", "QIUTx", "QIUTy", "QCAVSx", "QCAVSy", "ZIUT"))
        check(readers, bits, scalar, "04" + x + y, "04" + px + py, shared,
              f"{curve} COUNT={record['COUNT']}")
        counts[curve] += 1
    if counts != {"P-192": 25, "P-256": 25, "P-384": 25, "P-521": 25}:
        raise AssertionError(f"Incomplete ECCCDH corpus: {counts}")
    print(f"Checked {sum(counts.values())} NIST ECCCDH answers using {len(readers)} builds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", action="append", required=True)
    parser.add_argument("--cases", type=int, default=16)
    parser.add_argument("--cavp-dir", type=Path)
    args = parser.parse_args()
    if args.cases < 1:
        parser.error("--cases must be positive")
    if args.cavp_dir:
        cavp(args.cavp_dir, args.reader)
        return
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    curves = (
        (ec.SECP256R1(), int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)),
        (ec.SECP384R1(), int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
                           "581a0db248b0a77aecec196accc52973", 16)),
    )
    count = 0
    for curve, order in curves:
        width = curve.key_size // 8
        scalars = [1, 2, order - 1, order - 2, 1 << (curve.key_size - 1)]
        for i in range(args.cases):
            seed = hashlib.sha512(f"{curve.name}:{i}".encode()).digest()
            scalars.append(1 + int.from_bytes(seed, "big") % (order - 1))
        # Leading zero coordinates must survive fixed-width serialization.
        for scalar in range(1, 4097):
            point = ec.derive_private_key(scalar, curve).public_key().public_numbers()
            if point.x < 1 << (curve.key_size - 8):
                scalars.append(scalar)
                break
        else:
            raise AssertionError(f"{curve.name}: no leading-zero case")
        for i, scalar in enumerate(scalars):
            private = ec.derive_private_key(scalar, curve)
            peer = ec.derive_private_key(1 if i == len(scalars) - 1 else order - 1 - i,
                                         curve).public_key()
            public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            encoded_peer = peer.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            shared = private.exchange(ec.ECDH(), peer)
            check(args.reader, curve.key_size, scalar.to_bytes(width, "big").hex(),
                  public.hex(), encoded_peer.hex(), shared.hex(), f"{curve.name} case {i}")
            count += 1
    print(f"Checked {count} EC cases against cryptography using {len(args.reader)} builds")


if __name__ == "__main__":
    main()
