# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check public keys, signing requests and synthetic certificate fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.generate_x509_vectors import cert_parts, parse, pem_to_der, tbs_index


def check_fixture_shape(stem, data):
    if stem == "version_v255":
        _, tbs, _, _ = cert_parts(data)
        if tbs[0][0].value != b"\x00\xff":
            raise AssertionError("version_v255 must encode the positive integer 255")
    if stem == "ext_key_usage_no_bits_set":
        _, tbs, _, _ = cert_parts(data)
        extensions = tbs[tbs_index(tbs)["extensions"]][0].children
        usage = [extension.children[-1].value for extension in extensions
                 if extension[0].value == bytes.fromhex("551d0f")]
        if usage != [b"\x03\x01\x00"]:
            raise AssertionError("The fixture must have one keyUsage with an empty BIT STRING")


def check_public_key(reader, destination, path, spki, expected):
    destination.write_bytes(spki.encode())
    output = subprocess.check_output([reader, "spki", destination], text=True)
    key = dict(line.split("=", 1) for line in output.splitlines())
    if ((key["kind"], key["bits"]) != expected or key["oid"] != spki[0][0].value.hex() or
            key["key"] != spki[1].value[1:].hex()):
        raise AssertionError(f"Incorrect public key: {path}")


def reject_as_certificate(reader, path, der):
    if subprocess.check_output([reader, "-"], input=der).splitlines() != [b"result=-1"]:
        raise AssertionError(f"Expected TC_TLV_INVALID for non-certificate: {path}")


# File stem, algorithm OID contents, key bytes, adapter classification and key bits.
# The two RFC 8410 examples carry the same Ed25519 key. The final seven
# encodings exercise preservation of unrecognized algorithms and their keys.
RFC_PUBLIC_KEYS = {
    "rfc7468_10": ("2a8648ce3d0201", 97, "ec", "384"),
    "rfc8410_01": ("2b6570", 32, "other", "255"),
    "rfc8410_04": ("2b6570", 32, "other", "255"),
    "rfc9881_10": ("608648016503040311", 1312, "unknown", "0"),
    "rfc9881_11": ("608648016503040312", 1952, "unknown", "0"),
    "rfc9881_12": ("608648016503040313", 2592, "unknown", "0"),
    "rfc9909_01": ("608648016503040314", 32, "unknown", "0"),
    "rfc9935_10": ("608648016503040401", 800, "unknown", "0"),
    "rfc9935_11": ("608648016503040402", 1184, "unknown", "0"),
    "rfc9935_12": ("608648016503040403", 1568, "unknown", "0"),
}


def check_rfc_keys(args):
    root = args.corpus.parent / "rfc"
    if {p.name for p in root.glob("*.pub.pem")} != {n + ".pub.pem" for n in RFC_PUBLIC_KEYS}:
        raise AssertionError("RFC public key inventory changed")
    with tempfile.TemporaryDirectory() as directory:
        public_key = Path(directory) / "key.der"
        for name, (oid, size, kind, bits) in RFC_PUBLIC_KEYS.items():
            path = root / (name + ".pub.pem")
            der = pem_to_der(path.read_bytes(), "PUBLIC KEY")
            spki, end = parse(der)
            if (end != len(der) or spki.encode() != der or spki[0][0].value.hex() != oid or
                    len(spki[1].value) != size + 1 or spki[1].value[0] != 0):
                raise AssertionError(f"Unexpected SubjectPublicKeyInfo: {path}")
            check_public_key(args.spki_reader, public_key, path, spki, (kind, bits))
            reject_as_certificate(args.reader, path, der)
        for filename, label in (("rfc7468_09.ac.pem", "ATTRIBUTE CERTIFICATE"),
                                ("rfc7468_13.chain.pem", "CERTIFICATE CHAIN")):
            path = root / filename
            reject_as_certificate(args.reader, path, pem_to_der(path.read_bytes(), label))
    print(f"Checked {len(RFC_PUBLIC_KEYS)} RFC public keys and two non-certificate containers")


def check_requests(args, entries):
    """Check request framing and exercise the two public X.509 readers."""
    requests = {}
    expected = {"2a864886f70d010101": ("rsa", "2048"),
                "2a8648ce3d0201": ("ec", "256"),
                "608648016503040311": ("unknown", "0")}
    with tempfile.TemporaryDirectory() as directory:
        public_key = Path(directory) / "key.der"
        for entry in entries:
            if entry["kind"] != "csr":
                continue
            path = args.corpus / entry["file"]
            data = fixture_bytes(path, entry)
            der = pem_to_der(data, "CERTIFICATE REQUEST") if path.suffix == ".pem" else data
            request, end = parse(der)
            info, _, signature = request.children
            version, _, spki, attributes = info.children
            if (end != len(der) or request.encode() != der or version.encode() != b"\x02\x01\x00"
                    or signature.tag != 3 or attributes.tag != 0xa0):
                raise AssertionError(f"Invalid request structure: {path}")
            if path.stem == "csr_ecp256_with_extension_request":
                attribute, = attributes.children
                extensions = [ext[0].value.hex() for ext in attribute[1][0].children]
                if (attribute[0].value.hex() != "2a864886f70d01090e" or
                        extensions != ["551d11", "551d0f", "551d25"]):
                    raise AssertionError(f"Unexpected extension request: {path}")
            elif attributes.children:
                raise AssertionError(f"Unexpected attributes: {path}")
            check_public_key(args.spki_reader, public_key, path, spki, expected[spki[0][0].value.hex()])
            reject_as_certificate(args.reader, path, der)
            requests[path] = der
    if (len(requests) != 5 or set(requests) != set((args.corpus / "csr").glob("*")) or
            len(set(requests.values())) != 4):
        raise AssertionError("Expected five request files with four distinct encodings")
    print("Checked five signing requests for key extraction and certificate rejection")


def fixture_bytes(path, entry):
    data = path.read_bytes()
    if len(data) != entry["size"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise AssertionError(f"Changed fixture: {path}")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--spki-reader", type=Path, required=True)
    args = parser.parse_args()
    entries = json.loads((args.corpus / "manifest.json").read_text())["entries"]
    check_requests(args, entries)
    check_rfc_keys(args)
    checked = set()
    failures = []
    for entry in entries:
        path = args.corpus / entry["file"]
        if entry["kind"] != "cert" or path.suffix != ".der" or path.parent.name not in ("malformed", "algorithms"):
            continue
        data = fixture_bytes(path, entry)
        if path in checked:
            raise AssertionError(f"Changed fixture: {path}")
        check_fixture_shape(path.stem, data)
        output = subprocess.check_output([str(args.reader), "-"], input=data).decode()
        fields = dict(line.split("=", 1) for line in output.splitlines())
        parsed = fields["result"] == "0"
        expected = entry["tiny_crypto_parse"]
        if type(expected) is not bool:
            raise AssertionError(f"Missing boolean parse expectation: {path}")
        if parsed != expected:
            failures.append(f"{path.name}: result {fields['result']}; {entry['reason']}")
        checked.add(path)
    fixtures = set(args.corpus.glob("algorithms/*.der")) | set(args.corpus.glob("malformed/*.der"))
    if checked != fixtures or len(checked) < 100:
        raise AssertionError("Incomplete malformed certificate corpus")
    if failures:
        raise AssertionError("\n".join(failures))
    print(f"Checked {len(checked)} frozen algorithm and malformed DER certificates")


if __name__ == "__main__":
    main()
