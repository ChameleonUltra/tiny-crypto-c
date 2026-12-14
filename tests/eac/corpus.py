# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""TR-03110 framing and encoding checks against frozen external certificates."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET


def fields(data):
    result = {}
    offset = 0
    while offset < len(data):
        start = offset
        tag = data[offset]
        offset += 1
        if tag & 31 == 31:
            while True:
                byte = data[offset]
                offset += 1
                tag = tag * 256 + byte
                if not byte & 128:
                    break
        length = data[offset]
        offset += 1
        if length & 128:
            width = length & 127
            if not width or width > 4:
                raise ValueError("length")
            length = int.from_bytes(data[offset:offset + width], "big")
            offset += width
        end = offset + length
        if end > len(data) or tag in result:
            raise ValueError("length or duplicate tag")
        result[tag] = (data[offset:end], data[start:end])
        offset = end
    return result


def description_hashes(source, records):
    """Match fixture metadata to the encoded references, including rejected certificates."""
    metadata = "config.xml" if source.name == "generated" else "CVCertificates.xml"
    pending = {f"./certs/{path.name}": path for path in records}
    descriptions = {f"./desc/{path.name}": path for path in source.glob("descriptions/*.bin")}
    hashes = {}
    for cert in ET.parse(source / metadata).findall("{*}cert"):
        name = cert.findtext("{*}outputFile")
        if name not in pending:
            raise AssertionError(f"{metadata}: unknown or duplicate certificate {name}")
        path = pending.pop(name)
        body = records[path][0]
        for tag, field in ((0x42, "certAuthRef"), (0x5f20, "certHolderRef")):
            if body[tag][0].decode("ascii") != cert.findtext("{*}" + field):
                raise AssertionError(f"{path}: {field} differs from {metadata}")
        for item in cert.findall("{*}extensions/{*}description/{*}fileDescription"):
            if path in hashes or item.text not in descriptions:
                raise AssertionError(f"{metadata}: invalid description for {path}")
            hashes[path] = hashlib.sha256(descriptions.pop(item.text).read_bytes()).digest()
    if pending or descriptions:
        raise AssertionError(f"{metadata}: unlisted files {sorted(pending) + sorted(descriptions)}")
    return hashes


def check_description(path, output, expected):
    # TR-03110 Part 3 C.3.1. The native iterator returns opaque tagged fields.
    # Compare the description digest in the fixture, independent of signature or trust.
    digests = []
    for key, value in output.items():
        if key.startswith("extension_"):
            oid, encoded = value.split(":")
            if oid == "04007f000703010301":
                digests.append(fields(bytes.fromhex(encoded))[0x80][0])
    if digests != ([] if expected is None else [expected]):
        raise AssertionError(f"{path}: description digest mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", required=True, type=Path)
    parser.add_argument("--corpus", required=True, type=Path)
    args = parser.parse_args()

    def read(path, *extra):
        output = subprocess.check_output([str(args.reader), str(path), *map(str, extra)], text=True)
        return dict(line.split("=", 1) for line in output.splitlines())

    generated = args.corpus / "generated"
    entries = json.loads((generated / "manifest.json").read_text())["entries"]
    parse_expectations = {}
    for entry in entries:
        path = generated / entry["file"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            raise AssertionError(f"Changed fixture: {path}")
        if entry["kind"] == "cvc":
            expected = entry["tiny_crypto_parse"]
            if type(expected) is not bool or path in parse_expectations:
                raise AssertionError(f"Invalid parse expectation: {path}")
            parse_expectations[path] = expected
    certificates = sorted(args.corpus.glob("*/certs/*.cvcert"))
    malformed = sorted(generated.glob("malformed/*.cvcert"))
    if set(generated.glob("certs/*.cvcert")) | set(malformed) != parse_expectations.keys():
        raise AssertionError("Generated CVC files differ from manifest")
    if len(certificates) != 99:
        raise AssertionError(f"Expected 99 configured certificates, found {len(certificates)}")
    count = 0
    description_count = 0
    for source in ("eid_testbeds", "generated"):
        records = {}
        for path in certificates:
            if path.parent.parent.name != source:
                continue
            outer = fields(fields(path.read_bytes())[0x7f21][0])
            body = fields(outer[0x7f4e][0])
            records[path] = (body, fields(body[0x7f49][0]), outer)
        hashes = description_hashes(args.corpus / source, records)
        holders = {body[0x5f20][0]: path for path, (body, _, _) in records.items()}

        def domain(path):
            visited = set()
            while path not in visited:
                visited.add(path)
                body, key, _ = records[path]
                if 0x85 in key:
                    return key
                path = holders[body[0x42][0]]
            raise AssertionError("No inherited EC domain")

        for path, (body, key, outer) in records.items():
            expected = parse_expectations[path] if source == "generated" else True
            output = read(path)
            if (output["result"] == "0") != expected:
                raise AssertionError(f"{path}: parse result {output['result']}")
            if not expected:
                count += 1
                continue
            check_description(path, output, hashes.get(path))
            if path in hashes:
                description_count += 1
            for name, value in (("issuer", body[0x42][0]), ("holder", body[0x5f20][0]),
                                ("signed_data", outer[0x7f4e][1]), ("signature", outer[0x5f37][0])):
                if output[name] != value.hex():
                    raise AssertionError(f"{path}: {name}")
            issuer_path = holders[body[0x42][0]]
            issuer_key = records[issuer_path][1]
            subject_width = len(domain(path)[0x81][0]) if 0x86 in key else 0
            order_width = len(domain(issuer_path)[0x85][0]) if 0x86 in issuer_key else 0
            rsa_width = len(issuer_key[0x81][0]) if not order_width else 0
            contextual = read(path, subject_width, order_width, rsa_width)
            point_ok = not subject_width or len(key[0x86][0]) == 1 + 2 * subject_width
            signature_ok = len(outer[0x5f37][0]) == (2 * order_width if order_width else rsa_width)
            expected_result = "0" if point_ok and signature_ok else "-1"
            if contextual["context_encoding"] != expected_result:
                raise AssertionError(f"{path}: context encoding {contextual['context_encoding']}")
            count += 1
    if description_count != 6:
        raise AssertionError(f"Expected 6 certificate descriptions, checked {description_count}")
    if len(malformed) < 54:
        raise AssertionError("Incomplete malformed corpus")
    for path in malformed:
        output = read(path)
        if (output["result"] == "0") != parse_expectations[path]:
            raise AssertionError(f"{path}: parse result {output['result']}")
        if path.stem == "body_pubkey_rsa_oid_with_ec_point" and output["result"] != "-1":
            raise AssertionError(f"{path}: the recognized RSA OID must reject the EC key fields")
        if path.stem == "body_pubkey_unknown_oid" and output["result"] != "-3":
            raise AssertionError(f"{path}: the unknown key OID must report unsupported")
        if path.stem in ("signature_short", "signature_der_encoded"):
            outer = fields(fields(path.read_bytes())[0x7f21][0])
            body = fields(outer[0x7f4e][0])
            issuer_path = holders[body[0x42][0]]
            inherited = domain(issuer_path)
            output = read(path, len(inherited[0x81][0]), len(inherited[0x85][0]), 0)
            if output["context_encoding"] != "-1":
                raise AssertionError(f"{path}: signature width accepted")
    government = bytes.fromhex((args.corpus / "eid_testbeds/GOV_TERMINAL_CERT.hex").read_text())
    output = subprocess.check_output([str(args.reader), "-"], input=government).decode()
    output = dict(line.split("=", 1) for line in output.splitlines())
    if output["result"] != "0":
        raise AssertionError("Government terminal certificate rejected")
    count += 1
    keys = sorted(args.corpus.glob("*/public_keys/*"))
    for path in keys:
        key = fields(fields(path.read_bytes())[0x7f49][0])
        oid = key[6][0]
        # The generator's RSA exports carry RI-DH identifiers where TA-RSA is expected.
        expected = oid[7:9] == bytes([5, 2])
        if expected:
            width = len(key[0x81][0])
            expected = len(key[0x84][0]) == len(key[0x86][0]) == 1 + 2 * width
        output = read(path, "key")
        if (output["result"] == "0") != expected:
            raise AssertionError(f"{path}: key result {output['result']}")
    print(f"Checked {count} certificates, {len(malformed)} malformed variants, "
          f"{len(keys)} public keys and {description_count} description digests")


if __name__ == "__main__":
    main()
