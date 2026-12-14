# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check captured PIV CVCs and their field metadata."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


# SP 800-73-4 profile: SP 800-73-4 Part 1 Table 9 order and fixed sizes of
# its optional fields, with the SP 800-73-2 Part 1 Table 8 key map.
SP800_73_4_ORDER = (0xee, 0x30, 0x32, 0x33, 0x34, 0x35, 0x36, 0x3d, 0x3e, 0xfe)
REQUIRED = (0x30, 0x34, 0x35, 0x3e, 0xfe)
FIXED_SIZES = {0xee: 2, 0x32: 4, 0x33: 9, 0x30: 25, 0x34: 16, 0x36: 16}
# SP 800-73-5 Part 1 Table 10 eliminated these fields.
SP800_73_4_ONLY = (0xee, 0x32, 0x33, 0x3d)
MESSAGE_DIGEST_OID = bytes.fromhex("06092a864886f70d010904")
SCHEMA_REJECTED = 3


def elements_of(data):
    """Return (tag, encoded, value) for each single-byte-tag field."""
    elements = []
    offset = 0
    while offset < len(data):
        start = offset
        tag, length = data[offset:offset + 2]
        offset += 2
        if length & 128:
            width = length & 127
            if not 1 <= width <= 4:
                raise AssertionError("Invalid CHUID length")
            length = int.from_bytes(data[offset:offset + width], "big")
            offset += width
        if length > len(data) - offset:
            raise AssertionError("Invalid CHUID field")
        elements.append((tag, data[start:offset + length], data[offset:offset + length]))
        offset += length
    return elements


def fields_of(data):
    fields = {}
    for tag, _, value in elements_of(data):
        if tag in fields:
            raise AssertionError("Invalid CHUID field")
        fields[tag] = value
    return fields


def sp800_73_4_conforms(fields):
    tags = list(fields)
    return (tags == [tag for tag in SP800_73_4_ORDER if tag in fields] and
            all(tag in fields for tag in REQUIRED) and bool(fields[0x3e]) and
            len(fields.get(0x3d, b"")) <= 512 and
            all(len(fields[tag]) == size for tag, size in FIXED_SIZES.items() if tag in fields))


def uuid_valid(uuid, versions):
    """RFC 4122 variant (section 4.1.1) and version (section 4.1.3)."""
    return uuid[8] & 0xc0 == 0x80 and uuid[6] >> 4 in versions


def piv_conforms(fields):
    """SP 800-73-5 Part 1 Table 10 and sections 3.4.1 and 3.4.2."""
    return (sp800_73_4_conforms(fields) and not any(tag in fields for tag in SP800_73_4_ONLY) and
            uuid_valid(fields[0x34], (1, 4, 5)) and
            (0x36 not in fields or uuid_valid(fields[0x36], (4,))))


def message_digest(cms):
    """Return the signed messageDigest attribute value, found by its OID."""
    offset = cms.find(MESSAGE_DIGEST_OID)
    if offset < 0:
        return None
    value = cms[offset + len(MESSAGE_DIGEST_OID):]
    if value[0] != 0x31 or value[2] != 0x04:
        return None
    return value[4:4 + value[3]]


# Both BLACKLIST filenames are CMS envelopes. Their embedded content types
# distinguish the defect list and blacklist. Check framing and fixture identity.
EID_LISTS = {
    "MASTERLIST_ECARD_CSCA_1.DER": ("678108010102", "MASTERLIST"),
    "BLACKLIST_ECARD_DS_1.DER": ("04007f0007030105", "DEFECTLIST"),
    "BLACKLIST_ECARD_EIDCARDS_TERM_1_X.DER": ("04007f0007030202", "BLACKLIST"),
}


def check_eid_list(path, parsed):
    oid, kind = EID_LISTS[path.name]
    signer = path.parent / f"CERT_ECARD_CSCA_1_{kind}_SIGNER.DER"
    if (parsed["content_type"] != oid or int(parsed["signers"]) <= 2 or
            fields_of(bytes.fromhex(parsed["certificate_set"])) != {0xa0: signer.read_bytes()}):
        raise AssertionError(f"{path}: unexpected CMS list type or certificate set")
    content = fields_of(bytes.fromhex(parsed["content"]))[0x04]
    sequence = fields_of(content)[0x30]
    if kind == "MASTERLIST":
        csca = path.parent / "CERT_ECARD_CSCA_1.DER"
        if fields_of(sequence) != {0x02: b"\x00", 0x31: csca.read_bytes()}:
            raise AssertionError(f"{path}: unexpected master list version or CSCA certificate")


def read_bundle(reader, path, raw, directory):
    match = re.search(rb"-----BEGIN PKCS7-----\s*(.*?)\s*-----END PKCS7-----", raw, re.S)
    target = path
    if match:
        target = Path(directory) / (path.name + ".der")
        target.write_bytes(base64.b64decode(re.sub(rb"\s", b"", match.group(1)), validate=True))
    output = subprocess.check_output([str(reader), "cms-bundle", str(target)], text=True)
    return dict(line.split("=", 1) for line in output.splitlines())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", required=True, type=Path)
    parser.add_argument("--corpus", required=True, type=Path)
    args = parser.parse_args()
    count = answers = 0
    for path in sorted(args.corpus.rglob("*cvc*.bin")):
        output = subprocess.check_output([str(args.reader), str(path)], text=True)
        fields = dict(line.split("=", 1) for line in output.splitlines())
        metadata = path.with_suffix(".json")
        if metadata.exists():
            expected = json.loads(metadata.read_text())
            for name, source in (("iin", "iin"), ("subject", "guid"),
                                 ("public_key_oid", "public_key_oid"),
                                 ("public_key_raw_hex", "public_key_raw_hex"),
                                 ("role", "role")):
                if fields[name] != expected[source].lower():
                    raise AssertionError(f"{path}: {name}")
            answers += 1
        count += 1
    if (count, answers) != (19, 9):
        raise AssertionError(f"Incomplete CVC corpus: {count} files, {answers} answers")
    print(f"Checked {count} CVCs, {answers} field answers, and every truncated prefix")
    count = rejected = digests = buffer_lengths = strict = 0
    for path in sorted(args.corpus.rglob("*.bin")):
        if "chuid" not in path.name.lower():
            continue
        data = path.read_bytes()
        wrapped = data[0] == 0x53
        contents = fields_of(data)[0x53] if wrapped else data
        expected = fields_of(contents)
        encoding = "get-data" if wrapped else "contents"
        # The strict PIV profile accepts exactly the SP 800-73-5 objects.
        result = subprocess.run([str(args.reader), encoding, "piv", str(path)], capture_output=True)
        if result.returncode != (0 if piv_conforms(expected) else SCHEMA_REJECTED):
            raise AssertionError(f"{path}: PIV profile returned {result.returncode}: {result.stderr!r}")
        strict += result.returncode == 0
        if not sp800_73_4_conforms(expected):
            result = subprocess.run([str(args.reader), encoding, "sp800-73-4", str(path)],
                                    capture_output=True)
            if result.returncode != SCHEMA_REJECTED:
                raise AssertionError(f"{path}: expected SP 800-73-4 schema rejection, "
                                     f"got {result.returncode}: {result.stderr!r}")
            rejected += 1
            count += 1
            continue
        output = subprocess.check_output([str(args.reader), encoding, "sp800-73-4", str(path)], text=True)
        fields = dict(line.split("=", 1) for line in output.splitlines())
        for name, tag in (("fascn", 0x30), ("card_uuid", 0x34), ("cardholder_uuid", 0x36),
                          ("expiration", 0x35), ("signature", 0x3e)):
            if fields[name] != expected.get(tag, b"").hex():
                raise AssertionError(f"{path}: {name}")
        # The signature excludes Buffer Length (SP 800-73-4 Part 1 section 3.1.2).
        signed = b"".join(encoded for tag, encoded, _ in elements_of(contents)
                          if tag not in (0xee, 0x3e))
        if bytes.fromhex(fields["signed_content_0"] + fields["signed_content_1"]) != signed:
            raise AssertionError(f"{path}: signed_content")
        digest = message_digest(expected[0x3e])
        matches = any(hashlib.new(name, signed).digest() == digest for name in ("sha256", "sha384"))
        tampered = path.relative_to(args.corpus).as_posix() == "icam_cards/04_Tampered_CHUID/8_CHUID_Object.bin"
        if digest is None or matches == tampered:
            raise AssertionError(f"{path}: CHUID messageDigest match={matches}")
        if matches:
            digests += 1
            buffer_lengths += 0xee in expected
        count += 1
    if (count, strict, rejected) != (70, 11, 0):
        raise AssertionError(f"CHUID counts changed: {count} objects, {strict} strict, {rejected} rejected")
    if (digests, buffer_lengths) != (69, 2):
        raise AssertionError(f"CHUID digest matches changed: {digests}, {buffer_lengths} with EE")
    print(f"Checked {count} CHUIDs: {count - rejected} SP 800-73-4 objects with every truncated prefix, "
          f"{strict} SP 800-73-5 PIV objects, "
          f"{rejected} rejected for field layout or empty signatures, "
          f"{digests} messageDigest matches ({buffer_lengths} with Buffer Length)")

    # Exercise Printed Information, CCC, and Discovery objects across all ICAM and SD 33 cards.
    printed_count = ccc_count = discovery_count = discovery_rejected = 0
    expected_discovery_reject = {
        "icam_cards/25_Disco_Object_Not_Present/1_Discovery_Object.bin",
        "icam_cards/48_T=0_with_Non-Zero_PPS_LEN_Value/1_Discovery_Object_No_Tag.bin",
    }
    for path in sorted(args.corpus.rglob("*.bin")):
        name = path.name.lower()
        rel = path.relative_to(args.corpus).as_posix()
        if "printed" in name:
            subprocess.check_call([str(args.reader), "printed", str(path)])
            printed_count += 1
        elif name.endswith("ccc.bin"):
            subprocess.check_call([str(args.reader), "ccc", str(path)])
            ccc_count += 1
        elif "discovery" in name:
            result = subprocess.run([str(args.reader), "discovery", str(path)], capture_output=True)
            expected_rc = SCHEMA_REJECTED if rel in expected_discovery_reject else 0
            if result.returncode != expected_rc:
                raise AssertionError(f"{rel}: discovery returned {result.returncode}: {result.stderr!r}")
            discovery_rejected += result.returncode == SCHEMA_REJECTED
            discovery_count += 1
    if (printed_count, ccc_count, discovery_count, discovery_rejected) != (65, 55, 56, 2):
        raise AssertionError(
            f"Incomplete PIV object corpus: printed={printed_count} ccc={ccc_count} "
            f"discovery={discovery_count} rejected={discovery_rejected}")
    print(f"Checked {printed_count} Printed Information, {ccc_count} CCC, and "
          f"{discovery_count} Discovery objects ({discovery_rejected} expected rejections)")

    # Exercise certificate bags, empty SignedData objects and the eID lists.
    x509_root = args.corpus.parent / "x509"
    cms_bundles = sorted(
        list((x509_root / "dod").glob("*.p7b")) +
        list((x509_root / "fpki").glob("*.p7c")) +
        list((x509_root / "icam/ca").rglob("*.p7[bc]")) +
        list((args.corpus / "twic_ca").glob("*.p7c")) +
        [x509_root / "eid_testbeds/csca" / name for name in EID_LISTS])
    # Eight ICAM distribution points publish the same empty certificate bag.
    empty_bag = bytes.fromhex("302306092a864886f70d010702a01630140201013100300b06092a864886f70d0107013100")
    empty_count = 0
    if len(cms_bundles) != 98 + len(EID_LISTS):
        raise AssertionError(f"Incomplete CMS bundle corpus: {len(cms_bundles)}")
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-cms-bundles-") as td:
        for path in cms_bundles:
            raw = path.read_bytes()
            parsed = read_bundle(args.reader, path, raw, td)
            if path.name in EID_LISTS:
                check_eid_list(path, parsed)
            elif raw == empty_bag:
                if parsed != {"certificates": "0", "signers": "2"}:
                    raise AssertionError(f"{path}: expected absent certificates and empty signer SET")
                empty_count += 1
            elif int(parsed["certificates"]) == 0:
                raise AssertionError(f"{path}: expected non-empty certificates set")
    if empty_count != 8:
        raise AssertionError(f"Expected eight empty ICAM bundles, got {empty_count}")
    print(f"Checked {len(cms_bundles)} CMS SignedData bundles including {empty_count} empty bags")


if __name__ == "__main__":
    main()
