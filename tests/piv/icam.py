# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check retained ICAM inventories at a fixed historical time."""
import argparse
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from munit_runner import run_reader
from x509.corpus import certificates
from capture_fixture import tlv
from corpus import fields_of

OBJECTS = {
    0x6050: "1_Discovery_Object.bin",
    0x9000: "2_Security_Object.bin",
    0xdb00: "7_CCC.bin",
    0x3000: "8_CHUID_Object.bin",
    0x6010: "9_Fingerprints.bin",
    0x6030: "10_Face_Object.bin",
    0x3001: "11_Printed_Information.bin",
    0x6060: "13_Key_History_Object.bin",
}
CERTIFICATES = {0x0101: "3_ICAM_PIV_Auth", 0x0100: "4_ICAM_PIV_Dig_Sig",
                0x0102: "5_ICAM_PIV_Key_Mgmt", 0x0500: "6_ICAM_PIV_Card_Auth"}
ISSUERS = {
    "early": ("PIV_Signing_CA_-_gold_gen1-2", "SCA"),
    "late": ("PIV_Signing_CA_-_gold_gen3", "Gen3SigningCA"),
    "pivi": ("PIV-I_Signing_CA_-_gold_gen3", "PIV-ISigningCA"),
}


def framed(span):
    return struct.pack(">H", len(span)) + span


def der(path):
    [data] = certificates(path.read_bytes(), False)
    return data


def card_certificate(path, ca, container):
    name = "CHUID_Signer" if container == 0x3000 else f"{CERTIFICATES[container]}_SP_800-73-4"
    return der(ca.parent / "cards" / path.name / f"{name}.crt")


def trust_inputs(ca, era, rooted, root_era=None):
    anchor, crl = ISSUERS[era]
    encoded = bytearray()
    encoded += framed(der(ca / "signers" / f"ICAM_Test_Card_{anchor}.crt"))
    encoded += framed((ca / "crls" / f"ICAMTestCard{crl}.crl").read_bytes())
    encoded += struct.pack(">H", rooted)
    if rooted:
        # Gen 1-2 PIV-I uses the same root and signing CA as PIV.
        root, listing = (("37_ICAM_Test_Card_PIV-I_Root_CA", "PIV-IRootCA")
                         if (root_era or era) == "pivi" else ("00_ICAM_Test_Card_Root_CA", "RootCA"))
        encoded += framed(der(ca / "roots" / f"{root}.crt"))
        encoded += framed((ca / "crls" / f"ICAMTestCard{listing}.crl").read_bytes())
    return encoded


def inventory(path, ca, era, pivi, rooted):
    encoded = struct.pack(">H", pivi) + trust_inputs(ca, era, rooted)
    # The builder stores object contents and separate leaf certificates.
    # Recreate uncompressed certificate containers, preserving the signed DER.
    files = OBJECTS.copy()
    if path.name != "37_Golden_FIPS_201-2_PIV_PPS_F=512_D=64":
        del files[0x6060]
    if path.name == "46_Golden_FIPS_201-2_PIV_ICI_8":
        del files[0x6030]
    if path.name == "55_FIPS_201-2_Missing_Security_Object":
        del files[0x9000]
    supplied = {name for name in OBJECTS.values() if (path / name).is_file()}
    if supplied != set(files.values()):
        raise AssertionError(f"{path.name}: unexpected object inventory {sorted(supplied)}")
    objects = {container: (path / name).read_bytes() for container, name in files.items()}
    # Require an exact, unique copy of the fixture signer in the CHUID CMS.
    cms = fields_of(objects[0x3000])[0x3e]
    signer = card_certificate(path, ca, 0x3000)
    if cms.count(signer) != 1:
        raise AssertionError(f"{path.name}: CHUID signer mismatch")
    start = cms.index(signer)
    encoded += framed(cms[start:start + len(signer)])
    for container in CERTIFICATES:
        cert = card_certificate(path, ca, container)
        objects[container] = tlv(0x70, cert) + b"\x71\x01\x00\xfe\x00"
    for container, value in objects.items():
        if container == 0x6050:
            obj = value
            value = fields_of(obj)[0x7e]
        else:
            obj = tlv(0x53, value)
        encoded += struct.pack(">HH", container, len(obj) - len(value)) + framed(obj)
    return encoded + b"\x00\x00"


# At 2020-05-01 the -X variants have expired. Fixture names identify the
# inputs. Each expectation applies only to the named check on retained bytes.
def expectations(path, cite, by_time=False, rooted=False):
    number = int(path.name[:2])
    # Early PIV-I test credentials share the gen 1-2 PIV signing CA.
    pivi = number in (2, 19, 20, 21, 22, 39, 54)
    era = "early" if number <= 24 else ("pivi" if pivi else "late")
    invalid = set()
    if path.name.endswith("-X") or (pivi and era == "early" and not rooted):
        invalid = set(CERTIFICATES)
    elif number in (5, 10, 12, 13):
        invalid = {0x0101, 0x0500}
    elif number == 24:
        invalid = {0x0500}

    # ICAMTestCardSCA lists the revoked 9A serial on card 24. The Gen3 PIV
    # list omits the CRL number. Only the time-ordered replay can rank it.
    unranked = era == "late" and not by_time
    # CITE Appendix A assigns .48.86 to PIV content signing. Card 09
    # carries .48.9 and PIV-I signers carry the APL-only .48.252 policy.
    if not cite or pivi or number == 9:
        signer = "invalid"
    else:
        signer = "unsupported" if unranked else "pass"
    rows = {f"signer {signer}"}
    for slot in CERTIFICATES:
        if slot in invalid:
            result = "invalid dependency"
        elif number == 24 and slot == 0x0101:
            result = "pass revoked"
        elif unranked:
            result = "pass unsupported"
        else:
            result = "pass pass"
        rows.add(f"slot {slot:04x} {result}")
    if 0x0500 in invalid or unranked:
        rows.add("identifiers dependency")
        rows.add("chuid dependency")
    elif era == "early":
        rows.add("identifiers invalid")
        rows.add("chuid dependency")
    else:
        rows.add("identifiers pass")
        rows.add("chuid invalid")
    # No SELECT response is supplied. Card 25 contains an empty 7E.
    rows.add("discovery empty" if number == 25 else "discovery skipped")
    return era, pivi, rows


def compatibility(by_time, allow_absent=False):
    return struct.pack(">HH", by_time, allow_absent)


def check(reader, path, data, expected, by_time, allow_absent=False):
    try:
        frame = compatibility(by_time, allow_absent) + data
        result = run_reader([reader, "/piv/icam"], input_bytes=frame, echo=False)
    except AssertionError as error:
        raise AssertionError(f"{path.name} {by_time=} {allow_absent=}") from error
    actual = [line for line in result.stdout.splitlines()
              if line.startswith(("signer ", "slot ", "identifiers ", "chuid ", "discovery "))]
    if len(actual) != len(expected) or set(actual) != expected:
        raise AssertionError(f"{path.name} {by_time=} {allow_absent=}: expected {sorted(expected)}, got {actual}")


def check_gen3_chuid(reader, path, ca, cite):
    # These SignerInfos end with rsaEncryption, absent parameters and a
    # 256-byte signature. Alter only the last signature byte in the control.
    cms = fields_of((path / "8_CHUID_Object.bin").read_bytes())[0x3e]
    suffix = bytes.fromhex("300b06092a864886f70d01010104820100")
    if not cms[:-256].endswith(suffix):
        raise AssertionError(f"{path.name}: unexpected RSA signature encoding")
    era, pivi, strict = expectations(path, cite, by_time=True, rooted=True)
    data = inventory(path, ca, era, pivi, True)
    check(reader, path, data, strict, True)
    expected = strict.copy()
    if cite:
        expected.remove("chuid invalid")
        expected.add("chuid pass")
    check(reader, path, data, expected, True, allow_absent=True)
    if cite:
        changed = bytearray(data)
        changed[data.index(cms) + len(cms) - 1] ^= 1
        check(reader, path, changed, strict, True, allow_absent=True)


def check_policy_paths(reader, path, ca, era):
    # GSA PACS FRTC Rev. D 5.06.07–18. The signing CA maps the Bridge
    # policies to APL policies. The two extra key roles follow the fixture.
    # Container, Common, Bridge, lab policy under 2.16.840.1.101.3.2.1.48.
    roles = ((0x0101, 11, 78, 248), (0x0500, 13, 79, 249), (0x3000, 86, 80, 252),
             (0x0100, 9, 4, 251), (0x0102, 9, 3, 250))
    prefix = bytes.fromhex("608648016503020130")
    absent = bytes.fromhex("60864801650301020304")  # 2.16.840.1.101.3.1.2.3.4
    mapped = era == "pivi"
    # 9C and 9D share a Common policy. Exercise each distinct policy once.
    issuer_policies = {bridge if mapped else common for _, common, bridge, _ in roles}
    # Batch cases by anchor so each reader builds the CRL index once.
    inputs, other = [], []
    passed = rejected = 0
    for container, common, bridge, lab in roles:
        target = framed(card_certificate(path, ca, container))
        requested = bridge if mapped else common
        policy = prefix + bytes([requested])
        leaf = prefix + bytes([0x81, lab & 0x7f]) if mapped else policy
        cases = [(inputs, policy, False, True), (inputs, policy, True, not mapped),
                 (inputs, absent, False, False), (other, policy, False, False)]
        # The CA permits each of these policies for a different role.
        for wrong_role in sorted(issuer_policies - {requested}):
            cases.append((inputs, prefix + bytes([wrong_role]), False, False))
        if mapped:
            # A lab OID alone cannot replace a policy in the issuer domain.
            cases.append((inputs, leaf, False, False))
            cases.append((inputs, prefix + bytes([common]), False, False))
            # FRTC 5.06.18 presents PIV-I under root 00 with the Common
            # authentication, card authentication and signing requirements.
            if common in (11, 13, 86):
                cases.append((other, prefix + bytes([common]), False, False))
        for trust, oid, inhibit, valid in cases:
            trust.append(target + framed(oid) + framed(leaf) + struct.pack(">HH", inhibit, valid))
            if valid:
                passed += 1
            else:
                rejected += 1
    for root_era, batch in ((era, inputs), ("late" if mapped else "pivi", other)):
        frame = compatibility(era == "late") + trust_inputs(ca, era, True, root_era)
        frame += struct.pack(">H", len(batch)) + b"".join(batch)
        try:
            run_reader([reader, "/piv/policy"], input_bytes=frame, echo=False)
        except AssertionError as error:
            raise AssertionError(f"{path.name} {root_era=}: {error}") from error
    return passed, rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reader", type=Path)
    parser.add_argument("root", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--policies", action="store_true", help="check explicit policy paths")
    mode.add_argument("--cite", action="store_true", help="expect CITE test policy OIDs")
    args = parser.parse_args()
    root = args.root
    cards = sorted(path for path in (root / "piv/icam_cards").iterdir() if path.is_dir())
    labels = {path.name for path in (root / "x509/icam/cards").iterdir() if path.is_dir()}
    if len(cards) != 55 or labels != {path.name for path in cards}:
        raise AssertionError("Expected 55 paired ICAM directories")
    ca = root / "x509/icam/ca"
    if args.policies:
        valid_paths = invalid_paths = 0
        for path in cards:
            if path.name.startswith(("39_", "46_", "54_")) and not path.name.endswith("-X"):
                era = expectations(path, True)[0]
                passed, rejected = check_policy_paths(args.reader, path, ca, era)
                valid_paths += passed
                invalid_paths += rejected
        if (valid_paths, invalid_paths) != (40, 171):
            raise AssertionError(f"Unexpected policy outcomes {valid_paths=} {invalid_paths=}")
        print(f"ICAM policy checks: {valid_paths} valid, {invalid_paths} rejected")
        return

    time_replays = root_replays = chuid_replays = 0
    for path in cards:
        era, pivi, expected = expectations(path, args.cite)
        data = inventory(path, ca, era, pivi, False)
        check(args.reader, path, data, expected, False)
        if any(row.endswith(" unsupported") for row in expected):
            # The 47-X leaves have expired. The separate signer still needs
            # a time-ordered CRL replay in the CITE build.
            check(args.reader, path, data, expectations(path, args.cite, by_time=True)[2], True)
            time_replays += 1
        if "slot 0500 pass unsupported" in expected:
            check_gen3_chuid(args.reader, path, ca, args.cite)
            chuid_replays += 1
        # Exercise the other root chains and early PIV-I paths whose result
        # changes when the signing CA is an intermediate.
        if (pivi and era == "early") or path.name in {
                "01_Golden_PIV", "39_Golden_FIPS_201-2_Fed_PIV-I"}:
            data = inventory(path, ca, era, pivi, True)
            expected = expectations(path, args.cite, by_time=True, rooted=True)[2]
            check(args.reader, path, data, expected, True)
            root_replays += 1
    if time_replays != (27 if args.cite else 26) or root_replays != 7 or chuid_replays != 26:
        raise AssertionError(f"Unexpected ICAM replay count {time_replays=} {root_replays=} {chuid_replays=}")
    print(f"{len(cards)} ICAM inventories, {len(cards) * len(CERTIFICATES)} leaf certificates, "
          f"{time_replays} time-ordered replays, {root_replays} other root paths, {chuid_replays} Gen3 CHUID controls")


if __name__ == "__main__":
    main()
