# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Feed the native suites' reviewed expectations to safe Rust in one process per suite."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

TESTS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TESTS), str(TESTS / "x509"), str(TESTS / "piv"), str(TESTS / "unicode")]


def pkits(root):
    import pkits_corpus as p

    base = root / "x509/nist/pkits"
    certs = base / "certs"
    cases = {row[0]: row for row in p.PKITS_EE_CASES}
    if sorted(cases) != sorted(file.name for file in certs.glob("*EE.crt")):
        raise AssertionError("Unexpected PKITS certificate set")
    p.check_indirect_crl_fixtures(base)
    anchor = (certs / "TrustAnchorRootCertificate.crt").read_bytes().hex()

    def case(ee, candidates, crls, delta, path, revocation, flags=0, policies=()):
        return dict(name=ee, target=(certs / ee).read_bytes().hex(), anchors=[anchor],
                    candidates=[(certs / name).read_bytes().hex() for name in candidates],
                    crls=[(base / "crls" / name).read_bytes().hex() for name in crls],
                    at=p.PKITS_VALIDATION_TIME, delta=delta, path=path, revocation=revocation,
                    policies=[f"{p.POLICY_OID_PREFIX}{policy:02x}" for policy in policies],
                    flags=flags, settings={})

    for row in p.PKITS_EE_CASES:
        yield case(*row)
    for name, flags, policies, expected in p.POLICY_VARIANTS:
        ee = f"{name}EE.crt"
        yield case(ee, cases[ee][1], (), False, expected, None, flags, policies)
    ee = "ValidcRLIssuerTest30EE.crt"
    _, (issuer, _), crls, delta, _, _ = cases[ee]
    unrelated, _ = p.INDIRECT_CRL_FIXTURES["ValidcRLIssuerTest28EE.crt"]
    for candidates in ((issuer,), (issuer, unrelated)):
        yield case(ee, candidates, crls, delta, "valid", "invalid")


def limbo(root):
    import path_corpus as p

    cases = p.load_limbo(root / "x509")
    p.check_limbo_tables(cases)
    for name, item in cases.items():
        path, revocation = p.limbo_expectation(item)
        at = datetime.fromisoformat(item["validation_time"] or p.DEFAULT_VALIDATION_TIME)
        if at.utcoffset() != timezone.utc.utcoffset(at):
            raise ValueError(name)
        yield dict(name=name, target=p.der(item["peer_certificate"], "CERTIFICATE").hex(),
                   anchors=[p.der(pem, "CERTIFICATE").hex() for pem in item["trusted_certs"]],
                   candidates=[p.der(pem, "CERTIFICATE").hex()
                               for pem in item["untrusted_intermediates"]],
                   crls=[p.der(pem, "X509 CRL").hex() for pem in item["crls"]],
                   at=at.strftime("%Y%m%d%H%M%S"), path=path, revocation=revocation,
                   delta=False, policies=[], flags=0, settings=p.limbo_settings(item))


def names(root):
    from capture_fixture import tlv
    from oracle import Oracle, read_reference

    directory = root / "unicode"
    oracle = Oracle.from_files(directory / "rfc3454.txt", directory / "rfc4518.txt")

    def name(tag, raw):
        # IA5String uses emailAddress. Other DirectoryStrings use commonName.
        oid = bytes.fromhex("2a864886f70d010901" if tag == 0x16 else "550403")
        attr = tlv(0x30, tlv(6, oid) + tlv(tag, raw))
        return tlv(0x30, tlv(0x31, attr)).hex()

    for tag, raw in oracle.cases():
        expected = oracle.prepare(tag, raw)
        if tag == 0x16:
            # IA5 comparison uses ASCII folding, without LDAP space mapping.
            peer = name(tag, raw.lower())
            match = True if raw.isascii() else None
        elif not raw or expected is None:
            peer, match = name(0x0c, b"x"), None
        else:
            mapped = "".join(map(chr, expected)).encode()
            peer = name(0x0c, mapped)
            match = oracle.prepare(0x0c, mapped) == expected
        yield name(tag, raw), peer, match

    # Compare the original and NFKC columns after DirectoryString preparation.
    # Case folding precedes normalization and can change equivalence.
    table = read_reference(directory / "NormalizationTest-3.2.0.txt",
                           "c4513869bb7098d19838be4a1fd5d760843c5804bfe03bd6bbb20623ceb6e57d")

    def utf8(field):
        return "".join(chr(int(c, 16)) for c in field.split()).encode()

    for line in table.splitlines():
        if not line or line.startswith(("#", "@")):
            continue
        fields = line.split(";")
        left, right = utf8(fields[0]), utf8(fields[3])
        a, b = oracle.prepare(0x0c, left), oracle.prepare(0x0c, right)
        yield name(0x0c, left), name(0x0c, right), None if a is None or b is None else a == b


def icam(root):
    # icam imports the PIV corpus module by its local name.
    sys.path.insert(0, str(TESTS / "piv"))
    import icam as cards

    ca = root / "x509/icam/ca"
    for path in sorted((root / "piv/icam_cards").iterdir()):
        if path.is_dir():
            era, pivi, rows = cards.expectations(path, False)
            data = cards.inventory(path, ca, era, pivi, False)
            yield path.name, data.hex(), sorted(row for row in rows if row.startswith("slot "))


if __name__ == "__main__":
    suite = {"pkits": pkits, "limbo": limbo, "names": names, "icam": icam}[sys.argv[1]]
    for record in suite(Path(sys.argv[2])):
        print(json.dumps(record))
