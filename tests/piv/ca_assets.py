# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Decode Federal Common Policy, WidePoint and DoD assets independently of trust."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_vector_manifests import manifest_entries
from corpus import elements_of, fields_of, read_bundle
from x509.corpus import certificates

PUBLISHED = "CACertificatesValidatingToFederalCommonPolicyG2.p7b"
ISSUED = "caCertsIssuedByfcpcag2.p7c"
ROOT = "fcpcag2.crt"
G2_SHA256 = "5f9aecc24616b2191372600dd80f6dd320c8ca5a0ceb7f09c985ebf0696934fc"


def check_certificate(reader, label, der, *, reject=False):
    output = subprocess.check_output([reader, "-"], input=der).decode("ascii")
    fields = dict(line.split("=", 1) for line in output.splitlines())
    if reject:
        if fields != {"result": "-1"}:
            raise AssertionError(f"{label}: expected strict rejection")
        return
    if fields.get("result") != "0" or fields.get("version") != "3":
        raise AssertionError(f"{label}: expected a decoded X.509 v3 certificate")


def check_bundle(cms, x509, path, raw, directory, count):
    parsed = read_bundle(cms, path, raw, directory)
    # The PEM SignedData encapsulates an empty OCTET STRING. The binary
    # distribution omits the content. Both have an empty signer SET.
    expected = ("2a864886f70d010701", "0400") if path.name == PUBLISHED else (None, None)
    if ((parsed.get("content_type"), parsed.get("content")) != expected or
            parsed.get("signers") != "2" or "certificate_set" not in parsed):
        raise AssertionError(f"{path}: unexpected CMS content or signer set")
    encoded = bytes.fromhex(parsed["certificate_set"])
    if len(encoded) != int(parsed["certificates"]):
        raise AssertionError(f"{path}: incomplete certificate set")
    records = elements_of(fields_of(encoded)[0xa0])
    if len(records) != count:
        raise AssertionError(f"{path}: expected {count} records, got {len(records)}")
    seen = set()
    for index, (tag, der, _) in enumerate(records, 1):
        label = f"{path} certificate {index}"
        if tag != 0x30 or der in seen:
            raise AssertionError(f"{label}: unexpected type or duplicate")
        check_certificate(x509, label, der)
        seen.add(der)
    return seen


def check_dod(x509, root):
    archive = root / "unclass-dod_approved_external_pkis_trust_chains.zip"
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if list(manifest_entries(root / "SHA256SUMS")) != [(digest, archive.name)]:
        raise AssertionError("DoD archive differs from SHA256SUMS")
    # RFC 5758 section 3.2 requires absent ECDSA parameters. The DoD Root
    # CA 4 fixture has NULL parameters in both AlgorithmIdentifiers.
    root4 = "559a5189452b13f8233f0022363c06f26e3c517c1d4b77445035959df3244f74"
    rejected = 0
    seen = set()
    with ZipFile(archive) as bundle:
        files = [entry for entry in bundle.infolist() if not entry.is_dir()]
        if len(files) != 135 or len({entry.filename for entry in files}) != 135:
            raise AssertionError("Expected 135 distinct certificate filenames")
        for entry in files:
            if not entry.filename.endswith(".cer"):
                raise AssertionError(entry.filename)
            [der] = certificates(bundle.read(entry), False)
            reject = hashlib.sha256(der).hexdigest() == root4
            check_certificate(x509, entry.filename, der, reject=reject)
            rejected += reject
            seen.add(der)
    if rejected != 1:
        raise AssertionError(f"Expected one DoD Root CA 4 rejection, got {rejected}")
    if len(seen) != 129:
        raise AssertionError(f"Expected 129 distinct DoD external PKI certificates, got {len(seen)}")
    print(f"DoD external PKIs: {len(files)} certificates, {len(seen)} distinct")


def check_widepoint(x509, root, published):
    bridge = "67dcfbd9e6c20fdf9b03c7833b3066b3bf828d370ceac14ed0ee38c0273cd579"
    cross = "859dcdd37621e82dce23447afd3f8cc3a8d7bdcacd015e1444331edd3effd6d4"
    revoked = "f814aea47c96ae79e9d0d8c3e4d668abf4ac2dbb5149bec015fdbf92da610a52"
    files = sorted(root.glob("*.crt"))
    actual = []
    for path in files:
        der = path.read_bytes()
        if der not in published:
            raise AssertionError(f"{path}: absent from the federal G2 collection")
        check_certificate(x509, path.name, der)
        actual.append((hashlib.sha256(der).hexdigest(), path.name))
    if sorted(actual) != sorted(manifest_entries(root / "SHA256SUMS")):
        raise AssertionError("WidePoint assets differ from SHA256SUMS")
    fingerprints = dict(actual)
    if (len(files) != 7 or len(fingerprints) != 7 or revoked in fingerprints or
            G2_SHA256 in fingerprints or fingerprints.get(bridge) != "bridge-g5.crt" or
            fingerprints.get(cross) != "widepoint-nfi-root-2-by-g5.crt"):
        raise AssertionError("Expected the G5 bridge, current cross-certificate and five issuers")
    print("WidePoint PIV-I: seven G2 path candidates, G4 cross-certificate excluded")


def main():
    cms, x509, directory = sys.argv[1:]
    check_dod(x509, Path(directory) / "dod")
    root = Path(directory) / "fpki"
    assets = {name: (root / name).read_bytes() for name in (PUBLISHED, ISSUED, ROOT)}
    actual = sorted((hashlib.sha256(raw).hexdigest(), name) for name, raw in assets.items())
    if actual != sorted(manifest_entries(root / "SHA256SUMS")):
        raise AssertionError("FPKI assets differ from SHA256SUMS")
    if hashlib.sha256(assets[ROOT]).hexdigest() != G2_SHA256:
        raise AssertionError("G2 fingerprint differs from the federal trust guide")
    check_certificate(x509, ROOT, assets[ROOT])
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-fpki-") as tmp:
        published = check_bundle(cms, x509, root / PUBLISHED, assets[PUBLISHED], tmp, 139)
        issued = check_bundle(cms, x509, root / ISSUED, assets[ISSUED], tmp, 14)
    if not issued < published or assets[ROOT] not in published - issued:
        raise AssertionError("Unexpected FPKI G2 root or issued certificate membership")
    check_widepoint(x509, Path(directory) / "widepoint", published)
    print(f"FPKI G2: {len(published)} published certificates, {len(issued)} issued, root matched")


if __name__ == "__main__":
    main()
