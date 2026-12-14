# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise DER certificate parsing across every vendored X.509 certificate corpus."""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re
import subprocess

CERT_SUFFIXES = {".crt", ".cer", ".der", ".pem"}

# Certificates expected to fail strict RFC 5280 / DER parsing in test_x509_reader:
# - PKITS unaligned signature bitstrings (RFC 3279 sections 2.2.1/2.2.2)
# - Synthetic negative fixtures (pathLen without CA, empty subject without critical SAN,
#   extension count exceeding the reader's OID slot capacity)
# - Historical / malformed roots in nss_3.15_removed and eID testbed DS cert
EXPECTED_REJECT = {
    "nist/pkits/certs/BadSignedCACert.crt",
    "nist/pkits/certs/InvalidDSASignatureTest6EE.crt",
    "eid_testbeds/csca/CERT_ECARD_DS_1_A.DER",
    "truststores/nss_3.15_removed/Bogus_Global_Trustee.der",
    "truststores/nss_3.15_removed/NetLock_Business_Class_B_Root.der",
    "truststores/nss_3.15_removed/NetLock_Express_Class_C_Root.der",
    "truststores/nss_3.15_removed/NetLock_Notary_Class_A_Root.der",
    "truststores/nss_3.15_removed/TURKTRUST_Certificate_Services_Provider_Root_1.der",
    "truststores/nss_3.15_removed/TURKTRUST_Certificate_Services_Provider_Root_2.der",
    # RFC 7468's KeyUsage has a trailing zero octet. The RFC 8410 example
    # explicitly encodes DEFAULT FALSE fields. Both violate strict DER.
    "rfc/rfc7468_01.crt.pem",
    "rfc/rfc8410_05.crt.pem",
    "synthetic/algorithms/root_ecp256_explicit_sha256.pem",
    "synthetic/extensions/basic_constraints_pathlen_without_ca.pem",
    "synthetic/extensions/many_extensions.pem",
    "synthetic/fields/subject_empty_san_not_critical.pem",
}


# These exercise the harness decoder. The native reader accepts DER only.
PEM_REJECT = {
    "synthetic/malformed/pem_base64_bad_char.pem",
    "synthetic/malformed/pem_base64_truncated_line.pem",
    "synthetic/malformed/pem_missing_end_line.pem",
    "synthetic/malformed/pem_trusted_certificate_label.pem",
    "synthetic/malformed/pem_wrong_label.pem",
}


def certificates(raw, pem_required):
    # RFC 7468 section 5.1 also describes the historical X509 label.
    blocks = re.findall(rb"-----BEGIN ((?:X509 )?CERTIFICATE)-----\s*(.*?)\s*-----END \1-----",
                        raw, re.S)
    if not blocks:
        if pem_required:
            raise ValueError("Missing certificate PEM block")
        return [raw]
    return [base64.b64decode(re.sub(rb"\s", b"", body), validate=True) for _, body in blocks]


def nss_certificates(path, count):
    # NSS stores the DER bytes in multiline octal CKA_VALUE fields.
    blocks = re.findall(rb"^CKA_VALUE MULTILINE_OCTAL\s*([0-7\\\s]+)END", path.read_bytes(), re.M)
    entries = {}
    for block in blocks:
        data = bytes(int(octet, 8) for octet in re.findall(rb"\\([0-7]{3})", block))
        entries[hashlib.sha256(data).hexdigest()] = data
    if len(entries) != count or len(blocks) != count:
        raise AssertionError(f"{path}: expected {count} distinct certificate records")
    return entries


def trust_store_inputs(root):
    """Match the frozen inventories by digest and replay each store's additional roots."""
    chrome = root / "chrome"
    chrome_bundle = chrome / "root_store.certs"
    anchors = certificates(chrome_bundle.read_bytes(), True)
    # The textproto also lists intermediates outside the trust_anchors collection.
    expected = re.findall(r'^trust_anchors \{\s+sha256_hex: "([0-9a-f]{64})"',
                          (chrome / "root_store.textproto").read_text(encoding="utf-8"), re.M)
    if len(anchors) != 100 or [hashlib.sha256(der).hexdigest() for der in anchors] != expected:
        raise AssertionError("Chrome root store differs from its anchor inventory")

    mozilla = root / "mozilla"
    current_file = mozilla / "certdata.txt"
    current = nss_certificates(current_file, 172)
    bundle = mozilla / "cacert.pem"
    pem = bundle.read_bytes()
    checksum = (mozilla / "cacert.pem.sha256").read_text(encoding="utf-8").split()
    roots = certificates(pem, True)
    extracted = {hashlib.sha256(der).hexdigest() for der in roots}
    if (checksum != [hashlib.sha256(pem).hexdigest(), bundle.name] or
            len(extracted) != 121 or not extracted <= current.keys()):
        raise AssertionError("Mozilla bundle differs from its checksum or NSS source")

    historical = root / "nss_3.15_removed"
    old_file = historical / "certdata.txt"
    old = nss_certificates(old_file, 185)
    removed = old.keys() - current.keys()
    index = json.loads((historical / "index.json").read_text(encoding="utf-8"))
    if len(index) != 152 or len(removed) != 152 or {e["sha256"] for e in index} != removed:
        raise AssertionError("NSS removal index differs from the two source stores")
    # Shared Verisign and StartCom labels left only 150 standalone
    # files. Recover the other two certificates by digest from the source.
    standalone = {hashlib.sha256(path.read_bytes()).hexdigest() for path in historical.glob("*.der")}
    if len(standalone) != 150 or not standalone <= removed:
        raise AssertionError("Unexpected standalone NSS certificates")
    return {
        chrome_bundle: anchors,
        bundle: roots,
        current_file: [current[key] for key in sorted(current.keys() - extracted)],
        old_file: [old[key] for key in sorted(removed - standalone)],
    }


def dod_chain(root):
    # Compare the published fixture fingerprint, independent of trust.
    path = root / "DoD_PKE_CA_chain.pem"
    chain = certificates(path.read_bytes(), True)
    notes = (root / "README.txt").read_text(encoding="utf-8")
    fingerprint = re.search(r"SHA1 Fingerprint=([A-F0-9:]+)", notes)
    actual = hashlib.sha1(chain[0], usedforsecurity=False).digest().hex(":").upper()
    if len(chain) != 2 or not fingerprint or actual != fingerprint[1]:
        raise AssertionError(f"{path}: DoD chain differs from its inventory")
    return {path: chain}


def check_ct_inventory(root):
    """Check frozen log references and tree bounds. Log signatures are outside this corpus."""
    operators = json.loads((root / "log_list_v3.json").read_text(encoding="utf-8"))["operators"]
    logs = {re.sub(r"[^A-Za-z0-9-]", "_", log["url"].removeprefix("https://").strip("/"))
            for operator in operators for log in operator["logs"]}
    heads = {path.stem[4:]: json.loads(path.read_text(encoding="utf-8")) for path in root.glob("sth_*.json")}
    entries = json.loads((root / "entries.json").read_text(encoding="utf-8"))["entries"]
    if len(heads) != 8 or not heads.keys() <= logs or {e["log"] for e in entries} != heads.keys():
        raise AssertionError("CT entries, log names and tree heads disagree")
    if len(entries) != 498 or len({(e["log"], e["index"]) for e in entries}) != 498:
        raise AssertionError("Missing or duplicate CT entries")
    referenced = set()
    for entry in entries:
        head = heads[entry["log"]]
        if (not 0 <= entry["index"] < head["tree_size"] or entry["timestamp_ms"] > head["timestamp"]
                or entry["chain_len"] != len(entry["chain"])):
            raise AssertionError(f"Invalid CT record {entry['log']} at {entry['index']}")
        field = {"x509_entry": "leaf", "precert_entry": "precert"}[entry["entry_type"]]
        referenced.add(entry[field])
        referenced.update(entry["chain"])
    names = {path.stem for path in (root / "certs").glob("*.der")}
    if len(names) != 615 or names != referenced:
        raise AssertionError("CT entries differ from the certificate inventory")


def collect_files(corpus):
    files = []
    groups = (
        corpus / "nist/pkits/certs",
        corpus / "nist/pdts",
        corpus / "nist/x509tests_2001",
        corpus / "icam",
        corpus / "eid_testbeds",
        corpus / "letsencrypt",
        corpus / "piv",
        corpus / "ct/certs",
        corpus / "web",
        corpus / "truststores",
        corpus / "fpki",
        corpus / "historic",
        corpus / "synthetic/chains",
        corpus / "synthetic/extensions",
        corpus / "synthetic/fields",
    )
    # RFC public keys, attribute certificates, CRLs and CMS containers
    # require different readers. Keep the supported inventories explicit.
    for pattern, count in (
        ("rfc/*.cer", 6),
        ("rfc/*.crt.pem", 17),
        ("synthetic/algorithms/*.pem", 41),
        ("synthetic/malformed/pem_*.pem", 9),
    ):
        matches = list(corpus.glob(pattern))
        if len(matches) != count:
            raise AssertionError(f"{pattern}: expected {count} files, found {len(matches)}")
        files.extend(matches)
    for root in groups:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if root.name == "certs" and root.parent.name == "ct":
                files.append(path)
                continue
            if path.suffix.lower() not in CERT_SUFFIXES:
                continue
            if path.name.startswith(("BLACKLIST_", "MASTERLIST_")):
                continue
            files.append(path)
    return set(files)


def cases(corpus):
    """Yield each DER object with its parsing verdict and optional expected key size."""
    check_ct_inventory(corpus / "ct")
    stores = trust_store_inputs(corpus / "truststores")
    stores.update(dod_chain(corpus / "dod"))
    chains = json.loads((corpus / "web/manifest.json").read_text(encoding="utf-8"))["chains"]
    web = {chain["file"]: chain for chain in chains}
    web_files = {p.name for p in (corpus / "web").glob("*.pem")}
    if len(chains) != 239 or len(web) != len(chains) or web.keys() != web_files:
        raise AssertionError("Web chain inventory differs from manifest")
    files = sorted(collect_files(corpus) | stores.keys())
    if len(files) != 2606 + len(PEM_REJECT):
        raise AssertionError(f"Unexpected certificate inventory: {len(files)} files")
    unaligned_signatures = {"BadSignedCACert.crt": 645, "InvalidDSASignatureTest6EE.crt": 789}
    seen_rejected = set()
    seen_pem_rejected = set()
    cert_count = 0
    for path in files:
        rel = path.relative_to(corpus).as_posix()
        try:
            blobs = stores.get(path)
            if blobs is None:
                blobs = certificates(path.read_bytes(), path.suffix.lower() == ".pem")
        except (ValueError, binascii.Error) as error:
            if rel not in PEM_REJECT:
                raise AssertionError(f"{rel}: {error}") from error
            seen_pem_rejected.add(rel)
            continue
        if rel in PEM_REJECT:
            raise AssertionError(f"{rel}: unexpectedly decoded certificate PEM")
        accepted = rel not in EXPECTED_REJECT
        if rel.startswith("ct/certs/") and hashlib.sha256(blobs[0]).hexdigest() != path.stem:
            raise AssertionError(f"{rel}: CT certificate digest mismatch")
        chain = web.get(path.name) if rel.startswith("web/") else None
        if chain and not len(blobs) == chain["chain_len"] == len(chain["certs"]):
            raise AssertionError(f"{rel}: web chain length differs from manifest")
        for i, data in enumerate(blobs):
            if path.name in unaligned_signatures and data[unaligned_signatures[path.name]] != 1:
                raise AssertionError(f"Changed PKITS signature fixture: {path}")
            bits = int(chain["certs"][i]["bits"]) if chain else None
            yield f"{rel}[{i}]", data, (accepted, bits)
            if not accepted:
                seen_rejected.add(rel)
            cert_count += 1
    if cert_count != 3326:
        raise AssertionError(f"Expected 3326 native certificate results, got {cert_count}")
    if seen_pem_rejected != PEM_REJECT:
        raise AssertionError(f"Missing PEM rejections: {PEM_REJECT - seen_pem_rejected}")
    if seen_rejected != EXPECTED_REJECT:
        raise AssertionError(f"Stale EXPECTED_REJECT entries: {EXPECTED_REJECT - seen_rejected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    args = parser.parse_args()
    failures = []
    cert_count = 0
    for name, data, (accepted, bits) in cases(args.corpus):
        output = subprocess.check_output([str(args.reader), "-"], input=data).decode()
        fields = dict(line.split("=", 1) for line in output.splitlines())
        expected = "0" if accepted else "-1"
        if fields["result"] != expected:
            failures.append(f"{name}: got {fields['result']}, expected {expected}")
        elif bits is not None and fields["key_bits"] != str(bits):
            failures.append(f"{name}: certificate key width differs from manifest")
        cert_count += 1
    if failures:
        raise AssertionError("\n".join(failures))
    print(f"Checked {cert_count} certificates ({len(EXPECTED_REJECT)} expected DER rejections) "
          f"and {len(PEM_REJECT)} separate PEM decoder rejections")


if __name__ == "__main__":
    main()
