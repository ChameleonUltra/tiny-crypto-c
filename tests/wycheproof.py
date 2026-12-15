# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run pinned Wycheproof vectors, including positive and negative cases."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import tempfile
from munit_runner import run_reader
from wycheproof_files import ECDH_GROUPS, ecdh_name, supported_vector_names

# tests/vectors/wycheproof holds the pinned C2SP Wycheproof testvectors_v1
# tree. Its README records the source commit, and SHA256SUMS the file digests.


def ec_records(document, curve, size, encoding, expected_counts):
    if document["algorithm"] != "ECDH":
        raise AssertionError("Unexpected ECDH algorithm")
    counts = Counter()
    lines = []
    for group in document["testGroups"]:
        if group["curve"] != curve or group["encoding"] != encoding:
            raise AssertionError("Unexpected EC group")
        for case in group["tests"]:
            verdict = case["result"]
            if verdict not in ("valid", "invalid", "acceptable"):
                raise AssertionError(f"Unknown verdict {verdict}")
            if case["tcId"] != len(lines) + 1:
                raise AssertionError("Missing or repeated ECDH case ID")
            # Preserve the scalar magnitude and restore any omitted leading zeroes.
            scalar = int(case["private"], 16)
            width = max(size, (scalar.bit_length() + 7) // 8)
            private = scalar.to_bytes(width, "big").hex()
            # Strict DER, named curves, uncompressed points. Optional encodings
            # in the acceptable category must be rejected by these APIs.
            expected = "accept" if verdict == "valid" else "reject"
            lines.append(f"{curve} {encoding} {private} {case['public'] or '-'} "
                         f"{case['shared'] or '-'} {expected} {case['tcId']}")
            counts[verdict] += 1
    verdicts = (counts["valid"], counts["invalid"], counts["acceptable"])
    if len(lines) != document["numberOfTests"] or verdicts != tuple(expected_counts):
        raise AssertionError(f"Incomplete positive/negative coverage: {counts}")
    return "\n".join(lines) + "\n", counts


def signature_digest(hash_name, message):
    name = hash_name.lower().replace("-", "")
    if name in ("shake128", "shake256"):
        # RFC 8692 section 3.2: 256-bit and 512-bit outputs respectively.
        size = 32 if name == "shake128" else 64
        return hashlib.new("shake_" + name[5:], message).hexdigest(size)
    if name in ("sha3224", "sha3256", "sha3384", "sha3512"):
        name = "sha3_" + name[4:]
    return hashlib.new(name, message).hexdigest()


def ecdsa_records(document, curve, hash_name, encoding="p1363"):
    types = {"p1363": "EcdsaP1363Verify", "der": "EcdsaVerify"}
    if encoding not in types:
        raise AssertionError("Unexpected ECDSA encoding")
    counts, records = Counter(), []
    for group in document["testGroups"]:
        if group["publicKey"]["curve"] != curve or group["type"] != types[encoding]:
            raise AssertionError("Unexpected ECDSA group")
        if group["sha"].lower().replace("-", "") != hash_name:
            raise AssertionError("Unexpected ECDSA hash")
        for case in group["tests"]:
            if case["result"] not in ("valid", "invalid"):
                raise AssertionError("Unexpected ECDSA verdict")
            digest = signature_digest(hash_name, bytes.fromhex(case["msg"]))
            records.append(f"{curve} {group['publicKey']['uncompressed']} {digest} "
                           f"{case['sig'] or '-'} {case['result']} {case['tcId']}")
            counts[case["result"]] += 1
    if sum(counts.values()) != document["numberOfTests"] or set(counts) != {"valid", "invalid"}:
        raise AssertionError("Incomplete ECDSA coverage")
    return "\n".join(records) + "\n", counts


AEAD_SIZE_ERRORS = {"InvalidNonceSize", "InvalidTagSize", "InsecureTagSize", "ZeroLengthIv"}

OAEP_VERDICTS = {
    1024: {"valid": 60},
    2048: {"valid": 209, "invalid": 165},
    3072: {"valid": 134, "invalid": 74},
    4096: {"valid": 121, "invalid": 75},
}
OAEP_KEY_SIZES = tuple(OAEP_VERDICTS)
OAEP_HASHES = {"SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"}


def oaep_supported(group):
    return (group["keySize"] in OAEP_KEY_SIZES and group["sha"] in OAEP_HASHES
            and group["mgfSha"] in OAEP_HASHES)


def oaep_expected_counts(documents, key_sizes, shard):
    """Pin the full inventory and count the cases assigned to this worker."""
    inventory = {bits: Counter() for bits in OAEP_KEY_SIZES}
    excluded = Counter()
    expected = Counter()
    index, workers = shard or (0, 1)
    if not 0 <= index < workers:
        raise ValueError("Invalid vector partition")
    for document in documents:
        # partition() interleaves all cases before selecting supported parameters.
        offset = 0
        for group in document["testGroups"]:
            bits = group["keySize"]
            if oaep_supported(group):
                for position, case in enumerate(group["tests"], offset):
                    inventory[bits][case["result"]] += 1
                    if bits in key_sizes and position % workers == index:
                        expected[case["result"]] += 1
            else:
                excluded[bits] += len(group["tests"])
            offset += len(group["tests"])
    if excluded != {1536: 60, 2048: 67, 2688: 9, 3072: 68, 3104: 4, 4032: 7, 8192: 45}:
        raise AssertionError(f"OAEP exclusions changed: {excluded}")
    if inventory != OAEP_VERDICTS:
        raise AssertionError(f"OAEP verdicts changed: {inventory}")
    return expected


def partition(document, shard):
    """Interleave cases before expensive oracle and reader operations."""
    if shard is None:
        return document
    index, count = shard
    if not 0 <= index < count:
        raise ValueError("Invalid vector partition")
    groups = []
    total = selected = 0
    for group in document["testGroups"]:
        cases = group["tests"]
        part = cases[(index - total) % count::count]
        total += len(cases)
        selected += len(part)
        groups.append({**group, "tests": part})
    if total != document["numberOfTests"]:
        raise AssertionError("Incomplete vector document")
    return {**document, "testGroups": groups, "numberOfTests": selected}


def oaep_records(document, exclusions=None, key_sizes=None):
    """Return reader records for supported OAEP groups.

    key_sizes selects one CTest shard. Supported groups of other sizes count
    toward document coverage and are left to their own shard.
    """
    if key_sizes is None:
        key_sizes = set(OAEP_KEY_SIZES)
    if not key_sizes or not set(key_sizes) <= set(OAEP_KEY_SIZES):
        raise ValueError("Unsupported OAEP shard key size")
    if document["algorithm"] != "RSAES-OAEP":
        raise AssertionError("Unexpected OAEP algorithm")
    counts, records = Counter(), []
    excluded = 0
    for group in document["testGroups"]:
        bits = group["keySize"]
        if group["type"] != "RsaesOaepDecrypt" or group["mgf"] != "MGF1":
            raise AssertionError("Unsupported OAEP group")
        if not oaep_supported(group):
            if exclusions is None:
                raise AssertionError("Unsupported OAEP group")
            for case in group["tests"]:
                if case["result"] not in ("valid", "invalid", "acceptable"):
                    raise AssertionError("Unexpected OAEP verdict")
            amount = len(group["tests"])
            exclusions[(bits, group["sha"], group["mgfSha"])] += amount
            excluded += amount
            continue
        if bits not in key_sizes:
            excluded += len(group["tests"])
            continue
        key = group["privateKey"]
        components = []
        for field in ("modulus", "publicExponent", "privateExponent", "prime1", "prime2"):
            value = int(key[field], 16)
            width = max(1, (value.bit_length() + 7) // 8) if field == "publicExponent" else bits // 8
            if value <= 0 or value.bit_length() > bits:
                raise AssertionError("Invalid OAEP key component")
            components.append(value.to_bytes(width, "big").hex())
        for case in group["tests"]:
            verdict = case["result"]
            if verdict not in ("valid", "invalid"):
                raise AssertionError("Unexpected OAEP verdict")
            # Preserve ciphertext length, including leading zero bytes.
            payload = [bytes.fromhex(case[field]).hex() or "-" for field in ("label", "ct", "msg")]
            records.append(" ".join(components + [group["sha"], group["mgfSha"]]
                                    + payload + [verdict, str(case["tcId"])]))
            counts[verdict] += 1
    if (sum(counts.values()) + excluded != document["numberOfTests"]
            or (exclusions is None and set(counts) != {"valid", "invalid"})):
        raise AssertionError("Incomplete OAEP coverage")
    return "\n".join(records) + ("\n" if records else ""), counts


# Both native and installed ABI readers must account for these groups.
RSA_SIGNATURE_EXCLUSIONS = {
    (2048, "SHA-512/224", "MGF1", "SHA-512/224"): 358,
    (2048, "SHA-512/256", "MGF1", "SHA-512/256"): 372,
    (2048, "SHA3-224", "MGF1", "SHA3-224"): 258,
    (2048, "SHA3-256", "MGF1", "SHA3-256"): 257,
    (2048, "SHA3-384", "MGF1", "SHA3-384"): 258,
    (2048, "SHA3-512", "MGF1", "SHA3-512"): 258,
    (2048, "SHAKE128", "SHAKE128", ""): 114,
    (2048, "SHAKE256", "SHAKE256", ""): 184,
    (3072, "SHA-512/256", "MGF1", "SHA-512/256"): 258,
    (3072, "SHA3-256", "MGF1", "SHA3-256"): 258,
    (3072, "SHA3-384", "MGF1", "SHA3-384"): 259,
    (3072, "SHA3-512", "MGF1", "SHA3-512"): 259,
    (3072, "SHAKE128", "SHAKE128", ""): 114,
    (3072, "SHAKE256", "SHAKE256", ""): 184,
    (4096, "SHA-512/256", "MGF1", "SHA-512/256"): 258,
    (4096, "SHAKE256", "SHAKE256", ""): 184,
    (8192, "SHA-256", "MGF1", "SHA-256"): 258,
    (8192, "SHA-384", "MGF1", "SHA-384"): 259,
    (8192, "SHA-512", "MGF1", "SHA-512"): 259,
}

ECDSA_STANDARD = {"secp192r1": 684, "secp256r1": 3400, "secp384r1": 4008}
ECDSA_EXTENDED = {"secp521r1": 2244, "brainpoolP256r1": 1229,
                  "brainpoolP384r1": 1324, "brainpoolP512r1": 1449}
ECDSA_EXCLUSIONS = {
    "brainpoolP224r1": 1153, "brainpoolP320r1": 1243,
    "secp160k1": 671, "secp160r1": 678, "secp160r2": 677,
    "secp192k1": 680, "secp224k1": 1289, "secp224r1": 4521, "secp256k1": 4653,
}


def rsa_signature_records(document, exclusions=None):
    schemes = {"RSASSA-PSS": ("pss", "RsassaPssVerify"),
               "RSASSA-PKCS1-v1_5": ("v15", "RsassaPkcs1Verify")}
    if document["algorithm"] not in schemes:
        raise AssertionError("Unexpected RSA signature algorithm")
    scheme, group_type = schemes[document["algorithm"]]
    hashes = {"SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"}
    counts, records, excluded = Counter(), [], 0
    for group in document["testGroups"]:
        if group["type"] != group_type and not (scheme == "pss" and group["type"] == "RsassaPssWithParametersVerify"):
            raise AssertionError("Unexpected RSA signature group")
        bits, sha = group["keySize"], group["sha"]
        mgf, mgf_sha, salt = (group["mgf"], group["mgfSha"], group["sLen"]) if scheme == "pss" else ("MGF1", sha, 0)
        for case in group["tests"]:
            if case["result"] not in ("valid", "invalid", "acceptable"):
                raise AssertionError("Unexpected RSA signature verdict")
        if bits not in (1024, 2048, 3072, 4096) or sha not in hashes or mgf != "MGF1" or mgf_sha not in hashes:
            if exclusions is None:
                raise AssertionError("Unsupported RSA signature parameters")
            amount = len(group["tests"])
            exclusions[(bits, sha, mgf, mgf_sha)] += amount
            excluded += amount
            continue
        if not isinstance(salt, int) or salt < 0:
            raise AssertionError("Invalid PSS salt length")
        key = group["publicKey"]
        components = []
        for field in ("modulus", "publicExponent"):
            value = int(key[field], 16)
            if value <= 0 or value.bit_length() > bits:
                raise AssertionError("Invalid RSA public component")
            width = bits // 8 if field == "modulus" else max(1, (value.bit_length() + 7) // 8)
            components.append(value.to_bytes(width, "big").hex())
        for case in group["tests"]:
            verdict = case["result"]
            expected = verdict
            if verdict == "acceptable":
                # The strict DigestInfo verifier requires the NULL parameter.
                if scheme != "v15" or set(case["flags"]) != {"MissingNull"}:
                    raise AssertionError("Unreviewed acceptable RSA signature")
                expected = "invalid"
            digest = hashlib.new(sha.lower().replace("-", ""), bytes.fromhex(case["msg"])).hexdigest()
            signature = bytes.fromhex(case["sig"]).hex() or "-"
            records.append(" ".join([scheme] + components + [sha, mgf_sha, str(salt),
                digest, signature, expected, str(case["tcId"])]))
            counts[verdict] += 1
    if sum(counts.values()) + excluded != document["numberOfTests"]:
        raise AssertionError("Incomplete RSA signature coverage")
    return "\n".join(records) + ("\n" if records else ""), counts


def rsa_generation_records(document, exclusions=None):
    """PKCS#1 v1.5 signatures have a fixed encoded message and signature."""
    if document["algorithm"] != "RSASSA-PKCS1-v1_5" or document["schema"] != "rsassa_pkcs1_generate_schema_v1.json":
        raise AssertionError("Unexpected RSA generation document")
    hashes = {"SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"}
    counts, records, excluded = Counter(), [], Counter()
    for group in document["testGroups"]:
        if group["type"] != "RsassaPkcs1Generate":
            raise AssertionError("Unexpected RSA generation group")
        bits, sha = group["keySize"], group["sha"]
        for case in group["tests"]:
            if case["result"] not in ("valid", "acceptable"):
                raise AssertionError("Unexpected RSA generation verdict")
        if bits not in (1024, 2048, 3072, 4096) or sha not in hashes:
            if exclusions is None:
                raise AssertionError("Unsupported RSA generation parameters")
            excluded[(bits,sha)] += len(group["tests"])
            continue
        key = group["privateKey"]
        values = [int(key[field],16) for field in ("modulus","publicExponent","privateExponent")]
        if any(value <= 0 or value.bit_length() > bits for value in values) or values[0].bit_length() != bits:
            raise AssertionError("Invalid RSA generation key")
        width = bits // 8
        components = [values[0].to_bytes(width,"big").hex()]
        components += [value.to_bytes((value.bit_length() + 7) // 8,"big").hex() for value in values[1:]]
        for case in group["tests"]:
            signature = bytes.fromhex(case["sig"])
            if len(signature) != width:
                raise AssertionError("Invalid RSA generation signature length")
            digest = hashlib.new(sha.lower().replace("-",""),bytes.fromhex(case["msg"])).hexdigest()
            records.append(" ".join(components + [sha,digest,signature.hex(),"match",str(case["tcId"])]))
            counts[case["result"]] += 1
    if sum(counts.values()) + sum(excluded.values()) != document["numberOfTests"]:
        raise AssertionError("Incomplete RSA generation coverage")
    if exclusions is not None:
        exclusions.update(excluded)
    return "\n".join(records) + ("\n" if records else ""), counts


def probable_prime_magnitude(value):
    """Independent deterministic test oracle for signed vector byte magnitudes."""
    n = int.from_bytes(value,"big")
    if n < 2:
        return False
    if n in (2,3):
        return True
    if n % 2 == 0:
        return False
    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1
    for round_number in range(65):
        seed = hashlib.sha256(value + round_number.to_bytes(2,"big")).digest()
        base = 2 + int.from_bytes(seed,"big") % (n - 3)
        x = pow(base,odd,n)
        if x in (1,n - 1):
            continue
        for _ in range(twos - 1):
            x = pow(x,2,n)
            if x == n - 1:
                break
        else:
            return False
    return True


def primality_records(document):
    """Exercise odd RSA candidates and separately classify signed byte magnitudes."""
    if document["algorithm"] != "PrimalityTest" or document["schema"] != "primality_test_schema_v1.json":
        raise AssertionError("Unexpected primality document")
    counts, exclusions, derived, records = Counter(), Counter(), Counter(), []
    for group in document["testGroups"]:
        if group["type"] != "PrimalityTest":
            raise AssertionError("Unexpected primality group")
        for case in group["tests"]:
            verdict = case["result"]
            if verdict not in ("valid", "invalid", "acceptable"):
                raise AssertionError("Unexpected primality verdict")
            value = bytes.fromhex(case["value"])
            if not value or len(value) > 384:
                exclusions["candidate-length"] += 1
            elif value == b"\x02" and verdict == "valid":
                # RSA key generation tests odd candidate factors only.
                exclusions["even-prime"] += 1
            elif value[0] & 0x80:
                # Wycheproof interprets these as signed negatives. The RSA
                # candidate API sees their positive magnitude instead.
                result = "valid" if probable_prime_magnitude(value) else "invalid"
                records.append(f"{value.hex()} {result} {case['tcId']}")
                derived[result] += 1
            else:
                records.append(f"{value.hex()} {verdict} {case['tcId']}")
                counts[verdict] += 1
    if sum(counts.values()) + sum(derived.values()) + sum(exclusions.values()) != document["numberOfTests"]:
        raise AssertionError("Incomplete primality coverage")
    if not counts["valid"] or not counts["invalid"]:
        raise AssertionError("Missing primality positive or negative vectors")
    return "\n".join(records) + "\n", counts, derived, exclusions


KEYWRAP_KEY_SIZES = (128, 192, 256)
KEYWRAP_DOCUMENTS = (("kw", "aes_wrap_test.json"), ("kwp", "aes_kwp_test.json"))


def keywrap_records(document, mode):
    """Split an AES-KW or AES-KWP document into records per KEK size.

    Each record is "mode tcId verdict key msg ct" with "-" for an empty
    field. Wycheproof rates 8-byte KW key data (ShortKey) acceptable. SP
    800-38F section 5.3.1 Table 1 requires at least two semiblocks, so those
    cases run as invalid and are counted as derived verdicts."""
    records = {bits: [] for bits in KEYWRAP_KEY_SIZES}
    counts, derived = Counter(), Counter()
    for group in document["testGroups"]:
        bits = group["keySize"]
        if bits not in records:
            raise AssertionError("Unexpected key wrap KEK size")
        for case in group["tests"]:
            if len(bytes.fromhex(case["key"])) * 8 != bits:
                raise AssertionError("Unexpected key wrap KEK length")
            verdict = case["result"]
            if verdict == "acceptable":
                if mode != "kw" or case["flags"] != ["ShortKey"] or len(case["msg"]) != 16:
                    raise AssertionError("Unexpected acceptable key wrap case")
                verdict = "invalid"
                derived[bits] += 1
            elif verdict not in ("valid", "invalid"):
                raise AssertionError("Unexpected key wrap verdict")
            for field in ("msg", "ct"):
                if len(bytes.fromhex(case[field])) > 1024:
                    raise AssertionError("Key wrap field exceeds reader capacity")
            records[bits].append(f"{mode} {case['tcId']} {verdict} {case['key']} "
                                 f"{case['msg'] or '-'} {case['ct'] or '-'}")
            counts[(bits, verdict)] += 1
    if sum(counts.values()) != document["numberOfTests"]:
        raise AssertionError("Incomplete key wrap coverage")
    for bits in KEYWRAP_KEY_SIZES:
        if not counts[(bits, "valid")] or not counts[(bits, "invalid")]:
            raise AssertionError(f"Key wrap coverage lacks a verdict for {bits}-bit KEKs")
    return records, counts, derived


def vector_names(available):
    manifest = Path(__file__).parent / "vectors" / "wycheproof" / "SHA256SUMS"
    pinned = {line.split("/")[-1] for line in manifest.read_text().splitlines()
              if "  testvectors_v1/" in line}
    required = supported_vector_names(pinned)
    missing = required - available
    if missing:
        raise AssertionError(f"Missing Wycheproof documents: {sorted(missing)}")
    return sorted(supported_vector_names(available))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectors", type=Path, required=True,
                        help="Wycheproof directory containing testvectors_v1")
    parser.add_argument("--ec-reader", type=Path, action="append", default=[])
    parser.add_argument("--ec-extended-reader", type=Path)
    parser.add_argument("--ecdsa-reader", type=Path, action="append", default=[])
    parser.add_argument("--ecdsa-extended-reader", type=Path)
    parser.add_argument("--rsa-signature-reader", type=Path, action="append", default=[])
    parser.add_argument("--rsa-pss-spki-reader", type=Path, action="append", default=[])
    parser.add_argument("--rsa-generation-reader", type=Path, action="append", default=[])
    parser.add_argument("--shard", type=int, nargs=2, metavar=("INDEX", "COUNT"),
                        help="Interleave OAEP or primality cases across COUNT workers")
    parser.add_argument("--primality-reader", type=Path, action="append", default=[])
    parser.add_argument("--rsa-oaep-reader", type=Path, action="append", default=[])
    parser.add_argument("--rsa-oaep-key-size", type=int, action="append", default=[],
                        choices=OAEP_KEY_SIZES,
                        help="Run only OAEP groups of this modulus size (repeatable)")
    parser.add_argument("--kmac-reader", type=Path, action="append", default=[])
    parser.add_argument("--cmac-reader", type=Path, action="append", default=[])
    parser.add_argument("--hmac-reader", type=Path, action="append", default=[])
    parser.add_argument("--aead-reader", action="append", default=[], metavar="BITS:PATH")
    parser.add_argument("--keywrap-reader", action="append", default=[], metavar="BITS:PATH",
                        help="AES-KW/KWP reader for one KEK size (one each for 128, 192, 256)")
    parser.add_argument("--keywrap-dynamic-reader", type=Path, action="append", default=[],
                        help="AES-KW/KWP reader that receives every KEK size")
    args = parser.parse_args()
    if args.shard and not (args.rsa_oaep_reader or args.primality_reader):
        parser.error("--shard requires an OAEP or primality reader")
    if not any((args.ec_reader, args.ec_extended_reader, args.ecdsa_reader, args.ecdsa_extended_reader,
                args.rsa_signature_reader,
                args.rsa_pss_spki_reader, args.rsa_generation_reader, args.primality_reader,
                args.rsa_oaep_reader, args.kmac_reader, args.cmac_reader, args.hmac_reader,
                args.aead_reader, args.keywrap_reader, args.keywrap_dynamic_reader)):
        parser.error("At least one reader is required")
    vectors = args.vectors / "testvectors_v1"
    available_names = {path.name for path in vectors.glob("*.json")}
    names_all = vector_names(available_names)

    def read(name):
        return (vectors / name).read_bytes()

    with tempfile.TemporaryDirectory(prefix="tiny-crypto-wycheproof-") as temporary:
        if args.rsa_pss_spki_reader:
            import subprocess
            spki_count = 0
            for name in names_all:
                if not (name.startswith("rsa_pss_") and name.endswith("_params_test.json")):
                    continue
                document = json.loads(read(name))
                for index, group in enumerate(document["testGroups"]):
                    der = bytes.fromhex(group["publicKeyDer"])
                    spki_file = Path(temporary) / f"spki_{index}.der"
                    spki_file.write_bytes(der)
                    expected_n = bytes.fromhex(group["publicKey"]["modulus"]).lstrip(b"\x00").hex()
                    expected_e = bytes.fromhex(group["publicKey"]["publicExponent"]).lstrip(b"\x00").hex()
                    for reader in args.rsa_pss_spki_reader:
                        out = subprocess.check_output([str(reader), "spki", str(spki_file)], text=True)
                        parsed = dict(line.split("=", 1) for line in out.splitlines())
                        if parsed["modulus"].lstrip("0") != expected_n.lstrip("0"):
                            raise AssertionError(f"{name}[{index}]: SPKI modulus mismatch")
                        if parsed["exponent"].lstrip("0") != expected_e.lstrip("0"):
                            raise AssertionError(f"{name}[{index}]: SPKI exponent mismatch")
                    spki_count += 1
            if spki_count != 157:
                raise AssertionError(f"RSA-PSS SPKI vector count changed: {spki_count} != 157")
            print(f"RSA-PSS SPKI tested: {spki_count} DER SubjectPublicKeyInfo structures", flush=True)
        if args.primality_reader:
            name = "primality_test.json"
            records, counts, derived, exclusions = primality_records(partition(json.loads(read(name)), args.shard))
            fixture = Path(temporary) / "primality.txt"
            fixture.write_text(records)
            for reader in args.primality_reader:
                run_reader([reader, "--primality-vectors", fixture],
                           expected_records=sum(counts.values()) + sum(derived.values()))
            print(f"Primality tested: {dict(counts)}; signed-byte magnitudes with derived oracle: "
                  f"{dict(derived)}; out-of-scope: {dict(exclusions)}",flush=True)
        if args.rsa_generation_reader:
            totals, exclusions = Counter(), Counter()
            prefix = "rsa_pkcs1_"
            names = [name for name in names_all
                     if name.startswith(prefix) and name.endswith("_sig_gen_test.json")]
            if not names:
                raise AssertionError("Missing RSA generation corpus")
            for name in names:
                records, counts = rsa_generation_records(json.loads(read(name)),exclusions)
                if records:
                    fixture = Path(temporary) / "rsa-generation.txt"
                    fixture.write_text(records)
                    for reader in args.rsa_generation_reader:
                        run_reader([reader, "--generation-vectors", fixture],
                                   expected_records=sum(counts.values()))
                totals.update(counts)
                print(f"{name}: {dict(counts)}",flush=True)
            if exclusions != {(1536, f"SHA-{n}"): 8 for n in (224, 256, 384, 512)}:
                raise AssertionError(f"RSA generation exclusions changed: {exclusions}")
            if totals != {"valid": 80, "acceptable": 46}:
                raise AssertionError(f"RSA generation verdicts changed: {totals}")
            print(f"RSA generation tested: {dict(totals)}; out-of-scope parameters: {dict(exclusions)}",flush=True)
        if args.rsa_signature_reader:
            totals, exclusions = Counter(), Counter()
            prefixes = ("rsa_pss_", "rsa_signature_")
            for name in names_all:
                if not name.startswith(prefixes) or not name.endswith("_test.json"):
                    continue
                records, counts = rsa_signature_records(json.loads(read(name)), exclusions)
                if records:
                    fixture = Path(temporary) / "rsa-signatures.txt"
                    fixture.write_text(records)
                    for reader in args.rsa_signature_reader:
                        run_reader([reader, "--signature-vectors", fixture],
                                   expected_records=sum(counts.values()))
                totals.update(counts)
                print(f"{name}: {dict(counts)}", flush=True)
            if exclusions != RSA_SIGNATURE_EXCLUSIONS:
                raise AssertionError(f"RSA signature exclusions changed: {exclusions}")
            if totals != {"valid": 1809, "invalid": 3271, "acceptable": 10}:
                raise AssertionError(f"RSA signature verdicts changed: {totals}")
            print(f"RSA signatures tested: {dict(totals)}; out-of-scope parameters: {dict(exclusions)}", flush=True)
        if args.rsa_oaep_reader:
            totals, exclusions = Counter(), Counter()
            documents = {n: json.loads(read(n)) for n in names_all if n.startswith("rsa_oaep_")}
            sizes = args.rsa_oaep_key_size or OAEP_KEY_SIZES
            expected = oaep_expected_counts(documents.values(), sizes, args.shard)
            for name, document in documents.items():
                records, counts = oaep_records(partition(document, args.shard), exclusions, sizes)
                if records:
                    fixture = Path(temporary) / "rsa-oaep.txt"
                    fixture.write_text(records)
                    for reader in args.rsa_oaep_reader:
                        run_reader([reader, "--vectors", fixture],
                                   expected_records=sum(counts.values()))
                totals.update(counts)
                print(f"{name}: {dict(counts)}", flush=True)
            if not totals or totals != expected:
                raise AssertionError(f"OAEP shard verdicts: {totals}, expected {expected}")
            print(f"OAEP tested: {dict(totals)}; out-of-scope parameters: {dict(exclusions)}", flush=True)
        if args.ecdsa_reader or args.ecdsa_extended_reader:
            expected = ECDSA_STANDARD.copy() if args.ecdsa_reader else {}
            if args.ecdsa_extended_reader:
                expected.update(ECDSA_EXTENDED)
            executed = Counter()
            totals, exclusions = Counter(), Counter()
            prefix = "ecdsa_"
            for name in names_all:
                if not name.startswith(prefix) or not name.endswith("_test.json"):
                    continue
                document = json.loads(read(name))
                groups = document["testGroups"]
                if not groups or sum(len(g["tests"]) for g in groups) != document["numberOfTests"]:
                    raise AssertionError("Incomplete ECDSA document")
                curve, sha, kind = (groups[0]["publicKey"]["curve"], groups[0]["sha"], groups[0]["type"])
                for group in groups:
                    if (group["publicKey"]["curve"], group["sha"], group["type"]) != (curve, sha, kind):
                        raise AssertionError("Mixed ECDSA document parameters")
                    if any(c["result"] not in ("valid", "invalid", "acceptable") for c in group["tests"]):
                        raise AssertionError("Unexpected ECDSA verdict")
                if curve not in expected:
                    if curve not in ECDSA_STANDARD and curve not in ECDSA_EXTENDED:
                        exclusions[curve] += document["numberOfTests"]
                    continue
                encodings = {"EcdsaVerify": "der", "EcdsaP1363Verify": "p1363"}
                if kind not in encodings:
                    raise AssertionError("Unexpected ECDSA group")
                encoding = encodings[kind]
                records, counts = ecdsa_records(document, curve, sha.lower().replace("-", ""), encoding)
                fixture = Path(temporary) / "ecdsa.txt"
                fixture.write_text(records)
                option = "--der-vectors" if encoding == "der" else "--vectors"
                readers = [args.ecdsa_extended_reader] if curve in ECDSA_EXTENDED else args.ecdsa_reader
                for reader in readers:
                    run_reader([reader, option, fixture],
                               expected_records=sum(counts.values()))
                executed[curve] += sum(counts.values())
                totals.update(counts)
                print(f"{name}: {dict(counts)}", flush=True)
            if not totals["valid"] or not totals["invalid"]:
                raise AssertionError("Incomplete ECDSA positive/negative coverage")
            if exclusions != ECDSA_EXCLUSIONS:
                raise AssertionError(f"ECDSA exclusions changed: {exclusions}")
            if executed != expected:
                raise AssertionError(f"ECDSA records per curve: {executed}, expected {expected}")
            print(f"ECDSA tested: {dict(totals)} in {dict(executed)}", flush=True)
            if args.ecdsa_reader:
                print(f"Unsupported curves: {dict(exclusions)}", flush=True)
        if args.aead_reader:
            readers = {int(pair.split(":", 1)[0]): Path(pair.split(":", 1)[1]) for pair in args.aead_reader}
            if set(readers) != {128, 192, 256} or len(args.aead_reader) != 3:
                raise AssertionError("AEAD coverage requires one reader for each AES key size")
            for algorithm in ("gcm", "ccm", "gmac", "eax", "siv", "siv-aead"):
                siv = algorithm in ("siv", "siv-aead")
                name = ("aes_siv_cmac_test.json" if algorithm == "siv" else
                        "aead_aes_siv_cmac_test.json" if algorithm == "siv-aead" else
                        f"aes_{algorithm}_test.json")
                document = json.loads(read(name))
                records = {bits: [] for bits in readers}
                counts = Counter()
                for group in document["testGroups"]:
                    for case in group["tests"]:
                        if case["result"] not in ("valid", "invalid"):
                            raise AssertionError("Unexpected AEAD verdict")
                        if len(bytes.fromhex(case["key"])) * 8 != group["keySize"]:
                            raise AssertionError("Unexpected AEAD key length")
                        fields = [case["key"], case.get("iv", ""), case.get("aad", ""),
                                  case["msg"], case.get("ct", ""), case.get("tag", "")]
                        if algorithm == "siv":
                            if len(fields[4]) < 32:
                                raise AssertionError("SIV ciphertext is missing its synthetic IV")
                            fields[5], fields[4] = fields[4][:32], fields[4][32:]
                        if algorithm == "gmac":
                            fields[2], fields[3] = fields[3], ""
                        for field in fields:
                            if len(bytes.fromhex(field)) > 1024:
                                raise AssertionError("AEAD field exceeds reader capacity")
                        mode = "gcm" if algorithm == "gmac" else algorithm
                        key_bits = group["keySize"] // 2 if siv else group["keySize"]
                        verdict = case["result"]
                        if verdict == "invalid":
                            malformed = AEAD_SIZE_ERRORS.intersection(case.get("flags", ()))
                            verdict = "error" if malformed else "mismatch"
                        records[key_bits].append(
                            f"{mode} {case['tcId']} {verdict} " +
                            " ".join(field or "-" for field in fields))
                        counts[case["result"]] += 1
                if (sum(counts.values()) != document["numberOfTests"]
                        or sum(map(len, records.values())) != document["numberOfTests"]
                        or set(counts) != {"valid", "invalid"}):
                    raise AssertionError("Incomplete AEAD coverage")
                for bits, reader in readers.items():
                    fixture = Path(temporary) / "aead.txt"
                    fixture.write_text("\n".join(records[bits]) + "\n")
                    run_reader([reader, "--vectors", fixture],
                               expected_records=len(records[bits]))
                print(f"{name}: {counts['valid']} valid, {counts['invalid']} invalid", flush=True)
        if args.keywrap_reader or args.keywrap_dynamic_reader:
            readers = {int(pair.split(":", 1)[0]): Path(pair.split(":", 1)[1])
                       for pair in args.keywrap_reader}
            if set(readers) != set(KEYWRAP_KEY_SIZES) or len(args.keywrap_reader) != 3:
                raise AssertionError("Key wrap coverage requires one reader for each AES key size")
            for mode, name in KEYWRAP_DOCUMENTS:
                records, counts, derived = keywrap_records(json.loads(read(name)), mode)
                fixture = Path(temporary) / "keywrap.txt"
                for bits, reader in readers.items():
                    fixture.write_text("\n".join(records[bits]) + "\n")
                    run_reader([reader, "--vectors", fixture],
                               expected_records=counts[bits, "valid"] + counts[bits, "invalid"])
                for reader in args.keywrap_dynamic_reader:
                    fixture.write_text("\n".join(line for bits in KEYWRAP_KEY_SIZES
                                                 for line in records[bits]) + "\n")
                    run_reader([reader, "--vectors", fixture],
                               expected_records=sum(counts.values()))
                summary = ", ".join(f"{bits}: {counts[(bits, 'valid')]} valid, "
                                    f"{counts[(bits, 'invalid')]} invalid"
                                    for bits in KEYWRAP_KEY_SIZES)
                print(f"{name}: {summary}; acceptable ShortKey run as invalid: {dict(derived)}",
                      flush=True)
        if args.hmac_reader:
            hmac_total = 0
            for bits in (1, 224, 256, 384, 512):
                name = f"hmac_sha{bits}_test.json"
                document = json.loads(read(name))
                counts = Counter(case["result"] for group in document["testGroups"] for case in group["tests"])
                if set(counts) != {"valid", "invalid"} or sum(counts.values()) != document["numberOfTests"]:
                    raise AssertionError(f"Incomplete HMAC coverage: {name}")
                hmac_total += document["numberOfTests"]
                print(f"{name}: {counts['valid']} valid, {counts['invalid']} invalid", flush=True)
            environment = dict(os.environ, TC_TEST_HMAC_WYCHEPROOF_DIR=str(vectors))
            for reader in args.hmac_reader:
                run_reader([reader, "/tiny-crypto-c/hmac/wycheproof"], environment,
                           expected_records=hmac_total)
        for curve, size, encoding, expected in ECDH_GROUPS:
            if curve in ("secp256r1", "secp384r1"):
                readers = args.ec_reader
            else:
                readers = [args.ec_extended_reader] if args.ec_extended_reader else []
            if not readers:
                continue
            name = ecdh_name(curve, encoding)
            records, counts = ec_records(json.loads(read(name)), curve, size, encoding, expected)
            fixture = Path(temporary) / "vectors.txt"
            fixture.write_text(records)
            for reader in readers:
                run_reader([reader, "--vectors", fixture],
                           expected_records=sum(counts.values()))
            print(f"{name}: {counts['valid']} valid, {counts['invalid']} invalid, "
                  f"{counts['acceptable']} acceptable rejected by encoding policy", flush=True)
        for name, readers in (("kmac256_no_customization_test.json", args.kmac_reader),
                              ("aes_cmac_test.json", args.cmac_reader)):
            if not readers:
                continue
            document = json.loads(read(name))
            counts = Counter()
            records = []
            for group in document["testGroups"]:
                for case in group["tests"]:
                    if case["result"] not in ("valid", "invalid"):
                        raise AssertionError("Unexpected MAC verdict")
                    for field, bound in (("key", 1024), ("msg", 8192), ("tag", 1024)):
                        value = bytes.fromhex(case[field])
                        if len(value) > bound:
                            raise AssertionError(f"MAC {field} exceeds reader capacity")
                    invalid_key = "InvalidKeySize" in case["flags"]
                    if invalid_key and (name != "aes_cmac_test.json" or case["result"] != "invalid"):
                        raise AssertionError("Unexpected invalid key case")
                    if len(case["key"]) * 4 != group["keySize"] or (not invalid_key and len(case["tag"]) * 4 != group["tagSize"]):
                        raise AssertionError("Unexpected MAC field length")
                    verdict = "invalid-key" if invalid_key else case["result"]
                    records.append(f"{case['tcId']} {case['key'] or '-'} {case['msg'] or '-'} "
                                   f"{case['tag'] or '-'} {verdict}")
                    counts[case["result"]] += 1
            if sum(counts.values()) != document["numberOfTests"] or not counts["valid"] or not counts["invalid"]:
                raise AssertionError("Incomplete MAC coverage")
            fixture = Path(temporary) / "mac.txt"
            fixture.write_text("\n".join(records) + "\n")
            for reader in readers:
                run_reader([reader, "--vectors", fixture],
                           expected_records=sum(counts.values()))
            print(f"{name}: {counts['valid']} valid, {counts['invalid']} invalid keys/tags")


if __name__ == "__main__":
    main()
