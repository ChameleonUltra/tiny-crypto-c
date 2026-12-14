# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the installed ABI through the public Python client."""
from collections import Counter
import json
from pathlib import Path
import sys

from tiny_crypto import Aead, Curve, Digest, KeyWrap

TESTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTS))
import wycheproof  # noqa: E402

VECTORS = TESTS / "vectors/wycheproof/testvectors_v1"
CURVES = {
    "secp192r1": Curve.P192, "secp256r1": Curve.P256,
    "secp384r1": Curve.P384, "secp521r1": Curve.P521,
    "brainpoolP256r1": Curve.BRAINPOOL_P256, "brainpoolP384r1": Curve.BRAINPOOL_P384,
    "brainpoolP512r1": Curve.BRAINPOOL_P512,
}


P1363_EXCLUSIONS = {
    "brainpoolP224r1": 229, "brainpoolP320r1": 265,
    "secp160k1": 224, "secp160r1": 228, "secp160r2": 227,
    "secp192k1": 228, "secp224k1": 423, "secp224r1": 1068, "secp256k1": 1140,
}


def document(name):
    return json.loads((VECTORS / name).read_bytes())


def binary(field):
    return b"" if field == "-" else bytes.fromhex(field)


def rejected(label, error, operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except error as exc:
        # NotImplementedError also derives from RuntimeError.
        if type(exc) is error:
            return
        raise AssertionError(f"{label}: expected {error.__name__}") from exc
    raise AssertionError(f"{label}: input accepted")


def key_wrap(crypto):
    counts = Counter()
    for mode, name in wycheproof.KEYWRAP_DOCUMENTS:
        records, _, _ = wycheproof.keywrap_records(document(name), mode)
        algorithm = KeyWrap[mode.upper()]
        for rows in records.values():
            for row in rows:
                _, tcid, verdict, *payload = row.split()
                key, message, wrapped = map(binary, payload)
                label = f"{name} case {tcid}"
                if verdict == "valid":
                    if (crypto.unwrap_key(algorithm, key, wrapped) != message
                            or crypto.wrap_key(algorithm, key, message) != wrapped):
                        raise AssertionError(label)
                else:
                    rejected(label, ValueError, crypto.unwrap_key, algorithm, key, wrapped)
                counts[verdict] += 1
    return counts


def packets(crypto):
    counts = Counter()
    for mode in (Aead.GCM, Aead.CCM, Aead.EAX):
        name = f"aes_{mode.name.lower()}_test.json"
        data = document(name)
        for group in data["testGroups"]:
            for case in group["tests"]:
                label = f"{name} case {case['tcId']}"
                key, nonce, aad, text, ciphertext, tag = (
                    bytes.fromhex(case[k]) for k in ("key", "iv", "aad", "msg", "ct", "tag"))
                args = mode, key, nonce, aad
                short = mode == Aead.CCM and len(tag) < 8
                if case["result"] == "valid":
                    sealed = crypto.seal(*args, text, tag_length=len(tag), short_tag=short)
                    if sealed != (ciphertext, tag) or crypto.open(
                            *args, ciphertext, tag, short_tag=short) != text:
                        raise AssertionError(label)
                elif case["result"] == "invalid":
                    malformed = wycheproof.AEAD_SIZE_ERRORS.intersection(case["flags"])
                    rejected(label, RuntimeError if malformed else ValueError, crypto.open,
                             *args, ciphertext, tag, short_tag=short)
                else:
                    raise AssertionError(f"{label}: unexpected verdict")
                counts[case["result"]] += 1
    return counts


def signatures(crypto):
    rsa, ecdsa = Counter(), Counter()
    exclusions, unsupported = Counter(), Counter()
    names = wycheproof.vector_names({p.name for p in VECTORS.glob("*.json")})
    for name in names:
        checked = 0
        if name.startswith(("rsa_signature_", "rsa_pss_")):
            records, counts = wycheproof.rsa_signature_records(document(name), exclusions)
            for line in records.splitlines():
                scheme, n, e, sha, mgf, salt, hashed, signature, verdict, tcid = line.split()
                args = Digest[sha.replace("-", "")], binary(n), binary(e), binary(hashed), binary(signature)
                if scheme == "v15":
                    result = crypto.verify_rsa_v15(*args)
                else:
                    result = crypto.verify_rsa_pss(
                        *args, mgf_hash=Digest[mgf.replace("-", "")], salt_length=int(salt))
                if result is not (verdict == "valid"):
                    raise AssertionError(f"{name} case {tcid}")
                checked += 1
            rsa.update(counts)
        elif name.startswith("ecdsa_") and name.endswith("_p1363_test.json"):
            curve, algorithm = name[len("ecdsa_"):-len("_p1363_test.json")].split("_", 1)
            data = document(name)
            if curve not in CURVES:
                if sum(len(g["tests"]) for g in data["testGroups"]) != data["numberOfTests"]:
                    raise AssertionError(f"{name}: incomplete ECDSA document")
                unsupported[curve] += data["numberOfTests"]
                continue
            records, counts = wycheproof.ecdsa_records(data, curve, algorithm)
            for line in records.splitlines():
                _, point, hashed, signature, verdict, tcid = line.split()
                result = crypto.verify_ecdsa(CURVES[curve], binary(point), binary(hashed),
                                             binary(signature))
                if result is not (verdict == "valid"):
                    raise AssertionError(f"{name} case {tcid}")
                checked += 1
            ecdsa.update(counts)
        else:
            continue
        if checked != sum(counts.values()):
            raise AssertionError(f"{name}: checked {checked} records, expected {sum(counts.values())}")
    if exclusions != wycheproof.RSA_SIGNATURE_EXCLUSIONS:
        raise AssertionError(f"ABI RSA signature exclusions changed: {exclusions}")
    if unsupported != P1363_EXCLUSIONS:
        raise AssertionError(f"ABI P1363 exclusions changed: {unsupported}")
    print(f"ABI P1363 curves outside native coverage: {dict(unsupported)}")
    print(f"ABI RSA parameters outside native coverage: {dict(exclusions)}")
    return rsa, ecdsa


def replay(crypto):
    rsa, ecdsa = signatures(crypto)
    for family, actual, expected in (
        ("KW/KWP", key_wrap(crypto), {"valid": 113, "invalid": 306}),
        ("GCM/CCM/EAX", packets(crypto), {"valid": 793, "invalid": 315}),
        ("RSA", rsa, {"valid": 1809, "invalid": 3271, "acceptable": 10}),
        ("ECDSA P1363", ecdsa, {"valid": 2483, "invalid": 1033}),
    ):
        if actual != expected:
            raise AssertionError(f"{family}: {dict(actual)} vs {expected}")
        print(f"Installed ABI {family}: {dict(actual)}")
