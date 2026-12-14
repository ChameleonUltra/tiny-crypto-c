#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run selected NIST DSS CAVP records through the public C test readers."""

import argparse
from collections import Counter
import hashlib
import math
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from tools.cavp_rsp import records
from munit_runner import run_reader as run_munit_reader

CURVES = {"P-192": 192, "P-256": 256, "P-384": 384, "P-521": 521}
HASHES = {"SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
          "SHA384": "SHA-384", "SHA512": "SHA-512"}
EXPECTED = {"ecdsa pkv": 180, "ecdsa keypair": 150,
            "ecdsa siggen": 720, "ecdsa siggen.txt": 720, "ecdsa sigver": 1125,
            "rsa siggen15": 80, "rsa siggenpss": 80,
            "rsa sigver v15": 270, "rsa sigver pss": 270,
            "rsa keygen": 2640, "rsa candidates": 204}


def rsp(directory, name):
    """Yield (section, record) from one response file in a vector directory."""
    return records((directory / name).read_text(encoding="ascii"), carry=("n", "e", "d"),
                   is_header=lambda header: not header.startswith("B."), ignore_preamble=True)


def fixed_hex(value, width, allow_oversize=False):
    if len(value) > 2 * width and not allow_oversize:
        raise ValueError("CAVP coordinate exceeds curve width")
    return value.zfill(max(2 * width, len(value) + len(value) % 2)).lower()


def ec_vectors(directory, kind):
    member = f"{'PKV' if kind == 'pkv' else 'KeyPair'}.rsp"
    selected = []
    skipped = {}
    for section, item in rsp(directory, member):
        curve = section.split(",", 1)[0]
        if not {"Qx", "Qy"} <= item.keys():
            continue
        if curve not in CURVES:
            skipped[curve] = skipped.get(curve, 0) + 1
            continue
        bits = CURVES[curve]
        width = (bits + 7) // 8
        point = "04" + fixed_hex(item["Qx"], width, kind == "pkv") + fixed_hex(item["Qy"], width, kind == "pkv")
        if kind == "pkv":
            verdict = "valid" if item["Result"].startswith("P") else "invalid"
            selected.append(f"pkv secp{bits}r1 {point} {verdict}")
        else:
            selected.append(f"keypair secp{bits}r1 {point} {fixed_hex(item['d'], width)}")
    return selected, skipped


def ec_siggen_txt_vectors(directory):
    """Parse 186-4ecdsa/SigGen.txt (explicit d and k) for ECDSA signing KATs."""
    selected, skipped = [], {}
    for section, item in rsp(directory, "SigGen.txt"):
        if not {"Msg", "d", "k", "R", "S"} <= item.keys():
            continue
        curve, _, sha = section.partition(",")
        sha = sha.replace("-", "")
        if curve not in CURVES or sha not in HASHES:
            label = curve if curve not in CURVES else sha
            skipped[label] = skipped.get(label, 0) + 1
            continue
        bits = CURVES[curve]
        width = (bits + 7) // 8
        digest = hashlib.new(HASHES[sha].replace("-", "").lower(),
                             bytes.fromhex(item["Msg"])).hexdigest()
        sig = fixed_hex(item["R"], width) + fixed_hex(item["S"], width)
        selected.append(f"siggen secp{bits}r1 {fixed_hex(item['d'], width)} "
                        f"{fixed_hex(item['k'], width)} {digest} {sig}")
    return selected, skipped


def rsa_siggen15_vectors(directory):
    """The .txt prompt has private d; the .rsp has matching public answers."""
    prompt = list(rsp(directory, "SigGen15_186-3.txt"))
    answer = list(rsp(directory, "SigGen15_186-3.rsp"))
    if len(prompt) != len(answer):
        raise ValueError("RSA prompt and answer record counts differ")
    selected = []
    skipped = {}
    for index, ((section, request), (other_section, response)) in enumerate(zip(prompt, answer)):
        if section != other_section:
            raise ValueError(f"RSA record {index}: section mismatch")
        for key in ("n", "e", "SHAAlg", "Msg"):
            if request.get(key) != response.get(key):
                raise ValueError(f"RSA record {index}: {key} mismatch")
        if "S" not in response:
            continue
        bits = int(section.removeprefix("mod = "))
        if bits not in (1024, 2048, 3072, 4096):
            skipped[str(bits)] = skipped.get(str(bits), 0) + 1
            continue
        algorithm = HASHES.get(request["SHAAlg"])
        if not algorithm:
            skipped[request["SHAAlg"]] = skipped.get(request["SHAAlg"], 0) + 1
            continue
        digest = hashlib.new(algorithm.replace("-", "").lower(),
                             bytes.fromhex(request["Msg"])).hexdigest()
        selected.append(" ".join((request["n"], request["e"], request["d"],
                                  algorithm, digest, response["S"], "match", str(index))))
    return selected, skipped


def rsa_siggenpss_vectors(directory):
    prompt = list(rsp(directory, "SigGenPSS_186-3.txt"))
    answer = list(rsp(directory, "SigGenPSS_186-3.rsp"))
    if len(prompt) != len(answer):
        raise ValueError("RSA PSS prompt and answer record counts differ")
    selected, skipped = [], {}
    for index, ((section, request), (other_section, response)) in enumerate(zip(prompt, answer)):
        if section != other_section:
            raise ValueError(f"RSA PSS record {index}: section mismatch")
        for key in ("n", "e", "SHAAlg", "Msg"):
            if request.get(key) != response.get(key):
                raise ValueError(f"RSA PSS record {index}: {key} mismatch")
        if "S" not in response:
            continue
        bits = int(section.removeprefix("mod = "))
        if bits not in (1024, 2048, 3072, 4096) or request["SHAAlg"] not in HASHES:
            label = str(bits) if bits not in (1024, 2048, 3072, 4096) else request["SHAAlg"]
            skipped[label] = skipped.get(label, 0) + 1
            continue
        algorithm = HASHES[request["SHAAlg"]]
        digest = hashlib.new(algorithm.replace("-", "").lower(),
                             bytes.fromhex(request["Msg"])).hexdigest()
        selected.append(" ".join((request["n"], request["e"], request["d"],
                                  algorithm, digest, response["S"], "match", str(index),
                                  request["SaltVal"])))
    return selected, skipped


def check_candidate_trials(directory, answers):
    """Check the archived candidate classifications and link successes to key records."""
    path = directory / "KeyGen_186-3_RandomProbablyPrime3_3_KAT.txt"
    # The CAVS text export ends with one literal FF after its final CRLF.
    text = path.read_bytes().removesuffix(b"\xff").decode("ascii")
    candidates = []
    successes = set()
    counts = Counter()
    for index, (section, item) in enumerate(records(text, ignore_preamble=True)):
        p, q, e = (int(item[key], 16) for key in ("prandom", "qrandom", "e"))
        bits = 4 * len(item["prandom"])
        if (bits not in (1024, 1536) or len(item["qrandom"]) * 4 != bits or
                section not in ("Table for M-R Test = C.2", "Table for M-R Test = C.3")):
            raise ValueError("Unexpected CAVS probable-prime trial group")
        # Steps 4.4 and 5.5 check the lower bound printed in the KAT.
        minimum = math.isqrt(1 << (2 * bits - 1))
        if not q:
            step = "4.4" if p < minimum else "4.7"
        elif p < minimum:
            raise ValueError("CAVS reached q with p below its lower bound")
        elif q < minimum:
            step = "5.5"
        elif item["Result"].startswith("P "):
            step = "5.6.2"
            successes.add((section, p, q, e))
        else:
            step = "5.8"
        verdict = "P" if step == "5.6.2" else "F"
        if not item["Result"].startswith(f"{verdict} (Step {step} "):
            raise ValueError(f"Unexpected CAVS trial result for step {step}")
        counts[step] += 1
        # Only candidates reaching the primality test have a primality verdict.
        # qrandom can be even. The test uses its odd candidate.
        if step != "4.4":
            candidates.append(f"{p:x} {'invalid' if step == '4.7' else 'valid'} {index}")
        if step in ("5.8", "5.6.2"):
            candidates.append(f"{q | 1:x} {'invalid' if step == '5.8' else 'valid'} {index}")
    if counts != {"4.4": 44, "4.7": 40, "5.5": 40, "5.8": 29, "5.6.2": 33}:
        raise ValueError(f"CAVS probable-prime trial counts changed: {counts}")
    # The two files are different CAVS runs. The answer keys are a subset.
    for section, item in answers:
        if (section, *(int(item[k], 16) for k in ("p", "q", "e"))) not in successes:
            raise ValueError("CAVS key has no successful candidate trial")
    return candidates, {}


def supplemental_keys(directory):
    """Use completed keys independently of the method used to generate their primes."""
    random = list(rsp(directory, "KeyGen_RandomProbablyPrime3_3.rsp"))
    check_candidate_trials(directory, random)
    tables = ("Table for M-R Test = C.2", "Table for M-R Test = C.3")
    truncated = ("hash = SHA512224", "hash = SHA512256", *tables)
    for rows, methods, count in (
            (rsp(directory, "KeyGen_186-3_TruncatedSHAs.rsp"), truncated, 50),
            (random, tables, 10)):
        groups = Counter()
        for section, item in rows:
            n, e, d, p, q = (int(item[k], 16) for k in ("n", "e", "d", "p", "q"))
            if n != p * q or e * d % math.lcm(p - 1, q - 1) != 1:
                raise ValueError(f"Inconsistent CAVS private key in {section}")
            groups[n.bit_length(), section] += 1
            yield item
        expected = {(bits, method): count for bits in (2048, 3072) for method in methods}
        if groups != expected:
            raise ValueError(f"Unexpected supplemental KeyGen groups: {groups}")


def rsa_keygen_vectors(directory, exhaustive=False, shard=None):
    """Validate fixed and varying exponents in each group, or every key."""
    groups = {}
    skipped = {}
    for index, (section, item) in enumerate(rsp(directory, "KeyGen_186-3.rsp")):
        if not {"e", "p", "q", "n", "d"} <= item.keys():
            raise ValueError(f"RSA KeyGen record {index}: missing key material")
        bits = len(item["n"]) * 4
        if bits not in (2048, 3072, 4096):
            skipped[str(bits)] = skipped.get(str(bits), 0) + 1
            continue
        if section not in {"hash = SHA1", "hash = SHA224", "hash = SHA256",
                           "hash = SHA384", "hash = SHA512",
                           "Table for M-R Test = C.2", "Table for M-R Test = C.3"}:
            raise ValueError(f"RSA KeyGen record {index}: unknown method {section}")
        groups.setdefault((bits, section), []).append((index, item))
    if len(groups) != 14:
        raise ValueError(f"RSA KeyGen: expected 14 supported groups, found {len(groups)}")
    selected = []
    total_supported = sum(map(len, groups.values()))
    for (bits, section), entries in groups.items():
        expected_group_size = 300 if section.startswith("Table for M-R Test") else 100
        if len(entries) != expected_group_size:
            raise ValueError(f"RSA KeyGen: {bits}, {section} has {len(entries)} records")
        if exhaustive or shard is not None:
            positions = range(len(entries))
        else:
            # CAVP interleaves fixed- and varying-exponent blocks.
            fixed_exponent = entries[0][1]["e"]
            if int(fixed_exponent, 16) != 0x100000001:
                raise ValueError(f"RSA KeyGen: unexpected fixed exponent in {bits}, {section}")
            varying = next((position for position, (_, item) in enumerate(entries)
                            if item["e"] != fixed_exponent), None)
            if varying is None:
                raise ValueError(f"RSA KeyGen: no varying exponent in {bits}, {section}")
            positions = (0, varying)
        for position in positions:
            index, item = entries[position]
            # The archived zero-based record 462 has a composite q. Require
            # rejection only for this exact modulus and independently check q.
            verdict = "valid"
            if index == 462:
                digest = hashlib.sha256(bytes.fromhex(item["n"])).hexdigest()
                if (digest != "5459e5dab6d6c2ab894ff11c4a09fd84d0810160cf212350113e19512e72dd45"
                        or int(item["q"], 16) % 3):
                    raise ValueError("RSA KeyGen record 462 changed, review the expected verdict")
                verdict = "invalid"
            selected.append(" ".join((item["n"], item["e"], item["d"],
                                      item["p"], item["q"], str(index), verdict)))
    for item in supplemental_keys(directory):
        if exhaustive or shard is not None:
            selected.append(" ".join((item["n"], item["e"], item["d"], item["p"], item["q"],
                                      str(total_supported), "valid")))
        total_supported += 1
    if len(selected) != total_supported:
        skipped["supported records sampled out"] = total_supported - len(selected)
    check_count("rsa keygen", selected, skipped)
    if (exhaustive or shard is not None) and skipped:
        raise ValueError(f"RSA KeyGen: expected all records, omitted {skipped}")
    if shard is not None:
        index, count = shard
        if not 0 <= index < count <= total_supported:
            raise ValueError(f"RSA KeyGen: invalid shard {index} of {count}")
        # Interleave sizes and methods to balance validation time.
        selected = selected[index::count]
    return selected, skipped


def ecdsa_signature_vectors(directory, kind):
    member = f"{'SigGen' if kind == 'siggen' else 'SigVer'}.rsp"
    selected, skipped = [], {}
    for index, (section, item) in enumerate(rsp(directory, member)):
        if not {"Msg", "Qx", "Qy", "R", "S"} <= item.keys():
            continue
        curve, hash_name = section.split(",", 1)
        hash_name = hash_name.replace("-", "")
        if curve not in CURVES or hash_name not in HASHES:
            label = section if curve in CURVES else curve
            skipped[label] = skipped.get(label, 0) + 1
            continue
        bits = CURVES[curve]
        width = (bits + 7) // 8
        key = "04" + fixed_hex(item["Qx"], width, True) + fixed_hex(item["Qy"], width, True)
        digest = hashlib.new(hash_name.replace("-", "").lower(),
                             bytes.fromhex(item["Msg"])).hexdigest()
        signature = fixed_hex(item["R"], width, True) + fixed_hex(item["S"], width, True)
        verdict = "valid" if kind == "siggen" or item["Result"].startswith("P") else "invalid"
        selected.append(f"secp{bits}r1 {key} {digest} {signature} {verdict} nist-{kind}-{index}")
    return selected, skipped


def rsa_signature_vectors(directory, kind):
    member = "SigVer15_186-3.rsp" if kind == "v15" else "SigVerPSS_186-3.rsp"
    selected, skipped = [], {}
    for index, (section, item) in enumerate(rsp(directory, member)):
        if not {"n", "e", "SHAAlg", "Msg", "S", "Result"} <= item.keys():
            continue
        bits = int(section.removeprefix("mod = "))
        if bits not in (1024, 2048, 3072, 4096) or item["SHAAlg"] not in HASHES:
            label = str(bits) if bits not in (1024, 2048, 3072, 4096) else item["SHAAlg"]
            skipped[label] = skipped.get(label, 0) + 1
            continue
        # CAVS 11.0 SigVer15 strips leading zero digits, including whole bytes.
        # Restore widths at the fixture boundary. RFC 8017 §8.2.2 requires k octets.
        message, signature = item["Msg"], item["S"]
        if kind == "v15":
            message = message.zfill(256)
            signature = signature.zfill(bits // 4)
        if len(message) != 256 or len(signature) != bits // 4:
            raise ValueError(f"RSA SigVer {kind} record {index}: wrong field width")
        hash_name = HASHES[item["SHAAlg"]]
        digest = hashlib.new(hash_name.replace("-", "").lower(), bytes.fromhex(message)).hexdigest()
        exponent = item["e"].lstrip("0")
        if len(exponent) % 2:
            exponent = "0" + exponent
        salt_value = item.get("SaltVal", "")
        # CAVP writes 00 for the zero-length salt in the 3072-bit groups.
        salt = (0 if bits == 3072 and salt_value == "00" else len(salt_value) // 2) if kind == "pss" else 0
        verdict = "valid" if item["Result"].startswith("P") else "invalid"
        selected.append(f"{kind} {item['n']} {exponent} {hash_name} {hash_name} {salt} "
                        f"{digest} {signature} {verdict} nist-{kind}-{index}")
    return selected, skipped


def replay(reader, label, vectors, mode="--vectors"):
    lines, skip = vectors
    if label != "rsa keygen":  # KeyGen validates its count before partitioning.
        check_count(label, lines, skip)
    if not reader:
        print(f"{label}: selected {len(lines)}, omitted {sum(skip.values())}")
        return
    if not lines:
        raise ValueError(f"{label}: no supported records")
    with tempfile.TemporaryDirectory(prefix="tiny-crypto-nist-dss-") as directory:
        path = pathlib.Path(directory) / "vectors.txt"
        path.write_text("\n".join(lines) + "\n", encoding="ascii")
        run_munit_reader([reader, mode, path], expected_records=len(lines))
    skipped_label = "sampled out" if label == "rsa keygen" else "unsupported"
    print(f"{label}: executed {len(lines)}, {skipped_label} {sum(skip.values())}")
    if skip:
        print("  omitted:", ", ".join(f"{key}={value}" for key, value in sorted(skip.items())))


def check_count(label, lines, skip):
    ec_counts = {"ecdsa pkv": 48, "ecdsa keypair": 40, "ecdsa siggen.txt": 180,
                 "ecdsa siggen": 180, "ecdsa sigver": 300}
    if label.startswith("rsa sig") and skip:
        raise ValueError(f"{label}: expected all records, omitted {skip}")
    if label in ec_counts and len(lines) != ec_counts[label]:
        raise ValueError(f"{label}: selected {len(lines)}, expected {ec_counts[label]}")
    actual = len(lines) + sum(skip.values())
    if actual != EXPECTED[label]:
        raise ValueError(f"{label}: parsed {actual}, expected {EXPECTED[label]}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ecdsa-dir", type=pathlib.Path)
    parser.add_argument("--rsa-dir", type=pathlib.Path)
    parser.add_argument("--ecdsa-reader")
    parser.add_argument("--ecdsa-signature-reader")
    parser.add_argument("--rsa-generation-reader")
    parser.add_argument("--rsa-signature-reader")
    parser.add_argument("--rsa-keygen-reader")
    parser.add_argument("--rsa-candidate-reader")
    keygen = parser.add_mutually_exclusive_group()
    keygen.add_argument("--rsa-keygen-all", action="store_true",
                        help="validate all 2,640 CAVP KeyGen records (takes hours)")
    keygen.add_argument("--rsa-keygen-shard", type=int, nargs=2, metavar=("INDEX", "COUNT"),
                        help="validate one disjoint part of the full RSA KeyGen corpus")
    args = parser.parse_args()
    ec = args.ecdsa_dir
    rsa = args.rsa_dir
    ec_inspect = not (args.ecdsa_reader or args.ecdsa_signature_reader)
    rsa_inspect = not (args.rsa_generation_reader or args.rsa_signature_reader or
                       args.rsa_keygen_reader or args.rsa_candidate_reader)
    if not ec and not rsa:
        parser.error("provide --ecdsa-dir or --rsa-dir")
    if not ec and not ec_inspect:
        parser.error("ECDSA readers require --ecdsa-dir")
    if not rsa and (not rsa_inspect or args.rsa_keygen_all or args.rsa_keygen_shard):
        parser.error("RSA readers and key selection require --rsa-dir")
    if ec and (args.ecdsa_reader or ec_inspect):
        for kind in ("pkv", "keypair"):
            replay(args.ecdsa_reader, f"ecdsa {kind}", ec_vectors(ec, kind))
        replay(args.ecdsa_reader, "ecdsa siggen.txt", ec_siggen_txt_vectors(ec))
    if ec and (args.ecdsa_signature_reader or ec_inspect):
        for kind in ("siggen", "sigver"):
            replay(args.ecdsa_signature_reader, f"ecdsa {kind}", ecdsa_signature_vectors(ec, kind))
    if rsa and (args.rsa_generation_reader or rsa_inspect):
        replay(args.rsa_generation_reader, "rsa siggen15", rsa_siggen15_vectors(rsa),
               "--generation-vectors")
        replay(args.rsa_generation_reader, "rsa siggenpss", rsa_siggenpss_vectors(rsa),
               "--generation-vectors")
    if rsa and (args.rsa_signature_reader or rsa_inspect):
        for kind in ("v15", "pss"):
            replay(args.rsa_signature_reader, f"rsa sigver {kind}", rsa_signature_vectors(rsa, kind),
                   "--signature-vectors")
    if rsa and (args.rsa_candidate_reader or rsa_inspect):
        answers = rsp(rsa, "KeyGen_RandomProbablyPrime3_3.rsp")
        replay(args.rsa_candidate_reader, "rsa candidates",
               check_candidate_trials(rsa, answers), "--primality-vectors")
    if rsa and (args.rsa_keygen_reader or rsa_inspect):
        replay(args.rsa_keygen_reader, "rsa keygen",
               rsa_keygen_vectors(rsa, args.rsa_keygen_all, args.rsa_keygen_shard))
