# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Checks for the external vector runner."""
import contextlib
import copy
import io
import json
from collections import Counter
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import full_replay
import wycheproof
import munit_runner


class ReaderTests(unittest.TestCase):
    def test_pinned_documents(self):
        vectors = Path(__file__).parent / "vectors" / "wycheproof" / "testvectors_v1"
        names = {path.name for path in vectors.glob("*.json")}
        required = wycheproof.vector_names(names)
        missing = next(name for name in required if name.startswith("rsa_pss_"))
        with self.assertRaisesRegex(AssertionError, missing):
            wycheproof.vector_names(names - {missing})

        totals = Counter()
        for name in required:
            if name.startswith("rsa_oaep_"):
                document = json.loads((vectors / name).read_bytes())
                _, counts = wycheproof.oaep_records(document, Counter(), None)
                totals.update(counts)
        self.assertEqual(totals, {"valid": 524, "invalid": 314})

    def test_primality_shards_cover_each_case_once(self):
        path = Path(__file__).parent / "vectors/wycheproof/testvectors_v1/primality_test.json"
        document = json.loads(path.read_bytes())
        _, workers = full_replay.SHARDS["test_wycheproof_primality_small"]
        seen = Counter()
        for index in range(workers):
            part = wycheproof.partition(document, (index, workers))
            cases = [case for group in part["testGroups"] for case in group["tests"]]
            seen.update(case["tcId"] for case in cases)
            # Large primes run all rounds. Keep them on separate workers.
            self.assertLessEqual(sum(case["result"] == "valid" and len(case["value"]) > 512
                                     for case in cases), 1)
        self.assertEqual(seen, Counter(range(1, document["numberOfTests"] + 1)))

    def test_oaep_shard_counts(self):
        vectors = Path(__file__).parent / "vectors" / "wycheproof" / "testvectors_v1"
        documents = [json.loads(path.read_bytes()) for path in vectors.glob("rsa_oaep_*_test.json")]
        for sizes in ((1024, 2048), (3072,), (4096,)):
            suffix = "_".join(map(str, sizes))
            _, workers = full_replay.SHARDS[f"test_wycheproof_rsa_oaep_1_{suffix}"]
            totals = Counter()
            for index in range(workers):
                expected = wycheproof.oaep_expected_counts(documents, sizes, (index, workers))
                self.assertTrue(expected)
                totals.update(expected)
            self.assertEqual(totals, sum((Counter(wycheproof.OAEP_VERDICTS[bits])
                                          for bits in sizes), Counter()))
        self.assertEqual(wycheproof.oaep_expected_counts(documents, [1024], None), {"valid": 60})
        # A lost unsupported case must also fail outside this worker's selection.
        unsupported = next(g for d in documents for g in d["testGroups"] if g["keySize"] == 8192)
        removed = unsupported["tests"].pop()
        with self.assertRaisesRegex(AssertionError, "OAEP exclusions"):
            wycheproof.oaep_expected_counts(documents, [4096], (1, workers))
        unsupported["tests"].append(removed)
        # A changed verdict must fail even if the affected case belongs to a different worker.
        group = next(g for d in documents for g in d["testGroups"] if g["keySize"] == 1024)
        group["tests"][0]["result"] = "invalid"
        with self.assertRaisesRegex(AssertionError, "OAEP verdicts"):
            wycheproof.oaep_expected_counts(documents, [4096], (1, workers))

    def test_partition_preserves_all_records_and_checks_counts(self):
        groups = [{"tests": list(range(7))}, {"tests": list(range(7, 11))}]
        document = {"testGroups": groups, "numberOfTests": 11}
        parts = [wycheproof.partition(document, (i, 3)) for i in range(3)]
        self.assertEqual([p["numberOfTests"] for p in parts], [4, 4, 3])
        self.assertEqual(sorted(t for p in parts for g in p["testGroups"] for t in g["tests"]),
                         list(range(11)))
        for bad in ((-1, 3), (2, 2), (0, 0)):
            with self.assertRaises(ValueError):
                wycheproof.partition(document, bad)
        document["numberOfTests"] = 12
        with self.assertRaises(AssertionError):
            wycheproof.partition(document, (0, 3))

    def test_ecdh_preserves_curve_identity_and_p521_width(self):
        group = {"curve": "secp521r1", "encoding": "ecpoint", "tests": [
            {"tcId": 1, "private": "01", "public": "04", "shared": "00", "result": "valid"},
            {"tcId": 2, "private": "02", "public": "", "shared": "", "result": "invalid"},
        ]}
        doc = {"algorithm": "ECDH", "testGroups": [group], "numberOfTests": 2}
        lines, _ = wycheproof.ec_records(doc, "secp521r1", 66, "ecpoint", (1, 1, 0))
        self.assertEqual(lines.split()[2], "01".rjust(132, "0"))
        with self.assertRaises(AssertionError):
            wycheproof.ec_records(doc, "secp521r1", 66, "ecpoint", (2, 1, 0))
        group["tests"][1]["tcId"] = 1
        with self.assertRaises(AssertionError):
            wycheproof.ec_records(doc, "secp521r1", 66, "ecpoint", (1, 1, 0))
        group["tests"][1]["tcId"] = 2
        group["curve"] = "secp256r1"
        with self.assertRaises(AssertionError):
            wycheproof.ec_records(doc, "brainpoolP256r1", 32, "ecpoint", (1, 1, 0))

    def test_primality_records_scope(self):
        document = {"algorithm": "PrimalityTest", "schema": "primality_test_schema_v1.json",
                    "numberOfTests": 5, "testGroups": [{"type": "PrimalityTest", "tests": [
                        {"tcId": 1, "value": "03", "result": "valid", "flags": ["Prime"]},
                        {"tcId": 2, "value": "09", "result": "invalid", "flags": []},
                        {"tcId": 3, "value": "02", "result": "valid", "flags": ["Prime"]},
                        {"tcId": 4, "value": "feff", "result": "acceptable", "flags": ["NegativeOfPrime"]},
                        {"tcId": 5, "value": "04", "result": "invalid", "flags": []}]}]}
        records, counts, derived, excluded = wycheproof.primality_records(document)
        self.assertEqual(records,"03 valid 1\n09 invalid 2\nfeff invalid 4\n04 invalid 5\n")
        self.assertEqual(counts,{"valid": 1, "invalid": 2})
        self.assertEqual(derived,{"invalid": 1})
        self.assertEqual(excluded,{"even-prime": 1})
        document["numberOfTests"] = 6
        with self.assertRaises(AssertionError):
            wycheproof.primality_records(document)

    def test_rsa_generation_records(self):
        document = {"algorithm": "RSASSA-PKCS1-v1_5",
                    "schema": "rsassa_pkcs1_generate_schema_v1.json",
                    "numberOfTests": 2, "testGroups": [{
                        "type": "RsassaPkcs1Generate", "keySize": 1024,
                        "sha": "SHA-256", "privateKey": {
                            "modulus": "80" + "00" * 127,
                            "publicExponent": "010001", "privateExponent": "03"},
                        "tests": [{"tcId": 1, "msg": "", "sig": "00" * 128,
                                   "result": "valid"},
                                  {"tcId": 2, "msg": "00", "sig": "01" * 128,
                                   "result": "acceptable"}]}]}
        records, counts = wycheproof.rsa_generation_records(document)
        self.assertEqual(counts, {"valid": 1, "acceptable": 1})
        fields = records.splitlines()[0].split()
        self.assertEqual(len(fields), 8)
        self.assertEqual(fields[3], "SHA-256")
        self.assertEqual(fields[6:], ["match", "1"])
        self.assertEqual(fields[4], wycheproof.signature_digest("SHA-256", b""))
        excluded = copy.deepcopy(document)
        excluded["testGroups"][0]["keySize"] = 8192
        reasons = wycheproof.Counter()
        self.assertEqual(wycheproof.rsa_generation_records(excluded,reasons), ("", {}))
        self.assertEqual(reasons, {(8192,"SHA-256"): 2})
        invalid = copy.deepcopy(document)
        invalid["testGroups"][0]["tests"][0]["result"] = "invalid"
        with self.assertRaises(AssertionError):
            wycheproof.rsa_generation_records(invalid)
        invalid = copy.deepcopy(document)
        invalid["numberOfTests"] = 3
        with self.assertRaises(AssertionError):
            wycheproof.rsa_generation_records(invalid)

    def test_signature_digest(self):
        self.assertEqual(wycheproof.signature_digest("SHAKE128", b""),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        self.assertEqual(wycheproof.signature_digest("SHAKE256", b""),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
            "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be")
        self.assertEqual(wycheproof.signature_digest("SHA3-256", b""),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        self.assertEqual(wycheproof.signature_digest("SHA-384", b""),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da27"
            "4edebfe76f65fbd51ad2f14898b95b")
        self.assertEqual(wycheproof.signature_digest("SHA-256", b""),
            wycheproof.signature_digest("sha256", b""))
        with self.assertRaises(ValueError):
            wycheproof.signature_digest("unknown", b"")

    def test_rsa_signature_records(self):
        document = {"algorithm": "RSASSA-PSS", "numberOfTests": 2, "testGroups": [{
            "type": "RsassaPssVerify", "keySize": 2048, "sha": "SHA-384",
            "mgf": "MGF1", "mgfSha": "SHA-256", "sLen": 0,
            "publicKey": {"modulus": "00ff", "publicExponent": "0003"},
            "tests": [{"tcId": 1, "msg": "", "sig": "0001", "result": "valid"},
                      {"tcId": 2, "msg": "00", "sig": "", "result": "invalid"}]}]}
        records, counts = wycheproof.rsa_signature_records(document)
        self.assertEqual(counts, {"valid": 1, "invalid": 1})
        fields = records.splitlines()[0].split()
        self.assertEqual(len(fields[1]), 512)
        self.assertEqual(fields[2:6], ["03", "SHA-384", "SHA-256", "0"])
        self.assertEqual(fields[7:], ["0001", "valid", "1"])
        self.assertTrue(records.endswith("- invalid 2\n"))
        parameterized = copy.deepcopy(document)
        parameterized["testGroups"][0]["type"] = "RsassaPssWithParametersVerify"
        self.assertEqual(wycheproof.rsa_signature_records(parameterized), (records, counts))
        for field, value in (("type", "unknown"), ("sLen", -1), ("sLen", "32")):
            bad = copy.deepcopy(document)
            bad["testGroups"][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(AssertionError):
                wycheproof.rsa_signature_records(bad)
        for field in ("modulus", "publicExponent"):
            for value in ("00", "-01", "1" + "00" * 256):
                bad = copy.deepcopy(document)
                bad["testGroups"][0]["publicKey"][field] = value
                with self.subTest(field=field, value=value), self.assertRaises(AssertionError):
                    wycheproof.rsa_signature_records(bad)
        for excluded in (False, True):
            bad = copy.deepcopy(document)
            if excluded:
                bad["testGroups"][0]["keySize"] = 8192
            bad["testGroups"][0]["tests"][0]["result"] = "unknown"
            with self.assertRaises(AssertionError):
                wycheproof.rsa_signature_records(bad, wycheproof.Counter())
        v15 = copy.deepcopy(document)
        v15["algorithm"] = "RSASSA-PKCS1-v1_5"
        group = v15["testGroups"][0]
        group["type"] = "RsassaPkcs1Verify"
        group["tests"][1].update(result="acceptable", flags=["MissingNull"])
        self.assertEqual(wycheproof.rsa_signature_records(v15)[1], {"valid": 1, "acceptable": 1})
        group["tests"][1]["flags"] = ["Unknown"]
        with self.assertRaises(AssertionError):
            wycheproof.rsa_signature_records(v15)
        for field, value in (("keySize", 8192), ("sha", "SHA-512/256"), ("mgfSha", "SHA3-256")):
            bad = copy.deepcopy(document)
            bad["testGroups"][0][field] = value
            with self.assertRaises(AssertionError):
                wycheproof.rsa_signature_records(bad)
            exclusions = wycheproof.Counter()
            self.assertEqual(wycheproof.rsa_signature_records(bad, exclusions), ("", {}))
            self.assertEqual(sum(exclusions.values()), 2)
        document["numberOfTests"] = 3
        with self.assertRaises(AssertionError):
            wycheproof.rsa_signature_records(document)

    def test_oaep_records(self):
        document = {"algorithm": "RSAES-OAEP", "numberOfTests": 2, "testGroups": [{
            "keySize": 1024, "type": "RsaesOaepDecrypt", "mgf": "MGF1",
            "sha": "SHA-256", "mgfSha": "SHA-1",
            "privateKey": {"modulus": "00ff", "publicExponent": "0003",
                           "privateExponent": "03", "prime1": "05", "prime2": "07"},
            "tests": [{"tcId": 1, "label": "", "ct": "0001", "msg": "00", "result": "valid"},
                      {"tcId": 2, "label": "00", "ct": "", "msg": "", "result": "invalid"}]}]}
        records, counts = wycheproof.oaep_records(document)
        self.assertEqual(counts, {"valid": 1, "invalid": 1})
        fields = records.splitlines()[0].split()
        self.assertEqual([len(fields[i]) for i in (0, 2, 3, 4)], [256] * 4)
        self.assertEqual(fields[1], "03")
        self.assertEqual(fields[7:], ["-", "0001", "00", "valid", "1"])
        mixed = copy.deepcopy(document)
        extra = copy.deepcopy(document["testGroups"][0])
        extra["keySize"] = 8192
        mixed["testGroups"].append(extra)
        mixed["numberOfTests"] = 4
        exclusions = wycheproof.Counter()
        self.assertEqual(wycheproof.oaep_records(mixed, exclusions), (records, counts))
        self.assertEqual(exclusions, {(8192, "SHA-256", "SHA-1"): 2})
        excluded_only = copy.deepcopy(document)
        excluded_only["testGroups"] = [extra]
        excluded_only["testGroups"][0]["tests"][0]["result"] = "acceptable"
        exclusions = wycheproof.Counter()
        self.assertEqual(wycheproof.oaep_records(excluded_only, exclusions), ("", {}))
        self.assertEqual(sum(exclusions.values()), 2)
        excluded_only["numberOfTests"] = 3
        with self.assertRaises(AssertionError):
            wycheproof.oaep_records(excluded_only, wycheproof.Counter())
        with self.assertRaises(AssertionError):
            wycheproof.oaep_records(mixed)
        for field, value in (("keySize", 8192), ("sha", "SHA-512/224"),
                             ("mgf", "other"), ("type", "other")):
            bad = copy.deepcopy(document)
            bad["testGroups"][0][field] = value
            with self.assertRaises(AssertionError):
                wycheproof.oaep_records(bad)
        bad = copy.deepcopy(document)
        bad["numberOfTests"] = 3
        with self.assertRaises(AssertionError):
            wycheproof.oaep_records(bad)
        for verdict in ("valid", "acceptable", "unknown"):
            bad = copy.deepcopy(document)
            bad["testGroups"][0]["tests"][1]["result"] = verdict
            with self.assertRaises(AssertionError):
                wycheproof.oaep_records(bad)

    def test_oaep_records_key_size_shard(self):
        group = {"keySize": 1024, "type": "RsaesOaepDecrypt", "mgf": "MGF1",
                 "sha": "SHA-256", "mgfSha": "SHA-1",
                 "privateKey": {"modulus": "00ff", "publicExponent": "0003",
                                "privateExponent": "03", "prime1": "05", "prime2": "07"},
                 "tests": [{"tcId": 1, "label": "", "ct": "0001", "msg": "00", "result": "valid"},
                           {"tcId": 2, "label": "00", "ct": "", "msg": "", "result": "invalid"}]}
        wide = copy.deepcopy(group)
        wide["keySize"] = 2048
        wide["privateKey"]["modulus"] = "00fe"
        unsupported = copy.deepcopy(group)
        unsupported["keySize"] = 8192
        document = {"algorithm": "RSAES-OAEP", "numberOfTests": 6,
                    "testGroups": [group, wide, unsupported]}
        exclusions = wycheproof.Counter()
        records, counts = wycheproof.oaep_records(document, exclusions, key_sizes={2048})
        self.assertEqual(counts, {"valid": 1, "invalid": 1})
        self.assertEqual({len(line.split()[0]) for line in records.splitlines()}, {512})
        # Supported groups outside the shard stay out of the exclusion counts.
        self.assertEqual(exclusions, {(8192, "SHA-256", "SHA-1"): 2})
        exclusions = wycheproof.Counter()
        self.assertEqual(wycheproof.oaep_records(document, exclusions, key_sizes={3072}), ("", {}))
        self.assertEqual(exclusions, {(8192, "SHA-256", "SHA-1"): 2})
        document["numberOfTests"] = 7
        with self.assertRaises(AssertionError):
            wycheproof.oaep_records(document, wycheproof.Counter(), key_sizes={2048})
        with self.assertRaises(ValueError):
            wycheproof.oaep_records(document, wycheproof.Counter(), key_sizes={1536})

    def test_ecdsa_records(self):
        document = {"numberOfTests": 2, "testGroups": [{
            "publicKey": {"curve": "secp256r1", "uncompressed": "04"},
            "type": "EcdsaP1363Verify", "sha": "SHA-256", "tests": [
                {"tcId": 1, "msg": "", "sig": "aabb", "result": "valid"},
                {"tcId": 2, "msg": "", "sig": "", "result": "invalid"}]}]}
        records, counts = wycheproof.ecdsa_records(document, "secp256r1", "sha256")
        self.assertEqual(counts, {"valid": 1, "invalid": 1})
        self.assertIn("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", records)
        self.assertTrue(records.endswith("- invalid 2\n"))
        brainpool = copy.deepcopy(document)
        brainpool["testGroups"][0]["publicKey"]["curve"] = "brainpoolP256r1"
        bp_records, _ = wycheproof.ecdsa_records(brainpool, "brainpoolP256r1", "sha256")
        self.assertTrue(all(line.startswith("brainpoolP256r1 ") for line in bp_records.splitlines()))
        with self.assertRaises(AssertionError):
            wycheproof.ecdsa_records(brainpool, "secp256r1", "sha256")

        der = copy.deepcopy(document)
        der["testGroups"][0]["type"] = "EcdsaVerify"
        self.assertEqual(wycheproof.ecdsa_records(der, "secp256r1", "sha256", "der"), (records, counts))
        with self.assertRaises(AssertionError):
            wycheproof.ecdsa_records(document, "secp256r1", "sha256", "der")
        with self.assertRaises(AssertionError):
            wycheproof.ecdsa_records(document, "secp256r1", "sha256", "unknown")
        for field, value in (("sha", "SHA-512"), ("type", "EcdsaVerify")):
            bad = copy.deepcopy(document)
            bad["testGroups"][0][field] = value
            with self.assertRaises(AssertionError):
                wycheproof.ecdsa_records(bad, "secp256r1", "sha256")
        for total in (1, 3):
            bad = copy.deepcopy(document)
            bad["numberOfTests"] = total
            with self.assertRaises(AssertionError):
                wycheproof.ecdsa_records(bad, "secp256r1", "sha256")
        for verdict in ("valid", "acceptable", "unknown"):
            bad = copy.deepcopy(document)
            bad["testGroups"][0]["tests"][1]["result"] = verdict
            with self.assertRaises(AssertionError):
                wycheproof.ecdsa_records(bad, "secp256r1", "sha256")

    def test_keywrap_records(self):
        def case(tc_id, result, flags, msg="00" * 16, ct="11" * 24, key="22" * 16):
            return {"tcId": tc_id, "key": key, "msg": msg, "ct": ct, "result": result,
                    "flags": flags}
        document = {"numberOfTests": 7, "testGroups": [
            {"keySize": 128, "tests": [case(1, "valid", ["Normal"]),
                                       case(2, "acceptable", ["ShortKey"], msg="00" * 8, ct="11" * 16),
                                       case(3, "invalid", ["ModifiedIv"])]},
            {"keySize": 192, "tests": [case(4, "valid", [], key="22" * 24),
                                       case(5, "invalid", ["EmptyKey"], msg="", ct="11" * 8,
                                            key="22" * 24)]},
            {"keySize": 256, "tests": [case(6, "valid", [], key="22" * 32),
                                       case(7, "invalid", [], key="22" * 32)]}]}
        records, counts, derived = wycheproof.keywrap_records(document, "kw")
        self.assertEqual(records[128][1], "kw 2 invalid " + "22" * 16 + " " + "00" * 8 + " " + "11" * 16)
        self.assertEqual(records[192][1], "kw 5 invalid " + "22" * 24 + " - " + "11" * 8)
        self.assertEqual([len(records[bits]) for bits in (128, 192, 256)], [3, 2, 2])
        self.assertEqual(counts[(128, "invalid")], 2)
        self.assertEqual(derived, {128: 1})
        # Only KW ShortKey cases may be acceptable.
        with self.assertRaises(AssertionError):
            wycheproof.keywrap_records(document, "kwp")
        bad = copy.deepcopy(document)
        bad["testGroups"][0]["tests"][2]["flags"] = ["ShortKey", "Other"]
        bad["testGroups"][0]["tests"][2]["result"] = "acceptable"
        with self.assertRaises(AssertionError):
            wycheproof.keywrap_records(bad, "kw")
        # Every KEK size needs valid and invalid cases, and counts must add up.
        bad = copy.deepcopy(document)
        del bad["testGroups"][2]["tests"][1]
        bad["numberOfTests"] = 6
        with self.assertRaises(AssertionError):
            wycheproof.keywrap_records(bad, "kw")
        bad = copy.deepcopy(document)
        bad["numberOfTests"] = 8
        with self.assertRaises(AssertionError):
            wycheproof.keywrap_records(bad, "kw")
        # A KEK length must match its group.
        bad = copy.deepcopy(document)
        bad["testGroups"][1]["tests"][0]["key"] = "22" * 16
        with self.assertRaises(AssertionError):
            wycheproof.keywrap_records(bad, "kw")

    def test_binary_reader(self):
        # Include NULs, non-UTF-8 bytes and CRLF to catch text conversion.
        records = bytearray.fromhex("00ff0d0a")
        command = [sys.executable, "-c",
                   "import sys; data = sys.stdin.buffer.read(); "
                   "print('1 of 1 (100%) tests successful, 0 (0%) test skipped.' "
                   "if data.hex() == '00ff0d0a' else 'No tests run, 1 (100%) skipped.')"]
        result = munit_runner.run_reader(command, input_bytes=records, echo=False)
        self.assertIn("1 of 1", result.stdout)
        with self.assertRaises(AssertionError):
            munit_runner.run_reader(command, input_bytes=b"", echo=False)

    def test_requires_one_exact_completed_record_count(self):
        summary = "1 of 1 (100%) tests successful, 0 (0%) test skipped."
        for report in ("", "TC_RECORDS=1", "TC_RECORDS=3", "TC_RECORDS=2\nTC_RECORDS=2",
                       "TC_RECORDS=2x", "TC_RECORDS=0"):
            result = subprocess.CompletedProcess(["reader"], 0, report + "\n" + summary, "")
            with self.subTest(report=report), patch.object(
                    munit_runner.subprocess, "run", return_value=result):
                with self.assertRaisesRegex(AssertionError, "record count"):
                    munit_runner.run_reader(["reader"], expected_records=2, echo=False)

    def test_early_eof_at_a_complete_record(self):
        # A clean EOF after a complete prefix can still yield a successful suite.
        command = [sys.executable, "-c",
                   "import sys; print('TC_RECORDS=' + str(len(sys.stdin.buffer.readlines()))); "
                   "print('1 of 1 (100%) tests successful, 0 (0%) test skipped.')"]
        munit_runner.run_reader(command, input_bytes=b"a\nb\n", expected_records=2, echo=False)
        with self.assertRaisesRegex(AssertionError, "record count"):
            munit_runner.run_reader(command, input_bytes=b"a\n", expected_records=2, echo=False)

    def test_requires_complete_suite(self):
        summary = "12 of 12 (100%) tests successful, 0 (0%) test skipped."
        result = subprocess.CompletedProcess(["reader"], 0, summary, "")
        with patch.object(munit_runner.subprocess, "run", return_value=result):
            munit_runner.run_reader(["reader"], expected=12, echo=False)
            with self.assertRaises(AssertionError):
                munit_runner.run_reader(["reader"], expected=7, echo=False)

    def test_requires_one_successful_test(self):
        summary = "1 of 1 (100%) tests successful, 0 (0%) test skipped."
        cases = ((0, summary, True),
                 (1, summary, False),
                 (0, "No tests run, 0 (100%) skipped.", False),
                 (0, "0 of 1 (0%) tests successful, 1 (100%) test skipped.", False),
                 (0, "", False))
        for code, output, accepted in cases:
            with self.subTest(code=code, output=output):
                result = subprocess.CompletedProcess(["reader"], code, output, "")
                with patch.object(munit_runner.subprocess, "run", return_value=result), \
                        contextlib.redirect_stdout(io.StringIO()):
                    if accepted:
                        wycheproof.run_reader(["reader"])
                    else:
                        with self.assertRaises(AssertionError):
                            wycheproof.run_reader(["reader"])


if __name__ == "__main__":
    unittest.main()
