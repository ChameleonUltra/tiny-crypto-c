# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Require every full-suite registration to produce a successful CTest result."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


# A passing CTest run alone cannot detect a missing add_test or a repeated shard.
# Keep an independent list of replay entry points for the vendored vector families.
REPLAYS = {
    "aes": "aes aes_192 aes_256 aes_acvp_ctr",
    "blake2": "blake2",
    "des": "des_cmac_cavp des_cmac_cavp_fast",
    "drbg": "drbg_cavp",
    "eac": "eac_corpus",
    "ec": "ec_rfc6979_corpus",
    "hash": "hash",
    "kda": "sskdf",
    "kdf": "kdf kdf_192 kdf_256 hkdf_acvp pbkdf2_acvp",
    "kmac": "kmac_acvp kmac_acvp_table",
    "nist_dss": ("nist_dss_ec_0 nist_dss_ec_1 nist_dss_ecdsa_signatures_0 "
                 "nist_dss_ecdsa_signatures_1 nist_dss_rsa_generation nist_dss_rsa_signatures "
                 "nist_dss_rsa_candidates"),
    "nist_ecccdh": "ec_cavp",
    "piv": ("sm_primitives_corpus piv_corpus piv_icam piv_icam_cite piv_icam_policies piv_certificate_corpus "
            "piv_cvc_corpus cms_corpus gzip_corpus x509_ocsp_icam"),
    "tlv": "tlv_corpus tlv_external_lengths",
    "twic": "twic_scqtl_integrity twic_apdu_corpus",
    "unicode": "unicode_reference_data unicode_normalization unicode_oracle",
    "wycheproof": ("wycheproof_ec wycheproof_ec_extended wycheproof_ecdsa "
                   "wycheproof_ecdsa_extended wycheproof_rsa_signatures wycheproof_rsa_generation "
                   "wycheproof_rsa_pss_spki wycheproof_primality wycheproof_aead "
                   "wycheproof_keywrap wycheproof_hmac wycheproof_dynamic_cmac wycheproof_kmac "
                   "hkdf_wycheproof wycheproof_rsa_oaep_0_1024_2048 wycheproof_rsa_oaep_0_3072 "
                   "wycheproof_rsa_oaep_0_4096"),
    "x509": "x509_corpus x509_crl_corpus x509_path_corpus x509_pkits_corpus",
}
RSA_KEYGEN = "test_nist_dss_rsa_keygen_validation"
SHARDS = {
    RSA_KEYGEN: ("--rsa-keygen-shard", 128),
    "test_wycheproof_primality_small": ("--shard", 16),
    "test_wycheproof_rsa_oaep_1_1024_2048": ("--shard", 8),
    "test_wycheproof_rsa_oaep_1_3072": ("--shard", 24),
    "test_wycheproof_rsa_oaep_1_4096": ("--shard", 32),
}


def require_shards(commands):
    for family, (flag, total) in SHARDS.items():
        expected = {f"{family}_{index}" for index in range(total)}
        extra = {name for name in commands if name.startswith(family + "_")} - expected
        if extra:
            raise ValueError(f"Unexpected replay shards: {sorted(extra)}")
        for index in range(total):
            name = f"{family}_{index}"
            argv = commands.get(name, [])
            if argv.count(flag) != 1:
                raise ValueError(f"{name}: expected one {flag}")
            start = argv.index(flag) + 1
            if argv[start:start + 2] != [str(index), str(total)]:
                raise ValueError(f"{name}: expected shard {index} of {total}")


def plan(tests, *, openssl):
    commands = {test["name"]: test.get("command", []) for test in tests}
    if len(commands) != len(tests):
        raise ValueError("Repeated CTest registration")
    required = {"test_" + name for group in REPLAYS.values() for name in group.split()}
    required.update(("test_vector_manifests", "test_gzip_differential", "test_crc",
                     "test_rsa_oaep_encrypt_0", "test_rsa_oaep_encrypt_1",
                     "test_scp", "test_scp11", "test_scp_tdea", "test_an10922", "test_osdp_sc",
                     "test_scp_host", "test_scp_card", "test_scp11_host", "test_scp11_card"))
    if openssl:
        required.update(("test_ecdsa_openssl_0", "test_ecdsa_openssl_1"))
    if os.name == "posix":
        required.add("test_twic_scqtl_replay")
    for prefix in ("test_des_cavp_", "test_des_cavp_fast_"):
        required.update(prefix + mode for mode in
                        ("kat", "mmt", "mct-ecb", "mct-cbc", "mct-cfb1", "mct-cfb8",
                         "mct-cfb64", "mct-ofb"))
    missing = required.difference(commands)
    if missing:
        raise ValueError(f"Missing replay tests: {sorted(missing)}")
    require_shards(commands)
    return set(commands)


def check_results(expected, report):
    completed = Counter()
    for case in report.iter("testcase"):
        name = case.attrib["name"]
        if (case.get("status") != "run" or any(case.find(tag) is not None
                                               for tag in ("skipped", "failure", "error"))):
            raise ValueError(f"{name}: expected a successful run")
        completed[name] += 1
    if completed != Counter(expected):
        raise ValueError(f"Missing tests: {sorted(expected - completed.keys())}, "
                         f"unexpected or duplicate: {sorted((completed - Counter(expected)))}")


SANITIZER_JOBS = 16
RELEASE_JOBS = 4
GUARD_RESET = "test_null_guard_reset"
GUARD_CHECK = "test_null_guard_coverage"


# Relative costs from Linux sanitizer runs. Only the long replays need
# individual estimates. New registrations always participate in the plan.
REPLAY_COSTS = {
    "test_wycheproof_ecdsa": 135,
    "test_wycheproof_ec_extended": 20,
    "test_rsa_oaep_decrypt_0_2048": 15,
    "test_rsa_oaep_decrypt_1_1024": 15,
    "test_rsa_oaep_decrypt_1_4096": 15,
    "test_wycheproof_rsa_oaep_0_3072": 19,
    "test_rsa_oaep_decrypt_0_4096": 105,
    "test_wycheproof_primality": 100,
    "test_wycheproof_primality_small_8": 45,
    "test_wycheproof_primality_small_3": 65,
    "test_wycheproof_primality_small_4": 140,
    "test_wycheproof_primality_small_14": 65,
    "test_config_rules": 14,
    "test_application_targets": 13,
    "test_heap_free_all_features": 16,
    "test_cms_native": 13,
    "test_cms_path": 12,
    "test_nist_dss_rsa_generation": 12,
    "test_wycheproof_rsa_generation": 14,
    "test_wycheproof_ec": 95,
    "test_nist_dss_rsa_candidates": 80,
    "test_rsa_key_openssl": 80,
    "test_wycheproof_rsa_signatures": 55,
    "test_wycheproof_rsa_oaep_0_4096": 45,
    "test_rsa_oaep_decrypt_0_3072": 40,
    "test_wycheproof_ecdsa_extended": 30,
    "test_nist_dss_ecdsa_signatures_1": 30,
    "test_nist_dss_ec_1": 25,
}
FAMILY_COSTS = {
    RSA_KEYGEN + "_": 25,
    "test_wycheproof_primality_small_": 7,
    "test_wycheproof_rsa_oaep_1_4096_": 16,
    "test_wycheproof_rsa_oaep_1_3072_": 10,
    "test_wycheproof_rsa_oaep_1_1024_2048_": 16,
    "test_des_cavp_mct-": 35,
    "test_rsa_pss_openssl": 45,
    "test_rsa_private_openssl_": 20,
}


def replay_cost(name):
    if name in REPLAY_COSTS:
        return REPLAY_COSTS[name]
    return next((cost for prefix, cost in FAMILY_COSTS.items() if name.startswith(prefix)), 1)


def replay_shard(names, index, jobs=SANITIZER_JOBS):
    if not 1 <= index <= jobs:
        raise ValueError(f"Invalid replay shard {index}")
    # Keep Unicode setup with its consumers. Each selector build occupies all four cores.
    unicode_tests = {"test_unicode_reference_data", "test_unicode_normalization", "test_unicode_oracle"}
    selected = set(unicode_tests) if index == 1 else set()
    loads = [0] * jobs
    others = []
    for name in names:
        if name in unicode_tests:
            continue
        if name.startswith(RSA_KEYGEN + "_"):
            # Seed each runner with adjacent offsets, then use the remaining batches
            # to fill space around expensive, indivisible primality cases.
            batch = int(name.rsplit("_", 1)[1])
            if batch >= 4 * jobs:
                others.append(name)
                continue
            runner = batch // 4
        elif name.startswith("test_single_features_"):
            runner = int(name.rsplit("_", 1)[1]) % jobs
        else:
            others.append(name)
            continue
        loads[runner] += replay_cost(name)
        if runner == index - 1:
            selected.add(name)
    for name in sorted(others, key=replay_cost, reverse=True):
        runner = min(range(jobs), key=loads.__getitem__)
        loads[runner] += replay_cost(name)
        if runner == index - 1:
            selected.add(name)
    return [name for name in names if name in selected]


def shard_plan(registrations, expected, cache, index, *, release=False):
    """Use CTest's one-based registration numbers after selector exclusions."""
    guards = {GUARD_RESET, GUARD_CHECK}
    if release:
        if "TINY_CRYPTO_SANITIZE:STRING=" not in cache or guards.intersection(expected):
            raise ValueError("Release shards require a plain build")
        fixtures = ()
    elif "TINY_CRYPTO_SANITIZE:STRING=address,undefined" in cache:
        if not guards <= expected:
            raise ValueError("ASan/UBSan shards require both null-guard fixtures")
        # Reset each runner's report and check coverage after merging all reports.
        fixtures = ("-FC", "^null_guard$")
    elif "TINY_CRYPTO_SANITIZE:STRING=memory" in cache and not guards.intersection(expected):
        fixtures = ()
    else:
        raise ValueError("Unexpected sanitizer or fixture configuration")
    suite = [name for name in registrations if name in expected and name not in guards]
    completed = replay_shard(suite, index, RELEASE_JOBS if release else SANITIZER_JOBS)
    if not completed:
        raise ValueError("Empty replay shard")
    selected = set(completed)
    if fixtures:
        selected.add(GUARD_RESET)
    ids = [str(i) for i, name in enumerate(registrations, 1) if name in selected]
    return (*fixtures, "-I", "0,0,1," + ",".join(ids)), selected, {"suite": suite, "completed": completed}


def check_shards(reports):
    suite = reports[0]["suite"]
    if not suite or any(report["suite"] != suite for report in reports):
        raise ValueError("Inconsistent test registrations")
    completed = Counter(name for report in reports for name in report["completed"])
    if completed != Counter(suite):
        raise ValueError("Missing, unexpected or repeated tests")


def merge_shards(root, *, null_guard=True, jobs=SANITIZER_JOBS):
    directories = [root.with_name(f"{root.name}-{i}") for i in range(1, jobs + 1)]
    reports = [json.loads((d / "results.json").read_text()) for d in directories]
    check_shards(reports)
    if not null_guard:
        return len(reports[0]["suite"])
    inventory = directories[0] / "inventory.txt"
    reached = set()
    for directory in directories:
        if (directory / "inventory.txt").read_bytes() != inventory.read_bytes():
            raise ValueError("Inconsistent null-guard inventories")
        cases = (directory / "report.txt").read_text().splitlines()
        if not cases:
            raise ValueError(f"Missing null-guard cases in {directory}")
        reached.update(cases)
    combined = root.with_suffix(".txt")
    combined.write_text("\n".join(sorted(reached)) + "\n")
    guard = Path(__file__).parent / "null_guard"
    subprocess.run([sys.executable, guard / "coverage.py", "--inventory", inventory,
                    "--report", combined, "--uncovered", guard / "uncovered.txt"], check=True)
    return len(reports[0]["suite"])


def main(ctest, build, *args):
    base = [ctest, "--test-dir", build]
    listing = subprocess.check_output([*base, "--show-only=json-v1"])
    cache = (Path(build) / "CMakeCache.txt").read_text(encoding="utf-8").splitlines()
    tests = json.loads(listing)["tests"]
    expected = plan(tests, openssl="TINY_CRYPTO_TEST_OPENSSL:BOOL=ON" in cache)
    shard = os.environ.get("TC_REPLAY_SHARD")
    registrations = [test["name"] for test in tests]
    # Sanitizer CI omits only the nested, uninstrumented Release build probes.
    if any(args[i:i + 2] == ("-E", "^test_single_features_") for i in range(len(args))):
        if not any(line.startswith("TINY_CRYPTO_SANITIZE:") and line.partition("=")[2]
                   for line in cache):
            raise ValueError("Only sanitizer runs may omit the Release selector probes")
        # CTest applies -E before numbering registrations for -I.
        registrations = [n for n in registrations if not n.startswith("test_single_features_")]
        expected = set(registrations)
    if shard:
        release = "TINY_CRYPTO_SANITIZE:STRING=" in cache
        selection, expected, results = shard_plan(registrations, expected, cache, int(shard), release=release)
        args = (*args, *selection)
    # Reject a filtered full run before spending time on the expensive groups.
    selected = json.loads(subprocess.check_output([*base, *args, "--show-only=json-v1"]))
    if {test["name"] for test in selected["tests"]} != expected:
        raise ValueError("The full suite requires every registered test. Use CTest for a subset.")
    with tempfile.TemporaryDirectory() as directory:
        report = Path(directory) / "results.xml"
        subprocess.run([*base, *args, "--output-junit", str(report)], check=True)
        check_results(expected, ET.parse(report))
    if shard:
        directory = Path(build) / "null-guard" if GUARD_RESET in expected else Path(build)
        (directory / "results.json").write_text(json.dumps(results))
    print(f"Verified {len(expected)} completed CTest registrations")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--merge-sanitizers":
        total = merge_shards(Path(sys.argv[2]))
        print(f"Verified {total} sanitizer tests and combined null-guard coverage")
    elif len(sys.argv) == 3 and sys.argv[1] == "--merge-release":
        total = merge_shards(Path(sys.argv[2]), null_guard=False, jobs=RELEASE_JOBS)
        print(f"Verified {total} release tests")
    elif len(sys.argv) == 3 and sys.argv[1] == "--merge-msan":
        total = merge_shards(Path(sys.argv[2]), null_guard=False)
        print(f"Verified {total} MemorySanitizer tests")
    else:
        main(*sys.argv[1:])
