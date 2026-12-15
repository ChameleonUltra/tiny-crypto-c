# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check vendored test vectors against their SHA256SUMS manifests.

Each vector directory with a SHA256SUMS file lists every vendored file below
it in sha256sum format. The check fails when a listed file is missing or
changed, when a vector file is missing from its manifest, or when a manifest
entry escapes its directory.
"""
from collections import Counter
import hashlib
import json
import re
from pathlib import Path
import sys
import tempfile
import unittest

VECTORS = Path(__file__).resolve().parent / "vectors"
PROJECT = VECTORS.parents[1]
UNLISTED = {"README.md", "SHA256SUMS"}
sys.path.insert(0, str(Path(__file__).resolve().parent))
import full_replay  # noqa: E402
import wycheproof  # noqa: E402
from wycheproof_files import supported_vector_names  # noqa: E402


def manifest_entries(manifest):
    """Yield (digest, relative path) pairs from one SHA256SUMS file."""
    for number, line in enumerate(manifest.read_text(encoding="ascii").splitlines(), 1):
        digest, separator, name = line.partition("  ")
        if not separator or len(digest) != 64 or not name:
            raise AssertionError(f"{manifest}:{number}: malformed entry")
        yield digest, name


class ReplayChecks(unittest.TestCase):
    def test_shard_arguments_must_match_registration(self):
        commands = {f"{name}_{index}": ["reader", flag, str(index), str(total)]
                    for name, (flag, total) in full_replay.SHARDS.items()
                    for index in range(total)}
        full_replay.require_shards(commands)
        for family, (_, total) in full_replay.SHARDS.items():
            with self.subTest(family=family), self.assertRaisesRegex(ValueError, family):
                full_replay.require_shards({**commands, f"{family}_{total}": commands[f"{family}_0"]})
        name = "test_nist_dss_rsa_keygen_validation_1"
        for replacement in ([], ["--rsa-keygen-shard", "0", commands[name][-1]],
                            ["--rsa-keygen-shard", "1", "8"]):
            with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, name):
                full_replay.require_shards({**commands, name: replacement})

    def test_sanitizer_jobs_cover_every_registration_once(self):
        names = [f"test_{index}" for index in range(481)] + [
            "test_unicode_reference_data", "test_unicode_normalization", "test_unicode_oracle"]
        workflow = (PROJECT / ".github/workflows/full-tests.yml").read_text()
        line, = (line for line in workflow.splitlines() if line.strip().startswith("shard:"))
        shards = json.loads(line.split(":", 1)[1])
        actual = Counter(name for shard in shards
                         for name in full_replay.replay_shard(names, shard))
        self.assertEqual(actual, Counter(names))
        for shard in (0, len(shards) + 1):
            with self.assertRaises(ValueError):
                full_replay.replay_shard(names, shard)

    def test_sanitizer_jobs_balance_replays_and_keep_unicode_together(self):
        names = [f"{family}_{i}" for family, (_, count) in full_replay.SHARDS.items()
                 for i in range(count)]
        unicode = {"test_unicode_reference_data", "test_unicode_normalization", "test_unicode_oracle"}
        names.extend(sorted(unicode))
        jobs = [full_replay.replay_shard(names, i + 1) for i in range(full_replay.SANITIZER_JOBS)]
        self.assertEqual(Counter(name for job in jobs for name in job), Counter(names))
        self.assertTrue(unicode.issubset(jobs[0]))
        for job in jobs:
            batches = [int(n.rsplit("_", 1)[1]) for n in job
                       if n.startswith("test_nist_dss_rsa_keygen_validation_")]
            self.assertGreaterEqual(len(batches), 4)
            self.assertEqual({i % 4 for i in batches}, set(range(4)))
        loads = [sum(full_replay.replay_cost(n) for n in job) for job in jobs]
        self.assertLess(max(loads), min(loads) * 1.15)

    def test_sanitizer_merge_requires_complete_results(self):
        reports = [{"suite": ["a", "b"], "completed": [name]} for name in ("a", "b")]
        full_replay.check_shards(reports)
        for invalid in (reports[:1], reports + reports[:1],
                        [reports[0], {"suite": ["b"], "completed": ["b"]}]):
            with self.assertRaises(ValueError):
                full_replay.check_shards(invalid)

    def test_release_shards_cover_selectors_and_vectors(self):
        workflow = (PROJECT / ".github/workflows/full-tests.yml").read_text()
        names = [f"test_single_features_{i}" for i in range(8)]
        names += [f"{family}_{i}" for family, (_, count) in full_replay.SHARDS.items()
                  for i in range(count)]
        for compiler in ("gcc", "clang"):
            shards = re.findall(rf"suite: release, compiler: {compiler}, shard: (\d+)", workflow)
            self.assertEqual(list(map(int, shards)), list(range(1, full_replay.RELEASE_JOBS + 1)))
            reports = []
            for shard in shards:
                args, selected, report = full_replay.shard_plan(
                    names, set(names), ["TINY_CRYPTO_SANITIZE:STRING="], int(shard), release=True)
                self.assertEqual(len([n for n in selected if n.startswith("test_single_features_")]), 2)
                self.assertEqual({names[int(i) - 1] for i in args[-1].split(",")[3:]}, selected)
                reports.append(report)
            full_replay.check_shards(reports)
        with self.assertRaises(ValueError):
            full_replay.shard_plan(names, set(names), ["TINY_CRYPTO_SANITIZE:STRING=memory"],
                                  1, release=True)

    def test_long_suites_require_explicit_dispatch(self):
        workflow = (PROJECT / ".github/workflows/ci.yml").read_text()
        manual = "github.event_name == 'workflow_dispatch' && inputs.pre_release"
        self.assertIn("TC_PRE_RELEASE: ${{ (" + manual + ") && 'true' || 'false' }}", workflow)
        for name in ("full-native", "rust-archives"):
            job = workflow.split(f"\n  {name}:\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn("    if: " + manual + "\n", job)
        gate = workflow.split("\n  release-gate:\n", 1)[1].split("\n  full-gate:", 1)[0]
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", gate)
        self.assertIn('.value.result != "success"', gate)
        self.assertIn("needs: [release-gate, full-native, rust-archives]", workflow)

    def test_memory_shards_include_every_test_without_guard_fixtures(self):
        names = [f"case{i}" for i in range(full_replay.SANITIZER_JOBS + 3)]
        cache = ["TINY_CRYPTO_SANITIZE:STRING=memory"]
        reports = []
        for index in range(1, full_replay.SANITIZER_JOBS + 1):
            args, expected, report = full_replay.shard_plan(names, set(names), cache, index)
            self.assertNotIn("-FC", args)
            self.assertEqual(expected, set(report["completed"]))
            self.assertEqual(report["suite"], names)
            ids = args[-1].split(",")[3:]
            self.assertEqual([names[int(i) - 1] for i in ids], report["completed"])
            reports.append(report)
        full_replay.check_shards(reports)
        with self.assertRaises(ValueError):
            full_replay.shard_plan(names, set(names), [], 1)
        with self.assertRaises(ValueError):
            full_replay.shard_plan(names, set(names) | {full_replay.GUARD_CHECK}, cache, 1)

    def test_address_shards_require_reset_and_combined_coverage(self):
        cache = ["TINY_CRYPTO_SANITIZE:STRING=address,undefined"]
        tests = ["case1", "case2", "case3", "case4"]
        with self.assertRaises(ValueError):
            full_replay.shard_plan(tests, set(tests), cache, 1)
        names = [full_replay.GUARD_RESET, *tests, full_replay.GUARD_CHECK]
        args, expected, report = full_replay.shard_plan(names, set(names), cache, 1)
        self.assertEqual(args[:2], ("-FC", "^null_guard$"))
        self.assertEqual(expected, {full_replay.GUARD_RESET, "case1"})
        self.assertEqual(report, {"suite": tests, "completed": ["case1"]})

    def test_memory_merge_requires_all_artifacts(self):
        names = [f"case{i}" for i in range(full_replay.SANITIZER_JOBS + 3)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "sanitizer-msan"
            for index in range(1, full_replay.SANITIZER_JOBS + 1):
                report = root.with_name(f"{root.name}-{index}") / "results.json"
                report.parent.mkdir()
                with self.assertRaises(FileNotFoundError):
                    full_replay.merge_shards(root, null_guard=False)
                completed = full_replay.replay_shard(names, index)
                report.write_text(json.dumps({"suite": names, "completed": completed}))
            self.assertEqual(full_replay.merge_shards(root, null_guard=False), len(names))
            with self.assertRaises(FileNotFoundError):
                full_replay.merge_shards(root)
            report.write_text(json.dumps({"suite": names, "completed": completed[:-1]}))
            with self.assertRaisesRegex(ValueError, "Missing"):
                full_replay.merge_shards(root, null_guard=False)

    def test_only_one_success_per_test(self):
        import xml.etree.ElementTree as ET

        case = '<testcase name="reader" status="run"/>'
        full_replay.check_results({"reader"}, ET.fromstring(case))
        for report in ("", case + case, case.replace("run", "notrun"),
                       case.replace("/>", "><skipped/></testcase>"),
                       case.replace("reader", "other")):
            with self.subTest(report=report), self.assertRaises(ValueError):
                full_replay.check_results({"reader"}, ET.fromstring(f"<testsuite>{report}</testsuite>"))


def native_case_count(name, data):
    """Count selected Wycheproof records once, across all native backends."""
    if name.startswith("ecdsa_"):
        curves = wycheproof.ECDSA_STANDARD.keys() | wycheproof.ECDSA_EXTENDED.keys()
        return sum(len(group["tests"]) for group in data["testGroups"]
                   if group["publicKey"]["curve"] in curves)
    if name == "primality_test.json":
        records, *_ = wycheproof.primality_records(data)
        return len(records.splitlines())
    # Use the readers' parameter filters, including groups with no usable cases.
    for prefix, select in (("rsa_oaep_", wycheproof.oaep_records),
                           ("rsa_pkcs1_", wycheproof.rsa_generation_records),
                           ("rsa_", wycheproof.rsa_signature_records)):
        if name.startswith(prefix):
            records, _ = select(data, Counter())
            return len(records.splitlines())
    return data["numberOfTests"]


class Manifests(unittest.TestCase):
    def check_documented(self, document, phrase):
        text = (PROJECT / document).read_text(encoding="utf-8")
        self.assertTrue(phrase in " ".join(text.split()), f"Update {document} to include {phrase!r}")

    def test_every_vector_file_is_covered(self):
        covered = set()
        for manifest in VECTORS.rglob("SHA256SUMS"):
            root = manifest.parent
            covered.update((root / name).resolve() for _, name in manifest_entries(manifest))
        present = {path.resolve() for path in VECTORS.rglob("*")
                   if path.is_file() and path.name not in UNLISTED}
        self.assertEqual(sorted(map(str, present - covered)), [],
                         "vector files missing from every manifest")
        total = sum(path.stat().st_size for path in covered)
        folders = {path.relative_to(VECTORS).parts[0] for path in covered}
        self.assertEqual(folders, set(full_replay.REPLAYS))
        self.assertEqual((len(covered), total), (6158, 193480340))

    def test_manifest_directories_have_readmes(self):
        missing = [str(manifest.parent.relative_to(VECTORS))
                   for manifest in VECTORS.rglob("SHA256SUMS")
                   if not (manifest.parent / "README.md").is_file()]
        self.assertEqual(missing, [])

    def test_listed_files_match(self):
        for manifest in sorted(VECTORS.rglob("SHA256SUMS")):
            root = manifest.parent
            listed = set()
            for digest, name in manifest_entries(manifest):
                path = (root / name).resolve()
                with self.subTest(file=str(path.relative_to(VECTORS))):
                    self.assertTrue(path.is_relative_to(root.resolve()), "entry escapes its directory")
                    self.assertTrue(path.is_file(), "listed file is missing")
                    self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
                listed.add(path)
            present = {path.resolve() for path in root.rglob("*")
                       if path.is_file() and path.name not in UNLISTED}
            with self.subTest(manifest=str(manifest.relative_to(VECTORS))):
                self.assertEqual(sorted(map(str, present - listed)), [], "files missing from the manifest")

    def test_wycheproof_contains_only_exercised_documents(self):
        root = VECTORS / "wycheproof"
        documents = {path.name for path in (root / "testvectors_v1").glob("*.json")}
        self.assertEqual(len(documents), 179)
        self.assertEqual(documents, supported_vector_names(documents))
        referenced = set()
        outcomes = Counter()
        selected = 0
        for name in documents:
            data = json.loads((root / "testvectors_v1" / name).read_bytes())
            referenced.add(data["schema"])
            cases = [case for group in data["testGroups"] for case in group["tests"]]
            self.assertEqual(len(cases), data["numberOfTests"], name)
            outcomes.update(case["result"] for case in cases)
            selected += native_case_count(name, data)
        self.assertEqual(outcomes, {"valid": 24489, "invalid": 27164, "acceptable": 1495})
        for document in ("README.md", "docs/verification.md"):
            self.check_documented(document, f"{selected:,} Wycheproof cases")
        self.check_documented("docs/verification.md", f"{sum(outcomes.values()):,} source records")
        schemas = {path.name for path in (root / "schemas").glob("*.json")}
        self.assertEqual(schemas, referenced)


if __name__ == "__main__":
    unittest.main()
