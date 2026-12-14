# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the direct-source selector against CMake and the public configuration."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "select_sources.py"


class SourceSelectionTests(unittest.TestCase):
    def compile_config(self, folder, data, *, conflict=None):
        command = [os.environ.get("CC", "cc"), "-std=c99", "-fsyntax-only", "-Isrc", "-I", folder]
        # SCons consumes one layer of escaping before invoking the compiler.
        command.extend(f"-D{name}=" + value.replace(r'\"', '"') for name, value in data["cdefines"])
        if conflict:
            command.append(f"-D{conflict}")
        return subprocess.run([*command, "-x", "c", "-"], text=True, cwd=ROOT,
                              input="#include <tiny_crypto/config.h>\n",
                              capture_output=True)

    def test_flipper_manifest_must_match_generated_header(self):
        helper = {"Lib": dict}
        exec((ROOT / "ports/flipper/tc_flipper.fam").read_text(), helper)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run([sys.executable, TOOL, "--output-dir", folder],
                           check=True, stdout=subprocess.PIPE)
            _, library = helper["tiny_crypto"](root)
            self.assertEqual(library["sources"], ["src/common.c"])
            manifest = root / "manifest.json"
            data = json.loads(manifest.read_text())
            for sources in ([], ["src/common.c", "src/aes.c"]):
                with self.subTest(sources=sources):
                    manifest.write_text(json.dumps(dict(data, sources=sources), indent=2,
                                                   sort_keys=True) + "\n")
                    with self.assertRaisesRegex(ValueError, "manifest mismatch"):
                        helper["tiny_crypto"](root)

    def test_none_and_custom(self):
        with tempfile.TemporaryDirectory() as folder:
            command = [sys.executable, TOOL, "--output-dir", folder]
            subprocess.run(command, check=True, stdout=subprocess.PIPE)
            manifest = Path(folder) / "manifest.json"
            data = json.loads(manifest.read_text())
            self.assertEqual(data["sources"], ["src/common.c"])
            self.assertEqual(data["defines"]["TC_ENABLE_AES"], 0)
            self.assertEqual(data["defines"]["TC_ENABLE_SHA256"], 0)
            defaults = {"TC_DRBG_MAX_ENTROPY_BYTES": 64, "TC_MIN_TAG_LEN": 8,
                        "TC_HMAC_MIN_TAG_LEN": 16, "TC_ECDSA_SIGN_VERIFY": 1, "TC_AES_CAVP": 0,
                        "TC_PIV_CITE_TEST_OIDS": 0}
            for name, value in defaults.items():
                self.assertEqual(data["defines"][name], value)
            original = data
            result = self.compile_config(folder, data)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = self.compile_config(folder, data, conflict="TC_ENABLE_AES=1")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("TC_ENABLE_AES", result.stderr)
            subprocess.run([*command, "--define", "TC_ENABLE_BLAKE2=ON",
                            "--define", "TC_DRBG_MAX_ENTROPY_BYTES=80",
                            "--define", "TC_MIN_TAG_LEN=12", "--define", "TC_HMAC_MIN_TAG_LEN=18",
                            "--define", "TC_ECDSA_SIGN_VERIFY=OFF",
                            "--define", "TC_ENABLE_PIV_OIDS=ON",
                            "--define", "TC_PIV_CITE_TEST_OIDS=ON"],
                           check=True, stdout=subprocess.PIPE)
            data = json.loads(manifest.read_text())
            self.assertIn("src/blake2.c", data["sources"])
            self.assertEqual(data["defines"]["TC_ENABLE_BLAKE2"], 1)
            self.assertEqual(data["defines"]["TC_DRBG_MAX_ENTROPY_BYTES"], 80)
            self.assertEqual(data["defines"]["TC_MIN_TAG_LEN"], 12)
            self.assertEqual(data["defines"]["TC_HMAC_MIN_TAG_LEN"], 18)
            self.assertEqual(data["defines"]["TC_ECDSA_SIGN_VERIFY"], 0)
            self.assertEqual(data["defines"]["TC_PIV_CITE_TEST_OIDS"], 1)
            result = self.compile_config(folder, data)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name, value in defaults.items():
                with self.subTest(name=name):
                    conflict = f"{name}={1 if name == 'TC_AES_CAVP' else value}"
                    result = self.compile_config(folder, data, conflict=conflict)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(name + " mismatch", result.stderr)
            self.assertEqual(data["sources"], (Path(folder) / "sources.txt").read_text().splitlines())

            self.assertNotEqual(data["cdefines"], original["cdefines"])
            result = self.compile_config(folder, original)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("fingerprint", result.stderr.lower())

    def test_unknown_and_inconsistent_requests_fail(self):
        with tempfile.TemporaryDirectory() as folder:
            for request in ("TC_BAD_OPTION=1", "TC_ENABLE_HMAC=1", "TC_EC_ENABLE_P256=ON",
                            "TC_AES_CAVP=ON", "TC_DRBG_MAX_ENTROPY_BYTES=048"):
                with self.subTest(request=request):
                    result = subprocess.run([sys.executable, TOOL, "--output-dir", folder,
                                             "--define", request], capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((Path(folder) / "manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
