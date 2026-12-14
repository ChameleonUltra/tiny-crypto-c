# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify that changes exercise all affected consumers before commit."""
from pathlib import Path
import sys
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import check_changes as checks
from ffi import matrix


class AttributionTests(unittest.TestCase):
    human = "Developer <dev@example.org>"
    disclosure = "Change\n\nAI assistance: OpenAI Codex (GPT-6)"

    def test_disclosure_and_human_coauthor(self):
        checks.check_attribution(self.human, self.human,
                                 self.disclosure + "\nCo-authored-by: " + self.human)

    def test_tool_identities(self):
        for value in ("OpenAI Codex <other@example.org>", "Other <CODEX@openai.com>",
                      "codex[bot] <bot@example.org>"):
            for role in ("author", "committer", "co-author"):
                with self.subTest(value=value, role=role), self.assertRaisesRegex(SystemExit, role):
                    checks.check_attribution(
                        value if role == "author" else self.human,
                        value if role == "committer" else self.human,
                        self.disclosure + ("\ncO-Authored-By: " + value if role == "co-author" else ""),
                    )

    def test_history_includes_non_tip_commits(self):
        record = "a" * 40 + "\0" + self.human + "\0" + self.human + "\0" + self.disclosure + "\0"
        older = record.replace("a" * 40, "b" * 40).replace(self.human, "Codex <bot@example.org>", 1)
        with self.assertRaisesRegex(SystemExit, "bbbbbbbb"):
            checks.check_records(record + older)


class SelectionTests(unittest.TestCase):
    def commands(self, *paths):
        with patch.object(checks, "run") as run:
            checks.test(paths, "build-local")
        return [call.args for call in run.call_args_list]

    def test_focused_run_leaves_suite_coverage_to_the_suite(self):
        commands = self.commands("ffi/x509_trust_anchor.c")
        focused, = [args for args in commands if args[0] == "ctest"]
        self.assertIn("-R", focused)
        self.assertIn("-FC", focused)
        self.assertEqual(focused[focused.index("-FC") + 1], "^null_guard$")
        self.assertIn("--no-tests=error", focused)

    def test_matrix_configuration(self):
        with TemporaryDirectory() as directory:
            build = Path(directory)
            self.assertFalse(matrix.configured(build, ["-DFEATURE=ON"]))
            (build / "CMakeCache.txt").write_text(
                f"CMAKE_HOME_DIRECTORY:INTERNAL={Path.cwd()}\nFEATURE:BOOL=ON\n")
            (build / "cmake_install.cmake").touch()
            self.assertTrue(matrix.configured(build, ["-DFEATURE=ON"]))
            self.assertFalse(matrix.configured(build, ["-DFEATURE=OFF"]))
            self.assertFalse(matrix.configured(build, ["-DMISSING=ON"]))

    def test_abi_only(self):
        for path in ("tests/ffi/smoke.py", "bindings/python/tiny_crypto.py",
                     "bindings/dotnet/Mac.cs", "bindings/rust/ffi.rs", "bindings/rust/twic_ccl.rs"):
            with self.subTest(path=path):
                self.assertEqual(self.commands(path), [
                    (sys.executable, "tests/ffi/matrix.py", "--build-dir", "build-local-ffi")])

    def test_native_list_and_tlv_consumers(self):
        for path in ("src/cms.c", "src/cms_collections.c", "src/tiny_crypto/cms.h",
                     "src/lds.c", "src/lds_internal.h", "src/tiny_crypto/lds.h",
                     "src/fascn.c", "src/tiny_crypto/fascn.h", "src/piv_chuid.c",
                     "src/tiny_crypto/piv_chuid.h", "src/piv_security.c", "src/tiny_crypto/piv_security.h",
                     "src/twic_ccl.c", "src/tiny_crypto/twic_ccl.h", "src/tlv.c",
                     "src/tlv_write.c", "src/tiny_crypto/tlv.h"):
            with self.subTest(path=path):
                commands = self.commands(path)
                self.assertEqual(sum("tests/ffi/matrix.py" in command for command in commands), 1)
                self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
                self.assertTrue(any("--workspace" in command for command in commands))

    def test_runtime_examples(self):
        for path in ("examples/aes_ctr.cpp", "examples/AESCTR/AESCTR.ino",
                     "tests/cpp/aes_ctr_sketch.cpp"):
            with self.subTest(path=path):
                commands = self.commands(path)
                build = next(command for command in commands if "--target" in command)
                for suffix in ("", "_runtime_sbox", "_runtime_words", "_sketch_runtime_sbox",
                               "_sketch_runtime_words"):
                    self.assertIn("test_example_aes_ctr" + suffix, build)
                self.assertFalse(any("cargo" in command for command in commands))

    def test_piv_sm_consumers(self):
        for path in ("src/piv_sm_message.c", "src/tiny_crypto/piv_sm.h", "ffi/piv_sm.c", "tests/ffi/piv_sm.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                if path.startswith("src/"):
                    self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
                else:
                    for suffix in ("", "-cs2", "-cs7"):
                        self.assertTrue(any("test_ffi_piv_sm" + suffix in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 not path.startswith("tests/"))

    def test_ccl_consumers(self):
        for name in ("twic_ccl", "twic_ccl_store", "twic_ccl_index"):
            commands = self.commands(f"ffi/{name}.c")
            self.assertTrue(any("test_ffi_twic_ccl" in command for command in commands))
            self.assertTrue(any("tests/ffi/matrix.py" in command for command in commands))

    def test_tlv_consumers(self):
        for path in ("src/tlv_walk.c", "src/tiny_crypto/tlv.h", "ffi/tlv.c", "tests/ffi/tlv.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                if path.startswith("src/"):
                    self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
                else:
                    self.assertTrue(any("test_ffi_tlv" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 not path.startswith("tests/"))

    def test_eac_consumers(self):
        for path in ("ffi/eac_cvc.c", "tests/ffi/eac_cvc.c", "src/eac_cvc.c", "src/tiny_crypto/eac_cvc.h"):
            with self.subTest(path=path):
                commands = self.commands(path)
                if not path.startswith("src/"):
                    self.assertTrue(any("test_ffi_eac_cvc" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 not path.startswith("tests/"))

    def test_piv_biometric_consumers(self):
        for path in ("ffi/piv_biometric.c", "tests/ffi/piv_biometric.c", "src/piv_cbeff.c",
                     "src/piv_biometric.c", "src/twic_object_rules.c", "src/tiny_crypto/piv_cbeff.h",
                     "src/tiny_crypto/piv_biometric.h"):
            with self.subTest(path=path):
                commands = self.commands(path)
                if not path.startswith("src/"):
                    self.assertTrue(any("test_ffi_piv_biometric" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 not path.startswith("tests/"))

    def test_piv_object_consumers(self):
        for path in ("src/piv_certificate.c", "src/piv_certificate_decode.c", "src/tiny_crypto/piv_certificate.h",
                     "src/piv_oid.c", "src/twic_oid.c", "src/tiny_crypto/piv_oid.h",
                     "src/piv_printed.c", "src/twic_printed.c", "src/piv_discovery.c",
                     "src/twic_discovery.c", "src/piv_catalog.c", "src/twic_catalog.c", "src/piv_ccc.c",
                     "src/piv_key_history.c", "src/piv_bit_group.c", "src/tiny_crypto/piv_catalog.h",
                     "src/tiny_crypto/piv_card_objects.h", "ffi/piv_objects.c", "ffi/card_internal.h",
                     "tests/ffi/piv_objects.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                if path.startswith("src/"):
                    self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
                else:
                    self.assertTrue(any("test_ffi_piv_objects" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 not path.startswith("tests/"))

    def test_x509_reader_consumers(self):
        for module in ("x509_trust_anchor", "x509_ocsp", "x509_crl"):
            paths = [f"src/{module}.c", f"src/tiny_crypto/{module}.h", f"ffi/{module}.c",
                     "ffi/x509_internal.h", "ffi/parse_internal.h", f"tests/ffi/{module}.c"]
            if module == "x509_crl":
                paths.append("src/x509_crl_extensions.c")
            for path in paths:
                with self.subTest(path=path, module=module):
                    commands = self.commands(path)
                    if not path.startswith("src/"):
                        self.assertTrue(any(f"test_ffi_{module}" in command for command in commands))
                    self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                     not path.startswith("tests/"))

    def test_x509_extension_consumers(self):
        for path in ("src/x509_ext.c", "src/x509.c", "src/tiny_crypto/x509.h", "src/tiny_crypto/config_readers.h",
                     "ffi/x509_extensions.c", "ffi/x509_lists.c", "tests/ffi/x509_extensions.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                if path.startswith("src/"):
                    self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
                else:
                    self.assertTrue(any("test_ffi_x509_extensions" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 not path.startswith("tests/"))

    def test_rsa_ffi_consumers(self):
        for path in ("ffi/rsa.c", "tests/ffi/rsa.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                self.assertTrue(any("test_ffi_rsa" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 path == "ffi/rsa.c")

    def test_x509_check_consumers(self):
        for path in ("src/x509_name.c", "src/x509_name_constraints.c", "src/x509_time.c",
                     "ffi/x509_checks.c", "ffi/x509_internal.h", "tests/ffi/x509_checks.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                if path.startswith("src/"):
                    self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
                else:
                    self.assertTrue(any("test_ffi_x509_checks" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 not path.startswith("tests/"))

    def test_kdf_consumers(self):
        for path in ("src/hkdf.c", "src/tiny_crypto/hkdf.h", "src/sskdf.c",
                     "src/tiny_crypto/sskdf.h", "src/kdf.c", "src/tiny_crypto/kdf.h",
                     "ffi/hkdf.c", "tests/ffi/hkdf.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                if path.startswith("src/"):
                    self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
                else:
                    self.assertTrue(any("test_ffi_hkdf" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 not path.startswith("tests/"))

    def test_x509_store_consumers(self):
        for path in ("ffi/x509_store.c", "ffi/internal_ffi.h", "ffi/tiny_crypto/ffi.h",
                     "tests/ffi/x509_store.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                self.assertTrue(any("test_ffi_x509_store" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 path.startswith("ffi/"))

    def test_ec_host_consumers(self):
        for path in ("ffi/ec.c", "ffi/ec_ffi_internal.h", "ffi/internal_ffi.h",
                     "ffi/tiny_crypto/ffi.h", "tests/ffi/ec.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                self.assertTrue(any("test_ffi_ec" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 path.startswith("ffi/"))

    def test_ffi_unit_consumers(self):
        for path in ("ffi/cipher.c", "ffi/hash.c", "ffi/mac.c", "ffi/stream.c", "ffi/stream_algorithms.inc",
                     "ffi/digest_algorithms.inc",
                     "ffi/internal_ffi.h", "ffi/mac_internal.h", "ffi/tiny_crypto/ffi.h",
                     "tests/ffi/results.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                self.assertTrue(any("test_ffi_results" in command for command in commands))
                self.assertFalse(any("cargo" in command for command in commands))
                self.assertEqual(any("tests/ffi/matrix.py" in command for command in commands),
                                 path.startswith("ffi/"))

    def test_scp_consumers(self):
        commands = self.commands("tests/scp/x509_critical.c", "src/scp03.c")
        build = next(command for command in commands if "--target" in command)
        # An unqualified --parallel overrides the caller's CMake job limit.
        self.assertNotIn("--parallel", build)
        for target in ("test_x509_scp11_critical", "test_scp03_exchange_example",
                       "test_scp03_exchange_runtime_sbox", "test_cpp_scp_tdea"):
            self.assertIn(target, build)

    def test_cipher_and_mac_consumers(self):
        for path in ("src/kmac.c", "src/kmac_internal.h", "src/des_mac.c",
                     "src/des_iso9797_internal.h", "src/tiny_crypto/kmac.h", "src/aes_modes.c",
                     "src/block_modes.c", "src/des_modes.c", "src/tiny_crypto/aes_dynamic.h"):
            with self.subTest(path=path):
                commands = self.commands(path)
                self.assertEqual(sum("tests/ffi/matrix.py" in command for command in commands), 1)
                self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
                self.assertTrue(any("--workspace" in command for command in commands))

    def test_scp_primitive_consumers(self):
        for path in ("bindings/rust/safe/src/scp03/primitives.rs",
                     "bindings/rust/safe/tests/scp03_primitives.rs"):
            with self.subTest(path=path):
                commands = self.commands(path)
                self.assertTrue(any("scp03_primitives" in command for command in commands))

    def test_scp_host_abi(self):
        for path in ("src/scp_tdea.c", "src/tiny_crypto/scp.h", "src/scp11.c"):
            with self.subTest(path=path):
                commands = self.commands(path)
                self.assertTrue(any("tests/ffi/matrix.py" in command for command in commands))
        commands = self.commands("src/tiny_crypto/scp_tdea.hpp")
        self.assertTrue(any("test_cpp_scp_tdea" in command for command in commands))
        self.assertFalse(any("tests/ffi/matrix.py" in command for command in commands))

    def test_mixed(self):
        commands = self.commands("ffi/aead.c", "src/aes.c")
        self.assertEqual(sum("tests/ffi/matrix.py" in command for command in commands), 1)
        self.assertTrue(any(command[:2] == ("make", "test") for command in commands))
        self.assertTrue(any("--workspace" in command for command in commands))

    def test_safe_rust(self):
        commands = self.commands("bindings/rust/safe/src/rsa.rs")
        self.assertFalse(any("tests/ffi/matrix.py" in command for command in commands))
        self.assertTrue(any("--workspace" in command for command in commands))


if __name__ == "__main__":
    unittest.main()
