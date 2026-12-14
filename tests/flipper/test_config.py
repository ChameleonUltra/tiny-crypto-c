# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Direct-source configuration contracts for application, library and plugin builds."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ConfigTests(unittest.TestCase):
    def check_config(self, *defines, error=None):
        with tempfile.TemporaryDirectory() as build:
            root = Path(build)
            (root / "app.h").write_text(
                '#define TC_ENABLE_AES 0\n#define TC_CONFIG_FINGERPRINT 0x95ba123456781234ULL\n'
                '#define TC_USER_CONFIG_CHECK "check.h"\n')
            (root / "check.h").write_text(
                '#if TC_ENABLE_SHA256 != 1\n#error "unexpected SHA setting"\n#endif\n')
            result = subprocess.run(
                [os.environ.get("CC", "cc"), "-std=c99", "-Isrc", "-I", build, "-Werror",
                 *["-D" + item for item in defines], "-x", "c", "-fsyntax-only", "-"],
                input='#include <tiny_crypto/config.h>\n#if TC_ENABLE_AES\n#error "AES active"\n#endif\n',
                cwd=ROOT, capture_output=True, text=True)
            if error is None:
                self.assertEqual(result.returncode, 0, result.stderr)
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

    def test_config(self):
        header = 'TC_USER_CONFIG="app.h"'
        expected = "TC_EXPECTED_CONFIG_FINGERPRINT=0x95ba123456781234ULL"
        self.check_config(header)
        self.check_config(header, expected)
        self.check_config(expected, error="missing TC_CONFIG_FINGERPRINT")
        self.check_config(header, "TC_EXPECTED_CONFIG_FINGERPRINT=0x123456781234ULL",
                          error="configuration fingerprint mismatch")
        self.check_config(header, expected, "TC_ENABLE_SHA256=0", error="unexpected SHA setting")


if __name__ == "__main__":
    unittest.main()
