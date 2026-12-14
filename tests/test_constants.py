# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check generated constant coverage against the installed public interface."""
import unittest

from bindings import constants


class ConstantTests(unittest.TestCase):
    def test_fixed_macro_dependencies(self):
        source = """
# define TC_FIXED 3u
#define TC_PAD(n) ((size_t)(n) + TC_FIXED)
#define TC_SIZE \\
   TC_PAD(10u)
#define TC_SELECTOR (TC_SIZE + TC_ENUM)
#define TC_PROFILE_SIZE TC_PAD(TC_CONFIG)
#define TC_WORDS (sizeof(size_t))
#if SWITCH
#define TC_WIDTH 32
#else
#define TC_WIDTH 16
#endif
"""
        self.assertEqual(constants.fixed_macros(constants.macros([source]), {"TC_ENUM"}),
                         {"TC_FIXED", "TC_SIZE", "TC_SELECTOR"})

    def test_profile_boundaries(self):
        values = constants.native()
        self.assertEqual(values["TC_PIV_DISCOVERY_RESPONSE_BYTES"], 53)
        self.assertEqual(values["TC_PIV_SM_KEY_RESPONSE_BYTES"], 326)
        for name in ("TC_KEY_CHALLENGE_MAX_INPUT_BYTES", "TC_AES_KEYLEN",
                     "TC_PIV_KEY_PROOF_REQUEST_BYTES", "TC_TLV_HEADER_BYTES"):
            self.assertNotIn(name, values)

    def test_unreviewed_size(self):
        values = {"TC_" + name for names in constants.PROFILE_VALUES.values() for name in names.split()}
        with self.assertRaisesRegex(ValueError, "TC_NEW_CONFIG_SIZE"):
            constants.verify_profile_values(values | {"TC_NEW_CONFIG_SIZE"})

    def test_removed_constant(self):
        for path, text in constants.render():
            with self.subTest(path=path):
                constants.verify(path, text, text)
                changed = "\n".join(line for line in text.splitlines()
                                    if "DISCOVERY_RESPONSE_BYTES" not in line.upper()
                                    and "DiscoveryResponseBytes" not in line) + "\n"
                with self.assertRaisesRegex(ValueError, "DISCOVERY_RESPONSE_BYTES|DiscoveryResponseBytes"):
                    constants.verify(path, text, changed)


if __name__ == "__main__":
    unittest.main()
