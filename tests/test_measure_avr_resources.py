# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Keep descriptor calls visible to the AVR stack budget check."""
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "tools/measure_avr_resources.py"
spec = importlib.util.spec_from_file_location("measure_avr_resources", SCRIPT)
resources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resources)


class LinkedImages(unittest.TestCase):
    def test_sbox_tables_follow_the_selected_backend(self):
        fast = {f"SP{i}" for i in range(1, 9)}
        algebraic = {"des_sbox_anf", "des_sbox_output_masks"}
        for profile, expected, unwanted in [
            ("des_constant_time", algebraic, fast),
            ("des_fast", fast, algebraic),
            ("aes_ctr", set(), {"sbox", "rsbox", "sbox_ready", "TC_AES_init_sbox"}),
        ]:
            with self.subTest(profile=profile):
                resources.check_sbox_tables(profile, expected)
                for symbol in unwanted:
                    with self.assertRaisesRegex(RuntimeError, symbol):
                        resources.check_sbox_tables(profile, expected | {symbol})
                for symbol in expected:
                    with self.assertRaisesRegex(RuntimeError, symbol):
                        resources.check_sbox_tables(profile, expected - {symbol})

    def test_keep_the_measured_elf_only(self):
        def measure(directory, *args):
            (directory / "profile.elf").write_bytes(b"linked")
            (directory / "main.o").write_bytes(b"object")
            return {"flash": 6}

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "linked"
            with patch.object(resources, "PROFILES", {"probe": ({}, "", "main")}), \
                    patch.object(resources, "run", return_value="avr-gcc (GCC) 16.1.0"), \
                    patch.object(resources, "measure", side_effect=measure), \
                    patch("sys.argv", ["measure", "--elf-dir", str(output)]), \
                    patch("sys.stdout", new_callable=io.StringIO):
                resources.main()
            self.assertEqual(list(output.iterdir()), [output / "probe.elf"])
            self.assertEqual((output / "probe.elf").read_bytes(), b"linked")


class DescriptorCallbacks(unittest.TestCase):
    def test_current_block_descriptors_are_accounted_for(self):
        self.assertEqual(resources.block_cipher_callbacks(),
                         {"tc_aes_block_encrypt", "tc_aes_block_decrypt",
                          "tc_des_block_encrypt", "tc_des_block_decrypt"})

    def test_new_block_callback_requires_stack_model_update(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "src"
            source.mkdir()
            (source / "block.h").write_text(
                "tc_block_cipher a = {16, key, tc_aes_block_encrypt, tc_aes_block_decrypt};\n"
                "tc_block_cipher b = {8, key, tc_des_block_encrypt, tc_des_block_decrypt};\n"
                "tc_block_cipher c = {16, key, tc_new_block_encrypt, NULL};\n")
            with patch.object(resources, "ROOT", Path(temporary)):
                with self.assertRaisesRegex(RuntimeError, "callbacks changed"):
                    resources.block_cipher_callbacks()


class PIVSecurityTable(unittest.TestCase):
    def test_current_table_members_are_positional(self):
        self.assertEqual(resources.piv_security_callbacks(),
                         {0: {"sm_protect"}, 1: {"sm_unbind"}, 2: {"sm_unprotect"}})
        self.assertEqual(resources.PIV_SECURITY_SITES,
                         {"wire_prepare": 0, "tc_piv_link_unbind": 1,
                          "tc_piv_link_exchange_complete": 2})

    def test_each_site_reaches_only_its_member(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "src"
            source.mkdir()
            (source / "table.c").write_text(
                "const struct tc_piv_link_security a = {send_a, drop_a};\n"
                "const struct tc_piv_link_security b = {send_b, drop_b};\n")
            with patch.object(resources, "ROOT", Path(temporary)):
                self.assertEqual(resources.piv_security_callbacks(),
                                 {0: {"send_a", "send_b"}, 1: {"drop_a", "drop_b"}})

    def test_only_linked_tables_supply_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "src"
            source.mkdir()
            (source / "table.c").write_text(
                "const struct tc_piv_link_security a = {send_a, drop_a};\n"
                "const struct tc_piv_link_security b = {send_b, drop_b};\n")
            with patch.object(resources, "ROOT", Path(temporary)):
                self.assertEqual(resources.piv_security_callbacks({"a", "send_a", "drop_a"}),
                                 {0: {"send_a"}, 1: {"drop_a"}})
                self.assertEqual(resources.piv_security_callbacks({"send_b"}), {})

    def test_linked_table_with_unlinked_member_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "src"
            source.mkdir()
            (source / "table.c").write_text(
                "const struct tc_piv_link_security a = {.send = send_a, .drop = drop_a};\n")
            with patch.object(resources, "ROOT", Path(temporary)):
                with self.assertRaisesRegex(RuntimeError, "PIV security table member"):
                    resources.piv_security_callbacks({"a", "send_a", "drop_a"})


class ProfileBudgets(unittest.TestCase):
    def test_every_profile_has_a_budget(self):
        budgets = resources.json.loads(
            (SCRIPT.parents[1] / "tests/budgets/avr.json").read_text())
        self.assertEqual(set(budgets["profiles"]), set(resources.PROFILES))

    def test_card_profiles_record_their_storage(self):
        budgets = resources.json.loads(
            (SCRIPT.parents[1] / "tests/budgets/avr.json").read_text())["profiles"]
        self.assertIn("piv_link_bytes", budgets["apdu_piv_read"])
        self.assertIn("sm_framing_flash", budgets["piv_sm_cs2"])

    def test_budgets_name_the_measured_part(self):
        budgets = resources.json.loads(
            (SCRIPT.parents[1] / "tests/budgets/avr.json").read_text())["profiles"]
        for name, limits in budgets.items():
            self.assertEqual(limits.get("mcu", resources.DEFAULT_MCU),
                             resources.PROFILE_MCU.get(name, resources.DEFAULT_MCU), name)

    def test_check_rejects_a_budget_for_another_part(self):
        report = {"profiles": {"apdu_piv_read": {"mcu": "atmega328p", "flash": 10}}}
        budgets = {"profiles": {"apdu_piv_read": {"mcu": "atmega2560", "flash": 20}}}
        with self.assertRaisesRegex(SystemExit, "budget is for atmega2560, measured on atmega328p"):
            resources.check_budgets(report, budgets, io.StringIO())

    def test_check_enforces_relative_flash_savings(self):
        report = {"profiles": {
            "small": {"mcu": "atmega328p", "flash": 2500},
            "fast": {"mcu": "atmega328p", "flash": 4000},
        }}
        budgets = {
            "profiles": {"small": {"flash": 3000}, "fast": {"flash": 4500}},
            "comparisons": {"small_vs_fast": {
                "smaller": "small", "larger": "fast", "metric": "flash",
                "minimum_savings": 1536,
            }},
        }
        with self.assertRaisesRegex(SystemExit, "1500 byte savings is below 1536"):
            resources.check_budgets(report, budgets, io.StringIO())

        report["profiles"]["small"]["flash"] = 2400
        resources.check_budgets(report, budgets, io.StringIO())


class ToolchainVersion(unittest.TestCase):
    def test_version_is_read_from_the_banner(self):
        self.assertEqual(resources.compiler_version("avr-gcc (GCC) 7.3.0"), "7.3.0")
        self.assertEqual(
            resources.compiler_version("avr-gcc (Homebrew AVR GCC 9.5.0) 9.5.0"), "9.5.0")
        self.assertIsNone(resources.compiler_version("avr-gcc"))

    def test_budget_file_records_the_measuring_toolchain(self):
        budgets = resources.json.loads(
            (SCRIPT.parents[1] / "tests/budgets/avr.json").read_text())
        self.assertRegex(budgets["avr_gcc_version"], r"^\d+\.\d+\.\d+$")
        self.assertEqual(resources.major_version(budgets["avr_gcc_version"]),
                         resources.BUDGET_COMPILER_MAJOR)

    def test_tools_follow_the_environment_then_the_homebrew_keg(self):
        with tempfile.TemporaryDirectory() as temporary:
            keg = Path(temporary) / "bin/avr-gcc"
            keg.parent.mkdir()
            keg.touch()
            self.assertEqual(resources.toolchain({}, (Path(temporary) / "missing", keg)),
                             (str(keg), "avr-size", "avr-nm"))
            (keg.parent / "avr-size").touch()
            self.assertEqual(resources.toolchain({"AVR_NM": "nm"}, (keg,)),
                             (str(keg), str(keg.parent / "avr-size"), "nm"))
            self.assertEqual(resources.toolchain({"AVR_CC": "/t/bin/avr-gcc"}, (keg,)),
                             ("/t/bin/avr-gcc", "avr-size", "avr-nm"))
        self.assertEqual(resources.toolchain({}, ()), ("avr-gcc", "avr-size", "avr-nm"))

    @staticmethod
    def case(measuring, recorded, flash=10, limit=20):
        report = {"avr_gcc_version": measuring,
                  "profiles": {"aes_ctr": {"mcu": "atmega328p", "flash": flash}}}
        budgets = {"avr_gcc_version": recorded, "profiles": {"aes_ctr": {"flash": limit}}}
        return report, budgets

    def test_check_accepts_another_release_of_the_same_major(self):
        stream = io.StringIO()
        resources.check_budgets(*self.case("16.1.0", "16.2.0"), stream)
        self.assertIn("16.2.0", stream.getvalue())
        self.assertIn("16.1.0", stream.getvalue())
        with self.assertRaisesRegex(SystemExit, "aes_ctr flash: 10 exceeds 5"):
            resources.check_budgets(*self.case("16.1.0", "16.2.0", limit=5), io.StringIO())

    def test_check_rejects_another_major_unless_allowed(self):
        with self.assertRaisesRegex(SystemExit, "measured with avr-gcc 16.2.0, checking with "
                                                "avr-gcc 9.5.0; pass --allow-compiler-mismatch"):
            resources.check_budgets(*self.case("9.5.0", "16.2.0"), io.StringIO())
        with self.assertRaisesRegex(SystemExit, "checking with avr-gcc unknown"):
            resources.check_budgets(*self.case(None, "16.2.0"), io.StringIO())
        resources.check_budgets(*self.case("9.5.0", "16.2.0"), io.StringIO(), allow_mismatch=True)
        with self.assertRaisesRegex(SystemExit, "aes_ctr flash: 10 exceeds 5"):
            resources.check_budgets(*self.case("9.5.0", "16.2.0", limit=5), io.StringIO(),
                                    allow_mismatch=True)


class BudgetRefresh(unittest.TestCase):
    def test_budget_ceiling_rounds_up(self):
        self.assertEqual(resources.budget_ceiling("flash", 18380), 19000)
        self.assertEqual(resources.budget_ceiling("flash", 10000), 10300)
        self.assertEqual(resources.budget_ceiling("sm_framing_flash", 3601), 3800)
        self.assertEqual(resources.budget_ceiling("static_ram", 861), 950)
        self.assertEqual(resources.budget_ceiling("project_stack_estimate", 861), 1000)
        for metric in ("kdf_workspace_frame", "ecdsa_workspace_bytes", "piv_link_bytes",
                       "sm_workspace_bytes"):
            self.assertEqual(resources.budget_ceiling(metric, 1218), 1218)

    def test_write_budgets_keeps_mcu_and_description(self):
        report = {"avr_gcc_version": "16.2.0", "profiles": {
            "ecdsa_p256": {"mcu": "atmega2560", "flash": 18380, "static_ram": 1218,
                           "project_stack_estimate": 861, "ecdsa_workspace_bytes": 1218},
            "des_constant_time": {"mcu": "atmega328p", "flash": 3000},
            "des_fast": {"mcu": "atmega328p", "flash": 4700}}}
        budgets = {"avr_gcc_version": "7.3.0", "description": "kept",
                   "profiles": {"ecdsa_p256": {"mcu": "atmega2560", "flash": 1, "static_ram": 1,
                                               "project_stack_estimate": 1,
                                               "ecdsa_workspace_bytes": 1},
                                "des_constant_time": {"flash": 1}, "des_fast": {"flash": 1}},
                   "comparisons": {"des": {"smaller": "des_constant_time", "larger": "des_fast",
                                           "metric": "flash", "minimum_savings": 1}}}
        written = resources.write_budgets(report, budgets)
        self.assertEqual(written, {
            "avr_gcc_version": "16.2.0", "description": "kept",
            "profiles": {"ecdsa_p256": {"mcu": "atmega2560", "flash": 19000, "static_ram": 1340,
                                        "project_stack_estimate": 1000,
                                        "ecdsa_workspace_bytes": 1218},
                         "des_constant_time": {"flash": 3100}, "des_fast": {"flash": 4900}},
            "comparisons": {"des": {"smaller": "des_constant_time", "larger": "des_fast",
                                    "metric": "flash", "minimum_savings": 1664}}})
        resources.check_budgets(report, written, io.StringIO())

if __name__ == "__main__":
    unittest.main()
