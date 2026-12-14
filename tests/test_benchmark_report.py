# SPDX-License-Identifier: GPL-2.0-or-later
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import benchmark_report as report


class ResourceTests(unittest.TestCase):
    def test_cortex_m4_costs_cover_every_mode(self):
        import sbox_benchmark
        counts = {cipher: {mode: 100 for mode in modes}
                  for cipher, modes in sbox_benchmark.MODES.items()}
        rows = sbox_benchmark.rows(counts)
        self.assertEqual(len(rows), 7)
        for cipher, modes in sbox_benchmark.MODES.items():
            for mode in modes:
                option = f"`-DTINY_CRYPTO_{cipher}_SBOX_MODE={mode}`"
                self.assertEqual(sum(option in row for row in rows), 1, option)
        self.assertIn("## Speed by S-box mode", report.render(self.fixture()))
        for invalid in (0, -1, True, 1.5, 100.0, None, 1 << 64):
            counts["AES"]["runtime-words"] = invalid
            with self.assertRaises(ValueError):
                sbox_benchmark.rows(counts)
        del counts["AES"]["runtime-words"]
        with self.assertRaises(ValueError):
            sbox_benchmark.rows(counts)

    def test_stack_frame_bounds(self):
        self.assertEqual(report.stack_frame_size("x.c:1:1:f\t32\tstatic"), 32)
        self.assertEqual(report.stack_frame_size("x.c:1:1:f\t48\tdynamic,bounded"), 48)
        for line in ("x.c:1:1:f\t32\tdynamic", "x.c:1:1:f\t32\tunknown",
                     "x.c:1:1:f\t-1\tstatic", "x.c:1:1:f\tNaN\tstatic", "garbage"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                report.stack_frame_size(line)

    def test_pico_options_follow_the_registry(self):
        """Every benchmark definition maps to a registered CMake option."""
        import feature_registry
        for name, _, flags in report.FEATURES + report.RP2350_FEATURES:
            for macro, value in report.definitions(flags).items():
                with self.subTest(case=name, macro=macro):
                    definition = feature_registry.cmake_definition(macro, value)
                    self.assertTrue(definition.startswith("-DTINY_CRYPTO_" + macro[3:] + "="))
        self.assertEqual(feature_registry.cmake_definition("TC_AES_GCM_GHASH_MODE", "1"),
                         "-DTINY_CRYPTO_AES_GCM_GHASH_MODE=bitwise")
        self.assertEqual(feature_registry.cmake_definition("TC_AES_ENABLE_CBC", "0"),
                         "-DTINY_CRYPTO_AES_ENABLE_CBC=OFF")
        for macro, value in (("TC_AES_GCM_GHASH_MODE", "9"), ("TC_AES_ENABLE_CBC", "2")):
            with self.assertRaises(ValueError):
                feature_registry.cmake_definition(macro, value)
        with self.assertRaises(KeyError):
            feature_registry.cmake_definition("TC_NOT_A_FEATURE", "1")

    def test_uno_library_excludes_build_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            (root / "src/example.c").write_text("int example;\n")
            (root / "library.json").write_text('{"name": "tiny-crypto-c"}')
            build = root / "build/uno"
            build.mkdir(parents=True)
            (build / "pio").mkdir()
            (build / "pio/platformio.ini").write_text("[env:uno]\nbuild_flags = -DSTALE=1\n")

            def run(command):
                if command[0] == "pio":
                    project = Path(command[command.index("--build-dir") + 1])
                    self.assertNotEqual(project, build / "pio")
                    self.assertFalse((project / "platformio.ini").exists())
                    self.assertIn("--project-option=build_flags=-DTC_ENABLE_PIV_CHUID=1", command)
                    library = Path(command[2].removeprefix("--lib="))
                    self.assertEqual(sorted(p.name for p in library.iterdir()),
                                     ["library.json", "src"])
                    self.assertTrue((library / "src/example.c").is_file())
                    self.assertNotEqual(library, root)
                    return "framework-arduino-avr @ 5.2.0\ntoolchain-atmelavr @ 1.70300.191015"
                return ("  0 .text 00000010 00000000 00000000 00001000 2**2\n"
                        "                  CONTENTS, ALLOC, LOAD, READONLY, CODE\n")

            with patch.object(report, "ROOT", root), patch.object(report, "run", side_effect=run):
                self.assertEqual(report.measure_uno(build, "", "-DTC_ENABLE_PIV_CHUID=1")["flash"], 16)

    def section(self, name, size, vma, lma, load=True):
        return dict(name=name, size=size, vma=vma, lma=lma,
                    flags={"ALLOC", "LOAD"} if load else {"ALLOC"})

    def test_sections(self):
        sections = report.sections_from_objdump(
            "  0 .text 00000010 10000000 10000000 00001000 2**2\n"
            "                  CONTENTS, ALLOC, LOAD, READONLY, CODE\n"
            "  1 .data 00000004 20000000 10000020 00002000 2**2\n"
            "                  CONTENTS, ALLOC, LOAD, DATA\n"
            "  2 .bss 00000008 20000004 20000004 00002004 2**2\n"
            "                  ALLOC\n")
        metrics = report.account(sections, "pico2")
        self.assertEqual(metrics["flash"], 36)  # Includes load-image alignment.
        self.assertEqual(metrics["static_ram"], 12)
        self.assertEqual(metrics["flash_percent"], 100 * 36 / 4194304)
        for bad in ("", "garbage", "  0 .text bad\n ALLOC\n"):
            with self.assertRaises(ValueError):
                report.sections_from_objdump(bad)

    def test_reserved_and_capacity(self):
        sections = [self.section(".text", 100, 0x10000000, 0x10000000),
                    self.section(".data", 8, 0x20000000, 0x10000064),
                    self.section(".stack_dummy", 2048, 0x20080000, 0, False),
                    self.section(".heap", 2048, 0x20000008, 0, False)]
        actual = report.account(sections, "pico2")
        self.assertEqual(actual["static_ram"], 8)
        self.assertEqual(actual["reserved_stack"], 2048)
        self.assertEqual(actual["reserved_heap"], 2048)
        sections[0]["size"] = 4194305
        with self.assertRaises(ValueError):
            report.account(sections, "pico2")
        with self.assertRaises(ValueError):
            report.account([], "pico2")
        with self.assertRaises(ValueError):
            report.account([self.section(".text", 10, 0x10400000, 0x10400000)], "pico2")
        with self.assertRaises(ValueError):
            report.account([self.section(".text", 32257, 0, 0)], "uno")

    def fixture(self):
        data = {"schema": 5, "boards": {}}
        for board in report.CAPACITIES:
            cap = report.CAPACITIES[board]
            rows = [dict(feature=n, definitions=report.definitions(f), flash=100,
                         static_ram=20, reserved_stack=0, reserved_heap=0,
                         flash_percent=10000 / cap["flash"],
                         static_ram_percent=2000 / cap["ram"])
                    for n, _, f in report.features_for_board(board)]
            data["boards"][board] = dict(capacity=cap, toolchain="fixture",
                                         tlv=dict(reader=32, stream=64, frame=16, element=32, largest_stack_frame=96),
                                         pki=dict(certificate=128, public_key=64, chuid=32, cvc=64,
                                                  eac_certificate=256, eac_key=128,
                                                  extension_slot=8, largest_stack_frame=128,
                                                  path_workspace=128, policy_node=24, policy_edge=8,
                                                  policy_expected=12, policy_mapping=16),
                                         optimization="-Os", rows=rows)
        return data

    def test_render_deterministic(self):
        data = self.fixture()
        text = report.render(data)
        self.assertEqual(text, report.render(json.loads(json.dumps(data, sort_keys=True))))
        self.assertIn("100 | 0.31% | 20 | 0.98%", text)
        self.assertNotIn("\r", text)
        self.assertTrue(text.endswith("\n"))
        for field in ("flash", "static_ram", "reserved_stack", "flash_percent"):
            bad = copy.deepcopy(data)
            del bad["boards"]["uno"]["rows"][0][field]
            with self.assertRaises((KeyError, ValueError)):
                report.render(bad)
        bad = copy.deepcopy(data)
        bad["boards"]["pico2"]["rows"].pop()
        with self.assertRaises(ValueError):
            report.render(bad)

    def test_pico_environment_defaults_to_the_checked_in_locations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sdk = root / "build-tools/pico-sdk"
            sdk.mkdir(parents=True)
            (sdk / "pico_sdk_init.cmake").touch()
            compiler = root / "core/packages/toolchain-gccarmnoneeabi/bin/arm-none-eabi-gcc"
            compiler.parent.mkdir(parents=True)
            compiler.touch()
            calls = []

            def fake_run(command, **kwargs):
                calls.append([str(x) for x in command])
                if command[-1] == "-dumpfullversion":
                    return "12.3.1\n"
                return report.SDK_REVISION + "\n" if "rev-parse" in command else ""

            environment = {"PLATFORMIO_CORE_DIR": str(root / "core"), "PICO_SDK_PATH": "",
                           "PICO_TOOLCHAIN_PATH": "", "CFLAGS": "-O3"}
            with patch.object(report, "ROOT", root), patch.object(report, "run", fake_run), \
                    patch.dict(report.os.environ, environment):
                toolchain, env = report.pico_environment()
            self.assertEqual(toolchain, compiler.parent)
            self.assertEqual(env["PICO_SDK_PATH"], str(sdk.resolve()))
            self.assertEqual(env["PICO_TOOLCHAIN_PATH"], str(compiler.parent.resolve()))
            self.assertNotIn("CFLAGS", env)
            self.assertIn([str(compiler), "-dumpfullversion"], calls)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["build-tools", "core"])
            with patch.object(report, "ROOT", root / "elsewhere"), \
                    patch.dict(report.os.environ, environment), \
                    self.assertRaisesRegex(ValueError, "build-tools/pico-sdk"):
                report.pico_environment()

    def test_check_is_read_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source, destination = directory / "report.json", directory / "document.md"
            source.write_text(json.dumps(self.fixture()))
            command = [sys.executable, str(ROOT / "tools/benchmark_report.py"),
                       "--input", str(source), "--output", str(destination),
                       "--build-dir", str(directory / "build")]
            subprocess.run(command, check=True)
            expected = destination.read_bytes()
            subprocess.run(command + ["--check"], check=True)
            destination.write_bytes(b"stale\n")
            result = subprocess.run(command + ["--check"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("-stale", result.stderr)
            self.assertIn("+# ", result.stderr)
            self.assertEqual(destination.read_bytes(), b"stale\n")
            self.assertEqual((directory / "build/benchmarks.md").read_bytes(), expected)

    def test_path_storage_required(self):
        for field in ("path_workspace", "policy_node", "policy_edge", "policy_expected", "policy_mapping"):
            for value in (0, -1, True, "16"):
                with self.subTest(field=field, value=value):
                    data = self.fixture()
                    data["boards"]["pico2"]["pki"][field] = value
                    with self.assertRaises(ValueError):
                        report.render(data)
            data = self.fixture()
            del data["boards"]["uno"]["pki"][field]
            with self.assertRaises(KeyError):
                report.render(data)
        data = self.fixture()
        data["schema"] = 4
        with self.assertRaises(ValueError):
            report.render(data)


if __name__ == "__main__":
    unittest.main()
