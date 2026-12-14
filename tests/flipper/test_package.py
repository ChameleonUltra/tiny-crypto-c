# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate the source-only package installed below a Flipper app."""

import json
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import select_sources  # noqa: E402
from stage_embedded_package import package_paths, stage  # noqa: E402


def members(folder):
    return {path.relative_to(folder): path.read_bytes() for path in folder.rglob("*")
            if path.is_file()}


class FlipperPackageTests(unittest.TestCase):
    def export(self, root):
        for path in [*package_paths(flipper=True), ROOT / "cmake/features.json"]:
            target = root / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)

    def test_checkout_and_export(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.export(root)

            def paths():
                return {path.relative_to(root) for path in package_paths(root, flipper=True)}

            expected = paths()
            for name in ("src/notes.txt", "src/local.c", "src/.DS_Store",
                         "src/build/object.o", "LICENSES/notes.txt"):
                path = root / name
                path.parent.mkdir(exist_ok=True)
                path.write_text("local file")
            self.assertEqual(paths(), expected)
            subprocess.run(["git", "init", "-q", "-b", "master"], cwd=root, check=True)
            subprocess.run(["git", "add", "--force", "."], cwd=root, check=True)
            (root / "src/local.h").write_text("private header")
            (root / "src/tiny_crypto/local.hpp").write_text("private header")
            self.assertEqual(paths(), expected)
            subprocess.run(["git", "rm", "--cached", "-q", "src/common.c"], cwd=root, check=True)
            with self.assertRaisesRegex(ValueError, "untracked"):
                paths()

    def test_symlink_members(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "export"
            self.export(root)
            link = Path(folder) / "package"
            link.symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink"):
                stage(link, root, flipper=True)
            for name in ("LICENSE", "src/common.c", "src/tiny_crypto", "ports/flipper"):
                with self.subTest(name=name):
                    source = root / name
                    outside = Path(folder) / source.name
                    source.rename(outside)
                    source.symlink_to(outside, target_is_directory=outside.is_dir())
                    with self.assertRaisesRegex(ValueError, "symlink"):
                        package_paths(root, flipper=True)
                    source.unlink()
                    outside.rename(source)

    def test_package(self):
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / "tiny-crypto-c"
            stage(package, flipper=True)
            files = members(package)
            self.assertLessEqual(sum(map(len, files.values())), 5 * 1024 * 1024)
            self.assertFalse(any(f.suffix in (".fap", ".elf", ".o", ".pyc") for f in files))
            self.assertFalse((package / "tests").exists())
            port = package / "ports/flipper"
            self.assertTrue((port / "tc_flipper.fam").is_file())
            self.assertTrue((port / "template/application.fam").is_file())
            presets = port / "presets"
            self.assertEqual({p.name for p in presets.iterdir()}, set(select_sources.PRESETS))
            expected = {p.relative_to(ROOT): p.read_bytes() for p in package_paths(flipper=True)}
            # Compare every default and check with the standalone selector. A block
            # can live in the app header or the shared header, never both.
            for name in select_sources.PRESETS:
                with self.subTest(preset=name):
                    fresh = Path(folder) / name
                    sources, defines = select_sources.resolve(select_sources.selection(name, []))
                    select_sources.emit(fresh, name, sources, defines)
                    preset = presets / name
                    for source in sources:
                        self.assertTrue((package / source).is_file(), source)
                    for path, data in members(fresh).items():
                        relative = preset.relative_to(package) / path
                        if path.suffix == ".h":
                            header = files[relative].decode()
                            match = re.search(r"^#include <(tiny_crypto/tc_presets_[a-f0-9]{16}_"
                                              r"(?:defaults|checks)\.h)>$", header, re.M)
                            self.assertIsNotNone(match)
                            shared = Path("src") / match[1]
                            expected[shared] = files[shared]
                            body = files[shared].decode().removeprefix(select_sources.NOTICE + "\n")
                            body = body.removesuffix("// clang-format on\n")
                            expanded = header.replace(match[0] + "\n", body)
                            pattern = r"^#(?:ifndef TC_(?!USER_CONFIG_H_)|if !defined).*\n.*\n#endif\n"
                            self.assertCountEqual(re.findall(pattern, expanded, re.M),
                                                  re.findall(pattern, data.decode(), re.M))
                            self.assertEqual(re.sub(pattern, "", expanded, flags=re.M),
                                             re.sub(pattern, "", data.decode(), flags=re.M))
                            data = files[relative]
                        expected[relative] = data
            self.assertEqual(set(files), set(expected))
            for path, data in expected.items():
                self.assertEqual(files[path], data, str(path))


if __name__ == "__main__":
    unittest.main()
