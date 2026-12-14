#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage the bounded tree used for embedded package validation."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_FILES = (
    "docs/README-C.md", "library.json", "library.properties",
    "examples/platformio.ini",
    "examples/AESCTR/AESCTR.ino", "examples/AESCTR/platformio.ini",
    "examples/SHA256/SHA256.ino", "examples/SHA256/platformio.ini",
)
COMMON_FILES = (
    "LICENSE", "LICENSES/BoundedContributionPolicy-MIT.txt", "LICENSES/Unicode-3.0.txt",
    "src/unicode_data.inc",
)
FLIPPER_FILES = (
    "docs/flipper.md", "docs/flipper-resources.md",
    "ports/flipper/AGENTS.md", "ports/flipper/tc_flipper.fam",
    "ports/flipper/tc_flipper_random.h", "ports/flipper/template/application.fam",
    "ports/flipper/template/tc_probe.c", "ports/flipper/template/tc_probe.h",
)


def _regular_file(root, relative):
    """Reject links at any depth before reading a package member."""
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"unexpected package path: {relative}")
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"symlink in package path: {relative}")
    if not path.is_file():
        raise ValueError(f"missing regular file: {relative}")
    return path


def package_paths(root=ROOT, *, flipper=False):
    """Use the source registry even for exports without Git metadata."""
    registry = json.loads(_regular_file(root, Path("cmake/features.json")).read_bytes())
    sources = set(registry["core_sources"])
    for item in registry["features"] + registry["shared_sources"]:
        sources.update(item.get("sources", ()))
    names = {Path(name) for name in COMMON_FILES + (FLIPPER_FILES if flipper else PACKAGE_FILES)}
    for source in sources:
        path = Path(source)
        if path.parent != Path("src") or path.suffix != ".c":
            raise ValueError(f"unexpected registry source: {source}")
        names.add(path)

    tracked = None
    if (root / ".git").exists():
        # Restrict Git to package paths. A checkout may contain large test corpora.
        result = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--", "src", "LICENSES", "LICENSE",
             *(FLIPPER_FILES if flipper else PACKAGE_FILES)], cwd=root)
        tracked = {Path(name.decode()) for name in result.split(b"\0") if name}
        missing = names - tracked
        if missing:
            raise ValueError(f"untracked package members: {sorted(missing)}")

    for folder, suffixes in (("src", {".h"}), ("src/tiny_crypto", {".h", ".hpp"})):
        directory = root / folder
        if directory.is_symlink():
            raise ValueError(f"symlink in package path: {folder}")
        for header in directory.iterdir():
            if header.suffix in suffixes and not header.name.startswith("."):
                path = header.relative_to(root)
                if tracked is None or path in tracked:
                    names.add(path)
    return [_regular_file(root, name) for name in sorted(names)]


def package_entries(root=ROOT, *, flipper=False):
    """Map each archive name to the source providing its contents."""
    entries = {source.relative_to(root).as_posix(): source
               for source in package_paths(root, flipper=flipper)}
    if not flipper:
        entries["README.md"] = entries.pop("docs/README-C.md")
    return entries


def _stage_presets(root, destination):
    selector = [sys.executable, str(root / "tools/select_sources.py")]
    subprocess.run([*selector, "--flipper-package", destination], check=True)


def stage(destination, root=ROOT, *, flipper=False, arduino_config=None):
    """Copy the package allowlist into an empty destination directory."""
    if arduino_config is not None:
        if flipper:
            raise ValueError("Flipper presets supply their own configuration")
        if not arduino_config.is_file():
            raise ValueError("Arduino configuration must name a header file")
    if destination.is_symlink():
        raise ValueError("destination must not be a symlink")
    destination = destination.resolve()
    if destination == root.resolve() or root.resolve() in destination.parents:
        raise ValueError("destination must be outside the source tree")
    if destination.exists() and any(destination.iterdir()):
        raise ValueError("destination must be absent or empty")
    destination.mkdir(parents=True, exist_ok=True)
    for relative, source in package_entries(root, flipper=flipper).items():
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    if flipper:
        _stage_presets(root, destination)
    if arduino_config is not None:
        # Use the same local include for the sketch and every library source.
        public = destination / "src/tiny_crypto"
        shutil.copyfile(arduino_config, public / "tc_arduino_config.h")
        (public / "build_config.h").write_text(
            "/* Generated by stage_embedded_package.py for a dedicated sketchbook. */\n"
            "#ifndef TINY_CRYPTO_BUILD_CONFIG_H_\n#define TINY_CRYPTO_BUILD_CONFIG_H_\n"
            "#ifdef TC_USER_CONFIG\n#error Choose one project configuration\n#endif\n"
            '#include "tc_arduino_config.h"\n#endif\n', encoding="ascii")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--flipper", action="store_true",
                        help="include Flipper port, template and ready-to-use source presets")
    parser.add_argument("--arduino-config", type=Path,
                        help="stage a self-contained project configuration header")
    args = parser.parse_args()
    stage(args.destination, flipper=args.flipper, arduino_config=args.arduino_config)


if __name__ == "__main__":
    main()
