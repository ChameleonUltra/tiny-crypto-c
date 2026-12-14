# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile every native source with the Flipper SDK compiler and warnings."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import select_sources  # noqa: E402

FLAGS = ["-std=gnu17", "-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=hard", "-mfpu=fpv4-sp-d16",
         "-Os", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
         "-Wundef", "-Wdouble-promotion", "-Wtype-limits", "-Isrc"]


def combined_profile(build):
    """Compile the shared stream and hash providers with all four features enabled."""
    choices = select_sources.selection("pbkdf2-sha512", [])
    for preset in ("chacha20", "salsa20", "blake2"):
        choices.update(select_sources.PRESETS[preset])
    sources, defines = select_sources.resolve(choices)
    select_sources.emit(build, "combined", sources, defines)
    return "combined", [ROOT / source for source in sources], [
        "-I", build, '-DTC_USER_CONFIG="tc_user_config.h"']


def profiles(build, sources):
    for profile in ("DEFAULT", "DESKTOP"):
        yield profile, sources, ["-DTC_RESOURCE_PROFILE=TC_RESOURCE_" + profile]
    yield combined_profile(build)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default="arm-none-eabi-gcc")
    parser.add_argument("-j", type=int, default=4)
    args = parser.parse_args()
    sources = sorted((ROOT / "src").glob("*.c"))
    if not sources:
        parser.error("no C sources")
    with tempfile.TemporaryDirectory() as build, ThreadPoolExecutor(args.j) as pool:
        for profile, selected, options in profiles(Path(build), sources):
            def compile_source(source):
                output = Path(build) / (source.stem + ".o")
                return subprocess.run([args.cc, *FLAGS, *options,
                                       "-c", source, "-o", output], cwd=ROOT).returncode

            failures = sum(status != 0 for status in pool.map(compile_source, selected))
            print(f"{profile}: {len(selected)} files, {failures} failures", flush=True)
            if failures:
                raise SystemExit(1)


if __name__ == "__main__":
    main()
