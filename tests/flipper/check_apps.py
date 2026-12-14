# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build one external probe application for each packaged preset on the selected SDK."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from stage_embedded_package import stage  # noqa: E402


def ufbt(app, *args, reject=None):
    result = subprocess.run(["ufbt", *args], cwd=app, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    if reject and result.returncode and reject in result.stdout:
        print(f"Verified rejection: {reject}", flush=True)
        return result.stdout
    print(result.stdout, flush=True)
    if reject:
        raise RuntimeError(f"expected build rejection: {reject}")
    result.check_returncode()
    return result.stdout


def check_apps(app):
    package = app / "lib/tiny-crypto-c"
    stage(package, flipper=True)
    port = package / "ports/flipper"
    shutil.copytree(port / "template", app, dirs_exist_ok=True)
    for preset in sorted((port / "presets").iterdir()):
        print(f"Testing {preset.name}", flush=True)
        shutil.copytree(preset, app, dirs_exist_ok=True)
        ufbt(app, "-c")
        ufbt(app, "lint")
        output = ufbt(app)
        if "APPCHK" not in output or not (app / "dist/tc_probe.fap").is_file():
            raise RuntimeError(f"missing checked application for {preset.name}")

    # Rebuild with the app expecting a different configuration than the library header.
    header = app / "tc_user_config.h"
    header.write_text(re.sub(r"#define TC_CONFIG_FINGERPRINT \w+",
                             "#define TC_CONFIG_FINGERPRINT 0ULL", header.read_text()))
    ufbt(app, "-c")
    ufbt(app, reject="configuration fingerprint mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="retain the checked source package")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        app = Path(folder) / "tc_probe"
        check_apps(app)
        if args.output:
            shutil.copytree(app / "lib/tiny-crypto-c", args.output)
