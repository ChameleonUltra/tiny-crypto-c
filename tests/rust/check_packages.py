# SPDX-License-Identifier: GPL-2.0-or-later
"""Package and build both Rust crates without reaching a registry."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import tomllib

ROOT = Path(__file__).resolve().parents[2]


def unpack(package, archives, destination):
    stem = f'{package["name"]}-{package["version"]}'
    archive = archives / f"{stem}.crate"
    with tarfile.open(archive) as tar:
        for entry in tar.getnames():
            if "tests" in Path(entry).parts or entry.endswith(".vectors"):
                raise SystemExit(f"Unexpected test material in {archive.name}: {entry}")
        tar.extractall(destination, filter="data")
    source = destination / stem
    manifest = tomllib.loads((source / "Cargo.toml").read_text())
    guide = source / manifest["package"]["readme"]
    if guide.read_bytes() != (ROOT / "bindings/rust/README.md").read_bytes():
        raise SystemExit(f"{archive.name}: Rust package guide differs from its source")
    return archive, source


def require_patched_sys(lock, sys_package):
    text = lock.read_text()
    packages = text.split("\n[[package]]\n")
    name, version = sys_package["name"], sys_package["version"]
    for section in packages[1:]:
        package = tomllib.loads(section)
        if package.get("name") == name and package.get("version") == version:
            if package.get("source") is not None or package.get("checksum") is not None:
                raise SystemExit(f"{lock}: {name} {version} did not use the local package source")
            return
    raise SystemExit(f"{lock}: missing {name} {version}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="replay all supported ECDSA fixtures")
    args = parser.parse_args()
    sys_package = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]
    safe_package = tomllib.loads((ROOT / "bindings/rust/safe/Cargo.toml").read_text())["package"]
    with TemporaryDirectory(prefix="tc-rust-packages-") as directory:
        scratch = Path(directory)
        target = scratch / "target"
        env = {**os.environ, "CARGO_TARGET_DIR": str(target)}
        # Package the sys crate first. The safe crate names its future registry
        # dependency, so point that lookup at the matching workspace source
        # until the sys crate has been published.
        subprocess.run(
            ["cargo", "package", "--locked", "--offline", "--package", sys_package["name"],
             "--all-features", "--no-verify"],
            check=True, cwd=ROOT, env=env,
        )
        subprocess.run(
            ["cargo", "package", "--locked", "--offline", "--package", safe_package["name"],
             "--all-features", "--no-verify", "--config",
             f'patch.crates-io.{sys_package["name"]}.path="."'],
            check=True, cwd=ROOT, env=env,
        )
        _, sys_source = unpack(sys_package, target / "package", scratch)
        _, safe_source = unpack(safe_package, target / "package", scratch)
        require_patched_sys(safe_source / "Cargo.lock", sys_package)
        # First build the original package. Then add the checkout's consumer to
        # the temporary manifest so it receives the package's capability cfgs.
        options = ["--locked", "--offline", "--all-features", "--config",
                   f'patch.crates-io.{sys_package["name"]}.path="../{sys_source.name}"']
        subprocess.run(["cargo", "build", *options], check=True, cwd=safe_source, env=env)
        tests = ["ec_extended"]
        if args.full:
            tests.append("ecdsa_wycheproof")
            env["TC_TEST_SCRIPTS"] = str(ROOT / "tests")
        with (safe_source / "Cargo.toml").open("a") as manifest:
            for name in tests:
                consumer = ROOT / f"bindings/rust/safe/tests/{name}.rs"
                manifest.write(f'\n[[test]]\nname = "{name}"\npath = {json.dumps(str(consumer))}\n')
                options.extend(["--test", name])
        env["TINY_CRYPTO_VECTOR_ROOT"] = str(ROOT / "tests/vectors")
        result = subprocess.run(
            ["cargo", "test", *options, "--", "--include-ignored",
             "--color", "never"],
            cwd=safe_source, env=env, text=True, stdout=subprocess.PIPE,
        )
        print(result.stdout, end="")
        result.check_returncode()
        required = ["extended_curves_match_published_vectors",
                    "extended_curves_verify_published_signatures"]
        if args.full:
            required.extend(f"verify_der_and_p1363::{name}" for name in (
                "p192", "p256", "p384", "p521", "brainpool_p256", "brainpool_p384",
                "brainpool_p512", "pinned_coverage"))
        for test in required:
            if f"{test} ... ok" not in result.stdout:
                raise SystemExit(f"The packaged curve test {test} did not run")


if __name__ == "__main__":
    main()
