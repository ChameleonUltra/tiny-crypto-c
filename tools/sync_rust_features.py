# SPDX-License-Identifier: GPL-2.0-or-later
"""Synchronize Cargo selector declarations with the Rust capability registry."""

import argparse
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "bindings/rust/sys/capabilities.toml"
CRATES_IO_FEATURE_LIMIT = 300
FEATURES = re.compile(r"(?ms)^\[features\]\n.*?(?=^\[|\Z)")


def replace_feature_table(source, selectors, forward):
    lines = ["[features]", "default = []"]
    for selector, capability in selectors.items():
        if not capability.get("cargo", True):
            continue
        dependencies = capability.get("includes", [])
        if any(not selectors[name].get("cargo", True) for name in dependencies):
            # The native build resolves the whole alias through the registry.
            dependencies = []
        if forward and not dependencies:
            dependencies = [f"tiny-crypto-c-sys/{selector}"]
        cargo_dependencies = ", ".join(f'"{dependency}"' for dependency in dependencies)
        lines.append(f"{selector} = [{cargo_dependencies}]")
    feature_count = len(lines) - 1
    if feature_count > CRATES_IO_FEATURE_LIMIT:
        raise SystemExit(
            f"Cargo has {feature_count} features. crates.io allows "
            f"{CRATES_IO_FEATURE_LIMIT}, including default."
        )
    updated, count = FEATURES.subn("\n".join(lines) + "\n\n", source)
    if count != 1:
        raise ValueError("expected exactly one Cargo feature table")
    return updated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--oaep-width", type=int, help="list eligible OAEP message digests")
    args = parser.parse_args()
    registry = tomllib.loads(REGISTRY.read_text())
    if registry.keys() != {"capabilities", "rsa_padding"}:
        raise SystemExit("Expected [capabilities] and [rsa_padding] in the selector registry.")
    selectors = registry["capabilities"]
    padding = registry["rsa_padding"]
    def oaep_hashes(width):
        return [digest for digest in padding["hashes"]
                if [width, digest] not in padding["oaep_excluded"]]

    if args.oaep_width is not None:
        if args.oaep_width not in padding["widths"]:
            parser.error("unknown RSA width")
        print(*(f"sha{digest}" for digest in oaep_hashes(args.oaep_width)))
        return
    for operation in padding["operations"]:
        exposed = set(operation["cargo"])
        for width in padding["widths"]:
            for digest in padding["hashes"]:
                if operation["selector"].startswith("oaep-") and digest not in oaep_hashes(width):
                    continue
                for mgf in padding["hashes"]:
                    name = f'rsa{width}-{operation["selector"]}-sha{digest}-mgf1-sha{mgf}'
                    if name in selectors:
                        raise SystemExit(f"Duplicate selector {name}")
                    selectors[name] = {"cargo": name in exposed}
                    exposed.discard(name)
        if exposed:
            raise SystemExit(f"Unknown Cargo selectors {sorted(exposed)}")
    for relative, forward in (("Cargo.toml", False), ("bindings/rust/safe/Cargo.toml", True)):
        manifest = ROOT / relative
        before = manifest.read_text()
        after = replace_feature_table(before, selectors, forward)
        if before != after:
            if args.check:
                raise SystemExit(f"{relative} is stale. Run tools/sync_rust_features.py.")
            manifest.write_text(after)


if __name__ == "__main__":
    main()
