#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build each top-level feature alone with only the dependencies config.h requires.

The features come from cmake/features.json. For each target, try disabling
groups of other switches with their sub-features. Split rejected groups in
reverse registry order until config.h accepts the remaining selection.
The library is then configured with exactly that set and built with warnings
as errors. Its archive must define every library symbol it
references and every function the public headers declare under that
configuration, so any program that calls a declared function links. When a
section size tool is available, sources omitted from the archive must emit no
code or data when compiled directly with the same flags. Value
options keep their defaults except where a switch requires a selection.

Usage: feature_builds.py --cc CC --nm NM --binary-dir DIR [--feature MACRO ...]
                         [--shard INDEX COUNT]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import feature_registry  # noqa: E402

CONFIG_PROBE = "#include <tiny_crypto/config.h>\n"
# Library symbols. Some object formats prefix C names with an underscore.
LIBRARY_SYMBOL = re.compile(r"^_?(tc_|TC_)")
# Some switches need a nondefault value choice. Share the selections with the
# all-features allocator check.
ALL_ENABLED_VALUES = json.loads((ROOT / "tests/cmake/all_enabled_values.json").read_text())
AES_BINDING_SYMBOLS = {
    "TC_AES_BINDING_BLOCK": ("tc_aes_binding_encrypt_block", "tc_aes_binding_decrypt_block"),
    "TC_AES_BINDING_IV_MODES": ("tc_aes_iv_cbc_encrypt", "tc_aes_iv_cbc_decrypt",
                               "tc_aes_iv_ctr_apply", "tc_aes_iv_ofb_apply"),
}


def switch_macros():
    return [macro for macro, feature in feature_registry.features().items()
            if feature_registry.is_switch(feature)]


def selected_values(features, switches):
    """Resolve the nondefault selections for active families."""
    choices = {macro: next(entry["value"] for entry in features[macro]["values"]
                           if entry["name"] == name)
               for macro, name in ALL_ENABLED_VALUES.items()
               if switches[features[macro]["parent"]]}
    return switches | choices


def config_probe(compiler, values):
    """Preprocess config.h with the same macros passed to the build."""
    return preprocess_config(compiler, " ".join("-D%s=%d" % item for item in sorted(values.items())))


@lru_cache(maxsize=8192)
def preprocess_config(compiler, definitions):
    # Targets share most of the early removal probes.
    probe = subprocess.run([compiler, "-E", "-x", "c", "-I", str(ROOT / "src"),
                            *definitions.split(), "-o", "/dev/null", "-"],
                           input=CONFIG_PROBE, text=True, capture_output=True)
    return probe.returncode, probe.stderr


def subtree(features, macro):
    """macro and every switch below it."""
    members = [macro]
    for name, feature in features.items():
        if feature.get("parent") in members and feature_registry.is_switch(feature):
            members.append(name)
    return members


def minimal_selection(compiler, macros, target):
    """Turn off every switch except target that config.h does not require.

    Switching off a feature switches off its sub-features with it, since
    config.h may require a parent and one of its choices together."""
    features = feature_registry.features()
    values = {macro: 1 for macro in macros}
    status, errors = config_probe(compiler, selected_values(features, values))
    if status:
        raise RuntimeError(f"config.h rejected the all-switches seed:\n{errors}")
    # CMake activates a nested feature only while all its registry parents
    # are active, even when config.h does not require the same switches.
    required = {target}
    parent = features[target].get("parent")
    while parent:
        required.add(parent)
        parent = features[parent].get("parent")
    removable = {macro: subtree(features, macro) for macro in reversed(macros)
                 if macro not in required}

    def remove_batch(current, batch):
        """One probe can discard many independent switches."""
        trial = current | {member: 0 for macro in batch for member in removable[macro]}
        if trial == current:
            return current
        status, _ = config_probe(compiler, selected_values(features, trial))
        if not status:
            return trial
        if len(batch) == 1:
            return current
        # Commit the first half before trying the second to preserve choice order.
        middle = len(batch) // 2
        current = remove_batch(current, batch[:middle])
        return remove_batch(current, batch[middle:])

    # If the target and its parents work alone, no choices remain.
    lean = selected_values(features, {macro: int(macro in required) for macro in macros})
    if not config_probe(compiler, lean)[0]:
        return lean

    # Keep a family separate from switches registered between the parent and
    # its children. Dropping both together can change the preferred provider.
    boundaries = {macro for macro, following in zip(macros, macros[1:])
                  if macro in removable and len(removable[macro]) > 1
                  and following not in removable[macro]}

    # A later removal can release a dependency that stopped an earlier one.
    while True:
        reduced, batch = values, []
        for macro in removable:
            if not values[macro]:
                continue
            if macro in boundaries:
                reduced = remove_batch(reduced, batch)
                batch = []
            batch.append(macro)
        reduced = remove_batch(reduced, batch)
        if reduced == values:
            return selected_values(features, values)
        values = reduced


def library_symbols(nm, archive):
    """The defined and undefined library symbols of archive, without the
    object-format underscore."""
    defined, undefined = set(), set()
    listing = subprocess.run([nm, "-g", str(archive)], capture_output=True, text=True,
                             check=True).stdout
    for line in listing.split("\n"):
        fields = line.split()
        if len(fields) < 2 or not LIBRARY_SYMBOL.match(fields[-1]):
            continue
        name = fields[-1][1:] if fields[-1].startswith("_") else fields[-1]
        (undefined if fields[-2] == "U" else defined).add(name)
    return defined, undefined


def library_build(commands):
    """Read the library's flags and source list from the same CMake target."""
    sources = set()
    for entry in commands:
        command = shlex.split(entry["command"])
        if "-o" not in command:
            continue
        output = command.index("-o")
        if "tiny-crypto-c.dir" not in Path(command[output + 1]).parts:
            continue
        if not sources:
            flags = command[:output]
            cwd = entry["directory"]
        sources.add((Path(entry["directory"]) / entry["file"]).resolve())
    if not sources:
        raise ValueError("missing tiny-crypto-c compilation command")
    return flags, cwd, sources


def declared_functions(compiler, directory, definitions):
    """Every TC_ function that the public C headers declare under the build's
    configuration. Inline definitions end with a body and are not counted."""
    probe = directory / "declarations.c"
    probe.write_text("".join("#include <tiny_crypto/%s>\n" % header.name
                             for header in sorted((ROOT / "src" / "tiny_crypto").glob("*.h"))))
    preprocessed = subprocess.run(
        [compiler, "-std=c99", "-E", "-P", *definitions, "-I", str(ROOT / "src"),
         str(probe)], capture_output=True, text=True)
    if preprocessed.returncode:
        raise RuntimeError(preprocessed.stderr)
    # A prototype names the function before its parameter list. A function
    # pointer type such as TC_status (*read)(...) is skipped.
    return set(re.findall(r"\b(TC_[A-Za-z0-9_]+)\s*\((?!\s*\*)[^;{}]*\)\s*;",
                          preprocessed.stdout))


def wrappers_compile(compiler, directory, definitions):
    """Compile every public C++ wrapper header under the build's configuration.
    Returns the compiler output on failure."""
    probe = directory / "wrappers.cpp"
    probe.write_text("".join("#include <tiny_crypto/%s>\n" % header.name
                             for header in sorted((ROOT / "src" / "tiny_crypto").glob("*.hpp"))))
    compiled = subprocess.run(
        [compiler, "-std=c++17", "-fsyntax-only", "-Wall", "-Wextra", "-Wshadow", "-Werror",
         *definitions, "-I", str(ROOT / "src"), str(probe)],
        capture_output=True, text=True)
    return compiled.stderr if compiled.returncode else None


def disabled_source_payload(size, directory, flags, cwd, included):
    """Measure omitted translation units with the archive's compile flags."""
    scratch = directory.resolve() / "disabled-objects"
    scratch.mkdir()
    outputs = []
    for source in sorted((ROOT / "src").glob("*.c")):
        if source.resolve() in included:
            continue
        obj = scratch / (source.stem + ".o")
        compiled = subprocess.run([*flags, "-o", str(obj), "-c", str(source)],
                                  cwd=cwd, capture_output=True, text=True)
        if compiled.returncode:
            return f"{source.name}: direct compilation failed: {compiled.stderr}"
        outputs.append(str(obj))
    if not outputs:
        return None
    # System V output names each section. GCC can attach a GNU property
    # note to an otherwise empty ELF object when control-flow protection is
    # enabled. Compiler identification and address-significance metadata
    # also carry no library code or data.
    metadata = {".comment", ".llvm_addrsig", ".note.GNU-stack", ".note.gnu.property"}
    measured = subprocess.run([size, "-A", *outputs], capture_output=True, text=True, check=True)
    inspected = set()
    unexpected = []
    for block in measured.stdout.strip().split("\n\n"):
        lines = block.strip().splitlines()
        if not lines:
            continue
        filename = lines[0].removesuffix(":").rstrip()
        if (filename not in outputs or filename in inspected or len(lines) < 3
                or lines[1].split() != [
                    "section", "size", "addr"]):
            return "unexpected section size output: " + lines[0]
        inspected.add(filename)
        payload = 0
        for line in lines[2:]:
            section, length, *_ = line.split()
            if section == "Total":
                break
            if section not in metadata:
                payload += int(length)
        else:
            return "section size tool omitted the section total for " + filename
        if payload:
            unexpected.append(f"{Path(filename).stem}.c ({payload} bytes)")
    if inspected != set(outputs):
        return "section size tool did not report every disabled object"
    if unexpected:
        return "disabled sources emit code or data: " + ", ".join(unexpected)
    return None


def build(arguments, target, values, directory, required=(), excluded=()):
    if directory.exists():
        shutil.rmtree(directory)
    options = [feature_registry.cmake_definition(macro, str(value))
               for macro, value in values.items()]
    configure = subprocess.run(
        ["cmake", "-S", str(ROOT), "-B", str(directory), "-DCMAKE_C_COMPILER=" + arguments.cc,
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_COMPILE_WARNING_AS_ERROR=ON",
         "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
         "-DTINY_CRYPTO_BUILD_TESTS=OFF", "-DTINY_CRYPTO_BUILD_BENCHMARKS=OFF", *options],
        capture_output=True, text=True)
    if configure.returncode:
        return "%s: configure failed\n%s" % (target, configure.stderr)
    compiled = subprocess.run(["cmake", "--build", str(directory), "--target", "tiny-crypto-c",
                               "--parallel", "2"], capture_output=True, text=True)
    if compiled.returncode or "warning:" in compiled.stdout + compiled.stderr:
        return "%s: build failed or warned\n%s%s" % (target, compiled.stdout, compiled.stderr)
    archives = list(directory.glob("**/*tiny-crypto-c.a"))
    if len(archives) != 1:
        return "%s: expected one archive, found %s" % (target, archives)
    defined, undefined = library_symbols(arguments.nm, archives[0])
    unexpected = sorted((set(required) - defined) | (set(excluded) & defined))
    if unexpected:
        return "%s: incorrect feature symbols: %s" % (target, ", ".join(unexpected))
    missing = sorted(undefined - defined)
    if missing:
        return "%s: archive references undefined %s" % (target, ", ".join(missing))
    commands = json.loads((directory / "compile_commands.json").read_text())
    flags, cwd, included = library_build(commands)
    definitions = [flag for flag in flags if flag.startswith("-D")]
    # A program that calls any declared function must link.
    unlinked = sorted(declared_functions(arguments.cc, directory, definitions) - defined)
    if unlinked:
        return "%s: headers declare functions the archive lacks: %s" % (target,
                                                                        ", ".join(unlinked))
    # The C++ wrappers compile against the same configuration.
    if arguments.cxx:
        failure = wrappers_compile(arguments.cxx, directory, definitions)
        if failure:
            return "%s: C++ wrappers do not compile\n%s" % (target, failure)
    if arguments.size:
        failure = disabled_source_payload(arguments.size, directory, flags, cwd, included)
        if failure:
            return f"{target}: {failure}"
    shutil.rmtree(directory)
    return None


def key_operation_builds(macros, directory):
    """Build the complementary modes that the minimal-feature probe cannot select together."""
    for family, size, generation, use in (
        ("EC", "P256", ("TC_EC_generate_key_pair",),
         ("TC_EC_public_key", "TC_EC_validate_public_key", "TC_ECDH", "TC_ECDSA_verify_digest",
          "TC_ECDSA_sign_digest", "TC_ECDSA_sign_digest_external_random")),
        ("RSA", "2048", ("TC_RSA_keygen_init", "TC_RSA_keygen_step", "TC_RSA_keygen_clear"),
         ("TC_RSA_raw_public", "TC_RSA_raw_private", "TC_RSA_verify_v15_digest",
          "TC_RSA_verify_pss_digest", "TC_RSA_sign_v15_digest", "TC_RSA_sign_pss_digest",
          "TC_RSA_encrypt_oaep", "TC_RSA_decrypt_oaep", "TC_RSA_validate_private_key")),
    ):
        for mode, required, excluded in (("KEYGEN", generation, use), ("USE", use, generation)):
            macro = f"TC_{family}_ENABLE_{mode}"
            values = dict.fromkeys(macros, 0)
            for enabled in (f"TC_ENABLE_{family}", f"TC_{family}_ENABLE_{size}", macro):
                values[enabled] = 1
            yield macro, values, directory / macro, required, excluded


def private_der_builds(macros, directory, targets):
    """Build readers that use DER internally with its public operations disabled."""
    for reader in ("TC_ENABLE_CMS_SIGNERS_DER", "TC_ENABLE_X509_CRL_READ"):
        if reader not in targets:
            continue
        values = dict.fromkeys(macros, 0)
        values.update({reader: 1, "TC_ENABLE_DER": 1, "TC_ENABLE_TLV": 1,
                       "TC_DER_OPERATIONS": 0})
        name = f"{reader}-private-der"
        yield name, values, directory / name, (), ("TC_DER_oid",)


def scp_receive_symbols(values):
    """Compile receive paths only for the matching card role."""
    required, excluded = [], []
    for protocol in ("01", "02"):
        symbols = [f"TC_SCP{protocol}_command_unprotect"]
        if protocol == "01":
            symbols.append("tc_scp01_clear_length")
        (required if values[f"TC_SCP{protocol}_ENABLE_CARD"] else excluded).extend(symbols)
    return required, excluded


HASH_PRIMITIVE_PROFILES = ("TC_ENABLE_SHA1", "TC_ENABLE_SHA224", "TC_ENABLE_SHA256",
                           "TC_ENABLE_SHA384", "TC_ENABLE_SHA512", "TC_SCP_ENABLE_11")

SCP_ROLES = tuple(f"TC_SCP{protocol}_ENABLE_{role}"
                  for protocol in ("01", "02") for role in ("HOST", "CARD"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc", required=True)
    parser.add_argument("--nm", required=True)
    parser.add_argument("--size", help="GNU or LLVM tool for measuring disabled sources")
    parser.add_argument("--cxx", help="also compile the C++ wrapper headers with this compiler")
    parser.add_argument("--binary-dir", required=True, type=Path)
    parser.add_argument("--feature", action="append", help="limit the run to these macros")
    parser.add_argument("--shard", nargs=2, type=int, default=(0, 1), metavar=("INDEX", "COUNT"),
                        help="run one shard of the matrix, indexed from zero")
    arguments = parser.parse_args()
    shard, count = arguments.shard
    if not 0 <= shard < count:
        parser.error("--shard requires 0 <= INDEX < COUNT")
    partition = slice(shard, None, count)

    features = feature_registry.features()
    macros = switch_macros()
    binding_families = {features[macro]["parent"] for macro in ALL_ENABLED_VALUES}
    targets = arguments.feature or [macro for macro in macros
                                    if not features[macro].get("parent") or macro in binding_families]
    if not arguments.feature:
        targets.extend((*SCP_ROLES, "TC_SCP_ENABLE_11"))
    # The minimal core: every switch off.
    core = "core" if not arguments.feature or "core" in arguments.feature else None
    targets = [target for target in targets if target != "core"][partition]
    with ThreadPoolExecutor(max_workers=4) as pool:
        selections = list(pool.map(lambda target: minimal_selection(arguments.cc, macros, target),
                                   targets))
    jobs = []
    for target, values in zip(targets, selections):
        required, excluded = scp_receive_symbols(values)
        required.extend(AES_BINDING_SYMBOLS.get(target, ()))
        if target in HASH_PRIMITIVE_PROFILES:
            excluded.append("tc_hash_info_get")
        jobs.append((target, values, arguments.binary_dir / target, required, excluded))
    if core and shard == 0:
        jobs.append(("core", {macro: 0 for macro in macros}, arguments.binary_dir / "core"))
    if not arguments.feature:
        jobs.extend(list(key_operation_builds(macros, arguments.binary_dir))[partition])
    jobs.extend(private_der_builds(macros, arguments.binary_dir, targets))
    with ThreadPoolExecutor(max_workers=2) as pool:
        failures = [failure for failure in
                    pool.map(lambda job: build(arguments, *job), jobs) if failure]
    for target, values in [job[:2] for job in jobs]:
        enabled = [macro if feature_registry.is_switch(features[macro]) else f"{macro}={value}"
                   for macro, value in values.items() if value]
        print("%s: %s" % (target, " ".join(enabled)))
    for failure in failures:
        print(failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
