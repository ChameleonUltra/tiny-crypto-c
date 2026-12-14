# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run quick repository checks and select local tests for changed files."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys


def run(*command):
    print("+", shlex.join(command), flush=True)
    subprocess.run(command, check=True)


def changed_files(base):
    # Include both sides of renames so a move cannot hide the original family.
    tracked = subprocess.check_output(["git", "diff", "--no-renames", "--name-only",
                                       "-z", base, "--"])
    added = subprocess.check_output(["git", "ls-files", "-z", "--others", "--exclude-standard"])
    return sorted({os.fsdecode(name) for name in (tracked + added).split(b"\0") if name})


def check_attribution(author, committer, message, where="Proposed commit"):
    # Inspect credit fields only. The message may disclose tools and models.
    credits = [("author", author), ("committer", committer)]
    for match in re.finditer(r"^[ \t]*co-authored-by[ \t]*:[ \t]*(.*)$", message, re.I | re.M):
        credits.append(("co-author", match[1]))
    for role, identity in credits:
        if re.search(r"\bcodex\b", identity, re.I):
            raise SystemExit(f"{where} has a tool as {role}. Use your Git identity "
                             "and put tool disclosures in AI assistance lines.")


def check_proposed(message):
    identities = []
    for role in ("AUTHOR", "COMMITTER"):
        value = subprocess.check_output(["git", "var", f"GIT_{role}_IDENT"], text=True)
        identities.append(value.rsplit(" ", 2)[0])
        print(role, identities[-1], flush=True)
    check_attribution(*identities, message.read_text() if message else "")


def check_records(records):
    # NUL separates raw identities and multiline messages, including merge commits.
    fields = records.split("\0")
    if fields.pop() or not fields or len(fields) % 4:
        raise SystemExit("Incomplete Git attribution records.")
    for i in range(0, len(fields), 4):
        oid, author, committer, message = fields[i:i + 4]
        check_attribution(author, committer, message, oid)
    print(f"Checked attribution for {len(fields) // 4} commits.")


def check_history():
    if subprocess.check_output(["git", "rev-parse", "--is-shallow-repository"]).strip() != b"false":
        raise SystemExit("A full checkout is required for the history check.")
    records = subprocess.check_output([
        "git", "--no-replace-objects", "log", "--no-show-signature", "--no-notes", "-z",
        "--format=%H%x00%an <%ae>%x00%cn <%ce>%x00%B", "HEAD",
    ])
    check_records(records.decode("utf-8", errors="replace"))


def verify_staged(message):
    """Require tests to see the same tracked contents as the proposed commit."""
    if subprocess.check_output(["git", "diff", "--name-only", "-z"]):
        raise SystemExit("Tracked edits differ from the index. Verify in a clean worktree.")
    if subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "-z"]):
        raise SystemExit("Untracked files may affect the build. Verify in a clean worktree.")
    staged = subprocess.check_output(["git", "diff", "--cached", "--name-only", "-z"])
    if not staged:
        raise SystemExit("Stage the proposed changes before running verify-staged.")
    check_proposed(message)
    if message:
        body = message.read_text().partition("\n")[2]
        if not re.search(r"^AI assistance: \S.+$", body, re.MULTILINE):
            raise SystemExit("Include each AI tool and model on a separate AI assistance: line.")
    return subprocess.check_output(["git", "ls-files", "--stage", "-z"])


def check(base, files):
    run("git", "diff", "--check", base, "--")
    run("git", "diff", "--cached", "--check")
    if any(path.startswith("tests/vectors/") for path in files):
        run(sys.executable, "tests/test_vector_manifests.py")
    present = [path for path in files
               if not path.startswith("tests/vectors/") and Path(path).is_file()]
    for offset in range(0, len(present), 128):
        batch = present[offset:offset + 128]
        print(f"Checking formatting of {len(batch)} changed files", flush=True)
        subprocess.run(["pre-commit", "run", "--hook-stage", "manual", "--files", *batch],
                       check=True)
    run("cargo", "+stable", "fmt", "--all", "--check")
    for script in ("tests/test_feature_registry.py", "tests/test_binding_parity.py",
                   "tests/test_change_selection.py"):
        run(sys.executable, script)
    run(sys.executable, "tools/sync_rust_features.py", "--check")


# Source files shared with the installed ABI also have focused native tests.
FFI_TESTS = {
    "rsa": {"ffi/rsa.c", "ffi/rsa_operations.c", "ffi/rsa_keygen.c"},
    "ec": {"ffi/ec.c", "ffi/ec_ffi_internal.h"},
    "piv_sm": {"ffi/piv_sm.c"},
    "twic_ccl": {"ffi/twic_ccl.c", "ffi/twic_ccl_index.c", "ffi/twic_ccl_store.c",
                 "src/twic_ccl_internal.h"},
    **{name: {f"ffi/{name}.c", "ffi/x509_internal.h", "ffi/parse_internal.h"}
       for name in ("x509_trust_anchor", "x509_ocsp", "x509_crl", "x509_crl_prepare", "x509_path", "key_challenge", "x509_checks")},
    "x509_extensions": {"ffi/x509_extensions.c", "ffi/x509_lists.c", "ffi/parse_internal.h"},
    "eac_cvc": {"ffi/eac_cvc.c", "ffi/parse_internal.h"},
    "piv_biometric": {"ffi/piv_biometric.c", "ffi/x509_internal.h", "ffi/parse_internal.h"},
    "piv_objects": {"ffi/piv_objects.c", "ffi/piv_application_ffi.h", "ffi/x509_internal.h", "ffi/card_internal.h", "ffi/parse_internal.h"},
    "tlv": {"ffi/tlv.c", "ffi/parse_internal.h"},
    "hkdf": {"ffi/hkdf.c"},
    "x509_store": {"ffi/x509_store.c"},
    "results": {"ffi/cipher.c", "ffi/hash.c", "ffi/mac.c", "ffi/stream.c",
                "ffi/stream_algorithms.inc", "ffi/digest_algorithms.inc", "ffi/mac_internal.h"},
}

# Only narrow changes whose native test executables and Rust consumers are known.
FOCUS = {
    "example_aes_ctr": (["example_aes_ctr" + suffix for suffix in (
        "", "_runtime_sbox", "_runtime_words", "_sketch_runtime_sbox", "_sketch_runtime_words")], []),
    **{f"ffi_{name}": ([f"ffi_{name}"], []) for name in FFI_TESTS},
    "ffi_piv_sm": (["ffi_piv_sm", "ffi_piv_sm-cs2", "ffi_piv_sm-cs7"], []),
    "apdu": (["apdu_encode", "apdu_response", "apdu_channel", "cpp_apdu"],
             ["apdu_codec", "apdu_channel"]),
    "scp": (["scp", "scp_tdea", "scp11", "cpp_scp_tdea", "cpp_scp03", "cpp_scp11",
             "x509_scp11_critical", "scp03_exchange_example", "scp03_exchange_runtime_sbox"],
            ["scp03", "scp03_primitives", "scp_tdea", "scp11", "scp11_card", "scp11_authorization",
             "scp11_certificates", "scp11_x509"]),
    "piv_key_proof": (["piv_key_proof", "cpp_piv_key_proof", "twic_synthetic_validation"],
                      ["piv_key_proof", "twic_nexgen_key_proof", "twic_nexgen_authentication"]),
}


def family(path):
    if path in {"examples/aes_ctr.cpp", "examples/AESCTR/AESCTR.ino", "tests/cpp/aes_ctr_sketch.cpp"}:
        return "example_aes_ctr"
    for name in FFI_TESTS:
        if path == f"tests/ffi/{name}.c":
            return f"ffi_{name}"
    # Installed Rust ABI clients are siblings of ffi.rs. Cargo owns safe/ and sys/.
    if (path.startswith(("ffi/", "tests/ffi/", "bindings/python/", "bindings/dotnet/"))
            or Path(path).match("bindings/rust/*.rs")
            or path == "tests/bindings/generate_rust_ffi.py"):
        return "ffi"
    if path == "README.md" or path.startswith("docs/") and path.endswith(".md"):
        return "docs"
    if path in {"tests/piv/key_proof.c", "tests/cpp/piv_key_proof.cpp"}:
        return "piv_key_proof"
    for name in FOCUS:
        if re.match(rf"^(?:src/(?:tiny_crypto/)?|tests/(?:cpp/)?|bindings/rust/safe/(?:src|tests)/)"
                    rf"{name}(?:[0-9]|[._/])", path):
            return name
    return None


def test(files, build_dir):
    families = {family(path) for path in files}
    for name, sources in FFI_TESTS.items():
        if (sources | {"ffi/internal_ffi.h", "ffi/tiny_crypto/ffi.h"}).intersection(files):
            families.add(f"ffi_{name}")
    cargo = ["cargo", "+stable", "test", "--locked"]
    # Changes shared by the native library and installed clients need both suites.
    if {"src/piv_sm.c", "src/piv_sm_message.c", "src/tiny_crypto/piv_sm.h",
        "src/hkdf.c", "src/tiny_crypto/hkdf.h", "src/sskdf.c", "src/tiny_crypto/sskdf.h",
        "src/kdf.c", "src/tiny_crypto/kdf.h",
        "src/snapshot.c", "src/snapshot_internal.h", "src/x509_store.c",
        "src/tiny_crypto/x509_store.h", "src/tiny_crypto/snapshot.h",
        "src/ec.c", "src/tiny_crypto/ec.h", "src/tiny_crypto/config_ec.h",
        "src/cms.c", "src/cms_collections.c", "src/tiny_crypto/cms.h",
        "src/lds.c", "src/lds_internal.h", "src/tiny_crypto/lds.h",
        "src/fascn.c", "src/tiny_crypto/fascn.h", "src/piv_chuid.c",
        "src/tiny_crypto/piv_chuid.h", "src/piv_security.c", "src/tiny_crypto/piv_security.h",
        "src/twic_ccl.c", "src/twic_ccl_internal.h", "src/tiny_crypto/twic_ccl.h", "src/tlv.c", "src/tlv_write.c",
        "src/x509_trust_anchor.c", "src/tiny_crypto/x509_trust_anchor.h",
        "src/x509_ocsp.c", "src/tiny_crypto/x509_ocsp.h",
        "src/x509_crl.c", "src/x509_crl_entries.c", "src/x509_crl_extensions.c", "src/tiny_crypto/x509_crl.h",
        "src/piv_certificate.c", "src/piv_certificate_decode.c", "src/tiny_crypto/piv_certificate.h",
        "src/piv_oid.c", "src/twic_oid.c", "src/tiny_crypto/piv_oid.h",
        "src/x509_name.c", "src/x509_name_constraints.c", "src/x509_time.c",
        "src/x509_ext.c", "src/x509.c", "src/tiny_crypto/x509.h", "src/tiny_crypto/config_readers.h",
        "src/eac_cvc.c", "src/tiny_crypto/eac_cvc.h",
        "src/piv_cbeff.c", "src/piv_biometric.c", "src/twic_object_rules.c",
        "src/tiny_crypto/piv_cbeff.h", "src/tiny_crypto/piv_biometric.h",
        "src/piv_discovery.c", "src/twic_discovery.c", "src/tiny_crypto/piv_discovery.h",
        "src/piv_printed.c", "src/twic_printed.c", "src/tiny_crypto/piv_printed.h",
        "src/piv_catalog.c", "src/twic_catalog.c", "src/piv_ccc.c", "src/piv_key_history.c",
        "src/piv_bit_group.c", "src/tiny_crypto/piv_catalog.h", "src/tiny_crypto/piv_card_objects.h",
        "src/tlv_walk.c",
        "src/tiny_crypto/tlv.h", "src/aes.c", "src/aes_modes.c", "src/des.c",
        "src/des_internal.h", "src/des_modes.c", "src/block_modes.c",
        "src/tiny_crypto/aes.h", "src/tiny_crypto/aes_dynamic.h", "src/aes_eax.c",
        "src/kmac.c", "src/kmac_internal.h", "src/des_mac.c", "src/des_iso9797_internal.h",
        "src/tiny_crypto/kmac.h", "src/tiny_crypto/des.h", "src/aes_cmac.c", "src/hash.c",
        "src/hash_core.c", "src/sha512.c", "src/tiny_crypto/hash.h"}.intersection(files):
        families.add("ffi")
    # Changes to native SCP code also affect the installed session clients.
    if "scp" in families and any(path.startswith("src/") and path.endswith((".c", ".h"))
                                 and family(path) == "scp" for path in files):
        families.add("ffi")
    if "ffi" in families:
        run(sys.executable, "tests/ffi/matrix.py", "--build-dir", f"{build_dir}-ffi")
        families.remove("ffi")
        if not families:
            return
    if not families or None in families:
        print("Running both fast host suites for shared or unclassified changes.", flush=True)
        run("make", "test", f"BUILD_DIR={build_dir}")
        run(*cargo, "--workspace", "--all-features")
        return
    if "docs" in families:
        run(sys.executable, "tests/test_doc_sync.py")
        run(*cargo, "--workspace", "--all-features", "--doc")
        families.remove("docs")
    if not families:
        return
    if "apdu" in families:
        run("cargo", "fetch", "--locked")
        run(sys.executable, "tests/rust/check_native_archive.py", "--family", "apdu")
    native = sorted({"test_" + name for key in families for name in FOCUS[key][0]})
    rust = sorted({name for key in families for name in FOCUS[key][1]})
    run("make", "configure", f"BUILD_DIR={build_dir}")
    run("cmake", "--build", build_dir, "--target", *native)
    # Keep the per-call guards. Only a complete suite can check aggregate coverage.
    run("ctest", "--test-dir", build_dir, "--output-on-failure", "--no-tests=error",
        "-FC", "^null_guard$", "-R", "^(" + "|".join(native) + ")$")
    if rust:
        run(*cargo, "-p", "tiny-crypto-rust", "--all-features",
            *(arg for name in rust for arg in ("--test", name)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="HEAD")
    parser.add_argument("--build-dir", default="build")
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--message", type=Path, help="check the proposed AI-assisted commit body")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="check attribution throughout HEAD")
    mode.add_argument("--commit-msg", type=Path, help="check a proposed commit's attribution")
    args = parser.parse_args()
    if args.history:
        check_history()
        sys.exit(0)
    if args.commit_msg:
        check_proposed(args.commit_msg)
        sys.exit(0)
    try:
        if args.staged:
            original_index = verify_staged(args.message)
        changes = changed_files(args.base)
        if not args.test or args.staged:
            check(args.base, changes)
        if args.test:
            test(changes, args.build_dir)
        if args.staged and verify_staged(args.message) != original_index:
            raise SystemExit("The proposed commit changed during verification. Run it again.")
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
