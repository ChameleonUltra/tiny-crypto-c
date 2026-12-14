# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check Cortex-M4 validator frames and representative native PKI call chains."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from check_sources import FLAGS, ROOT
from measure import stack_frames

TARGET = "tiny-crypto-c-test-pki-native"


def frames(source, *names):
    """Keep file-local functions distinct across translation units."""
    return tuple((source + ".c", name) for name in names)


# Both OCSP and the CRL signer search validate the anchor path. Follow a
# certificate with RSA-PSS parameters down to its innermost tag reader.
ANCHOR = (
    *frames("x509_path", "tc_x509_path_validate_anchor"),
    *frames("x509_path_extensions", "tc_x509_path_extensions"),
    *frames("x509_path", "tc_x509_path_summary", "tc_x509_path_certificate"),
    *frames("x509", "tc_x509_read", "tc_x509_certificate_read", "tbs_fields"),
    *frames("x509_key", "tc_x509_subject_public_key", "read_key.constprop"),
    *frames("pki_key", "tc_x509_pss_parameters", "tc_pki_pss_read", "tc_pki_pss_read_profile",
            "hash_algorithm"),
    *frames("pki_tree", "tc_pki_tree_algorithm", "tc_pki_tree_oid_value", "tc_pki_tree_field",
            "tc_pki_tree_next", "tc_pki_tree_read"),
    *frames("tlv_walk", "tc_tlv_read_tree", "feed"),
    *frames("tlv", "tc_tlv_header_parse", "tc_tlv_header_read", "read_tag"),
)
REVOCATION = (
    *frames("cms_path", "tc_cms_path_revocation_check"),
    *frames("x509_revocation", "tc_x509_path_revocation_coverage", "x509_path_check_revocation",
            "x509_crl_path_run", "tc_x509_crl_path_resolve", "x509_crl_path_certificate",
            "x509_crl_resolve_target", "tc_x509_crl_resolve_dependencies",
            "tc_x509_crl_nodes_resolve", "x509_crl_node_evaluate"),
    *frames("x509_crl_scope", "tc_x509_crl_scope_run", "tc_x509_crl_scopes", "tc_x509_crl_group",
            "tc_x509_crl_source_search", "tc_x509_crl_store_source_search",
            "tc_x509_crl_search_candidates", "x509_crl_attempt_candidate",
            "tc_x509_crl_scope_attempt"),
    *frames("x509_crl_selected", "tc_x509_crl_signer_validate"),
    *frames("x509_search", "tc_x509_path_build_work", "tc_x509_path_search_source"),
    *ANCHOR,
)
CREDENTIAL = (
    *frames("credential_session", "tc_credential_session_verify"),
    *frames("cms_path", "tc_cms_credential_validate_internal"),
    *REVOCATION,
)
EVIDENCE = (*frames("validation", "tc_x509_validate_evidence"), *REVOCATION)

# Entry frame ceiling, cumulative ceiling in bytes, and representative chain.
LIMITS = (
    (984, 10748, (*frames("credential", "TC_PIV_biometric_validate"), *CREDENTIAL)),
    (928, 10692, (*frames("credential", "TC_PIV_CHUID_validate"), *CREDENTIAL)),
    (784, 10948, (*frames("credential_signer", "TC_PIV_CVC_validate", "signer_validate"),
                  *frames("validation", "TC_X509_validate"), *EVIDENCE)),
    (720, 9884, EVIDENCE),
    (880, 4620, (*frames("x509_ocsp", "tc_x509_ocsp_response_verify_path", "try_candidate"),
                 *ANCHOR)),
)
SOURCES = {source for _, _, chain in LIMITS for source, _ in chain}

# GCC identifies the indirect call sites. These internal targets come from the
# callback initializers in x509_revocation.c and x509_crl_scope.c.
CALLBACKS = {
    ("tc_x509_crl_path_resolve", "x509_crl_path_certificate"),
    ("tc_x509_crl_nodes_resolve", "x509_crl_node_evaluate"),
    ("tc_x509_crl_group", "tc_x509_crl_source_search"),
    ("tc_x509_crl_source_search", "tc_x509_crl_store_source_search"),
    ("x509_crl_attempt_candidate", "tc_x509_crl_scope_attempt"),
}


def definitions(build):
    """Take only feature switches from Ninja. Keep host compiler flags off Arm."""
    commands = subprocess.check_output(
        ["ninja", "-C", build, "-t", "commands", TARGET], text=True)
    profiles = {}
    for line in commands.splitlines():
        parts = shlex.split(line)
        if "-c" not in parts:
            continue
        source = build / parts[parts.index("-c") + 1]
        if source.name not in SOURCES:
            continue
        if source.resolve() != ROOT / "src" / source.name or source.name in profiles:
            raise SystemExit(f"unexpected or duplicate source: {source}")
        profiles[source.name] = [arg for arg in parts if arg.startswith("-DTC_")]
    for source in SOURCES:
        if not profiles.get(source):
            raise SystemExit(f"{source}: missing {TARGET} definitions")
    return profiles


def symbol(title):
    # GCC's .ci titles qualify local symbols and number compiler clones.
    return re.sub(r"\.\d+$", "", title.rsplit(":", 1)[-1])


def check(sizes, edges):
    failed = False
    for frame_limit, chain_limit, chain in LIMITS:
        for key in chain:
            if key not in sizes:
                raise SystemExit(f"{key[0]}: missing frame for {key[1]}")
        for (source, caller), (_, callee) in zip(chain, chain[1:]):
            target = "__indirect_call" if (caller, callee) in CALLBACKS else callee
            if (source, caller, target) not in edges:
                raise SystemExit(f"{source}: missing call from {caller} to {callee}")
        size = sizes[chain[0]]
        total = sum(sizes[key] for key in chain)
        print(f"{chain[0][1]}: frame {size}/{frame_limit}, chain {total}/{chain_limit} bytes")
        if size > frame_limit or total > chain_limit:
            print(" -> ".join(f"{key[1]}({sizes[key]})" for key in chain))
            failed = True
    if failed:
        raise SystemExit("validator stack budget exceeded")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, help="CMake Ninja build with tests enabled")
    parser.add_argument("--cc", default="arm-none-eabi-gcc")
    parser.add_argument("-j", type=int, default=4)
    args = parser.parse_args()
    profiles = definitions(args.build)
    print(subprocess.check_output([args.cc, "--version"], text=True).splitlines()[0])
    sizes = {}
    edges = set()
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(args.j) as pool:
        def compile_source(source):
            obj = Path(tmp) / (source + ".o")
            subprocess.run([args.cc, *FLAGS, "-fstack-usage", "-fcallgraph-info", *profiles[source],
                            "-c", ROOT / "src" / source, "-o", obj], cwd=ROOT, check=True)
            return source, obj

        for source, obj in pool.map(compile_source, profiles):
            for size, name in stack_frames([obj]):
                key = (source, name)
                sizes[key] = max(size, sizes.get(key, 0))
            graph = obj.with_suffix(".ci").read_text()
            for caller, target in re.findall(r'sourcename: "([^"]+)" targetname: "([^"]+)"', graph):
                edges.add((source, symbol(caller), symbol(target)))
    check(sizes, edges)


if __name__ == "__main__":
    main()
