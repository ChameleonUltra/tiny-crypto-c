# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise each format selector and check its native public symbols."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib

from check_native_archive import (
    APDU_CHANNEL, archive_symbols, assert_symbols, public_symbols, tested_archive_symbols,
)


ROOT = Path(__file__).resolve().parents[2]
COMMON = {"TC_ct_equal", "TC_secure_zero"}
PATH_WORKSPACE = {
    "TC_X509_path_workspace_alignment",
    "TC_X509_path_workspace_size",
    "TC_X509_path_workspace_init",
}
CARD_VALIDATION = {
    "TC_PIV_card_certificate_validate", "TC_PIV_card_certificate_validate_with_ocsp",
    "TC_PIV_card_check", "TC_PIV_card_prove_keys", "TC_PIV_inventory_read", "TC_GZIP_decode",
}
AES_CONTEXT = {"TC_AES_ctx_clear", "TC_AES_init", "TC_AES_key_ctx_clear", "TC_AES_key_init"}
FAMILIES = (
    "tlv", "der", "credentials", "lds", "cms", "cms_attributes", "cms_signers", "piv", "piv_cvc", "piv_cvc_verify", "piv_catalog",
    "eac_cvc", "key_challenge", "piv_sm", "piv_sm_link", "piv_vci", "twic_ccl",
    "piv_certificate_profile", "validation_workspace",
    "x509_time", "x509_key", "x509_certificate", "x509_signature", "x509_extension",
    "x509_native", "x509_name", "x509_crl", "x509_crl_index", "x509_crl_prepare", "x509_crl_resolve",
    "x509_ocsp", "x509_ocsp_request", "x509_revocation_ocsp", "x509_trust",
    "x509_trust_anchor", "x509_path", "x509_store", "x509_ocsp_workflows", "cms_verify",
    "cms_signer_path", "cms_signed_data_path", "piv_key_proof", "piv_inventory", "piv_card_report", "piv_card_check",
    "twic_nexgen_key_proof", "piv_cms", "piv_chuid_authentication", "piv_security_authentication",
    "piv_biometric_authentication", "twic_legacy_authentication", "twic_nexgen_authentication", "piv_cvc_signer_authentication",
    "piv_federal_authentication",
)
CHUID_TRUST = (
    "piv-cms-chuid", "cms-signed-data-path-sha256", "x509-trust-validate",
    "x509-crl-resolve", "x509-crl-index", "x509-path-discover",
)
CVC_TRUST = (
    "x509-trust-validate", "x509-crl-resolve", "x509-crl-index", "x509-path-discover",
)
LEAF_OCSP = ("x509-revocation-ocsp", "x509-ocsp-verify")
TLV = {
    "header": {"TC_TLV_header_read"},
    "read": {"TC_TLV_read"},
    "cursor": {"TC_TLV_reader_init", "TC_TLV_reader_child", "TC_TLV_next"},
    "tree": {"TC_TLV_read_tree"},
    "walk": {"TC_TLV_walk"},
    "stream": {"TC_TLV_stream_init", "TC_TLV_stream_feed", "TC_TLV_stream_finish"},
    "encode": {"TC_TLV_encode", "TC_TLV_encoded_size"},
}
KEY = {
    "rsa-key-read": "TC_KEY_rsa_private_read",
    "rsa-key-signature-check": "TC_KEY_rsa_private_signature_check",
}
CREDENTIALS = {
    "aamva-subfile": "TC_AAMVA_subfile_find",
    "aamva-field": "TC_AAMVA_field_find",
    "fascn-read": "TC_FASCN_read",
    "fascn-write": "TC_FASCN_write",
    "twic-uuid-read": "TC_TWIC_uuid_read",
    "twic-uuid-write": "TC_TWIC_uuid_write",
    "twic-uuid-match": "TC_TWIC_uuid_match",
    "twic-tpk-card": "TC_TWIC_tpk_read",
    "twic-tpk-barcode": "TC_TWIC_tpk_read",
    "twic-tpk-contents": "TC_TWIC_tpk_read",
    "twic-object-encrypt": "TC_TWIC_object_encrypt",
    "twic-object-decrypt": "TC_TWIC_object_decrypt",
}

PIV_LINK = {"TC_PIV_link_init", "TC_PIV_link_clear"}
PIV_SM_LINK = PIV_LINK | APDU_CHANNEL | {
    "TC_PIV_SM_key_request", "TC_PIV_link_secure", "TC_PIV_link_sm_peer_matches",
    "TC_PIV_link_unsecure",
}
PIV = {
    "piv-link-state": PIV_LINK | {"TC_PIV_link_info_get", "TC_PIV_link_status"},
    "piv-application": {"TC_PIV_application_read"},
    "twic-application": {"TC_PIV_application_read"},
    "piv-select": PIV_LINK | APDU_CHANNEL | {"TC_PIV_select"},
    "twic-select": PIV_LINK | APDU_CHANNEL | {"TC_PIV_select"},
    "piv-get-data": PIV_LINK | APDU_CHANNEL | {"TC_PIV_get_data"},
    "twic-get-data": PIV_LINK | APDU_CHANNEL | {"TC_PIV_get_data"},
    "piv-verify-status": PIV_LINK | APDU_CHANNEL | {"TC_PIV_verify_status"},
    "piv-pin-verify": PIV_LINK | APDU_CHANNEL | {"TC_PIV_pin_verify"},
    "piv-status": {"TC_PIV_status_classify"},
    "twic-status": {"TC_PIV_status_classify"},
    "piv-object-ccc": {"TC_PIV_CCC_read"},
    "piv-object-key-history": {"TC_PIV_key_history_read"},
    "piv-object-bit-group": {"TC_PIV_bit_group_read"},
    "piv-object-pairing-code": {"TC_PIV_pairing_code_read"},
    "piv-object-security": {"TC_PIV_security_read"},
    "piv-object-cbeff": {"TC_PIV_CBEFF_read"},
    "piv-object-cbeff-metadata": {"TC_PIV_CBEFF_metadata_read"},
    "piv-object-cbeff-format": {"TC_PIV_CBEFF_format_identify"},
    "piv-object-printed": {"TC_PIV_printed_read"},
    "twic-object-printed": {"TC_PIV_printed_read"},
    "piv-object-fingerprint": {"TC_PIV_fingerprint_read"},
    "piv-object-face": {"TC_PIV_face_read", "TC_PIV_face_image_read"},
    "twic-object-face": {"TC_PIV_face_read", "TC_PIV_face_image_read"},
    "piv-object-certificate-slot-read": {"TC_PIV_certificate_read"},
    "piv-object-certificate-sm-signer-read": {"TC_PIV_certificate_read"},
    "twic-object-certificate-read": {"TC_PIV_certificate_read"},
    "piv-object-certificate-slot-decode": {"TC_PIV_certificate_decode"},
    "piv-object-certificate-sm-signer-decode": {"TC_PIV_certificate_decode"},
    "twic-object-certificate-decode": {"TC_PIV_certificate_decode"},
    "piv-object-discovery": {"TC_PIV_discovery_read"},
    "twic-object-discovery": {"TC_PIV_discovery_read"},
    "piv-object-discovery-pin-reference": {"TC_PIV_discovery_pin_reference"},
    "piv-object-chuid": {"TC_PIV_CHUID_read"},
    "piv-object-chuid-legacy": {"TC_PIV_CHUID_read"},
    "twic-object-chuid-signed": {"TC_PIV_CHUID_read"},
    "twic-object-chuid-unsigned": {"TC_PIV_CHUID_read"},
}

CCL = {
    "row": {"read"},
    "stream": {"stream_init", "stream_update", "stream_finish"},
    "csv-lookup": {"contains"},
    "index-source": {"index_prepare", "index_contains"},
    "index-memory": {"index_from_memory", "index_contains"},
    "freshness": {"check_freshness"},
    "snapshot": {
        "store_prepare", "store_discard", "store_publish", "store_acquire",
        "store_release", "snapshot_contains",
    },
}

X509_TIME = {
    "check": "time_check",
    "compare": "time_compare",
    "unix": "time_to_unix",
    "valid-at": "valid_at",
}

X509_EXTENSIONS = {
    "subject-key-id": {"subject_key_identifier_read"},
    "authority-key-id": {"authority_key_identifier_read"},
    "iterate": {"extensions_init", "extension_next"},
    "name-constraints": {"name_constraints_read"},
    "policy-mappings": {"policy_mappings_init", "policy_mapping_next"},
    "policies": {"policies_init", "policy_next"},
    "policy-qualifiers": {"policy_qualifiers_init", "policy_qualifier_next"},
    "basic-constraints": {"basic_constraints_read"},
    "key-usage": {"key_usage_read"},
    "extended-key-usage": {"extended_key_usage_read"},
    "policy-constraints": {"policy_constraints_read"},
}

X509_NAMES = {
    "distinguished-read": {"name_init", "rdn_next", "rdn_attributes_init", "attribute_next"},
    "general-read": {"general_names_init", "general_name_next"},
    "general-contents-read": {"general_names_contents_init", "general_name_next"},
    "subtree-read": {"general_subtrees_init", "general_subtree_next"},
    "equal": {"name_equal"},
    "within": {"name_within"},
    "general-within": {"general_name_within"},
    "constraints-check": {"name_constraints_check"},
}


def expected_symbols(family, selector):
    if family == "credentials":
        context = AES_CONTEXT if selector.startswith("twic-object-") else set()
        return COMMON | context | {CREDENTIALS[selector]}
    if family == "cms":
        # BER verification changes framing for selected verifiers.
        if selector == "cms-verify-ber":
            return COMMON
        return COMMON | {"TC_CMS_signed_data_read"}
    if family == "cms_attributes":
        return COMMON | {"TC_CMS_signed_attributes_read", "TC_CMS_content_digest_check"}
    if family == "cms_verify":
        if selector.startswith("cms-verify-content-"):
            return COMMON | {"TC_CMS_signer_verify_content", "TC_CMS_content_digest"}
        return COMMON | {"TC_CMS_signer_verify_digest"}
    if family == "cms_signer_path":
        return COMMON | PATH_WORKSPACE | {"TC_CMS_signer_path_build"}
    if family == "cms_signed_data_path":
        return COMMON | PATH_WORKSPACE | {"TC_CMS_signed_data_path_build"}
    if family == "cms_signers":
        return COMMON | {"TC_CMS_signer_info_read", "TC_CMS_signers_init", "TC_CMS_signer_next"}
    if family == "piv":
        return COMMON | PIV[selector]
    if family == "piv_chuid_authentication":
        return (
            expected_symbols("piv_cms", "piv-cms-chuid")
            | expected_symbols("piv", "piv-object-chuid")
            | expected_symbols("piv_certificate_profile", "piv-certificate-profile")
            | expected_symbols("cms_signed_data_path", "cms-signed-data-path-sha256")
            | expected_symbols("x509_trust", "x509-trust-validate")
        )
    if family == "piv_cms":
        if selector in {"piv-cms-chuid", "piv-cms-biometric"}:
            return COMMON | {"TC_PIV_CMS_read", "TC_PIV_CMS_identifiers_match"}
        if selector == "piv-cms-security":
            return COMMON | {"TC_PIV_CMS_read"}
        return COMMON
    if family == "piv_cvc":
        return COMMON | {"TC_PIV_CVC_read"}
    if family == "piv_cvc_verify":
        return COMMON | {"TC_PIV_CVC_chain_verify"}
    if family == "piv_cvc_signer_authentication":
        return expected_symbols("piv_cvc_verify", selector) | expected_symbols("x509_trust", selector)
    if family == "piv_certificate_profile":
        symbols = COMMON | {
            "TC_PIV_certificate_identity_read", "TC_PIV_oid_identify",
            "TC_PIV_civ_content_signing_policy",
            "TC_PIV_card_identifiers_read", "TC_PIV_card_identifiers_match",
            "TC_PIV_authentication_identifiers_read",
        }
        if selector == "twic-certificate-profile":
            symbols.update({
                "TC_TWIC_card_identifiers_read", "TC_TWIC_card_identifiers_match",
                "TC_TWIC_authentication_identifiers_read",
            })
        return symbols
    if family == "validation_workspace":
        return COMMON | {
            "TC_validation_capacity_init", "TC_validation_workspace_size",
            "TC_validation_workspace_alignment", "TC_validation_workspace_init",
        }
    if family == "piv_key_proof":
        proof = COMMON | PIV_LINK | APDU_CHANNEL | {
            "TC_PIV_key_parameters_select", "TC_PIV_key_prove", "TC_X509_read",
            "TC_key_challenge_clear", "TC_key_challenge_prepare", "TC_key_challenge_verify",
        }
        if "-rsa" in selector:
            padding = "pss" if selector.endswith("-pss") else "v15"
            proof |= {"TC_RSA_modulus_supported", "TC_RSA_workspace_words",
                      f"TC_RSA_encode_{padding}_digest", f"TC_RSA_encode_{padding}_work"}
        return proof
    if family == "twic_nexgen_key_proof":
        if selector.endswith("ecdsa-p384"):
            return COMMON | PIV_LINK | APDU_CHANNEL | {
                "TC_TWIC_nexgen_key_prove", "TC_X509_read",
                "TC_key_challenge_clear", "TC_key_challenge_prepare", "TC_key_challenge_verify",
            }
        padding = "pss" if selector.endswith("-pss") else "v15"
        return COMMON | PIV_LINK | APDU_CHANNEL | {
            "TC_TWIC_nexgen_key_prove", "TC_X509_read",
            "TC_key_challenge_clear", "TC_key_challenge_prepare", "TC_key_challenge_verify",
            "TC_RSA_modulus_supported", "TC_RSA_workspace_words",
            f"TC_RSA_encode_{padding}_digest", f"TC_RSA_encode_{padding}_work",
        }
    if family == "key_challenge":
        return COMMON | {"TC_key_challenge_prepare", "TC_key_challenge_verify", "TC_key_challenge_clear"}
    if family == "piv_catalog":
        return COMMON | {"TC_PIV_catalog_count", "TC_PIV_catalog_at", "TC_PIV_catalog_find"}
    if family == "piv_card_report":
        return COMMON | {"TC_PIV_card_report_find", "TC_PIV_card_report_accepts"}
    if family == "piv_inventory":
        inventory = expected_symbols("piv_catalog", selector) | PIV_LINK | APDU_CHANNEL | {
            "TC_PIV_inventory_read", "TC_PIV_inventory_find", "TC_PIV_inventory_clear",
        }
        if selector == "piv-card-crl-targets":
            return (inventory | PIV["piv-select"] | PIV["piv-object-chuid"] |
                    PIV["piv-object-security"] | PIV["piv-object-cbeff"] |
                    PIV["piv-object-certificate-slot-decode"] |
                    {"TC_PIV_card_crl_targets", "TC_CMS_signed_data_read"})
        return inventory
    if family == "piv_sm":
        return COMMON | AES_CONTEXT | {
            "TC_PIV_SM_begin", "TC_PIV_SM_ciphertext_size", "TC_PIV_SM_clear", "TC_PIV_SM_finish",
            "TC_PIV_SM_get_state", "TC_PIV_SM_peer_matches", "TC_PIV_SM_protect", "TC_PIV_SM_unprotect",
            "TC_EC_coordinate_bytes", "TC_EC_operation_work", "TC_EC_public_key", "TC_ECDH",
        }
    if family == "eac_cvc":
        operations = {
            "eac-cvc-read": {"read"},
            "eac-cvc-public-key": {"public_key_read"},
            "eac-cvc-extensions": {"extensions_init", "extension_next"},
            "eac-cvc-check-encoding": {"check_encoding"},
        }
        return COMMON | {f"TC_EAC_CVC_{name}" for name in operations[selector]}
    if family == "twic_ccl":
        operation = selector.removeprefix("twic-ccl-")
        return COMMON | {f"TC_TWIC_CCL_{name}" for name in CCL[operation]}
    if family == "x509_extension":
        operation = selector.removeprefix("x509-extension-")
        return COMMON | {f"TC_X509_{name}" for name in X509_EXTENSIONS[operation]}
    if family == "x509_name":
        operation = selector.removeprefix("x509-name-")
        return COMMON | {f"TC_X509_{name}" for name in X509_NAMES[operation]}
    if family == "x509_native":
        return COMMON | {"TC_X509_native_provider"}
    if family == "x509_signature":
        name = selector.removeprefix("x509-signature-")
        suffix = "" if name == "certificate" else f"_{name}"
        return COMMON | {f"TC_X509_signature_verify{suffix}"}
    if family == "x509_certificate":
        return COMMON | {"TC_X509_read"}
    if family == "x509_crl":
        if selector.endswith("-extensions"):
            return COMMON | {"TC_X509_crl_extensions_read"}
        return COMMON | {"TC_X509_crl_read"}
    if family == "x509_crl_index":
        return COMMON | {"TC_X509_crl_index_init"}
    if family == "x509_crl_resolve":
        return expected_symbols("x509_path", "x509-path-discover") | {
            "TC_X509_crl_index_init", "TC_X509_path_check_revocation",
        }
    if family == "x509_trust":
        return expected_symbols("x509_crl_resolve", "x509-crl-resolve")
    if family == "x509_crl_prepare":
        operations = ("begin", "step", "finish") if "-source-" in selector else ("memory",)
        symbols = COMMON | {f"TC_X509_crl_prepare_{name}"
                            for name in ("alignment", "clear", "size", *operations)}
        if selector == "x509-crl-verify-prepared":
            symbols.add("TC_X509_crl_verify_prepared")
        return symbols
    if family == "x509_ocsp":
        return COMMON | {"TC_X509_ocsp_response_read"}
    if family == "x509_ocsp_request":
        return COMMON | {"TC_X509_ocsp_request_write"}
    if family == "x509_ocsp_workflows":
        name = "response_verify" if selector == "x509-ocsp-verify" else "request_encode"
        return COMMON | PATH_WORKSPACE | {f"TC_X509_ocsp_{name}"}
    if family == "x509_trust_anchor":
        if selector == "x509-trust-anchor-from-certificate":
            return COMMON | {"TC_X509_store_anchor_from_certificate"}
        return COMMON | {"TC_X509_trust_anchor_list_init", "TC_X509_trust_anchor_next"}
    if family == "x509_path":
        if selector == "x509-path-discover":
            return COMMON | PATH_WORKSPACE | {"TC_X509_path_build", "TC_X509_store_array_source"}
        if selector == "x509-path-discover-source":
            return COMMON | PATH_WORKSPACE | {"TC_X509_path_build"}
        return COMMON | PATH_WORKSPACE | {"TC_X509_path_validate", "TC_X509_path_validate_with_anchor"}
    if family == "x509_store":
        return COMMON | {f"TC_X509_store_{name}" for name in (
            "array_source", "prepare", "discard", "publish", "acquire", "release",
        )}
    if family == "x509_key":
        return COMMON | {"TC_X509_subject_public_key"}
    if family == "x509_time":
        operation = selector.removeprefix("x509-time-")
        return COMMON | {f"TC_X509_{X509_TIME[operation]}"}
    operation = selector.removeprefix(f"{family}-")
    if family == "tlv":
        return COMMON | TLV[operation.split("-", 1)[0]]
    if family == "lds":
        name = "hash_check" if operation.startswith("hash-check-") else operation.replace("-", "_")
        return COMMON | {f"TC_LDS_{name}"}
    return COMMON | {KEY.get(operation, "TC_DER_" + operation.replace("-", "_"))}


def assert_profile_rejected(profile, selection, reason):
    profile.write_text("schema = 1\nselect = " + json.dumps(selection) + "\n")
    failed = subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-p", "tiny-crypto-c-sys"],
        cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
        capture_output=True, text=True,
    )
    if not failed.returncode or reason not in failed.stderr:
        raise SystemExit(f"expected {reason!r} for {selection}, got {failed.stderr}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--family", choices=FAMILIES)
    args = parser.parse_args()
    registry = ROOT / "bindings/rust/sys/capabilities.toml"
    selectors = tomllib.loads(registry.read_text())["capabilities"]

    with TemporaryDirectory(prefix="tc-format-selectors-") as directory:
        profile = Path(directory) / "profile.toml"
        checked_sm_vectors = False
        for selector in selectors:
            if selector in {
                "x509-revocation-ocsp", "cms-validation", "piv-card-certificate-validation", "piv-card-check",
            }:
                continue
            if selector in {"piv-sm-link", "piv-vci"}:
                # The transport selectors are checked with each suite below.
                continue
            if selector in {"piv-federal-authenticate", "piv-federal-authenticate-pin"}:
                # The Federal route is tested with its on-link prerequisites below.
                continue
            if selector.startswith("piv-biometric-"):
                # These selectors compose explicitly with CHUID and the selected record reader.
                continue
            if selector in {"piv-security-authenticate", "piv-credential-validation"} or selector.startswith(
                "piv-security-digest-"
            ):
                # piv_security_authentication exercises the composed CHUID and CMS profiles below.
                continue
            if selector in CREDENTIALS:
                family = "credentials"
            elif selector in PIV:
                family = "piv"
            elif selector == "piv-cvc-read":
                family = "piv_cvc"
            elif selector == "piv-card-report":
                family = "piv_card_report"
            elif selector.startswith("piv-cvc-verify-"):
                family = "piv_cvc_verify"
            elif selector in {"piv-cvc-signer-authenticate", "twic-cvc-signer-authenticate"}:
                family = "piv_cvc_signer_authentication"
            elif selector in {"piv-certificate-profile", "twic-certificate-profile"}:
                family = "piv_certificate_profile"
            elif selector.startswith("piv-key-proof-"):
                family = "piv_key_proof"
            elif selector.startswith("twic-nexgen-key-proof-"):
                family = "twic_nexgen_key_proof"
            elif selector.startswith("piv-sm-"):
                family = "piv_sm"
            elif selector in {"piv-catalog", "twic-catalog-legacy", "twic-catalog-nexgen"}:
                family = "piv_catalog"
            elif selector in {"piv-inventory", "twic-inventory-legacy", "twic-inventory-nexgen",
                              "piv-card-crl-targets"}:
                family = "piv_inventory"
            elif selector.startswith("eac-cvc-"):
                family = "eac_cvc"
            elif selector.startswith("cms-attributes-"):
                family = "cms_attributes"
            elif selector.startswith("cms-signers-"):
                family = "cms_signers"
            elif selector.startswith(("cms-verify-digest", "cms-verify-content-")):
                family = "cms_verify"
            elif selector.startswith("cms-signer-path"):
                family = "cms_signer_path"
            elif selector.startswith("cms-signed-data-path-"):
                family = "cms_signed_data_path"
            elif selector == "validation-workspace":
                family = "validation_workspace"
            elif selector == "piv-chuid-authenticate":
                family = "piv_chuid_authentication"
            elif selector.startswith("piv-cms-"):
                family = "piv_cms"
            elif selector.startswith("twic-ccl-"):
                family = "twic_ccl"
            elif selector.startswith("key-challenge-"):
                family = "key_challenge"
            elif selector.startswith("x509-extension-"):
                family = "x509_extension"
            elif selector.startswith("x509-name-"):
                family = "x509_name"
            elif selector.startswith("x509-signature-native-"):
                family = "x509_native"
            elif selector.startswith("x509-signature-"):
                family = "x509_signature"
            elif selector == "x509-certificate-read":
                family = "x509_certificate"
            elif selector.startswith("x509-crl-prepare-") or selector == "x509-crl-verify-prepared":
                family = "x509_crl_prepare"
            elif selector == "x509-crl-resolve":
                family = "x509_crl_resolve"
            elif selector == "x509-trust-validate":
                family = "x509_trust"
            elif selector == "x509-crl-index":
                family = "x509_crl_index"
            elif selector.startswith("x509-crl-"):
                family = "x509_crl"
            elif selector == "x509-ocsp-read":
                family = "x509_ocsp"
            elif selector == "x509-ocsp-request":
                family = "x509_ocsp_request"
            elif selector == "x509-ocsp-verify" or selector.startswith("x509-ocsp-request-from-certificate-"):
                family = "x509_ocsp_workflows"
            elif selector.startswith("x509-trust-anchor-"):
                family = "x509_trust_anchor"
            elif selector in {"x509-path-validate", "x509-path-discover", "x509-path-discover-source"}:
                family = "x509_path"
            elif selector == "x509-store-snapshot":
                family = "x509_store"
            elif selector.startswith("x509-public-key-"):
                family = "x509_key"
            elif selector.startswith("x509-time-"):
                family = "x509_time"
            else:
                family = selector.split("-", 1)[0]
            if family not in FAMILIES or (args.family and args.family != family):
                continue
            print(selector, flush=True)
            selected = [selector]
            if selector == "piv-card-crl-targets":
                selected.extend(("piv-inventory", "piv-select"))
            if selector == "piv-cvc-verify-intermediate":
                selected.append("piv-cvc-verify-p256")
            if selector == "x509-crl-verify-prepared":
                selected.append("x509-crl-prepare-sha256")
            if selector == "x509-trust-validate":
                selected.append("x509-crl-resolve")
            if "x509-crl-resolve" in selected:
                selected.extend(("x509-crl-index", "x509-path-discover"))
            if family == "piv_chuid_authentication":
                selected.extend((*CHUID_TRUST, "piv-certificate-profile", "piv-object-chuid"))
            if family == "piv_cvc_signer_authentication":
                selected.extend((*CVC_TRUST, "piv-cvc-verify-p256"))
                if selector.startswith("twic-"):
                    selected.append("piv-cvc-signer-authenticate")
            selection = ", ".join(f'"{capability}"' for capability in selected)
            profile.write_text(f"schema = 1\nselect = [{selection}]\n")
            card_object = family == "piv" and "-object-" in selector
            corpus_cases = card_object or family in {"piv_cvc", "piv_cvc_verify", "eac_cvc", "piv_sm"}
            test_args = ["--", "--include-ignored"] if corpus_cases or family == "piv_certificate_profile" else []
            if family == "piv_sm" and not checked_sm_vectors:
                subprocess.run([sys.executable, str(ROOT / "tools/sm_fixtures.py"),
                                "--check-standalone", str(ROOT / "tests/vectors/piv/synthetic/sm")],
                               check=True)
                checked_sm_vectors = True
            if family == "cms_signed_data_path":
                # The runtime fixtures use composed CMS profiles below.
                symbols = archive_symbols("", profile)
            else:
                test_target = "cms_signer_path_link" if family == "cms_signer_path" else family
                symbols = tested_archive_symbols(
                    "", test_target, *test_args, profile=profile, vector_root=ROOT / "tests/vectors",
                )
            if selector in {
                "piv-catalog", "validation-workspace",
                "piv-inventory", "piv-card-crl-targets", "piv-card-report",
                "piv-get-data", "piv-object-bit-group", "piv-object-security", "twic-ccl-snapshot",
                "piv-object-certificate-sm-signer-decode", "x509-signature-certificate",
                "x509-ocsp-read", "x509-ocsp-request", "cms-signers-der", "cms-signers-ber",
                "x509-path-discover", "x509-path-discover-source", "x509-store-snapshot", "x509-crl-index",
            }:
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--doc"],
                    cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)}, check=True,
                )
            assert_symbols(selector, public_symbols(symbols), expected_symbols(family, selector))
            if family == "piv_chuid_authentication":
                required = {"tc_piv_chuid_binding", "tc_piv_apply_content_signer_policy"}
                assert_symbols(selector, symbols & required, required)
                unrelated = {"TC_PIV_CHUID_validate", "TC_CMS_validate", "TC_X509_validate",
                             "TC_LDS_read_content", "TC_PIV_security_read", "tc_piv_cbeff_read",
                             "tc_x509_native_verify_message", "tc_piv_link_status"}
                assert_symbols(selector, symbols & unrelated, set())
            if family == "piv_certificate_profile":
                unrelated = {"tc_cms_signer_info_read_checked", "tc_x509_path_build_work",
                             "tc_x509_crl_scope_prepare", "tc_piv_get_data",
                             "tc_x509_native_verify_message", "tc_hash_core_init"}
                assert_symbols(selector, symbols & unrelated, set())
            if family == "piv_cvc_signer_authentication":
                helpers = {"tc_piv_cvc_signer_policy", "tc_piv_oid_identify"}
                twic = {"tc_twic_oid_identify"}
                assert_symbols(selector, symbols & helpers, helpers)
                assert_symbols(selector, symbols & twic, twic if selector.startswith("twic-") else set())
                unrelated = {"TC_PIV_content_signer_validate", "TC_PIV_CVC_validate", "TC_PIV_oid_identify",
                             "TC_CMS_validate", "TC_X509_validate", "tc_piv_chuid_binding",
                             "tc_piv_card_identifiers_match", "tc_x509_native_verify_message"}
                assert_symbols(selector, symbols & unrelated, set())
            if family == "piv_cvc_verify":
                unrelated = {"tc_x509_path_build_work", "tc_x509_crl_source_layout",
                             "tc_x509_native_verify_message"}
                assert_symbols(selector, symbols & unrelated, set())
                expected_digest = ({"tc_hash_core_digest"}
                                   if selector.endswith("-intermediate") else set())
                assert_symbols(selector, symbols & {"tc_hash_core_digest"}, expected_digest)
            if family == "piv_key_proof":
                unrelated = {"tc_mp_power_padded", "tc_mp_power_window",
                             "tc_x509_path_build_work", "tc_piv_sm_security"}
                assert_symbols(selector, symbols & unrelated, set())
                hash_core = {"tc_hash_core_init", "tc_hash_core_update"}
                assert_symbols(
                    selector, symbols & hash_core, hash_core if selector.endswith("-pss") else set(),
                )
            if family == "twic_nexgen_key_proof":
                unrelated = {"tc_mp_power_padded", "tc_mp_power_window",
                             "tc_x509_path_build_work", "tc_piv_sm_security"}
                assert_symbols(selector, symbols & unrelated, set())
                assert_symbols(selector, symbols & {"tc_hash_core_digest"}, {"tc_hash_core_digest"})
            if selector in {"x509-path-discover", "x509-path-discover-source"}:
                unrelated = {"tc_snapshot_publish_commit", "tc_x509_path_validate_budget",
                             "tc_hash_update", "tc_x509_crl_source_layout",
                             "tc_pki_source_select_anchor", "tc_x509_ocsp_response_verify_path"}
                assert_symbols(selector, symbols & unrelated, set())
            if family == "x509_store":
                unrelated = {symbol for symbol in symbols if symbol.startswith((
                    "tc_x509_path_", "tc_x509_read", "tc_tlv_", "tc_hash_",
                ))}
                assert_symbols(selector, unrelated, set())
            if family == "piv_catalog":
                expected = {"tc_twic_catalog"} if selector.startswith("twic-") else set()
                catalog_providers = {
                    symbol for symbol in symbols
                    if symbol.startswith(("tc_twic_", "tc_piv_", "tc_apdu_", "tc_tlv_"))
                }
                assert_symbols(selector, catalog_providers, expected)
            if family == "piv_sm":
                kdf = "tc_sskdf_sha256" if selector == "piv-sm-cs2" else "tc_sskdf_sha384"
                assert_symbols(selector, {s for s in symbols if s.startswith("tc_sskdf_")}, {kdf})
            if family == "eac_cvc":
                unrelated = {"tc_x509_read", "tc_hash_update", "tc_x509_signature_verify"}
                if selector == "eac-cvc-check-encoding":
                    unrelated.update({"tc_tlv_read_definite", "tc_tlv_reader_init", "tc_tlv_walk",
                                      "tc_der_oid_contents"})
                if selector == "eac-cvc-extensions":
                    unrelated.add("tc_tlv_walk")
                assert_symbols(selector, symbols & unrelated, set())
            if family == "x509_name":
                unrelated = {"tc_x509_read", "tc_x509_signature_verify", "tc_pki_octets_implicit"}
                if selector.endswith("-read"):
                    unrelated.add("tc_unicode_prepare")
                if unrelated & symbols:
                    raise SystemExit(f"{selector}: archive contains {unrelated & symbols}")
            if family in {"cms", "cms_attributes", "cms_signers"}:
                unrelated = {"tc_x509_read", "tc_x509_signature_verify", "tc_unicode_prepare",
                             "tc_hash_update", "tc_cms_signer_verify"}
                if family in {"cms_signers", "cms_attributes"}:
                    unrelated.update({"tc_cms_signed_data_read", "tc_cms_signed_data_version_check"})
                if family == "cms_attributes":
                    unrelated.add("tc_cms_signer_info_read")
                if unrelated & symbols:
                    raise SystemExit(f"{selector}: archive contains {unrelated & symbols}")
            if family in {"cms_signer_path", "cms_signed_data_path"}:
                unrelated = {symbol for symbol in symbols if symbol.startswith((
                    "tc_x509_crl_", "tc_snapshot_", "tc_validation_",
                ))}
                if family == "cms_signer_path":
                    unrelated.update(symbol for symbol in symbols
                                     if symbol.startswith("tc_cms_signed_data_"))
                else:
                    unrelated.update(symbols & {"tc_cms_signer_info_read_checked"})
                assert_symbols(selector, unrelated | (symbols & {"tc_cms_signer_verify"}), set())
            if family == "piv_cms":
                unrelated = {symbol for symbol in symbols if symbol.startswith((
                    "tc_x509_path_", "tc_x509_crl_", "tc_hash_core_", "tc_cms_signer_verify",
                    "tc_cms_signed_data_check", "tc_cms_classify_certificate",
                ))}
                assert_symbols(selector, unrelated, set())
            if family == "x509_crl":
                unrelated = {"tc_x509_read", "tc_unicode_prepare",
                             "tc_hash_update", "tc_x509_crl_tbs_hash_init"}
                if selector.endswith("-extensions"):
                    unrelated.add("tc_x509_crl_read")
                else:
                    unrelated.add("tc_x509_crl_extension_info_read")
                if unrelated & symbols:
                    raise SystemExit(f"{selector}: archive contains {unrelated & symbols}")
            if family == "x509_crl_prepare":
                unrelated = {"tc_x509_read", "tc_x509_crl_find", "tc_x509_crl_read",
                             "tc_x509_path_build_work",
                             "tc_x509_crl_scope_prepare", "tc_x509_signature_verify",
                             "tc_x509_native_verify_digest"}
                assert_symbols(selector, symbols & unrelated, set())
                expected_digest = set() if selector.endswith("-memory") else {"tc_hash_core_init"}
                assert_symbols(selector, symbols & {"tc_hash_core_init"}, expected_digest)
                crl_digest_verifier = {"tc_x509_crl_digest_signature"}
                assert_symbols(selector, symbols & crl_digest_verifier,
                               crl_digest_verifier if selector == "x509-crl-verify-prepared" else set())
            if family == "x509_crl_index":
                unrelated = {"tc_hash_core_init", "tc_x509_crl_digest_signature",
                             "tc_x509_path_build_work", "tc_x509_crl_scope_prepare"}
                assert_symbols(selector, symbols & unrelated, set())
            if family in {"x509_crl_resolve", "x509_trust"}:
                unrelated = {"tc_hash_core_init", "tc_x509_crl_tbs_hash_init",
                             "tc_x509_ocsp_response_verify_path", "tc_x509_native_verify_digest"}
                assert_symbols(selector, symbols & unrelated, set())
                coverage = {"tc_x509_path_revocation_coverage"}
                assert_symbols(selector, symbols & coverage,
                               coverage if family == "x509_trust" else set())
            if family in {"x509_ocsp", "x509_ocsp_request"}:
                unrelated = {"tc_hash_update", "tc_x509_read", "tc_x509_signature_verify",
                             "tc_x509_ocsp_response_verify_path", "tc_x509_path_validate"}
                if family == "x509_ocsp_request":
                    unrelated.update({"tc_der_read", "tc_tlv_reader_init", "tc_tlv_walk",
                                      "tc_sha1_digest", "tc_sha256_digest"})
                assert_symbols(selector, symbols & unrelated, set())
            if card_object:
                providers = {
                    "tc_piv_container_contents", "tc_credential_hex_digit", "tc_tlv_read_definite",
                    "tc_tlv_reader_init", "tc_tlv_walk", "tc_twic_aid_known", "tc_gzip_decode",
                    "tc_crc32_update",
                }
                required = set()
                biometric = selector.endswith(("-fingerprint", "-face")) or selector.startswith("piv-object-cbeff")
                if selector != "piv-object-discovery-pin-reference" and not biometric:
                    required.add("tc_tlv_read_definite")
                if selector == "twic-object-discovery":
                    required.add("tc_twic_aid_known")
                if "discovery" not in selector and not biometric:
                    required.add("tc_tlv_reader_init")
                    if selector != "piv-object-bit-group":
                        required.add("tc_piv_container_contents")
                    if selector == "piv-object-key-history":
                        required.add("tc_credential_hex_digit")
                if "certificate-" in selector and selector.endswith("-decode"):
                    required.update(("tc_gzip_decode", "tc_crc32_update"))
                assert_symbols(selector, symbols & providers, required)
                if selector.startswith("piv-object-cbeff"):
                    private = {
                        "tc_piv_cbeff_read", "tc_piv_cbeff_metadata_read", "tc_piv_cbeff_format_identify",
                        "tc_x509_time_compare", "tc_piv_security_read",
                    }
                    required_cbeff = {
                        "piv-object-cbeff": {"tc_piv_cbeff_read"},
                        "piv-object-cbeff-metadata": {
                            "tc_piv_cbeff_read", "tc_piv_cbeff_metadata_read", "tc_x509_time_compare",
                        },
                        "piv-object-cbeff-format": {"tc_piv_cbeff_format_identify"},
                    }
                    assert_symbols(selector, symbols & private, required_cbeff[selector])
                if selector in {"piv-object-printed", "twic-object-printed"}:
                    text = {"tc_credential_month3", "tc_credential_day_month_year", "tc_x509_time_compare"}
                    required_text = {"tc_credential_month3"}
                    if selector == "twic-object-printed":
                        required_text.add("tc_credential_day_month_year")
                    assert_symbols(selector, symbols & text, required_text)
            if family == "x509_native":
                engine = {"tc_pki_signature_oid_classify"}
                assert_symbols(selector, symbols & engine, engine if selector.endswith("-message") else set())
            if family == "x509_signature":
                assert_symbols(
                    selector, symbols & {"tc_hash_info_get"},
                    {"tc_hash_info_get"} if not selector.endswith("-message") else set(),
                )
            if family == "x509_key":
                engine = {"tc_der_rsa_public", "tc_pki_pss_read"}
                required = {
                    "x509-public-key-rsa": {"tc_der_rsa_public"},
                    "x509-public-key-rsa-pss": engine,
                }
                assert_symbols(selector, symbols & engine, required.get(selector, set()))
            if family == "x509_time":
                assert_symbols(
                    selector, {name for name in symbols if name.startswith("tc_tlv_")}, set(),
                )
            if family == "twic_ccl":
                engine = {"tc_snapshot_prepare", "tc_credential_hex_decode"}
                required = {
                    "twic-ccl-row": {"tc_credential_hex_decode"},
                    "twic-ccl-stream": {"tc_credential_hex_decode"},
                    "twic-ccl-csv-lookup": {"tc_credential_hex_decode"},
                    "twic-ccl-snapshot": {"tc_snapshot_prepare"},
                }
                assert_symbols(selector, symbols & engine, required.get(selector, set()))
            if selector in {"twic-object-encrypt", "twic-object-decrypt"}:
                block = "inverse" if selector.endswith("decrypt") else "cipher"
                rounds = {name for name in symbols if name in {"tc_aes_cipher_rounds", "tc_aes_inverse_rounds"}}
                assert_symbols(selector, rounds, {f"tc_aes_{block}_rounds"})
        if args.family in {None, "x509_certificate"}:
            # Exercise the combined certificate checks without pulling in path validation.
            selection = ["x509-certificate-read", "x509-time-valid-at", "x509-name-equal",
                         "x509-signature-certificate", "x509-name-constraints-check"]
            profile.write_text(f"schema = 1\nselect = {json.dumps(selection)}\n")
            symbols = tested_archive_symbols(
                "", "x509_certificate", "--", "--include-ignored",
                profile=profile, vector_root=ROOT / "tests/vectors",
            )
            assert_symbols(selection, public_symbols(symbols), COMMON | {
                "TC_X509_read", "TC_X509_valid_at", "TC_X509_name_equal",
                "TC_X509_signature_verify", "TC_X509_issuer_check",
                "TC_X509_name_constraints_check", "TC_X509_certificate_names_check",
            })
        if args.family in {None, "x509_crl_prepare"}:
            profile.write_text(
                'schema = 1\nselect = ["x509-crl-prepare-source-sha256", "x509-crl-prepare-source-sha384", '
                '"x509-crl-prepare-sha256", "x509-crl-prepare-sha512", "x509-crl-verify-prepared"]\n'
            )
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "x509_crl_prepare"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)}, check=True,
            )
        if args.family in {None, "x509_crl_index"}:
            profile.write_text(
                'schema = 1\nselect = ["x509-crl-index", "x509-crl-prepare-sha256"]\n'
            )
            for selection in (["--test", "x509_crl_index"], ["--doc"]):
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", *selection],
                    cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)}, check=True,
                )
        if args.family in {None, "x509_crl_resolve"}:
            profile.write_text(
                'schema = 1\nselect = ["x509-crl-resolve", "x509-crl-index", "x509-path-discover", '
                '"x509-certificate-read", "x509-crl-prepare-sha256", "x509-signature-native-message", '
                '"x509-signature-native-digest", "rsa2048-pkcs1v15-verify-sha256", "sha256"]\n'
            )
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "x509_crl_resolve",
                 "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )
        if args.family in {None, "x509_revocation_ocsp"}:
            profile.write_text('schema = 1\nselect = ["x509-revocation-ocsp"]\n')
            rejected = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                capture_output=True, text=True,
            )
            if (rejected.returncode == 0 or
                    "x509-revocation-ocsp requires x509-crl-resolve and x509-ocsp-verify" not in rejected.stderr):
                raise SystemExit(f"held-path OCSP without its inputs was not rejected: {rejected.stderr}")

            base = [
                "x509-ocsp-verify", "x509-crl-resolve", "x509-crl-index",
                "x509-trust-anchor-from-certificate",
                "x509-signature-native-message", "rsa2048-pkcs1v15-verify-sha256",
                "rsa3072-pkcs1v15-verify-sha256",
                "rsa3072-pss-verify-sha256-mgf1-sha256", "sha256",
            ]
            profile.write_text("schema = 1\nselect = " + json.dumps([
                *base, "x509-path-discover",
            ]) + "\n")
            symbols = archive_symbols("", profile)
            for discovery, trust in (
                ("x509-path-discover", []),
                ("x509-path-discover", ["x509-trust-validate"]),
                ("x509-path-discover-source", ["x509-trust-validate"]),
            ):
                profile.write_text("schema = 1\nselect = " + json.dumps([
                    *base, *trust, discovery, "x509-revocation-ocsp",
                ]) + "\n")
                if not trust:
                    assert_symbols("held-path OCSP", archive_symbols("", profile), symbols)
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                     "x509_revocation_ocsp", "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )
        if args.family in {None, "x509_trust"}:
            selection = [
                *CVC_TRUST, "validation-workspace", "cms-validation", "cms-verify-digest-sha256",
                "cms-signed-data-path-sha256", "x509-certificate-read", "x509-signature-native-message",
                "rsa2048-pkcs1v15-verify-sha256", "sha256", "piv-certificate-profile",
                "piv-card-certificate-validation",
            ]
            profile.write_text("schema = 1\nselect = " + json.dumps(selection) + "\n")
            symbols = archive_symbols("", profile)
            assert_symbols("retained certificate", symbols & CARD_VALIDATION, {"TC_PIV_card_certificate_validate"})
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "x509_trust",
                 "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )

            source = ["x509-crl-resolve", "x509-crl-index", "x509-path-discover-source"]
            profile.write_text(
                f"schema = 1\nselect = {json.dumps(source + ['x509-trust-validate'])}\n"
            )
            expected = expected_symbols("x509_trust", "x509-trust-validate")
            expected -= {"TC_X509_store_array_source"}
            assert_symbols("callback-only trust", public_symbols(archive_symbols("", profile)), expected)

            verifier = [
                "x509-certificate-read", "x509-signature-native-message",
                "x509-signature-native-digest", "rsa2048-pkcs1v15-verify-sha256", "sha256",
            ]
            for target, extra in (
                ("x509_crl_resolve", ["x509-crl-prepare-sha256"]),
                ("cms_trust", [
                    "x509-trust-validate", "cms-signed-data-path-sha256",
                    "validation-workspace", "cms-validation", "cms-verify-digest-sha256",
                    "twic-object-chuid-signed", "piv-object-security", "x509-trust-anchor-info",
                ]),
            ):
                profile.write_text(f"schema = 1\nselect = {json.dumps(source + verifier + extra)}\n")
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust",
                     "--test", target, "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )
        if args.family in {None, "piv_sm_link"}:
            for suite in ("piv-sm-cs2", "piv-sm-cs7"):
                profile.write_text(f'schema = 1\nselect = ["piv-sm-link", "{suite}"]\n')
                expected = expected_symbols("piv_sm", suite) | PIV_SM_LINK
                assert_symbols(suite + " protected link", public_symbols(archive_symbols("", profile)), expected)
                profile.write_text(
                    f'schema = 1\nselect = ["piv-sm-link", "{suite}", "piv-select", '
                    '"piv-verify-status", "piv-link-state"]\n'
                )
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "piv_sm_link",
                     "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )
        if args.family in {None, "piv_vci"}:
            profile.write_text('schema = 1\nselect = ["piv-vci"]\n')
            rejected = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                capture_output=True, text=True,
            )
            if rejected.returncode == 0 or "piv-vci requires piv-sm-cs2 or piv-sm-cs7" not in rejected.stderr:
                raise SystemExit(f"piv-vci without a suite: {rejected.stderr}")
            for suite in ("piv-sm-cs2", "piv-sm-cs7"):
                profile.write_text(f'schema = 1\nselect = ["piv-vci", "{suite}"]\n')
                expected = expected_symbols("piv_sm", suite) | PIV_SM_LINK | {
                    "TC_PIV_discovery_get", "TC_PIV_vci_establish",
                }
                actual = public_symbols(archive_symbols("", profile))
                assert_symbols(suite + " virtual contact interface", actual, expected)
                profile.write_text(f'schema = 1\nselect = ["piv-vci", "{suite}", "piv-select"]\n')
                env = {
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "piv_vci",
                     "--", "--include-ignored"],
                    cwd=ROOT, env=env, check=True,
                )
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--doc"],
                    cwd=ROOT, env=env, check=True,
                )
        if args.family in {None, "piv_inventory"}:
            for selection in (
                ["piv-inventory", "piv-select", "twic-catalog-nexgen", "twic-select"],
                ["twic-inventory-nexgen", "twic-select", "piv-card-crl-targets"],
            ):
                profile.write_text("schema = 1\nselect = " + json.dumps(selection) + "\n")
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "piv_inventory"],
                    cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)}, check=True,
                )

        if args.family in {None, "piv_key_proof"}:
            common = ('"piv-select", "piv-object-certificate-slot-decode", '
                      '"x509-signature-native-digest", "p384-ecdsa-verify-prehashed"')
            for modes in (
                '"piv-key-proof-ecdsa-p256", "piv-key-proof-rsa2048-pkcs1v15", '
                '"piv-key-proof-rsa2048-pss", "p256-ecdsa-verify-prehashed", '
                '"rsa2048-pkcs1v15-verify-sha256", "rsa2048-pss-verify-sha256-mgf1-sha256", '
                '"piv-vci", "piv-sm-cs2"',
                '"piv-key-proof-ecdsa-p384"',
            ):
                profile.write_text(f"schema = 1\nselect = [{common}, {modes}]\n")
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "piv_key_proof",
                     "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )
        if args.family in {None, "twic_nexgen_key_proof"}:
            profile.write_text(
                'schema = 1\nselect = ["piv-select", "twic-select", '
                '"twic-nexgen-key-proof-ecdsa-p384", '
                '"twic-nexgen-key-proof-rsa2048-pkcs1v15", "twic-nexgen-key-proof-rsa2048-pss", '
                '"x509-signature-native-digest", "rsa2048-pkcs1v15-verify-sha256", '
                '"rsa2048-pss-verify-sha256-mgf1-sha256", "piv-sm-cs2"]\n',
            )
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "twic_nexgen_key_proof",
                 "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )
        if args.family in {None, "piv_cvc_verify"}:
            profile.write_text('schema = 1\nselect = ["piv-cvc-verify-intermediate"]\n')
            rejected = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                capture_output=True, text=True,
            )
            diagnostic = "piv-cvc-verify-intermediate requires a CVC verification curve"
            if rejected.returncode == 0 or diagnostic not in rejected.stderr:
                raise SystemExit(f"Expected selector error ({diagnostic}): {rejected.stderr}")

            profile.write_text('schema = 1\nselect = ["piv-cvc-verify-p256", "p384-validate-public-key"]\n')
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "piv_cvc_verify",
                 "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )
            symbols = public_symbols(archive_symbols("", profile))
            assert_symbols("P-256 CVC with P-384 public validation", symbols, COMMON | {
                "TC_PIV_CVC_chain_verify", "TC_EC_coordinate_bytes", "TC_EC_operation_work",
                "TC_EC_validate_public_key",
            })

        if args.family in {None, "piv_federal_authentication"}:
            base = [
                "piv-federal-authenticate", *CHUID_TRUST, "piv-catalog", "piv-select",
                "piv-get-data", "piv-pin-verify", "piv-object-certificate-slot-decode",
                "piv-certificate-profile", "piv-object-chuid", "piv-chuid-authenticate",
                "piv-object-security", "piv-cms-security", "piv-security-authenticate",
                "piv-security-digest-sha256", "piv-key-proof-rsa2048-pkcs1v15",
                "rsa2048-pkcs1v15-verify-sha256", "rsa3072-pss-verify-sha256-mgf1-sha256",
                "x509-time-unix", "x509-trust-anchor-from-certificate",
                "x509-signature-native-message", "x509-signature-native-digest", "sha256",
                "tlv-read-iso7816",
            ]
            profile.write_text("schema = 1\nselect = " + json.dumps(base) + "\n")
            symbols = archive_symbols("", profile)
            wanted = {"tc_piv_catalog_access_met", "TC_PIV_get_data", "TC_PIV_key_prove"}
            assert_symbols("Federal PIV", symbols & wanted, wanted)
            unrelated = {"TC_PIV_card_check", "TC_PIV_card_prove_keys", "TC_PIV_inventory_read",
                         "TC_PIV_SM_key_request", "TC_CMS_validate", "TC_X509_validate"}
            assert_symbols("Federal PIV", symbols & unrelated, set())
            profile.write_text("schema = 1\nselect = " + json.dumps([
                *base, "piv-federal-authenticate-pin",
            ]) + "\n")
            assert_symbols("Federal PIV PIN proof", archive_symbols("", profile), symbols)

            native = Path(directory) / "card-simulator"
            subprocess.run(
                ["cmake", "-S", str(ROOT), "-B", str(native), "-DCMAKE_BUILD_TYPE=Release",
                 "-DTINY_CRYPTO_BUILD_TESTS=ON"], cwd=ROOT, check=True,
            )
            subprocess.run(
                ["cmake", "--build", str(native), "--config", "Release",
                 "--target", "piv_card_transport", "--parallel", "4"],
                cwd=ROOT, check=True,
            )
            transport = "piv_card_transport.exe" if os.name == "nt" else "piv_card_transport"
            executable = next(path for path in [native / transport, native / "Release" / transport]
                              if path.is_file())
            protected = [
                *base, "piv-federal-authenticate-pin", "piv-sm-link", "piv-sm-cs7", "piv-vci", "piv-cvc-read",
                "piv-cvc-signer-authenticate", "piv-cvc-verify-p384",
                "piv-object-certificate-sm-signer-decode", "p384-ecdsa-verify-prehashed", "sha384",
                "piv-cms-biometric", "piv-object-cbeff", "piv-object-cbeff-metadata",
                "piv-object-cbeff-format", "piv-object-fingerprint", "piv-object-face",
                "piv-biometric-authenticate-fingerprint", "piv-biometric-authenticate-face-piv",
            ]
            for evidence in ((), LEAF_OCSP):
                profile.write_text("schema = 1\nselect = " + json.dumps([*protected, *evidence]) + "\n")
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                     "piv_federal_authentication", "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ, "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                        "PIV_TEST_CARD_TRANSPORT": str(executable),
                    }, check=True,
                )

        if args.family in {None, "piv_cvc_signer_authentication"}:
            profile.write_text("schema = 1\nselect = " + json.dumps([
                "piv-cvc-signer-authenticate", "piv-cvc-verify-p256",
            ]) + "\n")
            rejected = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                capture_output=True, text=True,
            )
            if rejected.returncode == 0 or "requires x509-trust-validate and a CVC verification curve" not in rejected.stderr:
                raise SystemExit(f"CVC signer authentication without trust was not rejected: {rejected.stderr}")
            profile.write_text("schema = 1\nselect = " + json.dumps([
                "piv-cvc-signer-authenticate", "twic-cvc-signer-authenticate", "piv-cvc-verify-p256",
                *CVC_TRUST, "piv-object-certificate-sm-signer-read", "x509-trust-anchor-from-certificate",
                "x509-signature-native-message", "x509-signature-native-digest",
                "p256-ecdsa-verify-prehashed", "sha256",
            ]) + "\n")
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                 "piv_cvc_signer_authentication", "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )

        for family, discovery in (
            ("x509_store", ["x509-store-snapshot", "x509-path-discover"]),
            ("x509_path", ["x509-path-discover-source"]),
        ):
            if args.family in {None, family}:
                profile.write_text(
                    "schema = 1\nselect = " + json.dumps(discovery + [
                        "x509-trust-anchor-info", "x509-signature-native-message",
                        "rsa2048-pkcs1v15-verify-sha256", "sha256",
                    ]) + "\n"
                )
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "x509_path",
                     "twic_fixture_uses_the_native_signature_provider", "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )

        if args.family in {None, "cms_signer_path"}:
            profile.write_text(
                'schema = 1\nselect = ["cms-signer-path-sha256", "cms-signed-data-der", "cms-signers-der", '
                '"twic-object-chuid-signed", "x509-trust-anchor-info", "x509-signature-native-message", '
                '"x509-signature-native-digest", "rsa2048-pkcs1v15-verify-sha256", "sha256"]\n'
            )
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "cms_signer_path",
                 "--test", "cms", "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )
        if args.family in {None, "piv_chuid_authentication"}:
            profile.write_text("schema = 1\nselect = " + json.dumps([
                "piv-chuid-authenticate", *CHUID_TRUST,
                "twic-object-chuid-signed", "piv-certificate-profile",
            ]) + "\n")
            rejected = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                capture_output=True, text=True,
            )
            if rejected.returncode == 0 or "requires a viable signed PIV or TWIC route" not in rejected.stderr:
                raise SystemExit(f"CHUID manifest without an enabled signed route: {rejected.stderr}")
            profile.write_text("schema = 1\nselect = " + json.dumps([
                "piv-chuid-authenticate", *CHUID_TRUST, "piv-cms-twic-oids",
                "twic-object-chuid-signed", "twic-certificate-profile", "x509-trust-anchor-info",
                "x509-signature-native-message", "x509-signature-native-digest",
                "rsa2048-pkcs1v15-verify-sha256", "sha256",
            ]) + "\n")
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                 "piv_chuid_authentication", "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )
        if args.family in {None, "twic_legacy_authentication"}:
            base = [
                "piv-chuid-authenticate", *CHUID_TRUST, "piv-cms-twic-oids",
                "twic-get-data", "piv-get-data",
                "piv-object-certificate-slot-read", "piv-object-chuid-legacy",
                "twic-object-chuid-signed", "twic-certificate-profile",
                "piv-security-authenticate", "piv-object-security", "piv-cms-security",
                "piv-security-digest-sha1", "piv-key-proof-rsa2048-pkcs1v15",
                "twic-ccl-snapshot", "twic-ccl-freshness", "x509-time-unix",
                "x509-certificate-read", "x509-trust-anchor-info",
                "x509-signature-native-message", "x509-signature-native-digest",
                "rsa2048-pkcs1v15-verify-sha256",
            ]
            selector = "twic-legacy-authenticate-live"
            profile.write_text("schema = 1\nselect = " + json.dumps(base) + "\n")
            primitive_symbols = archive_symbols("", profile)
            selected = [*base, selector]
            profile.write_text("schema = 1\nselect = " + json.dumps(selected) + "\n")
            composed_symbols = archive_symbols("", profile)
            assert_symbols(selector, public_symbols(composed_symbols), public_symbols(primitive_symbols))
            if "TC_TWIC_nexgen_key_prove" in composed_symbols:
                raise SystemExit("Legacy authentication selected the strict NEXGEN key proof")
            fingerprint = [
                "twic-object-decrypt", "tlv-read-iso7816", "piv-biometric-authenticate-fingerprint",
                "piv-cms-biometric", "piv-object-cbeff", "piv-object-cbeff-metadata",
                "piv-object-cbeff-format", "piv-object-fingerprint",
            ]
            for evidence in ([], fingerprint):
                profile.write_text("schema = 1\nselect = " + json.dumps([*selected, *evidence]) + "\n")
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                     "twic_legacy_replay", "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ, "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )
            invalid_profiles = (
                ("PIV GET DATA", [id for id in selected if id != "piv-get-data"]),
                ("RSA-2048 PKCS #1 v1.5", [
                    id if id != "piv-key-proof-rsa2048-pkcs1v15" else "piv-key-proof-rsa2048-pss"
                    for id in selected
                ]),
            )
            for requirement, unusable in invalid_profiles:
                profile.write_text("schema = 1\nselect = " + json.dumps(unusable) + "\n")
                rejected = subprocess.run(
                    ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                    cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                    capture_output=True, text=True,
                )
                if (rejected.returncode == 0
                        or "requires Legacy TWIC/PIV CHUID and 9E acquisition" not in rejected.stderr):
                    raise SystemExit(f"Legacy authentication without {requirement}: {rejected.stderr}")
        if args.family in {None, "twic_nexgen_authentication"}:
            base = [
                "piv-chuid-authenticate", *CHUID_TRUST, "piv-cms-twic-oids", "twic-select",
                "twic-object-chuid-signed", "twic-certificate-profile", "twic-ccl-snapshot",
                "twic-ccl-freshness", "x509-time-unix", "x509-trust-anchor-info",
                "x509-signature-native-message", "x509-signature-native-digest",
                "rsa2048-pkcs1v15-verify-sha256", "sha256",
            ]
            # RSA certificate verification and the card's proof algorithm are independent.
            ecc = [*base, "twic-nexgen-key-proof-ecdsa-p384", "p384-ecdsa-verify-prehashed",
                   "twic-nexgen-authenticate"]
            profile.write_text("schema = 1\nselect = " + json.dumps(ecc) + "\n")
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                 "twic_nexgen_authentication", "--no-run"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)}, check=True,
            )
            live = [
                "twic-get-data", "twic-object-certificate-read", "piv-security-authenticate",
                "piv-security-digest-sha256", "piv-object-security", "piv-cms-security",
            ]
            biometrics = [
                "piv-cms-biometric", "piv-object-cbeff", "piv-object-cbeff-metadata",
                "piv-object-cbeff-format", "piv-object-fingerprint", "twic-object-face",
                "piv-biometric-authenticate-fingerprint", "piv-biometric-authenticate-face-twic",
                "twic-object-decrypt", "tlv-read-iso7816",
            ]
            unusable = [capability for capability in base if capability != "twic-select"]
            unusable.extend(("twic-nexgen-authenticate", "twic-nexgen-key-proof-rsa2048-pkcs1v15"))
            profile.write_text("schema = 1\nselect = " + json.dumps(unusable) + "\n")
            rejected = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                capture_output=True, text=True,
            )
            if rejected.returncode == 0 or "a TWIC selection route" not in rejected.stderr:
                raise SystemExit(f"NEXGEN authentication without TWIC selection: {rejected.stderr}")
            unavailable_gzip = [
                *base, *live, "twic-nexgen-key-proof-rsa2048-pkcs1v15",
                "twic-nexgen-authenticate", "twic-nexgen-authenticate-live",
                "twic-nexgen-authenticate-live-gzip",
            ]
            profile.write_text("schema = 1\nselect = " + json.dumps(unavailable_gzip) + "\n")
            rejected = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                capture_output=True, text=True,
            )
            if rejected.returncode == 0 or "requires live NEXGEN authentication and TWIC certificate decoding" not in rejected.stderr:
                raise SystemExit(f"NEXGEN GZIP authentication without its decoder: {rejected.stderr}")
            unavailable_signer = [
                *base, *live, *biometrics, "twic-nexgen-key-proof-rsa2048-pkcs1v15",
                "twic-nexgen-authenticate", "twic-nexgen-authenticate-live",
                "twic-nexgen-authenticate-live-embedded-biometric-signer",
            ]
            profile.write_text("schema = 1\nselect = " + json.dumps(unavailable_signer) + "\n")
            rejected = subprocess.run(
                ["cargo", "check", "--locked", "-p", "tiny-crypto-rust"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                capture_output=True, text=True,
            )
            if rejected.returncode == 0 or "live embedded NEXGEN biometric signers require" not in rejected.stderr:
                raise SystemExit(f"NEXGEN authentication without the embedded signer provider: {rejected.stderr}")
            biometric_signer = [*biometrics, "piv-biometric-embedded-signer"]
            for padding, evidence, compatibility in (
                ("pkcs1v15", [], None),
                ("pkcs1v15", [*live, *LEAF_OCSP], None),
                ("pss", [*live, *biometric_signer], None),
                ("pkcs1v15", [*live, "twic-object-certificate-decode"], "twic-nexgen-authenticate-live-gzip"),
                ("pkcs1v15", [*live, *biometric_signer], "twic-nexgen-authenticate-live-embedded-biometric-signer"),
            ):
                selected = [*base, f"twic-nexgen-key-proof-rsa2048-{padding}", *evidence]
                if padding == "pss":
                    selected.append("rsa2048-pss-verify-sha256-mgf1-sha256")
                profile.write_text("schema = 1\nselect = " + json.dumps(selected) + "\n")
                parsed = archive_symbols("", profile)
                selected.append("twic-nexgen-authenticate")
                if evidence:
                    selected.append("twic-nexgen-authenticate-live")
                if compatibility:
                    selected.append(compatibility)
                profile.write_text("schema = 1\nselect = " + json.dumps(selected) + "\n")
                composed = archive_symbols("", profile)
                assert_symbols("NEXGEN authentication", public_symbols(composed), public_symbols(parsed))
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                     "twic_nexgen_authentication", "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )
        if args.family in {None, "piv_biometric_authentication"}:
            base = [
                "piv-chuid-authenticate", *CHUID_TRUST, "piv-cms-biometric", "piv-cms-twic-oids",
                "piv-object-cbeff", "piv-object-cbeff-metadata", "piv-object-cbeff-format",
                "twic-object-chuid-signed", "twic-certificate-profile", "x509-trust-anchor-info",
                "x509-signature-native-message", "x509-signature-native-digest",
                "rsa2048-pkcs1v15-verify-sha256", "sha256",
            ]
            for operation, reader in (
                ("fingerprint", "piv-object-fingerprint"),
                ("face-piv", "piv-object-face"),
                ("face-twic", "twic-object-face"),
            ):
                profile.write_text("schema = 1\nselect = " + json.dumps([*base, reader]) + "\n")
                parsed = archive_symbols("", profile)
                selector = f"piv-biometric-authenticate-{operation}"
                selection = [*base, reader, selector]
                profile.write_text("schema = 1\nselect = " + json.dumps(selection) + "\n")
                authenticated = archive_symbols("", profile)
                assert_symbols(selector, public_symbols(authenticated), public_symbols(parsed))
                distinct = {"tc_piv_apply_distinct_biometric_signer_policy", "tc_piv_biometric_signer_distinct"}
                assert_symbols(selector, authenticated & distinct, set())
                if operation == "fingerprint":
                    selection.append("piv-biometric-embedded-signer")
                    profile.write_text("schema = 1\nselect = " + json.dumps(selection) + "\n")
                    embedded = archive_symbols("", profile)
                    assert_symbols(selector, public_symbols(embedded), public_symbols(parsed))
                    assert_symbols(selector, embedded & distinct, distinct)
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                     "piv_chuid_authentication", "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )
        if args.family in {None, "piv_card_check"}:
            card = [
                *CHUID_TRUST, "validation-workspace", "cms-validation", "cms-verify-digest-sha256",
                "x509-certificate-read", "piv-card-certificate-validation",
                "piv-security-authenticate", "piv-cms-security", "piv-object-security",
                "piv-chuid-authenticate", "piv-credential-validation", "piv-card-report", "piv-card-check",
            ]
            piv = ["piv-inventory", "piv-object-chuid", "piv-certificate-profile"]
            twic = [
                "twic-inventory-legacy", "twic-object-chuid-signed", "piv-cms-twic-oids",
                "twic-certificate-profile", "piv-key-proof-rsa2048-pkcs1v15",
            ]
            for selection, reason in (
                (card, "piv-card-check requires a PIV or TWIC inventory selector"),
                (piv + ["piv-card-check"], "piv-card-check requires piv-card-report"),
                (card + piv + ["piv-cvc-read"], "piv-card-check with piv-cvc-read requires piv-sm-link"),
            ):
                assert_profile_rejected(profile, selection, reason)
            expected = {"TC_PIV_card_check", "TC_PIV_card_certificate_validate",
                        "TC_PIV_inventory_read", "TC_GZIP_decode"}
            for selection, operations in ((piv, expected), (twic, expected | {"TC_PIV_card_prove_keys"})):
                profile.write_text("schema = 1\nselect = " + json.dumps(card + selection) + "\n")
                symbols = archive_symbols("", profile)
                assert_symbols("composed card check", symbols & CARD_VALIDATION, operations)

        if args.family in {None, "piv_security_authentication"}:
            base = [
                "piv-chuid-authenticate", *CHUID_TRUST, "piv-cms-twic-oids",
                "piv-cms-security", "piv-object-security", "twic-object-chuid-signed",
                "twic-certificate-profile", "x509-trust-anchor-info",
                "x509-signature-native-message", "x509-signature-native-digest",
                "rsa2048-pkcs1v15-verify-sha256", "sha256", "sha1",
            ]

            def security_archive(selection):
                profile.write_text("schema = 1\nselect = " + json.dumps(selection) + "\n")
                return archive_symbols("", profile)

            parsed = security_archive(base)
            auth = [*base, "piv-security-authenticate"]
            authenticated = security_archive(auth)
            assert_symbols("Security Object authentication", public_symbols(authenticated), public_symbols(parsed))
            private = {"tc_lds_read_content_profile", "tc_piv_security_hash_check"}
            assert_symbols("Security Object authentication", authenticated & private, {"tc_lds_read_content_profile"})
            assert_symbols("Security Object parsing", parsed & private, set())
            raw = security_archive([*base, "lds-hash-check-sha1"])
            assert_symbols("raw LDS checking", public_symbols(raw), public_symbols(parsed) | {"TC_LDS_hash_check"})
            assert_symbols("raw LDS checking", raw & private, set())
            composed = {
                "TC_PIV_CHUID_validate", "TC_PIV_security_group_find", "TC_PIV_security_authenticate",
                "TC_PIV_security_digest_check", "TC_PIV_security_validate",
                "TC_PIV_biometric_validate", "TC_PIV_CVC_validate",
                "TC_PIV_content_signer_validate", "TC_TWIC_unsigned_CHUID_validate",
            }
            assert_symbols("standalone Security Object", authenticated & composed, set())
            selection = [
                *auth, "piv-credential-validation", "validation-workspace", "cms-validation",
                "x509-certificate-read", "cms-verify-digest-sha256",
                "twic-object-chuid-unsigned", "twic-object-decrypt", "twic-tpk-contents",
                "piv-cms-biometric", "piv-object-cbeff-format",
                "piv-object-cbeff-metadata", "piv-cvc-read", "piv-cvc-verify-p256",
                "piv-cvc-signer-authenticate", "piv-object-certificate-sm-signer-read",
                "x509-trust-anchor-from-certificate", "p256-ecdsa-verify-prehashed",
            ]
            for missing in ("cms-validation", "piv-security-authenticate"):
                assert_profile_rejected(
                    profile, [item for item in selection if item != missing],
                    "piv-credential-validation requires cms-validation and piv-security-authenticate",
                )
            validation = security_archive(selection)
            assert_symbols("credential validation", validation & composed, composed)
            assert_symbols("credential validation", validation & CARD_VALIDATION, set())
            retained = security_archive([*selection, "piv-card-certificate-validation", *LEAF_OCSP])
            assert_symbols("retained certificate with OCSP", retained & CARD_VALIDATION, {
                "TC_PIV_card_certificate_validate", "TC_PIV_card_certificate_validate_with_ocsp",
            })

            def replay_security(*extra):
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                     "piv_security_authentication", *extra, "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )

            replay_security("--test", "piv_cvc_signer_authentication")
            for digest in ("sha1", "sha224", "sha256", "sha384", "sha512"):
                selection = [*auth, f"piv-security-digest-{digest}"]
                if digest in {"sha1", "sha256"}:
                    selection.append("cms-verify-ber")
                if digest not in {"sha1", "sha256"}:
                    # Use the same hash engine in the baseline public-symbol comparison.
                    baseline = public_symbols(security_archive([*auth, digest]))
                    selection.append(digest)
                else:
                    baseline = public_symbols(authenticated)
                symbols = security_archive(selection)
                assert_symbols(digest, public_symbols(symbols), baseline)
                assert_symbols(digest, symbols & private, private)
                if digest in {"sha1", "sha256"}:
                    replay_security()
        if args.family in {None, "piv_cms"}:
            profile.write_text(
                'schema = 1\nselect = ["piv-cms-chuid", "piv-cms-security", "piv-cms-twic-oids", '
                '"twic-object-chuid-signed", "twic-object-chuid-unsigned", "piv-object-security"]\n'
            )
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "piv_cms",
                 "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )
        if args.family in {None, "cms_signed_data_path"}:
            for digest in ("sha256", "sha384"):
                profile.write_text(
                    f'schema = 1\nselect = ["cms-signed-data-path-{digest}", "cms-verify-ber", '
                    '"twic-object-chuid-signed", "piv-object-security", "x509-trust-anchor-info", '
                    '"x509-signature-native-message", "x509-signature-native-digest", '
                    '"rsa2048-pkcs1v15-verify-sha256", "sha256"]\n'
                )
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                     "cms_signed_data_path", "--", "--include-ignored"],
                    cwd=ROOT, env={
                        **os.environ,
                        "TINY_CRYPTO_CONFIG": str(profile),
                        "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                    }, check=True,
                )
            profile.write_text(
                'schema = 1\nselect = ["cms-signed-data-path-sha256", "x509-trust-validate", '
                '"validation-workspace", "cms-validation", "cms-verify-digest-sha256", "x509-certificate-read", '
                '"x509-crl-resolve", "x509-crl-index", "x509-path-discover", "piv-object-security", '
                '"twic-object-chuid-signed", "x509-trust-anchor-info", "x509-signature-native-message", '
                '"x509-signature-native-digest", "rsa2048-pkcs1v15-verify-sha256", "sha256"]\n'
            )
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test",
                 "cms_trust", "--", "--include-ignored"],
                cwd=ROOT, env={
                    **os.environ,
                    "TINY_CRYPTO_CONFIG": str(profile),
                    "TINY_CRYPTO_VECTOR_ROOT": str(ROOT / "tests/vectors"),
                }, check=True,
            )
        if args.family in {None, "cms_verify"}:
            profile.write_text(
                'schema = 1\nselect = ["cms-verify-content-sha384", "cms-verify-digest-sha256", "sha256"]\n'
            )
            subprocess.run(
                ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--test", "cms_verify"],
                cwd=ROOT, env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)}, check=True,
            )


if __name__ == "__main__":
    main()
