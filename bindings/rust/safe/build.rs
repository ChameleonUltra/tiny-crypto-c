// SPDX-License-Identifier: GPL-2.0-or-later
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write,
    fs,
    path::PathBuf,
};

fn declare_cfg(condition: &str) {
    println!("cargo:rustc-check-cfg=cfg({condition})");
}

fn declare_cfg_values(condition: &str, values: &str) {
    println!("cargo:rustc-check-cfg=cfg({condition}, values({values}))");
}

fn emit_cfg(condition: &str, active: bool) {
    declare_cfg(condition);
    if active {
        println!("cargo:rustc-cfg={condition}");
    }
}

fn metadata(name: &str) -> String {
    let key = format!("DEP_TINY_CRYPTO_C_{name}");
    env::var(&key).unwrap_or_else(|_| panic!("missing native build metadata {key}"))
}

fn write_rsa_padding_profiles(
    selected: &str,
    scheme: &str,
    width_values: &str,
) -> BTreeSet<&'static str> {
    let mut operations = BTreeSet::new();
    let mut profiles: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    let mut public_widths = BTreeSet::new();
    let mut prepared_widths = BTreeSet::new();
    let mut private_widths = BTreeSet::new();
    let separator = format!("-{scheme}-");
    for (width, suffix) in selected
        .split(',')
        .filter_map(|name| name.strip_prefix("rsa")?.split_once(separator.as_str()))
    {
        let (operation, pair) = suffix
            .split_once("-sha")
            .expect("RSA padding operation and hash pair");
        let (hash, mgf) = pair.split_once("-mgf1-sha").expect("RSA hash pair");
        let operation = match operation {
            "encode" => "encode",
            "verify" => {
                public_widths.insert(width);
                "verify"
            }
            "verify-prepared" => {
                public_widths.insert(width);
                prepared_widths.insert(width);
                "verify_prepared"
            }
            "sign" => {
                private_widths.insert(width);
                "sign"
            }
            "sign-crt" => {
                private_widths.insert(width);
                "sign_crt"
            }
            "encrypt" => {
                public_widths.insert(width);
                "encrypt"
            }
            "decrypt" => {
                private_widths.insert(width);
                "decrypt"
            }
            "decrypt-crt" => {
                private_widths.insert(width);
                "decrypt_crt"
            }
            _ => panic!("unsupported {scheme} operation {operation}"),
        };
        operations.insert(operation);
        profiles
            .entry((width, hash, mgf))
            .or_default()
            .insert(operation);
    }
    for (condition, widths) in [
        ("public", public_widths),
        ("prepared", prepared_widths),
        ("private", private_widths),
    ] {
        let condition = format!("tc_rsa_{scheme}_{condition}");
        declare_cfg_values(&condition, width_values);
        for width in widths {
            println!("cargo:rustc-cfg={condition}=\"{width}\"");
        }
    }
    let mut source = format!("{scheme}_profiles!(\n");
    for ((width, hash, mgf), methods) in profiles {
        let modulus_bytes = format!("tc_rust_rsa_modulus_bytes_TC_RSA_{width}_BYTES");
        let (public, private) = if scheme == "pss" {
            let public = format!("tc_rust_rsa_verify_words_TC_RSA_VERIFY_{width}_WORDS");
            let private = if methods.contains("sign") || methods.contains("sign_crt") {
                format!("tc_rust_rsa_sign_words_TC_RSA_SIGN_{width}_WORDS")
            } else {
                String::new()
            };
            (public, private)
        } else {
            let public = format!("tc_rust_rsa_oaep_words_TC_RSA_ENCRYPT_{width}_WORDS");
            let private = if methods.contains("decrypt") || methods.contains("decrypt_crt") {
                format!("tc_rust_rsa_oaep_words_TC_RSA_DECRYPT_{width}_WORDS")
            } else {
                String::new()
            };
            (public, private)
        };
        let size = if scheme == "pss" {
            format!("TC_SHA{hash}_DIGESTLEN")
        } else {
            format!("tc_rust_rsa_oaep_overhead_TC_RSA_OAEP_SHA{hash}_OVERHEAD")
        };
        let methods = methods.into_iter().collect::<Vec<_>>().join(", ");
        writeln!(
            source,
            "    (rsa{width}_sha{hash}_mgf1_sha{mgf}, rsa{width}, {modulus_bytes}, Sha{hash}, {size}, Sha{mgf}, {public}, [{methods}], [{private}]),"
        )
        .expect("write RSA padding selections");
    }
    source.push_str(");\n");
    let path = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    fs::write(path.join(format!("{scheme}_profiles.rs")), source)
        .expect("write RSA padding profiles");
    operations
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=TINY_CRYPTO_CONFIG");
    if let Some(profile) = env::var_os("TINY_CRYPTO_CONFIG") {
        println!(
            "cargo:rerun-if-changed={}",
            PathBuf::from(profile).display()
        );
    }
    let supported = metadata("SUPPORTED");
    let values = supported
        .split(',')
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>();
    declare_cfg_values("tc_capability", &values.join(", "));
    declare_cfg("tc_has_status_result");
    for condition in [
        "tc_hash",
        "tc_hash_stream",
        "tc_has_execution",
        "tc_has_entropy",
        "tc_rsa_keygen",
        "tc_rsa_raw_public",
        "tc_rsa_raw_private",
        "tc_rsa_validate_key",
        "tc_rsa_validate_crt",
        "tc_rsa_derive_crt",
        "tc_rsa_key_components",
        "tc_rsa_sign_v15",
        "tc_rsa_sign_v15_crt",
        "tc_rsa_encode_v15",
        "tc_rsa_verify_v15",
        "tc_rsa_prepare_v15",
        "tc_rsa_encode_pss",
        "tc_rsa_verify_pss",
        "tc_rsa_prepare_pss",
        "tc_rsa_sign_pss",
        "tc_rsa_sign_pss_crt",
        "tc_rsa_encrypt_oaep",
        "tc_rsa_decrypt_oaep",
        "tc_rsa_decrypt_oaep_crt",
    ] {
        declare_cfg(condition);
    }
    let selected = metadata("CAPABILITIES");

    let digests = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];
    let mut hash = false;
    let mut hash_stream = false;
    for digest in digests {
        let oneshot = selected
            .split(',')
            .any(|name| name.strip_suffix("-oneshot") == Some(digest));
        let stream = selected
            .split(',')
            .any(|name| name.strip_suffix("-stream") == Some(digest));
        hash |= oneshot || stream;
        hash_stream |= stream;
        // Existing examples and vectors that use both operations keep the combined cfg.
        if oneshot && stream {
            println!("cargo:rustc-cfg=tc_capability=\"{digest}\"");
        }
    }
    if hash {
        println!("cargo:rustc-cfg=tc_hash");
    }
    if hash_stream {
        println!("cargo:rustc-cfg=tc_hash_stream");
    }
    declare_cfg("tc_x509_certificate");
    let capabilities = selected.split(',');
    let enabled = |name| capabilities.clone().any(|actual| actual == name);
    emit_cfg(
        "tc_piv_certificate_identity",
        enabled("piv-certificate-profile") || enabled("twic-certificate-profile"),
    );
    let scp01_host = enabled("scp01-host");
    let scp01_card = enabled("scp01-card");
    let scp02_host = enabled("scp02-host");
    let scp02_card = enabled("scp02-card");
    emit_cfg("tc_scp01", scp01_host || scp01_card);
    emit_cfg("tc_scp02", scp02_host || scp02_card);
    emit_cfg("tc_scp_tdea_host", scp01_host || scp02_host);
    emit_cfg("tc_scp_tdea_card", scp01_card || scp02_card);
    let piv_cvc_verify = enabled("piv-cvc-verify-p256") || enabled("piv-cvc-verify-p384");
    let piv_proof_algorithms = capabilities
        .clone()
        .filter_map(|id| id.strip_prefix("piv-key-proof-"));
    let piv_ordinary_key_proof = piv_proof_algorithms.clone().next().is_some();
    let twic_nexgen_v15 = enabled("twic-nexgen-key-proof-rsa2048-pkcs1v15");
    let twic_nexgen_pss = enabled("twic-nexgen-key-proof-rsa2048-pss");
    let twic_nexgen_ecdsa_p384 = enabled("twic-nexgen-key-proof-ecdsa-p384");
    let twic_nexgen_key_proof = twic_nexgen_v15 || twic_nexgen_pss || twic_nexgen_ecdsa_p384;
    let piv_key_proof = piv_ordinary_key_proof || twic_nexgen_key_proof;
    for (condition, active) in [
        ("tc_piv_key_proof", piv_key_proof),
        ("tc_piv_ordinary_key_proof", piv_ordinary_key_proof),
        ("tc_twic_nexgen_key_proof", twic_nexgen_key_proof),
        ("tc_twic_nexgen_key_proof_v15", twic_nexgen_v15),
        ("tc_twic_nexgen_key_proof_pss", twic_nexgen_pss),
        (
            "tc_twic_nexgen_key_proof_ecdsa_p384",
            twic_nexgen_ecdsa_p384,
        ),
        (
            "tc_piv_key_proof_rsa_v15",
            piv_proof_algorithms
                .clone()
                .any(|id| id.ends_with("-pkcs1v15")),
        ),
        (
            "tc_piv_key_proof_rsa_pss",
            piv_proof_algorithms.clone().any(|id| id.ends_with("-pss")),
        ),
        (
            "tc_piv_key_proof_rsa1024",
            piv_proof_algorithms
                .clone()
                .any(|id| id.starts_with("rsa1024-")),
        ),
    ] {
        emit_cfg(condition, active);
    }
    emit_cfg("tc_piv_vci", enabled("piv-vci"));
    emit_cfg("tc_piv_cvc_verify", piv_cvc_verify);
    let crl_prepare_memory = capabilities
        .clone()
        .any(|name| name == "x509-crl-prepare-memory" || name.starts_with("x509-crl-prepare-sha"));
    let crl_prepare_source = capabilities
        .clone()
        .any(|name| name.starts_with("x509-crl-prepare-source-"));
    for (condition, active) in [
        (
            "tc_x509_crl_target",
            crl_prepare_memory || crl_prepare_source || enabled("piv-card-crl-targets"),
        ),
        (
            "tc_x509_crl_prepare",
            crl_prepare_memory || crl_prepare_source,
        ),
        ("tc_x509_crl_prepare_memory", crl_prepare_memory),
        ("tc_x509_crl_prepare_source", crl_prepare_source),
    ] {
        emit_cfg(condition, active);
    }
    let eac_cvc_parser = ["eac-cvc-read", "eac-cvc-public-key", "eac-cvc-extensions"]
        .into_iter()
        .any(enabled);
    emit_cfg("tc_eac_cvc_parser", eac_cvc_parser);
    let twic_crypto = |name| matches!(name, "twic-object-encrypt" | "twic-object-decrypt");
    if enabled("x509-certificate-read")
        || enabled("x509-signature-certificate")
        || piv_cvc_verify
        || piv_key_proof
    {
        println!("cargo:rustc-cfg=tc_x509_certificate");
    }
    let certificate_verify = enabled("x509-signature-certificate");
    emit_cfg(
        "tc_x509_certificate_native",
        certificate_verify
            || piv_cvc_verify
            || piv_key_proof
            || (enabled("x509-certificate-read")
                && (enabled("x509-name-constraints-check") || enabled("x509-time-valid-at"))),
    );
    let message_verify = enabled("x509-signature-message");
    let digest_verify = enabled("x509-signature-digest");
    let key_challenge = capabilities
        .clone()
        .any(|name| name.starts_with("key-challenge-"));
    emit_cfg("tc_key_challenge", key_challenge);
    let native_message = enabled("x509-signature-native-message");
    let native_digest = enabled("x509-signature-native-digest");
    let path_discovery = enabled("x509-path-discover") || enabled("x509-path-discover-source");
    let path_validation = enabled("x509-path-validate") || path_discovery;
    let ocsp_verify = enabled("x509-ocsp-verify");
    let ocsp_derive = enabled("x509-ocsp-request-from-certificate-sha1")
        || enabled("x509-ocsp-request-from-certificate-sha256");
    let cms_verify_content = capabilities
        .clone()
        .any(|id| id.starts_with("cms-verify-content-"));
    let cms_verify_digest = enabled("cms-verify-digest")
        || capabilities
            .clone()
            .any(|id| id.starts_with("cms-verify-digest-"));
    let cms_verify = cms_verify_content || cms_verify_digest;
    let cms_prehashed_signer_path = enabled("cms-signer-path")
        || capabilities
            .clone()
            .any(|id| id.starts_with("cms-signer-path-"));
    let cms_signed_data_path = capabilities
        .clone()
        .any(|id| id.starts_with("cms-signed-data-path-"));
    let cms_signer_path = cms_prehashed_signer_path || cms_signed_data_path;
    let crl_verify = enabled("x509-crl-verify-prepared");
    let crl_resolve = enabled("x509-crl-resolve");
    for (condition, active) in [
        ("tc_cms_verify", cms_verify),
        ("tc_cms_verify_content", cms_verify_content),
        ("tc_cms_verify_digest", cms_verify_digest),
        ("tc_cms_signer_path", cms_signer_path),
        ("tc_cms_prehashed_signer_path", cms_prehashed_signer_path),
        ("tc_cms_signed_data_path", cms_signed_data_path),
        (
            "tc_cms_signed_data",
            enabled("cms-signed-data-der") || enabled("cms-signed-data-ber"),
        ),
        (
            "tc_x509_resolved_digest_callback",
            cms_verify || crl_verify || piv_key_proof || cms_signer_path || crl_resolve,
        ),
        (
            "tc_x509_callback",
            certificate_verify || message_verify || digest_verify,
        ),
        ("tc_x509_native_provider", native_message || native_digest),
        (
            "tc_x509_message_input",
            certificate_verify
                || message_verify
                || native_message
                || path_validation
                || cms_signer_path
                || ocsp_verify
                || piv_cvc_verify,
        ),
        (
            "tc_x509_digest_input",
            digest_verify
                || native_digest
                || key_challenge
                || cms_verify
                || crl_verify
                || piv_key_proof
                || cms_signer_path
                || crl_resolve,
        ),
        ("tc_x509_path", path_validation || cms_signer_path),
        ("tc_x509_store_snapshot", enabled("x509-store-snapshot")),
        (
            "tc_x509_path_workspace",
            path_validation || ocsp_verify || ocsp_derive || cms_signer_path,
        ),
        (
            "tc_x509_signed_callback",
            path_discovery || ocsp_verify || piv_cvc_verify || cms_signer_path,
        ),
        ("tc_x509_ocsp_derive", ocsp_derive),
        ("tc_x509_ocsp_issuer", ocsp_derive || ocsp_verify),
    ] {
        emit_cfg(condition, active);
    }
    let general_name_reader = [
        "x509-name-general-read",
        "x509-name-general-contents-read",
        "x509-name-subtree-read",
    ]
    .into_iter()
    .any(enabled);
    let name_constraints = enabled("x509-name-constraints-check");
    let anchor_list = [
        "x509-trust-anchor-certificate",
        "x509-trust-anchor-tbs-certificate",
        "x509-trust-anchor-info",
    ]
    .into_iter()
    .any(enabled);
    for (condition, active) in [
        ("tc_x509_anchor_list", anchor_list),
        (
            "tc_x509_anchor_read",
            anchor_list || enabled("x509-trust-anchor-from-certificate"),
        ),
        (
            "tc_x509_anchor",
            anchor_list
                || enabled("x509-trust-anchor-from-certificate")
                || path_validation
                || cms_signer_path,
        ),
        (
            "tc_x509_name",
            capabilities
                .clone()
                .any(|name| name.starts_with("x509-name-")),
        ),
        (
            "tc_x509_name_reader",
            general_name_reader || enabled("x509-name-distinguished-read"),
        ),
        ("tc_x509_general_reader", general_name_reader),
        (
            "tc_x509_general_name",
            general_name_reader || name_constraints || enabled("x509-name-general-within"),
        ),
        (
            "tc_x509_name_frames",
            general_name_reader || name_constraints,
        ),
    ] {
        emit_cfg(condition, active);
    }
    let extensions = capabilities
        .clone()
        .filter_map(|name| name.strip_prefix("x509-extension-"));
    for (condition, active) in [
        ("tc_x509_extension", extensions.clone().next().is_some()),
        (
            "tc_x509_extension_borrowed",
            extensions.clone().any(|name| {
                !matches!(
                    name,
                    "basic-constraints" | "key-usage" | "policy-constraints"
                )
            }),
        ),
        (
            "tc_x509_extension_cursor",
            extensions.clone().any(|name| {
                matches!(
                    name,
                    "iterate" | "policy-mappings" | "policies" | "policy-qualifiers"
                )
            }),
        ),
    ] {
        emit_cfg(condition, active);
    }
    let piv_application = [
        "piv-application",
        "twic-application",
        "piv-select",
        "twic-select",
    ]
    .into_iter()
    .any(enabled);
    let piv_data = enabled("piv-get-data") || enabled("twic-get-data");
    let piv_status = enabled("piv-status") || enabled("twic-status");
    let is_catalog = |name| {
        matches!(
            name,
            "piv-catalog" | "twic-catalog-legacy" | "twic-catalog-nexgen"
        )
    };
    let piv_inventory = enabled("piv-inventory")
        || enabled("twic-inventory-legacy")
        || enabled("twic-inventory-nexgen");
    let piv_catalog = piv_inventory || capabilities.clone().any(is_catalog);
    let piv_sm = enabled("piv-sm-cs2") || enabled("piv-sm-cs7");
    let piv_verify = enabled("piv-verify-status") || enabled("piv-pin-verify");
    let piv_select = enabled("piv-select") || enabled("twic-select") || piv_data || piv_verify;
    let piv_sm_link = enabled("piv-sm-link") || enabled("piv-vci");
    emit_cfg(
        "tc_apdu_exchange",
        piv_select || piv_inventory || piv_sm_link || piv_key_proof || enabled("apdu-channel"),
    );
    let piv_link =
        enabled("piv-link-state") || piv_select || piv_sm_link || piv_key_proof || piv_inventory;
    let piv_chuid_signature = enabled("piv-object-chuid")
        || enabled("piv-object-chuid-legacy")
        || enabled("twic-object-chuid-signed");
    let piv_chuid = piv_chuid_signature || enabled("twic-object-chuid-unsigned");
    let piv_simple_objects = [
        "piv-object-ccc",
        "piv-object-key-history",
        "piv-object-bit-group",
        "piv-object-pairing-code",
    ]
    .into_iter()
    .any(enabled);
    let discovery = enabled("piv-object-discovery") || enabled("twic-object-discovery");
    let discovery_pin = enabled("piv-object-discovery-pin-reference");
    let certificate_operations = capabilities.clone().filter(|name| {
        name.starts_with("piv-object-certificate-") || name.starts_with("twic-object-certificate-")
    });
    let certificate_read = certificate_operations
        .clone()
        .any(|name| name.ends_with("-read"));
    let certificate_decode = certificate_operations
        .clone()
        .any(|name| name.ends_with("-decode"));
    let piv_printed = enabled("piv-object-printed") || enabled("twic-object-printed");
    let piv_face = enabled("piv-object-face") || enabled("twic-object-face");
    let piv_fingerprint = enabled("piv-object-fingerprint");
    let piv_security = enabled("piv-object-security");
    let piv_cms =
        enabled("piv-cms-chuid") || enabled("piv-cms-security") || enabled("piv-cms-biometric");
    let piv_biometric_authentication = capabilities
        .clone()
        .any(|id| id.starts_with("piv-biometric-authenticate-"));
    let federal_biometric = enabled("piv-federal-authenticate")
        && enabled("tlv-read-iso7816")
        && (enabled("piv-biometric-authenticate-fingerprint")
            || enabled("piv-biometric-authenticate-face-piv"));
    let nexgen_live_biometric = enabled("twic-nexgen-authenticate-live")
        && enabled("twic-object-decrypt")
        && enabled("tlv-read-iso7816")
        && (enabled("piv-biometric-authenticate-fingerprint")
            || enabled("piv-biometric-authenticate-face-twic"));
    let legacy_live_biometric = enabled("twic-legacy-authenticate-live")
        && enabled("twic-object-decrypt")
        && enabled("tlv-read-iso7816")
        && enabled("piv-biometric-authenticate-fingerprint");
    let piv_security_digest = capabilities
        .clone()
        .any(|id| id.starts_with("piv-security-digest-"));
    let cbeff_reads = enabled("piv-object-cbeff") || enabled("piv-object-cbeff-metadata");
    let cbeff_format = enabled("piv-object-cbeff-format");
    let cbeff = cbeff_reads || cbeff_format;
    let piv_object_reads = piv_simple_objects
        || piv_chuid
        || discovery
        || certificate_read
        || certificate_decode
        || piv_printed
        || piv_face
        || piv_fingerprint
        || piv_security
        || cbeff_reads;
    let piv_objects = piv_object_reads || discovery_pin || cbeff_format;
    let piv_card_report = enabled("piv-card-report");
    for (condition, active) in [
        (
            "tc_piv",
            piv_link
                || piv_application
                || piv_status
                || piv_objects
                || piv_catalog
                || piv_sm
                || piv_cms
                || piv_card_report,
        ),
        ("tc_piv_card_report", piv_card_report),
        ("tc_piv_application", piv_application),
        ("tc_piv_catalog", piv_catalog),
        ("tc_piv_inventory", piv_inventory),
        ("tc_piv_sm", piv_sm),
        (
            "tc_piv_sm_authentication",
            (enabled("piv-sm-cs2") && enabled("piv-cvc-verify-p256"))
                || (enabled("piv-sm-cs7") && enabled("piv-cvc-verify-p384")),
        ),
        ("tc_piv_sm_link", piv_sm_link),
        ("tc_piv_data", piv_data),
        ("tc_piv_status", piv_status),
        ("tc_piv_verify", piv_verify),
        ("tc_piv_select", piv_select),
        ("tc_piv_link", piv_link),
        ("tc_piv_objects", piv_objects),
        ("tc_piv_simple_objects", piv_simple_objects),
        ("tc_piv_object_reads", piv_object_reads),
        ("tc_piv_printed", piv_printed),
        ("tc_piv_face", piv_face),
        ("tc_piv_security", piv_security),
        ("tc_federal_biometric", federal_biometric),
        ("tc_nexgen_live_biometric", nexgen_live_biometric),
        ("tc_legacy_live_biometric", legacy_live_biometric),
        (
            "tc_twic_live_biometric",
            nexgen_live_biometric || legacy_live_biometric,
        ),
        ("tc_piv_security_digest", piv_security_digest),
        (
            "tc_twic_unsigned_chuid_validation",
            piv_security_digest
                && enabled("twic-certificate-profile")
                && enabled("twic-object-chuid-unsigned"),
        ),
        ("tc_piv_cms", piv_cms),
        (
            "tc_piv_biometric_authentication",
            piv_biometric_authentication,
        ),
        ("tc_piv_cbeff", cbeff),
        ("tc_piv_chuid", piv_chuid),
        ("tc_piv_chuid_signature", piv_chuid_signature),
        ("tc_piv_discovery", discovery),
        ("tc_piv_discovery_pin", discovery_pin),
        ("tc_piv_certificate_read", certificate_read),
        ("tc_piv_certificate_decode", certificate_decode),
    ] {
        emit_cfg(condition, active);
    }
    for (condition, prefix) in [("tc_lds", "lds-"), ("tc_lds_hash_check", "lds-hash-check-")] {
        emit_cfg(
            condition,
            capabilities.clone().any(|name| name.starts_with(prefix)),
        );
    }
    for (condition, prefix) in [
        ("tc_aamva", "aamva-"),
        ("tc_cms_signers", "cms-signers-"),
        ("tc_cms_attributes", "cms-attributes-"),
        ("tc_fascn", "fascn-"),
        ("tc_twic_uuid", "twic-uuid-"),
        ("tc_twic_tpk", "twic-tpk-"),
        ("tc_twic_ccl", "twic-ccl-"),
        ("tc_x509_time", "x509-time-"),
        ("tc_x509_public_key", "x509-public-key-"),
        ("tc_x509_signature", "x509-signature-"),
        ("tc_twic_ccl_index", "twic-ccl-index-"),
    ] {
        emit_cfg(
            condition,
            capabilities.clone().any(|name| name.starts_with(prefix))
                || (condition == "tc_fascn" && enabled("twic-uuid-match"))
                || (condition == "tc_x509_signature" && key_challenge),
        );
    }
    emit_cfg("tc_twic_crypto", capabilities.clone().any(twic_crypto));
    emit_cfg(
        "tc_tlv",
        selected.split(',').any(|name| name.starts_with("tlv-")),
    );
    declare_cfg("tc_tlv_decode");
    let mut tlv_decode = false;
    for operation in [
        "header", "read", "cursor", "tree", "walk", "stream", "encode",
    ] {
        let active = selected.split(',').any(|name| {
            name.strip_prefix("tlv-")
                .and_then(|suffix| suffix.split_once('-'))
                .is_some_and(|(actual, _)| actual == operation)
        });
        emit_cfg(&format!("tc_tlv_{operation}"), active);
        tlv_decode |= active && operation != "encode";
    }
    if tlv_decode {
        println!("cargo:rustc-cfg=tc_tlv_decode");
    }
    let der = selected
        .split(',')
        .filter_map(|name| name.strip_prefix("der-"));
    for (condition, enabled) in [
        ("tc_der", der.clone().next().is_some()),
        (
            "tc_der_borrowed",
            der.clone().any(|name| {
                !matches!(
                    name,
                    "integer-contents"
                        | "uint32"
                        | "uint32-contents"
                        | "oid-contents"
                        | "boolean"
                        | "null"
                        | "rsa-key-signature-check"
                )
            }),
        ),
        (
            "tc_der_output",
            der.clone().any(|name| {
                !matches!(
                    name,
                    "integer" | "integer-contents" | "bit-string" | "oid-contents" | "null"
                )
            }),
        ),
    ] {
        emit_cfg(condition, enabled);
    }
    let width_values = metadata("RSA_WIDTHS")
        .split(',')
        .map(|width| format!(r#""{width}""#))
        .collect::<Vec<_>>()
        .join(", ");
    let pss = write_rsa_padding_profiles(&selected, "pss", &width_values);
    let oaep = write_rsa_padding_profiles(&selected, "oaep", &width_values);
    let rsa_decrypt_oaep = oaep.contains("decrypt") || oaep.contains("decrypt_crt");
    for (enabled, condition) in [
        (oaep.contains("encrypt"), "tc_rsa_encrypt_oaep"),
        (rsa_decrypt_oaep, "tc_rsa_decrypt_oaep"),
        (oaep.contains("decrypt_crt"), "tc_rsa_decrypt_oaep_crt"),
    ] {
        if enabled {
            println!("cargo:rustc-cfg={condition}");
        }
    }
    let rsa_sign_pss = pss.contains("sign") || pss.contains("sign_crt");
    if rsa_sign_pss {
        println!("cargo:rustc-cfg=tc_rsa_sign_pss");
    }
    for (operation, condition) in [
        ("encode", "tc_rsa_encode_pss"),
        ("verify", "tc_rsa_verify_pss"),
        ("verify_prepared", "tc_rsa_prepare_pss"),
        ("sign_crt", "tc_rsa_sign_pss_crt"),
    ] {
        if pss.contains(operation) {
            println!("cargo:rustc-cfg={condition}");
        }
    }
    for condition in [
        "tc_hmac",
        "tc_hmac_generate_oneshot",
        "tc_hmac_check_length",
    ] {
        declare_cfg(condition);
    }
    let hmac = selected.split(',').filter(|name| name.starts_with("hmac-"));
    if hmac.clone().next().is_some() {
        println!("cargo:rustc-cfg=tc_hmac");
    }
    let oneshot = hmac.clone().any(|name| name.ends_with("-generate-oneshot"));
    if oneshot {
        println!("cargo:rustc-cfg=tc_hmac_generate_oneshot");
    }
    if oneshot || hmac.clone().any(|name| name.ends_with("-verify")) {
        println!("cargo:rustc-cfg=tc_hmac_check_length");
    }
    for condition in [
        "tc_hkdf",
        "tc_hkdf_extract",
        "tc_hkdf_parts",
        "tc_hkdf_output",
    ] {
        declare_cfg(condition);
    }
    for capability in selected.split(',').filter(|name| name.starts_with("hkdf-")) {
        let (_, operation) = capability.rsplit_once('-').expect("HKDF operation");
        match operation {
            "extract" => println!("cargo:rustc-cfg=tc_hkdf_extract\ncargo:rustc-cfg=tc_hkdf_parts"),
            "expand" => println!("cargo:rustc-cfg=tc_hkdf_output"),
            "derive" => println!("cargo:rustc-cfg=tc_hkdf_parts\ncargo:rustc-cfg=tc_hkdf_output"),
            _ => unreachable!("unknown HKDF operation {operation}"),
        }
        println!("cargo:rustc-cfg=tc_hkdf");
    }
    for condition in ["tc_kbkdf", "tc_kbkdf_derive", "tc_kbkdf_chained"] {
        declare_cfg(condition);
    }
    let mut kbkdf = selected
        .split(',')
        .filter(|name| name.starts_with("kbkdf-"));
    if kbkdf.clone().next().is_some() {
        println!("cargo:rustc-cfg=tc_kbkdf");
    }
    if kbkdf.clone().any(|name| name != "kbkdf-fixed-input") {
        println!("cargo:rustc-cfg=tc_kbkdf_derive");
    }
    if kbkdf.any(|name| name.ends_with("-feedback") || name.ends_with("-pipeline")) {
        println!("cargo:rustc-cfg=tc_kbkdf_chained");
    }
    emit_cfg(
        "tc_pbkdf2",
        selected.split(',').any(|name| name.starts_with("pbkdf2-")),
    );
    emit_cfg(
        "tc_sskdf",
        selected.split(',').any(|name| name.starts_with("sskdf-")),
    );
    emit_cfg(
        "tc_an10922",
        selected.split(',').any(|name| name.starts_with("an10922-")),
    );
    for operation in ["generate_oneshot", "generate_stream", "verify"] {
        let suffix = operation.replace('_', "-");
        let active = selected.split(',').any(|name| {
            name.strip_suffix(&suffix)
                .is_some_and(|prefix| matches!(prefix, "des-cmac-" | "tdea2-cmac-" | "tdea3-cmac-"))
        });
        emit_cfg(&format!("tc_des_cmac_{operation}"), active);
    }
    if !selected.is_empty() {
        let mut operations = selected.split(',').filter(|&name| {
            !matches!(
                name,
                "apdu-status"
                    | "piv-status"
                    | "piv-card-report"
                    | "twic-status"
                    | "piv-object-discovery-pin-reference"
                    | "piv-object-cbeff-format"
                    | "piv-cms-twic-oids"
            )
        });
        if operations.any(|name| name != "osdp-sc" && !is_catalog(name)) {
            println!("cargo:rustc-cfg=tc_has_status_result");
        }
        for capability in selected.split(',').filter(|name| !name.contains("-mgf1-")) {
            println!("cargo:rustc-cfg=tc_capability=\"{capability}\"");
        }
    }
    let enabled =
        |operation: &str| env::var_os(format!("DEP_TINY_CRYPTO_C_DES_{operation}")).is_some();
    let cbc_encrypt = enabled("CBC_ENCRYPT") || enabled("CBC_ENCRYPT_INVERSE");
    let cbc_decrypt = enabled("CBC_DECRYPT") || enabled("CBC_DECRYPT_INVERSE");
    let cbc = cbc_encrypt || cbc_decrypt;
    let ctr = enabled("CTR");
    let ofb = enabled("OFB");
    let cfb1 = enabled("CFB1_ENCRYPT") || enabled("CFB1_DECRYPT");
    let cfb8 = enabled("CFB8_ENCRYPT") || enabled("CFB8_DECRYPT");
    let cfb64 = enabled("CFB64_ENCRYPT") || enabled("CFB64_DECRYPT");
    let stream = ctr || ofb || cfb1 || cfb8 || cfb64;
    for (condition, enabled) in [
        ("tc_des_cbc_encrypt", cbc_encrypt),
        ("tc_des_cbc_decrypt", cbc_decrypt),
        ("tc_des_cbc", cbc),
        ("tc_des_ctr", ctr),
        ("tc_des_ofb", ofb),
        ("tc_des_cfb1", cfb1),
        ("tc_des_cfb8", cfb8),
        ("tc_des_cfb64", cfb64),
        ("tc_des_stream", cbc || stream),
        ("tc_des_byte_stream", cbc || ctr || ofb || cfb8 || cfb64),
        (
            "tc_des_cipher",
            cbc || stream || enabled("BLOCK_ENCRYPT") || enabled("BLOCK_DECRYPT"),
        ),
    ] {
        emit_cfg(condition, enabled);
    }
    for direction in ["generate_oneshot", "generate_stream", "verify"] {
        let suffix = direction.replace('_', "-");
        let active = selected
            .split(',')
            .any(|feature| feature.starts_with("iso9797-") && feature.ends_with(&suffix));
        emit_cfg(&format!("tc_iso9797_{direction}"), active);
    }
    for backend in ["runtime_sbox", "hardware_ghash"] {
        let active = env::var_os(format!(
            "DEP_TINY_CRYPTO_C_AES_{}",
            backend.to_ascii_uppercase()
        ))
        .is_some();
        emit_cfg(&format!("tc_aes_{backend}"), active);
    }
    declare_cfg("tc_aes_kw");
    declare_cfg("tc_aes_iv_modes");
    declare_cfg("tc_aes_binding_key");
    let mut has_kw = false;
    let mut has_iv_modes = false;
    let mut has_block = false;
    for operation in [
        "block_encrypt",
        "block_decrypt",
        "gcm_seal_oneshot",
        "gcm_seal_stream",
        "gcm_open",
        "ccm_seal",
        "ccm_open",
        "eax_seal",
        "eax_open",
        "eax_prime_seal",
        "eax_prime_open",
        "siv_seal",
        "siv_open",
        "cbc_encrypt",
        "cbc_decrypt",
        "ctr",
        "ofb",
        "cmac_generate_oneshot",
        "cmac_generate_stream",
        "cmac_verify",
        "kw_wrap",
        "kw_unwrap",
        "kwp_wrap",
        "kwp_unwrap",
    ] {
        let active = env::var_os(format!(
            "DEP_TINY_CRYPTO_C_AES_{}",
            operation.to_ascii_uppercase()
        ))
        .is_some();
        emit_cfg(&format!("tc_aes_{operation}"), active);
        if active {
            has_kw |= operation.starts_with("kw");
            has_block |= operation.starts_with("block_");
            has_iv_modes |= matches!(operation, "cbc_encrypt" | "cbc_decrypt" | "ctr" | "ofb");
        }
    }
    if has_kw {
        println!("cargo:rustc-cfg=tc_aes_kw");
    }
    if has_iv_modes {
        println!("cargo:rustc-cfg=tc_aes_iv_modes");
    }
    if has_block || has_iv_modes {
        println!("cargo:rustc-cfg=tc_aes_binding_key");
    }
    let mut dynamic_key = false;
    let mut dynamic_cipher = false;
    let mut dynamic_aes = false;
    for operation in [
        "block-encrypt",
        "block-decrypt",
        "cbc-encrypt",
        "cbc-decrypt",
        "cmac-generate",
        "cmac-verify",
    ] {
        let condition = format!("tc_aes_dynamic_{}", operation.replace('-', "_"));
        declare_cfg_values(&condition, r#"none(), "128", "192", "256""#);
        let mut active = false;
        for width in [128, 192, 256] {
            let selector = format!("aes{width}-dynamic-{operation}");
            if capabilities.clone().any(|name| name == selector) {
                println!("cargo:rustc-cfg={condition}=\"{width}\"");
                active = true;
            }
        }
        if active {
            println!("cargo:rustc-cfg={condition}");
            dynamic_aes = true;
            dynamic_key |= operation != "cmac-generate";
            dynamic_cipher |= operation.starts_with("block-") || operation.starts_with("cbc-");
        }
    }
    for (condition, active) in [
        ("tc_aes_dynamic", dynamic_aes),
        ("tc_aes_dynamic_key", dynamic_key),
        ("tc_aes_dynamic_cipher", dynamic_cipher),
    ] {
        emit_cfg(condition, active);
    }
    let mut drbg = false;
    for mechanism in ["hash", "hmac", "ctr"] {
        let active = selected.split(',').any(|name| {
            name.strip_prefix("drbg-")
                .and_then(|name| name.split_once('-'))
                .is_some_and(|(prefix, _)| prefix == mechanism)
        });
        emit_cfg(&format!("tc_drbg_{mechanism}"), active);
        drbg |= active;
    }
    emit_cfg("tc_drbg", drbg);
    declare_cfg("tc_has_transient_entropy");
    let rsa = metadata("RSA_KEYGEN") == "1";
    if rsa {
        println!("cargo:rustc-cfg=tc_rsa_keygen");
    }
    let rsa_raw_public = env::var_os("DEP_TINY_CRYPTO_C_RSA_RAW_PUBLIC").is_some();
    if rsa_raw_public {
        println!("cargo:rustc-cfg=tc_rsa_raw_public");
    }
    let rsa_raw_private = env::var_os("DEP_TINY_CRYPTO_C_RSA_RAW_PRIVATE").is_some();
    if rsa_raw_private {
        println!("cargo:rustc-cfg=tc_rsa_raw_private");
    }
    let rsa_validate_key = env::var_os("DEP_TINY_CRYPTO_C_RSA_VALIDATE_KEY").is_some();
    let rsa_validate_crt = env::var_os("DEP_TINY_CRYPTO_C_RSA_VALIDATE_CRT").is_some();
    let rsa_derive_crt = env::var_os("DEP_TINY_CRYPTO_C_RSA_DERIVE_CRT").is_some();
    let rsa_sign_v15 = selected
        .split(',')
        .any(|feature| feature.contains("-pkcs1v15-sign-"));
    let rsa_sign_v15_crt = selected
        .split(',')
        .any(|feature| feature.contains("-pkcs1v15-sign-crt-"));
    let rsa_key_components = rsa_validate_key
        || rsa_validate_crt
        || rsa_derive_crt
        || rsa_sign_v15
        || rsa_sign_pss
        || rsa_decrypt_oaep;
    for (condition, enabled) in [
        ("tc_rsa_validate_key", rsa_validate_key),
        ("tc_rsa_validate_crt", rsa_validate_crt),
        ("tc_rsa_derive_crt", rsa_derive_crt),
        ("tc_rsa_key_components", rsa_key_components),
        ("tc_rsa_sign_v15", rsa_sign_v15),
        ("tc_rsa_sign_v15_crt", rsa_sign_v15_crt),
    ] {
        if enabled {
            println!("cargo:rustc-cfg={condition}");
        }
    }
    let rsa_encode_v15 = selected
        .split(',')
        .any(|feature| feature.contains("-pkcs1v15-encode-"));
    if rsa_encode_v15 {
        println!("cargo:rustc-cfg=tc_rsa_encode_v15");
    }
    let rsa_verify_v15 = selected
        .split(',')
        .any(|feature| feature.contains("-pkcs1v15-verify-"));
    let rsa_prepare_v15 = selected
        .split(',')
        .any(|feature| feature.contains("-pkcs1v15-verify-prepared-"));
    if rsa_verify_v15 {
        println!("cargo:rustc-cfg=tc_rsa_verify_v15");
    }
    if rsa_prepare_v15 {
        println!("cargo:rustc-cfg=tc_rsa_prepare_v15");
    }
    if key_challenge
        || piv_key_proof
        || rsa
        || rsa_raw_public
        || rsa_raw_private
        || rsa_key_components
        || rsa_encode_v15
        || rsa_verify_v15
        || !pss.is_empty()
        || !oaep.is_empty()
        || metadata("EC_ENABLED") == "1"
    {
        println!("cargo:rustc-cfg=tc_has_execution");
    }
    let transient_entropy = piv_sm
        || piv_key_proof
        || key_challenge
        || rsa
        || rsa_raw_private
        || rsa_validate_key
        || rsa_sign_v15
        || rsa_sign_pss
        || !oaep.is_empty()
        || env::var_os("DEP_TINY_CRYPTO_C_EC_GENERATE").is_some()
        || env::var_os("DEP_TINY_CRYPTO_C_EC_SIGN_RANDOM").is_some();
    if transient_entropy {
        println!("cargo:rustc-cfg=tc_has_transient_entropy");
    }
    if drbg || transient_entropy {
        println!("cargo:rustc-cfg=tc_has_entropy");
    }
    for operation in [
        "enabled",
        "public",
        "validate",
        "ecdh",
        "point",
        "verify",
        "generate",
        "sign_random",
        "sign_rfc6979",
    ] {
        let active = env::var_os(format!(
            "DEP_TINY_CRYPTO_C_EC_{}",
            operation.to_ascii_uppercase()
        ))
        .as_deref()
            == Some(std::ffi::OsStr::new("1"));
        emit_cfg(&format!("tc_ec_{operation}"), active);
    }
}
