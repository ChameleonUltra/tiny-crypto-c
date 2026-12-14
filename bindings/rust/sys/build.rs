// SPDX-License-Identifier: GPL-2.0-or-later
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    rc::Rc,
};

const CONFIG_ENV: &str = "TINY_CRYPTO_CONFIG";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    #[serde(default)]
    select: BTreeSet<String>,
    allow: Option<BTreeSet<String>>,
    limits: Option<Limits>,
    #[serde(default)]
    tuning: Tuning,
    #[serde(default)]
    piv_cite_test_oids: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tuning {
    aes_sbox: Option<AesSbox>,
    des_sbox: Option<DesSbox>,
    gcm_ghash: Option<GcmGhash>,
    ec_limbs: Option<EcLimbs>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum AesSbox {
    ConstantTime,
    Packed,
    Fast,
    Runtime,
    RuntimeWords,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum DesSbox {
    ConstantTime,
    Fast,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum GcmGhash {
    Auto,
    Bitwise,
    Wide,
    FastTable,
    Hardware,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum EcLimbs {
    Auto,
    Byte,
    Wide,
}

impl Tuning {
    fn configure(self, native: &BTreeSet<&str>, options: &mut BTreeMap<String, String>) {
        if let Some(sbox) = self.aes_sbox {
            assert!(
                native.contains("TC_ENABLE_AES"),
                "tuning.aes_sbox requires AES"
            );
            let mode = match sbox {
                AesSbox::ConstantTime => "constant-time",
                AesSbox::Packed => "packed",
                AesSbox::Fast => "fast",
                AesSbox::Runtime => "runtime",
                AesSbox::RuntimeWords => "runtime-words",
            };
            options.insert("TINY_CRYPTO_AES_SBOX_MODE".to_owned(), mode.to_owned());
        }
        if let Some(sbox) = self.des_sbox {
            assert!(
                native.contains("TC_ENABLE_DES"),
                "tuning.des_sbox requires DES"
            );
            let mode = match sbox {
                DesSbox::ConstantTime => "constant-time",
                DesSbox::Fast => "fast",
            };
            options.insert("TINY_CRYPTO_DES_SBOX_MODE".to_owned(), mode.to_owned());
        }
        if let Some(ghash) = self.gcm_ghash {
            assert!(
                native.contains("TC_AES_ENABLE_GCM"),
                "tuning.gcm_ghash requires AES-GCM"
            );
            let mode = match ghash {
                GcmGhash::Auto => "auto",
                GcmGhash::Bitwise => "bitwise",
                GcmGhash::Wide => "wide",
                GcmGhash::FastTable => "fast-table",
                GcmGhash::Hardware => "hardware",
            };
            options.insert("TINY_CRYPTO_AES_GCM_GHASH_MODE".to_owned(), mode.to_owned());
        }
        if let Some(limbs) = self.ec_limbs {
            assert!(
                native.contains("TC_ENABLE_EC"),
                "tuning.ec_limbs requires elliptic curves"
            );
            let (mode, small) = match limbs {
                EcLimbs::Auto => ("auto", "OFF"),
                EcLimbs::Byte => ("auto", "ON"),
                EcLimbs::Wide => ("wide", "OFF"),
            };
            options.insert("TINY_CRYPTO_EC_WORD_MODE".to_owned(), mode.to_owned());
            options.insert("TINY_CRYPTO_EC_SMALL".to_owned(), small.to_owned());
        }
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    flash_bytes: Option<u64>,
    static_ram_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capabilities {
    capabilities: BTreeMap<String, Capability>,
    rsa_padding: RsaPadding,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capability {
    // An omitted value also exposes this selector in Cargo.
    cargo: Option<bool>,
    #[serde(default)]
    all: bool,
    #[serde(default)]
    switches: Vec<String>,
    #[serde(default)]
    includes: Vec<String>,
    aes_mode: Option<ModeSelector>,
    des_mode: Option<ModeSelector>,
    ec: Option<EcSelector>,
    rsa_keygen: Option<u16>,
    rsa_use: Option<ModeSelector>,
    #[serde(skip)]
    rsa_padding: Option<RsaPaddingPair>,
    iso9797: Option<Iso9797Selector>,
    piv_command: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RsaPadding {
    oaep_excluded: Vec<[u16; 2]>,
    widths: Vec<u16>,
    hashes: Vec<u16>,
    operations: Vec<RsaPaddingOperation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RsaPaddingOperation {
    selector: String,
    native: String,
    cargo: BTreeSet<String>,
}

struct RsaPaddingPair {
    option: String,
    pair: String,
}

impl RsaPadding {
    fn insert_selectors(&self, capabilities: &mut BTreeMap<String, Capability>) {
        for operation in &self.operations {
            let mut exposed = operation.cargo.clone();
            for width in &self.widths {
                for hash in &self.hashes {
                    if operation.selector.starts_with("oaep-")
                        && self.oaep_excluded.contains(&[*width, *hash])
                    {
                        continue;
                    }
                    for mgf in &self.hashes {
                        let pair = format!("sha{hash}-mgf1-sha{mgf}");
                        let selector = format!("rsa{width}-{}-{pair}", operation.selector);
                        let capability = Capability {
                            cargo: Some(exposed.remove(&selector)),
                            switches: vec![
                                "TC_ENABLE_RSA".to_owned(),
                                format!("TC_RSA_ENABLE_{width}"),
                                format!("TC_ENABLE_SHA{hash}"),
                                format!("TC_ENABLE_SHA{mgf}"),
                            ],
                            rsa_padding: Some(RsaPaddingPair {
                                option: format!("{}_{width}_PAIRS", operation.native),
                                pair,
                            }),
                            ..Capability::default()
                        };
                        assert!(
                            capabilities.insert(selector.clone(), capability).is_none(),
                            "duplicate selector {selector}"
                        );
                    }
                }
            }
            assert!(exposed.is_empty(), "unknown Cargo selectors {exposed:?}");
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModeSelector {
    width: u16,
    operation: String,
}

const AES_MODES: &[&str] = &[
    "BLOCK_ENCRYPT",
    "BLOCK_DECRYPT",
    "DYNAMIC_BLOCK_ENCRYPT",
    "DYNAMIC_BLOCK_DECRYPT",
    "DYNAMIC_CBC_ENCRYPT",
    "DYNAMIC_CBC_DECRYPT",
    "DYNAMIC_CMAC",
    "DYNAMIC_CMAC_VERIFY",
    "GCM_SEAL",
    "GCM_SEAL_ONESHOT",
    "GCM_SEAL_STREAM",
    "GCM_OPEN",
    "CCM_SEAL",
    "CCM_OPEN",
    "EAX_SEAL",
    "EAX_OPEN",
    "EAX_PRIME_SEAL",
    "EAX_PRIME_OPEN",
    "SIV_SEAL",
    "SIV_OPEN",
    "CMAC_GENERATE",
    "CMAC_GENERATE_ONESHOT",
    "CMAC_GENERATE_STREAM",
    "CMAC_VERIFY",
    "CMAC_KDF_COUNTER",
    "CMAC_KDF_FEEDBACK",
    "CMAC_KDF_PIPELINE",
    "CBC_ENCRYPT",
    "CBC_DECRYPT",
    "CTR",
    "OFB",
    "KW_WRAP",
    "KW_UNWRAP",
    "KWP_WRAP",
    "KWP_UNWRAP",
    "DRBG_CTR_DF",
    "DRBG_CTR_NO_DF",
];

const DES_MODES: [&str; 14] = [
    "BLOCK_ENCRYPT",
    "BLOCK_DECRYPT",
    "CBC_ENCRYPT",
    "CBC_DECRYPT",
    "CBC_ENCRYPT_INVERSE",
    "CBC_DECRYPT_INVERSE",
    "CTR",
    "OFB",
    "CFB1_ENCRYPT",
    "CFB1_DECRYPT",
    "CFB8_ENCRYPT",
    "CFB8_DECRYPT",
    "CFB64_ENCRYPT",
    "CFB64_DECRYPT",
];

const ISO9797_VARIANTS: [&str; 4] = ["ALG1_TDEA2", "ALG1_TDEA3", "ALG3_TDEA2", "ALG3_TDEA3"];
const ISO9797_DIRECTIONS: [&str; 3] = ["GENERATE_ONESHOT", "GENERATE_STREAM", "VERIFY"];
const ISO9797_PADDING_PRESETS: [&str; 8] = [
    "off",
    "aligned",
    "method1",
    "aligned-method1",
    "method2",
    "aligned-method2",
    "method1-method2",
    "all",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Iso9797Selector {
    variant: String,
    direction: String,
    padding: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EcSelector {
    curve: u16,
    operation: String,
    hash: Option<u16>,
}

const EC_CURVE_MASKS: [&str; 13] = [
    "PUBLIC",
    "VALIDATE",
    "ECDH",
    "POINT",
    "VERIFY",
    "SIGN_RANDOM",
    "SIGN_RFC6979",
    "GENERATE",
    "RFC6979_SHA1",
    "RFC6979_SHA224",
    "RFC6979_SHA256",
    "RFC6979_SHA384",
    "RFC6979_SHA512",
];

#[derive(Deserialize)]
struct Registry {
    features: Vec<NativeOption>,
    #[serde(default)]
    retired_options: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct NativeOption {
    #[serde(rename = "macro")]
    name: String,
    values: Option<serde_json::Value>,
    value_set: Option<String>,
}

// The binding preprocessor reads the installed header. Check these values
// with the native compiler alongside the other ABI assertions.
#[derive(Clone, Debug, Default)]
struct NativeTuning(Rc<RefCell<BTreeMap<&'static str, i64>>>);

impl bindgen::callbacks::ParseCallbacks for NativeTuning {
    fn process_comment(&self, comment: &str) -> Option<String> {
        // C array subscripts otherwise become links in Rust documentation.
        Some(
            comment
                .replace('[', "\\[")
                .replace(']', "\\]")
                .replace('<', "\\<"),
        )
    }

    fn int_macro(&self, name: &str, value: i64) -> Option<bindgen::callbacks::IntKind> {
        let field = match name {
            "TC_RUST_TUNING_SBOX" => "aes_sbox",
            "TC_RUST_TUNING_DES_SBOX" => "des_sbox",
            "TC_RUST_TUNING_GHASH" => "gcm_ghash",
            "TC_RUST_TUNING_EC_BITS" => "ec_limb_bits",
            _ => return None,
        };
        self.0.borrow_mut().insert(field, value);
        None
    }
}

impl NativeTuning {
    fn verify(&self, source: &mut String) {
        use std::fmt::Write;

        for (field, expression) in [
            ("aes_sbox", "TC_AES_SBOX_MODE"),
            ("des_sbox", "TC_DES_SBOX_MODE"),
            ("gcm_ghash", "TC_AES_GCM_GHASH_EFFECTIVE_MODE"),
            ("ec_limb_bits", "TC_EC_WORD_BITS"),
        ] {
            if let Some(value) = self.0.borrow().get(field) {
                writeln!(
                    source,
                    "typedef char tc_rust_tuning_{field}[({expression} == {value}) ? 1 : -1];"
                )
                .unwrap();
            }
        }
    }

    fn report(&self, registry: &Registry) -> BTreeMap<&'static str, serde_json::Value> {
        self.0
            .borrow()
            .iter()
            .map(|(&field, &value)| {
                let option = match field {
                    "aes_sbox" => "TC_AES_SBOX_MODE",
                    "des_sbox" => "TC_DES_SBOX_MODE",
                    "gcm_ghash" => "TC_AES_GCM_GHASH_MODE",
                    "ec_limb_bits" => return (field, value.into()),
                    _ => unreachable!("unknown tuning field"),
                };
                let name = registry
                    .features
                    .iter()
                    .find(|entry| entry.name == option)
                    .and_then(|entry| entry.values.as_ref())
                    .and_then(serde_json::Value::as_array)
                    .and_then(|values| {
                        values
                            .iter()
                            .find(|entry| entry["value"].as_i64() == Some(value))
                    })
                    .and_then(|entry| entry["name"].as_str())
                    .unwrap_or_else(|| panic!("unrecognized {option}: {value}"));
                (field, name.into())
            })
            .collect()
    }
}

fn build_native(
    config: &mut cmake::Config,
    out: &Path,
    registry: &Registry,
    options: &BTreeMap<String, String>,
) -> PathBuf {
    use std::fmt::Write;

    const LEDGER_HEADER: &str = "rust-managed-options-v1\n";
    const CONDITIONAL_OPTIONS: [&str; 2] = [
        "TINY_CRYPTO_AES_DYNAMIC_WIDTHS",
        "TINY_CRYPTO_RSA_GENERATE_BITS",
    ];

    let recorded = out.join("cmake-feature-options.txt");
    let previous = fs::read_to_string(&recorded).unwrap_or_default();
    let mut stale: BTreeSet<_> = registry
        .retired_options
        .keys()
        .map(String::as_str)
        .chain(CONDITIONAL_OPTIONS)
        .collect();
    if let Some(previously_owned) = previous.strip_prefix(LEDGER_HEADER) {
        stale.extend(previously_owned.lines());
    } else {
        // Older builds recorded the entire native registry. Keep registered
        // options that the caller could have set directly in the CMake cache.
        let registered: BTreeSet<_> = registry
            .features
            .iter()
            .map(|option| {
                let suffix = option
                    .name
                    .strip_prefix("TC_")
                    .expect("invalid native option");
                format!("TINY_CRYPTO_{suffix}")
            })
            .collect();
        stale.extend(previous.lines().filter(|name| !registered.contains(*name)));
    }

    // Keep project selectors off the process command line. Reapply them
    // when Cargo reuses a configured CMake build directory.
    let mut content = String::new();
    for name in stale {
        if native_cache_option(name) && !options.contains_key(name) {
            writeln!(content, "unset({name} CACHE)").unwrap();
        }
    }
    for (name, value) in options {
        assert!(native_cache_option(name), "invalid CMake option");
        assert!(!value.contains("]]"), "invalid CMake option value");
        writeln!(
            content,
            r#"set({name} [[{value}]] CACHE STRING "Rust native selector" FORCE)"#
        )
        .unwrap();
    }
    let preload = out.join("rust-native-selectors.cmake");
    if fs::read_to_string(&preload).ok().as_deref() != Some(content.as_str()) {
        fs::write(&preload, content).expect("could not write CMake selector preload");
    }
    config.configure_arg("-C").configure_arg(&preload);
    let install = config.build();
    let mut current = LEDGER_HEADER.to_owned();
    for name in options.keys() {
        writeln!(current, "{name}").unwrap();
    }
    if current != previous {
        fs::write(recorded, current).expect("could not record CMake feature options");
    }
    install
}

fn native_cache_option(name: &str) -> bool {
    name.starts_with("TINY_CRYPTO_")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn expand_selectors(
    selectors: &BTreeSet<String>,
    capabilities: &BTreeMap<String, Capability>,
) -> BTreeSet<String> {
    let mut effective = BTreeSet::new();
    for selector in selectors {
        let capability = &capabilities[selector];
        if capability.all {
            effective.extend(
                capabilities
                    .iter()
                    .filter(|(_, entry)| !entry.all && entry.includes.is_empty())
                    .map(|(name, _)| name.clone()),
            );
        } else if capability.includes.is_empty() {
            effective.insert(selector.clone());
        } else {
            effective.extend(capability.includes.iter().cloned());
        }
    }
    effective
}

fn main() {
    for path in [
        "CMakeLists.txt",
        "cmake",
        "src",
        "bindings/rust/sys/capabilities.toml",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rerun-if-env-changed={CONFIG_ENV}");
    let Capabilities {
        mut capabilities,
        rsa_padding,
    } = toml::from_str(include_str!("capabilities.toml")).expect("invalid capability registry");
    // The registry drives both the native workspace constants and safe cfg values.
    let rsa_widths = &rsa_padding.widths;
    assert!(!rsa_widths.is_empty() && rsa_widths.iter().all(|width| *width > 0 && width % 8 == 0));
    rsa_padding.insert_selectors(&mut capabilities);
    let registry: Registry = serde_json::from_str(include_str!("../../../cmake/features.json"))
        .expect("invalid native feature registry");
    let switches: BTreeSet<_> = registry
        .features
        .iter()
        .filter(|option| option.values.is_none() && option.value_set.is_none())
        .map(|option| option.name.as_str())
        .collect();
    for (name, capability) in &capabilities {
        if capability.all || !capability.includes.is_empty() {
            assert!(
                !capability.all || capability.includes.is_empty(),
                "selector alias {name} must choose all or list capabilities"
            );
            assert!(
                capability.switches.is_empty()
                    && capability.aes_mode.is_none()
                    && capability.des_mode.is_none()
                    && capability.iso9797.is_none()
                    && capability.piv_command.is_none()
                    && capability.ec.is_none()
                    && capability.rsa_keygen.is_none()
                    && capability.rsa_use.is_none()
                    && capability.rsa_padding.is_none(),
                "selector alias {name} must only list included capabilities"
            );
            for included in &capability.includes {
                assert!(
                    capabilities
                        .get(included)
                        .is_some_and(|entry| !entry.all && entry.includes.is_empty()),
                    "selector alias {name} must include an atomic capability: {included}"
                );
            }
        }
        for switch in &capability.switches {
            assert!(
                switches.contains(switch.as_str()),
                "unknown native switch {switch}"
            );
        }
    }

    let mut selected: BTreeSet<_> = capabilities
        .iter()
        .filter(|(_, capability)| capability.cargo.unwrap_or(true))
        .map(|(name, _)| name)
        .filter(|name| {
            env::var_os(format!(
                "CARGO_FEATURE_{}",
                name.to_uppercase().replace('-', "_")
            ))
            .is_some()
        })
        .cloned()
        .collect();
    let mut limits = None;
    let mut tuning = Tuning::default();
    let mut piv_cite_test_oids = false;
    let mut permitted = None;
    if let Some(path) = env::var_os(CONFIG_ENV).map(PathBuf::from) {
        assert!(path.is_absolute(), "{CONFIG_ENV} must be an absolute path. Set relative = true in .cargo/config.toml to resolve a relative path.");
        println!("cargo:rerun-if-changed={}", path.display());
        let manifest: Manifest =
            toml::from_str(&fs::read_to_string(&path).expect("cannot read tiny-crypto manifest"))
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            manifest.schema, 1,
            "unsupported tiny-crypto manifest schema"
        );
        for name in manifest
            .select
            .iter()
            .chain(manifest.allow.iter().flatten())
        {
            assert!(capabilities.contains_key(name), "unknown capability {name}");
        }
        selected.extend(manifest.select);
        permitted = manifest.allow;
        limits = manifest.limits;
        tuning = manifest.tuning;
        piv_cite_test_oids = manifest.piv_cite_test_oids;
    }

    let selected = expand_selectors(&selected, &capabilities);
    if let Some(allow) = permitted {
        let allow = expand_selectors(&allow, &capabilities);
        let excluded: Vec<_> = selected.difference(&allow).collect();
        assert!(
            excluded.is_empty(),
            "selected capabilities outside manifest allowlist: {excluded:?}"
        );
    }
    let mut native: BTreeSet<_> = selected
        .iter()
        .flat_map(|id| capabilities[id].switches.iter().map(String::as_str))
        .collect();
    let piv_proof_algorithms: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("piv-key-proof-"))
        .collect();
    let twic_nexgen_padding: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("twic-nexgen-key-proof-rsa2048-"))
        .collect();
    let twic_nexgen_ecdsa_p384 = selected.contains("twic-nexgen-key-proof-ecdsa-p384");
    let mut tlv_profiles: BTreeMap<_, Vec<_>> = [
        "header", "read", "cursor", "tree", "walk", "stream", "encode",
    ]
    .into_iter()
    .map(|operation| (operation, Vec::new()))
    .collect();
    for selector in selected.iter().filter_map(|id| id.strip_prefix("tlv-")) {
        let (operation, profile) = selector.split_once('-').expect("TLV operation and profile");
        tlv_profiles
            .get_mut(operation)
            .expect("unknown TLV operation")
            .push(profile);
    }
    let der_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("der-"))
        .collect();
    let (lds_hashes, lds_operations): (Vec<_>, Vec<_>) = selected
        .iter()
        .filter_map(|id| id.strip_prefix("lds-"))
        .map(|name| name.strip_prefix("hash-check-").unwrap_or(name))
        .partition(|name| name.starts_with("sha"));
    let crl_prepare_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-crl-prepare-"))
        .filter(|name| name.starts_with("sha"))
        .collect();
    let crl_source_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-crl-prepare-source-"))
        .collect();
    for id in ["piv-card-crl-targets", "piv-card-check"] {
        assert!(
            !selected.contains(id)
                || selected.contains("piv-inventory")
                || selected.contains("twic-inventory-legacy")
                || selected.contains("twic-inventory-nexgen"),
            "{id} requires a PIV or TWIC inventory selector"
        );
    }
    assert!(
        !selected.contains("x509-crl-verify-prepared")
            || !crl_prepare_hashes.is_empty()
            || !crl_source_hashes.is_empty(),
        "x509-crl-verify-prepared requires a memory or source CRL preparation hash selector"
    );
    assert!(
        !selected.contains("x509-crl-resolve")
            || (selected.contains("x509-crl-index")
                && (selected.contains("x509-path-discover")
                    || selected.contains("x509-path-discover-source"))),
        "x509-crl-resolve requires x509-crl-index and either x509-path-discover or x509-path-discover-source"
    );
    assert!(
        !selected.contains("x509-revocation-ocsp")
            || (selected.contains("x509-crl-resolve") && selected.contains("x509-ocsp-verify")),
        "x509-revocation-ocsp requires x509-crl-resolve and x509-ocsp-verify"
    );
    assert!(
        !selected.contains("x509-trust-validate") || selected.contains("x509-crl-resolve"),
        "x509-trust-validate requires x509-crl-resolve"
    );
    for capability in ["piv-sm-link", "piv-vci"] {
        assert!(
            !selected.contains(capability)
                || selected.contains("piv-sm-cs2")
                || selected.contains("piv-sm-cs7"),
            "{capability} requires piv-sm-cs2 or piv-sm-cs7"
        );
    }
    let has_piv_cvc_curve =
        selected.contains("piv-cvc-verify-p256") || selected.contains("piv-cvc-verify-p384");
    assert!(
        !selected.contains("piv-cvc-verify-intermediate") || has_piv_cvc_curve,
        "piv-cvc-verify-intermediate requires a CVC verification curve"
    );
    assert!(
        !selected.contains("piv-cvc-signer-authenticate")
            || (selected.contains("x509-trust-validate") && has_piv_cvc_curve),
        "piv-cvc-signer-authenticate requires x509-trust-validate and a CVC verification curve"
    );
    assert!(
        !selected.contains("twic-cvc-signer-authenticate")
            || selected.contains("piv-cvc-signer-authenticate"),
        "twic-cvc-signer-authenticate requires piv-cvc-signer-authenticate"
    );
    if selected.contains("cms-validation") {
        assert!(
            ["validation-workspace", "x509-trust-validate", "x509-certificate-read"]
                .iter()
                .all(|id| selected.contains(*id))
                // Composed validation uses the digest-verifier hash selection.
                && selected.iter().filter_map(|id| id.strip_prefix("cms-signed-data-path-"))
                    .any(|hash| selected.contains(&format!("cms-verify-digest-{hash}"))),
            "cms-validation requires validation-workspace, x509-trust-validate, x509-certificate-read and matching CMS signed-data path and digest hashes"
        );
    }
    if selected.contains("piv-chuid-authenticate") {
        assert!(
            selected.contains("piv-cms-chuid")
                && selected.contains("x509-trust-validate")
                && selected.iter().any(|id| id.starts_with("cms-signed-data-path-")),
            "piv-chuid-authenticate requires piv-cms-chuid, x509-trust-validate and a CMS signed-data hash"
        );
        let piv_reader =
            selected.contains("piv-object-chuid") || selected.contains("piv-object-chuid-legacy");
        let piv_profile = selected.contains("piv-certificate-profile")
            || selected.contains("twic-certificate-profile");
        let twic_reader = selected.contains("twic-object-chuid-signed")
            || selected.contains("piv-object-chuid-legacy");
        let twic_profile =
            selected.contains("twic-certificate-profile") && selected.contains("piv-cms-twic-oids");
        assert!(
            (piv_reader && piv_profile) || (twic_reader && twic_profile),
            "piv-chuid-authenticate requires a viable signed PIV or TWIC route"
        );
    }
    if selected.contains("piv-card-check") {
        assert!(
            selected.contains("piv-card-report")
                && selected.contains("piv-card-certificate-validation")
                && selected.contains("piv-credential-validation"),
            "piv-card-check requires piv-card-report, piv-card-certificate-validation and piv-credential-validation"
        );
        // The optional SM card CVC check verifies the live link's peer.
        assert!(
            !native.contains("TC_ENABLE_PIV_CVC") || native.contains("TC_ENABLE_PIV_SM_APDU"),
            "piv-card-check with piv-cvc-read requires piv-sm-link or piv-vci"
        );
    }
    if selected.contains("piv-card-certificate-validation") {
        assert!(
            selected.contains("cms-validation")
                && (selected.contains("piv-certificate-profile")
                    || selected.contains("twic-certificate-profile")),
            "piv-card-certificate-validation requires cms-validation and a PIV or TWIC certificate profile"
        );
    }
    if selected.contains("piv-credential-validation") {
        assert!(
            selected.contains("cms-validation") && selected.contains("piv-security-authenticate"),
            "piv-credential-validation requires cms-validation and piv-security-authenticate"
        );
        if selected.contains("twic-certificate-profile") {
            native.insert("TC_ENABLE_TWIC");
        }
        // A separate TWIC transport selection can also enable the TWIC
        // identifier readers when the full PIV object family is present.
        if native.contains("TC_ENABLE_TWIC") {
            native.insert("TC_ENABLE_TWIC_UUID");
        }
    }
    let piv_security_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("piv-security-digest-"))
        .collect();
    assert!(
        piv_security_hashes.is_empty() || selected.contains("piv-security-authenticate"),
        "mapped Security Object digests require piv-security-authenticate"
    );
    if selected.contains("piv-security-authenticate") {
        assert!(
            selected.contains("piv-chuid-authenticate")
                && selected.contains("piv-object-security")
                && selected.contains("piv-cms-security"),
            "piv-security-authenticate requires piv-chuid-authenticate, piv-object-security, and piv-cms-security"
        );
    }
    let verify_biometrics = [
        (
            "piv-biometric-authenticate-fingerprint",
            "piv-object-fingerprint",
        ),
        ("piv-biometric-authenticate-face-piv", "piv-object-face"),
        ("piv-biometric-authenticate-face-twic", "twic-object-face"),
    ];
    for (operation, reader) in verify_biometrics {
        if selected.contains(operation) {
            assert!(
                ["piv-chuid-authenticate", "piv-cms-biometric", "piv-object-cbeff",
                 "piv-object-cbeff-metadata", "piv-object-cbeff-format", reader]
                    .iter().all(|id| selected.contains(*id)),
                "{operation} requires CHUID authentication, biometric CMS, CBEFF readers and {reader}"
            );
        }
    }
    assert!(
        !selected.contains("piv-biometric-embedded-signer")
            || verify_biometrics
                .iter()
                .any(|(operation, _)| selected.contains(*operation)),
        "piv-biometric-embedded-signer requires a biometric authentication operation"
    );
    if selected.contains("twic-legacy-authenticate-live") {
        assert!(
            [
                "piv-chuid-authenticate", "piv-security-authenticate", "twic-certificate-profile",
                "twic-object-chuid-signed", "piv-object-chuid-legacy", "piv-cms-twic-oids",
                "piv-object-certificate-slot-read", "piv-get-data", "twic-get-data",
                "twic-ccl-snapshot", "twic-ccl-freshness", "x509-time-unix",
            ]
            .iter()
            .all(|id| selected.contains(*id))
                && (selected.contains("cms-signed-data-path-sha1")
                    || selected.contains("cms-signed-data-path-sha256"))
                && (selected.contains("piv-security-digest-sha1")
                    || selected.contains("piv-security-digest-sha256"))
                && selected.contains("piv-key-proof-rsa2048-pkcs1v15"),
            "twic-legacy-authenticate-live requires Legacy TWIC/PIV CHUID and 9E acquisition, signed Security Object digests, CRL/CCL trust, UTC conversion and an RSA-2048 PKCS #1 v1.5 PIV proof"
        );
    }
    if selected.contains("piv-federal-authenticate-pin") {
        assert!(
            selected.contains("piv-federal-authenticate") && selected.contains("piv-pin-verify"),
            "piv-federal-authenticate-pin requires piv-federal-authenticate and piv-pin-verify"
        );
    }
    if selected.contains("piv-federal-authenticate") {
        assert!(
            ["piv-catalog", "piv-get-data", "piv-certificate-profile",
             "piv-object-certificate-slot-decode", "piv-object-chuid", "piv-chuid-authenticate",
             "piv-security-authenticate", "x509-time-unix"]
                .iter().all(|id| selected.contains(*id))
                && !piv_security_hashes.is_empty()
                && selected.iter().any(|id| id.starts_with("piv-key-proof-")
                    && !id.starts_with("piv-key-proof-rsa1024-")),
            "piv-federal-authenticate requires the PIV catalog, GET DATA, 9E decoding and proof, PIV CHUID, a Security Object digest, and UTC conversion"
        );
    }
    if selected.contains("twic-nexgen-authenticate") {
        assert!(
            ["piv-chuid-authenticate", "cms-signed-data-path-sha256", "twic-certificate-profile", "twic-object-chuid-signed",
             "piv-cms-twic-oids", "twic-ccl-snapshot", "twic-ccl-freshness", "x509-time-unix"]
                .iter().all(|id| selected.contains(*id))
                && selected.iter().any(|id| id.starts_with("twic-nexgen-key-proof-"))
                && (selected.contains("twic-select") || selected.contains("twic-get-data")),
            "twic-nexgen-authenticate requires TWIC CHUID trust, CCL snapshot and freshness, UTC conversion, a TWIC selection route and a NEXGEN proof algorithm"
        );
    }
    if selected.contains("twic-nexgen-authenticate-live") {
        assert!(
            ["twic-nexgen-authenticate", "twic-get-data", "twic-object-certificate-read",
             "piv-security-authenticate", "piv-security-digest-sha256"]
                .iter().all(|id| selected.contains(*id)),
            "twic-nexgen-authenticate-live requires NEXGEN authentication, TWIC GET DATA and certificate read, and SHA-256 Security Object digests"
        );
    }
    if selected.contains("twic-nexgen-authenticate-live-gzip") {
        assert!(
            selected.contains("twic-nexgen-authenticate-live")
                && selected.contains("twic-object-certificate-decode"),
            "twic-nexgen-authenticate-live-gzip requires live NEXGEN authentication and TWIC certificate decoding"
        );
    }
    if selected.contains("twic-nexgen-authenticate-live-embedded-biometric-signer") {
        assert!(
            ["twic-nexgen-authenticate-live", "piv-biometric-embedded-signer",
             "twic-object-decrypt", "tlv-read-iso7816"]
                .iter().all(|id| selected.contains(*id))
                && (selected.contains("piv-biometric-authenticate-fingerprint")
                    || selected.contains("piv-biometric-authenticate-face-twic")),
            "live embedded NEXGEN biometric signers require biometric trust, TWIC decryption, ISO 7816 read and a NEXGEN biometric operation"
        );
    }
    let ocsp_request_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-ocsp-request-from-certificate-"))
        .collect();
    let cms_digest_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("cms-verify-digest-"))
        .collect();
    let cms_content_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("cms-verify-content-"))
        .collect();
    let cms_signer_path_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("cms-signer-path-"))
        .collect();
    let cms_signed_data_path_hashes: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("cms-signed-data-path-"))
        .collect();
    let x509_name_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-name-"))
        .collect();
    let x509_extension_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-extension-"))
        .collect();
    let x509_native_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-signature-native-"))
        .collect();
    let x509_signature_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-signature-"))
        .filter(|operation| !operation.starts_with("native-"))
        .collect();
    let x509_key_types: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-public-key-"))
        .collect();
    let x509_time_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("x509-time-"))
        .collect();
    let ccl_operations: Vec<_> = selected
        .iter()
        .filter_map(|id| id.strip_prefix("twic-ccl-"))
        .collect();
    let piv_commands: Vec<_> = selected
        .iter()
        .filter_map(|id| capabilities[id].piv_command.as_deref())
        .collect();
    let credential_formats: Vec<_> = selected
        .iter()
        .filter(|id| {
            ["aamva-", "fascn-", "twic-uuid-", "twic-tpk-"]
                .iter()
                .any(|prefix| id.starts_with(prefix))
        })
        .map(String::as_str)
        .collect();
    let mut aes_modes: BTreeMap<_, BTreeSet<_>> = AES_MODES
        .iter()
        .map(|operation| (*operation, BTreeSet::new()))
        .collect();
    for id in &selected {
        if let Some(aes) = &capabilities[id].aes_mode {
            assert!(
                matches!(aes.width, 128 | 192 | 256),
                "invalid AES width in {id}"
            );
            aes_modes
                .get_mut(aes.operation.as_str())
                .expect("invalid AES operation")
                .insert(aes.width);
        }
    }
    let mut des_modes: BTreeMap<_, BTreeSet<_>> = DES_MODES
        .iter()
        .map(|operation| (*operation, BTreeSet::new()))
        .collect();
    for id in &selected {
        if let Some(des) = &capabilities[id].des_mode {
            assert!(
                matches!(des.width, 8 | 16 | 24),
                "invalid DES width in {id}"
            );
            des_modes
                .get_mut(des.operation.as_str())
                .expect("invalid DES operation")
                .insert(des.width);
        }
    }
    let mut ec_curves: BTreeMap<_, BTreeSet<_>> = EC_CURVE_MASKS
        .iter()
        .map(|operation| (*operation, BTreeSet::new()))
        .collect();
    for id in &selected {
        if let Some(ec) = &capabilities[id].ec {
            assert!(
                matches!(ec.curve, 192 | 256 | 384 | 521 | 1256 | 1384 | 1512),
                "invalid EC curve in {id}"
            );
            ec_curves
                .get_mut(ec.operation.as_str())
                .expect("invalid EC operation")
                .insert(ec.curve);
            if let Some(hash) = ec.hash {
                assert_eq!(ec.operation, "SIGN_RFC6979", "unexpected hash for {id}");
                ec_curves
                    .get_mut(format!("RFC6979_SHA{hash}").as_str())
                    .expect("invalid RFC 6979 hash")
                    .insert(ec.curve);
            }
        }
    }

    if selected.contains("scp11-gp-certificates-core")
        || selected.contains("scp11-x509-certificates-core")
    {
        let supported: Vec<_> = selected
            .iter()
            .filter_map(|id| {
                let name = id.strip_suffix("-ecdh")?;
                selected.contains(&format!("scp11-{name}-core")).then(|| {
                    capabilities[id]
                        .ec
                        .as_ref()
                        .expect("SCP11 ECDH curve")
                        .curve
                })
            })
            .collect();
        for operation in ["VERIFY", "VALIDATE"] {
            ec_curves.get_mut(operation).unwrap().extend(&supported);
        }
    }
    let mut iso9797_masks: BTreeMap<_, u8> = ISO9797_VARIANTS
        .iter()
        .flat_map(|variant| {
            ["GENERATE"]
                .iter()
                .chain(&ISO9797_DIRECTIONS)
                .map(move |direction| (format!("{variant}_{direction}"), 0))
        })
        .collect();
    for id in &selected {
        if let Some(mac) = &capabilities[id].iso9797 {
            assert!(
                ISO9797_VARIANTS.contains(&mac.variant.as_str()),
                "invalid ISO 9797 variant in {id}"
            );
            assert!(
                ISO9797_DIRECTIONS.contains(&mac.direction.as_str()),
                "invalid ISO 9797 direction in {id}"
            );
            assert!(mac.padding < 3, "invalid ISO 9797 padding in {id}");
            *iso9797_masks
                .get_mut(&format!("{}_{}", mac.variant, mac.direction))
                .expect("invalid ISO 9797 variant and direction") |= 1 << mac.padding;
        }
    }
    let rsa_keygen: BTreeSet<_> = selected
        .iter()
        .filter_map(|id| capabilities[id].rsa_keygen)
        .collect();
    assert!(rsa_keygen.iter().all(|width| rsa_widths.contains(width)));
    let mut rsa_use: BTreeMap<_, BTreeSet<_>> = [
        "RAW_PUBLIC",
        "RAW_PRIVATE",
        "VALIDATE_KEY",
        "VALIDATE_CRT",
        "DERIVE_CRT",
        "ENCODE_V15_SHA1",
        "ENCODE_V15_SHA224",
        "ENCODE_V15_SHA256",
        "ENCODE_V15_SHA384",
        "ENCODE_V15_SHA512",
        "VERIFY_V15_SHA1",
        "VERIFY_V15_SHA224",
        "VERIFY_V15_SHA256",
        "VERIFY_V15_SHA384",
        "VERIFY_V15_SHA512",
        "VERIFY_V15_PREPARED_SHA1",
        "VERIFY_V15_PREPARED_SHA224",
        "VERIFY_V15_PREPARED_SHA256",
        "VERIFY_V15_PREPARED_SHA384",
        "VERIFY_V15_PREPARED_SHA512",
        "SIGN_V15_FULL_SHA1",
        "SIGN_V15_FULL_SHA224",
        "SIGN_V15_FULL_SHA256",
        "SIGN_V15_FULL_SHA384",
        "SIGN_V15_FULL_SHA512",
        "SIGN_V15_CRT_SHA1",
        "SIGN_V15_CRT_SHA224",
        "SIGN_V15_CRT_SHA256",
        "SIGN_V15_CRT_SHA384",
        "SIGN_V15_CRT_SHA512",
    ]
    .into_iter()
    .map(|operation| (operation, BTreeSet::new()))
    .collect();
    for id in &selected {
        if let Some(selection) = &capabilities[id].rsa_use {
            assert!(
                rsa_widths.contains(&selection.width),
                "invalid RSA width in {id}"
            );
            rsa_use
                .get_mut(selection.operation.as_str())
                .expect("invalid RSA operation")
                .insert(selection.width);
        }
    }
    let mut rsa_padding_pairs: BTreeMap<_, BTreeSet<_>> = capabilities
        .values()
        .filter_map(|entry| entry.rsa_padding.as_ref())
        .map(|item| (item.option.as_str(), BTreeSet::new()))
        .collect();
    for entry in selected
        .iter()
        .filter_map(|id| capabilities[id].rsa_padding.as_ref())
    {
        rsa_padding_pairs
            .get_mut(entry.option.as_str())
            .expect("unknown RSA padding option")
            .insert(entry.pair.as_str());
    }
    let twic_pss_width = twic_nexgen_padding.contains(&"pss").then_some("2048");
    for width in piv_proof_algorithms
        .iter()
        .filter_map(|algorithm| algorithm.strip_prefix("rsa")?.strip_suffix("-pss"))
        .chain(twic_pss_width)
    {
        rsa_padding_pairs
            .get_mut(format!("PSS_ENCODE_{width}_PAIRS").as_str())
            .expect("unknown PIV RSA-PSS width")
            .insert("sha256-mgf1-sha256");
    }
    let target = env::var("TARGET").expect("Cargo did not provide TARGET");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo did not provide OUT_DIR"));
    let mut config = cmake::Config::new(".");
    config
        .define("TC_RUST_ABI_SOURCE", out.join("rust_abi_check.c"))
        .define("CMAKE_INSTALL_LIBDIR", "lib")
        .define("CMAKE_INSTALL_INCLUDEDIR", "include")
        .profile("MinSizeRel");
    let mut options = BTreeMap::from(
        [
            ("TINY_CRYPTO_TARGET", ""),
            ("TINY_CRYPTO_RESOURCE_PROFILE", ""),
            ("TINY_CRYPTO_BUILD_TESTS", "OFF"),
            ("TINY_CRYPTO_BUILD_BENCHMARKS", "OFF"),
            ("TINY_CRYPTO_BUILD_FFI", "OFF"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    );
    for switch in switches {
        let option = switch
            .strip_prefix("TC_")
            .expect("invalid native feature name");
        options.insert(
            format!("TINY_CRYPTO_{option}"),
            if native.contains(switch) { "ON" } else { "OFF" }.to_owned(),
        );
    }
    // Pin both choices so a production rebuild clears any prior CITE setting.
    options.insert(
        "TINY_CRYPTO_PIV_CITE_TEST_OIDS".to_owned(),
        if piv_cite_test_oids { "ON" } else { "OFF" }.to_owned(),
    );
    tuning.configure(&native, &mut options);
    for (operation, widths) in &aes_modes {
        let mask = if widths.is_empty() {
            "none".to_owned()
        } else {
            widths
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join("-")
        };
        options.insert(format!("TINY_CRYPTO_AES_{operation}_WIDTHS"), mask);
    }
    for (operation, widths) in &des_modes {
        let mask = if widths.is_empty() {
            "none".to_owned()
        } else {
            widths
                .iter()
                .map(|width| match width {
                    8 => "des",
                    16 => "tdea2",
                    24 => "tdea3",
                    _ => unreachable!("DES width checked while resolving capabilities"),
                })
                .collect::<Vec<_>>()
                .join("-")
        };
        options.insert(format!("TINY_CRYPTO_DES_BINDING_{operation}_WIDTHS"), mask);
    }
    for (selection, mask) in &iso9797_masks {
        options.insert(
            format!("TINY_CRYPTO_DES_ISO9797_{selection}_PADDINGS"),
            ISO9797_PADDING_PRESETS[*mask as usize].to_owned(),
        );
    }
    let cs2 = native.contains("TC_PIV_SM_ENABLE_RAW_CS2");
    let cs7 = native.contains("TC_PIV_SM_ENABLE_RAW_CS7");
    let mut dynamic_widths: BTreeSet<_> = aes_modes
        .iter()
        .filter(|(operation, _)| operation.starts_with("DYNAMIC_"))
        .flat_map(|(_, widths)| widths.iter().copied())
        .collect();
    dynamic_widths.extend(
        [cs2.then_some(128), cs7.then_some(256)]
            .into_iter()
            .flatten(),
    );
    if !dynamic_widths.is_empty() {
        let widths = dynamic_widths
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join("-");
        options.insert("TINY_CRYPTO_AES_DYNAMIC_WIDTHS".to_owned(), widths);
    }
    for protocol in ["scp03", "scp11"] {
        let widths = ["128", "192", "256"]
            .into_iter()
            .filter(|width| selected.contains(&format!("{protocol}-aes{width}-core")))
            .collect::<Vec<_>>();
        if !widths.is_empty() {
            options.insert(
                format!("TINY_CRYPTO_{}_AES_WIDTHS", protocol.to_uppercase()),
                widths.join("-"),
            );
        }
    }
    if selected.contains("scp11-core") {
        let curves = [
            "p256",
            "p384",
            "p521",
            "brainpool-p256",
            "brainpool-p384",
            "brainpool-p512",
        ]
        .into_iter()
        .filter(|curve| selected.contains(&format!("scp11-{curve}-core")))
        .collect::<Vec<_>>();
        assert!(
            !curves.is_empty(),
            "SCP11 requires at least one scp11 curve feature"
        );
        assert!(
            ["scp11a", "scp11b", "scp11c"]
                .iter()
                .any(|variant| selected.contains(*variant)),
            "SCP11 requires at least one variant feature"
        );
        assert!(
            options.contains_key("TINY_CRYPTO_SCP11_AES_WIDTHS"),
            "SCP11 requires at least one scp11 AES width feature"
        );
        options.insert("TINY_CRYPTO_SCP11_CURVES".to_owned(), curves.join("+"));
    }
    for (operation, curves) in &ec_curves {
        let mut curves = curves.clone();
        if matches!(*operation, "PUBLIC" | "ECDH") {
            curves.extend(
                [cs2.then_some(256), cs7.then_some(384)]
                    .into_iter()
                    .flatten(),
            );
        }
        let mask = if curves.is_empty() {
            "none".to_owned()
        } else {
            curves
                .iter()
                .map(|curve| match curve {
                    192 | 256 | 384 | 521 => format!("p{curve}"),
                    1256 => "brainpool-p256".to_owned(),
                    1384 => "brainpool-p384".to_owned(),
                    1512 => "brainpool-p512".to_owned(),
                    _ => unreachable!("EC curve checked while resolving capabilities"),
                })
                .collect::<Vec<_>>()
                .join("+")
        };
        options.insert(format!("TINY_CRYPTO_EC_{operation}_CURVES"), mask);
    }
    if !rsa_keygen.is_empty() {
        options.insert(
            "TINY_CRYPTO_RSA_GENERATE_BITS".to_owned(),
            rsa_keygen
                .iter()
                .map(|width| format!("r{width}"))
                .collect::<Vec<_>>()
                .join("-"),
        );
    }
    for (operation, widths) in &rsa_use {
        let mask = if widths.is_empty() {
            "none".to_owned()
        } else {
            widths
                .iter()
                .map(|width| format!("r{width}"))
                .collect::<Vec<_>>()
                .join("-")
        };
        options.insert(format!("TINY_CRYPTO_RSA_{operation}_BITS"), mask);
    }
    for (option, pairs) in &rsa_padding_pairs {
        let value = if pairs.is_empty() {
            "none".to_owned()
        } else {
            pairs.iter().copied().collect::<Vec<_>>().join("+")
        };
        options.insert(format!("TINY_CRYPTO_RSA_{option}"), value);
    }
    for (operation, profiles) in &tlv_profiles {
        let value = if profiles.is_empty() {
            "none".to_owned()
        } else {
            profiles.join("+")
        };
        options.insert(
            format!(
                "TINY_CRYPTO_TLV_{}_PROFILES",
                operation.to_ascii_uppercase()
            ),
            value,
        );
    }
    options.insert(
        "TINY_CRYPTO_DER_OPERATIONS".to_owned(),
        if der_operations.is_empty() {
            "none".to_owned()
        } else {
            der_operations.join("+")
        },
    );
    for (option, selections) in [
        ("TINY_CRYPTO_PIV_COMMAND_OPERATIONS", &piv_commands),
        ("TINY_CRYPTO_X509_TIME_OPERATIONS", &x509_time_operations),
        ("TINY_CRYPTO_X509_PUBLIC_KEY_TYPES", &x509_key_types),
        (
            "TINY_CRYPTO_X509_NATIVE_OPERATIONS",
            &x509_native_operations,
        ),
        (
            "TINY_CRYPTO_X509_SIGNATURE_OPERATIONS",
            &x509_signature_operations,
        ),
        ("TINY_CRYPTO_X509_NAME_OPERATIONS", &x509_name_operations),
        (
            "TINY_CRYPTO_X509_EXTENSION_OPERATIONS",
            &x509_extension_operations,
        ),
        ("TINY_CRYPTO_TWIC_CCL_OPERATIONS", &ccl_operations),
        ("TINY_CRYPTO_LDS_OPERATIONS", &lds_operations),
        (
            "TINY_CRYPTO_CMS_VERIFY_DIGEST_HASH_ALGORITHMS",
            &cms_digest_hashes,
        ),
        (
            "TINY_CRYPTO_CMS_VERIFY_CONTENT_HASH_ALGORITHMS",
            &cms_content_hashes,
        ),
        (
            "TINY_CRYPTO_CMS_SIGNER_PATH_HASH_ALGORITHMS",
            &cms_signer_path_hashes,
        ),
        (
            "TINY_CRYPTO_CMS_SIGNED_DATA_PATH_HASH_ALGORITHMS",
            &cms_signed_data_path_hashes,
        ),
        ("TINY_CRYPTO_LDS_HASH_CHECK_ALGORITHMS", &lds_hashes),
        (
            "TINY_CRYPTO_PIV_SECURITY_DIGEST_HASH_ALGORITHMS",
            &piv_security_hashes,
        ),
        (
            "TINY_CRYPTO_X509_CRL_PREPARE_HASH_ALGORITHMS",
            &crl_prepare_hashes,
        ),
        (
            "TINY_CRYPTO_X509_CRL_PREPARE_SOURCE_HASH_ALGORITHMS",
            &crl_source_hashes,
        ),
        (
            "TINY_CRYPTO_X509_OCSP_REQUEST_HASH_ALGORITHMS",
            &ocsp_request_hashes,
        ),
    ] {
        options.insert(
            option.to_owned(),
            if selections.is_empty() {
                "none".to_owned()
            } else {
                selections.join("+")
            },
        );
    }
    options.insert(
        "TINY_CRYPTO_CREDENTIAL_FORMAT_OPERATIONS".to_owned(),
        if credential_formats.is_empty() {
            "none".to_owned()
        } else {
            credential_formats.join("+")
        },
    );
    options.insert(
        "TINY_CRYPTO_PIV_KEY_PROOF_ALGORITHMS".to_owned(),
        if piv_proof_algorithms.is_empty() {
            "none".to_owned()
        } else {
            piv_proof_algorithms.join("+")
        },
    );
    options.insert(
        "TINY_CRYPTO_TWIC_NEXGEN_KEY_PROOF_PADDING".to_owned(),
        if twic_nexgen_padding.is_empty() {
            "none".to_owned()
        } else {
            twic_nexgen_padding.join("+")
        },
    );
    options.insert(
        "TINY_CRYPTO_TWIC_NEXGEN_KEY_PROOF_ECDSA_P384".to_owned(),
        if twic_nexgen_ecdsa_p384 { "ON" } else { "OFF" }.to_owned(),
    );
    options.insert(
        "TINY_CRYPTO_X509_EXPOSE_CERTIFICATE_READ".to_owned(),
        if selected.contains("x509-certificate-read")
            || !piv_proof_algorithms.is_empty()
            || !twic_nexgen_padding.is_empty()
            || twic_nexgen_ecdsa_p384
        {
            "ON"
        } else {
            "OFF"
        }
        .to_owned(),
    );
    let target_flags = embedded_flags(&target);
    if !target_flags.is_empty() {
        config
            .define("CMAKE_TRY_COMPILE_TARGET_TYPE", "STATIC_LIBRARY")
            .no_default_flags(true)
            .cflag("-ffunction-sections")
            .cflag("-fdata-sections");
        for flag in target_flags {
            config.cflag(flag);
        }
    }
    let install = build_native(&mut config, &out, &registry, &options);
    let include = install.join("include");
    let native_tuning = NativeTuning::default();
    let width_entries = rsa_widths
        .iter()
        .map(|width| format!("entry(operation, {width})"))
        .collect::<Vec<_>>()
        .join(" ");
    let bindings = bindgen::Builder::default()
        .clang_arg(format!("-DTC_RUST_RSA_WIDTHS(entry,operation)={width_entries}"))
        .parse_callbacks(Box::new(native_tuning.clone()))
        .header_contents(
            "tiny_crypto_rust.h",
            r#"#include <tiny_crypto/tiny_crypto.h>
#include <tiny_crypto/aes_dynamic.h>
#include <aes_bindings_internal.h>
#include <aes_tag_internal.h>
#if TC_CMS_NEEDS_VERIFY
#include <cms_signer_internal.h>
#endif
#if TC_ENABLE_DER && (TC_DER_OPERATIONS & TC_DER_OP_RSA_KEY_SIGNATURE_CHECK)
#include <pki_key_internal.h>
#endif
#if TC_ENABLE_PIV_SECURITY_AUTHENTICATION || \
    (TC_ENABLE_LDS && (TC_LDS_HASH_CHECK_ALGORITHMS || (TC_LDS_OPERATIONS & TC_LDS_OP_HASH_FIND)))
#include <lds_internal.h>
#endif
#if TC_ENABLE_PIV_SM_APDU
#include <piv_sm_apdu_internal.h>
enum tc_rust_piv_sm_sizes {
    TC_RUST_PIV_SM_KEY_RESPONSE = TC_PIV_SM_KEY_RESPONSE_BYTES,
    TC_RUST_PIV_SM_COMMAND_SCRATCH = TC_PIV_SM_COMMAND_DATA_BYTES(TC_PIV_COMMAND_MAX_NC)
};
#endif
#if TC_PIV_COMMAND_NEEDS_LINK
#include <piv_link_internal.h>
enum tc_rust_piv_sizes { TC_RUST_PIV_EXTENDED_SCRATCH = TC_PIV_EXTENDED_SCRATCH_BYTES };
#endif
#if TC_PIV_NEEDS_KEY_PROOF
#include <piv_key_proof_internal.h>
#endif
#if TC_PIV_NEEDS_CMS
#include <piv_cms_internal.h>
#endif
#if TC_PIV_NEEDS_SECURITY
#include <piv_security_internal.h>
#endif
#if TC_PIV_NEEDS_INVENTORY
#include <piv_inventory_internal.h>
#endif
#if TC_ENABLE_PIV_VCI
#include <piv_vci_internal.h>
enum tc_rust_piv_vci_sizes { TC_RUST_PIV_VCI_DISCOVERY_RESPONSE = TC_PIV_DISCOVERY_RESPONSE_BYTES };
#endif
#if TC_CCL_SELECTED(SNAPSHOT)
#include <twic_ccl_internal.h>
#endif
#if (TC_ENABLE_X509_TIME && TC_X509_TIME_OPERATIONS) || TC_X509_NEEDS_PATH || TC_PIV_NEEDS_KEY_PROOF
#include <x509_time_internal.h>
#endif
#if (TC_X509_SIG_SELECTED(CERTIFICATE) && !TC_X509_EXPOSE_CERTIFICATE_READ) || TC_ENABLE_X509_ANCHOR_CONVERSION || TC_PIV_CVC_VERIFY_STANDALONE
#include <x509_reader_internal.h>
#endif
#if TC_X509_NEEDS_ANCHOR_CONTROLS || TC_X509_NEEDS_PATH_WORKSPACE
#include <tiny_crypto/x509_path.h>
#endif
#if TC_ENABLE_X509_OCSP_VERIFY || TC_CMS_NEEDS_SIGNER_PATH
#include <x509_store_internal.h>
#endif
#if TC_ENABLE_X509_REVOCATION_COVERAGE
#include <x509_revocation_coverage_internal.h>
#include <x509_search_budget_internal.h>
#endif
#if TC_PIV_ENABLE_CATALOG_ACCESS
#include <piv_catalog_internal.h>
#endif
#if TC_ENABLE_PIV_CHUID_AUTHENTICATION
#include <piv_chuid_authentication_internal.h>
#endif
#if TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION
#include <piv_cvc_signer_internal.h>
#endif
#if TC_ENABLE_X509_NATIVE_PROVIDER && TC_X509_NATIVE_OPERATIONS
enum tc_rust_x509_sizes {
    TC_RUST_X509_RSA_WORKSPACE_WORDS = (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 8) ? TC_RSA_VERIFY_WORKSPACE_WORDS(4096)
        : (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 4) ? TC_RSA_VERIFY_WORKSPACE_WORDS(3072)
        : (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 2) ? TC_RSA_VERIFY_WORKSPACE_WORDS(2048)
        : (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 1) ? TC_RSA_VERIFY_WORKSPACE_WORDS(1024) : 0,
};
#endif
#include <des_bindings_internal.h>
#if TC_ENABLE_AES
#define TC_RUST_TUNING_SBOX TC_AES_SBOX_MODE
#endif
#if TC_ENABLE_DES
#define TC_RUST_TUNING_DES_SBOX TC_DES_SBOX_MODE
#endif
#if TC_AES_ENABLE_GCM
#include <aes_ghash_internal.h>
#define TC_RUST_TUNING_GHASH TC_AES_GCM_GHASH_EFFECTIVE_MODE
#endif
#if TC_ENABLE_EC
#include <tiny_crypto/ec.h>
#define TC_RUST_TUNING_EC_BITS TC_EC_WORD_BITS
#endif
#define TC_RUST_RSA_WORDS(operation, width) \
    TC_RSA_##operation##_##width##_WORDS = TC_RSA_##operation##_WORKSPACE_WORDS(width),
#if TC_RSA_RAW_PUBLIC_MASK
enum tc_rust_rsa_raw_public_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, RAW_PUBLIC)
};
#endif
#if TC_RSA_RAW_PRIVATE_MASK
enum tc_rust_rsa_raw_private_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, RAW_PRIVATE)
};
#endif
#if TC_RSA_KEY_INSPECTION_MASK
#define TC_RUST_RSA_CRT_WORK(operation, width) \
    TC_RSA_##operation##_CRT_##width##_WORK = TC_RSA_##operation##_CRT_WORK((width) / 8u),
enum tc_rust_rsa_inspection_values {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, CRT)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, VALIDATE)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_CRT_WORK, VALIDATE)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_CRT_WORK, DERIVE)
};
#undef TC_RUST_RSA_CRT_WORK
#endif
#if TC_RSA_PREPARE_PUBLIC_MASK
#define TC_RUST_RSA_PREPARE(operation, width) \
    TC_RSA_PREPARE_##width##_##operation = TC_RSA_PREPARE_##operation(width),
enum tc_rust_rsa_prepare_values {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_PREPARE, CACHE_WORDS)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_PREPARE, WORKSPACE_WORDS)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_PREPARE, WORK)
};
#undef TC_RUST_RSA_PREPARE
#endif
#if TC_RSA_PSS_MASK || TC_RSA_OAEP_MASK
#define TC_RUST_RSA_BYTES(operation, width) TC_RSA_##width##_BYTES = (width) / 8u,
enum tc_rust_rsa_modulus_bytes {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_BYTES, MODULUS)
};
#undef TC_RUST_RSA_BYTES
#endif
#if TC_RSA_VERIFY_MASK
enum tc_rust_rsa_verify_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, VERIFY)
};
#endif
#if TC_RSA_SIGN_MASK
enum tc_rust_rsa_sign_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, SIGN)
};
#endif
#if TC_RSA_OAEP_MASK
enum tc_rust_rsa_oaep_overhead {
    TC_RSA_OAEP_SHA1_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA1_DIGESTLEN),
    TC_RSA_OAEP_SHA224_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA224_DIGESTLEN),
    TC_RSA_OAEP_SHA256_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA256_DIGESTLEN),
    TC_RSA_OAEP_SHA384_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA384_DIGESTLEN),
    TC_RSA_OAEP_SHA512_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA512_DIGESTLEN),
};
enum tc_rust_rsa_oaep_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, ENCRYPT)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, DECRYPT)
};
#endif
#undef TC_RUST_RSA_WIDTHS
#undef TC_RUST_RSA_WORDS
"#,
        )
        .clang_arg(format!("-I{}", include.display()))
        .clang_arg("-Isrc")
        .clang_args(target_flags.iter().copied())
        // For bare-metal targets, use libclang's own freestanding headers.
        // Another clang executable can introduce a conflicting stdint.h wrapper.
        .clang_args((!target_flags.is_empty()).then_some("-ffreestanding"))
        .detect_include_paths(target_flags.is_empty())
        .use_core()
        .derive_copy(false)
        .derive_debug(false)
        .allowlist_type("TC_(bytes|buffer|result|status|(MD5|SHA[0-9]+)_ctx|AES_key_ctx|AES_dynamic_key|AES_(GCM|CMAC)_ctx|DES_CMAC_ctx|DES_ISO9797_(ctx|algorithm|padding)|EC_curve|EC_operation|EC(D?SA)?_workspace|work_budget|execution|EC_execution|RSA_(word|operation|workspace|keygen_state)|KBKDF_params)")
        .allowlist_function("tc_aes_(gcm|ccm|eax)_tag_class")
        .allowlist_function("TC_PBKDF2_HMAC_SHA[0-9]+_derive_bounded")
        .allowlist_function("TC_BLAKE2[BS]_(init|update|final|ctx_clear)")
        .allowlist_var("TC_BLAKE2[BS]_(MAX_DIGESTLEN|MAX_KEYLEN|BLOCKLEN)")
        .allowlist_function("TC_(ChaCha20|Salsa20)_(init|xor|ctx_clear)")
        .allowlist_function("TC_(secure_zero|ct_equal|CRC(16|32)_update|(MD5|SHA[0-9]+)_(init|update|final|ctx_clear|digest)|AES_((ECB|dynamic)_(encrypt|decrypt)|key_init|key_ctx_clear|dynamic_key_(init|clear))|RSA_(workspace_words|keygen_(init|step|clear|step_work))|DES_ISO9797_(init|update|final|ctx_clear|(MAC|verify)(_short_tag)?)|AN10922_diversify|KBKDF_(fixed_input|(HMAC_SHA[0-9]+|(AES|DES)_CMAC)_(counter|feedback|pipeline))|SSKDF_SHA[0-9]+|HKDF_SHA[0-9]+_(extract|expand|derive)|KMAC256_(init|update|ctx_clear|(digest|final|verify)(_short_tag)?)|HMAC_SHA[0-9]+_(init|update|final|ctx_clear|digest(_short_tag)?|verify(_short_tag)?)|(AES|DES)_CMAC(_(verify(_short_tag)?|short_tag|init|set_iv|update|final|ctx_clear))?|AES_(CCM|EAX(_PRIME)?)_(encrypt|decrypt)(_short_tag)?|AES_SIV_(encrypt|decrypt)|AES_KWP?_(wrap|unwrap)|AES_GCM_(encrypt(_short_tag|_update|_finish)?|decrypt(_short_tag)?|init(_short_tag)?|aad_update|ctx_clear)|ECDH|ECDSA_verify_digest|ECDSA_sign_digest(_external_random)?|EC_(operation_work|point_add|point_multiply|public_key|validate_public_key|generate_key_pair))")
        .allowlist_function("TC_AES_(init_sbox|init|ctx_clear|set_iv|CBC_(encrypt|decrypt)|(CTR|OFB)_crypt)")
        .allowlist_function("TC_DES_(init|ctx_clear|set_iv|(ECB|CFB1|CFB8|CFB64)_(encrypt|decrypt)|CBC_(encrypt|decrypt)(_inverse)?|(CTR|OFB)_crypt)")
        .allowlist_var("TC_AES_(KEYLEN|BLOCKLEN)")
        .allowlist_var("TC_DES_(KEYLEN(_2KEY|_3KEY)?|BLOCKLEN)")
        .allowlist_function("TC_AES_dynamic_(CBC_(encrypt|decrypt)|CMAC_(init|update|final|clear|verify))")
        .allowlist_function("TC_RSA_(raw_public|public_work|raw_private|private_work|validation_work|validate_(private_key|crt)|derive_crt|encode_(v15|pss)_(digest|work)|verify_(v15|pss)_(digest|prepared)|verify_(v15|pss)_(work|prepared_work)|sign_(v15|pss)_(digest|work)|prepare_public_key|prepared_public_(key_clear|work))")
        .allowlist_function("TC_(EC_coordinate_bytes|RSA_(modulus_supported|exponent_in_fips_range))")
        .allowlist_function("TC_RSA_((encrypt|decrypt)_oaep(_work)?|oaep_work)")
        .allowlist_function("TC_GZIP_decode")
        .allowlist_function("TC_CMS_(signed_data_read|signer_info_read|signers_init|signer_next|signed_attributes_read|signer_verify_(content|digest))|tc_cms_signer_info_read_checked")
        .allowlist_function("TC_CMS_(content_digest(_check)?|digest_algorithms_check)")
        .allowlist_function("TC_CMS_(signer|signed_data)_path_build")
        .allowlist_function("tc_piv_security_(group_find|mapping_at)")
        .allowlist_function("TC_PIV_CMS_(read|identifiers_match)")
        .allowlist_var("TC_CMS_SIGNED_DIGEST_BYTES")
        .allowlist_function("TC_X509_crl_(read|extensions_read|verify_prepared|index_init)")
        .allowlist_function("TC_X509_crl_prepare_(memory|begin|step|finish|clear|size|alignment)")
        .allowlist_type("TC_X509_crl_storage")
        .opaque_type("TC_X509_crl_storage")
        .allowlist_var("TC_X509_CRL_EXT_.*")
        .allowlist_function("TC_X509_ocsp_(response_read|request_write|response_verify|request_encode)")
        .allowlist_function("TC_TLV_(header_read|read|reader_(init|child)|next|read_tree|walk|stream_(init|feed|finish)|encode|encoded_size)")
        .allowlist_function("TC_DER_.*|TC_KEY_rsa_private_(read|signature_check)|tc_pki_rsa_private_read")
        .allowlist_function("TC_LDS_(read|read_content|hash_find|hash_check)|tc_lds_read")
        .allowlist_function("tc_(lds_read_content_profile|piv_security_hash_check)")
        .allowlist_function("TC_(AAMVA_(field|subfile)_find|FASCN_(read|write)|TWIC_(uuid_(read|write|match)|tpk_read|object_(encrypt|decrypt)))")
        .allowlist_function("TC_X509_signature_verify(_message|_digest)?|TC_X509_native_provider|tc_x509_read")
        .allowlist_function("TC_X509_(trust_anchor_(list_init|next)|store_anchor_from_certificate)")
        .allowlist_function("TC_X509_path_(build|validate(_with_anchor)?|workspace_(alignment|size|init))")
        .allowlist_function("TC_X509_(certificate_names_check|issuer_check)")
        .allowlist_function("TC_X509_path_check_revocation")
        .allowlist_function("tc_x509_path_(build_work|revocation_coverage)")
        .allowlist_function("TC_X509_store_(array_source|prepare|discard|publish|acquire|release)|tc_x509_store_array_source")
        .allowlist_type("TC_X509_path_storage")
        .opaque_type("TC_X509_path_storage")
        .allowlist_function("TC_validation_(capacity_init|context_init|options_set_compatibility|workspace_(alignment|size|init))")
        .allowlist_function("TC_(CMS|X509)_validate")
        .allowlist_type("TC_validation_compatibility")
        .allowlist_type("TC_validation_storage")
        .opaque_type("TC_validation_storage")
        .allowlist_var("TC_X509_(ANCHOR_(REPLACED_[A-Z_]+|USAGE_CRL_SIGN)|PATH_(REQUIRE_EXPLICIT_POLICY|INHIBIT_MAPPING|INHIBIT_ANY_POLICY))")
        .allowlist_var("TC_X509_PATH_(REQUIRE_KEY_USAGE|REQUIRE_EXTENDED_KEY_USAGE|INHIBIT_ANY_PURPOSE|PURPOSE_TARGET_ONLY|SCP11_OCE|SCP11_SD)")
        .allowlist_function("TC_X509_(name_(init|equal|within|constraints_check)|rdn_(next|attributes_init)|attribute_next|general_name(_next|_within)|general_names(_contents)?_init|general_subtrees_init|general_subtree_next)")
        .allowlist_type("tc_rust_x509_sizes")
        .allowlist_var("TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK")
        .allowlist_function("TC_X509_((subject|authority)_key_identifier_read|extensions_init|extension_next|name_constraints_read|policy_(mappings_init|mapping_next|next|qualifiers_init|qualifier_next|constraints_read)|policies_init|((extended_)?key_usage|basic_constraints)_read)")
        .allowlist_type("TC_TLV_(frame|stream)")
        .opaque_type("TC_TLV_(stream|frame)")
        .allowlist_function("TC_OSDP_SC_.*")
        .allowlist_function("TC_APDU_(command_(size|encode)|proprietary_command_encode|response_read|status_classify|channel_(init(_manual)?|clear|restrict|exchanges_left)|exchange_(begin|resume|abort)|transceive(_proprietary)?)")
        .allowlist_function("TC_PIV_(application_read|select|get_data|verify_status|pin_verify|status_classify|link_(init|clear|info_get|status))|tc_piv_((select|get_data|verify)_(begin|finish)|pin_(check|retry_check|pad)|link_info_get|link_status)")
        .allowlist_function("TC_PIV_key_prove|TC_TWIC_nexgen_key_prove|tc_piv_key_proof_(begin|finish)|tc_twic_nexgen_key_proof_begin")
        .allowlist_function("TC_PIV_key_parameters_select")
        .allowlist_function("TC_PIV_certificate_identity_read")
        .allowlist_function("TC_(PIV|TWIC)_(authentication_identifiers_read|card_identifiers_(read|match))")
        .allowlist_function("TC_PIV_(oid_identify|civ_content_signing_policy)")
        .allowlist_function("tc_piv_digest(_oid)?_allowed")
        .allowlist_function("tc_piv_catalog_(access_met|digest_target)")
        .allowlist_function("tc_piv_cvc_signer_policy")
        .allowlist_function("tc_piv_chuid_binding|tc_piv_apply_content_signer_policy")
        .allowlist_function("tc_piv_apply_distinct_biometric_signer_policy")
        .allowlist_var("TC_PIV_KEY_(PIV_AUTHENTICATION|DIGITAL_SIGNATURE|CARD_AUTHENTICATION)")
        .allowlist_function("TC_PIV_(CCC|CHUID|key_history|bit_group|pairing_code)_read")
        .allowlist_function("TC_PIV_discovery_(read|get|pin_reference)|TC_PIV_vci_establish|tc_piv_(discovery_(begin|finish)|vci_prepare|pairing_(begin|finish))")
        .allowlist_var("TC_PIV_POLICY_VCI(_WITHOUT_PAIRING)?")
        .allowlist_type("tc_rust_piv_vci_sizes")
        .allowlist_function("TC_PIV_catalog_(count|at|find)")
        .allowlist_function("TC_PIV_inventory_(read|find|clear)|tc_piv_inventory_(init|begin|finish)")
        .allowlist_function("TC_PIV_card_(check|prove_keys|crl_targets|chuid_profile)")
        .allowlist_var("TC_PIV_CARD_(PROVE_.*|SLOT_.*|CERTIFICATES)")
        // Keep the C union and avoid generating unsafe field accessors.
        .manually_drop_union("TC_PIV_card_check_scratch")
        .allowlist_function("TC_PIV_card_certificate_validate(_with_ocsp)?")
        .allowlist_function("TC_PIV_card_report_(find|accepts)")
        .allowlist_type("TC_PIV_check_(kind|outcome|reason)")
        .allowlist_var("TC_PIV_INVENTORY_PAIRING_CODE")
        .allowlist_type("TC_PIV_object_state")
        .allowlist_function("TC_PIV_SM_(begin|clear|get_state|finish|authenticate_response|peer_matches|ciphertext_size|protect|unprotect)")
        .allowlist_function("TC_PIV_(SM_key_request|link_(secure|unsecure|sm_peer_matches))|tc_piv_sm_key_request_(begin|finish)")
        .allowlist_function("tc_piv_link_unsecure_scoped")
        .allowlist_type("tc_rust_piv_sm_sizes")
        .allowlist_var("TC_PIV_SM_AUTHENTICATED_SPANS_MAX")
        .allowlist_type("TC_PIV_SM((_authentication)?_workspace)?")
        .opaque_type("TC_PIV_SM((_authentication)?_workspace)?")
        .blocklist_type("TC_PIV_SM((_authentication)?_workspace)?__bindgen_ty_.*")
        .allowlist_type("TC_SCP_(command|role|session_state|message_operation)|TC_SCP03_mode")
        .allowlist_function("TC_SCP(01|02|03|11)_.*")
        .allowlist_var("TC_SCP_(ROLE_(HOST|CARD)|SECURITY_(NONE|C_MAC|C_ENCRYPTION|R_MAC|R_ENCRYPTION))|TC_SCP03_S(8|16)")
        .allowlist_type("TC_PIV_(object_kind|requirement|access)")
        .allowlist_var("TC_PIV_OBJECT_SECRET")
        .allowlist_function("TC_CMS_credential_validate")
        .allowlist_function("TC_PIV_(CHUID|biometric|content_signer|CVC)_validate")
        .allowlist_function("TC_TWIC_unsigned_CHUID_validate")
        .allowlist_function("TC_PIV_security_(group_find|authenticate|digest_check|validate)")
        .allowlist_function("TC_PIV_(security_read|CBEFF_(read|metadata_read|format_identify))")
        .allowlist_function("TC_PIV_(printed|fingerprint|face|face_image)_read")
        .allowlist_function("TC_PIV_printed_expiration_check")
        .allowlist_function("TC_PIV_CVC_(read|chain_verify)")
        .allowlist_type("TC_PIV_CVC_role")
        .allowlist_function("TC_EAC_CVC_(read|public_key_read|extensions_init|extension_next|check_encoding)")
        .allowlist_function("TC_key_challenge_(prepare|verify|clear)")
        .allowlist_type("TC_EAC_(algorithm|role|terminal_type)")
        .allowlist_function("TC_PIV_certificate_(read|decode)")
        .allowlist_var("TC_PIV_CERTIFICATE_RECOMMENDED_BYTES")
        .allowlist_type("TC_PIV_(link|object_form)|tc_rust_piv_sizes")
        .allowlist_function("TC_TWIC_CCL_.*|tc_twic_ccl_index_from_memory")
        .allowlist_function("TC_X509_(time_(to_unix|compare|check)|valid_at|subject_public_key|read)|tc_x509_time_(check|window)")
        .allowlist_var("TC_PIV_SELECT_TWIC_SUBVERSION_COMPATIBLE|TC_PIV_GET_DATA_COMMAND_BYTES|TC_PIV_VERIFY_(ANSWER|PIN)_BYTES")
        .opaque_type("TC_PIV_link")
        .allowlist_type("TC_APDU_channel|TC_APDU_exchange")
        .allowlist_var("TC_APDU_(GET_RESPONSE_PLAIN_CLA|SHORT_COMMAND_MAX_BYTES)")
        .opaque_type("TC_APDU_channel|TC_APDU_exchange")
        .allowlist_type("TC_GZIP_workspace")
        .opaque_type("TC_GZIP_workspace")
        .allowlist_type("tc_rust_rsa_(raw_public|raw_private|verify|sign|oaep)_words|tc_rust_rsa_(inspection|prepare)_values|tc_rust_rsa_oaep_overhead")
        .allowlist_type("tc_rust_rsa_modulus_bytes")
        .allowlist_var("TC_SHA(1|224|256|384|512)_DIGESTLEN")
        .allowlist_var("TC_RSA_VALIDATION_ROUNDS")
        .allowlist_type("TC_DRBG|TC_DRBG_config")
        // The native state is private. Suppress nested union declarations that
        // bindgen would otherwise emit alongside the opaque storage.
        .opaque_type("TC_DRBG")
        .blocklist_type("TC_DRBG__bindgen_ty_.*")
        .allowlist_function("TC_DRBG_(instantiate|reseed|generate|uninstantiate|random|random_source)")
        .allowlist_var("TC_DRBG_MAX_REQUEST_BYTES")
        .allowlist_type("tc_aes_(cbc|ctr|ofb)_stream")
        .allowlist_type("TC_DES_round_key|tc_des_(cbc|ctr|ofb|cfb|cfb64)_stream")
        .allowlist_function("tc_des_binding_(key_init|(encrypt|decrypt)_block|cbc_(encrypt|decrypt)(_inverse)?|(ctr|ofb)_apply|cfb(1|8|64)_(encrypt|decrypt))")
        .allowlist_function("tc_aes_iv_(cbc_(encrypt|decrypt)|(ctr|ofb)_apply)")
        .allowlist_function("tc_aes_binding_(key_init|(encrypt|decrypt)_block)")
        .allowlist_var("TC_(MIN_TAG_LEN|HMAC_MIN_TAG_LEN|HASH_MAC_MIN_TAG_LEN)")
        .allowlist_var("TC_AES_(EAX_PRIME_TAG_LEN|SIV_MAX_AD|SIV_V_LEN)")
        .allowlist_var("TC_KBKDF_(COUNTER_[0-9]+|CTR_(BEFORE_ITER|AFTER_ITER|AFTER_FIXED))")
        .allowlist_var("TC_AN10922_(AES128|TDEA)_INPUT_MAX")
        .generate()
        .expect("could not generate tiny-crypto bindings");
    bindings
        .write_to_file(out.join("bindings.rs"))
        .expect("cannot write tiny-crypto bindings");
    let layouts = verify_native_layout(&out, &mut config, &native_tuning);
    let tuning = native_tuning.report(&registry);
    println!("cargo:rustc-check-cfg=cfg(tc_aes_runtime_sbox)");
    if matches!(
        tuning.get("aes_sbox").and_then(serde_json::Value::as_str),
        Some("runtime" | "runtime-words")
    ) {
        println!("cargo:rustc-cfg=tc_aes_runtime_sbox");
        println!("cargo:aes_runtime_sbox=1");
    }
    if tuning.get("gcm_ghash").and_then(serde_json::Value::as_str) == Some("hardware") {
        println!("cargo:aes_hardware_ghash=1");
    }
    write_build_report(
        &out,
        serde_json::json!({
            "schema": 1,
            "target": target,
            "capabilities": selected,
            "native_switches": native,
            "aes_operation_widths": aes_modes,
            "des_operation_key_bytes": des_modes,
            "iso9797_padding_masks": iso9797_masks,
            "ec_operation_curves": ec_curves,
            "rsa_keygen_bits": rsa_keygen,
            "rsa_use_bits": rsa_use,
            "rsa_padding_pairs": rsa_padding_pairs,
            "tlv_profiles": tlv_profiles,
            "der_operations": der_operations,
            "lds_operations": lds_operations,
            "lds_hash_check_algorithms": lds_hashes,
            "piv_security_digest_algorithms": piv_security_hashes,
            "piv_cite_test_oids": piv_cite_test_oids,
            "credential_formats": credential_formats,
            "piv_commands": piv_commands,
            "ccl_operations": ccl_operations,
            "x509_time_operations": x509_time_operations,
            "x509_key_types": x509_key_types,
            "x509_signature_operations": x509_signature_operations,
            "x509_native_operations": x509_native_operations,
            "x509_name_operations": x509_name_operations,
            "x509_extension_operations": x509_extension_operations,
            "native_layouts": layouts,
            "native_tuning": tuning,
            "limits": limits,
        }),
    );
    println!(
        "cargo:rustc-link-search=native={}",
        install.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=tiny-crypto-c");
    println!(
        "cargo:capabilities={}",
        selected.into_iter().collect::<Vec<_>>().join(",")
    );
    for (operation, widths) in &aes_modes {
        if !widths.is_empty() {
            println!("cargo:aes_{}=1", operation.to_ascii_lowercase());
        }
    }
    for (operation, widths) in &des_modes {
        if !widths.is_empty() {
            println!("cargo:des_{}=1", operation.to_ascii_lowercase());
        }
    }
    println!(
        "cargo:rsa_widths={}",
        rsa_widths
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    println!("cargo:rsa_keygen={}", u8::from(!rsa_keygen.is_empty()));
    for (operation, widths) in &rsa_use {
        if !widths.is_empty() {
            println!("cargo:rsa_{}=1", operation.to_ascii_lowercase());
        }
    }
    println!(
        "cargo:ec_enabled={}",
        u8::from(ec_curves.values().any(|curves| !curves.is_empty()))
    );
    for (operation, curves) in &ec_curves {
        if !curves.is_empty() {
            println!("cargo:ec_{}=1", operation.to_ascii_lowercase());
        }
    }
    println!(
        "cargo:supported={}",
        capabilities
            .iter()
            .filter(|(_, value)| value.rsa_padding.is_none())
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );
}

fn embedded_flags(target: &str) -> &'static [&'static str] {
    match target {
        "thumbv6m-none-eabi" => &[
            "-mcpu=cortex-m0plus",
            "-mthumb",
            "-mfloat-abi=soft",
            "-fno-short-enums",
        ],
        "thumbv7em-none-eabihf" => &[
            "-mcpu=cortex-m4",
            "-mthumb",
            "-mfpu=fpv4-sp-d16",
            "-mfloat-abi=hard",
            "-fno-short-enums",
        ],
        "thumbv8m.main-none-eabi" => &[
            "-mcpu=cortex-m33",
            "-mthumb",
            "-mfloat-abi=soft",
            "-fno-short-enums",
        ],
        "thumbv8m.main-none-eabihf" => &[
            "-mcpu=cortex-m33",
            "-mthumb",
            "-mfpu=fpv5-sp-d16",
            "-mfloat-abi=hard",
            "-fno-short-enums",
        ],
        "riscv32imac-unknown-none-elf" => &["-march=rv32imac", "-mabi=ilp32", "-fno-short-enums"],
        _ => &[],
    }
}

type Layouts = BTreeMap<String, BTreeMap<String, usize>>;

fn verify_native_layout(out: &Path, config: &mut cmake::Config, tuning: &NativeTuning) -> Layouts {
    use std::fmt::Write;

    let bindings =
        fs::read_to_string(out.join("bindings.rs")).expect("cannot read generated layouts");
    let mut source = String::from(
        "#include <tiny_crypto/tiny_crypto.h>\n#include <tiny_crypto/aes_dynamic.h>\n#include <aes_bindings_internal.h>\n#include <des_bindings_internal.h>\n",
    );
    source.push_str("#include <tiny_crypto/x509_path.h>\n");
    source.push_str("#if TC_PIV_NEEDS_SECURITY\n#include <piv_security_internal.h>\n#endif\n");
    source.push_str("#if TC_PIV_COMMAND_NEEDS_LINK\n#include <piv_link_internal.h>\n#endif\n");
    source.push_str("#if TC_ENABLE_PIV_SM_APDU\n#include <piv_sm_apdu_internal.h>\n#endif\n");
    source.push_str("#if TC_ENABLE_PIV_VCI\n#include <piv_vci_internal.h>\n#endif\n");
    source.push_str("#if TC_PIV_NEEDS_INVENTORY\n#include <piv_inventory_internal.h>\n#endif\n");
    source.push_str("#if TC_PIV_NEEDS_KEY_PROOF\n#include <x509_time_internal.h>\n#include <piv_key_proof_internal.h>\n#endif\n");
    source.push_str("#if TC_AES_ENABLE_GCM\n#include <aes_ghash_internal.h>\n#endif\n");
    source.push_str("#if TC_ENABLE_EC\n#include <tiny_crypto/ec.h>\n#endif\n");
    source.push_str("typedef char tc_rust_status_size[(sizeof(TC_status) == 4) ? 1 : -1];\n");
    tuning.verify(&mut source);
    let mut checks = 0;
    let mut layouts = Layouts::new();
    for assertion in bindings.split(';') {
        let Some((label, rest)) = assertion.split_once("[\"") else {
            continue;
        };
        let Some((name, rust_assertion)) = rest.split_once("\"]") else {
            continue;
        };
        let (kind, member) = if let Some(name) = name.strip_prefix("Size of ") {
            ("size", name)
        } else if let Some(name) = name.strip_prefix("Alignment of ") {
            ("align", name)
        } else if let Some(name) = name.strip_prefix("Offset of field: ") {
            ("offset", name)
        } else {
            assert!(!label.trim_end().ends_with("const _: () = {"));
            continue;
        };
        let (ty, field) = member.split_once("::").unwrap_or((member, ""));
        let c_ty = match ty {
            "tc_aes_cbc_stream"
            | "tc_aes_ctr_stream"
            | "tc_aes_ofb_stream"
            | "tc_des_cbc_stream"
            | "tc_des_ctr_stream"
            | "tc_des_ofb_stream"
            | "tc_des_cfb_stream"
            | "tc_des_cfb64_stream"
            | "TC_bytes"
            | "TC_buffer"
            | "TC_AES_dynamic_key"
            | "TC_AES_dynamic_CMAC"
            | "TC_EC_workspace"
            | "TC_ECDSA_workspace"
            | "TC_execution"
            | "TC_random_source"
            | "TC_work_budget"
            | "TC_ECDSA_sign_options"
            | "TC_DRBG"
            | "TC_DRBG_config"
            | "TC_GZIP_workspace"
            | "TC_APDU_command"
            | "TC_APDU_response"
            | "TC_APDU_channel"
            | "TC_APDU_channel_options"
            | "TC_APDU_transport"
            | "TC_APDU_exchange"
            | "TC_APDU_transmission"
            | "TC_PIV_link"
            | "TC_PIV_link_options"
            | "TC_PIV_link_info"
            | "TC_PIV_object_info"
            | "TC_PIV_object"
            | "TC_PIV_inventory"
            | "TC_PIV_inventory_plan"
            | "TC_PIV_crl_target_workspace"
            | "TC_PIV_check"
            | "TC_PIV_check_requirement"
            | "TC_PIV_card_report"
            | "TC_PIV_card_check_request"
            | "TC_PIV_card_check_scratch"
            | "TC_PIV_card_check_workspace"
            | "TC_PIV_card_check_ocsp"
            | "TC_PIV_card_proof_request"
            | "TC_PIV_CHUID_report"
            | "TC_PIV_CHUID_validation_request"
            | "TC_PIV_biometric_validation_request"
            | "TC_PIV_biometric_report"
            | "TC_PIV_CVC_validation_request"
            | "TC_TWIC_unsigned_CHUID_validation_request"
            | "TC_PIV_security_data"
            | "TC_PIV_security_validation_workspace"
            | "TC_PIV_security_signature_request"
            | "TC_PIV_security_validation_request"
            | "TC_PIV_security_report"
            | "TC_PIV_security_map"
            | "TC_PIV_SM"
            | "TC_PIV_SM_workspace"
            | "TC_PIV_SM_authentication"
            | "TC_PIV_SM_authentication_workspace"
            | "TC_PIV_SM_handshake"
            | "TC_PIV_SM_peer"
            | "TC_PIV_SM_protect_request"
            | "TC_PIV_SM_unprotect_request"
            | "TC_PIV_application"
            | "TC_PIV_data_object"
            | "TC_PIV_reference_status"
            | "TC_PIV_CCC"
            | "TC_PIV_CHUID"
            | "TC_PIV_discovery"
            | "TC_PIV_security_object"
            | "TC_PIV_CBEFF"
            | "TC_PIV_CBEFF_metadata"
            | "TC_PIV_printed"
            | "TC_PIV_fingerprint_record"
            | "TC_PIV_face_record"
            | "TC_PIV_face_image"
            | "TC_PIV_CVC"
            | "TC_PIV_CVC_chain_request"
            | "TC_PIV_key_policy"
            | "TC_PIV_key_parameters"
            | "TC_PIV_key_proof_request"
            | "TC_PIV_certificate_identity_request"
            | "TC_PIV_certificate_identity"
            | "TC_PIV_card_identifiers"
            | "TC_PIV_card_certificate_request"
            | "TC_PIV_card_certificate_report"
            | "TC_PIV_card_certificate_ocsp"
            | "TC_TWIC_nexgen_proof_request"
            | "TC_PIV_key_proof_workspace"
            | "TC_EAC_CVC"
            | "TC_EAC_CVC_public_key"
            | "TC_EAC_CVC_extension"
            | "TC_EAC_CVC_workspace"
            | "TC_key_challenge_workspace"
            | "TC_key_challenge_options"
            | "TC_EAC_date"
            | "TC_PIV_certificate"
            | "TC_PIV_key_history"
            | "TC_PIV_bit_group"
            | "TC_TLV_header"
            | "TC_TLV_limits"
            | "TC_TLV_element"
            | "TC_TLV_frames"
            | "TC_TLV_frame"
            | "TC_TLV_reader"
            | "TC_TLV_stream"
            | "TC_TLV_event"
            | "TC_DER_algorithm"
            | "TC_DER_public_key"
            | "TC_DER_private_key"
            | "TC_DER_rsa_public_key"
            | "TC_DER_rsa_private_key"
            | "TC_DER_signature_pair"
            | "TC_CMS_signed_data"
            | "TC_CMS_signer_info"
            | "TC_CMS_signed_attributes"
            | "TC_PIV_CMS_object"
            | "TC_CMS_verification_policy"
            | "TC_CMS_signature_workspace"
            | "TC_CMS_signer_verify_request"
            | "TC_CMS_signer_path_request"
            | "TC_CMS_validation_request"
            | "TC_CMS_path_options"
            | "TC_CMS_path_workspace"
            | "TC_CMS_revocation_policy"
            | "TC_CMS_credential_workspace"
            | "TC_validation_storage"
            | "TC_validation_capacity"
            | "TC_validation_workspace"
            | "TC_validation_trust"
            | "TC_validation_context"
            | "TC_validation_options"
            | "TC_validation_certificate_policy"
            | "TC_X509_validation_report"
            | "TC_KEY_rsa_private_key"
            | "TC_signature_algorithm"
            | "TC_OSDP_SC_key"
            | "TC_OSDP_SC_session"
            | "TC_SCP_command"
            | "TC_SCP_TDEA_workspace"
            | "TC_SCP01_session"
            | "TC_SCP01_session_keys"
            | "TC_SCP01_session_request"
            | "TC_SCP02_session"
            | "TC_SCP02_session_keys"
            | "TC_SCP02_session_request"
            | "TC_SCP03_configuration"
            | "TC_SCP03_challenges"
            | "TC_SCP03_session_keys"
            | "TC_SCP11_auth_parameters"
            | "TC_SCP11_auth_response"
            | "TC_SCP11_implementation"
            | "TC_SCP11_key_agreement_request"
            | "TC_SCP11_auth_command"
            | "TC_SCP11_configuration"
            | "TC_SCP11_host_confirm_request"
            | "TC_SCP11_card_reply_request"
            | "TC_SCP11_card_response"
            | "TC_SCP11_session_keys"
            | "TC_SCP11_certificate_store"
            | "TC_SCP11_authorizations"
            | "TC_SCP11_x509_extension"
            | "TC_SCP11_gp_anchor"
            | "TC_SCP11_gp_certificate"
            | "TC_FASCN"
            | "TC_TWIC_tpk"
            | "TC_TWIC_CCL_record"
            | "TC_TWIC_CCL_stream"
            | "TC_TWIC_CCL_source"
            | "TC_TWIC_CCL_index"
            | "TC_TWIC_CCL_metadata"
            | "TC_TWIC_CCL_freshness_policy"
            | "TC_TWIC_CCL_snapshot"
            | "TC_TWIC_CCL_store"
            | "TC_X509_time"
            | "TC_X509_crl"
            | "TC_X509_crl_prepared"
            | "TC_X509_crl_target"
            | "TC_X509_crl_match"
            | "TC_X509_crl_extensions"
            | "TC_X509_crl_distribution"
            | "TC_X509_distribution_name"
            | "TC_X509_ocsp_response"
            | "TC_X509_ocsp_cert_id"
            | "TC_X509_ocsp_encode_request"
            | "TC_X509_ocsp_verify_request"
            | "TC_X509_ocsp_report"
            | "TC_X509_crl_evidence"
            | "TC_X509_revocation_time"
            | "TC_X509_revocation_ocsp"
            | "TC_X509_revocation_options"
            | "TC_X509_revocation_workspace"
            | "TC_X509_revocation_scope"
            | "TC_X509_revocation_node"
            | "TC_X509_revocation_report"
            | "TC_X509_certificate"
            | "TC_X509_trust_anchor_reader"
            | "TC_X509_store_anchor"
            | "TC_X509_trust_anchor"
            | "TC_X509_path_storage"
            | "TC_X509_path_capacity"
            | "TC_X509_path_workspace"
            | "TC_X509_path_options"
            | "TC_X509_path_report"
            | "TC_X509_search_frame"
            | "TC_X509_search_workspace"
            | "TC_X509_search_report"
            | "TC_X509_crl_storage"
            | "TC_X509_crl_record"
            | "TC_X509_crl_index"
            | "TC_source"
            | "TC_X509_crl_prepare_options"
            | "TC_X509_crl_prepare_workspace"
            | "TC_X509_store_array"
            | "TC_X509_store"
            | "TC_X509_store_snapshot"
            | "TC_X509_store_source"
            | "TC_X509_policy_node"
            | "TC_X509_policy_edge"
            | "TC_X509_policy_expected"
            | "TC_X509_extension_summary"
            | "TC_X509_workspace"
            | "TC_X509_signature_provider"
            | "TC_X509_native_workspace"
            | "TC_X509_extension"
            | "TC_X509_authority_key_identifier"
            | "TC_X509_name_attribute"
            | "TC_X509_name_workspace"
            | "TC_X509_general_name"
            | "TC_X509_general_names_reader"
            | "TC_X509_general_subtree"
            | "TC_X509_general_subtrees_reader"
            | "TC_X509_name_constraints"
            | "TC_X509_constraint_workspace"
            | "TC_X509_policy_mapping"
            | "TC_X509_policy"
            | "TC_X509_policy_reader"
            | "TC_X509_policy_qualifier"
            | "TC_X509_basic_constraints"
            | "TC_X509_policy_constraints"
            | "TC_X509_public_key"
            | "TC_LDS_security_object"
            | "TC_RSA_prepared_public_key"
            | "TC_RSA_v15_options"
            | "TC_RSA_pss_options"
            | "TC_RSA_oaep_options"
            | "TC_RSA_crt"
            | "TC_RSA_crt_output"
            | "TC_RSA_private_key"
            | "TC_RSA_public_key"
            | "TC_RSA_workspace"
            | "TC_RSA_keygen_state"
            | "TC_RSA_keygen_output"
            | "TC_RSA_keygen_limits"
            | "tc_piv_security_mapping_entry"
            | "tc_piv_inventory_cursor"
            | "tc_piv_inventory_exchange"
            | "tc_piv_discovery_exchange"
            | "tc_piv_pairing_exchange"
            | "tc_piv_sm_key_call"
            | "tc_piv_sm_key_exchange"
            | "tc_piv_key_proof_call"
            | "tc_piv_wire_command" => ty.to_owned(),
            _ if ty.starts_with("TC_SHA")
                || ty.starts_with("TC_HMAC_SHA")
                || matches!(
                    ty,
                    "TC_BLAKE2B_ctx"
                        | "TC_BLAKE2S_ctx"
                        | "TC_stream_state"
                        | "TC_ChaCha20_ctx"
                        | "TC_Salsa20_ctx"
                        | "TC_KMAC256_ctx"
                        | "TC_MD5_ctx"
                        | "TC_AES_key_ctx"
                        | "TC_AES_ctx"
                        | "TC_DES_ctx"
                        | "TC_AES_GCM_ctx"
                        | "TC_AES_CMAC_ctx"
                        | "TC_DES_CMAC_ctx"
                        | "TC_DES_ISO9797_ctx"
                        | "TC_DES_key_bundle"
                        | "TC_KBKDF_params"
                ) =>
            {
                format!("struct {ty}")
            }
            _ => panic!("no C layout spelling for {ty}"),
        };
        let (_, expected) = rust_assertion
            .rsplit_once(" - ")
            .expect("missing bindgen layout value");
        let (expected, _) = expected
            .split_once("usize")
            .expect("unrecognized bindgen layout value");
        let expected: usize = expected.parse().expect("non-integer bindgen layout value");
        let property = if field.is_empty() {
            kind.to_owned()
        } else {
            format!("offset.{field}")
        };
        layouts
            .entry(ty.to_owned())
            .or_default()
            .insert(property, expected);
        // Bindgen appends an underscore to C fields named with Rust keywords.
        let c_field = match (ty, field) {
            ("TC_KEY_rsa_private_key" | "TC_X509_public_key" | "TC_X509_general_name", "type_") => {
                "type"
            }
            _ => field,
        };
        let c_expression = match kind {
            "size" => format!("sizeof({c_ty})"),
            "align" => format!("offsetof(struct {{ char pad; {c_ty} value; }}, value)"),
            _ => format!("offsetof({c_ty}, {c_field})"),
        };
        writeln!(
            source,
            "typedef char tc_rust_{kind}_{ty}_{field}[({c_expression} == {expected}) ? 1 : -1];"
        )
        .unwrap();
        checks += 1;
    }
    assert!(checks >= 8, "bindgen emitted too few layouts to verify");
    let probe = out.join("rust_abi_check.c");
    fs::write(&probe, source).expect("cannot write C layout checks");
    // Build with the same generator, compiler and flags as the installed archive.
    config
        .always_configure(false)
        .build_target("tc_rust_abi_check")
        .build();
    layouts
}

fn write_build_report(out: &Path, mut report: serde_json::Value) {
    let fingerprint = Sha256::digest(serde_json::to_vec(&report).expect("serialize build report"));
    report["configuration_sha256"] = format!("{fingerprint:x}").into();
    fs::write(
        out.join("build-report.json"),
        serde_json::to_vec_pretty(&report).expect("serialize build report"),
    )
    .expect("cannot write build report");
}
