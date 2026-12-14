// SPDX-License-Identifier: GPL-2.0-or-later
#![no_std]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

//! Heap-free Rust APIs for tiny-crypto-c.
//!
//! Select operations through Cargo features or an application manifest. The
//! default crate enables no algorithms. Native contexts and keys are owned
//! by the Rust values that manage them. Operations that require larger
//! scratch areas accept caller-owned workspaces.
//!
//! Parsing, cryptographic authentication and trust decisions are separate
//! steps. Reading an encoded certificate or CRL does not establish its
//! signature, issuer authorization, revocation status or trust path.
//!
//! Inspect [BUILD_REPORT] for the operations and target in this build. See
//! each operation for its limits and the errors it can return.
#![cfg_attr(
    tc_capability = "sha256-oneshot",
    doc = r#"
```
use tiny_crypto_rust::hash::Sha256;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
let digest = Sha256::digest(b"abc")?;
assert_eq!(digest[..4], [0xba, 0x78, 0x16, 0xbf]);
# Ok(())
# }
```
"#
)]

/// The capabilities, native configuration, and layouts selected for this build.
pub use tiny_crypto_c_sys::BUILD_REPORT;

pub mod constants;

/// Build the shared AES tables for the `runtime` or `runtime-words` S-box mode.
///
/// Call during startup before any operation that uses AES, including operations
/// that use AES internally, such as the AES counter-mode DRBG.
///
/// # Safety
///
/// Call once with exclusive access to the library's AES state. Other threads,
/// cores, and interrupt handlers must stay out of AES while the tables are
/// being written. Publish the completed initialization through the platform's
/// startup synchronization before allowing other callers to use AES.
#[cfg(tc_aes_runtime_sbox)]
pub unsafe fn initialize_aes_sbox() {
    // SAFETY: The caller keeps all other AES operations outside the initialization.
    unsafe { tiny_crypto_c_sys::TC_AES_init_sbox() };
}

#[cfg(tc_aes_hardware_ghash)]
mod ghash_provider;

/// Errors reported by safe operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// An argument or configuration value is invalid.
    Argument,
    /// The configured entropy source failed.
    Entropy,
    /// A caller-provided source failed to read data.
    Io,
    /// Authentication or validation rejected the input.
    Invalid,
    /// An input, work, or storage limit was exhausted.
    Limit,
    /// The operation, parameter, or evidence is unsupported in this context.
    Unsupported,
    /// A certificate on the path was revoked.
    Revoked,
    /// Required trust or revocation evidence is unavailable.
    Unavailable,
    /// The native implementation reported an unexpected failure.
    NativeFailure,
    /// The input ended inside an encoded object.
    Truncated,
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Argument => "invalid argument",
            Self::Entropy => "entropy source failed",
            Self::Io => "source read failed",
            Self::Invalid => "authentication or validation failed",
            Self::Limit => "operation limit exceeded",
            Self::Unsupported => "operation or parameter is unsupported",
            Self::Revoked => "certificate revoked",
            Self::Unavailable => "required evidence unavailable",
            Self::NativeFailure => "native operation failed",
            Self::Truncated => "input ends inside an object",
        })
    }
}

impl core::error::Error for Error {}

/// Compare byte contents in constant time for public lengths.
///
/// The scan length depends on the input lengths. Use this for detached tags
/// and other authentication values when an operation-specific verifier is
/// unavailable.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    // SAFETY: Both spans borrow readable bytes for the duration of the call.
    let result = unsafe { tiny_crypto_c_sys::TC_ct_equal(span(left), span(right)) };
    result == tiny_crypto_c_sys::TC_result_TC_RESULT_OK
}

const fn span(bytes: &[u8]) -> tiny_crypto_c_sys::TC_bytes {
    tiny_crypto_c_sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}

#[cfg(any(
    tc_piv_certificate_identity,
    tc_der_borrowed,
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_crl_prepare,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-extensions",
    tc_capability = "x509-ocsp-read",
    tc_capability = "x509-ocsp-verify",
    tc_x509_extension_borrowed,
    tc_x509_name_reader,
    tc_x509_anchor,
    tc_tlv_read,
    tc_tlv_cursor,
    tc_tlv_tree,
    tc_aamva,
    tc_eac_cvc_parser,
    tc_cms_signed_data,
    tc_piv_cms,
    tc_cms_signers,
    tc_cms_attributes,
    tc_piv_application,
    tc_piv_data,
    tc_piv_inventory,
    tc_piv_object_reads,
    tc_piv_sm_link,
    tc_capability = "piv-cvc-read",
    tc_piv_cvc_verify,
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core",
    tc_lds
))]
fn borrowed_span(input: &[u8], bytes: tiny_crypto_c_sys::TC_bytes) -> Result<&[u8], Error> {
    let start = (bytes.data as usize)
        .checked_sub(input.as_ptr() as usize)
        .ok_or(Error::NativeFailure)?;
    let end = start
        .checked_add(bytes.length)
        .ok_or(Error::NativeFailure)?;
    input.get(start..end).ok_or(Error::NativeFailure)
}

#[cfg(any(
    tc_piv_application,
    tc_piv_inventory,
    tc_piv_printed,
    tc_piv_chuid,
    tc_piv_certificate_read,
    tc_piv_certificate_decode,
    tc_cms_signed_data,
    tc_capability = "piv-object-key-history",
    tc_capability = "x509-extension-name-constraints",
    tc_capability = "x509-extension-policies",
    tc_piv_certificate_identity,
    tc_der_borrowed,
    tc_capability = "eac-cvc-read",
    tc_capability = "eac-cvc-public-key",
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_anchor,
    tc_capability = "x509-extension-authority-key-id",
    tc_x509_crl_prepare,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-extensions",
    tc_capability = "x509-ocsp-read",
    tc_cms_signers,
    tc_cms_attributes,
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core",
))]
fn optional_borrowed_span(
    input: &[u8],
    bytes: tiny_crypto_c_sys::TC_bytes,
) -> Result<Option<&[u8]>, Error> {
    map_optional_native_span(bytes, |span| borrowed_span(input, span))
}

#[cfg(any(
    tc_piv_application,
    tc_piv_inventory,
    tc_piv_printed,
    tc_piv_chuid,
    tc_piv_certificate_read,
    tc_piv_certificate_decode,
    tc_cms_signed_data,
    tc_capability = "piv-object-key-history",
    tc_capability = "x509-extension-name-constraints",
    tc_capability = "x509-extension-policies",
    tc_piv_certificate_identity,
    tc_der_borrowed,
    tc_x509_signed_callback,
    tc_x509_resolved_digest_callback,
    tc_capability = "eac-cvc-read",
    tc_capability = "eac-cvc-public-key",
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_anchor,
    tc_capability = "x509-extension-authority-key-id",
    tc_x509_crl_prepare,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-extensions",
    tc_capability = "x509-ocsp-read",
    tc_cms_signers,
    tc_cms_attributes,
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core",
))]
fn map_optional_native_span<T>(
    bytes: tiny_crypto_c_sys::TC_bytes,
    map: impl FnOnce(tiny_crypto_c_sys::TC_bytes) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    if bytes.data.is_null() && bytes.length == 0 {
        return Ok(None);
    }
    map(bytes).map(Some)
}

#[cfg(any(
    tc_piv_certificate_identity,
    tc_capability = "piv-chuid-authenticate",
    tc_cms_signer_path,
    tc_capability = "x509-extension-iterate",
    tc_capability = "x509-extension-policy-qualifiers",
    tc_capability = "eac-cvc-extensions"
))]
fn optional_span(bytes: Option<&[u8]>) -> tiny_crypto_c_sys::TC_bytes {
    bytes.map_or(
        tiny_crypto_c_sys::TC_bytes {
            data: core::ptr::null(),
            length: 0,
        },
        span,
    )
}

#[cfg(any(
    tc_scp01,
    tc_scp02,
    tc_capability = "osdp-sc",
    tc_aes_dynamic_cipher,
    tc_aes_dynamic_cmac_generate,
    tc_aes_gcm_open,
    tc_aes_gcm_seal_oneshot,
    tc_aes_gcm_seal_stream,
    tc_aes_ccm_open,
    tc_aes_ccm_seal,
    tc_aes_eax_seal,
    tc_aes_eax_open,
    tc_aes_eax_prime_seal,
    tc_aes_eax_prime_open,
    tc_aes_siv_seal,
    tc_aes_siv_open,
    tc_aes_kw,
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_iso9797_generate_oneshot,
    tc_iso9797_generate_stream,
    tc_des_cipher,
    tc_drbg,
    tc_hmac_generate_oneshot,
    tc_pbkdf2,
    tc_capability = "chacha20",
    tc_capability = "salsa20",
    tc_capability = "blake2",
    tc_hkdf_output,
    tc_kbkdf,
    tc_rsa_raw_public,
    tc_rsa_raw_private,
    tc_rsa_derive_crt,
    tc_rsa_sign_v15,
    tc_rsa_sign_pss,
    tc_rsa_encrypt_oaep,
    tc_rsa_decrypt_oaep,
    tc_capability = "gzip-decode",
    tc_piv_certificate_decode,
    tc_capability = "apdu-command",
    tc_capability = "apdu-channel",
    tc_piv_link,
    tc_piv_sm,
    tc_cms_verify_content,
    tc_tlv_encode,
    tc_capability = "x509-ocsp-request",
    tc_x509_ocsp_derive,
    tc_x509_crl_prepare,
    tc_capability = "fascn-write",
    tc_capability = "twic-uuid-write",
    tc_twic_crypto,
    tc_capability = "piv-security-authenticate",
    tc_capability = "lds-read-content",
    tc_rsa_encode_v15,
    tc_rsa_encode_pss,
    tc_sskdf,
    tc_an10922,
    tc_capability = "kmac256-generate-oneshot",
    tc_capability = "kmac256-generate-stream",
    tc_aes_binding_key
))]
fn buffer(output: &mut [u8]) -> tiny_crypto_c_sys::TC_buffer {
    tiny_crypto_c_sys::TC_buffer {
        data: output.as_mut_ptr(),
        capacity: output.len(),
    }
}

#[cfg(any(
    tc_aes_gcm_open,
    tc_aes_gcm_seal_oneshot,
    tc_aes_ccm_open,
    tc_aes_ccm_seal,
    tc_aes_eax_seal,
    tc_aes_eax_open,
    tc_aes_eax_prime_seal,
    tc_aes_eax_prime_open,
    tc_aes_siv_seal,
    tc_aes_siv_open,
    tc_aes_kw
))]
fn borrowed_in_place(
    output: &mut [u8],
    input_length: usize,
) -> (tiny_crypto_c_sys::TC_bytes, tiny_crypto_c_sys::TC_buffer) {
    debug_assert!(input_length <= output.len());
    let output = buffer(output);
    (
        tiny_crypto_c_sys::TC_bytes {
            data: output.data,
            length: input_length,
        },
        output,
    )
}

#[cfg(any(
    tc_tlv_header,
    tc_tlv_read,
    tc_tlv_cursor,
    tc_tlv_tree,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-extensions",
    tc_capability = "x509-ocsp-read",
    tc_piv_object_reads,
    tc_piv_cms
))]
fn read_status(result: tiny_crypto_c_sys::TC_status) -> Result<(), Error> {
    complete_read_status(result, Error::Truncated)
}

#[cfg(any(
    tc_tlv_header,
    tc_tlv_read,
    tc_tlv_cursor,
    tc_tlv_tree,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-extensions",
    tc_capability = "x509-ocsp-read",
    tc_piv_object_reads,
    tc_piv_cms,
    tc_x509_certificate,
    tc_capability = "eac-cvc-extensions"
))]
fn complete_read_status(
    result: tiny_crypto_c_sys::TC_status,
    incomplete: Error,
) -> Result<(), Error> {
    if result == tiny_crypto_c_sys::TC_result_TC_RESULT_MORE {
        return Err(incomplete);
    }
    status(result)
}

#[cfg(tc_has_status_result)]
fn status(result: tiny_crypto_c_sys::TC_status) -> Result<(), Error> {
    match result {
        tiny_crypto_c_sys::TC_result_TC_RESULT_OK => Ok(()),
        tiny_crypto_c_sys::TC_result_TC_RESULT_INVALID => Err(Error::Invalid),
        tiny_crypto_c_sys::TC_result_TC_RESULT_UNSUPPORTED => Err(Error::Unsupported),
        tiny_crypto_c_sys::TC_result_TC_RESULT_LIMIT => Err(Error::Limit),
        tiny_crypto_c_sys::TC_result_TC_RESULT_ARGUMENT => Err(Error::Argument),
        tiny_crypto_c_sys::TC_result_TC_RESULT_ENTROPY => Err(Error::Entropy),
        tiny_crypto_c_sys::TC_result_TC_RESULT_IO => Err(Error::Io),
        tiny_crypto_c_sys::TC_result_TC_RESULT_REVOKED => Err(Error::Revoked),
        tiny_crypto_c_sys::TC_result_TC_RESULT_UNAVAILABLE => Err(Error::Unavailable),
        _ => Err(Error::NativeFailure),
    }
}

#[cfg(any(
    tc_aes_gcm_seal_oneshot,
    tc_aes_gcm_seal_stream,
    tc_aes_gcm_open,
    tc_aes_ccm_seal,
    tc_aes_ccm_open,
    tc_aes_eax_seal,
    tc_aes_eax_open,
    tc_aes_eax_prime_seal,
    tc_aes_eax_prime_open,
    tc_aes_siv_seal,
    tc_aes_siv_open,
))]
pub mod aead;
#[cfg(tc_aes_dynamic)]
pub mod aes_dynamic;
#[cfg(tc_aes_binding_key)]
mod aes_key;
#[cfg(any(
    tc_capability = "apdu-command",
    tc_capability = "apdu-response",
    tc_capability = "apdu-status",
    tc_capability = "apdu-channel"
))]
pub mod apdu;
#[cfg(tc_capability = "blake2")]
pub mod blake2;
#[cfg(any(tc_aes_block_encrypt, tc_aes_block_decrypt))]
pub mod block;
#[cfg(any(
    tc_aes_siv_seal,
    tc_aes_siv_open,
    tc_hkdf_parts,
    tc_sskdf,
    tc_lds_hash_check,
    tc_x509_store_snapshot,
    tc_x509_message_input
))]
mod byte_part;
#[cfg(any(
    tc_piv_application,
    tc_piv_link,
    tc_capability = "apdu-command",
    tc_capability = "apdu-channel"
))]
mod card_transport;
#[cfg(any(tc_capability = "crc16", tc_capability = "crc32"))]
pub mod checksum;
#[cfg(any(tc_aamva, tc_fascn, tc_twic_uuid, tc_twic_tpk, tc_twic_crypto))]
pub mod credentials;
#[cfg(tc_der)]
pub mod der;
#[cfg(any(
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_crl_prepare,
    tc_x509_store_snapshot,
    tc_x509_ocsp_issuer,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-ocsp-read",
    tc_x509_signature,
    tc_x509_anchor,
    tc_capability = "der-algorithm-identifier",
    tc_capability = "der-subject-public-key",
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-key-read",
    tc_cms_signers,
    tc_cms_verify
))]
mod der_algorithm;
#[cfg(any(
    tc_cms_attributes,
    all(tc_cms_signed_data, tc_cms_signers),
    tc_lds,
    tc_x509_crl_prepare,
    tc_capability = "der-rsa-key-signature-check",
    all(
        tc_capability = "scp11-gp-certificates-core",
        any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core")
    ),
    tc_x509_digest_input
))]
mod digest_algorithm;
#[cfg(tc_capability = "osdp-sc")]
pub mod osdp_sc;
#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
mod scp;
#[cfg(any(tc_capability = "chacha20", tc_capability = "salsa20"))]
pub mod stream;
#[cfg(any(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-card-core",
    tc_capability = "scp11-host-core",
    tc_capability = "scp11-card-core"
))]
pub use scp::TransitionError;
#[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp03-card-core"))]
pub mod scp03;
#[cfg(any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core"))]
pub mod scp11;
#[cfg(any(tc_scp01, tc_scp02))]
pub mod scp_tdea;
#[cfg(any(
    tc_cms_attributes,
    all(tc_cms_signed_data, tc_cms_signers),
    tc_lds,
    tc_x509_crl_prepare,
    tc_capability = "der-rsa-key-signature-check",
    tc_x509_digest_input
))]
pub use digest_algorithm::DigestAlgorithm;
#[cfg(any(
    tc_cms_signed_data,
    tc_cms_signers,
    tc_cms_attributes,
    tc_cms_verify,
    tc_cms_signer_path,
    tc_piv_cms
))]
pub mod cms;
#[cfg(tc_des_cipher)]
pub mod des;
#[cfg(tc_drbg)]
pub mod drbg;
#[cfg(any(tc_eac_cvc_parser, tc_capability = "eac-cvc-check-encoding"))]
pub mod eac_cvc;
#[cfg(any(tc_ec_enabled, tc_piv_cvc_verify))]
pub mod ec;
#[cfg(any(tc_has_execution, tc_has_entropy))]
mod execution;
#[cfg(any(tc_capability = "gzip-decode", tc_piv_certificate_decode))]
pub mod gzip;
#[cfg(tc_lds)]
pub mod lds;
#[cfg(any(
    tc_piv,
    tc_capability = "piv-cvc-read",
    tc_piv_cvc_verify,
    tc_piv_certificate_identity
))]
pub mod piv;
#[cfg(any(
    tc_piv_certificate_identity,
    tc_tlv,
    tc_eac_cvc_parser,
    tc_lds,
    tc_x509_certificate,
    tc_x509_crl_target,
    tc_capability = "x509-crl-index",
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-extensions",
    tc_capability = "x509-ocsp-read",
    tc_x509_ocsp_issuer,
    tc_x509_extension,
    tc_x509_name,
    tc_x509_anchor,
    tc_cms_signed_data,
    tc_piv_cms,
    tc_cms_signers,
    tc_cms_attributes,
    tc_cms_verify
))]
pub mod tlv;
#[cfg(tc_twic_ccl)]
pub mod twic_ccl;
#[cfg(tc_capability = "validation-workspace")]
pub mod validation;
#[cfg(any(
    tc_piv_certificate_identity,
    tc_cms_verify,
    tc_x509_time,
    tc_cms_attributes,
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_crl_target,
    tc_capability = "x509-crl-index",
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-extensions",
    tc_capability = "x509-ocsp-read",
    tc_capability = "x509-ocsp-request",
    tc_x509_ocsp_issuer,
    tc_x509_signature,
    tc_x509_extension,
    tc_x509_name,
    tc_x509_anchor,
    tc_x509_store_snapshot
))]
pub mod x509;
#[cfg(tc_has_entropy)]
pub use execution::{Entropy, EntropyError};
#[cfg(tc_hash)]
pub mod hash;
#[cfg(any(tc_pbkdf2, tc_hkdf, tc_sskdf, tc_an10922, tc_kbkdf))]
pub mod kdf;
#[cfg(tc_aes_kw)]
pub mod keywrap;
#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_aes_cmac_verify,
    tc_des_cmac_verify,
    tc_iso9797_generate_oneshot,
    tc_iso9797_generate_stream,
    tc_iso9797_verify,
    tc_hmac,
    tc_capability = "kmac256-generate-oneshot",
    tc_capability = "kmac256-generate-stream",
    tc_capability = "kmac256-verify"
))]
pub mod mac;
#[cfg(tc_aes_iv_modes)]
pub mod modes;
#[cfg(any(
    tc_rsa_keygen,
    tc_rsa_raw_public,
    tc_rsa_raw_private,
    tc_rsa_key_components,
    tc_rsa_encode_v15,
    tc_rsa_encode_pss,
    tc_rsa_verify_pss,
    tc_rsa_prepare_pss,
    tc_rsa_encrypt_oaep,
    tc_rsa_decrypt_oaep,
    tc_rsa_verify_v15
))]
pub mod rsa;
