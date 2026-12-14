// SPDX-License-Identifier: GPL-2.0-or-later
//! X.509 certificates, certificate revocation lists, and OCSP.

#[cfg(any(
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_signature,
    tc_x509_anchor,
    tc_x509_store_snapshot,
    tc_x509_crl_prepare,
    tc_x509_ocsp_issuer,
    tc_cms_verify,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-ocsp-read"
))]
pub use crate::der_algorithm::AlgorithmIdentifier;
#[cfg(any(
    tc_capability = "x509-extension-authority-key-id",
    tc_capability = "x509-crl-extensions"
))]
mod authority;
#[cfg(any(
    tc_capability = "x509-extension-authority-key-id",
    tc_capability = "x509-crl-extensions"
))]
pub use authority::{AuthorityCertificate, AuthorityKeyIdentifier};
#[cfg(tc_x509_certificate)]
mod certificate;
#[cfg(tc_piv_cvc_verify)]
pub(crate) use certificate::parse as parse_cvc_signer;
#[cfg(tc_x509_certificate)]
pub use certificate::*;
#[cfg(tc_key_challenge)]
pub mod challenge;
#[cfg(tc_capability = "x509-crl-read")]
mod crl;
#[cfg(tc_capability = "x509-crl-read")]
pub use crl::{read_revocation_list, RevocationList};
#[cfg(tc_capability = "x509-crl-extensions")]
mod crl_extensions;
#[cfg(tc_capability = "x509-crl-index")]
#[path = "x509/crl/index.rs"]
pub mod crl_index;
#[cfg(tc_x509_crl_target)]
#[path = "x509/crl/target.rs"]
mod crl_target;
#[cfg(tc_x509_crl_target)]
pub use crl_target::CrlTarget;
#[cfg(tc_x509_crl_prepare)]
#[path = "x509/crl/prepare.rs"]
pub mod crl_preparation;
#[cfg(tc_capability = "x509-crl-resolve")]
#[path = "x509/crl/resolve.rs"]
pub mod revocation;
#[cfg(tc_capability = "x509-crl-extensions")]
pub use crl_extensions::*;
#[cfg(any(
    tc_x509_extension,
    tc_x509_name_reader,
    tc_x509_anchor_read,
    tc_x509_store_snapshot,
    tc_x509_path_workspace
))]
mod cursor;
#[cfg(tc_x509_extension)]
pub mod extension;
#[cfg(any(
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_signature,
    tc_x509_anchor,
    tc_x509_store_snapshot,
    tc_x509_ocsp_issuer,
    tc_capability = "x509-crl-verify-prepared",
    tc_cms_verify
))]
mod key;
#[cfg(any(
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_signature,
    tc_x509_anchor,
    tc_x509_store_snapshot,
    tc_x509_ocsp_issuer,
    tc_capability = "x509-crl-verify-prepared",
    tc_cms_verify
))]
pub use key::*;
#[cfg(tc_x509_native_provider)]
mod native;
#[cfg(tc_x509_native_provider)]
pub use native::NativeVerifier;
#[cfg(any(tc_x509_name, tc_x509_crl_prepare))]
pub mod name;
#[cfg(any(
    tc_capability = "x509-ocsp-read",
    tc_capability = "x509-ocsp-request",
    tc_x509_ocsp_issuer
))]
pub mod ocsp;
#[cfg(any(
    tc_capability = "x509-extension-policies",
    tc_capability = "x509-extension-extended-key-usage",
    tc_capability = "x509-crl-extensions"
))]
mod oid;
#[cfg(any(
    tc_capability = "x509-extension-policies",
    tc_capability = "x509-extension-extended-key-usage",
    tc_capability = "x509-crl-extensions"
))]
pub use oid::OidWorkspace;
#[cfg(any(
    tc_x509_signature,
    tc_x509_path,
    tc_x509_ocsp_issuer,
    tc_piv_cvc_verify,
    tc_piv_key_proof,
    tc_capability = "x509-crl-verify-prepared",
    tc_cms_verify
))]
mod signature;
#[cfg(tc_cms_signer_path)]
pub(crate) use signature::message_digest_provider;
#[cfg(all(tc_cms_signer_path, not(tc_capability = "x509-crl-resolve")))]
pub(crate) use signature::provider_input::SignatureInput;
#[cfg(tc_capability = "x509-crl-resolve")]
pub use signature::provider_input::SignatureInput;
#[cfg(any(
    tc_cms_verify,
    tc_capability = "x509-crl-verify-prepared",
    tc_piv_key_proof
))]
pub(crate) use signature::resolved_digest_provider;
#[cfg(tc_piv_cvc_verify)]
pub(crate) use signature::signed_der_provider;
#[cfg(any(
    tc_x509_signature,
    tc_x509_path,
    tc_x509_ocsp_issuer,
    tc_piv_cvc_verify,
    tc_piv_key_proof,
    tc_capability = "x509-crl-verify-prepared",
    tc_cms_verify
))]
pub use signature::*;
#[cfg(any(
    tc_x509_time,
    tc_cms_attributes,
    tc_x509_path,
    tc_x509_certificate,
    tc_piv_certificate_identity,
    tc_x509_crl_prepare,
    tc_capability = "x509-ocsp-verify",
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-index",
    tc_capability = "x509-ocsp-read"
))]
mod time;
#[cfg(any(
    tc_x509_time,
    tc_cms_attributes,
    tc_x509_path,
    tc_x509_certificate,
    tc_piv_certificate_identity,
    tc_x509_crl_prepare,
    tc_capability = "x509-ocsp-verify",
    tc_capability = "x509-crl-read",
    tc_capability = "x509-crl-index",
    tc_capability = "x509-ocsp-read"
))]
pub use time::UtcTime;
#[cfg(any(
    tc_capability = "x509-path-discover",
    all(
        tc_capability = "x509-path-discover-source",
        tc_capability = "x509-crl-resolve"
    ),
    tc_x509_store_snapshot,
    tc_cms_signer_path
))]
pub(crate) mod source;
#[cfg(tc_x509_store_snapshot)]
pub mod store;
#[cfg(tc_capability = "x509-trust-validate")]
pub mod trust;
#[cfg(any(tc_x509_anchor, tc_x509_store_snapshot))]
pub mod trust_anchor;
#[cfg(any(
    tc_piv_certificate_identity,
    tc_x509_certificate,
    tc_x509_anchor_read,
    tc_x509_crl_target,
    tc_capability = "x509-crl-index"
))]
mod workspace;
#[cfg(any(
    tc_piv_certificate_identity,
    tc_x509_certificate,
    tc_x509_anchor_read,
    tc_x509_crl_target,
    tc_capability = "x509-crl-index"
))]
pub use workspace::CertificateWorkspace;
#[cfg(tc_x509_path_workspace)]
pub mod path;
