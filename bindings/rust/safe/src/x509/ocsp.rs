// SPDX-License-Identifier: GPL-2.0-or-later
//! Encode requests, read responses, and verify certificate status with OCSP.

#[cfg(tc_capability = "x509-ocsp-request")]
mod request;
#[cfg(tc_capability = "x509-ocsp-request")]
pub use request::{CertId, IssuerHashes, Request};

#[cfg(tc_capability = "x509-ocsp-read")]
mod response;
#[cfg(tc_capability = "x509-ocsp-read")]
pub use response::{read_response, BasicResponse, ResponderId, Response, ResponseError};

#[cfg(tc_x509_ocsp_issuer)]
use super::PublicKey;

#[cfg(tc_x509_ocsp_derive)]
mod derive_request;
#[cfg(tc_x509_ocsp_derive)]
pub use derive_request::{CertIdHash, CertificateRequest};

#[cfg(tc_capability = "x509-ocsp-verify")]
mod verify;
#[cfg(tc_capability = "x509-ocsp-verify")]
pub use verify::{
    CertificateStatus, Delegate, ResponseToVerify, VerificationOptions, VerifiedResponse,
};

/// The name and public key of the certificate's issuer.
#[cfg(tc_x509_ocsp_issuer)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Issuer<'a> {
    /// Complete DER subject Name.
    pub name: &'a [u8],
    /// Public key associated with the certificate.
    pub public_key: PublicKey<'a>,
}

#[cfg(tc_x509_ocsp_issuer)]
impl Issuer<'_> {
    fn native(self) -> tiny_crypto_c_sys::TC_X509_trust_anchor {
        tiny_crypto_c_sys::TC_X509_trust_anchor {
            name: crate::span(self.name),
            public_key: self.public_key.native(),
        }
    }
}
