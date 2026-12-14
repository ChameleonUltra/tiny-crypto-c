// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(
    tc_der_borrowed,
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_anchor,
    tc_x509_crl_prepare,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-ocsp-read",
    tc_cms_signers,
))]
use crate::borrowed_span;
#[cfg(any(
    tc_der_borrowed,
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_anchor,
    tc_x509_crl_prepare,
    tc_capability = "x509-crl-read",
    tc_capability = "x509-ocsp-read",
    tc_cms_signers,
    tc_x509_signed_callback,
    tc_x509_resolved_digest_callback,
))]
use crate::Error;
use tiny_crypto_c_sys as ffi;

/// Borrowed fields of an encoded AlgorithmIdentifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlgorithmIdentifier<'input> {
    /// The OBJECT IDENTIFIER's encoded arcs.
    pub oid: &'input [u8],
    /// The complete parameter element, including its tag and length, if present.
    pub parameters: Option<&'input [u8]>,
}

impl<'input> AlgorithmIdentifier<'input> {
    #[cfg(any(
        all(tc_cms_signed_data, tc_cms_signers),
        tc_x509_certificate_native,
        tc_x509_signature,
        tc_x509_path,
        tc_x509_store_snapshot,
        tc_x509_ocsp_issuer,
        tc_x509_resolved_digest_callback
    ))]
    pub(crate) fn native(self) -> ffi::TC_DER_algorithm {
        ffi::TC_DER_algorithm {
            oid: crate::span(self.oid),
            parameters: self.parameters.map_or(
                ffi::TC_bytes {
                    data: core::ptr::null(),
                    length: 0,
                },
                crate::span,
            ),
        }
    }

    #[cfg(any(
        tc_der_borrowed,
        tc_x509_public_key,
        tc_x509_certificate,
        tc_x509_anchor,
        tc_x509_crl_prepare,
        tc_capability = "x509-crl-read",
        tc_capability = "x509-ocsp-read",
        tc_cms_signers,
    ))]
    pub(crate) fn from_native(
        input: &'input [u8],
        algorithm: ffi::TC_DER_algorithm,
    ) -> Result<Self, Error> {
        Ok(Self {
            oid: borrowed_span(input, algorithm.oid)?,
            parameters: crate::optional_borrowed_span(input, algorithm.parameters)?,
        })
    }

    #[cfg(any(tc_x509_signed_callback, tc_x509_resolved_digest_callback))]
    pub(crate) fn from_native_spans(
        algorithm: ffi::TC_DER_algorithm,
        lend: impl Fn(ffi::TC_bytes) -> Result<&'input [u8], Error>,
    ) -> Result<Self, Error> {
        Ok(Self {
            oid: lend(algorithm.oid)?,
            parameters: crate::map_optional_native_span(algorithm.parameters, lend)?,
        })
    }
}
