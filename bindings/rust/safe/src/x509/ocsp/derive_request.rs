// SPDX-License-Identifier: GPL-2.0-or-later
use super::Issuer;
use crate::{
    buffer, span, status,
    tlv::Limits,
    x509::{path::PathWorkspace, SignatureBudget},
    Error,
};
use tiny_crypto_c_sys as sys;

/// Issuer-name and issuer-key hash used in the request's CertID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertIdHash {
    #[cfg(tc_capability = "x509-ocsp-request-from-certificate-sha1")]
    /// Hash the issuer name and public key with SHA-1.
    Sha1,
    #[cfg(tc_capability = "x509-ocsp-request-from-certificate-sha256")]
    /// Hash the issuer name and public key with SHA-256.
    Sha256,
}

/// An unsigned request derived from a complete DER certificate.
pub struct CertificateRequest<'a> {
    /// Original certificate for which status is requested.
    pub certificate: &'a [u8],
    /// The certificate's issuer name and public key.
    pub issuer: Issuer<'a>,
    /// Algorithm used to construct the OCSP CertID.
    pub hash: CertIdHash,
    /// Empty, or 32 to 128 random bytes supplied by the caller.
    pub nonce: &'a [u8],
    /// Limits for processing encoded inputs.
    pub parsing: Limits,
}

impl CertificateRequest<'_> {
    /// Measure the DER output using the same parsing and work limits as encoding.
    pub fn encoded_size(
        &self,
        workspace: &mut PathWorkspace<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<usize, Error> {
        match self.write(&mut [], workspace, budget) {
            (Err(Error::Limit), size) if size != 0 => Ok(size),
            (Ok(()), _) => Err(Error::NativeFailure),
            (Err(error), _) => Err(error),
        }
    }

    /// Derive the CertID and write the request into the caller's output buffer.
    /// The output stays unchanged on failure.
    pub fn encode<'out>(
        &self,
        output: &'out mut [u8],
        workspace: &mut PathWorkspace<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<&'out [u8], Error> {
        let (result, size) = self.write(output, workspace, budget);
        result?;
        output.get(..size).ok_or(Error::NativeFailure)
    }

    fn write(
        &self,
        output: &mut [u8],
        workspace: &mut PathWorkspace<'_>,
        budget: &mut SignatureBudget,
    ) -> (Result<(), Error>, usize) {
        let hash = match self.hash {
            #[cfg(tc_capability = "x509-ocsp-request-from-certificate-sha1")]
            CertIdHash::Sha1 => sys::TC_hash_algorithm_TC_HASH_SHA1,
            #[cfg(tc_capability = "x509-ocsp-request-from-certificate-sha256")]
            CertIdHash::Sha256 => sys::TC_hash_algorithm_TC_HASH_SHA256,
        };
        let issuer = self.issuer.native();
        let parsing = self.parsing.into();
        let call = sys::TC_X509_ocsp_encode_request {
            certificate: span(self.certificate),
            issuer: &issuer,
            hash,
            nonce: span(self.nonce),
            parsing: &parsing,
        };
        let mut length = 0;
        // SAFETY: The output buffer and length are disjoint from the borrowed request fields.
        let result = status(unsafe {
            sys::TC_X509_ocsp_request_encode(
                &call,
                &workspace.native,
                &mut budget.remaining,
                buffer(output),
                &mut length,
            )
        });
        (result, length)
    }
}
