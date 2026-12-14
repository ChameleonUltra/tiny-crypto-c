// SPDX-License-Identifier: GPL-2.0-or-later
use super::Issuer;
use crate::{
    borrowed_span, span,
    tlv::Limits,
    x509::{
        cursor::read_native,
        path::{CertificateDer, PathWorkspace},
        signature::signed_der_provider,
        PublicKey, SignatureBudget, SignedMessage, UtcTime,
    },
    Error,
};
use core::ptr;
use tiny_crypto_c_sys as sys;

/// Time and resource limits for one OCSP response.
pub struct VerificationOptions {
    /// Time at which to evaluate the supplied evidence.
    pub at: UtcTime,
    /// Clock difference allowed by the time checks, in seconds.
    pub clock_skew_seconds: u32,
    /// Maximum age in seconds. Zero requires a response with nextUpdate.
    pub max_age_seconds: u32,
    /// Limits for processing encoded inputs.
    pub parsing: Limits,
    /// Maximum number of SingleResponses in the response.
    pub max_responses: usize,
    /// Combined limit for embedded certificates and supplied candidates.
    pub max_certificates: usize,
}

/// A responder whose certificate was authorized by the issuer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Delegate<'a> {
    /// Complete DER certificate borrowed from the response or a candidate.
    pub certificate: &'a [u8],
    /// Whether the responder certificate contains the OCSP no-check extension.
    pub nocheck: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Status asserted for the queried certificate by the verified responder.
pub enum CertificateStatus {
    /// The responder asserted good status for this identifier.
    Good,
    /// Establish the delegate certificate's revocation status before relying
    /// on this answer. The result supplies the certificate to check.
    GoodPendingResponderRevocation,
    /// Evidence records this certificate as revoked.
    Revoked {
        /// Revocation time reported by the responder.
        at: UtcTime,
        /// Revocation reason when the response supplies one.
        reason: Option<u32>,
    },
}

/// An authenticated and fresh OCSP answer for the requested certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedResponse<'a> {
    /// Certificate status asserted by the OCSP responder.
    pub status: CertificateStatus,
    /// Time the responder signed the OCSP response.
    pub produced_at: UtcTime,
    /// Time for which the issuer asserted this status.
    pub this_update: UtcTime,
    /// Time a newer status is expected, if supplied.
    pub next_update: Option<UtcTime>,
    /// Present for a delegated signer. The issuer signed directly otherwise.
    pub delegate: Option<Delegate<'a>>,
}

/// Inputs for verifying a complete OCSP response for one certificate.
pub struct ResponseToVerify<'a> {
    /// Encoded OCSP response to authenticate.
    pub response: &'a [u8],
    /// Certificate whose revocation status is being checked.
    pub certificate: &'a [u8],
    /// The issuer from an already validated path.
    pub issuer: Issuer<'a>,
    /// Empty, or the original 32 to 128 byte nonce sent in the request.
    pub expected_nonce: &'a [u8],
    /// Extra untrusted delegate certificates, tried after embedded certificates.
    pub candidates: &'a [CertificateDer<'a>],
}

impl<'a> ResponseToVerify<'a> {
    /// Authenticate the response, match its CertID, and check its freshness.
    ///
    /// The issuer acts as a bare trust anchor when verifying a delegate. The
    /// verifier checks each signature over its original bytes under the
    /// supplied key and algorithm. Return [Error::Invalid] for a signature
    /// mismatch. Callback inputs expire when the callback returns.
    ///
    /// Size the workspace for the response and target. When allowing
    /// delegates, reserve one path certificate and its policy scratch.
    /// For issuer-only verification, set both the certificate capacity
    /// and `max_certificates` to zero. Reuse scratch when the call returns.
    /// The budget covers parsing and signature checks.
    pub fn verify(
        &self,
        options: &VerificationOptions,
        workspace: &mut PathWorkspace<'_>,
        budget: &mut SignatureBudget,
        mut verify: impl FnMut(
            &SignedMessage<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<VerifiedResponse<'a>, Error> {
        let array = sys::TC_X509_store_array {
            candidates: CertificateDer::native_parts(self.candidates),
            candidate_count: self.candidates.len(),
            anchors: ptr::null(),
            anchor_count: 0,
        };
        let source = if self.candidates.is_empty() {
            None
        } else {
            // SAFETY: The array descriptor outlives use of the resulting source during verification.
            Some(read_native(|out| unsafe {
                sys::tc_x509_store_array_source(&array, out)
            })?)
        };
        let signatures = signed_der_provider(&mut verify);
        let issuer = self.issuer.native();
        let parsing = options.parsing.into();
        let request = sys::TC_X509_ocsp_verify_request {
            response: span(self.response),
            certificate: span(self.certificate),
            expected_nonce: span(self.expected_nonce),
            issuer: &issuer,
            certificates: source
                .as_ref()
                .map_or(ptr::null(), |source| source as *const _),
            time: sys::TC_X509_revocation_time {
                at: options.at.native(),
                clock_skew_seconds: options.clock_skew_seconds,
                max_age_seconds: options.max_age_seconds,
            },
            max_responses: options.max_responses,
            max_certificates: options.max_certificates,
            parsing: &parsing,
            signatures: &signatures,
        };
        // SAFETY: The native call lends its immutable inputs to the verifier and uses
        // the workspace synchronously. The report borrows only response bytes
        // or a source certificate.
        let raw: sys::TC_X509_ocsp_report = read_native(|out| unsafe {
            sys::TC_X509_ocsp_response_verify(
                &request,
                &workspace.native,
                &mut budget.remaining,
                out,
            )
        })?;
        let delegate = if raw.responder_certificate.length == 0 {
            None
        } else {
            let certificate = borrowed_span(self.response, clone_span(&raw.responder_certificate))
                .or_else(|_| {
                    self.candidates
                        .iter()
                        .take(options.max_certificates)
                        .find_map(|candidate| {
                            borrowed_span(
                                candidate.as_bytes(),
                                clone_span(&raw.responder_certificate),
                            )
                            .ok()
                        })
                        .ok_or(Error::NativeFailure)
                })?;
            Some(Delegate {
                certificate,
                nocheck: raw.responder_nocheck != 0,
            })
        };
        let status = match raw.status {
            sys::TC_X509_revocation_status_TC_X509_REVOCATION_GOOD => {
                if delegate.is_some_and(|delegate| !delegate.nocheck) {
                    CertificateStatus::GoodPendingResponderRevocation
                } else {
                    CertificateStatus::Good
                }
            }
            sys::TC_X509_revocation_status_TC_X509_REVOCATION_REVOKED => {
                CertificateStatus::Revoked {
                    at: UtcTime::from_native(raw.revocation_time)?,
                    reason: (raw.has_reason != 0).then_some(raw.reason),
                }
            }
            _ => return Err(Error::NativeFailure),
        };
        Ok(VerifiedResponse {
            status,
            produced_at: UtcTime::from_native(raw.produced_at)?,
            this_update: UtcTime::from_native(raw.this_update)?,
            next_update: (raw.has_next_update != 0)
                .then(|| UtcTime::from_native(raw.next_update))
                .transpose()?,
            delegate,
        })
    }
}

fn clone_span(bytes: &sys::TC_bytes) -> sys::TC_bytes {
    sys::TC_bytes {
        data: bytes.data,
        length: bytes.length,
    }
}
