// SPDX-License-Identifier: GPL-2.0-or-later
//! Trust and identifier checks for a retained DER card certificate.

use super::certificate_profile::{Identifiers, Profile, Usage};
use crate::{
    span, status,
    validation::{CertificateReport, Context, Workspace},
    x509::{PublicKey, SignatureBudget, SignatureInput},
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// The card profile and role select the required key usage and identifier rules.
/// For slot 9A, leave the trust policy's certificate `required_eku` unset.
/// An explicit EKU returns `Error::Argument` before validation starts.
#[derive(Clone, Copy)]
pub struct Request<'der, 'guid> {
    encoded: &'der [u8],
    profile: Profile,
    usage: Usage<'guid>,
    twic_reader: bool,
}

impl<'der, 'guid> Request<'der, 'guid> {
    /// Select slot 9E for a TWIC profile. Slot 9A belongs to the PIV application.
    pub const fn new(encoded: &'der [u8], profile: Profile, usage: Usage<'guid>) -> Self {
        Self {
            encoded,
            profile,
            usage,
            twic_reader: false,
        }
    }

    /// Apply TWIC Part 3 §4.4.4 to slot 9A in the card's PIV application.
    #[cfg(tc_capability = "twic-certificate-profile")]
    pub const fn twic_piv_authentication(encoded: &'der [u8], card_guid: &'guid [u8; 16]) -> Self {
        Self {
            encoded,
            profile: Profile::Piv,
            usage: Usage::PivAuthentication { card_guid },
            twic_reader: true,
        }
    }
}

/// The accepted path and identifiers borrow the original certificate.
#[derive(Debug)]
pub struct Report<'der> {
    /// Result of validating the certificate path.
    pub path: CertificateReport<'der>,
    /// Identity values extracted from the certificate.
    pub identifiers: Identifiers<'der>,
}

/// Bounded leaf evidence evaluated against the discovered issuer.
#[cfg(tc_capability = "x509-revocation-ocsp")]
#[derive(Clone, Copy)]
pub struct Ocsp<'a> {
    /// Complete nonce-free DER OCSPResponse. An empty slice selects CRLs alone.
    pub response: &'a [u8],
    /// Maximum SingleResponse count.
    pub max_responses: core::num::NonZeroUsize,
    /// Maximum delegate candidates examined across the response and trust store.
    /// Zero allows only an issuer-signed response.
    pub max_certificates: usize,
}

impl Context<'_> {
    /// Check the certificate's purpose, trust path, CRLs and subject identifiers.
    pub fn validate_card_certificate<'der>(
        &self,
        request: Request<'der, '_>,
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Report<'der>, Error> {
        self.check_card_certificate(
            request,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            None,
            workspace,
            budget,
            verify,
        )
    }

    /// Include leaf OCSP evidence for paths with up to eight non-anchor
    /// certificates. Unusable evidence falls back to CRLs. Exhausted limits
    /// return `Error::Limit` without fallback. Verified revocation takes
    /// precedence over a good status.
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    pub fn validate_card_certificate_with_ocsp<'der>(
        &self,
        request: Request<'der, '_>,
        evidence: Ocsp<'_>,
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Report<'der>, Error> {
        self.check_card_certificate(request, Some(evidence), workspace, budget, verify)
    }

    fn check_card_certificate<'der>(
        &self,
        request: Request<'der, '_>,
        #[cfg(tc_capability = "x509-revocation-ocsp")] evidence: Option<Ocsp<'_>>,
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Report<'der>, Error> {
        // Native 9A path selection clears the purpose. Reject a caller's
        // explicit EKU constraint before any validation work is charged.
        if request.encoded.is_empty()
            || (matches!(request.usage, Usage::PivAuthentication { .. })
                && (request.profile.is_twic() || self.requires_certificate_eku()))
        {
            return Err(Error::Argument);
        }
        let (key_reference, card_guid) = request.usage.native();
        let native = sys::TC_PIV_card_certificate_request {
            encoded: span(request.encoded),
            profile: request.profile.native(),
            key_reference,
            twic_reader_policy: u8::from(request.twic_reader),
            card_guid,
        };
        let raw = self.with_native(workspace, budget, verify, |context, work| {
            let mut report = MaybeUninit::uninit();
            // The inputs stay live across the synchronous callback. Only VALID writes the report.
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            if let Some(evidence) = evidence {
                let ocsp = sys::TC_PIV_card_certificate_ocsp {
                    response: span(evidence.response),
                    max_responses: evidence.max_responses.get(),
                    max_certificates: evidence.max_certificates,
                };
                // SAFETY: The evidence and request outlive OCSP validation and the context owns scratch.
                status(unsafe {
                    sys::TC_PIV_card_certificate_validate_with_ocsp(
                        &native,
                        context,
                        &ocsp,
                        work,
                        report.as_mut_ptr(),
                    )
                })?;
                // SAFETY: Successful OCSP validation fills the card certificate report.
                return Ok(unsafe { report.assume_init() });
            }
            // SAFETY: The request remains live and the context, work and report are disjoint.
            status(unsafe {
                sys::TC_PIV_card_certificate_validate(&native, context, work, report.as_mut_ptr())
            })?;
            // SAFETY: Only a successful validation supplies an initialized report.
            Ok(unsafe { report.assume_init() })
        })?;
        Ok(Report {
            path: CertificateReport::from_native(request.encoded, raw.certificate)?,
            identifiers: Identifiers::from_native(request.encoded, raw.identifiers)?,
        })
    }
}
