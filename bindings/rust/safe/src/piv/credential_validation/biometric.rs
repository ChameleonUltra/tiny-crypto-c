// SPDX-License-Identifier: GPL-2.0-or-later
use super::{span_descriptor, Profile, ValidatedChuid};
use crate::{
    borrowed_span,
    piv::{
        objects::cbeff::{Format, Metadata},
        signed_objects::BiometricSignature,
    },
    span, status,
    validation::Workspace,
    x509::{PublicKey, SignatureBudget, SignatureInput, UtcTime},
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// The BC field value after any outer TWIC privacy-key decryption.
pub struct BiometricRequest<'input> {
    /// Signed biometric information in CBEFF format.
    pub cbeff: &'input [u8],
    /// Select fingerprint template or face image. Iris is unsupported.
    pub format: Format,
    /// Choose the standard profile or explicit FIPS 201-1 compatibility.
    pub signature: BiometricSignature,
    /// Require the CBEFF validity interval to include the CHUID evaluation time.
    pub require_current: bool,
}

/// Authenticated CBEFF views and signer evidence. A successful signature
/// check is separate from matching a biometric to a person.
pub struct BiometricReport<'input> {
    /// Length encoding for command APDUs.
    pub format: Format,
    /// Metadata authenticated with the biometric record.
    pub metadata: Metadata<'input>,
    /// Verified biometric record bytes.
    pub record: &'input [u8],
    /// The accepted CHUID signer or a distinct embedded signer.
    pub signer: &'input [u8],
    /// Credential profile used to interpret this record.
    pub profile: Profile,
    /// Time at which to evaluate the supplied evidence.
    pub at: UtcTime,
    /// Whether revocation evidence was checked during validation.
    pub revocation_checked: bool,
}

impl ValidatedChuid<'_, '_> {
    /// Check the CBEFF record, CMS signature and card identifiers. An embedded
    /// signer must have a different key and pass the same content trust policy.
    pub fn validate_biometric<'a>(
        &'a self,
        request: BiometricRequest<'a>,
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<BiometricReport<'a>, Error> {
        let expiration = self.card_expiration.native();
        let input = sys::TC_PIV_biometric_validation_request {
            encoded: span(request.cbeff),
            profile: self.report.profile,
            chuid: &self.report,
            card_expiration: &expiration,
            signature_profile: request.signature.native(),
            format: match request.format {
                Format::Unknown => sys::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FORMAT_UNKNOWN,
                Format::FingerprintImage => sys::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FINGERPRINT_IMAGE,
                Format::FingerprintTemplate => {
                    sys::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FINGERPRINT_TEMPLATE
                }
                Format::IrisImage => sys::TC_PIV_CBEFF_format_TC_PIV_CBEFF_IRIS_IMAGE,
                Format::FaceImage => sys::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FACE_IMAGE,
            },
            require_current: i32::from(request.require_current),
        };
        self.context
            .with_native(workspace, budget, verify, |ctx, work| {
                let mut report = MaybeUninit::uninit();
                // SAFETY: The report borrows only the immutable CBEFF and CHUID encodings.
                let raw = unsafe {
                    status(sys::TC_PIV_biometric_validate(
                        &input,
                        ctx,
                        work,
                        report.as_mut_ptr(),
                    ))?;
                    report.assume_init()
                };
                let signer = borrowed_span(self.signer, span_descriptor(&raw.signer))
                    .or_else(|_| borrowed_span(request.cbeff, raw.signer))?;
                Ok(BiometricReport {
                    format: request.format,
                    metadata: Metadata::from_native(request.cbeff, raw.metadata)?,
                    record: borrowed_span(request.cbeff, raw.record)?,
                    signer,
                    profile: self.profile(),
                    at: UtcTime::from_native(raw.at)?,
                    revocation_checked: raw.revocation_checked != 0,
                })
            })
    }
}
