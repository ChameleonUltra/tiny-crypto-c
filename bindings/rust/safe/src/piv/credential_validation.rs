// SPDX-License-Identifier: GPL-2.0-or-later
//! Native credential validation with a shared trust context and workspace.
//!
//! Validate the card authentication certificate first. Use its [CardCertificate]
//! to validate the signed CHUID, then check individual container values or a
//! complete inventory under the same signer policy and evaluation time.
//! Card possession and access decisions remain separate.

use super::{
    certificate_profile::Profile,
    chuid_authentication::{CardCertificate, Request as ChuidRequest},
    objects::{security::SecurityObject, span_descriptor, Chuid},
    security_authentication::Request as SecurityRequest,
};
use crate::{
    borrowed_span, span, status,
    validation::{CertificateReport, Context, Workspace},
    x509::{PublicKey, SignatureBudget, SignatureInput, UtcTime},
    Error,
};
use core::{marker::PhantomData, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

pub use super::security_authentication::DigestCheck;
pub use crate::byte_part::BytePart as DataPart;

#[cfg(all(
    tc_capability = "piv-cms-biometric",
    tc_capability = "piv-object-cbeff-metadata",
    tc_capability = "piv-object-cbeff-format"
))]
mod biometric;
#[cfg(all(
    tc_capability = "piv-cms-biometric",
    tc_capability = "piv-object-cbeff-metadata",
    tc_capability = "piv-object-cbeff-format"
))]
pub use biometric::{BiometricReport, BiometricRequest};

/// Validate an X.509 content signer under the selected card profile, path and
/// revocation policy. The returned certificate borrows the original DER.
pub fn validate_content_signer<'der>(
    encoded: &'der [u8],
    profile: Profile,
    context: &Context<'_>,
    workspace: &mut Workspace<'_>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<CertificateReport<'der>, Error> {
    context.with_native(workspace, budget, verify, |ctx, work| {
        let mut report = MaybeUninit::uninit();
        // SAFETY: Only VALID initializes the report. Its fields borrow the supplied DER.
        unsafe {
            status(sys::TC_PIV_content_signer_validate(
                span(encoded),
                profile.native(),
                ctx,
                work,
                report.as_mut_ptr(),
            ))?;
            CertificateReport::from_native(encoded, report.assume_init())
        }
    })
}

/// Reader policy for a PIV card. TWIC profiles already select their own rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderPolicy {
    /// Apply the reader rules for the selected card profile.
    CardProfile,
    /// Accept registered PIV/TWIC OID pairs and TWIC reader identifier rules
    /// under the PIV profile (TWIC Part 2 v5 section 6).
    #[cfg(tc_capability = "twic-certificate-profile")]
    TwicReader,
}

/// Accepted signed CHUID with its original signer, policy and evaluation time.
pub struct ValidatedChuid<'input, 'trust> {
    encoded: &'input [u8],
    report: sys::TC_PIV_CHUID_report,
    signer: &'input [u8],
    context: &'input Context<'trust>,
    card_expiration: UtcTime,
    profile: Profile,
}

/// Validate and bind a signed CHUID to the accepted card certificate. The card
/// and signer contexts must have the same evaluation time. The workspace can
/// be reused immediately after validation.
pub fn validate_chuid<'input, 'trust>(
    request: ChuidRequest<'input>,
    card: &CardCertificate<'_>,
    policy: ReaderPolicy,
    context: &'input Context<'trust>,
    workspace: &mut Workspace<'_>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<ValidatedChuid<'input, 'trust>, Error> {
    if card.certificate().evaluation_time() != context.evaluation_time() {
        return Err(Error::Argument);
    }
    let identity = card.identity();
    let identifiers = identity.identifiers().native();
    let expiration = identity.not_after().native();
    let input = sys::TC_PIV_CHUID_validation_request {
        encoded: span(request.encoded),
        encoding: request.encoding.chuid_encoding(),
        profile: identity.profile().native(),
        chuid_profile: request.profile.native(),
        twic_reader_policy: match policy {
            ReaderPolicy::CardProfile => 0,
            #[cfg(tc_capability = "twic-certificate-profile")]
            ReaderPolicy::TwicReader => 1,
        },
        card: &identifiers,
        card_expiration: &expiration,
    };
    let report = context.with_native(workspace, budget, verify, |ctx, work| {
        let mut report = MaybeUninit::uninit();
        // SAFETY: The typed certificate and request keep all input spans stable. Success
        // initializes the report, whose views borrow only the encoded CHUID.
        unsafe {
            status(sys::TC_PIV_CHUID_validate(
                &input,
                ctx,
                work,
                report.as_mut_ptr(),
            ))?;
            Ok(report.assume_init())
        }
    })?;
    Ok(ValidatedChuid {
        encoded: request.encoded,
        signer: borrowed_span(request.encoded, span_descriptor(&report.signer))?,
        report,
        context,
        card_expiration: identity.not_after(),
        profile: identity.profile(),
    })
}

/// A complete container value split into its exact digest input parts.
/// The transparent descriptor lets C borrow a whole inventory without copying.
#[repr(transparent)]
pub struct Data<'a>(sys::TC_PIV_security_data, PhantomData<&'a [DataPart<'a>]>);

impl<'a> Data<'a> {
    /// Pass at least one part. For an outer 53 or 7E template, use its value.
    /// TWIC printed information requires the decrypted value.
    pub fn new(container: u16, parts: &'a [DataPart<'a>]) -> Self {
        Self(
            sys::TC_PIV_security_data {
                container,
                parts: DataPart::native_parts(parts),
                count: parts.len(),
            },
            PhantomData,
        )
    }

    /// Segments in the order passed to the digest operation.
    pub fn parts(&self) -> &'a [DataPart<'a>] {
        // SAFETY: new() preserved the original slice pointer and count, including
        // empty slices. DataPart is transparent over the native descriptor.
        unsafe { core::slice::from_raw_parts(self.0.parts.cast(), self.0.count) }
    }

    /// Return the data object's container identifier.
    pub const fn container(&self) -> u16 {
        self.0.container
    }
}

/// Authenticated map. The LDS digests can borrow the content buffer.
pub struct AuthenticatedMap<'a> {
    raw: sys::TC_PIV_security_map,
    object: SecurityObject<'a>,
    signer: &'a [u8],
    lds_der: &'a [u8],
}

impl<'a> AuthenticatedMap<'a> {
    /// The outer map names the signed LDS groups. The container identifiers
    /// themselves are outside the signature.
    pub const fn object(&self) -> &SecurityObject<'a> {
        &self.object
    }

    /// Return the authenticated signer and trust evidence.
    pub const fn signer(&self) -> &'a [u8] {
        self.signer
    }

    /// Contiguous signed LDS bytes borrowed from the input or join buffer.
    pub const fn lds_der(&self) -> &'a [u8] {
        self.lds_der
    }

    /// Return whether the verification included revocation evidence.
    pub const fn revocation_checked(&self) -> bool {
        self.raw.revocation_checked != 0
    }

    /// Compare one container with its authenticated digest, without requiring
    /// access to other containers. Only [DigestCheck::Match] confirms a match.
    pub fn check_digest(
        &self,
        value: &Data<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<DigestCheck, Error> {
        // SAFETY: All native spans borrow immutable bytes, disjoint from the counter.
        let result = unsafe {
            sys::TC_PIV_security_digest_check(&self.raw, &value.0, &mut budget.remaining)
        };
        match status(result) {
            Ok(()) => Ok(DigestCheck::Match),
            Err(Error::Invalid) => Ok(DigestCheck::Mismatch),
            Err(Error::Unavailable) => Ok(DigestCheck::Unmapped),
            Err(error) => Err(error),
        }
    }
}

/// Complete, digest-checked inventory and the signer that authenticated it.
pub struct ValidatedInventory<'input, 'objects> {
    objects: &'objects [Data<'objects>],
    signer: &'input [u8],
    raw: sys::TC_PIV_security_report,
}

impl<'input, 'objects> ValidatedInventory<'input, 'objects> {
    /// Object identifiers and their encoded contents to check against the signed inventory.
    pub const fn objects(&self) -> &'objects [Data<'objects>] {
        self.objects
    }

    /// Return the authenticated signer and trust evidence.
    pub const fn signer(&self) -> &'input [u8] {
        self.signer
    }

    /// Return whether the verification included revocation evidence.
    pub const fn revocation_checked(&self) -> bool {
        self.raw.revocation_checked != 0
    }

    /// Compare the exact bytes of inventory container 3002 and check the
    /// unsigned CHUID against the card certificate at the inventory time.
    /// Use the same encoding as the value passed to inventory validation.
    #[cfg(all(
        tc_capability = "twic-certificate-profile",
        tc_capability = "twic-object-chuid-unsigned"
    ))]
    pub fn validate_unsigned_chuid(
        &self,
        encoded: &[u8],
        encoding: super::objects::ContainerEncoding,
        card: &CardCertificate<'_>,
        context: &Context<'_>,
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<(), Error> {
        if card.certificate().evaluation_time() != context.evaluation_time() {
            return Err(Error::Argument);
        }
        let identifiers = card.identity().identifiers().native();
        let request = sys::TC_TWIC_unsigned_CHUID_validation_request {
            encoded: span(encoded),
            encoding: encoding.chuid_encoding(),
            profile: card.identity().profile().native(),
            card: &identifiers,
            security: &self.raw,
        };
        // The unsigned check requires only the original inventory and policy.
        // Reject any unexpected signature request.
        context.with_native(
            workspace,
            budget,
            |_, _, _| Err(Error::Unsupported),
            |ctx, work| {
                // SAFETY: The report borrows this immutable inventory and signer.
                status(unsafe { sys::TC_TWIC_unsigned_CHUID_validate(&request, ctx, work) })
            },
        )
    }
}

fn content_workspace(content: &mut [u8]) -> sys::TC_PIV_security_validation_workspace {
    sys::TC_PIV_security_validation_workspace {
        content: content.as_mut_ptr(),
        content_capacity: content.len(),
    }
}

impl<'input> ValidatedChuid<'input, '_> {
    /// The complete original encoding supplied for validation.
    pub const fn encoded(&self) -> &'input [u8] {
        self.encoded
    }

    /// Borrow the validated fields and signed octets without reparsing.
    pub fn chuid(&self) -> Result<Chuid<'input>, Error> {
        Chuid::from_native(self.encoded, &self.report.object)
    }

    /// Return the authenticated signer and trust evidence.
    pub const fn signer(&self) -> &'input [u8] {
        self.signer
    }

    /// Return the profile used for this credential.
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Time at which to evaluate the supplied evidence.
    pub fn evaluation_time(&self) -> UtcTime {
        self.context.evaluation_time()
    }

    /// Return whether the verification included revocation evidence.
    pub const fn revocation_checked(&self) -> bool {
        self.report.revocation_checked != 0
    }

    /// Authenticate the Security Object and reconcile its map with the signed
    /// groups. Supply a nonempty buffer for the largest accepted LDS encoding.
    /// The returned map can outlive the validation workspace.
    pub fn authenticate_security<'a>(
        &'a self,
        request: SecurityRequest<'a>,
        content: &'a mut [u8],
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<AuthenticatedMap<'a>, Error> {
        let expiration = self.card_expiration.native();
        let input = sys::TC_PIV_security_signature_request {
            encoded: span(request.encoded),
            encoding: request.encoding.security_encoding(),
            profile: self.report.profile,
            chuid: &self.report,
            card_expiration: &expiration,
        };
        let raw = self
            .context
            .with_native(workspace, budget, verify, |ctx, work| {
                let mut map = MaybeUninit::uninit();
                // SAFETY: The report, encoded input and content buffer remain live for 'a.
                unsafe {
                    status(sys::TC_PIV_security_authenticate(
                        &input,
                        ctx,
                        &content_workspace(content),
                        work,
                        map.as_mut_ptr(),
                    ))?;
                    Ok(map.assume_init())
                }
            })?;
        let object = SecurityObject::from_native(request.encoded, &raw.object)?;
        let lds_der = borrowed_span(request.encoded, span_descriptor(&raw.lds.encoded))
            .or_else(|_| borrowed_span(content, span_descriptor(&raw.lds.encoded)))?;
        Ok(AuthenticatedMap {
            raw,
            object,
            signer: self.signer,
            lds_der,
        })
    }

    /// Validate every mapped container exactly once. Supply a nonempty LDS
    /// buffer. Both scratch buffers can be reused as soon as the call returns.
    pub fn validate_security<'objects>(
        &self,
        request: SecurityRequest<'_>,
        objects: &'objects [Data<'objects>],
        content: &mut [u8],
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<ValidatedInventory<'input, 'objects>, Error> {
        let expiration = self.card_expiration.native();
        let input = sys::TC_PIV_security_validation_request {
            encoded: span(request.encoded),
            encoding: request.encoding.security_encoding(),
            profile: self.report.profile,
            chuid: &self.report,
            card_expiration: &expiration,
            objects: objects.as_ptr().cast(),
            count: objects.len(),
        };
        self.context
            .with_native(workspace, budget, verify, |ctx, work| {
                let mut report = MaybeUninit::uninit();
                // SAFETY: Data is transparent over the C descriptor. Success authenticates
                // exactly this inventory with the accepted CHUID signer.
                let raw = unsafe {
                    status(sys::TC_PIV_security_validate(
                        &input,
                        ctx,
                        &content_workspace(content),
                        work,
                        report.as_mut_ptr(),
                    ))?;
                    report.assume_init()
                };
                Ok(ValidatedInventory {
                    objects,
                    signer: self.signer,
                    raw,
                })
            })
    }
}
