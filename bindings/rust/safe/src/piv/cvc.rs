// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow fields from a PIV secure-messaging card verifiable certificate.
//!
//! Reading checks the encoding. Authenticate the chain and complete secure
//! messaging key confirmation before trusting the certificate.

use crate::{borrowed_span, span, status, Error};
#[cfg(tc_piv_cvc_verify)]
use crate::{
    ec::KeyWorkspace,
    tlv::Limits,
    x509::{
        parse_cvc_signer, signed_der_provider, CertificateWorkspace, PublicKey, SignatureBudget,
        SignedMessage,
    },
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(tc_capability = "piv-cvc-signer-authenticate")]
mod signer;

#[cfg(tc_capability = "piv-cvc-signer-authenticate")]
pub use signer::{authenticate_signer, AuthenticatedSigner, SignerProfile};

/// Curve of the certificate's encoded public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Curve {
    /// NIST P-256, with 32-byte coordinates.
    P256,
    /// NIST P-384, with 48-byte coordinates.
    P384,
}

/// Subject identifier and its role in the CVC chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Subject<'a> {
    /// UUID of the card application.
    Card(&'a [u8; 16]),
    /// Eight-byte identifier of an intermediate signing key.
    Intermediate(&'a [u8; 8]),
}

/// Signature bytes in the profile's wire encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signature<'a> {
    /// SHA-256 with P-256 or SHA-384 with P-384.
    Ecdsa {
        /// Original DER sequence of the two integers.
        der: &'a [u8],
        /// Unsigned DER integer magnitudes.
        r: &'a [u8],
        /// Second ECDSA signature integer.
        s: &'a [u8],
    },
    /// RSA PKCS #1 v1.5 with SHA-256, used by an intermediate CVC.
    RsaSha256(&'a [u8]),
}

/// Borrowed certificate fields from the original `7F21` container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Certificate<'a> {
    /// The encoded TLVs covered by the signature.
    pub signed_data: &'a [u8],
    /// Issuer reference in the encoded certificate.
    pub issuer: &'a [u8; 8],
    /// Card or intermediate subject identified by this certificate.
    pub subject: Subject<'a>,
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
    /// Uncompressed SEC 1 point, including its `04` prefix.
    pub public_key: &'a [u8],
    /// Issuer signature covering this certificate.
    pub signature: Signature<'a>,
}

impl<'a> Certificate<'a> {
    /// Read one complete PIV CVC. Fields borrow `encoded`.
    #[cfg(tc_capability = "piv-cvc-read")]
    pub fn read(encoded: &'a [u8]) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: The native reader initializes the result on success. Validate the
        // returned spans against the original input before exposing them.
        status(unsafe { sys::TC_PIV_CVC_read(span(encoded), output.as_mut_ptr()) })?;
        // SAFETY: The successful CVC reader initialized the descriptor for this encoding.
        Self::from_native(encoded, unsafe { output.assume_init() })
    }

    fn from_native(encoded: &'a [u8], output: sys::TC_PIV_CVC) -> Result<Self, Error> {
        let signature = borrowed_span(encoded, output.signature)?;
        let subject = borrowed_span(encoded, output.subject)?;
        let (subject, signature) = match sys::TC_PIV_CVC_role::from(output.role) {
            sys::TC_PIV_CVC_role_TC_PIV_CVC_CARD_APPLICATION => (
                Subject::Card(subject.try_into().map_err(|_| Error::NativeFailure)?),
                Signature::Ecdsa {
                    der: signature,
                    r: borrowed_span(encoded, output.ecdsa.r)?,
                    s: borrowed_span(encoded, output.ecdsa.s)?,
                },
            ),
            sys::TC_PIV_CVC_role_TC_PIV_CVC_INTERMEDIATE => (
                Subject::Intermediate(subject.try_into().map_err(|_| Error::NativeFailure)?),
                Signature::RsaSha256(signature),
            ),
            _ => return Err(Error::NativeFailure),
        };
        let curve = match output.key_bits {
            256 => Curve::P256,
            384 => Curve::P384,
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            signed_data: borrowed_span(encoded, output.signed_data)?,
            issuer: borrowed_span(encoded, output.issuer)?
                .try_into()
                .map_err(|_| Error::NativeFailure)?,
            subject,
            curve,
            public_key: borrowed_span(encoded, output.public_key)?,
            signature,
        })
    }
}

/// Curve selected by secure messaging for a verification attempt.
#[cfg(tc_piv_cvc_verify)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VerificationCurve {
    #[cfg(tc_capability = "piv-cvc-verify-p256")]
    /// NIST P-256, with 32-byte coordinates.
    P256,
    #[cfg(tc_capability = "piv-cvc-verify-p384")]
    /// NIST P-384, with 48-byte coordinates.
    P384,
}

#[cfg(tc_piv_cvc_verify)]
impl VerificationCurve {
    fn native(self) -> sys::TC_EC_curve {
        match self {
            #[cfg(tc_capability = "piv-cvc-verify-p256")]
            Self::P256 => sys::TC_EC_curve_TC_EC_P256,
            #[cfg(tc_capability = "piv-cvc-verify-p384")]
            Self::P384 => sys::TC_EC_curve_TC_EC_P384,
        }
    }
}

/// A parsed X.509 signer that the caller has approved for content signing.
#[cfg(tc_piv_cvc_verify)]
pub struct TrustedSigner<'a, 'der>(&'a crate::x509::Certificate<'der>);

#[cfg(tc_piv_cvc_verify)]
impl<'a, 'der> TrustedSigner<'a, 'der> {
    /// Use the certificate after checking trust path, content-signing usage,
    /// policy, validity and revocation for the application.
    pub fn for_validated_certificate(certificate: &'a crate::x509::Certificate<'der>) -> Self {
        Self(certificate)
    }

    pub(super) fn native(self) -> sys::TC_X509_certificate {
        self.0.native()
    }
}

/// Parse the signer certificate using caller-owned frames and OID scratch.
/// The application establishes signer trust before using it in a chain.
#[cfg(tc_piv_cvc_verify)]
pub fn read_signer<'a, const DEPTH: usize, const OIDS: usize>(
    encoded: &'a [u8],
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, OIDS>,
) -> Result<crate::x509::Certificate<'a>, Error> {
    parse_cvc_signer(encoded, limits, workspace)
}

/// Encoded card CVC and optional intermediate and card identifier.
#[cfg(tc_piv_cvc_verify)]
pub struct Chain<'a> {
    card: &'a [u8],
    intermediate: &'a [u8],
    expected_uuid: Option<&'a [u8; 16]>,
}

/// Borrowed card CVC verified under the caller's trusted content signer.
#[cfg(tc_piv_cvc_verify)]
pub struct VerifiedCard<'a>(Certificate<'a>);

#[cfg(tc_piv_cvc_verify)]
impl<'a> VerifiedCard<'a> {
    /// Return the certificate associated with this result.
    pub const fn certificate(&self) -> &Certificate<'a> {
        &self.0
    }
}

#[cfg(tc_piv_cvc_verify)]
impl<'a> Chain<'a> {
    /// Construct a chain with no intermediate certificate.
    pub const fn direct(card: &'a [u8]) -> Self {
        Self {
            card,
            intermediate: &[],
            expected_uuid: None,
        }
    }

    /// Include one complete intermediate CVC as returned by the card.
    #[cfg(tc_capability = "piv-cvc-verify-intermediate")]
    pub const fn with_intermediate(mut self, intermediate: &'a [u8]) -> Self {
        self.intermediate = intermediate;
        self
    }

    /// Bind the verified card certificate to an independently obtained UUID.
    pub const fn with_expected_uuid(mut self, uuid: &'a [u8; 16]) -> Self {
        self.expected_uuid = Some(uuid);
        self
    }

    fn uuid_span(&self) -> sys::TC_bytes {
        span(self.expected_uuid.map_or(&[], |uuid| &uuid[..]))
    }

    /// Verify this chain using a signer accepted under 5FC122 policy.
    ///
    /// The returned public key borrows the exact card CVC. Use it for secure
    /// messaging key confirmation. Review the signer's revocation evidence
    /// before accepting a session under an optional-evidence policy.
    #[cfg(tc_capability = "piv-cvc-signer-authenticate")]
    pub fn verify_authenticated(
        &self,
        signer: &AuthenticatedSigner<'_>,
        curve: VerificationCurve,
        limits: Limits,
        points: &mut KeyWorkspace,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            &SignedMessage<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<VerifiedCard<'a>, Error> {
        self.verify(
            TrustedSigner::for_validated_certificate(signer.certificate()),
            curve,
            limits,
            points,
            &mut budget.remaining,
            verify,
        )
    }

    /// Check issuer links, curve membership and signatures under `signer`.
    /// The signature provider checks each signature under its supplied key.
    /// Its views last for one callback. Complete secure-messaging key
    /// confirmation before accepting the card session.
    pub fn verify(
        &self,
        signer: TrustedSigner<'_, '_>,
        curve: VerificationCurve,
        limits: Limits,
        points: &mut KeyWorkspace,
        work: &mut usize,
        mut verify: impl FnMut(
            &SignedMessage<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<VerifiedCard<'a>, Error> {
        let signer = signer.native();
        let request = sys::TC_PIV_CVC_chain_request {
            card: span(self.card),
            intermediate: span(self.intermediate),
            card_uuid: self.uuid_span(),
            curve: curve.native(),
            signer: &signer,
        };
        let mut output = MaybeUninit::uninit();
        let provider = signed_der_provider(&mut verify);
        // SAFETY: C retains neither the stack provider nor writable scratch.
        status(unsafe {
            sys::TC_PIV_CVC_chain_verify(
                &request,
                &limits.into(),
                &provider,
                points.native_ptr(),
                work,
                output.as_mut_ptr(),
            )
        })?;
        // SAFETY: Verification succeeded and returned a descriptor borrowing the card.
        let output = unsafe { output.assume_init() };
        Ok(VerifiedCard(Certificate::from_native(self.card, output)?))
    }
}

/// A secure-messaging CVC chain and its X.509 content signer.
#[cfg(all(
    tc_piv_cvc_verify,
    tc_capability = "piv-cvc-read",
    tc_capability = "piv-credential-validation"
))]
pub struct ValidationRequest<'card, 'signer> {
    /// Certificate chain presented for validation.
    pub chain: Chain<'card>,
    /// Complete DER signer certificate from the 5FC122 container.
    pub signer: &'signer [u8],
    /// Credential profile used to interpret this record.
    pub profile: super::certificate_profile::Profile,
    /// Curve that determines point format and scalar width.
    pub curve: VerificationCurve,
}

#[cfg(all(
    tc_piv_cvc_verify,
    tc_capability = "piv-cvc-read",
    tc_capability = "piv-credential-validation"
))]
impl<'card> ValidationRequest<'card, '_> {
    /// Validate signer trust and the CVC chain. The verified key borrows the
    /// card CVC. Under optional revocation, check signer evidence separately
    /// with [super::credential_validation::validate_content_signer]. Complete
    /// key confirmation before accepting a secure messaging session.
    pub fn validate(
        &self,
        context: &crate::validation::Context<'_>,
        workspace: &mut crate::validation::Workspace<'_>,
        points: &mut KeyWorkspace,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            crate::x509::SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<VerifiedCard<'card>, Error> {
        let request = sys::TC_PIV_CVC_validation_request {
            card: span(self.chain.card),
            intermediate: span(self.chain.intermediate),
            expected_uuid: self.chain.uuid_span(),
            signer_certificate: span(self.signer),
            curve: self.curve.native(),
            profile: self.profile.native(),
        };
        context.with_native(workspace, budget, verify, |ctx, work| {
            let mut output = MaybeUninit::uninit();
            // SAFETY: Both scratch areas are exclusive and disjoint. Only VALID
            // initializes the card fields, which borrow the original CVC.
            let raw = unsafe {
                status(sys::TC_PIV_CVC_validate(
                    &request,
                    ctx,
                    points.native_ptr(),
                    work,
                    output.as_mut_ptr(),
                ))?;
                output.assume_init()
            };
            Ok(VerifiedCard(Certificate::from_native(
                self.chain.card,
                raw,
            )?))
        })
    }
}
