// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    accepted,
    key_proof::{WorkBudget, Workspace as ProofWorkspace},
    CardError,
};
use crate::{
    cms::path::trust::{Options as CmsOptions, Scratch as CmsScratch},
    piv::{
        certificate_profile::{read, Profile, Usage},
        chuid_authentication::{
            authenticate as authenticate_chuid, authenticate_card_certificate_with_evidence,
            check_binding, AuthenticatedChuid, CardCertificate, Request as ChuidRequest,
        },
        objects::{ChuidProfile, ContainerEncoding},
    },
    twic_ccl::{CclError, Fascn, Freshness, Publication, Snapshot},
    x509::{
        read_certificate,
        trust::{Context, Rejection},
        Certificate, CertificateWorkspace, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};
/// Original 9E certificate and signed CHUID from the TWIC application.
pub struct Credential<'input> {
    /// Original DER certificate bytes.
    pub certificate_der: &'input [u8],
    /// CHUID bytes to check against the signing certificate.
    pub signed_chuid: &'input [u8],
    /// Framing used by the supplied CHUID bytes.
    pub chuid_encoding: ContainerEncoding,
}

/// Held CCL publication and the caller's time and read limits.
///
/// Authenticate the list's source and bind its publication metadata to the
/// packed bytes before publishing the snapshot.
pub struct Cancellation<'held, 'store, 'slots, 'image> {
    /// Retained cancellation list used for this check.
    pub snapshot: &'held Snapshot<'store, 'slots, 'image>,
    /// Maximum permitted age of the cancellation list.
    pub max_age: u64,
    /// Earliest acceptable publication, to prevent rollback.
    pub minimum_publication: u64,
    /// Maximum index reads for each membership check.
    pub max_reads: usize,
}

impl Cancellation<'_, '_, '_, '_> {
    pub(super) fn check(&self, fascn: &Fascn, now: u64) -> Result<(), AuthenticationError> {
        let policy = Freshness {
            now,
            max_age: self.max_age,
            minimum_publication: self.minimum_publication,
        };
        policy
            .check(self.snapshot.publication())
            .map_err(AuthenticationError::Cancellation)?;
        match self.snapshot.contains(fascn, self.max_reads) {
            Ok(false) => Ok(()),
            Ok(true) => Err(AuthenticationError::Cancelled),
            Err(error) => Err(AuthenticationError::Cancellation(error)),
        }
    }
}

/// Caller-owned scratch reused by the evidence checks. The proof clears its
/// own scratch on return.
pub struct Scratch<
    'work,
    'arena,
    'input,
    const FRAMES: usize,
    const OIDS: usize,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
> {
    /// Temporary storage for decoding and checking the certificate.
    pub certificate: &'work mut CertificateWorkspace<FRAMES, OIDS>,
    /// Scratch space for CMS verification.
    pub cms: CmsScratch<'work, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    /// Temporary storage for the key challenge.
    pub proof: &'work mut ProofWorkspace,
    /// Optional OCSP response and descriptor scratch for 9E. The CCL check
    /// still runs independently for the credential's FASC-N.
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    pub card_ocsp: Option<crate::x509::revocation::LeafOcspEvidence<'work, 'work>>,
}

/// Caller-supplied entropy and work budgets for a credential authentication.
pub struct Execution<'a, Random, Clock> {
    /// Work reserved for checking signatures.
    pub signature_work: &'a mut SignatureBudget,
    /// Work reserved for verifying possession of the card key.
    pub proof_work: &'a mut WorkBudget,
    /// Source of fresh random bytes for the operation.
    pub entropy: &'a mut Random,
    /// Supply trusted UTC at the beginning and end of the exchange.
    pub now: Clock,
}

/// Step associated with a certificate trust or evidence failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Check {
    /// Authentication certificate and trust path check.
    CardCertificate,
    /// Verify the signed CHUID.
    SignedChuid,
    #[cfg(tc_capability = "twic-legacy-authenticate-live")]
    /// Verify the CHUID read from the PIV application.
    PivChuid,
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    /// Check the signature and data group evidence.
    SecurityObject,
    #[cfg(tc_twic_live_biometric)]
    /// Biometric data and its accompanying signature.
    Biometric(u16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Stage and underlying reason for a failed credential authentication.
pub enum AuthenticationError {
    /// Invalid or unavailable evaluation time.
    Time(Error),
    #[cfg(tc_capability = "twic-legacy-authenticate-live")]
    /// Selecting the PIV application failed.
    SelectPiv(CardError),
    /// The credential certificate could not be processed.
    Certificate(Error),
    /// CHUID authentication failed.
    Chuid(Error),
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    /// Reading a required object failed.
    Read {
        /// Identifier of the object being processed when the operation failed.
        container: u16,
        /// Underlying failure from this processing step.
        error: CardError,
    },
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    /// Security Object processing failed.
    Security(Error),
    #[cfg(any(
        tc_capability = "twic-nexgen-authenticate-live",
        tc_capability = "twic-legacy-authenticate-live"
    ))]
    /// The object did not satisfy the authenticated digest check.
    Digest {
        /// Identifier of the object being processed when the operation failed.
        container: u16,
        /// Underlying failure from this processing step.
        error: Error,
    },
    #[cfg(tc_twic_live_biometric)]
    /// Biometric evidence could not be verified.
    Biometric {
        /// Identifier of the object being processed when the operation failed.
        container: u16,
        /// Underlying failure from this processing step.
        error: Error,
    },
    /// The cancellation check could not complete.
    Cancellation(CclError),
    /// The credential appears on the cancellation list.
    Cancelled,
    /// Verification of private key possession failed.
    Proof(CardError),
    /// The named check rejected the certificate path under its evidence policy.
    Trust {
        /// Stage that produced this result.
        check: Check,
        /// Policy reason for rejecting the evidence.
        rejection: Rejection,
    },
}

impl core::fmt::Display for AuthenticationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(tc_capability = "twic-legacy-authenticate-live")]
            Self::SelectPiv(error) => write!(f, "PIV application selection: {error}"),
            Self::Time(error) => write!(f, "credential time: {error}"),
            Self::Certificate(error) => write!(f, "card certificate: {error}"),
            Self::Chuid(error) => write!(f, "signed CHUID: {error}"),
            #[cfg(any(
                tc_capability = "twic-nexgen-authenticate-live",
                tc_capability = "twic-legacy-authenticate-live"
            ))]
            Self::Read { container, error } => write!(f, "read {container:04x}: {error}"),
            #[cfg(any(
                tc_capability = "twic-nexgen-authenticate-live",
                tc_capability = "twic-legacy-authenticate-live"
            ))]
            Self::Security(error) => write!(f, "Security Object: {error}"),
            #[cfg(any(
                tc_capability = "twic-nexgen-authenticate-live",
                tc_capability = "twic-legacy-authenticate-live"
            ))]
            Self::Digest { container, error } => {
                write!(f, "signed digest for {container:04x}: {error}")
            }
            #[cfg(tc_twic_live_biometric)]
            Self::Biometric { container, error } => write!(f, "biometric {container:04x}: {error}"),
            Self::Cancellation(error) => write!(f, "{error}"),
            Self::Cancelled => f.write_str("credential is on the canceled card list"),
            Self::Proof(error) => write!(f, "card authentication proof: {error}"),
            Self::Trust { check, rejection } => write!(f, "{check:?}: {rejection}"),
        }
    }
}

impl core::error::Error for AuthenticationError {}

/// A completed TWIC proof with a trusted 9E certificate and signed CHUID,
/// checked against one current CCL publication before and after the proof.
pub struct AuthenticatedCredential<'input> {
    card: CardCertificate<'input>,
    chuid: AuthenticatedChuid<'input>,
    publication: Publication,
}

impl<'input> AuthenticatedCredential<'input> {
    /// Return the verified card certificate and identity.
    pub const fn card(&self) -> &CardCertificate<'input> {
        &self.card
    }

    /// Return the authenticated CHUID bound to this credential.
    pub const fn chuid(&self) -> &AuthenticatedChuid<'input> {
        &self.chuid
    }

    /// Publication time attributed to the cancellation list.
    pub const fn publication(&self) -> Publication {
        self.publication
    }
}

pub(super) fn finish<'input>(
    checked: CheckedCredential<'input>,
    cancellation: Cancellation<'_, '_, '_, '_>,
    ended_at: UtcTime,
    budget: &mut SignatureBudget,
) -> Result<AuthenticatedCredential<'input>, AuthenticationError> {
    let CheckedCredential { card, chuid, .. } = checked;
    let ended = unix(ended_at)?;
    if ended < unix(chuid.evaluation_time())? || ended > unix(card.identity().not_after())? {
        return Err(AuthenticationError::Time(Error::Invalid));
    }
    check_binding(card.identity(), chuid.chuid(), ended_at, budget)
        .map_err(AuthenticationError::Chuid)?;
    cancellation.check(chuid.chuid().fascn, ended)?;
    Ok(AuthenticatedCredential {
        card,
        chuid,
        publication: cancellation.snapshot.publication(),
    })
}

pub(super) struct Trust<'input, 'policy> {
    pub card: &'input Context<'input>,
    pub content: &'input Context<'input>,
    pub cms: &'policy CmsOptions,
    pub profile: Profile,
}

/// Decrypt the exact BC child of an already authenticated stored container value.
#[cfg(tc_twic_live_biometric)]
pub(super) fn decrypt_biometric<'output>(
    stored: &[u8],
    key: &crate::credentials::twic::PrivacyKey,
    plaintext: &'output mut [u8],
    limits: crate::tlv::Limits,
    budget: &mut SignatureBudget,
) -> Result<&'output [u8], Error> {
    let payload = super::credential_objects::biometric_value(stored, limits, &[])?;
    budget.charge(payload.len())?;
    let plaintext = plaintext.get_mut(..payload.len()).ok_or(Error::Limit)?;
    plaintext.copy_from_slice(payload);
    key.decrypt_in_place(plaintext)
}

pub(super) struct CheckedCredential<'input> {
    pub(super) card: CardCertificate<'input>,
    pub(super) chuid: AuthenticatedChuid<'input>,
    pub(super) certificate: Certificate<'input>,
}

pub(super) fn validate_retained<
    'input,
    const FRAMES: usize,
    const OIDS: usize,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    credential: Credential<'input>,
    policy: &Trust<'input, '_>,
    scratch: &mut Scratch<'_, '_, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    at: UtcTime,
    budget: &mut SignatureBudget,
    mut verify: impl FnMut(
        SignatureInput<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<CheckedCredential<'input>, AuthenticationError> {
    let card_options = policy.card.cms_path_inputs().1;
    if card_options.at != at || policy.content.cms_path_inputs().1.at != at {
        return Err(AuthenticationError::Time(Error::Argument));
    }
    let identity = read(
        credential.certificate_der,
        policy.profile,
        Usage::CardAuthentication,
        card_options.parsing,
        scratch.certificate,
        &mut budget.remaining,
    )
    .map_err(AuthenticationError::Certificate)?;
    let card = accepted(
        authenticate_card_certificate_with_evidence(
            identity,
            policy.card,
            crate::x509::trust::Scratch {
                validation: &mut *scratch.cms.trust.validation,
                search: &mut *scratch.cms.trust.search,
                held_path: &mut *scratch.cms.trust.held_path,
                revocation: &mut *scratch.cms.trust.revocation,
            },
            budget,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            scratch.card_ocsp.take(),
            &mut verify,
        )
        .map_err(AuthenticationError::Certificate)?,
        Check::CardCertificate,
    )?;
    let chuid = accepted(
        authenticate_chuid(
            ChuidRequest {
                encoded: credential.signed_chuid,
                encoding: credential.chuid_encoding,
                profile: ChuidProfile::TwicSigned,
            },
            &card,
            policy.content,
            policy.cms,
            scratch.cms(),
            budget,
            &mut verify,
        )
        .map_err(AuthenticationError::Chuid)?,
        Check::SignedChuid,
    )?;
    budget
        .charge(credential.certificate_der.len())
        .map_err(AuthenticationError::Certificate)?;
    let certificate = read_certificate(
        card.certificate().der(),
        card_options.parsing,
        scratch.certificate,
    )
    .map_err(AuthenticationError::Certificate)?;
    Ok(CheckedCredential {
        card,
        chuid,
        certificate,
    })
}

impl<
        'arena,
        'input,
        const FRAMES: usize,
        const OIDS: usize,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
        const CANDIDATES: usize,
    > Scratch<'_, 'arena, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>
{
    pub(super) fn cms(
        &mut self,
    ) -> CmsScratch<'_, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES> {
        CmsScratch {
            trust: crate::x509::trust::Scratch {
                validation: &mut *self.cms.trust.validation,
                search: &mut *self.cms.trust.search,
                held_path: &mut *self.cms.trust.held_path,
                revocation: &mut *self.cms.trust.revocation,
            },
            signer: &mut *self.cms.signer,
            signature: &mut *self.cms.signature,
        }
    }
}

pub(super) fn unix(at: UtcTime) -> Result<u64, AuthenticationError> {
    u64::try_from(at.to_unix_seconds()).map_err(|_| AuthenticationError::Time(Error::Invalid))
}

impl super::TrustCheck for Check {
    type Error = AuthenticationError;

    fn rejected(self, rejection: Rejection) -> Self::Error {
        AuthenticationError::Trust {
            check: self,
            rejection,
        }
    }
}
