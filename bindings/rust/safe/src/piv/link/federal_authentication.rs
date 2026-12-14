// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate Federal PIV signed evidence and Card Authentication on one link.

#[cfg(tc_federal_biometric)]
use super::credential_objects::biometric_value;
#[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
use super::key_proof::RsaPadding;
use super::{
    accepted,
    credential_objects::{match_digest, match_mapped_digest, DigestError, ReadError},
    key_proof::{
        Policy as ProofPolicy, Request as ProofRequest, Slot, WorkBudget,
        Workspace as ProofWorkspace,
    },
    CardError, DataObject, Link, ObjectForm, Transport, PIV_APPLICATION,
};
#[cfg(tc_federal_biometric)]
use crate::piv::biometric_authentication::{self, AuthenticatedBiometric, RecordFormat};
use crate::{
    cms::path::trust::{Options as CmsOptions, Scratch as CmsScratch},
    gzip,
    piv::{
        catalog::{Catalog, ObjectKind},
        certificate_profile::{read, Profile, Usage},
        chuid_authentication::{
            authenticate as authenticate_chuid, authenticate_card_certificate_with_evidence,
            check_binding, AuthenticatedChuid, CardCertificate, Request as ChuidRequest,
        },
        objects::{
            certificate::{decode, DecodeProfile, Der},
            ChuidProfile, ContainerEncoding,
        },
        security_authentication::{self as security, AuthenticatedSecurity},
        CardProfile,
    },
    tlv::Limits,
    x509::{
        read_certificate,
        trust::{Context, Rejection, Scratch as TrustScratch},
        CertificateWorkspace, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Entropy, Error,
};
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

#[cfg(tc_capability = "x509-revocation-ocsp")]
use crate::x509::revocation::LeafOcspEvidence;

const CARD: u16 = 0x0500;
#[cfg(tc_capability = "piv-federal-authenticate-pin")]
const PIV_AUTHENTICATION: u16 = 0x0101;
const CHUID: u16 = 0x3000;
const SECURITY: u16 = 0x9000;
#[cfg(all(
    tc_federal_biometric,
    tc_capability = "piv-biometric-authenticate-fingerprint"
))]
const FINGERPRINT: u16 = 0x6010;
#[cfg(all(
    tc_federal_biometric,
    tc_capability = "piv-biometric-authenticate-face-piv"
))]
const FACE: u16 = 0x6030;

/// Separate caller-owned buffers for card responses and larger decoded data.
pub struct Reads<'input, 'temporary> {
    /// Storage for the authentication certificate read from the card.
    pub certificate: &'input mut [u8],
    /// Space for the complete 9E certificate after GZIP decoding. The card
    /// certificate policy limits the writable prefix to its parsing limit.
    pub decoded_certificate: &'input mut [u8],
    /// Require 9A possession with a PIN already verified on this link.
    #[cfg(tc_capability = "piv-federal-authenticate-pin")]
    pub piv_authentication: Option<PivAuthentication<'input>>,
    /// Storage for the cardholder unique identifier read from the card.
    pub chuid: &'input mut [u8],
    /// Storage for the Security Object read from the card.
    pub security: &'input mut [u8],
    /// Space for a constructed BER payload, when the CMS policy permits one.
    pub joined_lds: &'input mut [u8],
    /// Reused for each additional mapped object. Size for the largest requested
    /// response, including framing.
    pub mapped: &'temporary mut [u8],
}

/// Read inputs for one Federal PIV transaction. Plain [Reads] select the
/// existing certificate, CHUID, and Security Object checks.
pub struct RequestedReads<'input, 'temporary> {
    reads: Reads<'input, 'temporary>,
    #[cfg(tc_federal_biometric)]
    biometrics: BiometricReads<'input>,
}

impl<'input, 'temporary> From<Reads<'input, 'temporary>> for RequestedReads<'input, 'temporary> {
    fn from(reads: Reads<'input, 'temporary>) -> Self {
        Self {
            reads,
            #[cfg(tc_federal_biometric)]
            biometrics: BiometricReads::default(),
        }
    }
}

#[cfg(tc_federal_biometric)]
impl<'input, 'temporary> Reads<'input, 'temporary> {
    /// Require the supplied stored biometric objects in this transaction.
    /// Verify the PIN on the selected link first. The receipt borrows the
    /// checked records from their response buffers.
    pub fn with_biometrics(
        self,
        biometrics: BiometricReads<'input>,
    ) -> RequestedReads<'input, 'temporary> {
        RequestedReads {
            reads: self,
            biometrics,
        }
    }
}

/// Each supplied buffer requires the corresponding signed CBEFF object.
#[cfg(tc_federal_biometric)]
#[derive(Default)]
pub struct BiometricReads<'input> {
    #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
    /// Optional storage for fingerprint records.
    pub fingerprint: Option<BiometricBuffer<'input>>,
    #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
    /// Optional storage for the facial image.
    pub face: Option<BiometricBuffer<'input>>,
}

#[cfg(tc_federal_biometric)]
impl BiometricReads<'_> {
    fn pending_container(&self) -> Option<u16> {
        #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
        if self.fingerprint.is_some() {
            return Some(FINGERPRINT);
        }
        #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
        if self.face.is_some() {
            return Some(FACE);
        }
        None
    }
}

/// Caller-owned storage for the complete GET DATA response, including framing.
#[cfg(tc_federal_biometric)]
pub struct BiometricBuffer<'input> {
    response: &'input mut [u8],
    #[cfg(tc_capability = "piv-biometric-embedded-signer")]
    embedded_signer_trust: Option<&'input Context<'input>>,
}

#[cfg(tc_federal_biometric)]
impl<'input> BiometricBuffer<'input> {
    /// Use the authenticated CHUID's signer for a record that omits its certificate.
    pub fn new(response: &'input mut [u8]) -> Self {
        Self {
            response,
            #[cfg(tc_capability = "piv-biometric-embedded-signer")]
            embedded_signer_trust: None,
        }
    }

    /// Allow a distinct embedded signer under this trust context at the
    /// transaction's evaluation time.
    #[cfg(tc_capability = "piv-biometric-embedded-signer")]
    pub fn with_embedded_signer_trust(mut self, trust: &'input Context<'input>) -> Self {
        self.embedded_signer_trust = Some(trust);
        self
    }
}

/// Request 9A trust and proof during the same transaction as 9E.
#[cfg(tc_capability = "piv-federal-authenticate-pin")]
pub struct PivAuthentication<'input> {
    /// Use the same evaluation time as the Federal transaction. Any required
    /// purpose and revocation policy apply to this certificate's own path.
    pub trust: &'input Context<'input>,
    /// RSA padding for the 9A challenge. This has no effect on ECDSA keys.
    #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
    pub rsa_padding: RsaPadding,
    /// Space for the complete 5FC105 response.
    pub response: &'input mut [u8],
    /// Space for the 9A DER when 5FC105 uses GZIP compression.
    pub decoded_certificate: &'input mut [u8],
}

/// Optional OCSP inputs for the separately validated key certificates.
#[cfg(tc_capability = "x509-revocation-ocsp")]
#[derive(Default)]
pub struct CertificateOcsp<'der, 'scratch> {
    /// Response and descriptor storage for the 9E path.
    pub card_authentication: Option<LeafOcspEvidence<'der, 'scratch>>,
    /// Response and descriptor storage for a requested 9A path.
    #[cfg(tc_capability = "piv-federal-authenticate-pin")]
    pub piv_authentication: Option<LeafOcspEvidence<'der, 'scratch>>,
}

/// Separate trust contexts for card certificates and content signers.
pub struct Policy<'input> {
    /// Trust context for the card's authentication certificates.
    pub card: &'input Context<'input>,
    /// Trust policy for signed card content.
    pub content: &'input Context<'input>,
    /// Verification policy for CMS signatures.
    pub cms: CmsOptions,
    #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
    /// Padding mode for the RSA signature.
    pub rsa_padding: RsaPadding,
}

/// Caller-owned workspaces shared by the checks.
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
    /// Storage for expanding compressed certificate data.
    pub gzip: &'work mut gzip::Workspace,
    /// Scratch space for CMS verification.
    pub cms: CmsScratch<'work, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    /// Temporary storage for the key challenge.
    pub proof: &'work mut ProofWorkspace,
}

/// Caller-supplied entropy and work budgets for a credential authentication.
pub struct Execution<'a, Random, Clock> {
    /// Work reserved for checking signatures.
    pub signature_work: &'a mut SignatureBudget,
    /// Work reserved for verifying possession of the card key.
    pub proof_work: &'a mut WorkBudget,
    /// Work reserved for certificate decompression.
    pub gzip_work: &'a mut gzip::WorkBudget,
    /// Source of fresh random bytes for the operation.
    pub entropy: &'a mut Random,
    /// Supply the contexts' evaluation time before the reads, then current
    /// trusted time after the proof.
    pub now: Clock,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Stage of the credential check that reported an error.
pub enum Check {
    /// Read the evaluation time from the caller's clock.
    Time,
    /// Authentication certificate and trust path check.
    CardCertificate,
    #[cfg(tc_capability = "piv-federal-authenticate-pin")]
    /// PIV authentication key in slot 9A.
    PivAuthentication,
    /// Cardholder Unique Identifier object.
    Chuid,
    /// Security Object carrying the signed data group hashes.
    Security,
    #[cfg(tc_federal_biometric)]
    /// Biometric data and its accompanying signature.
    Biometric(u16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Stage and underlying reason for a failed credential authentication.
pub enum AuthenticationError {
    /// Communication or application selection failed.
    Link(CardError),
    /// Reading a required object failed.
    Read {
        /// Identifier of the object being processed when the operation failed.
        container: u16,
        /// Underlying failure from this processing step.
        error: CardError,
    },
    /// The object did not satisfy the authenticated digest check.
    Digest {
        /// Identifier of the object being processed when the operation failed.
        container: u16,
        /// Underlying failure from this processing step.
        error: Error,
    },
    /// Validation could not complete.
    Validation {
        /// Stage that produced this result.
        check: Check,
        /// Underlying failure from this processing step.
        error: Error,
    },
    /// The named check rejected the certificate path under its evidence policy.
    Trust {
        /// Stage that produced this result.
        check: Check,
        /// Policy reason for rejecting the evidence.
        rejection: Rejection,
    },
    /// Verification of private key possession failed.
    Proof(CardError),
    #[cfg(tc_capability = "piv-federal-authenticate-pin")]
    /// PIN verification required for the proof failed.
    PinProof(CardError),
}

impl From<ReadError> for AuthenticationError {
    fn from(value: ReadError) -> Self {
        Self::Read {
            container: value.container,
            error: value.error,
        }
    }
}

impl From<DigestError> for AuthenticationError {
    fn from(value: DigestError) -> Self {
        Self::Digest {
            container: value.container,
            error: value.error,
        }
    }
}

impl core::fmt::Display for AuthenticationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Link(error) => write!(f, "card link: {error}"),
            Self::Read { container, error } => write!(f, "read {container:04x}: {error}"),
            Self::Digest { container, error } => {
                write!(f, "signed digest for {container:04x}: {error}")
            }
            Self::Validation { check, error } => write!(f, "{check:?}: {error}"),
            Self::Trust { check, rejection } => write!(f, "{check:?}: {rejection}"),
            Self::Proof(error) => write!(f, "card authentication proof: {error}"),
            #[cfg(tc_capability = "piv-federal-authenticate-pin")]
            Self::PinProof(error) => write!(f, "PIV authentication proof: {error}"),
        }
    }
}

impl core::error::Error for AuthenticationError {}

/// A completed 9E proof with signed CHUID and all mapped LDS values checked
/// on the same PIV link. Read the accepted certificates' evidence reports
/// when the trust policy permits missing revocation evidence.
pub struct AuthenticatedCredential<'input> {
    card: CardCertificate<'input>,
    #[cfg(tc_capability = "piv-federal-authenticate-pin")]
    piv_authentication: Option<crate::x509::trust::Authenticated<'input>>,
    chuid: AuthenticatedChuid<'input>,
    security: AuthenticatedSecurity<'input, 'input>,
    #[cfg(all(
        tc_federal_biometric,
        tc_capability = "piv-biometric-authenticate-fingerprint"
    ))]
    fingerprint: Option<AuthenticatedBiometric<'input>>,
    #[cfg(all(
        tc_federal_biometric,
        tc_capability = "piv-biometric-authenticate-face-piv"
    ))]
    face: Option<AuthenticatedBiometric<'input>>,
}

impl<'input> AuthenticatedCredential<'input> {
    /// Trust context for the card's authentication certificates.
    pub const fn card(&self) -> &CardCertificate<'input> {
        &self.card
    }
    /// Accepted 9A certificate and revocation evidence after the PIN-bound proof.
    #[cfg(tc_capability = "piv-federal-authenticate-pin")]
    pub const fn piv_authentication(&self) -> Option<&crate::x509::trust::Authenticated<'input>> {
        self.piv_authentication.as_ref()
    }

    /// Return the authenticated CHUID bound to this credential.
    pub const fn chuid(&self) -> &AuthenticatedChuid<'input> {
        &self.chuid
    }
    /// Return the Security Object authenticated during this exchange.
    pub const fn security(&self) -> &AuthenticatedSecurity<'input, 'input> {
        &self.security
    }

    /// Stored signed fingerprint data from this transaction. Match a live sample separately.
    #[cfg(all(
        tc_federal_biometric,
        tc_capability = "piv-biometric-authenticate-fingerprint"
    ))]
    pub const fn fingerprint(&self) -> Option<&AuthenticatedBiometric<'input>> {
        self.fingerprint.as_ref()
    }

    /// Stored signed facial image from this transaction. Match a live sample separately.
    #[cfg(all(
        tc_federal_biometric,
        tc_capability = "piv-biometric-authenticate-face-piv"
    ))]
    pub const fn face(&self) -> Option<&AuthenticatedBiometric<'input>> {
        self.face.as_ref()
    }
}

impl<T: Transport> Link<'_, T> {
    /// Acquire Federal PIV evidence on an already selected PIV application.
    ///
    /// Use the protected counterpart on contactless. Verify the PIN on this
    /// link before requesting PIN-gated containers. This transaction verifies
    /// 9E possession and the signed object values. Request 9A separately in
    /// the read buffers when the PIN-bound capability is selected. Use
    /// `Reads::with_biometrics` to require signed fingerprint or facial image data.
    pub fn authenticate_federal_piv<
        'input,
        'temporary,
        const FRAMES: usize,
        const OIDS: usize,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
        const CANDIDATES: usize,
    >(
        &mut self,
        reads: impl Into<RequestedReads<'input, 'temporary>>,
        policy: Policy<'input>,
        scratch: Scratch<'_, '_, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
        execution: Execution<'_, impl Entropy, impl FnMut() -> Result<UtcTime, Error>>,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<AuthenticatedCredential<'input>, AuthenticationError> {
        self.authenticate_federal(
            reads.into(),
            policy,
            scratch,
            execution,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            CertificateOcsp::default(),
            verify,
        )
    }

    /// Authenticate Federal PIV with optional OCSP evidence for each requested key.
    /// The key certificates use their own trust policies. Content signers still use CRLs.
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    pub fn authenticate_federal_piv_with_ocsp<
        'input,
        'temporary,
        const FRAMES: usize,
        const OIDS: usize,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
        const CANDIDATES: usize,
    >(
        &mut self,
        reads: impl Into<RequestedReads<'input, 'temporary>>,
        policy: Policy<'input>,
        scratch: Scratch<'_, '_, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
        execution: Execution<'_, impl Entropy, impl FnMut() -> Result<UtcTime, Error>>,
        ocsp: CertificateOcsp<'_, '_>,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<AuthenticatedCredential<'input>, AuthenticationError> {
        self.authenticate_federal(reads.into(), policy, scratch, execution, ocsp, verify)
    }

    fn authenticate_federal<
        'input,
        const FRAMES: usize,
        const OIDS: usize,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
        const CANDIDATES: usize,
    >(
        &mut self,
        reads: RequestedReads<'input, '_>,
        policy: Policy<'input>,
        mut scratch: Scratch<
            '_,
            '_,
            'input,
            FRAMES,
            OIDS,
            CRLS,
            NODES,
            DEPTH,
            POLICIES,
            CANDIDATES,
        >,
        mut execution: Execution<'_, impl Entropy, impl FnMut() -> Result<UtcTime, Error>>,
        #[cfg(tc_capability = "x509-revocation-ocsp")] ocsp: CertificateOcsp<'_, '_>,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<AuthenticatedCredential<'input>, AuthenticationError> {
        let state = self.state();
        if state.application != PIV_APPLICATION
            || state.profile != sys::TC_PIV_card_profile_TC_PIV_CARD
            || state.sm_lost != 0
            || (state.interface == sys::TC_PIV_interface_TC_PIV_CONTACTLESS
                && (state.secured == 0 || state.vci == 0))
        {
            return Err(AuthenticationError::Link(CardError::Refused));
        }
        let RequestedReads {
            reads,
            #[cfg(tc_federal_biometric)]
            mut biometrics,
        } = reads;
        #[cfg(all(
            tc_capability = "x509-revocation-ocsp",
            tc_capability = "piv-federal-authenticate-pin"
        ))]
        if ocsp.piv_authentication.is_some() && reads.piv_authentication.is_none() {
            return Err(AuthenticationError::Validation {
                check: Check::PivAuthentication,
                error: Error::Argument,
            });
        }
        #[cfg(tc_federal_biometric)]
        if let Some(container) = biometrics.pending_container() {
            if state.pin_verified == 0 {
                return Err(AuthenticationError::Read {
                    container,
                    error: CardError::Refused,
                });
            }
        }
        let time = |error| AuthenticationError::Validation {
            check: Check::Time,
            error,
        };
        let certificate_error = |error| AuthenticationError::Validation {
            check: Check::CardCertificate,
            error,
        };
        let chuid_error = |error| AuthenticationError::Validation {
            check: Check::Chuid,
            error,
        };
        let security_error = |error| AuthenticationError::Validation {
            check: Check::Security,
            error,
        };
        let at = (execution.now)().map_err(time)?;
        let options = policy.card.cms_path_inputs().1;
        if options.at != at || policy.content.cms_path_inputs().1.at != at {
            return Err(time(Error::Argument));
        }

        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        if let Some(request) = &reads.piv_authentication {
            if state.pin_verified == 0 {
                return Err(AuthenticationError::PinProof(CardError::Refused));
            }
            if request.trust.cms_path_inputs().1.at != at {
                return Err(time(Error::Argument));
            }
        }

        let original_card =
            self.federal_object(CARD, reads.certificate, execution.signature_work)?;
        let der = decode_slot(
            original_card.encoded,
            options.parsing,
            scratch.gzip,
            execution.gzip_work,
            reads.decoded_certificate,
        )
        .map_err(certificate_error)?;
        let identity = read(
            der,
            Profile::Piv,
            Usage::CardAuthentication,
            options.parsing,
            scratch.certificate,
            &mut execution.signature_work.remaining,
        )
        .map_err(certificate_error)?;
        let card = accepted(
            authenticate_card_certificate_with_evidence(
                identity,
                policy.card,
                scratch.cms().trust,
                execution.signature_work,
                #[cfg(tc_capability = "x509-revocation-ocsp")]
                ocsp.card_authentication,
                &mut verify,
            )
            .map_err(certificate_error)?,
            Check::CardCertificate,
        )?;

        let original_chuid = self.federal_object(CHUID, reads.chuid, execution.signature_work)?;
        let chuid = accepted(
            authenticate_chuid(
                ChuidRequest {
                    encoded: original_chuid.encoded,
                    encoding: ContainerEncoding::Container,
                    profile: ChuidProfile::Piv,
                },
                &card,
                policy.content,
                &policy.cms,
                scratch.cms(),
                execution.signature_work,
                &mut verify,
            )
            .map_err(chuid_error)?,
            Check::Chuid,
        )?;
        let original_security =
            self.federal_object(SECURITY, reads.security, execution.signature_work)?;
        let security = accepted(
            security::authenticate(
                &chuid,
                security::Request {
                    encoded: original_security.encoded,
                    encoding: ContainerEncoding::Container,
                },
                &policy.cms,
                reads.joined_lds,
                scratch.cms(),
                execution.signature_work,
                &mut verify,
            )
            .map_err(security_error)?,
            Check::Security,
        )?;
        // Bind the CHUID used above to the authenticated Security Object
        // before issuing additional reads for mapped objects.
        match_digest(
            &security,
            CHUID,
            original_chuid.value,
            execution.signature_work,
        )?;
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let piv_object = reads
            .piv_authentication
            .map(|request| {
                let object = self.federal_object(
                    PIV_AUTHENTICATION,
                    request.response,
                    execution.signature_work,
                )?;
                let proof = ProofPolicy::new(CardProfile::Piv, at);
                #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
                let proof = proof.with_rsa_padding(request.rsa_padding);
                Ok::<_, AuthenticationError>((
                    object,
                    request.trust,
                    request.decoded_certificate,
                    proof,
                ))
            })
            .transpose()?;
        #[cfg(all(
            tc_federal_biometric,
            tc_capability = "piv-biometric-authenticate-fingerprint"
        ))]
        let mut fingerprint = None;
        #[cfg(all(
            tc_federal_biometric,
            tc_capability = "piv-biometric-authenticate-face-piv"
        ))]
        let mut face = None;
        let mapping = security
            .metered_mapping(execution.signature_work)
            .map_err(security_error)?;
        // The native inventory report checks all records in card order.
        // This live workflow already checked CHUID before further card reads.
        for entry in mapping.entries() {
            let entry = entry.map_err(security_error)?;
            let container = entry.container_id;
            if container == CHUID {
                continue;
            }
            #[cfg(tc_capability = "piv-federal-authenticate-pin")]
            if let Some((object, _, _, _)) = &piv_object {
                if container == PIV_AUTHENTICATION {
                    match_mapped_digest(&security, entry, object.value, execution.signature_work)?;
                    continue;
                }
            }
            #[cfg(tc_federal_biometric)]
            {
                let request = match container {
                    #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
                    FINGERPRINT => biometrics.fingerprint.take().map(|storage| {
                        (storage, RecordFormat::FingerprintTemplate, &mut fingerprint)
                    }),
                    #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
                    FACE => biometrics
                        .face
                        .take()
                        .map(|storage| (storage, RecordFormat::PivFaceImage, &mut face)),
                    _ => None,
                };
                if let Some((storage, format, result)) = request {
                    let check = Check::Biometric(container);
                    let invalid = |error| AuthenticationError::Validation { check, error };
                    let object =
                        self.federal_object(container, storage.response, execution.signature_work)?;
                    match_mapped_digest(&security, entry, object.value, execution.signature_work)?;
                    // SP 800-73-5 Part 1 Tables 12 and 14 define an empty error detection code.
                    let value = biometric_value(
                        object.value,
                        policy.content.cms_path_inputs().1.parsing,
                        &[0xfe, 0],
                    )
                    .map_err(invalid)?;
                    let request = biometric_authentication::Request::new(value, format);
                    #[cfg(tc_capability = "piv-biometric-embedded-signer")]
                    let request = match storage.embedded_signer_trust {
                        Some(trust) => request.with_embedded_signer_trust(trust),
                        None => request,
                    };
                    let outcome = biometric_authentication::authenticate(
                        &chuid,
                        request,
                        &policy.cms,
                        scratch.cms(),
                        execution.signature_work,
                        &mut verify,
                    )
                    .map_err(invalid)?;
                    *result = Some(accepted(outcome, check)?);
                    continue;
                }
            }
            let value = if container == CARD {
                original_card.value
            } else {
                self.federal_object(container, reads.mapped, execution.signature_work)?
                    .value
            };
            match_mapped_digest(&security, entry, value, execution.signature_work)?;
        }

        #[cfg(tc_federal_biometric)]
        if let Some(container) = biometrics.pending_container() {
            return Err(AuthenticationError::Digest {
                container,
                error: Error::Invalid,
            });
        }
        execution
            .signature_work
            .charge(der.len())
            .map_err(certificate_error)?;
        let certificate = read_certificate(
            card.certificate().der(),
            options.parsing,
            scratch.certificate,
        )
        .map_err(certificate_error)?;
        let proof_policy = ProofPolicy::new(CardProfile::Piv, at);
        #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
        let proof_policy = proof_policy.with_rsa_padding(policy.rsa_padding);
        self.prove_key(
            ProofRequest {
                certificate: &certificate,
                slot: Slot::CardAuthentication,
                policy: proof_policy,
            },
            execution.entropy,
            scratch.proof,
            execution.proof_work,
            |signature, key, budget| verify(SignatureInput::Digest(signature), key, budget),
        )
        .map_err(AuthenticationError::Proof)?;
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let piv_authentication = if let Some((object, trust, output, pin_proof_policy)) = piv_object
        {
            let failed = |error| AuthenticationError::Validation {
                check: Check::PivAuthentication,
                error,
            };
            if self.state().pin_verified == 0 {
                return Err(AuthenticationError::PinProof(CardError::Refused));
            }
            let parsing = trust.cms_path_inputs().1.parsing;
            let der = decode_slot(
                object.encoded,
                parsing,
                scratch.gzip,
                execution.gzip_work,
                output,
            )
            .map_err(failed)?;
            let identity = read(
                der,
                Profile::Piv,
                Usage::PivAuthentication {
                    card_guid: chuid.chuid().card_uuid,
                },
                parsing,
                scratch.certificate,
                &mut execution.signature_work.remaining,
            )
            .map_err(failed)?;
            check_binding(&identity, chuid.chuid(), at, execution.signature_work)
                .map_err(failed)?;
            let path_scratch = scratch.cms().trust;
            let budget = &mut *execution.signature_work;
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            let outcome = match ocsp.piv_authentication {
                Some(evidence) => trust.authenticate_with_leaf_ocsp(
                    der,
                    path_scratch,
                    budget,
                    evidence,
                    &mut verify,
                ),
                None => trust.authenticate(der, path_scratch, budget, &mut verify),
            };
            #[cfg(not(tc_capability = "x509-revocation-ocsp"))]
            let outcome = trust.authenticate(der, path_scratch, budget, &mut verify);
            let validated = accepted(outcome.map_err(failed)?, Check::PivAuthentication)?;
            execution.signature_work.charge(der.len()).map_err(failed)?;
            let certificate =
                read_certificate(der, parsing, scratch.certificate).map_err(failed)?;
            self.prove_key(
                ProofRequest {
                    certificate: &certificate,
                    slot: Slot::PivAuthentication,
                    policy: pin_proof_policy,
                },
                execution.entropy,
                scratch.proof,
                execution.proof_work,
                |signature, key, budget| verify(SignatureInput::Digest(signature), key, budget),
            )
            .map_err(AuthenticationError::PinProof)?;
            Some((validated, identity.not_after()))
        } else {
            None
        };
        let end = (execution.now)().map_err(time)?;
        let ended = end.to_unix_seconds();
        if ended < at.to_unix_seconds() || ended > card.identity().not_after().to_unix_seconds() {
            return Err(time(Error::Invalid));
        }
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        if piv_authentication
            .as_ref()
            .is_some_and(|(_, expires)| ended > expires.to_unix_seconds())
        {
            return Err(time(Error::Invalid));
        }
        check_binding(
            card.identity(),
            chuid.chuid(),
            end,
            execution.signature_work,
        )
        .map_err(chuid_error)?;
        Ok(AuthenticatedCredential {
            card,
            #[cfg(tc_capability = "piv-federal-authenticate-pin")]
            piv_authentication: piv_authentication.map(|(certificate, _)| certificate),
            chuid,
            security,
            #[cfg(all(
                tc_federal_biometric,
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            fingerprint,
            #[cfg(all(
                tc_federal_biometric,
                tc_capability = "piv-biometric-authenticate-face-piv"
            ))]
            face,
        })
    }

    fn federal_object<'input>(
        &mut self,
        container: u16,
        buffer: &'input mut [u8],
        budget: &mut SignatureBudget,
    ) -> Result<DataObject<'input>, AuthenticationError> {
        let read_error = |error| AuthenticationError::Read { container, error };
        budget
            .charge(Catalog::Piv.len())
            .map_err(|error| read_error(error.into()))?;
        let (entry, allowed) = Catalog::Piv
            .digest_target_for_link(container, &self.state())
            .ok_or_else(|| read_error(Error::Unsupported.into()))?;
        if !allowed || entry.secret {
            return Err(read_error(CardError::Refused));
        }
        let expected = match entry.kind {
            ObjectKind::Discovery | ObjectKind::BitGroup => ObjectForm::Template,
            _ => ObjectForm::Container,
        };
        Ok(self.read_credential_object(PIV_APPLICATION, entry.tag, container, expected, buffer)?)
    }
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
    fn cms(&mut self) -> CmsScratch<'_, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES> {
        CmsScratch {
            trust: TrustScratch {
                validation: self.cms.trust.validation,
                search: self.cms.trust.search,
                held_path: self.cms.trust.held_path,
                revocation: self.cms.trust.revocation,
            },
            signer: self.cms.signer,
            signature: self.cms.signature,
        }
    }
}

fn decode_slot<'input>(
    encoded: &'input [u8],
    parsing: Limits,
    workspace: &mut gzip::Workspace,
    work: &mut gzip::WorkBudget,
    output: &'input mut [u8],
) -> Result<&'input [u8], Error> {
    let limit = NonZeroUsize::new(parsing.max_input).ok_or(Error::Argument)?;
    let capacity = output.len().min(limit.get());
    Ok(
        match decode(
            encoded,
            DecodeProfile::PivSlot,
            limit,
            workspace,
            work,
            &mut output[..capacity],
        )?
        .certificate
        {
            Der::Borrowed(der) | Der::Decompressed(der) => der,
        },
    )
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
