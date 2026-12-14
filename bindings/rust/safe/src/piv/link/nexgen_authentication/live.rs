// SPDX-License-Identifier: GPL-2.0-or-later
use super::super::{
    credential_objects::{match_digest, DigestError, ReadError},
    TWIC_APPLICATION,
};
use super::{
    accepted, unix, validate_retained, AuthenticatedCredential, AuthenticationError, Cancellation,
    Check, Credential, Execution, Link, Policy, PublicKey, Scratch, SignatureBudget,
    SignatureInput, Transport, UtcTime,
};
use crate::{
    piv::{
        objects::{
            certificate::{read, EncodedCertificate, ReadProfile},
            ContainerEncoding,
        },
        security_authentication, ObjectForm,
    },
    Entropy, Error,
};
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

#[cfg(tc_nexgen_live_biometric)]
use super::super::twic_authentication::decrypt_biometric;
#[cfg(tc_nexgen_live_biometric)]
use crate::{
    credentials::twic::PrivacyKey,
    piv::biometric_authentication::{self, RecordFormat},
    piv::security_authentication::AuthenticatedSecurity,
    tlv::Limits,
};

#[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
use crate::{
    gzip,
    piv::objects::certificate::{decode, DecodeProfile, Der},
};

#[cfg(tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer")]
use crate::x509::trust::Context;

// TWIC Part 2 v5 §§4.6–4.7, on the TWIC application.
const CARD: [u8; 3] = [0x5f, 0xc1, 0x01];
const CHUID: [u8; 3] = [0x5f, 0xc1, 0x02];
const SECURITY: [u8; 3] = [0xdf, 0xc1, 0x0f];
const CHUID_ID: u16 = 0x3000;

/// Storage for the objects acquired by the on-link transaction. Keep buffers
/// separate so the original card bytes survive parsing and digest checks.
pub struct LiveReads<'input> {
    /// Storage for the authentication certificate read from the card.
    pub certificate: &'input mut [u8],
    /// Explicit compatibility for a TWIC-application certificate whose
    /// CertInfo marks it as GZIP.
    #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
    pub certificate_gzip: Option<CertificateGzip<'input>>,
    /// Storage for the signed CHUID read from the card.
    pub signed_chuid: &'input mut [u8],
    /// Storage for the Security Object read from the card.
    pub security: &'input mut [u8],
    /// Needed only when CMS encodes the LDS data in multiple BER chunks.
    pub joined_lds: &'input mut [u8],
    #[cfg(tc_nexgen_live_biometric)]
    /// Read options for the requested biometric objects.
    pub biometrics: Option<BiometricReads<'input>>,
}

/// Caller-owned GZIP storage for TWIC-application 9E compatibility.
#[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
pub struct CertificateGzip<'input> {
    /// Receives the exact DER retained by the credential receipt.
    pub der: &'input mut [u8],
    /// Caller-provided storage reused during processing.
    pub workspace: &'input mut gzip::Workspace,
    /// Work budget available to this operation.
    pub work: &'input mut gzip::WorkBudget,
}

#[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
impl<'input> CertificateGzip<'input> {
    fn decode(self, input: &'input [u8], limit: NonZeroUsize) -> Result<&'input [u8], Error> {
        let capacity = self.der.len().min(limit.get());
        let decoded = decode(
            input,
            DecodeProfile::Twic,
            limit,
            self.workspace,
            self.work,
            &mut self.der[..capacity],
        )?;
        Ok(match decoded.certificate {
            Der::Borrowed(der) | Der::Decompressed(der) => der,
        })
    }
}

/// Optional requirements for signed NEXGEN biometric objects. Each supplied
/// buffer makes that biometric mandatory for this transaction.
#[cfg(tc_nexgen_live_biometric)]
pub struct BiometricReads<'input> {
    /// The application obtains this key for the card, such as from its barcode.
    pub privacy_key: &'input PrivacyKey,
    #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
    /// Optional storage for fingerprint records.
    pub fingerprint: Option<BiometricBuffers<'input>>,
    #[cfg(tc_capability = "piv-biometric-authenticate-face-twic")]
    /// Optional storage for the facial image.
    pub face: Option<BiometricBuffers<'input>>,
}

#[cfg(tc_nexgen_live_biometric)]
/// Temporary response space for the requested biometric reads.
pub struct BiometricBuffers<'input> {
    /// Caller-owned space for the returned biometric data.
    pub response: &'input mut [u8],
    /// Buffer for the BC payload. Its capacity must cover the encrypted value,
    /// including padding. The signed digest is checked over the original
    /// stored value, including its framing. Clear this caller-owned buffer
    /// after use to remove the decrypted biometric record.
    pub plaintext: &'input mut [u8],
    /// Explicit trust for a certificate carried in this biometric CMS object.
    /// Its evaluation time must match the credential policy. The signer must
    /// use a key distinct from the CHUID key. An omitted certificate uses
    /// the CHUID signer and its trust context.
    #[cfg(tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer")]
    pub embedded_signer_trust: Option<&'input Context<'input>>,
}

/// Proof for a TWIC application transaction with on-link 9E, CHUID and
/// Security Object acquisition and all explicitly requested biometric checks.
pub struct LiveCredential<'input> {
    credential: AuthenticatedCredential<'input>,
    #[cfg(tc_nexgen_live_biometric)]
    checked_fingerprint: bool,
    #[cfg(tc_nexgen_live_biometric)]
    checked_face: bool,
}

impl<'input> LiveCredential<'input> {
    /// Return the authenticated credential for this card exchange.
    pub const fn credential(&self) -> &AuthenticatedCredential<'input> {
        &self.credential
    }

    #[cfg(tc_nexgen_live_biometric)]
    /// Return whether fingerprint evidence was checked during authentication.
    pub const fn checked_fingerprint(&self) -> bool {
        self.checked_fingerprint
    }

    #[cfg(tc_nexgen_live_biometric)]
    /// Return whether a facial record was checked during authentication.
    pub const fn checked_face(&self) -> bool {
        self.checked_face
    }
}

#[cfg(tc_nexgen_live_biometric)]
struct BiometricRoute {
    tag: [u8; 3],
    container: u16,
    format: RecordFormat,
}

impl<T: Transport> Link<'_, T> {
    /// Read and verify the NEXGEN credential from the selected TWIC application.
    ///
    /// The Security Object must authenticate under the exact CHUID signer and
    /// cover the original signed-CHUID container value. Requested biometric
    /// containers must match their LDS digests and contain valid signed CBEFF.
    /// These checks cover the required evidence subset. They do not compare a
    /// live sample to a stored biometric.
    pub fn authenticate_twic_nexgen<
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
        reads: LiveReads<'input>,
        policy: Policy<'input>,
        cancellation: Cancellation<'_, '_, '_, '_>,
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
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<LiveCredential<'input>, AuthenticationError> {
        let link = self.state();
        if link.application != TWIC_APPLICATION
            || link.profile != sys::TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD
        {
            return Err(AuthenticationError::Proof(super::CardError::Refused));
        }
        let at = (execution.now)().map_err(AuthenticationError::Time)?;
        let card = self.read_credential_object(
            TWIC_APPLICATION,
            &CARD,
            0x0500,
            ObjectForm::Container,
            reads.certificate,
        )?;
        let limits = policy.card.cms_path_inputs().1.parsing;
        let max_encoded = NonZeroUsize::new(limits.max_input)
            .ok_or(AuthenticationError::Certificate(Error::Argument))?;
        #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
        let der = match reads.certificate_gzip {
            Some(gzip) => gzip.decode(card.encoded, max_encoded),
            None => plain_certificate(card.encoded, max_encoded),
        };
        #[cfg(not(tc_capability = "twic-nexgen-authenticate-live-gzip"))]
        let der = plain_certificate(card.encoded, max_encoded);
        let der = der.map_err(AuthenticationError::Certificate)?;
        let chuid = self.read_credential_object(
            TWIC_APPLICATION,
            &CHUID,
            CHUID_ID,
            ObjectForm::Container,
            reads.signed_chuid,
        )?;
        let checked = validate_retained(
            Credential {
                certificate_der: der,
                signed_chuid: chuid.encoded,
                chuid_encoding: ContainerEncoding::Container,
            },
            &policy.trust(),
            &mut scratch,
            at,
            execution.signature_work,
            &mut verify,
        )?;
        cancellation.check(checked.chuid.chuid().fascn, unix(at)?)?;

        let security = self.read_credential_object(
            TWIC_APPLICATION,
            &SECURITY,
            0x9000,
            ObjectForm::Container,
            reads.security,
        )?;
        let security = accepted(
            security_authentication::authenticate(
                &checked.chuid,
                security_authentication::Request {
                    encoded: security.encoded,
                    encoding: ContainerEncoding::Container,
                },
                &policy.cms,
                reads.joined_lds,
                scratch.cms(),
                execution.signature_work,
                &mut verify,
            )
            .map_err(AuthenticationError::Security)?,
            Check::SecurityObject,
        )?;
        match_digest(&security, CHUID_ID, chuid.value, execution.signature_work)?;

        #[cfg(tc_nexgen_live_biometric)]
        let (checked_fingerprint, checked_face) = if let Some(biometrics) = reads.biometrics {
            #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
            let fingerprint = if let Some(storage) = biometrics.fingerprint {
                let request = self.biometric_request(
                    BiometricRoute {
                        tag: [0xdf, 0xc1, 0x03],
                        container: 0x2003,
                        format: RecordFormat::FingerprintTemplate,
                    },
                    biometrics.privacy_key,
                    storage,
                    limits,
                    &security,
                    execution.signature_work,
                )?;
                accepted(
                    biometric_authentication::authenticate(
                        &checked.chuid,
                        request,
                        &policy.cms,
                        scratch.cms(),
                        execution.signature_work,
                        &mut verify,
                    )
                    .map_err(|error| AuthenticationError::Biometric {
                        container: 0x2003,
                        error,
                    })?,
                    Check::Biometric(0x2003),
                )?;
                true
            } else {
                false
            };
            #[cfg(not(tc_capability = "piv-biometric-authenticate-fingerprint"))]
            let fingerprint = false;

            #[cfg(tc_capability = "piv-biometric-authenticate-face-twic")]
            let face = if let Some(storage) = biometrics.face {
                let request = self.biometric_request(
                    BiometricRoute {
                        tag: [0xdf, 0xc1, 0x08],
                        container: 0x6030,
                        format: RecordFormat::TwicFaceImage,
                    },
                    biometrics.privacy_key,
                    storage,
                    limits,
                    &security,
                    execution.signature_work,
                )?;
                accepted(
                    biometric_authentication::authenticate(
                        &checked.chuid,
                        request,
                        &policy.cms,
                        scratch.cms(),
                        execution.signature_work,
                        &mut verify,
                    )
                    .map_err(|error| AuthenticationError::Biometric {
                        container: 0x6030,
                        error,
                    })?,
                    Check::Biometric(0x6030),
                )?;
                true
            } else {
                false
            };
            #[cfg(not(tc_capability = "piv-biometric-authenticate-face-twic"))]
            let face = false;
            (fingerprint, face)
        } else {
            (false, false)
        };

        let credential = self.complete_proof(
            checked,
            cancellation,
            policy.algorithm,
            scratch.proof,
            execution,
            verify,
        )?;
        Ok(LiveCredential {
            credential,
            #[cfg(tc_nexgen_live_biometric)]
            checked_fingerprint,
            #[cfg(tc_nexgen_live_biometric)]
            checked_face,
        })
    }

    #[cfg(tc_nexgen_live_biometric)]
    fn biometric_request<'input>(
        &mut self,
        route: BiometricRoute,
        key: &PrivacyKey,
        storage: BiometricBuffers<'input>,
        limits: Limits,
        security: &AuthenticatedSecurity<'_, '_>,
        budget: &mut SignatureBudget,
    ) -> Result<biometric_authentication::Request<'input>, AuthenticationError> {
        let container = route.container;
        let object = self.read_credential_object(
            TWIC_APPLICATION,
            &route.tag,
            container,
            ObjectForm::Container,
            storage.response,
        )?;
        match_digest(security, container, object.value, budget)?;
        let error = |error| AuthenticationError::Biometric { container, error };
        let record = decrypt_biometric(object.value, key, storage.plaintext, limits, budget)
            .map_err(error)?;
        let request = biometric_authentication::Request::new(record, route.format);
        #[cfg(tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer")]
        if let Some(trust) = storage.embedded_signer_trust {
            return Ok(request.with_embedded_signer_trust(trust));
        }
        Ok(request)
    }
}

fn plain_certificate(input: &[u8], limit: NonZeroUsize) -> Result<&[u8], Error> {
    match read(input, ReadProfile::Twic, limit)?.certificate {
        EncodedCertificate::Plain(der) => Ok(der),
        EncodedCertificate::Gzip(_) => Err(Error::Unsupported),
    }
}

impl From<ReadError> for AuthenticationError {
    fn from(ReadError { container, error }: ReadError) -> Self {
        Self::Read { container, error }
    }
}

impl From<DigestError> for AuthenticationError {
    fn from(DigestError { container, error }: DigestError) -> Self {
        Self::Digest { container, error }
    }
}
