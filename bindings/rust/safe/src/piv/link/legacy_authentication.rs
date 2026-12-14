// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a Legacy TWIC through its TWIC and PIV applications.

use super::{
    accepted,
    credential_objects::match_digest,
    key_proof,
    twic_authentication::{finish, unix, validate_retained, Credential, Trust},
    CardError, Link, ObjectForm, Transport, PIV_APPLICATION, TWIC_APPLICATION,
};
use crate::{
    cms::path::trust::Options as CmsOptions,
    piv::{
        certificate_profile::Profile,
        chuid_authentication::{self, check_binding, AuthenticatedChuid, ChuidIdentity},
        objects::{
            certificate::{self, EncodedCertificate, ReadProfile},
            ChuidProfile, ContainerEncoding,
        },
        security_authentication::{self, UNSIGNED_CHUID_CONTAINER},
        CardProfile,
    },
    x509::{trust::Context, PublicKey, PublicKeyKind, SignatureBudget, SignatureInput, UtcTime},
    Entropy, Error,
};
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

#[cfg(tc_legacy_live_biometric)]
use super::twic_authentication::decrypt_biometric;
#[cfg(tc_legacy_live_biometric)]
use crate::{
    credentials::twic::PrivacyKey,
    piv::biometric_authentication::{self, AuthenticatedBiometric, RecordFormat},
};

pub use super::twic_authentication::{
    AuthenticatedCredential, AuthenticationError, Cancellation, Check, Execution, Scratch,
};

// TWIC Part 2 v5 §§4.2, 4.5, 4.6.5 and 7.5.
const CARD: &[u8] = &[0x5f, 0xc1, 0x01];
const CHUID: &[u8] = &[0x5f, 0xc1, 0x02];
const UNSIGNED_CHUID: &[u8] = &[0x5f, 0xc1, 0x04];
const FINGERPRINT: &[u8] = &[0xdf, 0xc1, 0x03];
const FINGERPRINT_ID: u16 = 0x2003;
const SECURITY: &[u8] = &[0xdf, 0xc1, 0x0f];

/// Caller-selected trust sources and CMS policy.
pub struct Policy<'input> {
    /// Trust context for the card authentication certificate.
    pub card: &'input Context<'input>,
    /// Trust policy for signed card content.
    pub content: &'input Context<'input>,
    /// Verification policy for CMS signatures.
    pub cms: CmsOptions,
}

/// Caller-owned responses for this transaction.
pub struct LiveReads<'input> {
    /// Storage for the signed TWIC CHUID read from the card.
    pub twic_signed_chuid: &'input mut [u8],
    /// Storage for the unsigned TWIC CHUID read from the card.
    pub twic_unsigned_chuid: &'input mut [u8],
    /// Storage for the TWIC fingerprint object read from the card.
    pub twic_fingerprint: &'input mut [u8],
    /// Storage for the TWIC Security Object read from the card.
    pub twic_security: &'input mut [u8],
    /// Reused for the PIV SELECT response before retaining the signed CHUID.
    pub piv_signed_chuid: &'input mut [u8],
    /// Storage for the PIV authentication certificate read from the card.
    pub piv_certificate: &'input mut [u8],
    /// Needed only when CMS encodes the LDS data in multiple BER chunks.
    pub joined_lds: &'input mut [u8],
}

/// Storage and policy for checking the signed fingerprint already read by the transaction.
#[cfg(tc_legacy_live_biometric)]
pub struct Fingerprint<'input, 'key> {
    /// Key used to process the protected TWIC biometric.
    pub privacy_key: &'key PrivacyKey,
    /// Space for the full encrypted BC value including padding. The receipt
    /// borrows the decoded record. Clear this buffer after use, including after errors.
    pub plaintext: &'input mut [u8],
    /// Trust an explicitly selected distinct biometric signer. An unset context
    /// requires an omitted certificate and the authenticated TWIC CHUID signer.
    #[cfg(tc_capability = "piv-biometric-embedded-signer")]
    pub embedded_signer_trust: Option<&'input Context<'input>>,
}

/// A Legacy TWIC proof bound to the authenticated CHUID of each application.
pub struct LiveCredential<'input> {
    credential: AuthenticatedCredential<'input>,
    piv_chuid: AuthenticatedChuid<'input>,
    #[cfg(tc_legacy_live_biometric)]
    fingerprint: Option<AuthenticatedBiometric<'input>>,
}

impl<'input> LiveCredential<'input> {
    /// Return the authenticated credential for this card exchange.
    pub const fn credential(&self) -> &AuthenticatedCredential<'input> {
        &self.credential
    }

    /// Return the authenticated CHUID from the PIV application.
    pub const fn piv_chuid(&self) -> &AuthenticatedChuid<'input> {
        &self.piv_chuid
    }

    /// The verified stored fingerprint, when the transaction requested it.
    #[cfg(tc_legacy_live_biometric)]
    pub const fn fingerprint(&self) -> Option<&AuthenticatedBiometric<'input>> {
        self.fingerprint.as_ref()
    }
}

impl<T: Transport> Link<'_, T> {
    /// Read and verify a Legacy TWIC credential from both applications on this link.
    ///
    /// Begin on the selected Legacy TWIC application. The method selects PIV
    /// after reading the TWIC evidence and leaves it selected. It checks the
    /// three original stored LDS values, including the encrypted fingerprint
    /// container. A biometric match is a separate application decision.
    /// Supply fixed trust contexts at the first clock sample and fresh time
    /// after the proof. The certificate response must contain plain DER.
    /// The live proof uses the PIV RSA-2048 PKCS #1 v1.5 SHA-256 challenge.
    pub fn authenticate_twic_legacy<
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
        scratch: Scratch<'_, '_, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
        execution: Execution<'_, impl Entropy, impl FnMut() -> Result<UtcTime, Error>>,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<LiveCredential<'input>, AuthenticationError> {
        self.authenticate_legacy(
            reads,
            (policy, cancellation),
            scratch,
            execution,
            #[cfg(tc_legacy_live_biometric)]
            None,
            verify,
        )
    }

    /// Authenticate the retained signed fingerprint as part of the Legacy transaction.
    ///
    /// This uses the standard CBEFF signature and the TWIC CHUID identifiers.
    /// The Security Object digest covers the original encrypted value before
    /// decryption. Use a separate matcher to compare a live fingerprint.
    #[cfg(tc_legacy_live_biometric)]
    pub fn authenticate_twic_legacy_with_fingerprint<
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
        (reads, fingerprint): (LiveReads<'input>, Fingerprint<'input, '_>),
        policy: Policy<'input>,
        cancellation: Cancellation<'_, '_, '_, '_>,
        scratch: Scratch<'_, '_, 'input, FRAMES, OIDS, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
        execution: Execution<'_, impl Entropy, impl FnMut() -> Result<UtcTime, Error>>,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<LiveCredential<'input>, AuthenticationError> {
        self.authenticate_legacy(
            reads,
            (policy, cancellation),
            scratch,
            execution,
            Some(fingerprint),
            verify,
        )
    }

    fn authenticate_legacy<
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
        (policy, cancellation): (Policy<'input>, Cancellation<'_, '_, '_, '_>),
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
        #[cfg(tc_legacy_live_biometric)] fingerprint_request: Option<Fingerprint<'input, '_>>,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<LiveCredential<'input>, AuthenticationError> {
        let selected = self.state();
        if selected.application != TWIC_APPLICATION
            || selected.profile != sys::TC_PIV_card_profile_TC_TWIC_LEGACY_CARD
        {
            return Err(AuthenticationError::Proof(CardError::Refused));
        }
        let at = (execution.now)().map_err(AuthenticationError::Time)?;
        let started = unix(at)?;
        let twic =
            self.read_legacy_object(TWIC_APPLICATION, CHUID, 0x3000, reads.twic_signed_chuid)?;
        let unsigned = self.read_legacy_object(
            TWIC_APPLICATION,
            UNSIGNED_CHUID,
            UNSIGNED_CHUID_CONTAINER,
            reads.twic_unsigned_chuid,
        )?;
        let fingerprint = self.read_legacy_object(
            TWIC_APPLICATION,
            FINGERPRINT,
            FINGERPRINT_ID,
            reads.twic_fingerprint,
        )?;
        let security =
            self.read_legacy_object(TWIC_APPLICATION, SECURITY, 0x9000, reads.twic_security)?;
        self.select(PIV_APPLICATION, 0, reads.piv_signed_chuid)
            .map_err(AuthenticationError::SelectPiv)?;
        let piv =
            self.read_legacy_object(PIV_APPLICATION, CHUID, 0x3000, reads.piv_signed_chuid)?;
        let certificate =
            self.read_legacy_object(PIV_APPLICATION, CARD, 0x0500, reads.piv_certificate)?;
        let max_encoded = NonZeroUsize::new(policy.card.cms_path_inputs().1.parsing.max_input)
            .ok_or(AuthenticationError::Certificate(Error::Argument))?;
        let stored = certificate::read(certificate.encoded, ReadProfile::PivSlot, max_encoded)
            .map_err(AuthenticationError::Certificate)?;
        let EncodedCertificate::Plain(der) = stored.certificate else {
            return Err(AuthenticationError::Certificate(Error::Unsupported));
        };
        let checked = validate_retained(
            Credential {
                certificate_der: der,
                signed_chuid: twic.encoded,
                chuid_encoding: ContainerEncoding::Container,
            },
            &Trust {
                card: policy.card,
                content: policy.content,
                cms: &policy.cms,
                profile: Profile::TwicLegacy,
            },
            &mut scratch,
            at,
            execution.signature_work,
            &mut verify,
        )?;
        let key = checked.certificate.public_key();
        if key.bits.map(|bits| bits.get()) != Some(2048)
            || !matches!(
                key.kind,
                PublicKeyKind::Rsa {
                    pss_only: false,
                    ..
                }
            )
        {
            return Err(AuthenticationError::Certificate(Error::Unsupported));
        }
        cancellation.check(checked.chuid.chuid().fascn, started)?;
        let piv_chuid = accepted(
            chuid_authentication::authenticate(
                chuid_authentication::Request {
                    encoded: piv.encoded,
                    encoding: ContainerEncoding::Container,
                    profile: ChuidProfile::PivSp80073_4,
                },
                &checked.card,
                policy.content,
                &policy.cms,
                scratch.cms(),
                execution.signature_work,
                &mut verify,
            )
            .map_err(AuthenticationError::Chuid)?,
            Check::PivChuid,
        )?;
        ChuidIdentity::from(checked.chuid.chuid())
            .check(
                &ChuidIdentity::from(piv_chuid.chuid()),
                execution.signature_work,
            )
            .map_err(AuthenticationError::Chuid)?;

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
        for (container, value) in [
            (0x3000, twic.value),
            (UNSIGNED_CHUID_CONTAINER, unsigned.value),
            (FINGERPRINT_ID, fingerprint.value),
        ] {
            match_digest(&security, container, value, execution.signature_work).map_err(
                |failure| AuthenticationError::Digest {
                    container: failure.container,
                    error: failure.error,
                },
            )?;
        }

        #[cfg(tc_legacy_live_biometric)]
        let fingerprint = if let Some(request) = fingerprint_request {
            let failure = |error| AuthenticationError::Biometric {
                container: FINGERPRINT_ID,
                error,
            };
            let record = decrypt_biometric(
                fingerprint.value,
                request.privacy_key,
                request.plaintext,
                policy.content.cms_path_inputs().1.parsing,
                execution.signature_work,
            )
            .map_err(failure)?;
            let proof =
                biometric_authentication::Request::new(record, RecordFormat::FingerprintTemplate);
            #[cfg(tc_capability = "piv-biometric-embedded-signer")]
            let proof = if let Some(trust) = request.embedded_signer_trust {
                proof.with_embedded_signer_trust(trust)
            } else {
                proof
            };
            Some(accepted(
                biometric_authentication::authenticate(
                    &checked.chuid,
                    proof,
                    &policy.cms,
                    scratch.cms(),
                    execution.signature_work,
                    &mut verify,
                )
                .map_err(failure)?,
                Check::Biometric(FINGERPRINT_ID),
            )?)
        } else {
            None
        };

        self.prove_key(
            key_proof::Request {
                certificate: &checked.certificate,
                slot: key_proof::Slot::CardAuthentication,
                policy: key_proof::Policy::new(CardProfile::TwicLegacy, at)
                    .with_rsa_padding(key_proof::RsaPadding::Pkcs1v15),
            },
            execution.entropy,
            scratch.proof,
            execution.proof_work,
            |signature, key, budget| verify(SignatureInput::Digest(signature), key, budget),
        )
        .map_err(AuthenticationError::Proof)?;
        let ended = (execution.now)().map_err(AuthenticationError::Time)?;
        check_binding(
            checked.card.identity(),
            piv_chuid.chuid(),
            ended,
            execution.signature_work,
        )
        .map_err(AuthenticationError::Chuid)?;
        let credential = finish(checked, cancellation, ended, execution.signature_work)?;
        Ok(LiveCredential {
            credential,
            piv_chuid,
            #[cfg(tc_legacy_live_biometric)]
            fingerprint,
        })
    }

    fn read_legacy_object<'input>(
        &mut self,
        application: sys::TC_PIV_application_id,
        tag: &[u8],
        container: u16,
        buffer: &'input mut [u8],
    ) -> Result<super::DataObject<'input>, AuthenticationError> {
        self.read_credential_object(application, tag, container, ObjectForm::Container, buffer)
            .map_err(|failure| AuthenticationError::Read {
                container: failure.container,
                error: failure.error,
            })
    }
}
