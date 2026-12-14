// SPDX-License-Identifier: GPL-2.0-or-later
//! Prove possession of a PIV or TWIC authentication key over the card link.

use super::{CardError, Link, Transport};
use crate::{
    execution::with_random,
    x509::{resolved_digest_provider, Certificate, PublicKey, SignatureBudget, SignedDigest},
    Entropy, Error,
};
#[cfg(tc_piv_ordinary_key_proof)]
use crate::{
    piv::CardProfile,
    status,
    x509::{DigestSignature, UtcTime},
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

pub use crate::execution::WorkBudget;

#[cfg(tc_twic_nexgen_key_proof)]
mod nexgen;
#[cfg(tc_twic_nexgen_key_proof)]
pub use nexgen::{NexgenAlgorithm, NexgenRequest, NexgenRoute};

/// Card key that signs the challenge with GENERAL AUTHENTICATE.
#[cfg(tc_piv_ordinary_key_proof)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Slot {
    /// PIV Authentication (9A). Verify the PIN if the card requires it.
    PivAuthentication,
    /// Digital Signature (9C). Submit the PIN immediately before the proof.
    DigitalSignature,
    /// Card Authentication (9E). This is the only slot on the TWIC application.
    CardAuthentication,
}

#[cfg(tc_piv_ordinary_key_proof)]
impl Slot {
    fn native(self) -> u8 {
        match self {
            Self::PivAuthentication => sys::TC_PIV_KEY_PIV_AUTHENTICATION as u8,
            Self::DigitalSignature => sys::TC_PIV_KEY_DIGITAL_SIGNATURE as u8,
            Self::CardAuthentication => sys::TC_PIV_KEY_CARD_AUTHENTICATION as u8,
        }
    }
}

/// Padding for an RSA challenge. Both formats use SHA-256.
#[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RsaPadding {
    #[cfg(tc_piv_key_proof_rsa_v15)]
    /// RSA signature with PKCS #1 v1.5 encoding.
    Pkcs1v15,
    /// PSS with MGF1-SHA-256 and a 32-byte random salt.
    #[cfg(tc_piv_key_proof_rsa_pss)]
    Pss,
}

/// Selected GENERAL AUTHENTICATE algorithm and challenge encoding.
#[cfg(tc_piv_ordinary_key_proof)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// Algorithm identifier from SP 800-78-5 Table 9.
    pub algorithm: u8,
    /// Signature bytes to check against the original signed data.
    pub signature: DigestSignature,
}

/// Card profile, policy time, and any permitted RSA options.
#[cfg(tc_piv_ordinary_key_proof)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    profile: CardProfile,
    at: UtcTime,
    #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
    rsa_padding: RsaPadding,
    #[cfg(tc_piv_key_proof_rsa1024)]
    allow_rsa1024: bool,
}

#[cfg(tc_piv_ordinary_key_proof)]
impl Policy {
    /// Select the profile and current time. Use PKCS #1 v1.5 when enabled,
    /// otherwise use PSS when enabled. Retired RSA-1024 keys start disabled.
    pub const fn new(profile: CardProfile, at: UtcTime) -> Self {
        Self {
            profile,
            at,
            #[cfg(tc_piv_key_proof_rsa_v15)]
            rsa_padding: RsaPadding::Pkcs1v15,
            #[cfg(all(not(tc_piv_key_proof_rsa_v15), tc_piv_key_proof_rsa_pss))]
            rsa_padding: RsaPadding::Pss,
            #[cfg(tc_piv_key_proof_rsa1024)]
            allow_rsa1024: false,
        }
    }

    /// Set the RSA padding. This choice has no effect on ECDSA challenges.
    #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
    pub const fn with_rsa_padding(mut self, padding: RsaPadding) -> Self {
        self.rsa_padding = padding;
        self
    }

    /// Accept a retired RSA-1024 key on the PIV application of a Legacy TWIC.
    #[cfg(tc_piv_key_proof_rsa1024)]
    pub const fn allow_retired_rsa1024(mut self) -> Self {
        self.allow_rsa1024 = true;
        self
    }

    /// Select the proof parameters without card I/O or entropy.
    /// This checks key usage, the key, policy and enabled algorithms.
    /// Check certificate trust, revocation and slot binding separately.
    pub fn parameters(self, certificate: &Certificate<'_>) -> Result<Parameters, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: The selector reads borrowed key metadata and writes a separate result.
        status(unsafe {
            sys::TC_PIV_key_parameters_select(
                &certificate.native(),
                &self.native(),
                output.as_mut_ptr(),
            )
        })?;
        // SAFETY: The selector writes the complete record on success.
        let selected = unsafe { output.assume_init() };
        Ok(Parameters {
            algorithm: selected.algorithm,
            signature: DigestSignature::from_native(&selected.challenge.signature)?,
        })
    }

    pub(super) fn native(self) -> sys::TC_PIV_key_policy {
        let profile = match self.profile {
            CardProfile::Piv => sys::TC_PIV_card_profile_TC_PIV_CARD,
            CardProfile::TwicLegacy => sys::TC_PIV_card_profile_TC_TWIC_LEGACY_CARD,
            CardProfile::TwicNexgen => sys::TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD,
        };
        #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
        let rsa_padding = match self.rsa_padding {
            #[cfg(tc_piv_key_proof_rsa_v15)]
            RsaPadding::Pkcs1v15 => sys::TC_PIV_rsa_padding_TC_PIV_RSA_PKCS1_V15,
            #[cfg(tc_piv_key_proof_rsa_pss)]
            RsaPadding::Pss => sys::TC_PIV_rsa_padding_TC_PIV_RSA_PSS,
        };
        #[cfg(not(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss)))]
        let rsa_padding = sys::TC_PIV_rsa_padding_TC_PIV_RSA_PKCS1_V15;
        sys::TC_PIV_key_policy {
            profile,
            at: self.at.native(),
            rsa_padding,
            #[cfg(tc_piv_key_proof_rsa1024)]
            allow_rsa1024: u8::from(self.allow_rsa1024),
            #[cfg(not(tc_piv_key_proof_rsa1024))]
            allow_rsa1024: 0,
        }
    }
}

/// Request for the certificate belonging to the selected key slot.
#[cfg(tc_piv_ordinary_key_proof)]
pub struct Request<'cert, 'der> {
    /// Validate the certificate's trust, revocation status, and binding to the
    /// card and slot before proving possession.
    pub certificate: &'cert Certificate<'der>,
    /// Key slot to challenge.
    pub slot: Slot,
    /// Policy applied to this operation.
    pub policy: Policy,
}

/// Caller-owned storage for one proof, sized for the selected build.
pub struct Workspace(pub(super) MaybeUninit<sys::TC_PIV_key_proof_workspace>);

impl Workspace {
    /// Storage size required in bytes for this build.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    /// Initialize empty storage for reuse by the caller.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Transport> Link<'_, T> {
    /// Prove possession of the certificate's subject key on the selected
    /// application. Card Authentication can use an ordinary contactless link.
    /// PIV Authentication and Digital Signature require the VCI on contactless.
    ///
    /// The verifier receives the resolved algorithm, digest, signature and
    /// certificate key for one callback. Verify these together and keep the
    /// callback panic-free. The exchange and proof have separate budgets.
    /// The proof clears the scratch it used before returning.
    /// A transport failure stops the link and clears the proof scratch.
    #[cfg(tc_piv_ordinary_key_proof)]
    pub fn prove_key(
        &mut self,
        request: Request<'_, '_>,
        entropy: &mut impl Entropy,
        workspace: &mut Workspace,
        work: &mut WorkBudget,
        verify: impl FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    ) -> Result<(), CardError> {
        let certificate = request.certificate.native();
        let request = sys::TC_PIV_key_proof_request {
            certificate: &certificate,
            policy: request.policy.native(),
            key_reference: request.slot.native(),
        };
        self.run_proof(
            &certificate,
            entropy,
            workspace,
            work,
            verify,
            // SAFETY: The stack request and certificate outlive the synchronous proof exchange.
            |link, random, call, wire, exchange, send| unsafe {
                sys::tc_piv_key_proof_begin(link, &request, random, call, wire, exchange, send)
            },
        )
    }

    fn run_proof(
        &mut self,
        certificate: &sys::TC_X509_certificate,
        entropy: &mut impl Entropy,
        workspace: &mut Workspace,
        work: &mut WorkBudget,
        mut verify: impl FnMut(
            &SignedDigest<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
        begin: impl FnOnce(
            *mut sys::TC_PIV_link,
            sys::TC_random_source,
            &sys::tc_piv_key_proof_call,
            *mut sys::tc_piv_wire_command,
            &mut sys::TC_APDU_exchange,
            *mut sys::TC_APDU_transmission,
        ) -> sys::TC_PIV_result,
    ) -> Result<(), CardError> {
        let mut verifier_error = None;
        let mut verifier =
            |signed: &SignedDigest<'_>, key: &PublicKey<'_>, budget: &mut SignatureBudget| {
                verify(signed, key, budget).inspect_err(|error| verifier_error = Some(*error))
            };
        let provider = resolved_digest_provider(&mut verifier);
        let call = sys::tc_piv_key_proof_call {
            provider: &provider,
            workspace: workspace.0.as_mut_ptr(),
            work: &mut work.0,
        };
        let mut wire = MaybeUninit::uninit();
        let wire = wire.as_mut_ptr();
        let result = with_random(entropy, |random| {
            self.drive(
                |link, exchange, send| begin(link, random, &call, wire, exchange, send),
                // SAFETY: The verifier, proof storage and response are live until completion returns.
                |link, outcome| unsafe {
                    let (result, answer) = super::raw_answer(&outcome);
                    sys::tc_piv_key_proof_finish(link, certificate, &call, wire, result, answer)
                },
            )
        })?;
        // Native ERROR can indicate a transport or verifier failure.
        if result == Err(CardError::Transport) {
            if let Some(error) = verifier_error {
                return Err(error.into());
            }
        }
        result
    }
}
