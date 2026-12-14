// SPDX-License-Identifier: GPL-2.0-or-later
use super::{CardError, Certificate, Entropy, Error, Link, PublicKey, SignatureBudget};
use super::{SignedDigest, Transport, WorkBudget, Workspace};
use tiny_crypto_c_sys as sys;

/// Application on the authenticated TWIC NEXGEN card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NexgenRoute {
    /// Use the selected TWIC application.
    TwicApplication,
    /// Use the selected PIV application after checking TSA issuance and TWIC identifiers.
    PivAlternate,
}

/// Card Authentication algorithm used by the NEXGEN card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NexgenAlgorithm {
    /// ECDSA P-384 over the SHA-384 digest of the random message.
    #[cfg(tc_twic_nexgen_key_proof_ecdsa_p384)]
    EcdsaP384,
    /// EMSA-PKCS1-v1_5.
    #[cfg(tc_twic_nexgen_key_proof_v15)]
    Pkcs1v15,
    /// EMSA-PSS with MGF1-SHA-256 and a separate 32-byte random salt.
    #[cfg(tc_twic_nexgen_key_proof_pss)]
    Pss,
}

/// Proof request for TWIC NEXGEN Card Authentication (RSA-2048 or P-384).
pub struct NexgenRequest<'cert, 'der> {
    /// Validate trust, revocation, and the certificate's binding to the card before proof.
    pub certificate: &'cert Certificate<'der>,
    /// Application to use for the possession check.
    pub route: NexgenRoute,
    /// Algorithm expected from the certificate and card.
    pub algorithm: NexgenAlgorithm,
}

impl<T: Transport> Link<'_, T> {
    /// Prove TWIC NEXGEN Card Authentication using the selected application.
    /// The proof hashes 127 fresh random bytes with SHA-256 for RSA-2048 or
    /// SHA-384 for ECDSA P-384 before sending the challenge.
    /// Supply a cryptographic entropy source and verify the digest, signature,
    /// algorithm, and certificate key together in the panic-free callback.
    /// A transport failure stops the link and clears the proof scratch.
    pub fn prove_twic_nexgen_key(
        &mut self,
        request: NexgenRequest<'_, '_>,
        entropy: &mut impl Entropy,
        workspace: &mut Workspace,
        work: &mut WorkBudget,
        verify: impl FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    ) -> Result<(), CardError> {
        let certificate = request.certificate.native();
        let request = sys::TC_TWIC_nexgen_proof_request {
            certificate: &certificate,
            route: match request.route {
                NexgenRoute::TwicApplication => {
                    sys::TC_TWIC_nexgen_proof_route_TC_TWIC_NEXGEN_PROOF_TWIC_APPLICATION
                }
                NexgenRoute::PivAlternate => {
                    sys::TC_TWIC_nexgen_proof_route_TC_TWIC_NEXGEN_PROOF_PIV_ALTERNATE
                }
            },
            algorithm: match request.algorithm {
                #[cfg(tc_twic_nexgen_key_proof_ecdsa_p384)]
                NexgenAlgorithm::EcdsaP384 => {
                    sys::TC_TWIC_nexgen_proof_algorithm_TC_TWIC_NEXGEN_PROOF_ECDSA_P384
                }
                #[cfg(tc_twic_nexgen_key_proof_v15)]
                NexgenAlgorithm::Pkcs1v15 => {
                    sys::TC_TWIC_nexgen_proof_algorithm_TC_TWIC_NEXGEN_PROOF_RSA_2048_PKCS1_V15
                }
                #[cfg(tc_twic_nexgen_key_proof_pss)]
                NexgenAlgorithm::Pss => {
                    sys::TC_TWIC_nexgen_proof_algorithm_TC_TWIC_NEXGEN_PROOF_RSA_2048_PSS
                }
            },
        };
        self.run_proof(
            &certificate,
            entropy,
            workspace,
            work,
            verify,
            // SAFETY: The request stays live while run_proof provides exclusive exchange storage.
            |link, random, call, wire, exchange, send| unsafe {
                sys::tc_twic_nexgen_key_proof_begin(
                    link, &request, random, call, wire, exchange, send,
                )
            },
        )
    }
}
