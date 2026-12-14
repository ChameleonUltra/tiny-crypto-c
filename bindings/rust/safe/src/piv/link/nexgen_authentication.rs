// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a NEXGEN credential on the TWIC application.

#[cfg(tc_capability = "twic-nexgen-authenticate-live")]
use super::{accepted, CardError};
use super::{
    key_proof::{NexgenAlgorithm, NexgenRequest, NexgenRoute, Workspace as ProofWorkspace},
    twic_authentication::{finish, unix, validate_retained, CheckedCredential, Trust},
    Link, Transport,
};
use crate::{
    cms::path::trust::Options as CmsOptions,
    piv::certificate_profile::Profile,
    x509::{trust::Context, PublicKey, SignatureBudget, SignatureInput, UtcTime},
    Entropy, Error,
};

pub use super::twic_authentication::{
    AuthenticatedCredential, AuthenticationError, Cancellation, Check, Credential, Execution,
    Scratch,
};

#[cfg(tc_capability = "twic-nexgen-authenticate-live")]
mod live;
#[cfg(tc_capability = "twic-nexgen-authenticate-live")]
pub use live::*;

/// Caller-selected trust sources, content verification policy and proof algorithm.
pub struct Policy<'input> {
    /// Trust context for the card authentication certificate.
    pub card: &'input Context<'input>,
    /// Trust policy for signed card content.
    pub content: &'input Context<'input>,
    /// Verification policy for CMS signatures.
    pub cms: CmsOptions,
    /// Proof algorithm expected from the NEXGEN card.
    pub algorithm: NexgenAlgorithm,
}

impl<'input> Policy<'input> {
    fn trust(&self) -> Trust<'input, '_> {
        Trust {
            card: self.card,
            content: self.content,
            cms: &self.cms,
            profile: Profile::TwicNexgen,
        }
    }
}

impl<T: Transport> Link<'_, T> {
    /// Verify retained NEXGEN 9E and CHUID evidence with a fresh proof on the
    /// selected TWIC application.
    ///
    /// The live proof uses fresh entropy and the exact validated certificate.
    /// The caller supplies retained reads and owns their acquisition. Build
    /// both trust contexts with a single sampled time, and return that same
    /// sample at the beginning. The second sample is current time after the
    /// challenge. The held CCL must remain current through both lookups.
    /// Check the application-required Security Object and biometric evidence
    /// before granting access.
    pub fn authenticate_retained_twic_nexgen<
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
        credential: Credential<'input>,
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
    ) -> Result<AuthenticatedCredential<'input>, AuthenticationError> {
        let at = (execution.now)().map_err(AuthenticationError::Time)?;
        let verified = validate_retained(
            credential,
            &policy.trust(),
            &mut scratch,
            at,
            execution.signature_work,
            &mut verify,
        )?;
        cancellation.check(verified.chuid.chuid().fascn, unix(at)?)?;
        self.complete_proof(
            verified,
            cancellation,
            policy.algorithm,
            scratch.proof,
            execution,
            verify,
        )
    }

    fn complete_proof<'input>(
        &mut self,
        checked: CheckedCredential<'input>,
        cancellation: Cancellation<'_, '_, '_, '_>,
        algorithm: NexgenAlgorithm,
        scratch: &mut ProofWorkspace,
        mut execution: Execution<'_, impl Entropy, impl FnMut() -> Result<UtcTime, Error>>,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<AuthenticatedCredential<'input>, AuthenticationError> {
        self.prove_twic_nexgen_key(
            NexgenRequest {
                certificate: &checked.certificate,
                route: NexgenRoute::TwicApplication,
                algorithm,
            },
            execution.entropy,
            scratch,
            execution.proof_work,
            |signature, key, budget| verify(SignatureInput::Digest(signature), key, budget),
        )
        .map_err(AuthenticationError::Proof)?;
        let ended_at = (execution.now)().map_err(AuthenticationError::Time)?;
        finish(checked, cancellation, ended_at, execution.signature_work)
    }
}
