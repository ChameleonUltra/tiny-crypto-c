// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{
    span, status,
    x509::{
        trust::{Authenticated, Context, OutcomeFor, Scratch},
        Certificate, PublicKey, SignatureBudget, SignatureInput,
    },
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Content-signing rules for the certificate read from 5FC122.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SignerProfile {
    /// Federal Personal Identity Verification (PIV) profile.
    Piv,
    /// PIV-Interoperable profile.
    PivI,
    /// Commercial identity verification profile.
    Civ,
    /// TWIC Legacy and NEXGEN use the same compatible content-signing OIDs.
    #[cfg(tc_capability = "twic-cvc-signer-authenticate")]
    Twic,
}

impl SignerProfile {
    fn native(self) -> sys::TC_PIV_card_profile {
        match self {
            Self::Piv => sys::TC_PIV_card_profile_TC_PIV_CARD,
            Self::PivI => sys::TC_PIV_card_profile_TC_PIVI_CARD,
            Self::Civ => sys::TC_PIV_card_profile_TC_CIV_CARD,
            #[cfg(tc_capability = "twic-cvc-signer-authenticate")]
            Self::Twic => sys::TC_PIV_card_profile_TC_TWIC_LEGACY_CARD,
        }
    }
}

/// A 5FC122 signer accepted under the selected content-signing and trust rules.
pub struct AuthenticatedSigner<'der> {
    certificate: Certificate<'der>,
    trust: Authenticated<'der>,
    profile: SignerProfile,
}

impl<'der> AuthenticatedSigner<'der> {
    /// Return the certificate associated with this result.
    pub const fn certificate(&self) -> &Certificate<'der> {
        &self.certificate
    }

    /// Return the trust evidence used to authenticate the signer.
    pub const fn trust(&self) -> &Authenticated<'der> {
        &self.trust
    }

    /// Return the profile used for this credential.
    pub const fn profile(&self) -> SignerProfile {
        self.profile
    }
}

/// Authenticate a DER signer certificate under the secure-messaging profile.
///
/// The certificate must satisfy the selected content-signing rules and the
/// trust context's date, issuer path and CRL policy. This operation needs no
/// CHUID. Only an accepted outcome can authorize a CVC chain.
pub fn authenticate_signer<
    'der,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
>(
    der: &'der [u8],
    profile: SignerProfile,
    trust: &Context<'der>,
    scratch: Scratch<'_, '_, 'der, CRLS, NODES, DEPTH, POLICIES>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<AuthenticatedSigner<'der>>, Error> {
    let mut parsed = MaybeUninit::uninit();
    // SAFETY: The policy overlay only tightens target constraints and borrows the
    // original certificate or static OIDs. Revocation uses the held context.
    let outcome = unsafe {
        trust.authenticate_with_policy(
            der,
            scratch,
            budget,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            None,
            |path, workspace, work| {
                status(sys::tc_piv_cvc_signer_policy(
                    span(der),
                    profile.native(),
                    path,
                    workspace,
                    work,
                    parsed.as_mut_ptr(),
                ))
            },
            verify,
        )
    }?;
    match outcome {
        OutcomeFor::Accepted(trust) => {
            // SAFETY: A successful policy overlay initialized the signer view.
            let certificate = Certificate::from_native(der, unsafe { parsed.assume_init() })?;
            Ok(OutcomeFor::Accepted(AuthenticatedSigner {
                certificate,
                trust,
                profile,
            }))
        }
        OutcomeFor::Rejected(rejection) => Ok(OutcomeFor::Rejected(rejection)),
    }
}
