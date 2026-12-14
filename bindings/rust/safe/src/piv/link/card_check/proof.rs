// SPDX-License-Identifier: GPL-2.0-or-later
use super::{sys, CardError, Checked, Error, PublicKey, Report, SignatureBudget, Transport};
use crate::{
    execution::with_random,
    piv::{
        key_proof::{Policy, Slot, WorkBudget, Workspace},
        CardProfile,
    },
    x509::{resolved_digest_provider, SignedDigest, UtcTime},
    Entropy,
};

impl<'a, 'link, T: Transport> Checked<'a, 'link, T> {
    pub(super) fn proof_policy(raw: &sys::TC_PIV_card_report) -> Result<Policy, Error> {
        let profile = match raw.profile {
            sys::TC_PIV_card_profile_TC_PIV_CARD
            | sys::TC_PIV_card_profile_TC_PIVI_CARD
            | sys::TC_PIV_card_profile_TC_CIV_CARD => CardProfile::Piv,
            sys::TC_PIV_card_profile_TC_TWIC_LEGACY_CARD => CardProfile::TwicLegacy,
            sys::TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD => CardProfile::TwicNexgen,
            _ => return Err(Error::NativeFailure),
        };
        let at = UtcTime::from_native_ref(&raw.at)?;
        Ok(Policy::new(profile, at))
    }

    /// Select the RSA challenge encoding. The default follows [Policy::new].
    #[cfg(any(tc_piv_key_proof_rsa_v15, tc_piv_key_proof_rsa_pss))]
    #[must_use]
    pub fn with_rsa_padding(mut self, padding: crate::piv::key_proof::RsaPadding) -> Self {
        self.policy = self.policy.with_rsa_padding(padding);
        self
    }

    /// Permit a retired RSA-1024 key under the native Legacy TWIC policy.
    #[cfg(tc_piv_key_proof_rsa1024)]
    #[must_use]
    pub fn allow_retired_rsa1024(mut self) -> Self {
        self.policy = self.policy.allow_retired_rsa1024();
        self
    }

    /// Submit the PIN for this selection. For 9C prove immediately after a
    /// Submitted result, as required by SP 800-73-5 Part 1 Table 5.
    #[cfg(tc_capability = "piv-pin-verify")]
    pub fn verify_pin(
        &mut self,
        reference: crate::piv::PinReference,
        digits: &[u8],
        minimum_retries: u8,
    ) -> Result<crate::piv::PinVerification, CardError> {
        self.link.verify_pin(reference, digits, minimum_retries)
    }

    /// Append exactly one entry for each selected key in order 9C, 9A, 9E.
    /// Require each expected KeyProof entry with [Report::accepts]. Missing
    /// prerequisites, denied commands and failed signatures are report entries.
    /// Supply fresh cryptographic entropy and panic-free callbacks.
    pub fn prove_keys(
        self,
        slots: &[Slot],
        entropy: &mut impl Entropy,
        workspace: &mut Workspace,
        work: &mut WorkBudget,
        verify: impl FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    ) -> Result<Report<'a>, CardError> {
        if slots.is_empty() {
            return Err(Error::Argument.into());
        }
        let mut keys = 0;
        for slot in slots {
            let bit = match slot {
                Slot::DigitalSignature => sys::TC_PIV_CARD_PROVE_DIGITAL_SIGNATURE,
                Slot::PivAuthentication => sys::TC_PIV_CARD_PROVE_PIV_AUTHENTICATION,
                Slot::CardAuthentication => sys::TC_PIV_CARD_PROVE_CARD_AUTHENTICATION,
            };
            if keys & bit != 0 {
                return Err(Error::Argument.into());
            }
            keys |= bit;
        }
        let mut policy = self.policy.native();
        // Preserve the exact credential profile, including PIV-I and CIV.
        policy.profile = self.raw.profile;
        let mut verify = verify;
        let provider = resolved_digest_provider(&mut verify);
        let start = self.raw.count;
        // The transport callback exposes the response as an initialized Rust slice.
        let scratch = workspace.0.as_mut_ptr();
        // SAFETY: The workspace borrow permits writing one complete native scratch object.
        unsafe { scratch.write_bytes(0, 1) };
        let result = with_random(entropy, |random| {
            let request = sys::TC_PIV_card_proof_request {
                // MSVC gives the flag enum a signed type. The request uses unsigned.
                keys: keys as _,
                policy,
                random,
                provider: &provider,
            };
            // SAFETY: The exclusive link, checked certificates and workspace remain
            // borrowed until the synchronous proof operation returns.
            unsafe {
                sys::TC_PIV_card_prove_keys(
                    self.link.workspace.0.as_mut_ptr(),
                    &request,
                    scratch,
                    &mut work.0,
                    self.raw,
                )
            }
        })?;
        crate::status(result)?;
        if self.raw.count.checked_sub(start) != Some(slots.len()) {
            return Err(Error::NativeFailure.into());
        }
        Ok(Report::from_native(self.raw)?)
    }
}
