// SPDX-License-Identifier: GPL-2.0-or-later
use super::WorkBudget;
use crate::{execution::with_entropy, Entropy, Error};
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

/// Entropy source and blinding attempt limit for one private operation.
///
/// PSS signing also draws its salt from this source.
pub struct Blinding<'a, R> {
    entropy: &'a mut R,
    attempts: NonZeroUsize,
}

impl<'a, R: Entropy> Blinding<'a, R> {
    /// Borrow cryptographic entropy and set the maximum number of blinding requests.
    pub const fn new(entropy: &'a mut R, attempts: NonZeroUsize) -> Self {
        Self { entropy, attempts }
    }

    pub(super) fn execute(
        self,
        work: &mut WorkBudget,
        operation: impl FnOnce(&mut sys::TC_execution) -> sys::TC_status,
    ) -> Result<(), Error> {
        with_entropy(self.entropy, self.attempts.get(), work, operation)
    }
}

#[cfg(tc_rsa_sign_v15)]
pub(super) fn v15_work(
    key: &sys::TC_RSA_private_key,
    options: &sys::TC_RSA_v15_options,
    attempts: NonZeroUsize,
) -> Result<u32, Error> {
    // SAFETY: The query reads its key and padding options synchronously.
    match unsafe { sys::TC_RSA_sign_v15_work(key, options, attempts.get()) } {
        0 => Err(Error::Limit),
        units => Ok(units),
    }
}

#[cfg(tc_rsa_sign_v15)]
pub(super) fn sign_v15(
    key: &sys::TC_RSA_private_key,
    options: &sys::TC_RSA_v15_options,
    digest: &[u8],
    signature: &mut [u8],
    scratch: &mut [super::WorkspaceWord],
    work: &mut WorkBudget,
    blinding: Blinding<'_, impl Entropy>,
) -> Result<(), Error> {
    // SAFETY: The output and workspace are disjoint from the digest, key and blinding source.
    blinding.execute(work, |execution| unsafe {
        sys::TC_RSA_sign_v15_digest(
            key,
            options,
            crate::span(digest),
            crate::buffer(signature),
            &super::workspace(scratch),
            execution,
        )
    })
}
