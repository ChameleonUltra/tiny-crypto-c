// SPDX-License-Identifier: GPL-2.0-or-later
use super::{workspace, Entropy, WorkBudget, WorkspaceWord};
use crate::{buffer, execution::with_entropy, span, Error};
use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;

/// Borrowed components for a raw private RSA operation.
///
/// Keep the private exponent in storage your application can clear after use.
pub struct RawPrivateKey<'a, const N: usize> {
    modulus: &'a [u8; N],
    public_exponent: &'a [u8],
    private_exponent: &'a [u8],
}

impl<'a, const N: usize> RawPrivateKey<'a, N> {
    /// Borrow big-endian key components. Both exponents must fit the modulus width.
    /// This checks the public key structure. Each operation checks the private
    /// exponent and verifies the result before writing it.
    pub fn from_components(
        modulus: &'a [u8; N],
        public_exponent: &'a [u8],
        private_exponent: &'a [u8],
    ) -> Result<Self, Error> {
        if private_exponent.is_empty() || private_exponent.len() > N {
            return Err(Error::Invalid);
        }
        let key = Self {
            modulus,
            public_exponent,
            private_exponent,
        };
        key.raw_work(NonZeroUsize::MIN)
            .map_err(|_| Error::Invalid)?;
        Ok(key)
    }

    fn native(&self) -> sys::TC_RSA_public_key {
        sys::TC_RSA_public_key {
            modulus: span(self.modulus),
            exponent: span(self.public_exponent),
        }
    }

    /// Work units covering all permitted blinding attempts.
    pub fn raw_work(&self, attempts: NonZeroUsize) -> Result<u32, Error> {
        let key = sys::TC_RSA_private_key {
            public_key: self.native(),
            d: span(self.private_exponent),
            p: span(&[]),
            q: span(&[]),
            crt: core::ptr::null(),
        };
        // SAFETY: The key fields stay live for this work query with a nonzero attempt count.
        let units = unsafe { sys::TC_RSA_private_work(&key, attempts.get()) };
        (units != 0).then_some(units).ok_or(Error::Limit)
    }

    /// Apply the private exponent to one modulus-width big-endian integer.
    /// Supply unpredictable entropy for blinding and handle protocol encoding separately.
    ///
    /// A short workspace or work budget leaves the output unchanged and draws
    /// no entropy. An entropy or release-check failure also leaves the output
    /// unchanged. Work used before the failure stays charged.
    pub fn apply_raw(
        &self,
        representative: &[u8; N],
        output: &mut [u8; N],
        scratch: &mut [WorkspaceWord],
        work: &mut WorkBudget,
        attempts: NonZeroUsize,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        // SAFETY: Private output, scratch and the entropy callback have separate exclusive borrows.
        with_entropy(entropy, attempts.get(), work, |execution| unsafe {
            sys::TC_RSA_raw_private(
                &self.native(),
                span(self.private_exponent),
                span(representative),
                buffer(output),
                &workspace(scratch),
                execution,
            )
        })
    }
}
