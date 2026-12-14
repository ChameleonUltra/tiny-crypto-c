// SPDX-License-Identifier: GPL-2.0-or-later
use crate::{span, Error};
use tiny_crypto_c_sys as sys;

/// Validated, borrowed RSA modulus and public exponent.
pub struct PublicKey<'key, const N: usize> {
    modulus: &'key [u8; N],
    exponent: &'key [u8],
}

impl<'key, const N: usize> PublicKey<'key, N> {
    /// Borrow a big-endian modulus and minimally encoded public exponent.
    pub fn from_components(modulus: &'key [u8; N], exponent: &'key [u8]) -> Result<Self, Error> {
        let key = Self { modulus, exponent };
        if key.public_work() == 0 {
            return Err(Error::Invalid);
        }
        Ok(key)
    }

    pub(super) fn native(&self) -> sys::TC_RSA_public_key {
        sys::TC_RSA_public_key {
            modulus: span(self.modulus),
            exponent: span(self.exponent),
        }
    }

    pub(super) fn public_work(&self) -> u32 {
        // SAFETY: The public components remain borrowed while the query reads their descriptor.
        unsafe { sys::TC_RSA_public_work(&self.native()) }
    }
}
