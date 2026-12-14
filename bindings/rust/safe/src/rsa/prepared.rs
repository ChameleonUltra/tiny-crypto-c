// SPDX-License-Identifier: GPL-2.0-or-later
use super::{public_key::PublicKey, workspace, WorkBudget, WorkspaceWord};
use crate::{status, Error};
use core::{marker::PhantomData, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

/// A public key with a cached Montgomery value for repeated verification.
pub struct PreparedPublicKey<'a, const N: usize> {
    setup: sys::TC_RSA_prepared_public_key,
    borrowed: PhantomData<(&'a [u8], &'a mut [WorkspaceWord])>,
}

impl<'a, const N: usize> PreparedPublicKey<'a, N> {
    // C enum signedness depends on the target ABI.
    #[allow(clippy::unnecessary_cast)]
    const fn prepare_requirements() -> (usize, usize, u32) {
        match N {
            128 => (
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_1024_CACHE_WORDS as usize,
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_1024_WORKSPACE_WORDS as usize,
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_1024_WORK as u32,
            ),
            256 => (
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_2048_CACHE_WORDS as usize,
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_2048_WORKSPACE_WORDS as usize,
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_2048_WORK as u32,
            ),
            384 => (
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_3072_CACHE_WORDS as usize,
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_3072_WORKSPACE_WORDS as usize,
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_3072_WORK as u32,
            ),
            512 => (
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_4096_CACHE_WORDS as usize,
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_4096_WORKSPACE_WORDS as usize,
                sys::tc_rust_rsa_prepare_values_TC_RSA_PREPARE_4096_WORK as u32,
            ),
            _ => panic!("unsupported RSA modulus size"),
        }
    }

    /// Words held in the cache until this key is dropped.
    pub const fn cache_words() -> usize {
        Self::prepare_requirements().0
    }

    /// Temporary scratch limbs needed to populate the cache.
    pub const fn prepare_workspace_words() -> usize {
        Self::prepare_requirements().1
    }

    /// Work units charged to populate the cache.
    pub const fn prepare_work() -> u32 {
        Self::prepare_requirements().2
    }

    /// Work for one public exponentiation using the populated cache.
    /// Use the verifier's `verify_prepared_work` to include padding checks.
    pub fn public_work(&self) -> u32 {
        // SAFETY: The prepared setup retains its borrowed key and cache for this query.
        unsafe { sys::TC_RSA_prepared_public_work(self.native()) }
    }

    /// Cache the key's public Montgomery value. The cache and key bytes remain
    /// borrowed for verification. Temporary scratch is reusable after this call.
    pub fn prepare(
        key: &PublicKey<'a, N>,
        cache: &'a mut [WorkspaceWord],
        scratch: &mut [WorkspaceWord],
        work: &mut WorkBudget,
    ) -> Result<Self, Error> {
        let mut setup = MaybeUninit::zeroed();
        // SAFETY: The key and cache borrows outlive the setup and scratch is separate.
        status(unsafe {
            sys::TC_RSA_prepare_public_key(
                setup.as_mut_ptr(),
                &key.native(),
                &workspace(cache),
                &workspace(scratch),
                &mut work.0,
            )
        })?;
        // C copies the descriptors, which point to the borrowed buffers.
        Ok(Self {
            // SAFETY: Preparation succeeded and wrote the cache descriptor.
            setup: unsafe { setup.assume_init() },
            borrowed: PhantomData,
        })
    }

    pub(super) fn native(&self) -> &sys::TC_RSA_prepared_public_key {
        &self.setup
    }
}

impl<const N: usize> Drop for PreparedPublicKey<'_, N> {
    fn drop(&mut self) {
        // SAFETY: Drop still owns the cache borrow referenced by this setup.
        unsafe { sys::TC_RSA_prepared_public_key_clear(&mut self.setup) };
    }
}
