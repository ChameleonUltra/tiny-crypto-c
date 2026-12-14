// SPDX-License-Identifier: GPL-2.0-or-later
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Storage for `N` borrowed object identifiers.
pub struct OidWorkspace<const N: usize> {
    pub(super) slots: [MaybeUninit<sys::TC_bytes>; N],
}

impl<const N: usize> OidWorkspace<N> {
    /// Initialize the buffer for checking distinct object identifiers.
    pub const fn new() -> Self {
        Self {
            slots: [const { MaybeUninit::uninit() }; N],
        }
    }
}

impl<const N: usize> Default for OidWorkspace<N> {
    fn default() -> Self {
        Self::new()
    }
}
