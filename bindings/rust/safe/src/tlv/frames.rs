// SPDX-License-Identifier: GPL-2.0-or-later
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

/// Caller-owned scratch with space for `N` open constructed elements.
///
/// One frame per allowed level of nesting suffices. Zero-capacity scratch can
/// decode primitive elements. Use `size_of::<Frames<N>>()` to budget storage.
pub struct Frames<const N: usize> {
    raw: [MaybeUninit<ffi::TC_TLV_frame>; N],
}

impl<const N: usize> Frames<N> {
    /// Create an empty traversal stack of the selected capacity.
    pub const fn new() -> Self {
        Self {
            raw: [const { MaybeUninit::uninit() }; N],
        }
    }

    pub(crate) fn native(&mut self) -> ffi::TC_TLV_frames {
        ffi::TC_TLV_frames {
            data: self.raw.as_mut_ptr().cast(),
            capacity: N,
        }
    }
}

impl<const N: usize> Default for Frames<N> {
    fn default() -> Self {
        Self::new()
    }
}
