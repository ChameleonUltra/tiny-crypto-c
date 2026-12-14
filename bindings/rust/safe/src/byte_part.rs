// SPDX-License-Identifier: GPL-2.0-or-later
use core::marker::PhantomData;
use tiny_crypto_c_sys::TC_bytes;

/// One borrowed component of a multipart input.
#[repr(transparent)]
pub struct BytePart<'a>(TC_bytes, PhantomData<&'a [u8]>);

// SAFETY: Moving the descriptor preserves the lifetime of its shared byte slice.
unsafe impl Send for BytePart<'_> {}
// SAFETY: Sharing the descriptor only permits immutable reads of the slice.
unsafe impl Sync for BytePart<'_> {}

impl<'a> BytePart<'a> {
    /// Borrow the component without copying its bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(crate::span(bytes), PhantomData)
    }

    /// Return the bytes carried by this part.
    #[cfg(any(tc_x509_message_input, tc_x509_store_snapshot))]
    pub fn as_bytes(&self) -> &'a [u8] {
        // SAFETY: The constructor borrows even an empty slice with a valid Rust pointer.
        unsafe { core::slice::from_raw_parts(self.0.data, self.0.length) }
    }

    #[cfg(any(
        tc_aes_siv_seal,
        tc_aes_siv_open,
        tc_hkdf_parts,
        tc_sskdf,
        tc_lds_hash_check,
        tc_x509_path,
        tc_x509_store_snapshot,
        tc_capability = "x509-ocsp-verify",
        tc_capability = "x509-signature-message",
        tc_capability = "x509-signature-native-message"
    ))]
    pub(crate) fn native_parts(parts: &[Self]) -> *const TC_bytes {
        parts.as_ptr().cast()
    }
}

impl<'a> From<&'a [u8]> for BytePart<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self::new(bytes)
    }
}
