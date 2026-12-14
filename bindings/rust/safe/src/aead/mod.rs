// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticated encryption with detached authentication tags.

#[cfg(any(
    tc_aes_ccm_seal,
    tc_aes_ccm_open,
    tc_aes_eax_seal,
    tc_aes_eax_open,
    tc_aes_gcm_seal_oneshot,
    tc_aes_gcm_seal_stream,
    tc_aes_gcm_open
))]
macro_rules! define_tag_length {
    ($(#[$doc:meta])* $classify:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct TagLength {
            bytes: u8,
            short: bool,
        }

        impl TagLength {
            /// Use all 16 authentication tag bytes.
            pub const FULL: Self = Self { bytes: 16, short: false };

            /// The encoded length in bytes.
            pub fn bytes(self) -> usize {
                usize::from(self.bytes)
            }

            fn is_short(self) -> bool {
                self.short
            }
        }

        impl TryFrom<usize> for TagLength {
            type Error = crate::Error;

            fn try_from(length: usize) -> Result<Self, Self::Error> {
                // SAFETY: The classifier takes a byte count by value, including invalid lengths.
                let class = unsafe { tiny_crypto_c_sys::$classify(length) };
                if class < 0 {
                    return Err(crate::Error::Argument);
                }
                let bytes = u8::try_from(length).map_err(|_| crate::Error::Argument)?;
                Ok(Self { bytes, short: class == 1 })
            }
        }
    };
}

#[cfg(any(tc_aes_ccm_seal, tc_aes_ccm_open))]
pub mod ccm;
#[cfg(any(tc_aes_eax_seal, tc_aes_eax_open))]
pub mod eax;
#[cfg(any(tc_aes_eax_prime_seal, tc_aes_eax_prime_open))]
pub mod eax_prime;
#[cfg(any(tc_aes_gcm_seal_oneshot, tc_aes_gcm_seal_stream, tc_aes_gcm_open,))]
pub mod gcm;
#[cfg(any(tc_aes_siv_seal, tc_aes_siv_open))]
pub mod siv;

struct KeyMaterial<const N: usize>([u8; N]);

impl<const N: usize> KeyMaterial<N> {
    fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> Drop for KeyMaterial<N> {
    fn drop(&mut self) {
        // SAFETY: This object owns its writable key bytes.
        unsafe { tiny_crypto_c_sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}
