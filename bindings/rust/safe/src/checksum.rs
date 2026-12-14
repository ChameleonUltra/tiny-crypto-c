// SPDX-License-Identifier: GPL-2.0-or-later
//! Checksums for detecting transmission errors.

use crate::{span, status, Error};

macro_rules! checksum {
    ($name:ident, $bits:ty, $initial:expr, $xor:expr, $update:ident, $doc:literal) => {
        #[doc = $doc]
        pub struct $name($bits);

        impl $name {
            /// Start a checksum with this variant's initial register value.
            pub const fn new() -> Self {
                Self($initial)
            }

            /// Add the next bytes of the message.
            ///
            /// Call this in message order. The checksum can be updated with
            /// any number of chunks before [`finalize`](Self::finalize).
            pub fn update(&mut self, input: &[u8]) -> Result<(), Error> {
                // SAFETY: The checksum register and input borrow are disjoint.
                status(unsafe { tiny_crypto_c_sys::$update(&mut self.0, span(input)) })
            }

            /// Finish the message and return the checksum as an integer.
            pub const fn finalize(self) -> $bits {
                self.0 ^ $xor
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

#[cfg(tc_capability = "crc16")]
checksum!(
    CrcA,
    u16,
    0x6363,
    0,
    TC_CRC16_update,
    "CRC-A checksum used by ISO/IEC 14443-A. The result is returned as a 16-bit integer."
);
#[cfg(tc_capability = "crc16")]
checksum!(
    CrcB,
    u16,
    0xffff,
    0xffff,
    TC_CRC16_update,
    "CRC-B checksum used by ISO/IEC 14443-B. The result is returned as a 16-bit integer."
);
#[cfg(tc_capability = "crc32")]
checksum!(
    Crc32,
    u32,
    0xffffffff,
    0xffffffff,
    TC_CRC32_update,
    "CRC-32 checksum with the standard reflected register and final XOR."
);
#[cfg(tc_capability = "crc32")]
checksum!(
    DesfireCrc32,
    u32,
    0xffffffff,
    0,
    TC_CRC32_update,
    "DESFire CRC-32 variant, which omits the final XOR."
);
