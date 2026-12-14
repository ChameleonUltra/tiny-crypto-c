// SPDX-License-Identifier: GPL-2.0-or-later
//! Message authentication codes.

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_aes_cmac_verify
))]
pub mod cmac;
#[cfg(any(
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
pub mod des_cmac;

#[cfg(tc_hmac)]
pub mod hmac;

#[cfg(any(
    tc_iso9797_generate_oneshot,
    tc_iso9797_generate_stream,
    tc_iso9797_verify
))]
pub mod iso9797;

#[cfg(any(
    tc_capability = "kmac256-generate-oneshot",
    tc_capability = "kmac256-generate-stream",
    tc_capability = "kmac256-verify"
))]
pub mod kmac256;

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_verify,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_verify
))]
fn cmac_tag_length(length: usize, min: usize, max: usize, short: bool) -> Result<(), crate::Error> {
    let allowed = if short {
        (1..min).contains(&length)
    } else {
        (min..=max).contains(&length)
    };
    if allowed {
        Ok(())
    } else {
        Err(crate::Error::Argument)
    }
}

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_aes_cmac_verify,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
macro_rules! cmac_width {
    ($name:ident, $bytes:literal, $tag_bytes:literal, $oneshot:literal, $stream:literal, $verify:literal) => {
        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream, tc_capability = $verify))]
        /// Key for computing and verifying message authentication codes.
        pub type $name = Key<$bytes>;

        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream, tc_capability = $verify))]
        impl Key<$bytes> {
            /// Take ownership of the key bytes.
            pub fn new(bytes: [u8; $bytes]) -> Self {
                Self(bytes)
            }

            #[cfg(tc_capability = $oneshot)]
            /// Compute the full authentication tag for a message.
            pub fn authenticate(&self, message: &[u8]) -> Result<Tag, Error> {
                let mut tag = [0; $tag_bytes];
                self.authenticate_into(message, &mut tag)?;
                Ok(tag)
            }

            #[cfg(tc_capability = $oneshot)]
            /// Fill the output slice with a regular or truncated tag.
            pub fn authenticate_into(&self, message: &[u8], tag: &mut [u8]) -> Result<(), Error> {
                authenticate(&self.0, message, tag, false)
            }

            #[cfg(tc_capability = $oneshot)]
            /// Write a legacy tag shorter than `MIN_TAG_BYTES`.
            pub fn authenticate_short_into(
                &self,
                message: &[u8],
                tag: &mut [u8],
            ) -> Result<(), Error> {
                authenticate(&self.0, message, tag, true)
            }

            #[cfg(tc_capability = $stream)]
            /// Start a streaming authenticator under this key.
            pub fn authenticator(&self) -> Result<Authenticator, Error> {
                Authenticator::new(&self.0)
            }

            #[cfg(tc_capability = $verify)]
            /// Compare a regular or truncated tag in constant time.
            ///
            /// Returns `Error::Invalid` for a mismatch.
            pub fn verify(&self, message: &[u8], tag: &[u8]) -> Result<(), Error> {
                verify(&self.0, message, tag, false)
            }

            #[cfg(tc_capability = $verify)]
            /// Compare a legacy tag shorter than `MIN_TAG_BYTES` in constant time.
            pub fn verify_short(&self, message: &[u8], tag: &[u8]) -> Result<(), Error> {
                verify(&self.0, message, tag, true)
            }
        }
    };
}

#[cfg(any(
    tc_aes_cmac_generate_oneshot,
    tc_aes_cmac_generate_stream,
    tc_aes_cmac_verify,
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
use cmac_width;
