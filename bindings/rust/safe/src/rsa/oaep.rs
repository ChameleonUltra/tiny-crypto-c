// SPDX-License-Identifier: GPL-2.0-or-later
//! RSA-OAEP encryption and decryption with independently selected hashes.
//!
//! The label is borrowed during the operation. Use an empty slice when the
//! protocol has no label. Decryption publishes plaintext only after all OAEP
//! checks succeed.

#![cfg_attr(
    any(feature = "rsa2048-oaep-encrypt-sha256-mgf1-sha256", feature = "full"),
    doc = r#"
```no_run
use tiny_crypto_rust::{
    rsa::{oaep::{Oaep, Sha256}, rsa2048::PublicKey, WorkBudget},
    Entropy, Error,
};

fn encrypt(
    key: &PublicKey<'_>,
    message: &[u8],
    label: &[u8],
    entropy: &mut impl Entropy,
) -> Result<[u8; 256], Error> {
    type Cipher = Oaep<256, Sha256, Sha256>;
    let mut ciphertext = [0; 256];
    let mut scratch = [0; Cipher::encrypt_workspace_words()];
    let mut work = WorkBudget::new(Cipher::encrypt_work(key, label)?);
    Cipher::encrypt(key, message, label, &mut ciphertext, &mut scratch, &mut work, entropy)?;
    Ok(ciphertext)
}
```
"#
)]
#![cfg_attr(
    any(feature = "rsa2048-oaep-decrypt-sha256-mgf1-sha256", feature = "full"),
    doc = r#"
```no_run
use core::num::NonZeroUsize;
use tiny_crypto_rust::{
    rsa::{
        oaep::{DecryptionOptions, Oaep, Sha256},
        rsa2048::PrivateKeyComponents,
        Blinding, WorkBudget,
    },
    Entropy, Error,
};

fn decrypt<'out>(
    key: &PrivateKeyComponents<'_>,
    ciphertext: &[u8; 256],
    label: &[u8],
    plaintext: &'out mut [u8],
    entropy: &mut impl Entropy,
) -> Result<&'out mut [u8], Error> {
    type Cipher = Oaep<256, Sha256, Sha256>;
    let attempts = NonZeroUsize::new(4).unwrap();
    let mut work = WorkBudget::new(Cipher::decrypt_work(key, label, attempts)?);
    let mut scratch = [0; Cipher::decrypt_workspace_words()];
    let options = DecryptionOptions::new(label, Blinding::new(entropy, attempts));
    Cipher::decrypt(key, ciphertext, plaintext, &mut scratch, &mut work, options)
}
```
"#
)]

use super::{padding_hash::Hash, workspace, WorkBudget, WorkspaceWord};
use crate::{buffer, span, Entropy, Error};
use core::marker::PhantomData;
use tiny_crypto_c_sys as sys;

#[cfg(tc_rsa_decrypt_oaep)]
use {super::Blinding, core::num::NonZeroUsize};

pub use super::padding_hash::{Sha1, Sha224, Sha256, Sha384, Sha512};

/// An OAEP parameter set with a modulus size in bytes.
///
/// `H` identifies the message hash and `M` identifies the MGF1 hash.
pub struct Oaep<const N: usize, H, M>(PhantomData<(H, M)>);

fn checked_work(cost: u32) -> Result<u32, Error> {
    match cost {
        0 => Err(Error::Limit),
        cost => Ok(cost),
    }
}

/// Protocol label and blinding parameters for one decryption.
#[cfg(tc_rsa_decrypt_oaep)]
pub struct DecryptionOptions<'label, 'entropy, R> {
    label: &'label [u8],
    blinding: Blinding<'entropy, R>,
}

#[cfg(tc_rsa_decrypt_oaep)]
impl<'label, 'entropy, R: Entropy> DecryptionOptions<'label, 'entropy, R> {
    /// Borrow the label and the entropy source used for blinding.
    pub const fn new(label: &'label [u8], blinding: Blinding<'entropy, R>) -> Self {
        Self { label, blinding }
    }
}

#[cfg(tc_rsa_decrypt_oaep)]
fn decrypt_with_native_key<'out>(
    key: &sys::TC_RSA_private_key,
    options: &sys::TC_RSA_oaep_options,
    ciphertext: &[u8],
    plaintext: &'out mut [u8],
    scratch: &mut [WorkspaceWord],
    work: &mut WorkBudget,
    blinding: Blinding<'_, impl Entropy>,
) -> Result<&'out mut [u8], Error> {
    let mut written = 0;
    // SAFETY: The synchronous blinding callback and writable output have disjoint storage.
    blinding.execute(work, |execution| unsafe {
        sys::TC_RSA_decrypt_oaep(
            key,
            options,
            span(ciphertext),
            buffer(plaintext),
            &mut written,
            &workspace(scratch),
            execution,
        )
    })?;
    plaintext.get_mut(..written).ok_or(Error::NativeFailure)
}

macro_rules! oaep_operation {
    (encrypt, $module:ident, $width:ident, $words:ident) => {
        /// Scratch limbs required for encryption.
        pub const fn encrypt_workspace_words() -> usize {
            sys::$words as usize
        }

        /// Budget for seed generation, the label, and public exponentiation.
        pub fn encrypt_work(
            key: &super::$module::PublicKey<'_>,
            label: &[u8],
        ) -> Result<u32, Error> {
            // SAFETY: The public key and label spans stay borrowed during this sizing query.
            checked_work(unsafe {
                sys::TC_RSA_encrypt_oaep_work(&key.native(), &Self::options(label))
            })
        }

        /// Encrypt a message of up to [Self::MAX_MESSAGE_BYTES] bytes.
        pub fn encrypt(
            key: &super::$module::PublicKey<'_>,
            plaintext: &[u8],
            label: &[u8],
            ciphertext: &mut [u8; sys::$width as usize],
            scratch: &mut [WorkspaceWord],
            work: &mut WorkBudget,
            entropy: &mut impl Entropy,
        ) -> Result<(), Error> {
            let options = Self::options(label);
            // SAFETY: The callback outlives encryption and the ciphertext cannot alias its inputs.
            crate::execution::with_entropy(entropy, 1, work, |execution| unsafe {
                sys::TC_RSA_encrypt_oaep(
                    &key.native(),
                    &options,
                    span(plaintext),
                    buffer(ciphertext),
                    &workspace(scratch),
                    execution,
                )
            })
        }
    };
    (decrypt, $module:ident, $width:ident, $words:ident) => {
        /// Budget for full-width decryption and all allowed blinding attempts.
        pub fn decrypt_work(
            key: &super::$module::PrivateKeyComponents<'_>,
            label: &[u8],
            attempts: NonZeroUsize,
        ) -> Result<u32, Error> {
            Self::private_work(&key.native(), label, attempts)
        }

        /// Decrypt into caller-owned storage and return the initialized prefix.
        ///
        /// The plaintext buffer must have room for [Self::MAX_MESSAGE_BYTES].
        pub fn decrypt<'out>(
            key: &super::$module::PrivateKeyComponents<'_>,
            ciphertext: &[u8; sys::$width as usize],
            plaintext: &'out mut [u8],
            scratch: &mut [WorkspaceWord],
            work: &mut WorkBudget,
            options: DecryptionOptions<'_, '_, impl Entropy>,
        ) -> Result<&'out mut [u8], Error> {
            decrypt_with_native_key(
                &key.native(),
                &Self::options(options.label),
                ciphertext,
                plaintext,
                scratch,
                work,
                options.blinding,
            )
        }
    };
    (decrypt_crt, $module:ident, $width:ident, $words:ident) => {
        /// Budget for CRT decryption and all allowed blinding attempts.
        pub fn decrypt_crt_work(
            key: &super::$module::PrivateKeyComponents<'_>,
            crt: super::CrtValues<'_>,
            label: &[u8],
            attempts: NonZeroUsize,
        ) -> Result<u32, Error> {
            key.with_crt(crt, |key| Self::private_work(key, label, attempts))
        }

        /// Decrypt with validated CRT values and return the initialized prefix.
        ///
        /// The plaintext buffer must have room for [Self::MAX_MESSAGE_BYTES].
        pub fn decrypt_with_crt<'out>(
            key: &super::$module::PrivateKeyComponents<'_>,
            crt: super::CrtValues<'_>,
            ciphertext: &[u8; sys::$width as usize],
            plaintext: &'out mut [u8],
            scratch: &mut [WorkspaceWord],
            work: &mut WorkBudget,
            options: DecryptionOptions<'_, '_, impl Entropy>,
        ) -> Result<&'out mut [u8], Error> {
            key.with_crt(crt, |key| {
                decrypt_with_native_key(
                    key,
                    &Self::options(options.label),
                    ciphertext,
                    plaintext,
                    scratch,
                    work,
                    options.blinding,
                )
            })
        }
    };
}

macro_rules! oaep_profiles {
    ($(($test:ident, $module:ident, $width:ident, $hash:ident, $overhead:ident, $mgf:ident,
       $words:ident, [$($operation:ident),+], [$($private:ident)?])),+ $(,)?) => {
        $(
            impl Oaep<{ sys::$width as usize }, $hash, $mgf> {
                /// Largest plaintext that fits the modulus and message hash.
                pub const MAX_MESSAGE_BYTES: usize = sys::$width as usize - sys::$overhead as usize;

                /// Work for OAEP encoding or decoding, including both masks and the label.
                /// The encryption and decryption budgets already include this cost.
                /// Returns `Error::Limit` if the cost exceeds the work counter.
                pub fn padding_work(label: &[u8]) -> Result<u32, Error> {
                    // SAFETY: The label remains readable and the width is the selected modulus size.
                    checked_work(unsafe {
                        sys::TC_RSA_oaep_work(&Self::options(label), sys::$width as usize)
                    })
                }

                fn options(label: &[u8]) -> sys::TC_RSA_oaep_options {
                    sys::TC_RSA_oaep_options {
                        hash: <$hash as Hash>::ID,
                        mgf_hash: <$mgf as Hash>::ID,
                        label: span(label),
                    }
                }

                $(
                    /// Scratch limbs required for decryption.
                    pub const fn decrypt_workspace_words() -> usize {
                        sys::$private as usize
                    }

                    fn private_work(
                        key: &sys::TC_RSA_private_key,
                        label: &[u8],
                        attempts: NonZeroUsize,
                    ) -> Result<u32, Error> {
                        // SAFETY: The key and label descriptors are borrowed only while computing work.
                        checked_work(unsafe {
                            sys::TC_RSA_decrypt_oaep_work(key, &Self::options(label), attempts.get())
                        })
                    }
                )?

                $(oaep_operation!($operation, $module, $width, $words);)+
            }
        )+
    };
}

include!(concat!(env!("OUT_DIR"), "/oaep_profiles.rs"));
