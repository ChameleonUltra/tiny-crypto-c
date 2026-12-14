// SPDX-License-Identifier: GPL-2.0-or-later
//! RSA operations with explicit work limits and caller-owned scratch.
//! Select operations and modulus widths independently.

#![cfg_attr(
    tc_capability = "rsa2048-raw-public",
    doc = r#"
```no_run
use tiny_crypto_rust::{
    rsa::{rsa2048::PublicKey, WorkBudget, WorkspaceWord},
    Error,
};

fn apply(
    modulus: &[u8; 256],
    exponent: &[u8],
    input: &[u8; 256],
    output: &mut [u8; 256],
    scratch: &mut [WorkspaceWord],
) -> Result<(), Error> {
    let key = PublicKey::from_components(modulus, exponent)?;
    let mut budget = WorkBudget::new(key.raw_work());
    key.apply_raw(input, output, scratch, &mut budget)
}
```
"#
)]
#![cfg_attr(
    tc_capability = "rsa2048-pkcs1v15-encode-sha256",
    doc = r#"
```
use tiny_crypto_rust::rsa::{rsa2048::pkcs1v15::Sha256, WorkBudget};

fn encode_digest(digest: &[u8; 32]) -> Result<[u8; 256], tiny_crypto_rust::Error> {
    let mut representative = [0; 256];
    let mut budget = WorkBudget::new(Sha256::encode_work());
    Sha256::encode(digest, &mut representative, &mut budget)?;
    Ok(representative)
}
```
"#
)]
#![cfg_attr(
    tc_capability = "rsa2048-pkcs1v15-verify-prepared-sha256",
    doc = r#"
```no_run
use tiny_crypto_rust::{rsa::{rsa2048::{pkcs1v15::Sha256, PreparedPublicKey, PublicKey}, WorkBudget}, Error};

fn verify(
    modulus: &[u8; 256],
    exponent: &[u8],
    digest: &[u8; 32],
    signature: &[u8; 256],
) -> Result<(), Error> {
    let key = PublicKey::from_components(modulus, exponent)?;
    let mut cache = [0; PreparedPublicKey::cache_words()];
    let mut scratch = [0; Sha256::verify_workspace_words()];
    let mut budget = WorkBudget::new(PreparedPublicKey::prepare_work());
    let prepared = PreparedPublicKey::prepare(&key, &mut cache, &mut scratch, &mut budget)?;
    let mut budget = WorkBudget::new(Sha256::verify_prepared_work(&prepared));
    Sha256::verify_prepared(&prepared, digest, signature, &mut scratch, &mut budget)
}
```

```compile_fail,E0506
use tiny_crypto_rust::rsa::{rsa2048::{PreparedPublicKey, PublicKey}, WorkBudget};

fn overwrite(key: &PublicKey<'_>) {
    let mut cache = [0; PreparedPublicKey::cache_words()];
    let mut scratch = [0; PreparedPublicKey::prepare_workspace_words()];
    let mut budget = WorkBudget::new(PreparedPublicKey::prepare_work());
    let prepared = PreparedPublicKey::prepare(key, &mut cache, &mut scratch, &mut budget).unwrap();
    cache[0] = 0;
    drop(prepared);
}
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "rsa2048-pkcs1v15-verify-sha256",
        tc_capability = "rsa4096-raw-public",
        not(tc_capability = "rsa2048-raw-public")
    ),
    doc = r#"
```compile_fail,E0599
use tiny_crypto_rust::rsa::rsa2048::PublicKey;

let _ = PublicKey::raw_workspace_words();
```
"#
)]
#![cfg_attr(
    tc_capability = "rsa2048-raw-private",
    doc = r#"
```no_run
use core::num::NonZeroUsize;
use tiny_crypto_rust::{rsa::{rsa2048::RawPrivateKey, WorkBudget}, Entropy, Error};

fn apply(
    key: &RawPrivateKey<'_>,
    input: &[u8; 256],
    output: &mut [u8; 256],
    attempts: NonZeroUsize,
    entropy: &mut impl Entropy,
) -> Result<(), Error> {
    let mut scratch = [0; RawPrivateKey::raw_workspace_words()];
    let mut budget = WorkBudget::new(key.raw_work(attempts)?);
    key.apply_raw(input, output, &mut scratch, &mut budget, attempts, entropy)
}
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "rsa2048-raw-private",
        tc_capability = "rsa3072-raw-public",
        not(tc_capability = "rsa3072-raw-private")
    ),
    doc = r#"
```compile_fail,E0432
use tiny_crypto_rust::rsa::rsa3072::RawPrivateKey;
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "rsa2048-derive-crt",
        tc_capability = "rsa2048-validate-crt"
    ),
    doc = r#"
```
use tiny_crypto_rust::{rsa::{rsa2048::{CrtComponents, PrivateKeyComponents}, WorkBudget}, Error};

fn prepare_crt(key: &PrivateKeyComponents<'_>) -> Result<CrtComponents, Error> {
    let mut output = CrtComponents::new();
    let mut scratch = [0; PrivateKeyComponents::crt_workspace_words()];
    let mut work = WorkBudget::new(PrivateKeyComponents::derive_crt_work());
    key.derive_crt(&mut output, &mut scratch, &mut work)?;
    let mut work = WorkBudget::new(PrivateKeyComponents::validate_crt_work());
    key.validate_crt(output.as_values(), &mut scratch, &mut work)?;
    Ok(output)
}
```
"#
)]
#![cfg_attr(
    tc_capability = "rsa2048-pkcs1v15-sign-sha256",
    doc = r#"
```no_run
use core::num::NonZeroUsize;
use tiny_crypto_rust::{
    rsa::{rsa2048::{pkcs1v15::Sha256, PrivateKeyComponents}, Blinding, WorkBudget},
    Entropy, Error,
};

fn sign_digest(
    key: &PrivateKeyComponents<'_>,
    digest: &[u8; 32],
    entropy: &mut impl Entropy,
) -> Result<[u8; 256], Error> {
    let attempts = NonZeroUsize::new(4).unwrap();
    let mut scratch = [0; Sha256::signing_workspace_words()];
    let mut budget = WorkBudget::new(Sha256::signing_work(key, attempts)?);
    let mut signature = [0; 256];
    Sha256::sign(
        key, digest, &mut signature, &mut scratch, &mut budget, Blinding::new(entropy, attempts),
    )?;
    Ok(signature)
}
```
"#
)]

use tiny_crypto_c_sys as sys;

#[cfg(tc_rsa_key_components)]
mod key_components;
#[cfg(any(tc_rsa_encrypt_oaep, tc_rsa_decrypt_oaep))]
pub mod oaep;
#[cfg(any(
    tc_rsa_encode_pss,
    tc_rsa_verify_pss,
    tc_rsa_prepare_pss,
    tc_rsa_sign_pss,
    tc_rsa_encrypt_oaep,
    tc_rsa_decrypt_oaep
))]
mod padding_hash;
#[cfg(any(
    tc_rsa_encode_pss,
    tc_rsa_verify_pss,
    tc_rsa_prepare_pss,
    tc_rsa_sign_pss
))]
pub mod pss;

#[cfg(any(tc_rsa_sign_v15, tc_rsa_sign_pss, tc_rsa_decrypt_oaep))]
mod signing;
#[cfg(any(tc_rsa_sign_v15, tc_rsa_sign_pss, tc_rsa_decrypt_oaep))]
pub use signing::Blinding;

#[cfg(tc_rsa_keygen)]
mod keygen;
#[cfg(any(tc_rsa_prepare_v15, tc_rsa_prepare_pss))]
mod prepared;
#[cfg(any(
    tc_rsa_raw_public,
    tc_rsa_verify_v15,
    tc_rsa_verify_pss,
    tc_rsa_prepare_pss,
    tc_rsa_encrypt_oaep
))]
mod public_key;
#[cfg(tc_rsa_raw_private)]
mod raw_private;

pub use crate::execution::WorkBudget;
#[cfg(any(
    tc_rsa_keygen,
    tc_rsa_raw_private,
    tc_rsa_validate_key,
    tc_rsa_sign_v15,
    tc_rsa_sign_pss,
    tc_rsa_encrypt_oaep,
    tc_rsa_decrypt_oaep
))]
pub use crate::execution::{Entropy, EntropyError};
#[cfg(tc_rsa_keygen)]
pub use keygen::{GenerationLimits, Generator, KeyParts, Progress};

#[cfg(tc_rsa_keygen)]
use crate::Error;

#[cfg(any(
    tc_rsa_validate_crt,
    tc_rsa_derive_crt,
    tc_rsa_sign_v15_crt,
    tc_rsa_sign_pss_crt,
    tc_rsa_decrypt_oaep_crt
))]
pub use key_components::CrtValues;
#[cfg(tc_rsa_validate_key)]
pub use key_components::{ExponentPolicy, VALIDATION_ROUNDS};

/// Limb type for the selected native RSA arithmetic.
pub type WorkspaceWord = sys::TC_RSA_word;

/// Check whether the native build includes this modulus width in bits.
///
/// Available operations can differ between enabled widths.
pub fn modulus_supported(bits: usize) -> bool {
    // SAFETY: The native query accepts any bit count.
    unsafe { sys::TC_RSA_modulus_supported(bits) != 0 }
}

#[cfg(tc_rsa_validate_key)]
/// Check a big-endian public exponent against FIPS 186-5, Appendix A.1.1.
///
/// Leading zeros are ignored. The exponent must be odd and strictly between
/// 2^16 and 2^256. This checks only the exponent, leaving key validation to
/// `PrivateKeyComponents::validate`.
pub fn exponent_in_fips_range(exponent: &[u8]) -> bool {
    // SAFETY: The native query reads the borrowed bytes only during the call.
    unsafe { sys::TC_RSA_exponent_in_fips_range(crate::span(exponent)) != 0 }
}

#[cfg(any(
    tc_rsa_keygen,
    tc_rsa_raw_public,
    tc_rsa_raw_private,
    tc_rsa_key_components,
    tc_rsa_verify_v15,
    tc_rsa_verify_pss,
    tc_rsa_prepare_pss,
    tc_rsa_encrypt_oaep,
    tc_rsa_decrypt_oaep
))]
fn workspace(words: &mut [WorkspaceWord]) -> sys::TC_RSA_workspace {
    sys::TC_RSA_workspace {
        words: words.as_mut_ptr(),
        capacity: words.len(),
    }
}

#[cfg(tc_rsa_raw_public)]
macro_rules! raw_public {
    ($modulus:literal, $words:path) => {
        impl super::public_key::PublicKey<'_, $modulus> {
            /// Scratch limbs needed for [Self::apply_raw].
            pub const fn raw_workspace_words() -> usize {
                $words as usize
            }

            /// Work units charged by one raw public operation.
            pub fn raw_work(&self) -> u32 {
                self.public_work()
            }

            /// Apply the RSA public exponent to one modulus-width big-endian integer.
            /// The integer must be less than the modulus. The caller is responsible
            /// for encoding or checking the result according to the protocol.
            pub fn apply_raw(
                &self,
                representative: &[u8; $modulus],
                output: &mut [u8; $modulus],
                scratch: &mut [WorkspaceWord],
                work: &mut WorkBudget,
            ) -> Result<(), crate::Error> {
                // SAFETY: The sized output and workspace are separate from the key and raw input.
                crate::status(unsafe {
                    sys::TC_RSA_raw_public(
                        &self.native(),
                        crate::span(representative),
                        crate::buffer(output),
                        &workspace(scratch),
                        &mut work.0,
                    )
                })
            }
        }
    };
}

#[cfg(any(tc_rsa_encode_v15, tc_rsa_verify_v15, tc_rsa_sign_v15))]
macro_rules! pkcs1v15_digest {
    ($encode:literal, $verify:literal, $prepared:literal, $sign:literal, $sign_crt:literal,
     $name:ident, $hash:ident, $digest_bytes:literal, $modulus:literal, $verify_words:path, $sign_words:path) => {
        #[doc = concat!("PKCS #1 v1.5 with ", stringify!($name), ".")]
        #[cfg(any(tc_capability = $encode, tc_capability = $verify, tc_capability = $prepared, tc_capability = $sign, tc_capability = $sign_crt))]
        pub struct $name;

        #[cfg(any(tc_capability = $encode, tc_capability = $verify, tc_capability = $prepared, tc_capability = $sign, tc_capability = $sign_crt))]
        impl $name {
            fn options() -> sys::TC_RSA_v15_options {
                sys::TC_RSA_v15_options { hash: sys::$hash }
            }

            /// Work units for encoding one representative.
            #[cfg(tc_capability = $encode)]
            pub fn encode_work() -> u32 {
                // SAFETY: The module pairs its digest options with the configured modulus width.
                unsafe { sys::TC_RSA_encode_v15_work(&Self::options(), $modulus) }
            }

            /// Encode a precomputed digest into a modulus-width representative.
            #[cfg(tc_capability = $encode)]
            pub fn encode(
                digest: &[u8; $digest_bytes],
                output: &mut [u8; $modulus],
                work: &mut WorkBudget,
            ) -> Result<(), Error> {
                // SAFETY: The encoding destination cannot overlap the input digest.
                crate::status(unsafe {
                    sys::TC_RSA_encode_v15_digest(
                        &Self::options(),
                        crate::span(digest),
                        crate::buffer(output),
                        &mut work.0,
                    )
                })
            }

            /// Scratch limbs required for verification.
            #[cfg(any(tc_capability = $verify, tc_capability = $prepared))]
            pub const fn verify_workspace_words() -> usize {
                $verify_words as usize
            }

            /// Work budget for verification using an unprepared key.
            #[cfg(tc_capability = $verify)]
            pub fn verify_work(key: &super::PublicKey<'_>) -> u32 {
                // SAFETY: The temporary key descriptor borrows live public components during sizing.
                unsafe { sys::TC_RSA_verify_v15_work(&key.native(), &Self::options()) }
            }

            /// Verify a signature over a precomputed digest.
            #[cfg(tc_capability = $verify)]
            pub fn verify(
                key: &super::PublicKey<'_>,
                digest: &[u8; $digest_bytes],
                signature: &[u8; $modulus],
                scratch: &mut [crate::rsa::WorkspaceWord],
                work: &mut WorkBudget,
            ) -> Result<(), Error> {
                // SAFETY: The digest, signature and public key are separate from the writable workspace.
                crate::status(unsafe {
                    sys::TC_RSA_verify_v15_digest(
                        &key.native(),
                        &Self::options(),
                        crate::span(digest),
                        crate::span(signature),
                        &crate::rsa::workspace(scratch),
                        &mut work.0,
                    )
                })
            }

            /// Work budget for verification using a prepared key.
            #[cfg(tc_capability = $prepared)]
            pub fn verify_prepared_work(key: &super::PreparedPublicKey<'_>) -> u32 {
                // SAFETY: The prepared key keeps its cache live throughout the work query.
                unsafe { sys::TC_RSA_verify_v15_prepared_work(key.native(), &Self::options()) }
            }

            /// Verify a signature over a precomputed digest using the cached public key.
            #[cfg(tc_capability = $prepared)]
            pub fn verify_prepared(
                key: &super::PreparedPublicKey<'_>,
                digest: &[u8; $digest_bytes],
                signature: &[u8; $modulus],
                scratch: &mut [crate::rsa::WorkspaceWord],
                work: &mut WorkBudget,
            ) -> Result<(), Error> {
                // SAFETY: The live cache and borrowed signature stay separate from verification scratch.
                crate::status(unsafe {
                    sys::TC_RSA_verify_v15_prepared(
                        key.native(),
                        &Self::options(),
                        crate::span(digest),
                        crate::span(signature),
                        &crate::rsa::workspace(scratch),
                        &mut work.0,
                    )
                })
            }

            /// Scratch limbs required for signing.
            #[cfg(any(tc_capability = $sign, tc_capability = $sign_crt))]
            pub const fn signing_workspace_words() -> usize {
                $sign_words as usize
            }

            /// Budget for full-width signing and all permitted blinding attempts.
            #[cfg(tc_capability = $sign)]
            pub fn signing_work(
                key: &super::PrivateKeyComponents<'_>,
                attempts: core::num::NonZeroUsize,
            ) -> Result<u32, Error> {
                crate::rsa::signing::v15_work(&key.native(), &Self::options(), attempts)
            }

            /// Sign a precomputed digest using a validated full-width key.
            #[cfg(tc_capability = $sign)]
            pub fn sign(
                key: &super::PrivateKeyComponents<'_>,
                digest: &[u8; $digest_bytes],
                signature: &mut [u8; $modulus],
                scratch: &mut [crate::rsa::WorkspaceWord],
                work: &mut WorkBudget,
                blinding: crate::rsa::Blinding<'_, impl crate::Entropy>,
            ) -> Result<(), Error> {
                crate::rsa::signing::sign_v15(&key.native(), &Self::options(), digest, signature, scratch, work, blinding)
            }

            /// Budget for signing with validated CRT values and all blinding attempts.
            #[cfg(tc_capability = $sign_crt)]
            pub fn signing_crt_work(
                key: &super::PrivateKeyComponents<'_>,
                crt: crate::rsa::CrtValues<'_>,
                attempts: core::num::NonZeroUsize,
            ) -> Result<u32, Error> {
                key.with_crt(crt, |key| crate::rsa::signing::v15_work(key, &Self::options(), attempts))
            }

            /// Sign a precomputed digest using validated CRT values for the key.
            #[cfg(tc_capability = $sign_crt)]
            pub fn sign_with_crt(
                key: &super::PrivateKeyComponents<'_>,
                crt: crate::rsa::CrtValues<'_>,
                digest: &[u8; $digest_bytes],
                signature: &mut [u8; $modulus],
                scratch: &mut [crate::rsa::WorkspaceWord],
                work: &mut WorkBudget,
                blinding: crate::rsa::Blinding<'_, impl crate::Entropy>,
            ) -> Result<(), Error> {
                key.with_crt(crt, |key| {
                    crate::rsa::signing::sign_v15(key, &Self::options(), digest, signature, scratch, work, blinding)
                })
            }
        }
    };
}

macro_rules! modulus {
    ($keygen:literal, $raw_public:literal, $raw_private:literal, $validate_key:literal, $validate_crt:literal, $derive_crt:literal, $module:ident, $bits:literal, $bits_name:literal, $modulus:literal, $prime:literal,
       $raw_words:ident, $raw_private_words:ident, $verify_words:ident, $sign_words:ident,
      $(($v15:literal, $verify:literal, $prepared:literal, $sign:literal, $sign_crt:literal, $digest:ident, $hash:ident, $size:literal)),+) => {
        #[cfg(any(tc_rsa_oaep_private = $bits_name, tc_rsa_pss_private = $bits_name, tc_rsa_oaep_public = $bits_name, tc_rsa_pss_public = $bits_name, tc_capability = $keygen, tc_capability = $raw_public, tc_capability = $raw_private, tc_capability = $validate_key, tc_capability = $validate_crt, tc_capability = $derive_crt, $(tc_capability = $v15, tc_capability = $verify, tc_capability = $prepared, tc_capability = $sign, tc_capability = $sign_crt),+))]
        /// RSA operations specialized for this modulus width.
        pub mod $module {
            #[cfg(tc_capability = $keygen)]
            use super::*;

            #[cfg(all(tc_capability = $raw_public, not(tc_capability = $keygen)))]
            use super::{workspace, WorkBudget, WorkspaceWord};
            #[cfg(all(tc_capability = $raw_public, not(tc_capability = $keygen)))]
            use tiny_crypto_c_sys as sys;

            /// Borrowed public key with a selected modulus width.
            #[cfg(any(tc_rsa_oaep_public = $bits_name, tc_rsa_pss_public = $bits_name, tc_capability = $raw_public, $(tc_capability = $verify, tc_capability = $prepared),+))]
            pub type PublicKey<'a> = super::public_key::PublicKey<'a, $modulus>;

            /// Borrowed key components for full-width, blinded private exponentiation.
            #[cfg(tc_capability = $raw_private)]
            pub type RawPrivateKey<'a> = super::raw_private::RawPrivateKey<'a, $modulus>;

            #[cfg(tc_capability = $raw_private)]
            impl RawPrivateKey<'_> {
                /// Scratch limbs required for [Self::apply_raw].
                pub const fn raw_workspace_words() -> usize {
                    tiny_crypto_c_sys::$raw_private_words as usize
                }
            }

            /// Borrowed two-prime RSA key components for import and inspection.
            #[cfg(any(tc_rsa_oaep_private = $bits_name, tc_rsa_pss_private = $bits_name, tc_capability = $validate_key, tc_capability = $validate_crt, tc_capability = $derive_crt, $(tc_capability = $sign, tc_capability = $sign_crt),+))]
            pub type PrivateKeyComponents<'a> = super::key_components::PrivateKeyComponents<'a, $modulus, $prime>;

            /// Caller-owned storage for derived CRT values.
            #[cfg(tc_capability = $derive_crt)]
            pub type CrtComponents = super::key_components::CrtComponents<$prime>;

            /// Cache for repeated verification using a borrowed public key.
            #[cfg(any(tc_rsa_pss_prepared = $bits_name, $(tc_capability = $prepared),+))]
            pub type PreparedPublicKey<'a> = super::prepared::PreparedPublicKey<'a, $modulus>;

            #[cfg(tc_capability = $raw_public)]
            raw_public!($modulus, tiny_crypto_c_sys::$raw_words);

            /// PKCS #1 v1.5 operations over precomputed digests.
            #[cfg(any($(tc_capability = $v15, tc_capability = $verify, tc_capability = $prepared, tc_capability = $sign, tc_capability = $sign_crt),+))]
            pub mod pkcs1v15 {
                use crate::{rsa::WorkBudget, Error};
                use tiny_crypto_c_sys as sys;

                $(pkcs1v15_digest!($v15, $verify, $prepared, $sign, $sign_crt, $digest, $hash, $size, $modulus, sys::$verify_words, sys::$sign_words);)+
            }

            #[cfg(tc_capability = $keygen)]
            /// Caller-owned storage for the generated RSA key components.
            pub type KeyParts = super::KeyParts<$modulus, $prime>;
            #[cfg(tc_capability = $keygen)]
            /// Resumable key generation state borrowing the output and scratch storage.
            pub type Generator<'a> = super::Generator<'a, $modulus, $prime>;

            #[cfg(tc_capability = $keygen)]
            /// Return the number of workspace words required for key generation at this width.
            pub fn workspace_words() -> usize {
                // SAFETY: The operation and width come from this configured capability.
                unsafe {
                    sys::TC_RSA_workspace_words(
                        sys::TC_RSA_operation_TC_RSA_OPERATION_KEYGEN,
                        $bits,
                    )
                }
            }

            #[cfg(tc_capability = $keygen)]
            /// Return the minimum work grant needed to make progress on a generation step.
            pub fn minimum_step_work() -> u32 {
                // SAFETY: The width is the one selected by this module.
                unsafe { sys::TC_RSA_keygen_step_work($bits) }
            }

            #[cfg(tc_capability = $keygen)]
            /// Begin bounded RSA key generation using the supplied output and scratch buffers. Call
            /// `step` to advance.
            pub fn generate<'a>(
                output: &'a mut KeyParts,
                scratch: &'a mut [WorkspaceWord],
                limits: GenerationLimits,
            ) -> Result<Generator<'a>, Error> {
                Generator::start($bits, output, scratch, limits)
            }
        }
    };
}

modulus!(
    "rsa1024-keygen",
    "rsa1024-raw-public",
    "rsa1024-raw-private",
    "rsa1024-validate-key",
    "rsa1024-validate-crt",
    "rsa1024-derive-crt",
    rsa1024,
    1024,
    "1024",
    128,
    64,
    tc_rust_rsa_raw_public_words_TC_RSA_RAW_PUBLIC_1024_WORDS,
    tc_rust_rsa_raw_private_words_TC_RSA_RAW_PRIVATE_1024_WORDS,
    tc_rust_rsa_verify_words_TC_RSA_VERIFY_1024_WORDS,
    tc_rust_rsa_sign_words_TC_RSA_SIGN_1024_WORDS,
    (
        "rsa1024-pkcs1v15-encode-sha1",
        "rsa1024-pkcs1v15-verify-sha1",
        "rsa1024-pkcs1v15-verify-prepared-sha1",
        "rsa1024-pkcs1v15-sign-sha1",
        "rsa1024-pkcs1v15-sign-crt-sha1",
        Sha1,
        TC_hash_algorithm_TC_HASH_SHA1,
        20
    ),
    (
        "rsa1024-pkcs1v15-encode-sha224",
        "rsa1024-pkcs1v15-verify-sha224",
        "rsa1024-pkcs1v15-verify-prepared-sha224",
        "rsa1024-pkcs1v15-sign-sha224",
        "rsa1024-pkcs1v15-sign-crt-sha224",
        Sha224,
        TC_hash_algorithm_TC_HASH_SHA224,
        28
    ),
    (
        "rsa1024-pkcs1v15-encode-sha256",
        "rsa1024-pkcs1v15-verify-sha256",
        "rsa1024-pkcs1v15-verify-prepared-sha256",
        "rsa1024-pkcs1v15-sign-sha256",
        "rsa1024-pkcs1v15-sign-crt-sha256",
        Sha256,
        TC_hash_algorithm_TC_HASH_SHA256,
        32
    ),
    (
        "rsa1024-pkcs1v15-encode-sha384",
        "rsa1024-pkcs1v15-verify-sha384",
        "rsa1024-pkcs1v15-verify-prepared-sha384",
        "rsa1024-pkcs1v15-sign-sha384",
        "rsa1024-pkcs1v15-sign-crt-sha384",
        Sha384,
        TC_hash_algorithm_TC_HASH_SHA384,
        48
    ),
    (
        "rsa1024-pkcs1v15-encode-sha512",
        "rsa1024-pkcs1v15-verify-sha512",
        "rsa1024-pkcs1v15-verify-prepared-sha512",
        "rsa1024-pkcs1v15-sign-sha512",
        "rsa1024-pkcs1v15-sign-crt-sha512",
        Sha512,
        TC_hash_algorithm_TC_HASH_SHA512,
        64
    )
);

modulus!(
    "rsa2048-keygen",
    "rsa2048-raw-public",
    "rsa2048-raw-private",
    "rsa2048-validate-key",
    "rsa2048-validate-crt",
    "rsa2048-derive-crt",
    rsa2048,
    2048,
    "2048",
    256,
    128,
    tc_rust_rsa_raw_public_words_TC_RSA_RAW_PUBLIC_2048_WORDS,
    tc_rust_rsa_raw_private_words_TC_RSA_RAW_PRIVATE_2048_WORDS,
    tc_rust_rsa_verify_words_TC_RSA_VERIFY_2048_WORDS,
    tc_rust_rsa_sign_words_TC_RSA_SIGN_2048_WORDS,
    (
        "rsa2048-pkcs1v15-encode-sha1",
        "rsa2048-pkcs1v15-verify-sha1",
        "rsa2048-pkcs1v15-verify-prepared-sha1",
        "rsa2048-pkcs1v15-sign-sha1",
        "rsa2048-pkcs1v15-sign-crt-sha1",
        Sha1,
        TC_hash_algorithm_TC_HASH_SHA1,
        20
    ),
    (
        "rsa2048-pkcs1v15-encode-sha224",
        "rsa2048-pkcs1v15-verify-sha224",
        "rsa2048-pkcs1v15-verify-prepared-sha224",
        "rsa2048-pkcs1v15-sign-sha224",
        "rsa2048-pkcs1v15-sign-crt-sha224",
        Sha224,
        TC_hash_algorithm_TC_HASH_SHA224,
        28
    ),
    (
        "rsa2048-pkcs1v15-encode-sha256",
        "rsa2048-pkcs1v15-verify-sha256",
        "rsa2048-pkcs1v15-verify-prepared-sha256",
        "rsa2048-pkcs1v15-sign-sha256",
        "rsa2048-pkcs1v15-sign-crt-sha256",
        Sha256,
        TC_hash_algorithm_TC_HASH_SHA256,
        32
    ),
    (
        "rsa2048-pkcs1v15-encode-sha384",
        "rsa2048-pkcs1v15-verify-sha384",
        "rsa2048-pkcs1v15-verify-prepared-sha384",
        "rsa2048-pkcs1v15-sign-sha384",
        "rsa2048-pkcs1v15-sign-crt-sha384",
        Sha384,
        TC_hash_algorithm_TC_HASH_SHA384,
        48
    ),
    (
        "rsa2048-pkcs1v15-encode-sha512",
        "rsa2048-pkcs1v15-verify-sha512",
        "rsa2048-pkcs1v15-verify-prepared-sha512",
        "rsa2048-pkcs1v15-sign-sha512",
        "rsa2048-pkcs1v15-sign-crt-sha512",
        Sha512,
        TC_hash_algorithm_TC_HASH_SHA512,
        64
    )
);

modulus!(
    "rsa3072-keygen",
    "rsa3072-raw-public",
    "rsa3072-raw-private",
    "rsa3072-validate-key",
    "rsa3072-validate-crt",
    "rsa3072-derive-crt",
    rsa3072,
    3072,
    "3072",
    384,
    192,
    tc_rust_rsa_raw_public_words_TC_RSA_RAW_PUBLIC_3072_WORDS,
    tc_rust_rsa_raw_private_words_TC_RSA_RAW_PRIVATE_3072_WORDS,
    tc_rust_rsa_verify_words_TC_RSA_VERIFY_3072_WORDS,
    tc_rust_rsa_sign_words_TC_RSA_SIGN_3072_WORDS,
    (
        "rsa3072-pkcs1v15-encode-sha1",
        "rsa3072-pkcs1v15-verify-sha1",
        "rsa3072-pkcs1v15-verify-prepared-sha1",
        "rsa3072-pkcs1v15-sign-sha1",
        "rsa3072-pkcs1v15-sign-crt-sha1",
        Sha1,
        TC_hash_algorithm_TC_HASH_SHA1,
        20
    ),
    (
        "rsa3072-pkcs1v15-encode-sha224",
        "rsa3072-pkcs1v15-verify-sha224",
        "rsa3072-pkcs1v15-verify-prepared-sha224",
        "rsa3072-pkcs1v15-sign-sha224",
        "rsa3072-pkcs1v15-sign-crt-sha224",
        Sha224,
        TC_hash_algorithm_TC_HASH_SHA224,
        28
    ),
    (
        "rsa3072-pkcs1v15-encode-sha256",
        "rsa3072-pkcs1v15-verify-sha256",
        "rsa3072-pkcs1v15-verify-prepared-sha256",
        "rsa3072-pkcs1v15-sign-sha256",
        "rsa3072-pkcs1v15-sign-crt-sha256",
        Sha256,
        TC_hash_algorithm_TC_HASH_SHA256,
        32
    ),
    (
        "rsa3072-pkcs1v15-encode-sha384",
        "rsa3072-pkcs1v15-verify-sha384",
        "rsa3072-pkcs1v15-verify-prepared-sha384",
        "rsa3072-pkcs1v15-sign-sha384",
        "rsa3072-pkcs1v15-sign-crt-sha384",
        Sha384,
        TC_hash_algorithm_TC_HASH_SHA384,
        48
    ),
    (
        "rsa3072-pkcs1v15-encode-sha512",
        "rsa3072-pkcs1v15-verify-sha512",
        "rsa3072-pkcs1v15-verify-prepared-sha512",
        "rsa3072-pkcs1v15-sign-sha512",
        "rsa3072-pkcs1v15-sign-crt-sha512",
        Sha512,
        TC_hash_algorithm_TC_HASH_SHA512,
        64
    )
);

modulus!(
    "rsa4096-keygen",
    "rsa4096-raw-public",
    "rsa4096-raw-private",
    "rsa4096-validate-key",
    "rsa4096-validate-crt",
    "rsa4096-derive-crt",
    rsa4096,
    4096,
    "4096",
    512,
    256,
    tc_rust_rsa_raw_public_words_TC_RSA_RAW_PUBLIC_4096_WORDS,
    tc_rust_rsa_raw_private_words_TC_RSA_RAW_PRIVATE_4096_WORDS,
    tc_rust_rsa_verify_words_TC_RSA_VERIFY_4096_WORDS,
    tc_rust_rsa_sign_words_TC_RSA_SIGN_4096_WORDS,
    (
        "rsa4096-pkcs1v15-encode-sha1",
        "rsa4096-pkcs1v15-verify-sha1",
        "rsa4096-pkcs1v15-verify-prepared-sha1",
        "rsa4096-pkcs1v15-sign-sha1",
        "rsa4096-pkcs1v15-sign-crt-sha1",
        Sha1,
        TC_hash_algorithm_TC_HASH_SHA1,
        20
    ),
    (
        "rsa4096-pkcs1v15-encode-sha224",
        "rsa4096-pkcs1v15-verify-sha224",
        "rsa4096-pkcs1v15-verify-prepared-sha224",
        "rsa4096-pkcs1v15-sign-sha224",
        "rsa4096-pkcs1v15-sign-crt-sha224",
        Sha224,
        TC_hash_algorithm_TC_HASH_SHA224,
        28
    ),
    (
        "rsa4096-pkcs1v15-encode-sha256",
        "rsa4096-pkcs1v15-verify-sha256",
        "rsa4096-pkcs1v15-verify-prepared-sha256",
        "rsa4096-pkcs1v15-sign-sha256",
        "rsa4096-pkcs1v15-sign-crt-sha256",
        Sha256,
        TC_hash_algorithm_TC_HASH_SHA256,
        32
    ),
    (
        "rsa4096-pkcs1v15-encode-sha384",
        "rsa4096-pkcs1v15-verify-sha384",
        "rsa4096-pkcs1v15-verify-prepared-sha384",
        "rsa4096-pkcs1v15-sign-sha384",
        "rsa4096-pkcs1v15-sign-crt-sha384",
        Sha384,
        TC_hash_algorithm_TC_HASH_SHA384,
        48
    ),
    (
        "rsa4096-pkcs1v15-encode-sha512",
        "rsa4096-pkcs1v15-verify-sha512",
        "rsa4096-pkcs1v15-verify-prepared-sha512",
        "rsa4096-pkcs1v15-sign-sha512",
        "rsa4096-pkcs1v15-sign-crt-sha512",
        Sha512,
        TC_hash_algorithm_TC_HASH_SHA512,
        64
    )
);
