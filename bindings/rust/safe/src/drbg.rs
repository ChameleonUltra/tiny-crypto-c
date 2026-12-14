// SPDX-License-Identifier: GPL-2.0-or-later
//! SP 800-90A deterministic random bit generators backed by a borrowed [Entropy] source.
//!
//! For example, enable `drbg-hmac-sha256` and instantiate with `hmac::Sha256`
//! when that feature is selected.
//! The generator keeps its state inline and releases the entropy borrow when dropped.
use crate::{buffer, span, status, Entropy, EntropyError, Error};
use core::{
    ffi::c_void,
    marker::PhantomData,
    mem::{size_of, MaybeUninit},
    num::{NonZeroU64, NonZeroUsize},
};
use tiny_crypto_c_sys as sys;

/// Maximum bytes in one generate request.
pub const MAX_REQUEST_BYTES: usize = sys::TC_DRBG_MAX_REQUEST_BYTES as usize;

/// Parameters read during instantiation.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    /// Supply a nonce with at least half the security strength in bits. An empty slice
    /// draws the nonce from the entropy source where the mechanism requires one.
    pub nonce: &'a [u8],
    /// Optional application-specific personalization bytes.
    pub personalization: &'a [u8],
    /// Enable requests for a fresh reseed before generation.
    pub prediction_resistance: bool,
    /// Bytes drawn per seed, excluding the nonce. The default follows SP 800-90A
    /// for the chosen mechanism and strength.
    pub entropy_bytes: Option<NonZeroUsize>,
    /// Generate calls allowed between reseeds. The default is 2^48.
    pub reseed_interval: Option<NonZeroU64>,
}

/// Whether a generate request needs a fresh reseed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PredictionResistance {
    /// Reseed automatically when the configured interval expires.
    #[default]
    Automatic,
    /// Reseed first. Requires enabling prediction resistance in [Options].
    Required,
}

/// Instantiated generator with exclusive access to its entropy source.
pub struct Drbg<'entropy> {
    state: MaybeUninit<sys::TC_DRBG>,
    entropy: PhantomData<&'entropy mut dyn Entropy>,
}

impl<'entropy> Drbg<'entropy> {
    /// Bytes occupied by the native state and scratch buffers in this build.
    pub const WORKSPACE_BYTES: usize = size_of::<sys::TC_DRBG>();

    fn instantiate<R: Entropy>(
        entropy: &'entropy mut R,
        options: Options<'_>,
        mut config: sys::TC_DRBG_config,
    ) -> Result<Self, Error> {
        config.prediction_resistance = u8::from(options.prediction_resistance);
        config.entropy_bytes = options.entropy_bytes.map_or(0, NonZeroUsize::get);
        config.reseed_interval = options.reseed_interval.map_or(0, NonZeroU64::get);
        let mut state = MaybeUninit::zeroed();
        let random = sys::TC_random_source {
            fill: Some(fill::<R>),
            context: (entropy as *mut R).cast(),
        };
        // SAFETY: C stores the external entropy pointer. Moving the generator leaves that
        // pointer valid because the source stays exclusively borrowed.
        status(unsafe {
            sys::TC_DRBG_instantiate(
                state.as_mut_ptr(),
                &config,
                random,
                span(options.nonce),
                span(options.personalization),
            )
        })?;
        Ok(Self {
            state,
            entropy: PhantomData,
        })
    }

    /// Draw fresh entropy and mix in optional additional input.
    ///
    /// An entropy failure leaves the generator available for retry.
    pub fn reseed(&mut self, additional: &[u8]) -> Result<(), Error> {
        // SAFETY: The source remains exclusively borrowed and C consumes additional input inline.
        status(unsafe { sys::TC_DRBG_reseed(self.state.as_mut_ptr(), span(additional)) })
    }

    /// Fill a buffer of up to [MAX_REQUEST_BYTES], mixing in optional additional input.
    ///
    /// An entropy or primitive failure clears the output. A primitive failure also
    /// invalidates the generator. Create a new generator before trying again.
    pub fn generate(
        &mut self,
        output: &mut [u8],
        additional: &[u8],
        prediction_resistance: PredictionResistance,
    ) -> Result<(), Error> {
        // SAFETY: The state and output have exclusive, disjoint borrows during generation.
        status(unsafe {
            sys::TC_DRBG_generate(
                self.state.as_mut_ptr(),
                buffer(output),
                (prediction_resistance == PredictionResistance::Required).into(),
                span(additional),
            )
        })
    }
}

impl Drop for Drbg<'_> {
    fn drop(&mut self) {
        // SAFETY: Drop owns the state and the entropy borrow lasts through cleanup.
        unsafe { sys::TC_DRBG_uninstantiate(self.state.as_mut_ptr()) };
    }
}

impl Entropy for Drbg<'_> {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        // SAFETY: The callback receives the owned state and the exact writable output range.
        if unsafe {
            sys::TC_DRBG_random(
                self.state.as_mut_ptr().cast(),
                output.as_mut_ptr(),
                output.len(),
            )
        } == sys::TC_result_TC_RESULT_OK
        {
            Ok(())
        } else {
            Err(EntropyError)
        }
    }
}

unsafe extern "C" fn fill<R: Entropy>(
    context: *mut c_void,
    output: *mut u8,
    length: usize,
) -> sys::TC_status {
    // SAFETY: Instantiation retains the exclusive borrow; each callback gets its own buffer.
    unsafe { crate::execution::fill_entropy(&mut *context.cast::<R>(), output, length) }
}

#[cfg(any(tc_drbg_hash, tc_drbg_hmac))]
macro_rules! digest_mechanism {
    ($mechanism:ident, $(($name:ident, $feature:literal, $hash:ident)),+ $(,)?) => {
        $(
            #[doc = concat!("Generator using ", stringify!($name), ".")]
            #[cfg(tc_capability = $feature)]
            pub struct $name;

            #[cfg(tc_capability = $feature)]
            impl $name {
                /// Instantiate with an exclusive borrow of the entropy source.
                pub fn instantiate<'entropy>(
                    entropy: &'entropy mut impl Entropy,
                    options: Options<'_>,
                ) -> Result<Drbg<'entropy>, Error> {
                    Drbg::instantiate(entropy, options, config(sys::$mechanism, sys::$hash, 0, false))
                }
            }
        )+
    };
}

fn config(
    mechanism: sys::TC_DRBG_mechanism,
    hash: sys::TC_hash_algorithm,
    aes_key_bytes: u8,
    derive_seed: bool,
) -> sys::TC_DRBG_config {
    sys::TC_DRBG_config {
        mechanism,
        hash,
        aes_key_bytes,
        derivation_function: derive_seed.into(),
        prediction_resistance: 0,
        entropy_bytes: 0,
        reseed_interval: 0,
    }
}

/// Hash_DRBG over the selected SHA digests.
#[cfg_attr(
    tc_capability = "drbg-hash-sha256",
    doc = r#"
```compile_fail,E0597
use tiny_crypto_rust::{drbg::{hash::Sha256, Options}, Entropy};

fn bad(mut source: impl Entropy) {
    let generator;
    {
        let mut short_lived = source;
        generator = Sha256::instantiate(&mut short_lived, Options::default()).unwrap();
    }
    drop(generator);
}
```
"#
)]
#[cfg(tc_drbg_hash)]
pub mod hash {
    use super::*;

    digest_mechanism!(
        TC_DRBG_mechanism_TC_DRBG_HASH,
        (Sha1, "drbg-hash-sha1", TC_hash_algorithm_TC_HASH_SHA1),
        (Sha224, "drbg-hash-sha224", TC_hash_algorithm_TC_HASH_SHA224),
        (Sha256, "drbg-hash-sha256", TC_hash_algorithm_TC_HASH_SHA256),
        (Sha384, "drbg-hash-sha384", TC_hash_algorithm_TC_HASH_SHA384),
        (Sha512, "drbg-hash-sha512", TC_hash_algorithm_TC_HASH_SHA512),
    );
}

/// HMAC_DRBG over the selected HMAC digests.
#[cfg_attr(
    tc_capability = "drbg-hmac-sha256",
    doc = r#"
```no_run
use tiny_crypto_rust::{
    drbg::{hmac::Sha256, Options, PredictionResistance},
    Entropy, Error,
};

fn fill_session_key(entropy: &mut impl Entropy, key: &mut [u8; 32]) -> Result<(), Error> {
    let mut generator = Sha256::instantiate(entropy, Options::default())?;
    generator.generate(key, &[], PredictionResistance::Automatic)
}
```
"#
)]
#[cfg(tc_drbg_hmac)]
pub mod hmac {
    use super::*;

    digest_mechanism!(
        TC_DRBG_mechanism_TC_DRBG_HMAC,
        (Sha1, "drbg-hmac-sha1", TC_hash_algorithm_TC_HASH_SHA1),
        (Sha224, "drbg-hmac-sha224", TC_hash_algorithm_TC_HASH_SHA224),
        (Sha256, "drbg-hmac-sha256", TC_hash_algorithm_TC_HASH_SHA256),
        (Sha384, "drbg-hmac-sha384", TC_hash_algorithm_TC_HASH_SHA384),
        (Sha512, "drbg-hmac-sha512", TC_hash_algorithm_TC_HASH_SHA512),
    );
}

/// CTR_DRBG over AES. Choose the AES key width and the seed derivation mode
/// required by the protocol.
#[cfg_attr(
    all(
        tc_capability = "drbg-ctr-aes128-no-df",
        not(tc_capability = "drbg-ctr-aes128-df"),
    ),
    doc = r#"
```compile_fail,E0599
use tiny_crypto_rust::{drbg::{ctr::Aes128, Options}, Entropy};

fn disabled(source: &mut impl Entropy) {
    let _ = Aes128::instantiate_with_df(source, Options::default());
}
```
"#
)]
#[cfg(tc_drbg_ctr)]
pub mod ctr {
    use super::*;

    macro_rules! generator {
        ($name:ident, $key_bytes:literal, $with_df:literal, $no_df:literal) => {
            #[doc = concat!("CTR_DRBG using ", stringify!($name), ".")]
            #[cfg(any(tc_capability = $with_df, tc_capability = $no_df))]
            pub struct $name;

            #[cfg(any(tc_capability = $with_df, tc_capability = $no_df))]
            impl $name {
                /// Instantiate with the SP 800-90A block-cipher derivation function.
                #[cfg(tc_capability = $with_df)]
                pub fn instantiate_with_df<'entropy>(
                    entropy: &'entropy mut impl Entropy,
                    options: Options<'_>,
                ) -> Result<Drbg<'entropy>, Error> {
                    Drbg::instantiate(entropy, options, Self::config(true))
                }

                /// Instantiate using a fixed-length seed from the entropy source.
                /// Pass an empty nonce and leave the entropy length at its default.
                /// The AES key length plus 16 bytes is the exact entropy length
                /// and the maximum for each personalization or additional input.
                #[cfg(tc_capability = $no_df)]
                pub fn instantiate_without_df<'entropy>(
                    entropy: &'entropy mut impl Entropy,
                    options: Options<'_>,
                ) -> Result<Drbg<'entropy>, Error> {
                    Drbg::instantiate(entropy, options, Self::config(false))
                }

                fn config(derive_seed: bool) -> sys::TC_DRBG_config {
                    config(
                        sys::TC_DRBG_mechanism_TC_DRBG_CTR,
                        sys::TC_hash_algorithm_TC_HASH_UNKNOWN,
                        $key_bytes,
                        derive_seed,
                    )
                }
            }
        };
    }

    generator!(Aes128, 16, "drbg-ctr-aes128-df", "drbg-ctr-aes128-no-df");
    generator!(Aes192, 24, "drbg-ctr-aes192-df", "drbg-ctr-aes192-no-df");
    generator!(Aes256, 32, "drbg-ctr-aes256-df", "drbg-ctr-aes256-no-df");
}
