// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Generate random bytes using the installed library and a fallible entropy provider.
//! Keep the generator local to one process. Create a new one after a fork.
//!
//! ```no_run
//! use tiny_crypto_host::drbg::{Config, Generator};
//! use std::io::Read;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut source = std::fs::File::open("/dev/urandom")?;
//! let mut generator = Generator::new(Config::default(),
//!     |out| source.read_exact(out).is_ok(), &[], b"example")
//!     .map_err(|_| "DRBG initialization failed")?;
//! let mut bytes = [0; 32];
//! generator.fill(&mut bytes).map_err(|_| "DRBG request failed")?;
//! # Ok(())
//! # }
//! ```
pub use super::parse::Error;
use super::{
    ffi,
    hashing::Algorithm,
    parse::{check, span, workspace, Storage},
};

/// Hash and HMAC accept SHA-1 and SHA-2. CTR uses a 16, 24 or 32 byte AES key.
#[derive(Clone, Copy, Debug)]
pub enum Mechanism {
    /// Hash_DRBG using the selected digest.
    Hash(Algorithm),
    /// HMAC_DRBG using the selected digest.
    Hmac(Algorithm),
    /// CTR_DRBG with an AES block cipher.
    Ctr {
        /// Key length in bytes.
        key_bytes: u8,
        /// Whether CTR_DRBG uses its derivation function.
        derivation_function: bool,
    },
}

/// Zero entropy length or interval selects the native default.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Generator construction and algorithm parameters.
    pub mechanism: Mechanism,
    /// Whether generation requires fresh entropy.
    pub prediction_resistance: bool,
    /// Bytes of entropy requested at each reseed.
    pub entropy_bytes: usize,
    /// Maximum number of requests between reseeds.
    pub reseed_interval: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mechanism: Mechanism::Hmac(Algorithm::Sha256),
            prediction_resistance: false,
            entropy_bytes: 0,
            reseed_interval: 0,
        }
    }
}

/// Owns an aligned workspace and its entropy provider. Drop clears the state.
pub struct Generator<F> {
    storage: Storage,
    entropy: F,
}

pub(crate) unsafe extern "C" fn fill_entropy<F: FnMut(&mut [u8]) -> bool>(
    context: *mut core::ffi::c_void,
    bytes: *mut u8,
    len: usize,
) -> i32 {
    // SAFETY: The native call borrows F exclusively and supplies a fresh
    // writable scratch slice for each request.
    let (source, output) = unsafe {
        (
            &mut *context.cast::<F>(),
            core::slice::from_raw_parts_mut(bytes, len),
        )
    };
    super::parse::callback_status(|| source(output), ffi::TC_FFI_ENTROPY)
}

impl<F: FnMut(&mut [u8]) -> bool> Generator<F> {
    /// Return true only after filling the entire entropy request with fresh bytes.
    /// Pass an empty nonce to draw one from the source when needed.
    pub fn new(
        config: Config,
        entropy: F,
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<Self, Error> {
        let (mechanism, hash, aes, df) = match config.mechanism {
            Mechanism::Hash(alg) => (ffi::TC_FFI_DRBG_HASH, alg as u32, 0, false),
            Mechanism::Hmac(alg) => (ffi::TC_FFI_DRBG_HMAC, alg as u32, 0, false),
            Mechanism::Ctr {
                key_bytes,
                derivation_function,
            } => (ffi::TC_FFI_DRBG_CTR, 0, key_bytes, derivation_function),
        };
        // SAFETY: Both layout queries take no arguments.
        let storage =
            unsafe { Storage::new(ffi::TC_FFI_drbg_size(), ffi::TC_FFI_drbg_alignment())? };
        let mut generator = Self { storage, entropy };
        let (state, source) = generator.parts();
        // SAFETY: The workspace belongs to generator, which stays in place
        // until the native call releases its borrow of the callback.
        check(unsafe {
            ffi::TC_FFI_drbg_instantiate(
                &state,
                &source,
                mechanism,
                hash,
                aes,
                df.into(),
                config.prediction_resistance.into(),
                config.entropy_bytes,
                config.reseed_interval,
                span(nonce),
                span(personalization),
            )
        })?;
        Ok(generator)
    }

    fn parts(&mut self) -> (ffi::TC_FFI_workspace, ffi::TC_FFI_entropy) {
        (
            workspace(self.storage.as_mut_slice()),
            ffi::TC_FFI_entropy {
                fill: Some(fill_entropy::<F>),
                context: core::ptr::from_mut(&mut self.entropy).cast(),
            },
        )
    }

    /// Refresh the state with fresh entropy and optional additional input.
    pub fn reseed(&mut self, additional: &[u8]) -> Result<(), Error> {
        let (state, source) = self.parts();
        // SAFETY: The state and callback are exclusively borrowed for this call.
        check(unsafe { ffi::TC_FFI_drbg_reseed(&state, &source, span(additional)) })
    }

    /// Make one request of up to 65,536 bytes. Enable prediction resistance in the config before requesting a fresh reseed.
    pub fn generate(
        &mut self,
        output: &mut [u8],
        prediction_resistance: bool,
        additional: &[u8],
    ) -> Result<(), Error> {
        let (state, source) = self.parts();
        // SAFETY: Output, additional input and generator state are disjoint.
        check(unsafe {
            ffi::TC_FFI_drbg_generate(
                &state,
                &source,
                workspace(output),
                prediction_resistance.into(),
                span(additional),
            )
        })
    }

    /// Fill any length in bounded requests without forcing a reseed or adding input.
    pub fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        let (state, source) = self.parts();
        // SAFETY: The callback and output are exclusive until the call returns.
        check(unsafe { ffi::TC_FFI_drbg_random(&state, &source, workspace(output)) })
    }
}

impl<F> Drop for Generator<F> {
    fn drop(&mut self) {
        // SAFETY: The aligned storage remains exclusively owned until drop returns.
        unsafe {
            ffi::TC_FFI_drbg_clear(&workspace(self.storage.as_mut_slice()));
        }
    }
}
