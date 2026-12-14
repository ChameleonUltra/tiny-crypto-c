// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Bounded RSA operations over borrowed, unsigned big-endian components.
//! Use n,e for encryption, n,e,d for raw arithmetic and n,e,d,p,q for
//! validation or signing. Append validated dP,dQ,qInv to select CRT.

use super::{
    drbg::fill_entropy,
    ffi,
    hashing::Algorithm,
    parse::{check, span, workspace, Error},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
/// Select the operation before requesting an RSA work estimate.
pub enum Operation {
    /// Check the consistency of the private key components.
    Validate = ffi::TC_FFI_RSA_VALIDATE,
    /// Check the supplied Chinese remainder parameters against the key.
    ValidateCrt = ffi::TC_FFI_RSA_VALIDATE_CRT,
    /// Derive the Chinese remainder parameters from the private key.
    DeriveCrt = ffi::TC_FFI_RSA_DERIVE_CRT,
    /// Apply the private RSA primitive to an encoded representative.
    Private = ffi::TC_FFI_RSA_PRIVATE,
    /// Sign a digest using PKCS #1 v1.5 encoding.
    SignV15 = ffi::TC_FFI_RSA_SIGN_V15,
    /// Sign a digest using PSS encoding.
    SignPss = ffi::TC_FFI_RSA_SIGN_PSS,
    /// Encrypt a message using RSA-OAEP.
    Encrypt = ffi::TC_FFI_RSA_ENCRYPT,
    /// Decrypt and verify the RSA-OAEP encoding.
    Decrypt = ffi::TC_FFI_RSA_DECRYPT,
    /// Query the OAEP padding cost separately.
    Padding = ffi::TC_FFI_RSA_PADDING,
}

/// Algorithm parameters and work controls for one RSA operation.
pub struct Options<'a> {
    /// RSA operation to validate or perform.
    pub operation: Operation,
    /// Hash for the selected RSA scheme, when required.
    pub hash: Option<Algorithm>,
    /// Digest used by the mask generation function.
    pub mgf: Option<Algorithm>,
    /// Length of the PSS salt in bytes.
    pub salt_length: u32,
    /// OAEP label bytes. Decryption must use the same label.
    pub label: &'a [u8],
    /// Limit on attempts allowed for this operation.
    pub attempts: u32,
    /// Allow legacy exponents when validating a key.
    pub any_odd: bool,
}

fn parts(key: &[&[u8]]) -> Result<[ffi::TC_FFI_bytes; 8], Error> {
    if key.len() > 8 {
        return Err(Error(ffi::TC_FFI_ARGUMENT));
    }
    Ok(core::array::from_fn(|i| {
        span(key.get(i).copied().unwrap_or_default())
    }))
}

impl<'a> Options<'a> {
    /// Build the default parameters for the selected RSA operation.
    pub fn new(operation: Operation) -> Self {
        Self {
            operation,
            hash: None,
            mgf: None,
            salt_length: 0,
            label: &[],
            attempts: 256,
            any_odd: false,
        }
    }

    /// Return the work units needed for this operation and key, or an error for an unsupported
    /// combination.
    pub fn cost(&self, key: &[&[u8]]) -> Result<u32, Error> {
        let descriptors = parts(key)?;
        let mut cost = 0;
        // SAFETY: descriptors borrow key for this call and cost has exclusive storage.
        check(unsafe {
            ffi::TC_FFI_rsa_cost(
                self.operation as u32,
                descriptors.as_ptr(),
                key.len(),
                self.hash.map_or(0, |v| v as u32),
                self.mgf.map_or(0, |v| v as u32),
                self.salt_length,
                span(self.label),
                self.attempts,
                &mut cost,
            )
        })?;
        Ok(cost)
    }

    /// Supply a fresh cryptographic random source. The result counts output bytes.
    /// Pass empty input and output for validation. Work is debited even on failure.
    pub fn execute<F: FnMut(&mut [u8]) -> bool>(
        &self,
        key: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
        entropy: &mut F,
        work: &mut u32,
    ) -> Result<usize, Error> {
        let descriptors = parts(key)?;
        let mut written = 0;
        let source = ffi::TC_FFI_entropy {
            fill: Some(fill_entropy::<F>),
            context: core::ptr::from_mut(entropy).cast(),
        };
        // SAFETY: the callback and input borrows last for the synchronous call.
        // Rust keeps all three write targets exclusive.
        check(unsafe {
            ffi::TC_FFI_rsa_execute(
                self.operation as u32,
                descriptors.as_ptr(),
                key.len(),
                self.hash.map_or(0, |v| v as u32),
                self.mgf.map_or(0, |v| v as u32),
                self.salt_length,
                span(self.label),
                self.attempts,
                u32::from(self.any_odd),
                span(input),
                workspace(output),
                &mut written,
                &source,
                work,
            )
        })?;
        Ok(written)
    }
}

/// An unfinished RSA key. Dropping it cancels generation and clears candidates.
pub struct Generation {
    storage: super::parse::Storage,
    step_work: u32,
}

impl Generation {
    /// Both limits apply across all calls to step.
    pub fn new(bits: usize, candidates: u32, requests: u32) -> Result<Self, Error> {
        // SAFETY: these queries only inspect the supplied bit length.
        let (size, step_work) = unsafe {
            (
                ffi::TC_FFI_rsa_keygen_size(bits),
                ffi::TC_FFI_rsa_keygen_step_work(bits),
            )
        };
        let mut storage = super::parse::Storage::new(size, 1)?;
        let job = workspace(storage.as_mut_slice());
        // SAFETY: the zeroed allocation is exclusive, with the size required for bits.
        check(unsafe { ffi::TC_FFI_rsa_keygen_init(&job, bits, candidates, requests) })?;
        Ok(Self { storage, step_work })
    }

    /// A work allowance sufficient to advance any pending phase.
    pub fn step_work(&self) -> u32 {
        self.step_work
    }

    /// On completion writes n,e,d,p,q (k,3,k,k/2,k/2 bytes where k=bits/8).
    /// Use fresh cryptographic randomness. Clear the output after use.
    pub fn step<F: FnMut(&mut [u8]) -> bool>(
        &mut self,
        output: &mut [u8],
        entropy: &mut F,
        work: &mut u32,
    ) -> Result<bool, Error> {
        let job = workspace(self.storage.as_mut_slice());
        let source = ffi::TC_FFI_entropy {
            fill: Some(fill_entropy::<F>),
            context: core::ptr::from_mut(entropy).cast(),
        };
        // SAFETY: the job, entropy source, output and budget are borrowed exclusively.
        let status = unsafe { ffi::TC_FFI_rsa_keygen_step(&job, &source, workspace(output), work) };
        if status == ffi::TC_FFI_IN_PROGRESS {
            return Ok(false);
        }
        check(status)?;
        Ok(true)
    }
}

impl Drop for Generation {
    fn drop(&mut self) {
        let job = workspace(self.storage.as_mut_slice());
        // SAFETY: the allocation stays live and exclusive during cleanup.
        unsafe {
            ffi::TC_FFI_rsa_keygen_clear(&job);
        }
    }
}
