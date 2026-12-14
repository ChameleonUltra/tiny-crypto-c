// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! One-use proofs under an already validated DER SubjectPublicKeyInfo.
use super::{
    drbg::fill_entropy,
    ffi,
    hashing::Algorithm,
    parse::{check, span, workspace, Error, Storage, BAD_LAYOUT},
};

#[derive(Clone, Copy, Debug)]
/// Signature method used to check a key possession challenge.
pub enum Scheme {
    /// Verify an elliptic curve digital signature.
    Ecdsa,
    /// RSA signature with PKCS #1 v1.5 encoding.
    RsaV15,
    /// RSA-PSS signature with explicit mask digest and salt length.
    RsaPss {
        /// Digest used by the mask generation function.
        mgf_hash: Algorithm,
        /// Length of the PSS salt in bytes.
        salt_length: u32,
    },
}

/// Keep the workspace fixed. Verification consumes the challenge, and drop wipes it.
pub struct Challenge {
    storage: Storage,
    native: ffi::TC_FFI_workspace,
    range: core::ops::Range<usize>,
}

impl Challenge {
    /// Fill every entropy request with fresh cryptographic randomness or return false.
    pub fn prepare<F: FnMut(&mut [u8]) -> bool>(
        spki: &[u8],
        scheme: Scheme,
        hash: Algorithm,
        work: &mut u32,
        entropy: &mut F,
    ) -> Result<Self, Error> {
        if spki.is_empty() {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        // SAFETY: Layout queries accept a byte count and access no pointers.
        let mut storage = unsafe {
            Storage::new(
                ffi::TC_FFI_key_challenge_size(spki.len()),
                ffi::TC_FFI_key_challenge_alignment(),
            )?
        };
        let native = workspace(storage.as_mut_slice());
        let mut proof = Self {
            storage,
            native,
            range: 0..0,
        };
        let source = ffi::TC_FFI_entropy {
            fill: Some(fill_entropy::<F>),
            context: std::ptr::from_mut(entropy).cast(),
        };
        let (kind, mgf, salt) = match scheme {
            Scheme::Ecdsa => (ffi::constants::SIGNATURE_ECDSA, 0, 0),
            Scheme::RsaV15 => (ffi::constants::SIGNATURE_RSA_V15, 0, 0),
            Scheme::RsaPss {
                mgf_hash,
                salt_length,
            } => (
                ffi::constants::SIGNATURE_RSA_PSS,
                mgf_hash as u32,
                salt_length,
            ),
        };
        let mut output = span(&[]);
        // SAFETY: Key and entropy stay live through the synchronous call.
        // The aligned job retains its own key copy and owns the challenge.
        check(unsafe {
            ffi::TC_FFI_key_challenge_prepare(
                &proof.native,
                span(spki),
                kind as u32,
                hash as u32,
                mgf,
                salt,
                &source,
                work,
                &mut output,
            )
        })?;
        let start = (output.data as usize)
            .checked_sub(proof.native.data as usize)
            .ok_or(BAD_LAYOUT)?;
        let end = start.checked_add(output.length).ok_or(BAD_LAYOUT)?;
        if start >= end || end > proof.native.capacity {
            return Err(BAD_LAYOUT);
        }
        proof.range = start..end;
        Ok(proof)
    }

    /// Borrow the RSA encoded message or ECDSA digest until verification.
    pub fn challenge(&self) -> &[u8] {
        &self.storage.as_slice()[self.range.clone()]
    }

    /// Consume one modulus-length RSA signature or one DER ECDSA signature.
    pub fn verify(self, signature: &[u8], work: &mut u32) -> Result<(), Error> {
        // SAFETY: Consuming the owner ends all challenge borrows before the wipe.
        check(unsafe { ffi::TC_FFI_key_challenge_verify(&self.native, span(signature), work) })
    }
}

impl Drop for Challenge {
    fn drop(&mut self) {
        // SAFETY: Storage is still live and uniquely owned.
        unsafe {
            ffi::TC_FFI_key_challenge_clear(&self.native);
        }
    }
}
