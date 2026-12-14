// SPDX-License-Identifier: GPL-2.0-or-later
//! One-use ECDSA and RSA proof-of-possession challenges.
//!
//! Supply a trusted public key, secure entropy, and a signature verifier.
//! Send the challenge digest through the protocol that binds the response
//! to the expected credential.

use super::signature::digest_provider;
use super::{DigestSignature, PublicKey, SignatureBudget, SignedDigest};
use crate::{execution::with_random, span, status, DigestAlgorithm, Entropy, Error};
use core::{mem::MaybeUninit, slice};
use tiny_crypto_c_sys as sys;

pub use crate::execution::WorkBudget;

/// Storage for one active challenge. It can be reused after verification or cancellation.
pub struct Workspace(MaybeUninit<sys::TC_key_challenge_workspace>);

impl Workspace {
    /// Number of bytes occupied by this workspace in the selected build.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    /// Initialize empty storage for reuse by the caller.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }

    /// Draw a fresh digest of the selected hash length.
    #[cfg(tc_capability = "key-challenge-ecdsa")]
    pub fn prepare<'workspace, 'key>(
        &'workspace mut self,
        key: PublicKey<'key>,
        hash: DigestAlgorithm,
        entropy: &mut impl Entropy,
        work: &mut WorkBudget,
    ) -> Result<Pending<'workspace, 'key>, Error> {
        self.prepare_with(key, DigestSignature::Ecdsa { hash }, entropy, work)
    }

    /// Prepare a fresh EMSA-PKCS1-v1_5 encoded challenge.
    /// Enable the matching PKCS #1 v1.5 encoding width and hash.
    #[cfg(tc_capability = "key-challenge-rsa-pkcs1v15")]
    pub fn prepare_pkcs1v15<'workspace, 'key>(
        &'workspace mut self,
        key: PublicKey<'key>,
        hash: DigestAlgorithm,
        entropy: &mut impl Entropy,
        work: &mut WorkBudget,
    ) -> Result<Pending<'workspace, 'key>, Error> {
        self.prepare_with(key, DigestSignature::RsaPkcs1v15 { hash }, entropy, work)
    }

    /// Prepare a fresh EMSA-PSS encoded challenge with a random salt.
    /// Enable the matching PSS encoding width and hash pair.
    #[cfg(tc_capability = "key-challenge-rsa-pss")]
    pub fn prepare_pss<'workspace, 'key>(
        &'workspace mut self,
        key: PublicKey<'key>,
        hash: DigestAlgorithm,
        mgf_hash: DigestAlgorithm,
        salt_bytes: u32,
        entropy: &mut impl Entropy,
        work: &mut WorkBudget,
    ) -> Result<Pending<'workspace, 'key>, Error> {
        self.prepare_with(
            key,
            DigestSignature::RsaPss {
                hash,
                mgf_hash,
                salt_bytes,
            },
            entropy,
            work,
        )
    }

    fn prepare_with<'workspace, 'key>(
        &'workspace mut self,
        key: PublicKey<'key>,
        algorithm: DigestSignature,
        entropy: &mut impl Entropy,
        work: &mut WorkBudget,
    ) -> Result<Pending<'workspace, 'key>, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: Entropy and output remain exclusively borrowed until preparation returns.
        let result = with_random(entropy, |random| unsafe {
            sys::TC_key_challenge_prepare(
                &key.native(),
                &sys::TC_key_challenge_options {
                    signature: algorithm.native(),
                },
                random,
                self.0.as_mut_ptr(),
                &mut work.0,
                output.as_mut_ptr(),
            )
        })?;
        status(result)?;
        // SAFETY: Success initializes both buffers and returns the selected challenge span.
        let initialized = unsafe { self.0.assume_init_ref() };
        // SAFETY: A successful preparation initialized the challenge descriptor.
        let output = unsafe { output.assume_init() };
        let bytes = match algorithm {
            DigestSignature::Ecdsa { .. } => initialized.digest.as_slice(),
            _ => initialized.challenge.as_slice(),
        };
        if output.data != bytes.as_ptr()
            || output.length > bytes.len()
            || initialized.digest_length > initialized.digest.len()
        {
            self.clear();
            return Err(Error::NativeFailure);
        }
        Ok(Pending {
            workspace: self,
            key,
            algorithm,
            length: output.length,
        })
    }

    fn clear(&mut self) {
        // SAFETY: This call writes the complete workspace without reading its old bytes.
        unsafe { sys::TC_key_challenge_clear(self.0.as_mut_ptr()) }
    }
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        self.clear();
    }
}

/// A prepared challenge. It holds one workspace until it is consumed or dropped.
pub struct Pending<'workspace, 'key> {
    workspace: &'workspace mut Workspace,
    key: PublicKey<'key>,
    algorithm: DigestSignature,
    length: usize,
}

impl Pending<'_, '_> {
    /// The fresh digest retained for signature verification.
    pub fn digest(&self) -> &[u8] {
        // SAFETY: Pending exists only after preparation and exclusively owns the workspace.
        let initialized = unsafe { self.workspace.0.assume_init_ref() };
        &initialized.digest[..initialized.digest_length]
    }

    /// Input for the signer's private-key operation.
    ///
    /// ECDSA uses the digest. RSA uses a modulus-length encoded message for
    /// the signer's raw private-key operation.
    pub fn input(&self) -> &[u8] {
        match self.algorithm {
            DigestSignature::Ecdsa { .. } => self.digest(),
            // SAFETY: Pending retains the initialized workspace and the checked challenge length.
            _ => unsafe { &self.workspace.0.assume_init_ref().challenge[..self.length] },
        }
    }

    /// Verify the response once and consume the challenge, including on failure.
    ///
    /// The verifier checks the signature and key under the supplied digest algorithm.
    /// Keep the verifier panic-free while native code holds the callback.
    pub fn verify(
        self,
        signature: &[u8],
        work: &mut WorkBudget,
        mut verify: impl FnMut(
            &SignedDigest<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let key = self.key;
        let algorithm = self.algorithm;
        let expected = self.digest();
        let pointer = expected.as_ptr();
        let length = expected.len();
        let mut verify = |digest: sys::TC_bytes, budget: &mut SignatureBudget| {
            if digest.data != pointer || digest.length != length {
                return Err(Error::NativeFailure);
            }
            // SAFETY: Native verification lends this initialized digest only for the callback.
            let digest = unsafe { slice::from_raw_parts(digest.data, digest.length) };
            verify(
                &SignedDigest {
                    digest,
                    algorithm,
                    signature,
                },
                &key,
                budget,
            )
        };
        let provider = digest_provider(&mut verify);
        // SAFETY: The consumed challenge owns the workspace until its synchronous verifier returns.
        status(unsafe {
            sys::TC_key_challenge_verify(
                &key.native(),
                span(signature),
                &provider,
                self.workspace.0.as_mut_ptr(),
                &mut work.0,
            )
        })
    }
}

impl Drop for Pending<'_, '_> {
    fn drop(&mut self) {
        self.workspace.clear();
    }
}
