// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(tc_capability = "x509-signature-native-digest")]
use super::SignedDigest;
#[cfg(tc_capability = "x509-signature-native-message")]
use super::{MessagePart, SignedMessage};
use super::{PublicKey, SignatureBudget};
use crate::{span, status, Error};
use core::{mem::MaybeUninit, ptr};
use tiny_crypto_c_sys as sys;

const RSA_WORDS: usize = sys::tc_rust_x509_sizes_TC_RUST_X509_RSA_WORKSPACE_WORDS as usize;

/// Native verification scratch sized for the compiled EC and RSA operations.
///
/// Enable the signature algorithms, key sizes and hashes this verifier needs
/// in the build profile. The default reserves the native signature work
/// allowance per verification attempt. Reuse the verifier between calls.
pub struct NativeVerifier {
    rsa: [MaybeUninit<sys::TC_RSA_word>; RSA_WORDS],
    #[cfg(tc_ec_verify)]
    ec: crate::ec::VerificationWorkspace,
    signature_work: usize,
}

impl NativeVerifier {
    /// Construct a verifier with a work reservation per public-key operation.
    pub const fn new(signature_work: usize) -> Self {
        Self {
            rsa: [const { MaybeUninit::uninit() }; RSA_WORDS],
            #[cfg(tc_ec_verify)]
            ec: crate::ec::VerificationWorkspace::new(),
            signature_work,
        }
    }

    fn with_provider<T>(&mut self, invoke: impl FnOnce(sys::TC_X509_signature_provider) -> T) -> T {
        let rsa = sys::TC_RSA_workspace {
            words: self.rsa.as_mut_ptr().cast(),
            capacity: RSA_WORDS,
        };
        #[cfg(tc_ec_verify)]
        let ec = self.ec.native_ptr();
        #[cfg(not(tc_ec_verify))]
        let ec = ptr::null_mut();
        let workspace = sys::TC_X509_native_workspace {
            ec,
            rsa: if RSA_WORDS == 0 { ptr::null() } else { &rsa },
            signature_work: self.signature_work,
        };
        // SAFETY: The provider borrows the descriptor, which outlives the call.
        invoke(unsafe { sys::TC_X509_native_provider(&workspace) })
    }

    /// Hash ordered message parts and verify their signature.
    #[cfg(tc_capability = "x509-signature-native-message")]
    pub fn verify_message(
        &mut self,
        message: &SignedMessage<'_>,
        issuer: &PublicKey<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<(), Error> {
        self.with_provider(|provider| {
            let verify = provider.verify.ok_or(Error::Unsupported)?;
            // SAFETY: The provider context stays live while C reads the borrowed message parts.
            status(unsafe {
                verify(
                    provider.context,
                    MessagePart::native_parts(message.parts),
                    message.parts.len(),
                    &message.algorithm.native(),
                    span(message.signature),
                    &issuer.native(),
                    &mut budget.remaining,
                )
            })
        })
    }

    /// Verify a supplied digest with the requested signature parameters.
    #[cfg(tc_capability = "x509-signature-native-digest")]
    pub fn verify_digest(
        &mut self,
        digest: &SignedDigest<'_>,
        issuer: &PublicKey<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<(), Error> {
        self.with_provider(|provider| {
            let verify = provider.verify_digest.ok_or(Error::Unsupported)?;
            // SAFETY: The digest and issuer stay borrowed through the synchronous provider call.
            status(unsafe {
                verify(
                    provider.context,
                    span(digest.digest),
                    &digest.algorithm.native(),
                    span(digest.signature),
                    &issuer.native(),
                    &mut budget.remaining,
                )
            })
        })
    }
}

impl Default for NativeVerifier {
    fn default() -> Self {
        Self::new(sys::TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK as usize)
    }
}
