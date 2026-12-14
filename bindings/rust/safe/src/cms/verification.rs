// SPDX-License-Identifier: GPL-2.0-or-later
use super::VerificationPolicy;
use crate::{
    span, status,
    tlv::{Frames, Limits},
    x509::{resolved_digest_provider, PublicKey, SignatureBudget, SignedDigest},
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Caller-owned parsing frames and storage for a signature split into BER chunks.
pub struct SignatureWorkspace<'a, const DEPTH: usize> {
    /// Parser frames used during signature verification.
    pub frames: &'a mut Frames<DEPTH>,
    /// An empty buffer suffices for contiguous signatures.
    pub signature: &'a mut [u8],
}

/// Content to bind to the SignerInfo signature.
#[cfg(tc_cms_verify_content)]
pub enum Content<'a> {
    /// Original content bytes, including a detached or empty message.
    Bytes(&'a [u8]),
    /// A complete encoded OCTET STRING from SignedData. Constructed content
    /// contributes the concatenated payload of its primitive chunks.
    #[cfg(tc_capability = "cms-verify-ber")]
    EncodedOctets(&'a [u8]),
}

enum VerificationInput<'a> {
    #[cfg(tc_cms_verify_digest)]
    Digest(&'a [u8]),
    #[cfg(tc_cms_verify_content)]
    Content(Content<'a>),
}

/// Authenticate one encoded CMS signer against a supplied key.
///
/// Use the enclosing SignedData's content type, and check signer identity,
/// trust, digestAlgorithms and application algorithm policy separately.
/// The operation checks the signed attributes when present. Unsigned
/// attributes stay unauthenticated.
pub struct SignerVerification<'a> {
    /// Encoded CMS SignerInfo to verify.
    pub signer_info: &'a [u8],
    /// Contents of the eContentType OBJECT IDENTIFIER.
    pub content_type_oid: &'a [u8],
    /// Public key used to verify the selected signer.
    pub key: PublicKey<'a>,
    /// Policy applied to this operation.
    pub policy: VerificationPolicy,
    /// Resource limits for CMS parsing and verification.
    pub limits: Limits,
}

impl SignerVerification<'_> {
    /// Authenticate an independently computed content digest.
    ///
    /// Use the SignerInfo digest algorithm to hash the content. The verifier
    /// receives a temporary digest, signature, and key. Check the supplied
    /// algorithm and return [Error::Invalid] when the signature fails.
    #[cfg(tc_cms_verify_digest)]
    pub fn verify_digest<const DEPTH: usize>(
        &self,
        digest: &[u8],
        workspace: &mut SignatureWorkspace<'_, DEPTH>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.verify(VerificationInput::Digest(digest), workspace, budget, verify)
    }

    /// Hash and authenticate the original content.
    ///
    /// The selected profile must provide the SignerInfo digest algorithm.
    /// The callback verifies the resolved signature digest and parameters
    /// under the supplied key.
    #[cfg(tc_cms_verify_content)]
    pub fn verify_content<const DEPTH: usize>(
        &self,
        content: Content<'_>,
        workspace: &mut SignatureWorkspace<'_, DEPTH>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.verify(
            VerificationInput::Content(content),
            workspace,
            budget,
            verify,
        )
    }

    fn verify<const DEPTH: usize>(
        &self,
        input: VerificationInput<'_>,
        workspace: &mut SignatureWorkspace<'_, DEPTH>,
        budget: &mut SignatureBudget,
        mut verify: impl FnMut(
            &SignedDigest<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let policy = self.policy.native()?;
        let limits = self.limits.into();
        let mut signer = MaybeUninit::uninit();
        // SAFETY: SignerInfo spans borrow self.signer_info and can outlive the frame pass.
        status(unsafe {
            sys::tc_cms_signer_info_read_checked(
                span(self.signer_info),
                &policy,
                &limits,
                workspace.frames.native(),
                &mut budget.remaining,
                signer.as_mut_ptr(),
            )
        })?;
        // SAFETY: The checked reader initialized the signer on success.
        let signer = unsafe { signer.assume_init() };
        let key = self.key.native();
        let provider = resolved_digest_provider(&mut verify);
        let request = sys::TC_CMS_signer_verify_request {
            signer: &signer,
            content_type: span(self.content_type_oid),
            policy,
            key: &key,
            provider: &provider,
            limits: &limits,
        };
        let native_workspace = sys::TC_CMS_signature_workspace {
            frames: workspace.frames.native(),
            signature: workspace.signature.as_mut_ptr(),
            signature_capacity: workspace.signature.len(),
        };
        // SAFETY: C lends the typed digest and signature to the provider synchronously.
        status(unsafe {
            match input {
                #[cfg(tc_cms_verify_digest)]
                VerificationInput::Digest(digest) => sys::TC_CMS_signer_verify_digest(
                    &request,
                    span(digest),
                    &native_workspace,
                    &mut budget.remaining,
                ),
                #[cfg(tc_cms_verify_content)]
                VerificationInput::Content(content) => {
                    let (bytes, encoding) = match content {
                        Content::Bytes(bytes) => {
                            (bytes, sys::TC_CMS_content_encoding_TC_CMS_CONTENT_RAW)
                        }
                        #[cfg(tc_capability = "cms-verify-ber")]
                        Content::EncodedOctets(bytes) => (
                            bytes,
                            sys::TC_CMS_content_encoding_TC_CMS_CONTENT_BER_OCTETS,
                        ),
                    };
                    sys::TC_CMS_signer_verify_content(
                        &request,
                        span(bytes),
                        encoding,
                        &native_workspace,
                        &mut budget.remaining,
                    )
                }
            }
        })
    }
}
