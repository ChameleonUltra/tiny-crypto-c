// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(tc_x509_message_input, tc_x509_resolved_digest_callback))]
use super::AlgorithmIdentifier;
#[cfg(any(
    tc_x509_callback,
    tc_x509_signed_callback,
    tc_x509_resolved_digest_callback
))]
use super::PublicKey;
#[cfg(tc_capability = "x509-signature-certificate")]
use super::{certificate::parse, Certificate, CertificateWorkspace};
#[cfg(any(
    tc_capability = "x509-signature-message",
    tc_capability = "x509-signature-digest"
))]
use crate::span;
#[cfg(tc_x509_callback)]
use crate::status;
#[cfg(tc_capability = "x509-signature-certificate")]
use crate::tlv::Limits;
use crate::Error;
#[cfg(any(
    tc_x509_callback,
    tc_key_challenge,
    tc_x509_signed_callback,
    tc_x509_resolved_digest_callback
))]
use core::ffi::c_void;
#[cfg(any(tc_x509_signed_callback, tc_x509_resolved_digest_callback))]
use core::slice;
#[cfg(any(
    tc_x509_callback,
    tc_x509_digest_input,
    tc_x509_path,
    tc_x509_signed_callback,
    tc_x509_resolved_digest_callback
))]
use tiny_crypto_c_sys as sys;

#[cfg(tc_x509_message_input)]
pub use crate::byte_part::BytePart as MessagePart;

/// Work available to the X.509 signature operation and its verifier.
pub struct SignatureBudget {
    pub(crate) remaining: usize,
}

impl SignatureBudget {
    /// Limit the total work available for signature processing.
    pub const fn new(units: usize) -> Self {
        Self { remaining: units }
    }

    /// Work units left after the operation.
    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    /// Charge verifier work. Exhaustion clears the remaining budget.
    pub fn charge(&mut self, units: usize) -> Result<(), Error> {
        match self.remaining.checked_sub(units) {
            Some(remaining) => {
                self.remaining = remaining;
                Ok(())
            }
            None => {
                self.remaining = 0;
                Err(Error::Limit)
            }
        }
    }
}

#[cfg(any(
    tc_capability = "x509-signature-certificate",
    tc_capability = "x509-signature-message"
))]
unsafe fn call_verifier<F: FnMut(&mut SignatureBudget) -> Result<(), Error>>(
    context: *mut c_void,
    remaining: *mut usize,
) -> sys::TC_X509_signature_result {
    // SAFETY: The stack closure stays exclusively borrowed for this callback.
    let context = unsafe { &mut *context.cast::<F>() };
    // SAFETY: The validator lends its unique work counter for this invocation.
    with_signature_budget(unsafe { &mut *remaining }, context)
}

#[cfg(any(
    tc_x509_callback,
    tc_x509_path,
    tc_key_challenge,
    tc_x509_signed_callback,
    tc_x509_resolved_digest_callback
))]
pub(super) fn with_signature_budget(
    remaining: &mut usize,
    invoke: impl FnOnce(&mut SignatureBudget) -> Result<(), Error>,
) -> sys::TC_X509_signature_result {
    let mut budget = SignatureBudget::new(*remaining);
    let result = invoke(&mut budget);
    *remaining = budget.remaining;
    match result {
        Ok(()) => sys::TC_result_TC_RESULT_OK,
        Err(Error::Invalid) => sys::TC_result_TC_RESULT_INVALID,
        Err(Error::Limit) => sys::TC_result_TC_RESULT_LIMIT,
        Err(Error::Unsupported) => sys::TC_result_TC_RESULT_UNSUPPORTED,
        Err(_) => sys::TC_result_TC_RESULT_ERROR,
    }
}

#[cfg(any(
    tc_capability = "x509-signature-certificate",
    tc_capability = "x509-signature-message"
))]
fn message_provider<F: FnMut(&mut SignatureBudget) -> Result<(), Error>>(
    verifier: &mut F,
) -> sys::TC_X509_signature_provider {
    unsafe extern "C" fn verify<F: FnMut(&mut SignatureBudget) -> Result<(), Error>>(
        context: *mut c_void,
        _: *const sys::TC_bytes,
        _: usize,
        _: *const sys::TC_DER_algorithm,
        _: sys::TC_bytes,
        _: *const sys::TC_X509_public_key,
        work: *mut usize,
    ) -> sys::TC_X509_signature_result {
        // SAFETY: This provider pairs the live F closure with the validator's counter.
        unsafe { call_verifier::<F>(context, work) }
    }

    sys::TC_X509_signature_provider {
        verify: Some(verify::<F>),
        verify_digest: None,
        context: (verifier as *mut F).cast(),
    }
}

#[cfg(any(tc_capability = "x509-signature-digest", tc_key_challenge))]
pub(super) fn digest_provider<
    F: FnMut(sys::TC_bytes, &mut SignatureBudget) -> Result<(), Error>,
>(
    verifier: &mut F,
) -> sys::TC_X509_signature_provider {
    unsafe extern "C" fn verify<
        F: FnMut(sys::TC_bytes, &mut SignatureBudget) -> Result<(), Error>,
    >(
        context: *mut c_void,
        digest: sys::TC_bytes,
        _: *const sys::TC_signature_algorithm,
        _: sys::TC_bytes,
        _: *const sys::TC_X509_public_key,
        work: *mut usize,
    ) -> sys::TC_X509_signature_result {
        // SAFETY: The paired callback receives exclusive access to the original F.
        let verifier = unsafe { &mut *context.cast::<F>() };
        // SAFETY: The validator pauses updates to work while this callback runs.
        with_signature_budget(unsafe { &mut *work }, |budget| verifier(digest, budget))
    }

    sys::TC_X509_signature_provider {
        verify: None,
        verify_digest: Some(verify::<F>),
        context: (verifier as *mut F).cast(),
    }
}

/// Lend one native callback span until the callback returns. The native
/// validator borrows immutable encodings from the target and source.
#[cfg(any(tc_x509_signed_callback, tc_x509_resolved_digest_callback))]
unsafe fn lend(bytes: sys::TC_bytes, _call: &()) -> Result<&[u8], Error> {
    if bytes.data.is_null() || bytes.length > isize::MAX as usize {
        return Err(Error::NativeFailure);
    }
    // SAFETY: The caller lends one initialized range for the lifetime of _call.
    Ok(unsafe { slice::from_raw_parts(bytes.data, bytes.length) })
}

#[cfg(tc_x509_signed_callback)]
unsafe fn lend_signed_der(
    mut verifier: impl FnMut(
        &SignedMessage<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
    message: *const sys::TC_bytes,
    count: usize,
    algorithm: *const sys::TC_DER_algorithm,
    signature: sys::TC_bytes,
    issuer: *const sys::TC_X509_public_key,
    work: *mut usize,
) -> sys::TC_X509_signature_result {
    // SAFETY: The provider owns the work counter until it returns to C.
    with_signature_budget(unsafe { &mut *work }, |budget| {
        if count != 1 {
            return Err(Error::NativeFailure);
        }
        let call = ();
        // SAFETY: All descriptor spans remain readable until this callback returns.
        let bytes = |part| unsafe { lend(part, &call) };
        // SAFETY: The count check guarantees a single message descriptor.
        let parts = [MessagePart::new(bytes(unsafe { message.read() })?)];
        let signed = SignedMessage {
            parts: &parts,
            // SAFETY: The callback receives an initialized DER algorithm descriptor.
            algorithm: AlgorithmIdentifier::from_native_spans(unsafe { algorithm.read() }, bytes)?,
            signature: bytes(signature)?,
        };
        // SAFETY: The issuer descriptor contains only values and borrowed spans.
        let issuer = unsafe { issuer.read() };
        let issuer = PublicKey::from_native_spans(
            issuer,
            |algorithm| AlgorithmIdentifier::from_native_spans(algorithm, bytes),
            bytes,
        )?;
        verifier(&signed, &issuer, budget)
    })
}

#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-path-discover-source",
    tc_capability = "x509-ocsp-verify",
    tc_piv_cvc_verify
))]
pub(crate) fn signed_der_provider<F>(verifier: &mut F) -> sys::TC_X509_signature_provider
where
    F: FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
{
    unsafe extern "C" fn verify<F>(
        context: *mut c_void,
        message: *const sys::TC_bytes,
        count: usize,
        algorithm: *const sys::TC_DER_algorithm,
        signature: sys::TC_bytes,
        issuer: *const sys::TC_X509_public_key,
        work: *mut usize,
    ) -> sys::TC_X509_signature_result
    where
        F: FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    {
        // SAFETY: Its provider, descriptors and work counter are valid for this call.
        unsafe {
            lend_signed_der(
                &mut *context.cast::<F>(),
                message,
                count,
                algorithm,
                signature,
                issuer,
                work,
            )
        }
    }

    sys::TC_X509_signature_provider {
        verify: Some(verify::<F>),
        verify_digest: None,
        context: (verifier as *mut F).cast(),
    }
}

#[cfg(tc_x509_resolved_digest_callback)]
unsafe fn lend_resolved_digest(
    mut verifier: impl FnMut(
        &SignedDigest<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
    digest: sys::TC_bytes,
    algorithm: *const sys::TC_signature_algorithm,
    signature: sys::TC_bytes,
    issuer: *const sys::TC_X509_public_key,
    work: *mut usize,
) -> sys::TC_X509_signature_result {
    // SAFETY: The digest callback has exclusive access to this work counter.
    with_signature_budget(unsafe { &mut *work }, |budget| {
        let call = ();
        // SAFETY: The native validator keeps all digest and key spans alive through call.
        let bytes = |part| unsafe { lend(part, &call) };
        let signed = SignedDigest {
            digest: bytes(digest)?,
            // SAFETY: C supplies a resolved signature algorithm for this digest.
            algorithm: DigestSignature::from_native(unsafe { &*algorithm })?,
            signature: bytes(signature)?,
        };
        let issuer = PublicKey::from_native_spans(
            // SAFETY: The copied key descriptor borrows its issuer bytes for this call.
            unsafe { issuer.read() },
            |algorithm| AlgorithmIdentifier::from_native_spans(algorithm, bytes),
            bytes,
        )?;
        verifier(&signed, &issuer, budget)
    })
}

#[cfg(any(
    tc_cms_verify,
    tc_capability = "x509-crl-verify-prepared",
    tc_piv_key_proof
))]
pub(crate) fn resolved_digest_provider<F>(verifier: &mut F) -> sys::TC_X509_signature_provider
where
    F: FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
{
    unsafe extern "C" fn verify<F>(
        context: *mut c_void,
        digest: sys::TC_bytes,
        algorithm: *const sys::TC_signature_algorithm,
        signature: sys::TC_bytes,
        issuer: *const sys::TC_X509_public_key,
        work: *mut usize,
    ) -> sys::TC_X509_signature_result
    where
        F: FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    {
        // SAFETY: The verifier borrows digest, signature and key bytes for this callback.
        unsafe {
            lend_resolved_digest(
                &mut *context.cast::<F>(),
                digest,
                algorithm,
                signature,
                issuer,
                work,
            )
        }
    }

    sys::TC_X509_signature_provider {
        verify: None,
        verify_digest: Some(verify::<F>),
        context: (verifier as *mut F).cast(),
    }
}

/// The input to one signature check in a CMS signer path.
#[cfg(tc_cms_signer_path)]
pub enum SignerPathSignature<'a> {
    /// The resolved CMS signature digest, under the candidate signer key.
    Cms(&'a SignedDigest<'a>),
    /// A certificate's original TBS encoding, under its issuer key.
    Certificate(&'a SignedMessage<'a>),
}

#[cfg(any(tc_cms_signer_path, tc_capability = "x509-crl-resolve"))]
pub(super) mod provider_input {
    use super::{SignedDigest, SignedMessage};

    /// The original message or precomputed digest supplied for signature verification.
    pub enum SignatureInput<'a> {
        /// Signed DER bytes and their encoded algorithm identifier.
        Message(&'a SignedMessage<'a>),
        /// Precomputed digest and resolved signature algorithm.
        Digest(&'a SignedDigest<'a>),
    }
}

#[cfg(any(tc_cms_signer_path, tc_capability = "x509-crl-resolve"))]
use provider_input::SignatureInput;

#[cfg(any(tc_cms_signer_path, tc_capability = "x509-crl-resolve"))]
pub(crate) fn message_digest_provider<F>(verifier: &mut F) -> sys::TC_X509_signature_provider
where
    F: FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
{
    unsafe extern "C" fn message<F>(
        context: *mut c_void,
        message: *const sys::TC_bytes,
        count: usize,
        algorithm: *const sys::TC_DER_algorithm,
        signature: sys::TC_bytes,
        issuer: *const sys::TC_X509_public_key,
        work: *mut usize,
    ) -> sys::TC_X509_signature_result
    where
        F: FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    {
        // SAFETY: Native path operations call both providers synchronously.
        let verifier = unsafe { &mut *context.cast::<F>() };
        // SAFETY: The validator lends these DER descriptors and exclusive work counter.
        unsafe {
            lend_signed_der(
                |signed, key, budget| verifier(SignatureInput::Message(signed), key, budget),
                message,
                count,
                algorithm,
                signature,
                issuer,
                work,
            )
        }
    }

    unsafe extern "C" fn digest<F>(
        context: *mut c_void,
        digest: sys::TC_bytes,
        algorithm: *const sys::TC_signature_algorithm,
        signature: sys::TC_bytes,
        issuer: *const sys::TC_X509_public_key,
        work: *mut usize,
    ) -> sys::TC_X509_signature_result
    where
        F: FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
    {
        // SAFETY: Both callbacks use the same F serially during validation.
        let verifier = unsafe { &mut *context.cast::<F>() };
        // SAFETY: The digest and issuer bytes remain live until control returns to C.
        unsafe {
            lend_resolved_digest(
                |signed, key, budget| verifier(SignatureInput::Digest(signed), key, budget),
                digest,
                algorithm,
                signature,
                issuer,
                work,
            )
        }
    }

    sys::TC_X509_signature_provider {
        verify: Some(message::<F>),
        verify_digest: Some(digest::<F>),
        context: (verifier as *mut F).cast(),
    }
}

/// Ordered message segments and their DER signature metadata.
#[cfg(tc_x509_message_input)]
pub struct SignedMessage<'a> {
    /// Ordered message segments hashed as a single concatenation.
    pub parts: &'a [MessagePart<'a>],
    /// Signature scheme and parameters required to verify these bytes.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// Signature bytes to check against the original signed data.
    pub signature: &'a [u8],
}

/// Verify a signature over the ordered concatenation of the message parts.
///
/// The closure checks algorithm and key compatibility and performs the
/// cryptographic verification using its remaining work budget. Return an
/// error for an invalid signature. The closure must avoid unwinding across
/// the native call.
#[cfg(tc_capability = "x509-signature-message")]
pub fn verify_message(
    message: &SignedMessage<'_>,
    issuer: &PublicKey<'_>,
    budget: &mut SignatureBudget,
    mut verify: impl FnMut(
        &SignedMessage<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut call = |budget: &mut SignatureBudget| verify(message, issuer, budget);
    let provider = message_provider(&mut call);
    // SAFETY: The parts, issuer and stack closure remain live for synchronous verification.
    status(unsafe {
        sys::TC_X509_signature_verify_message(
            MessagePart::native_parts(message.parts),
            message.parts.len(),
            &message.algorithm.native(),
            span(message.signature),
            &issuer.native(),
            &provider,
            &mut budget.remaining,
        )
    })
}

#[cfg(all(
    tc_capability = "x509-signature-certificate",
    not(tc_capability = "x509-certificate-read")
))]
#[doc = r#"
The certificate-only verifier parses its input internally. Standalone
certificate parsing needs its own selector.

```compile_fail
use tiny_crypto_rust::x509::read_certificate;
```
"#]
mod verification_only {}

/// Parse a complete certificate and verify its original TBSCertificate.
///
/// The closure performs cryptographic verification. Apply issuer identity
/// and trust, validity, and revocation checks before relying on the result.
#[cfg(tc_capability = "x509-signature-certificate")]
pub fn verify_certificate_der<'a, const DEPTH: usize, const EXTENSIONS: usize>(
    der: &'a [u8],
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, EXTENSIONS>,
    issuer: &PublicKey<'_>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<Certificate<'a>, Error> {
    let certificate = parse(der, limits, workspace)?;
    verify_parsed_certificate(&certificate, issuer, budget, verify)?;
    Ok(certificate)
}

/// Verify the original TBSCertificate under a supplied issuer key.
///
/// The closure performs cryptographic verification as for any other signed
/// message. Validate issuer identity and trust, validity and revocation
/// separately. The closure must avoid unwinding across the native call.
#[cfg(all(
    tc_capability = "x509-signature-certificate",
    tc_capability = "x509-certificate-read"
))]
pub fn verify_certificate(
    certificate: &Certificate<'_>,
    issuer: &PublicKey<'_>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<(), Error> {
    verify_parsed_certificate(certificate, issuer, budget, verify)
}

#[cfg(tc_capability = "x509-signature-certificate")]
fn verify_parsed_certificate(
    certificate: &Certificate<'_>,
    issuer: &PublicKey<'_>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<(), Error> {
    with_certificate_provider(
        certificate,
        issuer,
        budget,
        verify,
        // SAFETY: The provider and work pointer borrow the enclosing verification call.
        |provider, work| unsafe {
            sys::TC_X509_signature_verify(&certificate.native(), &issuer.native(), provider, work)
        },
    )
}

/// Check one issuer link, comparing the name before verifying the original signature.
///
/// Supply the issuer's complete DER Name and public key. The verifier must check the
/// requested algorithm and signature without unwinding. Name comparison and the
/// verifier share one budget. Trust, CA authorization, time and revocation are separate.
#[cfg(all(
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-certificate",
    tc_capability = "x509-name-equal"
))]
pub fn check_issuer(
    certificate: &Certificate<'_>,
    issuer_name: &[u8],
    issuer: &PublicKey<'_>,
    limits: Limits,
    names: &mut super::name::NameWorkspace<'_>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<(), Error> {
    with_certificate_provider(
        certificate,
        issuer,
        budget,
        verify,
        // SAFETY: The name workspace is exclusive and all issuer spans outlive the call.
        |provider, work| unsafe {
            sys::TC_X509_issuer_check(
                &certificate.native(),
                crate::span(issuer_name),
                &issuer.native(),
                provider,
                &limits.into(),
                &names.native(),
                work,
            )
        },
    )
}

#[cfg(tc_capability = "x509-signature-certificate")]
fn with_certificate_provider(
    certificate: &Certificate<'_>,
    issuer: &PublicKey<'_>,
    budget: &mut SignatureBudget,
    mut verify: impl FnMut(
        &SignedMessage<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
    run: impl FnOnce(&sys::TC_X509_signature_provider, &mut usize) -> sys::TC_X509_signature_result,
) -> Result<(), Error> {
    let parts = [MessagePart::new(certificate.signed_bytes())];
    let signed = SignedMessage {
        parts: &parts,
        algorithm: certificate.signature_algorithm(),
        signature: certificate.signature(),
    };
    let mut call = |budget: &mut SignatureBudget| verify(&signed, issuer, budget);
    let provider = message_provider(&mut call);
    status(run(&provider, &mut budget.remaining))
}

/// Algorithm parameters for a precomputed message digest.
#[cfg(tc_x509_digest_input)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestSignature {
    /// Verify an elliptic curve digital signature.
    Ecdsa {
        /// Message digest algorithm used by the signature scheme.
        hash: crate::DigestAlgorithm,
    },
    /// RSA signature with PKCS #1 v1.5 encoding.
    RsaPkcs1v15 {
        /// Message digest algorithm used by the signature scheme.
        hash: crate::DigestAlgorithm,
    },
    /// RSA-PSS signature with explicit mask digest and salt length.
    RsaPss {
        /// Message digest algorithm used by the signature scheme.
        hash: crate::DigestAlgorithm,
        /// Digest used by the mask generation function.
        mgf_hash: crate::DigestAlgorithm,
        /// Length of the PSS salt in bytes.
        salt_bytes: u32,
    },
}

#[cfg(tc_x509_digest_input)]
impl DigestSignature {
    #[cfg(tc_x509_resolved_digest_callback)]
    pub(crate) fn from_native(algorithm: &sys::TC_signature_algorithm) -> Result<Self, Error> {
        let hash = crate::DigestAlgorithm::from_native(algorithm.hash)?;
        match algorithm.scheme {
            sys::TC_signature_scheme_TC_SIGNATURE_ECDSA => Ok(Self::Ecdsa { hash }),
            sys::TC_signature_scheme_TC_SIGNATURE_RSA_V15 => Ok(Self::RsaPkcs1v15 { hash }),
            sys::TC_signature_scheme_TC_SIGNATURE_RSA_PSS => Ok(Self::RsaPss {
                hash,
                mgf_hash: crate::DigestAlgorithm::from_native(algorithm.mgf_hash)?,
                salt_bytes: algorithm.salt_length,
            }),
            _ => Err(Error::Unsupported),
        }
    }

    #[cfg(any(
        tc_capability = "x509-signature-digest",
        tc_capability = "x509-signature-native-digest",
        tc_key_challenge,
    ))]
    pub(super) fn native(self) -> sys::TC_signature_algorithm {
        let (scheme, hash, mgf_hash, salt_length) = match self {
            Self::Ecdsa { hash } => (sys::TC_signature_scheme_TC_SIGNATURE_ECDSA, hash, None, 0),
            Self::RsaPkcs1v15 { hash } => {
                (sys::TC_signature_scheme_TC_SIGNATURE_RSA_V15, hash, None, 0)
            }
            Self::RsaPss {
                hash,
                mgf_hash,
                salt_bytes,
            } => (
                sys::TC_signature_scheme_TC_SIGNATURE_RSA_PSS,
                hash,
                Some(mgf_hash),
                salt_bytes,
            ),
        };
        sys::TC_signature_algorithm {
            scheme,
            hash: hash.native(),
            mgf_hash: mgf_hash.map_or(
                sys::TC_hash_algorithm_TC_HASH_UNKNOWN,
                crate::DigestAlgorithm::native,
            ),
            salt_length,
        }
    }
}

/// Digest and signature for a resolved signature algorithm.
#[cfg(tc_x509_digest_input)]
pub struct SignedDigest<'a> {
    /// Precomputed message hash required by the signature algorithm.
    pub digest: &'a [u8],
    /// Signature scheme and parameters required to verify these bytes.
    pub algorithm: DigestSignature,
    /// Signature bytes to check against the original signed data.
    pub signature: &'a [u8],
}

/// Verify a signature over a precomputed digest of the declared length.
///
/// The closure checks key restrictions and performs cryptographic
/// verification. The caller associates the digest with the signed bytes.
/// The closure must avoid unwinding across the native call.
#[cfg(tc_capability = "x509-signature-digest")]
pub fn verify_digest(
    digest: &SignedDigest<'_>,
    issuer: &PublicKey<'_>,
    budget: &mut SignatureBudget,
    mut verify: impl FnMut(&SignedDigest<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut call = |_: sys::TC_bytes, budget: &mut SignatureBudget| verify(digest, issuer, budget);
    let provider = digest_provider(&mut call);
    // SAFETY: The digest inputs and provider closure remain live until C returns.
    status(unsafe {
        sys::TC_X509_signature_verify_digest(
            span(digest.digest),
            &digest.algorithm.native(),
            span(digest.signature),
            &issuer.native(),
            &provider,
            &mut budget.remaining,
        )
    })
}
