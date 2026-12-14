// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Elliptic-curve keys, full points, ECDH and signature checks using the installed host ABI.
//! Declare beside `ffi`, `parse`, `drbg` and `hashing`. The verifier checks a signature
//! over the digest you provide. Establish trust in the public key separately.
//!
//! ```
//! use tiny_crypto_host::asymmetric::{Curve, Error};
//!
//! fn check_signature(public_key: &[u8], digest: &[u8; 32], signature: &[u8; 64]) -> Result<(), Error> {
//!     Curve::P256.verify_ecdsa(public_key, digest, signature)
//! }
//! ```

pub use super::parse::Error;
use super::{
    ffi,
    hashing::Algorithm,
    parse::{check, span, wipe, workspace, Storage, BAD_LAYOUT},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
/// Named curve selecting the field size and encoded point length.
pub enum Curve {
    /// NIST P-192, with 24-byte coordinates.
    P192 = ffi::TC_FFI_P192,
    /// NIST P-256, with 32-byte coordinates.
    P256 = ffi::TC_FFI_P256,
    /// NIST P-384, with 48-byte coordinates.
    P384 = ffi::TC_FFI_P384,
    /// NIST P-521, with 66-byte coordinates.
    P521 = ffi::TC_FFI_P521,
    /// Brainpool P256r1, with 32-byte coordinates.
    BrainpoolP256 = ffi::TC_FFI_BRAINPOOL_P256,
    /// Brainpool P384r1, with 48-byte coordinates.
    BrainpoolP384 = ffi::TC_FFI_BRAINPOOL_P384,
    /// Brainpool P512r1 with 64-byte coordinates.
    BrainpoolP512 = ffi::TC_FFI_BRAINPOOL_P512,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
/// Public point computation or agreement operation.
pub enum PointOperation {
    /// Add two points on the selected curve.
    Add = ffi::TC_FFI_EC_POINT_ADD,
    /// Multiply a point by the supplied scalar.
    Multiply = ffi::TC_FFI_EC_POINT_MULTIPLY,
    /// Multiply the curve generator by the private scalar.
    DerivePublicKey = ffi::TC_FFI_EC_PUBLIC_KEY,
    /// Check whether the public point is valid for the selected curve.
    ValidatePublicKey = ffi::TC_FFI_EC_VALIDATE,
    /// Derive the ECDH shared X coordinate.
    Agree = ffi::TC_FFI_EC_ECDH,
}

/// Borrow a private scalar and its uncompressed SEC 1 point.
pub struct SigningKey<'a> {
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
    /// Secret scalar encoded as big-endian bytes.
    pub private: &'a [u8],
    /// Matching encoded public point.
    pub public: &'a [u8],
}

impl SigningKey<'_> {
    /// Sign a precomputed digest using RFC 6979. Write fixed-width r || s.
    pub fn sign_digest(
        &self,
        hash: Algorithm,
        digest: &[u8],
        signature: &mut [u8],
        attempts: usize,
        work: &mut u32,
    ) -> Result<(), Error> {
        // SAFETY: All inputs outlive the call. The output and work are exclusive.
        check(unsafe {
            ffi::TC_FFI_ecdsa_sign_digest(
                self.curve as u32,
                hash as u32,
                span(self.private),
                span(self.public),
                span(digest),
                workspace(signature),
                attempts,
                work,
            )
        })
    }

    /// Sign with a fresh random nonce. Return true only after filling the whole
    /// request with fresh cryptographic randomness. Write fixed-width r || s.
    pub fn sign_digest_random<F: FnMut(&mut [u8]) -> bool>(
        &self,
        digest: &[u8],
        signature: &mut [u8],
        entropy: &mut F,
        attempts: usize,
        work: &mut u32,
    ) -> Result<(), Error> {
        let source = entropy_source(entropy);
        // SAFETY: The source borrows F for this synchronous call only. The key,
        // digest, output, callback and work have disjoint writable storage.
        check(unsafe {
            ffi::TC_FFI_ecdsa_sign_digest_external_random(
                self.curve as u32,
                span(self.private),
                span(self.public),
                span(digest),
                workspace(signature),
                &source,
                attempts,
                work,
            )
        })
    }
}

fn entropy_source<F: FnMut(&mut [u8]) -> bool>(entropy: &mut F) -> ffi::TC_FFI_entropy {
    ffi::TC_FFI_entropy {
        fill: Some(super::drbg::fill_entropy::<F>),
        context: core::ptr::from_mut(entropy).cast(),
    }
}

fn scratch(requirements: Option<(usize, usize)>) -> Result<Storage, Error> {
    let (size, alignment) = requirements.ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
    Storage::new(size, alignment)
}

impl Curve {
    /// Generate a scalar and matching uncompressed point. Return true only
    /// after supplying fresh cryptographic randomness for every requested byte.
    /// Wipe the private scalar after use.
    pub fn generate_key_pair<F: FnMut(&mut [u8]) -> bool>(
        self,
        private: &mut [u8],
        public: &mut [u8],
        entropy: &mut F,
        attempts: usize,
        work: &mut u32,
    ) -> Result<(), Error> {
        let source = entropy_source(entropy);
        // SAFETY: Exclusive borrows keep all outputs and the callback disjoint.
        // The native call retains no pointers.
        check(unsafe {
            ffi::TC_FFI_ec_generate_key_pair(
                self as u32,
                workspace(private),
                workspace(public),
                &source,
                attempts,
                work,
            )
        })
    }

    /// Encoded point length in bytes, including the SEC 1 uncompressed prefix.
    /// Returns `None` if all point and key operations are disabled for this
    /// curve. Check [`Self::point_work`] for each operation you need.
    pub fn point_size(self) -> Option<usize> {
        // SAFETY: scalar size query.
        let size = unsafe { ffi::TC_FFI_ec_point_size(self as u32) };
        (size != 0).then_some(size)
    }

    /// Work units charged for one point operation, or `None` if unavailable.
    pub fn point_work(self, operation: PointOperation) -> Option<u32> {
        // SAFETY: scalar budget query.
        let cost = unsafe { ffi::TC_FFI_ec_point_work(self as u32, operation as u32) };
        (cost != 0).then_some(cost)
    }

    /// Point scratch size and alignment, both in bytes.
    pub fn point_workspace(self) -> Option<(usize, usize)> {
        // SAFETY: scalar queries for the same curve.
        let (size, align) = unsafe {
            (
                ffi::TC_FFI_ec_point_workspace_size(self as u32),
                ffi::TC_FFI_ec_point_workspace_alignment(self as u32),
            )
        };
        (size != 0).then_some((size, align))
    }

    /// Allocate aligned scratch once for several operations on this curve.
    pub fn points(self) -> Result<Points, Error> {
        let size = self.point_size().ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        if size < 3 || size % 2 != 1 {
            return Err(BAD_LAYOUT);
        }
        Ok(Points {
            curve: self,
            size,
            storage: scratch(self.point_workspace())?,
        })
    }

    /// ECDSA scratch size and alignment in bytes, or `None` if unavailable.
    pub fn ecdsa_workspace(self) -> Option<(usize, usize)> {
        // SAFETY: scalar queries for the same curve.
        let (size, align) = unsafe {
            (
                ffi::TC_FFI_ecdsa_workspace_size(self as u32),
                ffi::TC_FFI_ecdsa_workspace_alignment(self as u32),
            )
        };
        (size != 0).then_some((size, align))
    }

    /// Verify a precomputed digest with an uncompressed SEC 1 key and
    /// a fixed-width big-endian `r || s` signature. Malformed keys, malformed
    /// signatures and verification failures all report `TC_FFI_INVALID`.
    pub fn verify_ecdsa(self, key: &[u8], digest: &[u8], signature: &[u8]) -> Result<(), Error> {
        let mut storage = scratch(self.ecdsa_workspace())?;
        // SAFETY: the aligned native workspace is separate from all borrowed inputs.
        check(unsafe {
            ffi::TC_FFI_ecdsa_verify(
                self as u32,
                key.as_ptr(),
                key.len(),
                digest.as_ptr(),
                digest.len(),
                signature.as_ptr(),
                signature.len(),
                &workspace(storage.as_mut_slice()),
            )
        })
    }
}

/// The fixed-width big-endian X coordinate from ECDH. Dropping the owner
/// wipes its allocation. Any copies are the caller's responsibility.
pub struct SharedSecret(Storage);

impl SharedSecret {
    /// Borrow the secret for the protocol's key derivation step.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        wipe(self.0.as_mut_slice());
    }
}

/// Reusable aligned storage. Points use the uncompressed SEC 1 encoding
/// `04 || X || Y`. Queries on [`Curve`] give the output size and work cost.
/// An invalid point can still consume work once arithmetic starts. Use the
/// updated remaining budget on the next call, including after errors.
///
/// On the full profile, derive the public key for 2 and use 1 as the local
/// scalar. These public test values make the ECDH output easy to check.
///
/// ```
/// use tiny_crypto_host::{ffi, asymmetric::{Curve, PointOperation, Error}};
///
/// fn main() -> Result<(), Error> {
///     assert!(ffi::layouts_match());
///     let curve = Curve::P256;
///     let mut points = curve.points()?;
///     let mut remaining = 0u32;
///     for op in [PointOperation::DerivePublicKey, PointOperation::Agree] {
///         let cost = curve.point_work(op).ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
///         remaining = remaining.checked_add(cost).ok_or(Error(ffi::TC_FFI_LIMIT))?;
///     }
///     let mut one = [0; 32];
///     one[31] = 1;
///     let mut two = [0; 32];
///     two[31] = 2;
///     let mut out = [0; 65];
///     let peer = points.derive_public_key(&two, &mut out, &mut remaining)?;
///     let secret = points.agree(&one, peer, &mut remaining)?;
///     assert_eq!(secret.as_bytes(), &peer[1..33]);
///     assert_eq!(remaining, 0);
///     Ok(())
/// }
/// ```
pub struct Points {
    curve: Curve,
    size: usize,
    storage: Storage,
}

impl Points {
    /// Derive the uncompressed public key from a fixed-width big-endian scalar.
    /// The caller owns the scalar and must clear it after use.
    pub fn derive_public_key<'a>(
        &mut self,
        scalar: &[u8],
        output: &'a mut [u8],
        remaining: &mut u32,
    ) -> Result<&'a [u8], Error> {
        self.evaluate(
            PointOperation::DerivePublicKey,
            scalar,
            &[],
            output,
            remaining,
        )
    }

    /// Check the SEC 1 encoding and curve membership. Authenticate the
    /// origin of the peer key separately.
    pub fn validate_public_key(&mut self, key: &[u8], remaining: &mut u32) -> Result<(), Error> {
        self.evaluate(
            PointOperation::ValidatePublicKey,
            key,
            &[],
            &mut [],
            remaining,
        )?;
        Ok(())
    }

    /// Validate the peer point and derive the shared X coordinate. The caller
    /// owns the fixed-width big-endian scalar and must clear it after use.
    pub fn agree(
        &mut self,
        scalar: &[u8],
        peer: &[u8],
        remaining: &mut u32,
    ) -> Result<SharedSecret, Error> {
        let mut secret = SharedSecret(Storage::new((self.size - 1) / 2, 1)?);
        self.evaluate(
            PointOperation::Agree,
            scalar,
            peer,
            secret.0.as_mut_slice(),
            remaining,
        )?;
        Ok(secret)
    }

    /// Add two points on this curve and return the encoded sum.
    pub fn add<'a>(
        &mut self,
        left: &[u8],
        right: &[u8],
        output: &'a mut [u8],
        remaining: &mut u32,
    ) -> Result<&'a [u8], Error> {
        self.evaluate(PointOperation::Add, left, right, output, remaining)
    }

    /// Multiply a point by a fixed-width big-endian scalar and return both coordinates.
    pub fn multiply<'a>(
        &mut self,
        scalar: &[u8],
        base: &[u8],
        output: &'a mut [u8],
        remaining: &mut u32,
    ) -> Result<&'a [u8], Error> {
        self.evaluate(PointOperation::Multiply, scalar, base, output, remaining)
    }

    fn evaluate<'a>(
        &mut self,
        op: PointOperation,
        first: &[u8],
        second: &[u8],
        output: &'a mut [u8],
        remaining: &mut u32,
    ) -> Result<&'a [u8], Error> {
        // SAFETY: exclusive borrows ensure separate output, work and aligned
        // scratch. The inputs may alias each other and outlive the call.
        check(unsafe {
            ffi::TC_FFI_ec_point(
                self.curve as u32,
                op as u32,
                span(first),
                span(second),
                workspace(output),
                &workspace(self.storage.as_mut_slice()),
                remaining,
            )
        })?;
        match op {
            PointOperation::ValidatePublicKey | PointOperation::Agree => Ok(output),
            _ => output.get(..self.size).ok_or(BAD_LAYOUT),
        }
    }
}

/// Whether the library includes this RSA modulus width, in bits.
/// Check availability of the specific operation separately.
pub fn rsa_modulus_supported(bits: usize) -> Result<bool, Error> {
    let mut supported = 0;
    // SAFETY: The only pointer receives one local integer.
    check(unsafe { ffi::TC_FFI_rsa_modulus_supported(bits, &mut supported) })?;
    Ok(supported != 0)
}

/// Check the odd public exponent range in FIPS 186-5 A.1.1. The exponent
/// is an unsigned big-endian magnitude. Leading zero bytes are ignored.
pub fn rsa_exponent_in_fips_range(exponent: &[u8]) -> Result<bool, Error> {
    let mut accepted = 0;
    // SAFETY: The input slice and separate output live through the call.
    check(unsafe { ffi::TC_FFI_rsa_exponent_in_fips_range(span(exponent), &mut accepted) })?;
    Ok(accepted != 0)
}

/// Scratch size and alignment, both in bytes, for [`rsa_raw_public`].
/// The modulus length is in bytes. Disabled widths return `None`.
pub fn rsa_raw_public_workspace(modulus_length: usize) -> Option<(usize, usize)> {
    // SAFETY: Both queries take the same scalar byte length.
    let (size, alignment) = unsafe {
        (
            ffi::TC_FFI_rsa_public_workspace_size(modulus_length),
            ffi::TC_FFI_rsa_public_workspace_alignment(modulus_length),
        )
    };
    (size != 0).then_some((size, alignment))
}

/// Apply the public exponent to a fixed-width big-endian integer below the
/// modulus. Return the modulus-width prefix of `output`. Use
/// [`RsaScheme::verify_digest`] to check a signature and its encoding.
pub fn rsa_raw_public<'a>(
    modulus: &[u8],
    exponent: &[u8],
    input: &[u8],
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let mut storage = scratch(rsa_raw_public_workspace(modulus.len()))?;
    // SAFETY: The borrowed inputs, exclusive output and fresh aligned scratch
    // remain live for the operation. Each descriptor carries the slice length.
    check(unsafe {
        ffi::TC_FFI_rsa_raw_public(
            span(modulus),
            span(exponent),
            span(input),
            output.as_mut_ptr(),
            output.len(),
            &workspace(storage.as_mut_slice()),
        )
    })?;
    output.get(..modulus.len()).ok_or(BAD_LAYOUT)
}

/// A copied RSA public key, its arithmetic cache and reusable verification scratch.
/// Each verification borrows this allocation exclusively. Dropping the key clears it.
pub struct PreparedRsaKey {
    storage: Storage,
}

impl PreparedRsaKey {
    /// Allocation size and alignment, both in bytes, for a modulus length in bytes.
    /// Disabled widths return `None`.
    pub fn storage_requirements(modulus_length: usize) -> Option<(usize, usize)> {
        // SAFETY: Both queries take a scalar length.
        let (size, align) = unsafe {
            (
                ffi::TC_FFI_rsa_prepared_size(modulus_length),
                ffi::TC_FFI_rsa_prepared_alignment(modulus_length),
            )
        };
        (size != 0).then_some((size, align))
    }

    /// Prepare a public key from minimal unsigned big-endian components.
    /// The caller may release or reuse both inputs once this returns.
    pub fn prepare(modulus: &[u8], exponent: &[u8]) -> Result<Self, Error> {
        let mut key = Self {
            storage: scratch(Self::storage_requirements(modulus.len()))?,
        };
        // SAFETY: The ABI copies both borrowed spans into the new aligned
        // allocation. Only the key owns this storage, including on failure.
        check(unsafe {
            ffi::TC_FFI_rsa_prepare_public_key(&key.native(), span(modulus), span(exponent))
        })?;
        Ok(key)
    }

    fn native(&mut self) -> ffi::TC_FFI_workspace {
        workspace(self.storage.as_mut_slice())
    }

    /// Work units for one cached public exponentiation. The verifier budgets
    /// the complete operation, including the selected scheme's padding checks.
    pub fn public_work(&mut self) -> Result<u32, Error> {
        let mut work = 0;
        // SAFETY: The key and local output are live and disjoint.
        check(unsafe { ffi::TC_FFI_rsa_prepared_public_work(&self.native(), &mut work) })?;
        Ok(work)
    }

    /// Verify one precomputed digest. A rejected signature leaves the key
    /// ready for another check. Only `Ok(())` confirms a valid signature.
    pub fn verify_digest(
        &mut self,
        scheme: RsaScheme,
        hash: Algorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let (scheme_id, mgf, salt_length) = scheme.parameters();
        // SAFETY: Exclusive access to the cache and scratch lasts for the
        // entire call. The two borrowed inputs cannot overlap this storage.
        check(unsafe {
            ffi::TC_FFI_rsa_verify_prepared(
                &self.native(),
                scheme_id,
                hash as u32,
                mgf,
                salt_length,
                span(digest),
                span(signature),
            )
        })
    }

    /// Wipe the key, cache and scratch. Repeated calls are safe. Work queries
    /// and verification return `TC_FFI_STATE` once the key has been closed.
    pub fn close(&mut self) -> Result<(), Error> {
        // SAFETY: This key exclusively owns the entire aligned workspace.
        let result = check(unsafe { ffi::TC_FFI_rsa_prepared_clear(&self.native()) });
        if result.is_err() {
            wipe(self.storage.as_mut_slice());
        }
        result
    }
}

impl Drop for PreparedRsaKey {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// RSA signature options for RFC 8017 §8. Use the digest algorithm and
/// PSS settings specified by the protocol, including the MGF1 hash.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RsaScheme {
    /// RSA signature with PKCS #1 v1.5 encoding.
    Pkcs1v15,
    /// RSA-PSS signature with explicit mask digest and salt length.
    Pss {
        /// Digest used by the mask generation function.
        mgf_hash: Algorithm,
        /// Length of the PSS salt in bytes.
        salt_length: usize,
    },
}

impl RsaScheme {
    /// Check the signature restrictions encoded in a PKCS #8 RSA key.
    pub fn check_pkcs8(self, encoded: &[u8], hash: Algorithm) -> Result<(), Error> {
        let (scheme, mgf, salt) = self.parameters();
        let salt = u32::try_from(salt).map_err(|_| Error(ffi::TC_FFI_ARGUMENT))?;
        // SAFETY: the reader borrows the immutable encoding for this call.
        check(unsafe { ffi::TC_FFI_rsa_pkcs8_check(span(encoded), scheme, hash as u32, mgf, salt) })
    }

    fn parameters(self) -> (u32, u32, usize) {
        match self {
            Self::Pkcs1v15 => (ffi::TC_FFI_RSA_V15, 0, 0),
            Self::Pss {
                mgf_hash,
                salt_length,
            } => (ffi::TC_FFI_RSA_PSS, mgf_hash as u32, salt_length),
        }
    }

    /// Scratch size and alignment in bytes for this scheme and modulus length.
    /// The verifier also checks whether the selected SHA algorithms are enabled.
    pub fn workspace(self, modulus_length: usize) -> Option<(usize, usize)> {
        let (scheme, _, _) = self.parameters();
        // SAFETY: scalar queries with matching modulus lengths.
        let (size, align) = unsafe {
            (
                ffi::TC_FFI_rsa_workspace_size(scheme, modulus_length),
                ffi::TC_FFI_rsa_workspace_alignment(scheme, modulus_length),
            )
        };
        (size != 0).then_some((size, align))
    }

    /// Encode a SHA digest for a provider that performs the private operation.
    /// Pass a modulus-width output buffer, an empty salt for PKCS #1 v1.5, or
    /// fresh cryptographic random bytes of the configured salt length for PSS.
    pub fn encode_digest(
        self,
        hash: Algorithm,
        digest: &[u8],
        salt: &[u8],
        encoded: &mut [u8],
    ) -> Result<(), Error> {
        let (scheme, mgf, expected) = self.parameters();
        if salt.len() != expected {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        // SAFETY: The exclusive output is disjoint from both borrowed inputs.
        // The output length selects the modulus width and bounds every write.
        check(unsafe {
            ffi::TC_FFI_rsa_encode_digest(
                scheme,
                hash as u32,
                mgf,
                span(digest),
                span(salt),
                encoded.as_mut_ptr(),
                encoded.len(),
            )
        })
    }

    /// Verify a SHA digest. Encode the modulus and exponent as minimal unsigned
    /// big-endian bytes. The signature must have the same length as the modulus.
    /// Only `Ok(())` indicates a valid signature.
    pub fn verify_digest(
        self,
        hash: Algorithm,
        modulus: &[u8],
        exponent: &[u8],
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let mut storage = scratch(self.workspace(modulus.len()))?;
        let (scheme, mgf, salt) = self.parameters();
        // SAFETY: the descriptor borrows fresh aligned scratch. Each immutable
        // input remains live for this call and carries its actual byte count.
        check(unsafe {
            ffi::TC_FFI_rsa_verify_digest(
                scheme,
                hash as u32,
                mgf,
                salt,
                modulus.as_ptr(),
                modulus.len(),
                exponent.as_ptr(),
                exponent.len(),
                digest.as_ptr(),
                digest.len(),
                signature.as_ptr(),
                signature.len(),
                &workspace(storage.as_mut_slice()),
            )
        })
    }
}
