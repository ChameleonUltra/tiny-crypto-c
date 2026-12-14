// SPDX-License-Identifier: GPL-2.0-or-later
use super::AlgorithmIdentifier;
#[cfg(any(tc_x509_public_key, tc_x509_certificate, tc_x509_anchor))]
use crate::borrowed_span;
#[cfg(any(
    tc_x509_public_key,
    tc_x509_certificate,
    tc_x509_anchor,
    tc_x509_signed_callback,
    tc_x509_resolved_digest_callback
))]
use crate::Error;
#[cfg(tc_x509_public_key)]
use crate::{span, status};
#[cfg(tc_x509_public_key)]
use core::mem::MaybeUninit;
use core::num::NonZeroU32;
use tiny_crypto_c_sys as sys;

/// Public-key algorithm and any components decoded from its payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PublicKeyKind<'a> {
    /// RSA public key with a modulus and exponent.
    Rsa {
        /// RSA modulus n, in big-endian order.
        modulus: &'a [u8],
        /// RSA public exponent e, in big-endian order.
        exponent: &'a [u8],
        /// The key's AlgorithmIdentifier restricts signatures to RSASSA-PSS.
        pss_only: bool,
    },
    /// Elliptic curve public key.
    Ec {
        /// Curve that determines point format and scalar width.
        curve: Option<NamedCurve>,
        /// Encoded OID contents, excluding the ASN.1 tag and length.
        curve_oid: &'a [u8],
    },
    /// Digital Signature Algorithm key.
    Dsa,
    /// EdDSA key on Ed25519.
    Ed25519,
    /// EdDSA key on Ed448.
    Ed448,
    /// X25519 key agreement key.
    X25519,
    /// X448 key agreement key.
    X448,
    /// Value outside the set recognized by this reader.
    Unknown,
}

/// Named elliptic curves recognized by the key decoder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NamedCurve {
    /// NIST P-192, with 24-byte coordinates.
    P192,
    /// NIST P-224, with 28-byte coordinates.
    P224,
    /// NIST P-256, with 32-byte coordinates.
    P256,
    /// NIST P-384, with 48-byte coordinates.
    P384,
    /// NIST P-521, with 66-byte coordinates.
    P521,
    /// SEC 2 secp256k1, with 32-byte coordinates.
    Secp256k1,
    /// Brainpool P256r1, with 32-byte coordinates.
    BrainpoolP256,
    /// Brainpool P384r1, with 48-byte coordinates.
    BrainpoolP384,
    /// Brainpool P512r1 with 64-byte coordinates.
    BrainpoolP512,
}

impl NamedCurve {
    #[cfg(any(
        tc_x509_public_key,
        tc_x509_certificate,
        tc_x509_anchor,
        tc_x509_signed_callback,
        tc_x509_resolved_digest_callback
    ))]
    fn from_native(curve: sys::TC_EC_curve) -> Option<Self> {
        Some(match curve {
            sys::TC_EC_curve_TC_EC_P192 => Self::P192,
            sys::TC_EC_curve_TC_EC_P224 => Self::P224,
            sys::TC_EC_curve_TC_EC_P256 => Self::P256,
            sys::TC_EC_curve_TC_EC_P384 => Self::P384,
            sys::TC_EC_curve_TC_EC_P521 => Self::P521,
            sys::TC_EC_curve_TC_EC_SECP256K1 => Self::Secp256k1,
            sys::TC_EC_curve_TC_EC_BRAINPOOL_P256 => Self::BrainpoolP256,
            sys::TC_EC_curve_TC_EC_BRAINPOOL_P384 => Self::BrainpoolP384,
            sys::TC_EC_curve_TC_EC_BRAINPOOL_P512 => Self::BrainpoolP512,
            _ => return None,
        })
    }

    #[cfg(any(
        tc_x509_certificate_native,
        tc_x509_signature,
        tc_x509_path,
        tc_x509_store_snapshot,
        tc_x509_ocsp_issuer,
        tc_x509_resolved_digest_callback
    ))]
    fn native(self) -> sys::TC_EC_curve {
        match self {
            Self::P192 => sys::TC_EC_curve_TC_EC_P192,
            Self::P224 => sys::TC_EC_curve_TC_EC_P224,
            Self::P256 => sys::TC_EC_curve_TC_EC_P256,
            Self::P384 => sys::TC_EC_curve_TC_EC_P384,
            Self::P521 => sys::TC_EC_curve_TC_EC_P521,
            Self::Secp256k1 => sys::TC_EC_curve_TC_EC_SECP256K1,
            Self::BrainpoolP256 => sys::TC_EC_curve_TC_EC_BRAINPOOL_P256,
            Self::BrainpoolP384 => sys::TC_EC_curve_TC_EC_BRAINPOOL_P384,
            Self::BrainpoolP512 => sys::TC_EC_curve_TC_EC_BRAINPOOL_P512,
        }
    }
}

/// Borrowed contents of a DER SubjectPublicKeyInfo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey<'a> {
    /// Algorithm identifier for this public key.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// Parsed key type and algorithm-specific parameters.
    pub kind: PublicKeyKind<'a>,
    /// The byte-aligned public key payload in the algorithm's format.
    pub encoded_key: &'a [u8],
    /// Key size when identified by the native decoder.
    pub bits: Option<NonZeroU32>,
}

/// Decode public-key metadata and check the selected algorithm's encoding.
///
/// This checks key structure. Cryptographic key validation and certificate
/// trust are separate operations.
#[cfg(tc_x509_public_key)]
pub fn read_public_key(der: &[u8]) -> Result<PublicKey<'_>, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: The immutable SubjectPublicKeyInfo bytes and output descriptor are disjoint.
    status(unsafe { sys::TC_X509_subject_public_key(span(der), output.as_mut_ptr()) })?;
    // SAFETY: On success every key field is initialized and its spans borrow der.
    PublicKey::from_native(der, unsafe { output.assume_init() })
}

impl<'a> PublicKey<'a> {
    #[cfg(any(tc_x509_public_key, tc_x509_certificate, tc_x509_anchor))]
    pub(super) fn from_native(der: &'a [u8], key: sys::TC_X509_public_key) -> Result<Self, Error> {
        Self::from_native_spans(
            key,
            |algorithm| AlgorithmIdentifier::from_native(der, algorithm),
            |span| borrowed_span(der, span),
        )
    }

    #[cfg(any(
        tc_x509_public_key,
        tc_x509_certificate,
        tc_x509_anchor,
        tc_x509_signed_callback,
        tc_x509_resolved_digest_callback
    ))]
    pub(super) fn from_native_spans(
        key: sys::TC_X509_public_key,
        decode_algorithm: impl FnOnce(sys::TC_DER_algorithm) -> Result<AlgorithmIdentifier<'a>, Error>,
        lend: impl Fn(sys::TC_bytes) -> Result<&'a [u8], Error>,
    ) -> Result<Self, Error> {
        let kind = match key.type_ {
            sys::TC_key_type_TC_KEY_RSA | sys::TC_key_type_TC_KEY_RSA_PSS => PublicKeyKind::Rsa {
                modulus: lend(key.modulus)?,
                exponent: lend(key.exponent)?,
                pss_only: key.type_ == sys::TC_key_type_TC_KEY_RSA_PSS,
            },
            sys::TC_key_type_TC_KEY_EC => PublicKeyKind::Ec {
                curve: NamedCurve::from_native(key.curve),
                curve_oid: lend(key.curve_oid)?,
            },
            sys::TC_key_type_TC_KEY_DSA => PublicKeyKind::Dsa,
            sys::TC_key_type_TC_KEY_ED25519 => PublicKeyKind::Ed25519,
            sys::TC_key_type_TC_KEY_ED448 => PublicKeyKind::Ed448,
            sys::TC_key_type_TC_KEY_X25519 => PublicKeyKind::X25519,
            sys::TC_key_type_TC_KEY_X448 => PublicKeyKind::X448,
            sys::TC_key_type_TC_KEY_UNKNOWN => PublicKeyKind::Unknown,
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            algorithm: decode_algorithm(key.algorithm)?,
            kind,
            encoded_key: lend(key.key)?,
            bits: NonZeroU32::new(key.bits),
        })
    }

    #[cfg(any(
        tc_x509_certificate_native,
        tc_x509_signature,
        tc_x509_path,
        tc_x509_store_snapshot,
        tc_x509_ocsp_issuer,
        tc_x509_resolved_digest_callback
    ))]
    pub(crate) fn native(self) -> sys::TC_X509_public_key {
        use crate::span;

        let missing = || sys::TC_bytes {
            data: core::ptr::null(),
            length: 0,
        };
        let mut key = sys::TC_X509_public_key {
            algorithm: self.algorithm.native(),
            key: span(self.encoded_key),
            modulus: missing(),
            exponent: missing(),
            curve_oid: missing(),
            curve: sys::TC_EC_curve_TC_EC_UNKNOWN,
            type_: sys::TC_key_type_TC_KEY_UNKNOWN,
            bits: self.bits.map_or(0, NonZeroU32::get),
        };
        key.type_ = match self.kind {
            PublicKeyKind::Rsa {
                modulus,
                exponent,
                pss_only,
            } => {
                key.modulus = span(modulus);
                key.exponent = span(exponent);
                if pss_only {
                    sys::TC_key_type_TC_KEY_RSA_PSS
                } else {
                    sys::TC_key_type_TC_KEY_RSA
                }
            }
            PublicKeyKind::Ec { curve, curve_oid } => {
                key.curve_oid = span(curve_oid);
                key.curve = curve.map_or(sys::TC_EC_curve_TC_EC_UNKNOWN, NamedCurve::native);
                sys::TC_key_type_TC_KEY_EC
            }
            PublicKeyKind::Dsa => sys::TC_key_type_TC_KEY_DSA,
            PublicKeyKind::Ed25519 => sys::TC_key_type_TC_KEY_ED25519,
            PublicKeyKind::Ed448 => sys::TC_key_type_TC_KEY_ED448,
            PublicKeyKind::X25519 => sys::TC_key_type_TC_KEY_X25519,
            PublicKeyKind::X448 => sys::TC_key_type_TC_KEY_X448,
            PublicKeyKind::Unknown => sys::TC_key_type_TC_KEY_UNKNOWN,
        };
        key
    }
}
