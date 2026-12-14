// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-key-read"
))]
use super::BitString;
use super::{decode, ffi, Error};
#[cfg(any(
    tc_capability = "der-algorithm-identifier",
    tc_capability = "der-subject-public-key",
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-public",
    tc_capability = "der-rsa-private",
    tc_capability = "der-ecdsa-signature",
    tc_capability = "der-rsa-key-read"
))]
use crate::borrowed_span;

#[cfg(any(
    tc_capability = "der-algorithm-identifier",
    tc_capability = "der-subject-public-key",
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-key-read"
))]
pub use crate::der_algorithm::AlgorithmIdentifier;
#[cfg(any(
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-key-read"
))]
use crate::optional_borrowed_span;

#[cfg(tc_capability = "der-algorithm-identifier")]
/// Read one AlgorithmIdentifier. Check its parameters against the OID before use.
pub fn algorithm_identifier(input: &[u8]) -> Result<AlgorithmIdentifier<'_>, Error> {
    AlgorithmIdentifier::from_native(input, decode(input, ffi::TC_DER_algorithm_identifier)?)
}

#[cfg(tc_capability = "der-subject-public-key")]
/// The fields of a SubjectPublicKeyInfo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectPublicKeyInfo<'input> {
    /// Key algorithm declared by the enclosing ASN.1 structure.
    pub algorithm: AlgorithmIdentifier<'input>,
    /// The nonempty, byte-aligned public key payload.
    pub key: &'input [u8],
}

#[cfg(tc_capability = "der-subject-public-key")]
/// Read one SubjectPublicKeyInfo container.
pub fn subject_public_key(input: &[u8]) -> Result<SubjectPublicKeyInfo<'_>, Error> {
    let key = decode(input, ffi::TC_DER_subject_public_key)?;
    Ok(SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier::from_native(input, key.algorithm)?,
        key: borrowed_span(input, key.key)?,
    })
}

#[cfg(any(
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-key-read"
))]
/// Fields of a PKCS #8 PrivateKeyInfo or RFC 5958 OneAsymmetricKey.
/// The slices borrow secret material from the input. Keep the input private.
pub struct PrivateKeyInfo<'input> {
    /// Key algorithm declared by the enclosing ASN.1 structure.
    pub algorithm: AlgorithmIdentifier<'input>,
    /// The privateKey OCTET STRING contents, in the algorithm's format.
    pub key: &'input [u8],
    /// The contents of the optional IMPLICIT attribute set.
    pub attributes: Option<&'input [u8]>,
    /// Optional public key carried with the private key.
    pub public_key: Option<BitString<'input>>,
}

#[cfg(any(
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-key-read"
))]
impl<'input> PrivateKeyInfo<'input> {
    fn from_native(input: &'input [u8], key: ffi::TC_DER_private_key) -> Result<Self, Error> {
        let public_key = optional_borrowed_span(input, key.public_key)?.map(|bytes| BitString {
            bytes,
            unused: key.public_key_unused as u8,
        });
        Ok(Self {
            algorithm: AlgorithmIdentifier::from_native(input, key.algorithm)?,
            key: borrowed_span(input, key.key)?,
            attributes: optional_borrowed_span(input, key.attributes)?,
            public_key,
        })
    }
}

#[cfg(tc_capability = "der-private-key-info")]
/// Read one private-key container. Decode its key contents according to its algorithm.
pub fn private_key_info(input: &[u8]) -> Result<PrivateKeyInfo<'_>, Error> {
    PrivateKeyInfo::from_native(input, decode(input, ffi::TC_DER_private_key_info)?)
}

#[cfg(tc_capability = "der-rsa-public")]
/// The unsigned big-endian magnitudes of a PKCS #1 RSA public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RsaPublicKey<'input> {
    /// RSA modulus n, in big-endian order.
    pub modulus: &'input [u8],
    /// RSA public exponent e, in big-endian order.
    pub exponent: &'input [u8],
}

#[cfg(tc_capability = "der-rsa-public")]
/// Decode a PKCS #1 RSAPublicKey. Validate the modulus and exponent before use.
pub fn rsa_public_key(input: &[u8]) -> Result<RsaPublicKey<'_>, Error> {
    let key = decode(input, ffi::TC_DER_rsa_public)?;
    Ok(RsaPublicKey {
        modulus: borrowed_span(input, key.modulus)?,
        exponent: borrowed_span(input, key.exponent)?,
    })
}

#[cfg(any(tc_capability = "der-rsa-private", tc_capability = "der-rsa-key-read"))]
/// The unsigned big-endian components of a two-prime PKCS #1 private key.
/// The caller retains ownership of the secret input.
pub struct RsaPrivateKey<'input> {
    /// RSA modulus n, in big-endian order.
    pub modulus: &'input [u8],
    /// RSA public exponent e, in big-endian order.
    pub public_exponent: &'input [u8],
    /// RSA private exponent d, in big-endian order.
    pub private_exponent: &'input [u8],
    /// First RSA prime factor p.
    pub prime1: &'input [u8],
    /// Second RSA prime factor q.
    pub prime2: &'input [u8],
    /// Private exponent reduced modulo p − 1.
    pub exponent1: &'input [u8],
    /// Private exponent reduced modulo q − 1.
    pub exponent2: &'input [u8],
    /// The CRT coefficient `q^-1 mod p`.
    pub coefficient: &'input [u8],
}

#[cfg(any(tc_capability = "der-rsa-private", tc_capability = "der-rsa-key-read"))]
impl<'input> RsaPrivateKey<'input> {
    fn from_native(input: &'input [u8], key: ffi::TC_DER_rsa_private_key) -> Result<Self, Error> {
        Ok(Self {
            modulus: borrowed_span(input, key.modulus)?,
            public_exponent: borrowed_span(input, key.public_exponent)?,
            private_exponent: borrowed_span(input, key.private_exponent)?,
            prime1: borrowed_span(input, key.prime1)?,
            prime2: borrowed_span(input, key.prime2)?,
            exponent1: borrowed_span(input, key.exponent1)?,
            exponent2: borrowed_span(input, key.exponent2)?,
            coefficient: borrowed_span(input, key.coefficient)?,
        })
    }
}

#[cfg(tc_capability = "der-rsa-private")]
/// Decode a two-prime PKCS #1 RSAPrivateKey. Validate the key mathematics before use.
pub fn rsa_private_key(input: &[u8]) -> Result<RsaPrivateKey<'_>, Error> {
    RsaPrivateKey::from_native(input, decode(input, ffi::TC_DER_rsa_private)?)
}

#[cfg(tc_capability = "der-ecdsa-signature")]
/// The two positive magnitudes in a DER ECDSA signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EcdsaSignature<'input> {
    /// First ECDSA signature integer.
    pub r: &'input [u8],
    /// Second ECDSA signature integer.
    pub s: &'input [u8],
}

#[cfg(tc_capability = "der-ecdsa-signature")]
/// Decode an ECDSA-Sig-Value. Verification checks the range of `r` and `s`.
pub fn ecdsa_signature(input: &[u8]) -> Result<EcdsaSignature<'_>, Error> {
    let signature = decode(input, ffi::TC_DER_ecdsa_signature)?;
    Ok(EcdsaSignature {
        r: borrowed_span(input, signature.r)?,
        s: borrowed_span(input, signature.s)?,
    })
}

#[cfg(tc_capability = "der-rsa-key-read")]
/// The RSA algorithm declared by a PKCS #8 private key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RsaKeyAlgorithm {
    /// RSA key with the rsaEncryption identifier.
    RsaEncryption,
    /// RSA key restricted to the PSS signature scheme.
    RsassaPss,
}

#[cfg(tc_capability = "der-rsa-key-read")]
/// A PKCS #8 container holding a two-prime RSA private key.
pub struct RsaPrivateKeyInfo<'input> {
    /// Key algorithm declared by the enclosing ASN.1 structure.
    pub algorithm: RsaKeyAlgorithm,
    /// Enclosing PKCS #8 private key information.
    pub container: PrivateKeyInfo<'input>,
    /// RSA key components decoded from the container.
    pub components: RsaPrivateKey<'input>,
}

#[cfg(tc_capability = "der-rsa-key-read")]
/// Read a PKCS #8 RSA private key and check any embedded public key against `n` and `e`.
pub fn rsa_private_key_info(input: &[u8]) -> Result<RsaPrivateKeyInfo<'_>, Error> {
    let key = decode(input, ffi::TC_KEY_rsa_private_read)?;
    let algorithm = match key.type_ {
        ffi::TC_key_type_TC_KEY_RSA => RsaKeyAlgorithm::RsaEncryption,
        ffi::TC_key_type_TC_KEY_RSA_PSS => RsaKeyAlgorithm::RsassaPss,
        _ => return Err(Error::NativeFailure),
    };
    Ok(RsaPrivateKeyInfo {
        algorithm,
        container: PrivateKeyInfo::from_native(input, key.container)?,
        components: RsaPrivateKey::from_native(input, key.components)?,
    })
}

#[cfg(tc_capability = "der-rsa-key-signature-check")]
/// Digest identifiers for RSA signature restrictions.
pub use crate::DigestAlgorithm as SignatureHash;

#[cfg(tc_capability = "der-rsa-key-signature-check")]
/// The signature operation proposed for an RSA private key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RsaSignature {
    /// RSA signature with PKCS #1 v1.5 encoding.
    Pkcs1v15,
    /// RSA-PSS signature with explicit mask digest and salt length.
    Pss {
        /// Message digest algorithm used by the signature scheme.
        hash: SignatureHash,
        /// Digest used by the mask generation function.
        mgf1_hash: SignatureHash,
        /// Length of the PSS salt in bytes.
        salt_len: u32,
    },
}

#[cfg(tc_capability = "der-rsa-key-signature-check")]
/// Check whether a PKCS #8 RSA private key permits the proposed signature.
/// This checks the key's encoded restrictions. Apply application policy and
/// validate the key mathematics before signing.
pub fn check_rsa_signature(input: &[u8], signature: RsaSignature) -> Result<(), Error> {
    let key = decode(input, ffi::tc_pki_rsa_private_read)?;
    let signature = match signature {
        RsaSignature::Pkcs1v15 => ffi::TC_signature_algorithm {
            scheme: ffi::TC_signature_scheme_TC_SIGNATURE_RSA_V15,
            hash: ffi::TC_hash_algorithm_TC_HASH_UNKNOWN,
            mgf_hash: ffi::TC_hash_algorithm_TC_HASH_UNKNOWN,
            salt_length: 0,
        },
        RsaSignature::Pss {
            hash,
            mgf1_hash,
            salt_len,
        } => ffi::TC_signature_algorithm {
            scheme: ffi::TC_signature_scheme_TC_SIGNATURE_RSA_PSS,
            hash: hash.native(),
            mgf_hash: mgf1_hash.native(),
            salt_length: salt_len,
        },
    };
    // SAFETY: The native checker borrows the decoded key and the proposed parameters for the call.
    unsafe { crate::status(ffi::TC_KEY_rsa_private_signature_check(&key, &signature)) }
}
