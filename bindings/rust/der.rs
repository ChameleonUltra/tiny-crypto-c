// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow DER fields without copying key material. Validate key mathematics and signatures separately.

pub use super::parse::{Algorithm, Error};
use super::{
    ffi,
    parse::{check, span, Layout, BAD_LAYOUT},
};

fn read<'a, T>(
    input: &'a [u8],
    operation: u32,
    decode: impl FnOnce(Layout<'a, '_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut row = [0; ffi::TC_FFI_DER_LAYOUT_ENTRIES as usize];
    // The stack row is disjoint from the input. Only checked input slices escape.
    check(unsafe { ffi::TC_FFI_der_read(operation, span(input), row.as_mut_ptr(), row.len()) })?;
    decode(Layout { input, row: &row })
}

/// SubjectPublicKeyInfo with the original BIT STRING payload.
pub struct PublicKey<'a> {
    /// Algorithm identifier for this public key.
    pub algorithm: Algorithm<'a>,
    /// Key bytes from the subject public key field.
    pub key: &'a [u8],
}

/// PKCS #8 or OneAsymmetricKey. Keep the original key bytes protected.
pub struct PrivateKey<'a> {
    /// Algorithm identifier for this private key.
    pub algorithm: Algorithm<'a>,
    /// Private key bytes inside the OCTET STRING.
    pub key: &'a [u8],
    /// Optional encoded PKCS #8 attributes.
    pub attributes: Option<&'a [u8]>,
    /// Optional public key carried with the private key.
    pub public_key: Option<&'a [u8]>,
    /// Number of unused bits at the end of the public key BIT STRING.
    pub public_key_unused: u8,
}

/// PKCS #1 public magnitudes.
pub struct RsaPublic<'a> {
    /// RSA modulus n, in big-endian order.
    pub modulus: &'a [u8],
    /// RSA public exponent e, in big-endian order.
    pub exponent: &'a [u8],
}

/// Two-prime PKCS #1 components. The caller owns the sensitive input.
pub struct RsaPrivate<'a> {
    /// RSA modulus n, in big-endian order.
    pub modulus: &'a [u8],
    /// RSA public exponent e, in big-endian order.
    pub public_exponent: &'a [u8],
    /// RSA private exponent d, in big-endian order.
    pub private_exponent: &'a [u8],
    /// First RSA prime factor p.
    pub prime1: &'a [u8],
    /// Second RSA prime factor q.
    pub prime2: &'a [u8],
    /// Private exponent reduced modulo p − 1.
    pub exponent1: &'a [u8],
    /// Private exponent reduced modulo q − 1.
    pub exponent2: &'a [u8],
    /// Multiplicative inverse of q modulo p.
    pub coefficient: &'a [u8],
    /// The PKCS #8 algorithm restricts this key to PSS signatures.
    pub pss_only: bool,
}

/// Two's-complement contents and a negative flag.
pub fn integer(input: &[u8]) -> Result<(&[u8], bool), Error> {
    read(input, ffi::TC_FFI_DER_INTEGER, |fields| {
        Ok((fields.required(1)?, fields.row[0] != 0))
    })
}

/// Positive magnitude without a sign octet.
pub fn positive_integer(input: &[u8]) -> Result<&[u8], Error> {
    read(input, ffi::TC_FFI_DER_POSITIVE_INTEGER, |fields| {
        fields.required(1)
    })
}

/// Check IMPLICIT INTEGER contents.
pub fn integer_contents(input: &[u8]) -> Result<(), Error> {
    read(input, ffi::TC_FFI_DER_INTEGER_CONTENTS, |_| Ok(()))
}

/// Read a nonnegative INTEGER that fits in 32 bits.
pub fn uint32(input: &[u8]) -> Result<u32, Error> {
    read(input, ffi::TC_FFI_DER_UINT32, |fields| {
        fields.row[0].try_into().map_err(|_| BAD_LAYOUT)
    })
}

/// Decode IMPLICIT INTEGER contents as an unsigned value.
pub fn uint32_contents(input: &[u8]) -> Result<u32, Error> {
    read(input, ffi::TC_FFI_DER_UINT32_CONTENTS, |fields| {
        fields.row[0].try_into().map_err(|_| BAD_LAYOUT)
    })
}

/// Payload and count of unused low bits.
pub fn bit_string(input: &[u8]) -> Result<(&[u8], u8), Error> {
    read(input, ffi::TC_FFI_DER_BIT_STRING, |fields| {
        Ok((
            fields.required(1)?,
            fields.row[0].try_into().map_err(|_| BAD_LAYOUT)?,
        ))
    })
}

/// Return OID contents.
pub fn oid(input: &[u8]) -> Result<&[u8], Error> {
    read(input, ffi::TC_FFI_DER_OID, |fields| fields.required(1))
}

/// Check IMPLICIT OID contents.
pub fn oid_contents(input: &[u8]) -> Result<(), Error> {
    read(input, ffi::TC_FFI_DER_OID_CONTENTS, |_| Ok(()))
}

/// Read a canonical BOOLEAN.
pub fn boolean(input: &[u8]) -> Result<bool, Error> {
    read(input, ffi::TC_FFI_DER_BOOLEAN, |fields| {
        Ok(fields.row[0] != 0)
    })
}

/// Check a complete NULL.
pub fn null(input: &[u8]) -> Result<(), Error> {
    read(input, ffi::TC_FFI_DER_NULL, |_| Ok(()))
}

/// Borrow the contents of a SEQUENCE.
pub fn sequence(input: &[u8]) -> Result<&[u8], Error> {
    read(input, ffi::TC_FFI_DER_SEQUENCE, |fields| fields.required(1))
}

/// Borrow the contents of a SET.
pub fn set(input: &[u8]) -> Result<&[u8], Error> {
    read(input, ffi::TC_FFI_DER_SET, |fields| fields.required(1))
}

/// Read an OID and optional encoded parameters.
pub fn algorithm_identifier(input: &[u8]) -> Result<Algorithm<'_>, Error> {
    read(input, ffi::TC_FFI_DER_ALGORITHM_IDENTIFIER, |fields| {
        fields.algorithm(1)
    })
}

/// Read SubjectPublicKeyInfo.
pub fn subject_public_key(input: &[u8]) -> Result<PublicKey<'_>, Error> {
    read(input, ffi::TC_FFI_DER_SUBJECT_PUBLIC_KEY, |fields| {
        Ok(PublicKey {
            algorithm: fields.algorithm(1)?,
            key: fields.required(5)?,
        })
    })
}

/// Read a PKCS #8 or RFC 5958 key.
pub fn private_key_info(input: &[u8]) -> Result<PrivateKey<'_>, Error> {
    read(input, ffi::TC_FFI_DER_PRIVATE_KEY_INFO, |fields| {
        Ok(PrivateKey {
            algorithm: fields.algorithm(1)?,
            key: fields.required(5)?,
            attributes: fields.optional(7)?,
            public_key: fields.optional(9)?,
            public_key_unused: fields.row[0].try_into().map_err(|_| BAD_LAYOUT)?,
        })
    })
}

/// Read PKCS #1 public components.
pub fn rsa_public(input: &[u8]) -> Result<RsaPublic<'_>, Error> {
    read(input, ffi::TC_FFI_DER_RSA_PUBLIC, |fields| {
        Ok(RsaPublic {
            modulus: fields.required(1)?,
            exponent: fields.required(3)?,
        })
    })
}

/// Read PKCS #1 private components.
pub fn rsa_private(input: &[u8]) -> Result<RsaPrivate<'_>, Error> {
    rsa_components(input, ffi::TC_FFI_DER_RSA_PRIVATE)
}

/// Borrow a PKCS #8 RSA key. Check its algorithm restrictions before signing.
pub fn rsa_pkcs8(input: &[u8]) -> Result<RsaPrivate<'_>, Error> {
    rsa_components(input, ffi::TC_FFI_DER_RSA_PKCS8)
}

fn rsa_components(input: &[u8], operation: u32) -> Result<RsaPrivate<'_>, Error> {
    read(input, operation, |fields| {
        Ok(RsaPrivate {
            modulus: fields.required(1)?,
            public_exponent: fields.required(3)?,
            private_exponent: fields.required(5)?,
            prime1: fields.required(7)?,
            prime2: fields.required(9)?,
            exponent1: fields.required(11)?,
            exponent2: fields.required(13)?,
            coefficient: fields.required(15)?,
            pss_only: fields.row[0] != 0,
        })
    })
}

/// Borrow positive r and s magnitudes.
pub fn ecdsa_signature(input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    read(input, ffi::TC_FFI_DER_ECDSA_SIGNATURE, |fields| {
        Ok((fields.required(1)?, fields.required(3)?))
    })
}
