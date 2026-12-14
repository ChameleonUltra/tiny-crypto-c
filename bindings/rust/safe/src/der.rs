// SPDX-License-Identifier: GPL-2.0-or-later
//! Read complete DER values, key containers, and signatures.
//!
//! Returned byte slices borrow the original encoding. Use the appropriate
//! cryptographic or trust operation to validate a decoded key or signature.

#![cfg_attr(
    tc_capability = "der-uint32",
    doc = r#"
```
use tiny_crypto_rust::{der, Error};
assert_eq!(der::uint32(&[0x02, 0x02, 0, 0x80]), Ok(128));
assert_eq!(der::uint32(&[0x02, 0x01, 0x80]), Err(Error::Invalid));
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "der-rsa-public",
        not(tc_capability = "der-rsa-private")
    ),
    doc = r#"
Select `der-rsa-private` to decode raw private-key components.

```compile_fail,E0425
let _read_private_key = tiny_crypto_rust::der::rsa_private_key;
```
"#
)]

#[cfg(any(
    tc_der_output,
    tc_capability = "der-integer",
    tc_capability = "der-bit-string"
))]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

#[cfg(any(
    tc_capability = "der-integer",
    tc_capability = "der-bit-string",
    tc_capability = "der-positive-integer",
    tc_capability = "der-oid",
    tc_capability = "der-sequence",
    tc_capability = "der-set"
))]
use crate::borrowed_span;
use crate::{span, status, Error};

#[cfg(any(
    tc_capability = "der-algorithm-identifier",
    tc_capability = "der-subject-public-key",
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-public",
    tc_capability = "der-rsa-private",
    tc_capability = "der-ecdsa-signature",
    tc_capability = "der-rsa-key-read",
    tc_capability = "der-rsa-key-signature-check"
))]
mod key;
#[cfg(any(
    tc_capability = "der-algorithm-identifier",
    tc_capability = "der-subject-public-key",
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-public",
    tc_capability = "der-rsa-private",
    tc_capability = "der-ecdsa-signature",
    tc_capability = "der-rsa-key-read",
    tc_capability = "der-rsa-key-signature-check"
))]
pub use key::*;

#[cfg(tc_der_output)]
fn decode<T>(
    input: &[u8],
    read: unsafe extern "C" fn(ffi::TC_bytes, *mut T) -> ffi::TC_TLV_result,
) -> Result<T, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: Each selected decoder takes a complete immutable span and initializes its output on success.
    unsafe {
        status(read(span(input), output.as_mut_ptr()))?;
        Ok(output.assume_init())
    }
}

#[cfg(tc_capability = "der-integer")]
/// A minimally encoded, signed INTEGER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Integer<'input> {
    contents: &'input [u8],
    negative: bool,
}

#[cfg(tc_capability = "der-integer")]
impl<'input> Integer<'input> {
    /// The original DER two's-complement contents, including any sign octet.
    pub const fn twos_complement(&self) -> &'input [u8] {
        self.contents
    }

    /// Whether the DER INTEGER has its sign bit set.
    pub const fn is_negative(&self) -> bool {
        self.negative
    }
}

#[cfg(tc_capability = "der-integer")]
/// Read one complete signed DER INTEGER.
pub fn integer(input: &[u8]) -> Result<Integer<'_>, Error> {
    let mut contents = MaybeUninit::uninit();
    let mut negative = 0;
    // SAFETY: The INTEGER reader writes both outputs on success.
    let contents = unsafe {
        status(ffi::TC_DER_integer(
            span(input),
            contents.as_mut_ptr(),
            &mut negative,
        ))?;
        contents.assume_init()
    };
    Ok(Integer {
        contents: borrowed_span(input, contents)?,
        negative: negative != 0,
    })
}

#[cfg(tc_capability = "der-integer-contents")]
/// Check the contents of an IMPLICIT-tagged signed INTEGER.
pub fn validate_integer_contents(contents: &[u8]) -> Result<(), Error> {
    // SAFETY: The native checker borrows the contents for this call only.
    unsafe { status(ffi::TC_DER_integer_contents(span(contents))) }
}

#[cfg(tc_capability = "der-uint32")]
/// Read a nonnegative DER INTEGER that fits in 32 bits.
pub fn uint32(input: &[u8]) -> Result<u32, Error> {
    decode(input, ffi::TC_DER_uint32)
}

#[cfg(tc_capability = "der-uint32-contents")]
/// Read a nonnegative INTEGER from IMPLICIT-tagged contents.
pub fn uint32_contents(contents: &[u8]) -> Result<u32, Error> {
    decode(contents, ffi::TC_DER_uint32_contents)
}

#[cfg(any(
    tc_capability = "der-bit-string",
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-key-read"
))]
/// A validated DER BIT STRING payload and the unused bits in its last byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BitString<'input> {
    bytes: &'input [u8],
    unused: u8,
}

#[cfg(any(
    tc_capability = "der-bit-string",
    tc_capability = "der-private-key-info",
    tc_capability = "der-rsa-key-read"
))]
impl<'input> BitString<'input> {
    /// Payload octets after the unused-bit count octet.
    pub const fn bytes(&self) -> &'input [u8] {
        self.bytes
    }

    /// Number of low-order bits in the final payload octet that must be zero.
    pub const fn unused_bits(&self) -> u8 {
        self.unused
    }
}

#[cfg(tc_capability = "der-bit-string")]
/// Read one complete BIT STRING and check its unused bits.
pub fn bit_string(input: &[u8]) -> Result<BitString<'_>, Error> {
    let mut contents = MaybeUninit::uninit();
    let mut unused = 0;
    // SAFETY: The BIT STRING reader writes both outputs on success.
    let contents = unsafe {
        status(ffi::TC_DER_bit_string(
            span(input),
            contents.as_mut_ptr(),
            &mut unused,
        ))?;
        contents.assume_init()
    };
    Ok(BitString {
        bytes: borrowed_span(input, contents)?,
        unused: unused as u8,
    })
}

#[cfg(tc_capability = "der-oid-contents")]
/// Check the base-128 contents of an IMPLICIT-tagged OBJECT IDENTIFIER.
pub fn validate_oid_contents(contents: &[u8]) -> Result<(), Error> {
    // SAFETY: The native checker borrows the contents for this call only.
    unsafe { status(ffi::TC_DER_oid_contents(span(contents))) }
}

#[cfg(tc_capability = "der-boolean")]
/// Read a DER BOOLEAN, whose content octet must be `00` or `FF`.
pub fn boolean(input: &[u8]) -> Result<bool, Error> {
    decode(input, ffi::TC_DER_boolean).map(|value| value != 0)
}

#[cfg(tc_capability = "der-null")]
/// Check that the input is exactly a DER NULL value.
pub fn null(input: &[u8]) -> Result<(), Error> {
    // SAFETY: The native checker borrows the input for this call only.
    unsafe { status(ffi::TC_DER_null(span(input))) }
}

macro_rules! byte_reader {
    ($name:ident, $native:ident, $selector:literal, $description:literal) => {
        #[doc = $description]
        #[cfg(tc_capability = $selector)]
        pub fn $name(input: &[u8]) -> Result<&[u8], Error> {
            borrowed_span(input, decode(input, ffi::$native)?)
        }
    };
}

byte_reader!(
    positive_integer,
    TC_DER_positive_integer,
    "der-positive-integer",
    "Read a nonzero positive DER INTEGER and return its unsigned magnitude."
);
byte_reader!(
    oid,
    TC_DER_oid,
    "der-oid",
    "Read an OBJECT IDENTIFIER and return the original encoded arcs."
);
byte_reader!(
    sequence,
    TC_DER_sequence,
    "der-sequence",
    "Read a SEQUENCE and borrow its contents. The caller validates its members."
);
byte_reader!(
    set,
    TC_DER_set,
    "der-set",
    "Read a SET and borrow its contents. The caller validates its members and ordering."
);
