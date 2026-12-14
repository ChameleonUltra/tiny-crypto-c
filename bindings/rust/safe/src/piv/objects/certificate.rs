// SPDX-License-Identifier: GPL-2.0-or-later
//! Certificate containers from PIV key slots, the PIV Secure Messaging signer,
//! and the TWIC card application.
//!
//! Select a reader for the application that supplied the response. Decoding
//! yields one DER SEQUENCE. Parse the certificate and verify its signature and
//! trust path before using it as credential evidence.

use super::read_status;
use crate::{borrowed_span, optional_borrowed_span, span, Error};
use core::{mem::MaybeUninit, num::NonZeroUsize};
use tiny_crypto_c_sys as ffi;

#[cfg(tc_piv_certificate_decode)]
use crate::{buffer, gzip};

/// Recommended upper limit for the encoded `70` value in a PIV certificate
/// container, in bytes.
pub const RECOMMENDED_ENCODED_BYTES: NonZeroUsize =
    NonZeroUsize::new(ffi::TC_PIV_CERTIFICATE_RECOMMENDED_BYTES as usize).unwrap();

/// Additional fields that borrow the original container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata<'a> {
    /// The complete intermediate CVC TLV, including tag and length, when present.
    pub intermediate_cvc: Option<&'a [u8]>,
    /// Legacy MSCUID value. The certificate's signature does not cover this field.
    pub mscuid: Option<&'a [u8]>,
}

fn metadata(
    input: &[u8],
    intermediate_cvc: ffi::TC_bytes,
    mscuid: ffi::TC_bytes,
) -> Result<Metadata<'_>, Error> {
    Ok(Metadata {
        intermediate_cvc: optional_borrowed_span(input, intermediate_cvc)?,
        mscuid: optional_borrowed_span(input, mscuid)?,
    })
}

/// Structure rules for reading the container.
#[cfg(tc_piv_certificate_read)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadProfile {
    /// PIV key-slot certificate.
    #[cfg(tc_capability = "piv-object-certificate-slot-read")]
    PivSlot,
    /// PIV Secure Messaging signer certificate.
    #[cfg(tc_capability = "piv-object-certificate-sm-signer-read")]
    PivSmSigner,
    /// Certificate from the TWIC application.
    #[cfg(tc_capability = "twic-object-certificate-read")]
    Twic,
}

/// The `70` value as encoded by the card.
#[cfg(tc_piv_certificate_read)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodedCertificate<'a> {
    /// Uncompressed bytes, with the container framing checked.
    Plain(&'a [u8]),
    /// Compressed bytes marked GZIP by the CertInfo field.
    Gzip(&'a [u8]),
}

/// A certificate value and optional fields borrowed from the container.
#[cfg(tc_piv_certificate_read)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Container<'a> {
    /// Certificate bytes borrowed from the decoded object.
    pub certificate: EncodedCertificate<'a>,
    /// Additional information from the certificate container.
    pub metadata: Metadata<'a>,
}

/// Read the complete `53` container and borrow its fields.
///
/// The limit applies to the encoded certificate value, including compressed
/// values. This step checks the container structure.
#[cfg(tc_piv_certificate_read)]
pub fn read(
    input: &[u8],
    profile: ReadProfile,
    max_encoded_bytes: NonZeroUsize,
) -> Result<Container<'_>, Error> {
    let profile = match profile {
        #[cfg(tc_capability = "piv-object-certificate-slot-read")]
        ReadProfile::PivSlot => ffi::TC_PIV_certificate_profile_TC_PIV_CERTIFICATE_SLOT,
        #[cfg(tc_capability = "piv-object-certificate-sm-signer-read")]
        ReadProfile::PivSmSigner => ffi::TC_PIV_certificate_profile_TC_PIV_CERTIFICATE_SM_SIGNER,
        #[cfg(tc_capability = "twic-object-certificate-read")]
        ReadProfile::Twic => ffi::TC_PIV_certificate_profile_TC_PIV_CERTIFICATE_TWIC,
    };
    let mut raw = MaybeUninit::uninit();
    // SAFETY: input borrows live bytes and raw is a separate writable value.
    read_status(unsafe {
        ffi::TC_PIV_certificate_read(
            span(input),
            profile,
            max_encoded_bytes.get(),
            raw.as_mut_ptr(),
        )
    })?;
    // SAFETY: the reader initializes raw on success.
    let raw = unsafe { raw.assume_init() };
    let encoded = borrowed_span(input, raw.certificate)?;
    let certificate = match raw.compression {
        ffi::TC_PIV_certificate_compression_TC_PIV_CERTIFICATE_PLAIN => {
            EncodedCertificate::Plain(encoded)
        }
        ffi::TC_PIV_certificate_compression_TC_PIV_CERTIFICATE_GZIP => {
            EncodedCertificate::Gzip(encoded)
        }
        _ => return Err(Error::NativeFailure),
    };
    Ok(Container {
        certificate,
        metadata: metadata(input, raw.intermediate_cvc, raw.mscuid)?,
    })
}

/// Structure rules for decoding the container to DER.
#[cfg(tc_piv_certificate_decode)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeProfile {
    /// PIV key-slot certificate.
    #[cfg(tc_capability = "piv-object-certificate-slot-decode")]
    PivSlot,
    /// PIV Secure Messaging signer certificate.
    #[cfg(tc_capability = "piv-object-certificate-sm-signer-decode")]
    PivSmSigner,
    /// Certificate from the TWIC application.
    #[cfg(tc_capability = "twic-object-certificate-decode")]
    Twic,
}

/// One DER SEQUENCE, stored in the original container or decoded into output.
#[cfg(tc_piv_certificate_decode)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Der<'input, 'output> {
    /// DER bytes borrowed directly from the input.
    Borrowed(&'input [u8]),
    /// DER bytes recovered by expanding the compressed contents.
    Decompressed(&'output [u8]),
}

#[cfg(tc_piv_certificate_decode)]
impl AsRef<[u8]> for Der<'_, '_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Decompressed(bytes) => bytes,
        }
    }
}

/// The DER certificate and optional fields within its original container.
#[cfg(tc_piv_certificate_decode)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decoded<'input, 'output> {
    /// Certificate bytes borrowed from the decoded object.
    pub certificate: Der<'input, 'output>,
    /// Additional information from the certificate container.
    pub metadata: Metadata<'input>,
}

/// Decode a complete `53` container and check DER SEQUENCE framing.
///
/// The encoded value is limited by `max_encoded_bytes`. Compressed data also
/// needs output space for the complete decoded certificate and a work budget.
/// A plain certificate leaves output and the budget untouched. After argument
/// checks, a decode failure clears the output.
#[cfg(tc_piv_certificate_decode)]
#[cfg_attr(
    tc_capability = "piv-object-certificate-sm-signer-decode",
    doc = r#"
```no_run
use tiny_crypto_rust::{
    gzip::{WorkBudget, Workspace},
    piv::objects::certificate::{decode, DecodeProfile, Decoded, RECOMMENDED_ENCODED_BYTES},
    Error,
};

fn signer_certificate<'card, 'der>(
    response: &'card [u8],
    der: &'der mut [u8],
    work_units: usize,
) -> Result<Decoded<'card, 'der>, Error> {
    let mut scratch = Workspace::new();
    let mut work = WorkBudget::new(work_units);
    decode(response, DecodeProfile::PivSmSigner, RECOMMENDED_ENCODED_BYTES, &mut scratch, &mut work, der)
}
```
"#
)]
pub fn decode<'input, 'output>(
    input: &'input [u8],
    profile: DecodeProfile,
    max_encoded_bytes: NonZeroUsize,
    workspace: &mut gzip::Workspace,
    work: &mut gzip::WorkBudget,
    output: &'output mut [u8],
) -> Result<Decoded<'input, 'output>, Error> {
    let profile = match profile {
        #[cfg(tc_capability = "piv-object-certificate-slot-decode")]
        DecodeProfile::PivSlot => ffi::TC_PIV_certificate_profile_TC_PIV_CERTIFICATE_SLOT,
        #[cfg(tc_capability = "piv-object-certificate-sm-signer-decode")]
        DecodeProfile::PivSmSigner => ffi::TC_PIV_certificate_profile_TC_PIV_CERTIFICATE_SM_SIGNER,
        #[cfg(tc_capability = "twic-object-certificate-decode")]
        DecodeProfile::Twic => ffi::TC_PIV_certificate_profile_TC_PIV_CERTIFICATE_TWIC,
    };
    let mut raw = MaybeUninit::uninit();
    // SAFETY: every borrowed region is live and Rust keeps the writable regions disjoint.
    read_status(unsafe {
        ffi::TC_PIV_certificate_decode(
            span(input),
            profile,
            max_encoded_bytes.get(),
            workspace.native(),
            work.remaining_mut(),
            buffer(output),
            raw.as_mut_ptr(),
        )
    })?;
    // SAFETY: the decoder initializes raw on success.
    let raw = unsafe { raw.assume_init() };
    let certificate = match raw.compression {
        ffi::TC_PIV_certificate_compression_TC_PIV_CERTIFICATE_PLAIN => {
            Der::Borrowed(borrowed_span(input, raw.certificate)?)
        }
        ffi::TC_PIV_certificate_compression_TC_PIV_CERTIFICATE_GZIP => {
            Der::Decompressed(borrowed_span(output, raw.certificate)?)
        }
        _ => return Err(Error::NativeFailure),
    };
    Ok(Decoded {
        certificate,
        metadata: metadata(input, raw.intermediate_cvc, raw.mscuid)?,
    })
}
