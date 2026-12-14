// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Read PIV and TWIC certificate containers and decode one DER sequence.
//! Parse and validate the certificate separately before trusting its contents.

use super::super::parse::workspace;
use super::{check, constants, ffi, narrow, span, Error, Layout, BAD_LAYOUT};
use core::num::NonZeroUsize;

/// Recommended upper bound for the encoded tag 70 value, in bytes.
pub const RECOMMENDED_ENCODED_BYTES: NonZeroUsize =
    NonZeroUsize::new(constants::PIV_CERTIFICATE_RECOMMENDED_BYTES).unwrap();

/// Select the rules for the source of the certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Profile {
    /// Certificate stored in a PIV key slot.
    PivSlot = constants::PIV_CERTIFICATE_SLOT as u32,
    /// Certificate for the PIV secure messaging signer.
    PivSmSigner = constants::PIV_CERTIFICATE_SM_SIGNER as u32,
    /// Transportation Worker Identification Credential profile.
    Twic = constants::PIV_CERTIFICATE_TWIC as u32,
}

/// Optional fields always borrow the original container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata<'a> {
    /// Entire intermediate CVC, including its 7F21 tag and length.
    pub intermediate_cvc: Option<&'a [u8]>,
    /// Legacy slot identifier outside the signed certificate.
    pub mscuid: Option<&'a [u8]>,
}

fn metadata<'a>(layout: &Layout<'a, '_>) -> Result<Metadata<'a>, Error> {
    Ok(Metadata {
        intermediate_cvc: layout.optional(2)?,
        mscuid: layout.optional(4)?,
    })
}

/// Original tag 70 bytes and the compression indicated by tag 71.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodedCertificate<'a> {
    /// The container carries DER certificate bytes directly.
    Plain(&'a [u8]),
    /// The container carries a GZIP-compressed certificate.
    Gzip(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Certificate payload and associated fields before decompression.
pub struct Container<'a> {
    /// Certificate bytes borrowed from the decoded object.
    pub certificate: EncodedCertificate<'a>,
    /// Additional information from the certificate container.
    pub metadata: Metadata<'a>,
}

/// Read a complete tag 53 container. The limit bounds the encoded certificate
/// value, including compressed data. This checks only the container fields.
pub fn read(
    input: &[u8],
    profile: Profile,
    max_encoded_bytes: NonZeroUsize,
) -> Result<Container<'_>, Error> {
    let mut row = [0; ffi::TC_FFI_PIV_CERTIFICATE_ENTRIES as usize];
    // SAFETY: The input remains live and row is a disjoint output with the advertised capacity.
    check(unsafe {
        ffi::TC_FFI_piv_certificate_read(
            span(input),
            profile as u32,
            max_encoded_bytes.get(),
            row.as_mut_ptr(),
            row.len(),
        )
    })?;
    let layout = Layout { input, row: &row };
    let value = layout.required(0)?;
    let certificate = match narrow::<i32>(row[6])? {
        constants::PIV_CERTIFICATE_PLAIN => EncodedCertificate::Plain(value),
        constants::PIV_CERTIFICATE_GZIP => EncodedCertificate::Gzip(value),
        _ => return Err(BAD_LAYOUT),
    };
    Ok(Container {
        certificate,
        metadata: metadata(&layout)?,
    })
}

/// A complete DER sequence, borrowed from its original or decompressed storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Der<'input, 'output> {
    /// DER bytes borrowed directly from the input.
    Borrowed(&'input [u8]),
    /// DER bytes recovered by expanding the compressed contents.
    Decompressed(&'output [u8]),
}

impl AsRef<[u8]> for Der<'_, '_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Decompressed(bytes) => bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Certificate in DER form with metadata retained from its container.
pub struct Decoded<'input, 'output> {
    /// Certificate bytes borrowed from the decoded object.
    pub certificate: Der<'input, 'output>,
    /// Additional information from the certificate container.
    pub metadata: Metadata<'input>,
}

/// Decode one tag 53 container. Plain DER leaves the work budget and output
/// untouched. GZIP consumes work and writes into output. The remaining work
/// is available on failure. Discard the destination if the call fails.
pub fn decode<'input, 'output>(
    input: &'input [u8],
    profile: Profile,
    max_encoded_bytes: NonZeroUsize,
    work: &mut usize,
    output: &'output mut [u8],
) -> Result<Decoded<'input, 'output>, Error> {
    let mut row = [0; ffi::TC_FFI_PIV_CERTIFICATE_ENTRIES as usize];
    // SAFETY: The input, work counter, output and layout are live and pairwise disjoint.
    check(unsafe {
        ffi::TC_FFI_piv_certificate_decode(
            span(input),
            profile as u32,
            max_encoded_bytes.get(),
            work,
            workspace(output),
            row.as_mut_ptr(),
            row.len(),
        )
    })?;
    let layout = Layout { input, row: &row };
    let certificate = match narrow::<i32>(row[6])? {
        constants::PIV_CERTIFICATE_PLAIN => Der::Borrowed(layout.required(0)?),
        constants::PIV_CERTIFICATE_GZIP if row[0] == 0 => {
            Der::Decompressed(output.get(..row[1]).ok_or(BAD_LAYOUT)?)
        }
        _ => return Err(BAD_LAYOUT),
    };
    Ok(Decoded {
        certificate,
        metadata: metadata(&layout)?,
    })
}
