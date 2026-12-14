// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Structural readers for CBEFF, fingerprint templates and facial records.
//! The readers borrow the input. Keep identifiers and record bytes out of logs.
//! Signature verification and identity checks are separate operations.

use super::{
    check, constants, ffi, layout_enum, narrow, read, span, Error, Layout, ObjectProfile, UtcTime,
    BAD_LAYOUT,
};

type Reader = unsafe extern "C" fn(ffi::TC_FFI_bytes, *mut usize, usize) -> i32;

fn read_record<const N: usize>(input: &[u8], reader: Reader) -> Result<[usize; N], Error> {
    let mut row = [0; N];
    // SAFETY: The input remains live and the reader receives a separate N-entry output.
    check(unsafe { reader(span(input), row.as_mut_ptr(), N) })?;
    Ok(row)
}

/// Borrowed sections of a complete tag BC value, excluding its tag and length.
#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    /// The original header and record together.
    pub signed_content: &'a [u8],
    pub record: &'a [u8],
    pub signature: &'a [u8],
    pub fascn: &'a [u8; 25],
}

impl<'a> Envelope<'a> {
    /// Check the framing and locate the signature without verifying it.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let row = read_record::<{ ffi::TC_FFI_PIV_CBEFF_ENTRIES as usize }>(
            input,
            ffi::TC_FFI_piv_cbeff_read,
        )?;
        let layout = Layout { input, row: &row };
        Ok(Self {
            signed_content: layout.required(0)?,
            record: layout.required(2)?,
            signature: layout.required(4)?,
            fascn: layout.required(6)?.try_into().map_err(|_| BAD_LAYOUT)?,
        })
    }
}

layout_enum!(
    /// Declared CBEFF record format.
    Format {
        Unknown=PIV_CBEFF_FORMAT_UNKNOWN,
        FingerprintImage=PIV_CBEFF_FINGERPRINT_IMAGE,
        FingerprintTemplate=PIV_CBEFF_FINGERPRINT_TEMPLATE,
        IrisImage=PIV_CBEFF_IRIS_IMAGE,
        FaceImage=PIV_CBEFF_FACE_IMAGE,
    }
);

/// Header identifiers used together to select a record format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FormatIdentifiers {
    pub format_owner: u16,
    pub format_type: u16,
    pub biometric_type: u32,
    pub data_type: u8,
}

impl FormatIdentifiers {
    /// Unrecognized tuples yield [Format::Unknown]. The record still needs its own checks.
    pub fn classify(self) -> Result<Format, Error> {
        let mut format = 0;
        // SAFETY: The identifiers are passed by value and format is a distinct writable output.
        check(unsafe {
            ffi::TC_FFI_piv_cbeff_format_identify(
                self.format_owner.into(),
                self.format_type.into(),
                self.biometric_type,
                self.data_type.into(),
                &mut format,
            )
        })?;
        Format::try_from(usize::try_from(format).map_err(|_| BAD_LAYOUT)?)
    }
}

/// Metadata from a complete BC value. Validity dates apply to the biometric record.
#[derive(Clone, Copy)]
pub struct Metadata<'a> {
    pub creator: &'a str,
    pub format: FormatIdentifiers,
    pub quality: i8,
    pub encrypted: bool,
    pub created: UtcTime,
    pub valid_from: UtcTime,
    pub valid_until: UtcTime,
}

impl<'a> Metadata<'a> {
    /// Validate the header and dates before interpreting the record bytes.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let row = read_record::<{ ffi::TC_FFI_PIV_CBEFF_METADATA_ENTRIES as usize }>(
            input,
            ffi::TC_FFI_piv_cbeff_metadata_read,
        )?;
        let layout = Layout { input, row: &row };
        Ok(Self {
            creator: core::str::from_utf8(layout.required(0)?).map_err(|_| BAD_LAYOUT)?,
            format: FormatIdentifiers {
                format_owner: narrow(row[2])?,
                format_type: narrow(row[3])?,
                biometric_type: narrow(row[4])?,
                data_type: narrow(row[5])?,
            },
            quality: match row[6] {
                0..=102 => row[6] as i8 - 2,
                _ => return Err(BAD_LAYOUT),
            },
            encrypted: match row[7] {
                0 => false,
                1 => true,
                _ => return Err(BAD_LAYOUT),
            },
            created: UtcTime::from_fields(&row[8..14])?,
            valid_from: UtcTime::from_fields(&row[14..20])?,
            valid_until: UtcTime::from_fields(&row[20..])?,
        })
    }
}

/// INCITS 378 fingerprint template with the original record and dimensions.
#[derive(Clone, Copy)]
pub struct FingerprintRecord<'a> {
    pub encoded: &'a [u8],
    pub product_owner: u16,
    pub product_type: u16,
    pub capture_equipment: u16,
    pub width: u16,
    pub height: u16,
    pub view_count: u8,
}

impl<'a> FingerprintRecord<'a> {
    /// Check an unencrypted template against the PIV profile.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let row = read_record::<{ ffi::TC_FFI_PIV_FINGERPRINT_ENTRIES as usize }>(
            input,
            ffi::TC_FFI_piv_fingerprint_read,
        )?;
        Ok(Self {
            encoded: input,
            product_owner: narrow(row[0])?,
            product_type: narrow(row[1])?,
            capture_equipment: narrow(row[2])?,
            width: narrow(row[3])?,
            height: narrow(row[4])?,
            view_count: narrow(row[5])?,
        })
    }
}

/// A structurally checked INCITS 385 record.
#[derive(Clone, Copy)]
pub struct FaceRecord<'a> {
    encoded: &'a [u8],
    profile: ObjectProfile,
    image_count: u16,
}

impl<'a> FaceRecord<'a> {
    /// Check every image block under the selected profile.
    pub fn read(input: &'a [u8], profile: ObjectProfile) -> Result<Self, Error> {
        let row = read::<{ ffi::TC_FFI_PIV_FACE_ENTRIES as usize }>(
            input,
            profile as u32,
            ffi::TC_FFI_piv_face_read,
        )?;
        Ok(Self {
            encoded: input,
            profile,
            image_count: narrow(row[0])?,
        })
    }

    pub const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    pub const fn image_count(&self) -> u16 {
        self.image_count
    }

    /// Revalidate the record and borrow the image at a zero-based index.
    pub fn image(&self, index: usize) -> Result<FaceImage<'a>, Error> {
        let mut row = [0; ffi::TC_FFI_PIV_FACE_IMAGE_ENTRIES as usize];
        // SAFETY: The original record is still borrowed and row is a separate writable layout.
        check(unsafe {
            ffi::TC_FFI_piv_face_image_read(
                span(self.encoded),
                self.profile as u32,
                index,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        let layout = Layout {
            input: self.encoded,
            row: &row,
        };
        Ok(FaceImage {
            encoded: layout.required(0)?,
            feature_count: narrow(row[2])?,
            width: narrow(row[3])?,
            height: narrow(row[4])?,
            device_type: narrow(row[5])?,
            quality: narrow(row[6])?,
            image_type: narrow(row[7])?,
            encoding: match row[8] {
                0 => ImageEncoding::Jpeg,
                1 => ImageEncoding::Jpeg2000,
                _ => return Err(BAD_LAYOUT),
            },
            color_space: narrow(row[9])?,
            source_type: narrow(row[10])?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageEncoding {
    Jpeg,
    Jpeg2000,
}

/// One borrowed encoded image and the properties declared in its block.
#[derive(Clone, Copy)]
pub struct FaceImage<'a> {
    pub encoded: &'a [u8],
    pub feature_count: u16,
    pub width: u16,
    pub height: u16,
    pub device_type: u16,
    pub quality: u16,
    pub image_type: u8,
    pub encoding: ImageEncoding,
    pub color_space: u8,
    pub source_type: u8,
}
