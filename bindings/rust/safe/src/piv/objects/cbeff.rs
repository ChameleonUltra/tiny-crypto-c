// SPDX-License-Identifier: GPL-2.0-or-later
//! PIV CBEFF envelopes and metadata from the value of a biometric object's
//! `BC` field.

#[cfg(any(
    tc_capability = "piv-object-cbeff",
    tc_capability = "piv-object-cbeff-metadata"
))]
use super::read_status;
#[cfg(any(
    tc_capability = "piv-object-cbeff",
    tc_capability = "piv-object-cbeff-metadata"
))]
use crate::{borrowed_span, span, Error};
#[cfg(any(
    tc_capability = "piv-object-cbeff",
    tc_capability = "piv-object-cbeff-metadata"
))]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

/// The borrowed signed bytes of a PIV biometric object's CBEFF envelope.
#[cfg(tc_capability = "piv-object-cbeff")]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Envelope<'a> {
    /// The complete 88-byte CBEFF header followed by the record.
    pub signed_content: &'a [u8],
    /// The biometric record, which can be encrypted.
    pub record: &'a [u8],
    /// The encoded CMS signature block.
    pub signature: &'a [u8],
    /// The encoded Federal Agency Smart Credential Number from the header.
    pub fascn: &'a [u8; 25],
}

#[cfg(tc_capability = "piv-object-cbeff")]
impl<'a> Envelope<'a> {
    /// Check the header version and block lengths and borrow the original bytes.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and raw is a separate writable value.
        read_status(unsafe { ffi::TC_PIV_CBEFF_read(span(input), raw.as_mut_ptr()) })?;
        // SAFETY: the reader initializes raw on success.
        let raw = unsafe { raw.assume_init() };
        Ok(Self {
            signed_content: borrowed_span(input, raw.signed_content)?,
            record: borrowed_span(input, raw.record)?,
            signature: borrowed_span(input, raw.signature)?,
            fascn: borrowed_span(input, raw.fascn)?
                .try_into()
                .map_err(|_| Error::NativeFailure)?,
        })
    }
}

/// The UTC calendar fields of a CBEFF timestamp.
#[cfg(tc_capability = "piv-object-cbeff-metadata")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    /// Calendar year.
    pub year: u16,
    /// Month number, starting with January as 1.
    pub month: u8,
    /// Day of the month, starting at 1.
    pub day: u8,
    /// Hour on the 24-hour clock.
    pub hour: u8,
    /// Minutes past the hour.
    pub minute: u8,
    /// Seconds past the minute.
    pub second: u8,
}

#[cfg(tc_capability = "piv-object-cbeff-metadata")]
impl Timestamp {
    fn from_native(time: ffi::TC_X509_time) -> Result<Self, Error> {
        Ok(Self {
            year: u16::try_from(time.year).map_err(|_| Error::NativeFailure)?,
            month: time.month,
            day: time.day,
            hour: time.hour,
            minute: time.minute,
            second: time.second,
        })
    }
}

/// Format and processing identifiers recorded in the CBEFF header.
#[cfg(any(
    tc_capability = "piv-object-cbeff-metadata",
    tc_capability = "piv-object-cbeff-format"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FormatIdentifiers {
    /// Registered owner of the biometric format.
    pub format_owner: u16,
    /// Owner-assigned record format identifier.
    pub format_type: u16,
    /// Biometric modality identified in the header.
    pub biometric_type: u32,
    /// CBEFF flags describing biometric processing and quality.
    pub data_type: u8,
}

/// Format recognized by SP 800-76-2 Table 15.
#[cfg(tc_capability = "piv-object-cbeff-format")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// Value outside the set recognized by this reader.
    Unknown,
    /// Fingerprint image data.
    FingerprintImage,
    /// Fingerprint minutiae template.
    FingerprintTemplate,
    /// Iris image data.
    IrisImage,
    /// Facial image data.
    FaceImage,
}

#[cfg(tc_capability = "piv-object-cbeff-format")]
impl FormatIdentifiers {
    /// Identify the declared format by its header tuple.
    pub fn classify(self) -> Format {
        let empty_time = || ffi::TC_X509_time {
            year: 0,
            month: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
        };
        let native = ffi::TC_PIV_CBEFF_metadata {
            created: empty_time(),
            valid_from: empty_time(),
            valid_until: empty_time(),
            creator: ffi::TC_bytes {
                data: core::ptr::null(),
                length: 0,
            },
            format_owner: self.format_owner,
            format_type: self.format_type,
            biometric_type: self.biometric_type,
            data_type: self.data_type,
            quality: 0,
            encrypted: 0,
        };
        // SAFETY: the classifier reads just the format tuple of this live value.
        match unsafe { ffi::TC_PIV_CBEFF_format_identify(&native) } {
            ffi::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FINGERPRINT_IMAGE => Format::FingerprintImage,
            ffi::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FINGERPRINT_TEMPLATE => {
                Format::FingerprintTemplate
            }
            ffi::TC_PIV_CBEFF_format_TC_PIV_CBEFF_IRIS_IMAGE => Format::IrisImage,
            ffi::TC_PIV_CBEFF_format_TC_PIV_CBEFF_FACE_IMAGE => Format::FaceImage,
            _ => Format::Unknown,
        }
    }
}

/// CBEFF header metadata checked against the PIV field rules.
#[cfg(tc_capability = "piv-object-cbeff-metadata")]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Metadata<'a> {
    /// Time the biometric record was created.
    pub created: Timestamp,
    /// Start of the biometric validity interval.
    pub valid_from: Timestamp,
    /// The biometric validity endpoint declared by the header.
    pub valid_until: Timestamp,
    /// Identifier of the system that created the record.
    pub creator: &'a str,
    /// Biometric format identifiers declared by the capture system.
    pub format: FormatIdentifiers,
    /// Quality value carried in the record.
    pub quality: i8,
    /// Whether the record marks its biometric data as encrypted.
    pub encrypted: bool,
}

#[cfg(tc_capability = "piv-object-cbeff-metadata")]
impl<'a> Metadata<'a> {
    /// Check the envelope, security options, dates, quality and creator text.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and raw is a separate writable value.
        read_status(unsafe { ffi::TC_PIV_CBEFF_metadata_read(span(input), raw.as_mut_ptr()) })?;
        // SAFETY: the reader initializes raw on success.
        Self::from_native(input, unsafe { raw.assume_init() })
    }

    pub(in crate::piv) fn from_native(
        input: &'a [u8],
        raw: ffi::TC_PIV_CBEFF_metadata,
    ) -> Result<Self, Error> {
        let creator = borrowed_span(input, raw.creator)?;
        Ok(Self {
            created: Timestamp::from_native(raw.created)?,
            valid_from: Timestamp::from_native(raw.valid_from)?,
            valid_until: Timestamp::from_native(raw.valid_until)?,
            creator: core::str::from_utf8(creator).map_err(|_| Error::NativeFailure)?,
            format: FormatIdentifiers {
                format_owner: raw.format_owner,
                format_type: raw.format_type,
                biometric_type: raw.biometric_type,
                data_type: raw.data_type,
            },
            quality: i8::try_from(raw.quality).map_err(|_| Error::NativeFailure)?,
            encrypted: raw.encrypted != 0,
        })
    }
}
