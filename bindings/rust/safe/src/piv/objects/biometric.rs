// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow raw biometric records after structural validation.
//!
//! Pass the record bytes from the biometric container. Authenticate the
//! enclosing card object before using its contents for identity decisions.

use super::read_status;
use crate::{borrowed_span, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

/// A PIV INCITS 378-2004 fingerprint minutiae record.
#[cfg(tc_capability = "piv-object-fingerprint")]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct FingerprintRecord<'a> {
    /// The complete validated FMR record.
    pub encoded: &'a [u8],
    /// Registered vendor identifier of the capture product.
    pub product_owner: u16,
    /// Vendor-assigned capture product identifier.
    pub product_type: u16,
    /// The encoded equipment identifier and compliance bits.
    pub capture_equipment: u16,
    /// Image width in pixels.
    pub width: u16,
    /// Image height in pixels.
    pub height: u16,
    /// Number of fingerprint views in this record.
    pub view_count: u8,
}

#[cfg(tc_capability = "piv-object-fingerprint")]
impl<'a> FingerprintRecord<'a> {
    /// Validate the header, finger views and minutiae under the PIV card profile.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and raw is a separate writable value.
        read_status(unsafe { ffi::TC_PIV_fingerprint_read(span(input), raw.as_mut_ptr()) })?;
        // SAFETY: the reader initializes raw on success.
        let raw = unsafe { raw.assume_init() };
        Ok(Self {
            encoded: borrowed_span(input, raw.encoded)?,
            product_owner: raw.product_owner,
            product_type: raw.product_type,
            capture_equipment: raw.capture_equipment,
            width: raw.width,
            height: raw.height,
            view_count: raw.view_count,
        })
    }
}

/// Facial record format rules for the source card.
#[cfg(tc_piv_face)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaceProfile {
    /// Full Frontal PIV images at least 421 pixels wide.
    #[cfg(tc_capability = "piv-object-face")]
    Piv,
    /// TWIC Basic or Full Frontal images.
    #[cfg(tc_capability = "twic-object-face")]
    Twic,
}

#[cfg(tc_piv_face)]
impl FaceProfile {
    const fn native(self) -> ffi::TC_PIV_face_profile {
        match self {
            #[cfg(tc_capability = "piv-object-face")]
            Self::Piv => ffi::TC_PIV_face_profile_TC_PIV_FACE_PROFILE_PIV,
            #[cfg(tc_capability = "twic-object-face")]
            Self::Twic => ffi::TC_PIV_face_profile_TC_PIV_FACE_PROFILE_TWIC,
        }
    }
}

/// Facial image codec identified by the record.
#[cfg(tc_piv_face)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageEncoding {
    /// JPEG-compressed image bytes.
    Jpeg,
    /// JPEG 2000 image data.
    Jpeg2000,
}

/// One encoded image and its description from an INCITS 385-2004 record.
#[cfg(tc_piv_face)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct FaceImage<'a> {
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Compression format of the image bytes.
    pub encoding: ImageEncoding,
    /// Number of feature point entries preceding the image.
    pub feature_count: u16,
    /// Image width in pixels.
    pub width: u16,
    /// Image height in pixels.
    pub height: u16,
    /// Device type recorded by the capture system.
    pub device_type: u16,
    /// Quality value carried in the record.
    pub quality: u16,
    /// Facial image category declared by the record.
    pub image_type: u8,
    /// Color space code declared by the record.
    pub color_space: u8,
    /// Image acquisition method code declared by the record.
    pub source_type: u8,
}

/// A validated facial record that borrows the original bytes.
#[cfg(tc_piv_face)]
#[derive(Clone, Copy)]
pub struct FaceRecord<'a> {
    encoded: &'a [u8],
    image_count: u16,
    profile: FaceProfile,
}

#[cfg(tc_piv_face)]
impl<'a> FaceRecord<'a> {
    /// Check the record and every image block under the supplied profile.
    pub fn read(input: &'a [u8], profile: FaceProfile) -> Result<Self, Error> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and raw is a separate writable value.
        read_status(unsafe {
            ffi::TC_PIV_face_read(span(input), profile.native(), raw.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes raw on success.
        let raw = unsafe { raw.assume_init() };
        Ok(Self {
            encoded: borrowed_span(input, raw.encoded)?,
            image_count: raw.image_count,
            profile,
        })
    }

    /// Original INCITS 385-2004 record bytes.
    pub const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// Number of checked image blocks.
    pub const fn image_count(&self) -> u16 {
        self.image_count
    }

    /// Borrow an image at a zero-based index. The reader rescans earlier blocks.
    pub fn image(&self, index: usize) -> Result<FaceImage<'a>, Error> {
        let native = ffi::TC_PIV_face_record {
            encoded: span(self.encoded),
            image_count: self.image_count,
            profile: self.profile.native(),
        };
        let mut raw = MaybeUninit::uninit();
        // SAFETY: native points to the unchanged record and raw is separately writable.
        read_status(unsafe { ffi::TC_PIV_face_image_read(&native, index, raw.as_mut_ptr()) })?;
        // SAFETY: the reader initializes raw on success.
        let raw = unsafe { raw.assume_init() };
        let encoding = match raw.encoding {
            0 => ImageEncoding::Jpeg,
            1 => ImageEncoding::Jpeg2000,
            _ => return Err(Error::NativeFailure),
        };
        Ok(FaceImage {
            encoded: borrowed_span(self.encoded, raw.image)?,
            encoding,
            feature_count: raw.feature_count,
            width: raw.width,
            height: raw.height,
            device_type: raw.device_type,
            quality: raw.quality,
            image_type: raw.image_type,
            color_space: raw.color_space,
            source_type: raw.source_type,
        })
    }
}
