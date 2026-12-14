// SPDX-License-Identifier: GPL-2.0-or-later
//! Printed Information from a PIV object or a decrypted TWIC DFC109 object.

use super::{read_status, ContainerEncoding};
use crate::{borrowed_span, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

/// Field rules for the source application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// PIV Printed Information under SP 800-73-5 Part 1, Table 15.
    #[cfg(tc_capability = "piv-object-printed")]
    Piv,
    /// Decrypted TWIC DFC109 under TWIC Part 2 v5, section 4.7.2.
    #[cfg(tc_capability = "twic-object-printed")]
    Twic,
}

/// Calendar date printed on the credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpirationDate {
    /// Calendar year.
    pub year: u16,
    /// Month number, starting with January as 1.
    pub month: u8,
    /// Day of the month, starting at 1.
    pub day: u8,
}

/// Fields of a Printed Information object.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PrintedInformation<'a> {
    /// Printed cardholder name.
    pub name: &'a str,
    /// Printed affiliation of the cardholder.
    pub employee_affiliation: &'a str,
    /// Original expiration text in the selected profile's format.
    pub expiration_text: &'a str,
    /// Expiration date as supplied by the issuer.
    pub expiration: ExpirationDate,
    /// Serial number printed on the card.
    pub card_serial_number: &'a str,
    /// Printed identification of the issuer.
    pub issuer_identification: &'a str,
    /// First printed organization line.
    pub organization_1: Option<&'a str>,
    /// Second printed organization line.
    pub organization_2: Option<&'a str>,
}

fn text(input: &[u8], value: ffi::TC_bytes) -> Result<&str, Error> {
    core::str::from_utf8(borrowed_span(input, value)?).map_err(|_| Error::NativeFailure)
}

fn optional_text(input: &[u8], value: ffi::TC_bytes) -> Result<Option<&str>, Error> {
    crate::optional_borrowed_span(input, value)?
        .map(core::str::from_utf8)
        .transpose()
        .map_err(|_| Error::NativeFailure)
}

impl<'a> PrintedInformation<'a> {
    /// Match an authenticated CHUID date (YYYYMMDD) and check the last valid UTC second.
    /// A well-formed date mismatch or expired card returns `Ok(false)`.
    #[cfg(all(tc_piv_chuid, tc_capability = "x509-time-compare"))]
    pub fn check_expiration(
        &self,
        chuid_date: &[u8; 8],
        at: crate::x509::UtcTime,
    ) -> Result<bool, Error> {
        // SAFETY: the unused spans are null and empty. Only the calendar date is read.
        let mut raw: ffi::TC_PIV_printed = unsafe { core::mem::zeroed() };
        raw.expiration.year = self.expiration.year.into();
        raw.expiration.month = self.expiration.month;
        raw.expiration.day = self.expiration.day;
        let mut valid = 0;
        // SAFETY: the inputs live through the call and valid is a distinct output.
        read_status(unsafe {
            ffi::TC_PIV_printed_expiration_check(&raw, span(chuid_date), &at.native(), &mut valid)
        })?;
        Ok(valid == 1)
    }

    /// Check the field order, text and calendar date and borrow the original values.
    ///
    /// Use authenticated card evidence to decide whether to trust the printed fields.
    pub fn read(
        input: &'a [u8],
        encoding: ContainerEncoding,
        profile: Profile,
    ) -> Result<Self, Error> {
        let encoding = match encoding {
            ContainerEncoding::Contents => ffi::TC_PIV_printed_encoding_TC_PIV_PRINTED_CONTENTS,
            ContainerEncoding::Container => ffi::TC_PIV_printed_encoding_TC_PIV_PRINTED_CONTAINER,
        };
        let profile = match profile {
            #[cfg(tc_capability = "piv-object-printed")]
            Profile::Piv => ffi::TC_PIV_printed_profile_TC_PIV_PRINTED_PROFILE_PIV,
            #[cfg(tc_capability = "twic-object-printed")]
            Profile::Twic => ffi::TC_PIV_printed_profile_TC_PIV_PRINTED_PROFILE_TWIC,
        };
        let mut raw = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and raw is a separate writable value.
        read_status(unsafe {
            ffi::TC_PIV_printed_read(span(input), encoding, profile, raw.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes raw on success.
        let raw = unsafe { raw.assume_init() };
        Ok(Self {
            name: text(input, raw.name)?,
            employee_affiliation: text(input, raw.employee_affiliation)?,
            expiration_text: text(input, raw.expiration_text)?,
            expiration: ExpirationDate {
                year: u16::try_from(raw.expiration.year).map_err(|_| Error::NativeFailure)?,
                month: raw.expiration.month,
                day: raw.expiration.day,
            },
            card_serial_number: text(input, raw.card_serial_number)?,
            issuer_identification: text(input, raw.issuer_identification)?,
            organization_1: optional_text(input, raw.organization_1)?,
            organization_2: optional_text(input, raw.organization_2)?,
        })
    }
}
