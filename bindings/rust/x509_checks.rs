// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Compare X.509 names and check a certificate's validity interval.
//!
//! Each check returns `Ok(false)` for a completed comparison that failed.
//! Propagate errors separately, including malformed DER and exhausted work.
//! Limits apply to each structure. Calls share the remaining `limits.work`,
//! which can decrease on error. Use [path validation](super::validation)
//! to evaluate trust.
//!
//! ```
//! use tiny_crypto_host::x509_checks::{Error, NameWorkspace, ParseLimits};
//! # fn main() -> Result<(), Error> {
//! let mut limits = ParseLimits {
//!     max_input: 1024, max_value: 1024, max_elements: 128, max_depth: 12, work: 4096,
//! };
//! let mut names = NameWorkspace::new()?;
//! let subtree = b"\x30\x0b\x82\x09.test.org";
//! assert!(names.general_within(b"\x82\x0cwww.test.org", subtree, &mut limits)?);
//! assert!(!names.general_within(b"\x82\x08test.org", subtree, &mut limits)?);
//! # Ok(()) }
//! ```

use super::{
    ffi,
    parse::{check, narrow, span, wipe, workspace, Storage, BAD_LAYOUT},
};
pub use super::{
    parse::{Error, ParseLimits},
    validation::UtcTime,
};
use core::cmp::Ordering;

fn decision(value: u32) -> Result<bool, Error> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(BAD_LAYOUT),
    }
}

/// Reusable scratch for directory strings and attributes, wiped on drop.
/// Each call borrows its DER inputs only until it returns.
pub struct NameWorkspace {
    storage: Storage,
    scalar_capacity: usize,
}

impl NameWorkspace {
    /// Reserve 256 Unicode scalars per string and 32 attributes per relative distinguished name.
    pub fn new() -> Result<Self, Error> {
        Self::with_capacity(256, 32)
    }

    /// Size both string buffers equally and reserve one byte per attribute.
    /// Arithmetic overflow and allocation failure return `TC_FFI_LIMIT`.
    pub fn with_capacity(scalar_capacity: usize, attribute_capacity: usize) -> Result<Self, Error> {
        let bytes = scalar_capacity
            .checked_mul(core::mem::size_of::<[u32; 2]>())
            .and_then(|size| size.checked_add(attribute_capacity))
            .ok_or(Error(ffi::TC_FFI_LIMIT))?;
        if bytes == 0 {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        Ok(Self {
            storage: Storage::new(bytes, core::mem::align_of::<u32>())?,
            scalar_capacity,
        })
    }

    /// Compare two complete DER distinguished names using X.509 matching rules.
    pub fn equal(
        &mut self,
        left: &[u8],
        right: &[u8],
        limits: &mut ParseLimits,
    ) -> Result<bool, Error> {
        self.compare(ffi::TC_FFI_X509_MATCH_EQUAL, left, right, limits)
    }

    /// Check a directory name against a subtree prefix. Both inputs are complete DER Names.
    pub fn within(
        &mut self,
        name: &[u8],
        subtree: &[u8],
        limits: &mut ParseLimits,
    ) -> Result<bool, Error> {
        self.compare(ffi::TC_FFI_X509_MATCH_WITHIN, name, subtree, limits)
    }

    /// Check one tagged GeneralName against one DER GeneralSubtree SEQUENCE.
    pub fn general_within(
        &mut self,
        name: &[u8],
        subtree: &[u8],
        limits: &mut ParseLimits,
    ) -> Result<bool, Error> {
        self.compare(ffi::TC_FFI_X509_MATCH_GENERAL_WITHIN, name, subtree, limits)
    }

    /// Apply an issuer's DER NameConstraints SEQUENCE to one tagged GeneralName.
    pub fn check_constraints(
        &mut self,
        name: &[u8],
        constraints: &[u8],
        limits: &mut ParseLimits,
    ) -> Result<bool, Error> {
        self.compare(
            ffi::TC_FFI_X509_MATCH_CONSTRAINTS,
            name,
            constraints,
            limits,
        )
    }

    /// Apply an issuer's DER NameConstraints SEQUENCE to the names in a complete DER certificate.
    pub fn check_certificate_names(
        &mut self,
        certificate: &[u8],
        constraints: &[u8],
        limits: &mut ParseLimits,
    ) -> Result<bool, Error> {
        self.compare(
            ffi::TC_FFI_X509_MATCH_CERTIFICATE,
            certificate,
            constraints,
            limits,
        )
    }

    fn compare(
        &mut self,
        operation: u32,
        subject: &[u8],
        rule: &[u8],
        limits: &mut ParseLimits,
    ) -> Result<bool, Error> {
        let mut matched = 0;
        // SAFETY: Scratch is aligned for both scalar arrays. Inputs stay readable
        // and disjoint from the exclusive scratch, work and result for this call.
        check(unsafe {
            ffi::TC_FFI_x509_name_match(
                operation,
                span(subject),
                span(rule),
                limits.native(),
                &mut limits.work,
                &workspace(self.storage.as_mut_slice()),
                self.scalar_capacity,
                &mut matched,
            )
        })?;
        decision(matched)
    }
}

impl Drop for NameWorkspace {
    fn drop(&mut self) {
        wipe(self.storage.as_mut_slice());
    }
}

impl UtcTime {
    pub(crate) fn from_fields(fields: &[usize]) -> Result<Self, Error> {
        let &[year, month, day, hour, minute, second] = fields else {
            return Err(BAD_LAYOUT);
        };
        Ok(Self {
            year: narrow(year)?,
            month: narrow(month)?,
            day: narrow(day)?,
            hour: narrow(hour)?,
            minute: narrow(minute)?,
            second: narrow(second)?,
        })
    }

    pub(crate) fn fields(self) -> [u32; ffi::TC_FFI_X509_TIME_FIELDS as usize] {
        [
            self.year.into(),
            self.month.into(),
            self.day.into(),
            self.hour.into(),
            self.minute.into(),
            self.second.into(),
        ]
    }

    /// Check both UTC calendar dates and return their chronological order.
    pub fn compare(self, other: Self) -> Result<Ordering, Error> {
        let left = self.fields();
        let right = other.fields();
        let mut order = 0;
        // SAFETY: Both arrays have the same fixed length and order is a separate output.
        check(unsafe {
            ffi::TC_FFI_x509_time_compare(left.as_ptr(), right.as_ptr(), left.len(), &mut order)
        })?;
        match order {
            -1 => Ok(Ordering::Less),
            0 => Ok(Ordering::Equal),
            1 => Ok(Ordering::Greater),
            _ => Err(BAD_LAYOUT),
        }
    }

    /// Validate the UTC date and return signed seconds since 1970-01-01 00:00:00 UTC.
    pub fn to_unix_seconds(self) -> Result<i64, Error> {
        let fields = self.fields();
        let mut seconds = 0;
        // SAFETY: Fields remain readable and seconds is exclusively borrowed until return.
        check(unsafe {
            ffi::TC_FFI_x509_time_to_unix(fields.as_ptr(), fields.len(), &mut seconds)
        })?;
        Ok(seconds)
    }
}

/// Check whether a complete DER certificate covers the given UTC second.
/// Both endpoints count. This check evaluates the dates alone.
pub fn valid_at(certificate: &[u8], at: UtcTime, limits: &mut ParseLimits) -> Result<bool, Error> {
    let fields = at.fields();
    let mut valid = 0;
    // SAFETY: The certificate and time stay readable and separate from both outputs.
    check(unsafe {
        ffi::TC_FFI_x509_valid_at(
            span(certificate),
            fields.as_ptr(),
            fields.len(),
            limits.native(),
            &mut limits.work,
            &mut valid,
        )
    })?;
    decision(valid)
}
