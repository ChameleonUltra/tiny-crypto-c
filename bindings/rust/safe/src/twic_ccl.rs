// SPDX-License-Identifier: GPL-2.0-or-later
//! TWIC canceled card list (CCL) import, membership and freshness checks.
//!
//! A membership result applies to the supplied list. The application
//! authenticates the download and binds its publication metadata to the
//! bytes before using the list for access decisions.

#[cfg(tc_twic_ccl_index)]
mod index;
#[cfg(tc_twic_ccl_index)]
pub use index::*;
#[cfg(tc_capability = "twic-ccl-snapshot")]
mod snapshot;
#[cfg(tc_capability = "twic-ccl-snapshot")]
pub use snapshot::*;
#[cfg(tc_capability = "twic-ccl-stream")]
mod stream;
#[cfg(tc_capability = "twic-ccl-stream")]
pub use stream::*;

use crate::{status, Error};
use tiny_crypto_c_sys as sys;

/// Packed FASC-N used as the list key.
#[cfg(any(
    tc_capability = "twic-ccl-row",
    tc_capability = "twic-ccl-stream",
    tc_capability = "twic-ccl-csv-lookup",
    tc_twic_ccl_index,
    tc_capability = "twic-ccl-snapshot"
))]
pub type Fascn = [u8; 25];

/// An operation on the canceled card list failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CclError {
    /// The list predates the required publication or the reader holds a retired snapshot.
    Stale,
    /// There is no published snapshot.
    Unavailable,
    /// The backing storage failed to supply an index key.
    Source,
    /// The callback rejected a staged record.
    Sink,
    /// Input, resource, or native failure.
    Library(Error),
}

impl core::fmt::Display for CclError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stale => f.write_str("canceled card list is stale"),
            Self::Unavailable => f.write_str("canceled card list is unavailable"),
            Self::Source => f.write_str("index read failed"),
            Self::Sink => f.write_str("record staging failed"),
            Self::Library(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for CclError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Library(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Error> for CclError {
    fn from(error: Error) -> Self {
        Self::Library(error)
    }
}

fn ccl_status(raw: sys::TC_result) -> Result<(), CclError> {
    match raw {
        sys::TC_result_TC_RESULT_STALE => Err(CclError::Stale),
        sys::TC_result_TC_RESULT_UNAVAILABLE => Err(CclError::Unavailable),
        sys::TC_result_TC_RESULT_SOURCE_ERROR => Err(CclError::Source),
        sys::TC_result_TC_RESULT_SINK_ERROR => Err(CclError::Sink),
        other => status(other).map_err(CclError::from),
    }
}

/// One list entry and the Gregorian date it was added.
#[cfg(any(tc_capability = "twic-ccl-row", tc_capability = "twic-ccl-stream"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    /// FASC-N identifying the cancelled credential.
    pub fascn: Fascn,
    /// Calendar year.
    pub year: u16,
    /// Month number, starting with January as 1.
    pub month: u8,
    /// Day of the month, starting at 1.
    pub day: u8,
}

#[cfg(any(tc_capability = "twic-ccl-row", tc_capability = "twic-ccl-stream"))]
impl Record {
    fn from_native(record: &sys::TC_TWIC_CCL_record) -> Self {
        Self {
            fascn: record.fascn,
            year: record.year,
            month: record.month,
            day: record.day,
        }
    }
}

/// Decode 50 hexadecimal digits, a comma and a date in `DDMmmYYYY` format.
#[cfg(tc_capability = "twic-ccl-row")]
pub fn read_record(line: &[u8]) -> Result<Record, CclError> {
    let mut record = core::mem::MaybeUninit::uninit();
    // SAFETY: The parser reads the line into a separate native record.
    ccl_status(unsafe { sys::TC_TWIC_CCL_read(crate::span(line), record.as_mut_ptr()) })?;
    // SAFETY: The parser returned success after populating the record.
    Ok(Record::from_native(unsafe { record.assume_init_ref() }))
}

/// Validate the entire CSV and look for one FASC-N.
#[cfg(tc_capability = "twic-ccl-csv-lookup")]
pub fn contains(csv: &[u8], fascn: &Fascn, max_records: usize) -> Result<bool, CclError> {
    let mut listed = 0;
    // SAFETY: Both list and identifier stay immutable while C updates the local match flag.
    ccl_status(unsafe {
        sys::TC_TWIC_CCL_contains(
            crate::span(csv),
            crate::span(fascn),
            max_records,
            &mut listed,
        )
    })?;
    Ok(listed != 0)
}

/// Trusted publication time and completed retrieval time, as Unix seconds.
#[cfg(any(
    tc_capability = "twic-ccl-freshness",
    tc_capability = "twic-ccl-snapshot"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Publication {
    /// Publication time attributed to the cancellation list.
    pub published_at: u64,
    /// Time the local reader received the list.
    pub received_at: u64,
}

#[cfg(any(
    tc_capability = "twic-ccl-freshness",
    tc_capability = "twic-ccl-snapshot"
))]
impl Publication {
    fn native(self) -> sys::TC_TWIC_CCL_metadata {
        sys::TC_TWIC_CCL_metadata {
            published_at: self.published_at,
            received_at: self.received_at,
        }
    }
}

/// Current Unix time, maximum age in seconds and minimum publication time.
#[cfg(tc_capability = "twic-ccl-freshness")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Freshness {
    /// Time against which the publication age is measured.
    pub now: u64,
    /// Maximum permitted age of the cancellation list.
    pub max_age: u64,
    /// Persist the floor to reject older publications after restart.
    pub minimum_publication: u64,
}

#[cfg(tc_capability = "twic-ccl-freshness")]
impl Freshness {
    /// Require consistent timestamps and enforce the age and publication bounds.
    pub fn check(self, publication: Publication) -> Result<(), CclError> {
        let policy = sys::TC_TWIC_CCL_freshness_policy {
            now: self.now,
            max_age: self.max_age,
            minimum_publication: self.minimum_publication,
        };
        // SAFETY: Publication and policy are borrowed only for the duration of this check.
        ccl_status(unsafe { sys::TC_TWIC_CCL_check_freshness(&publication.native(), &policy) })
    }
}
