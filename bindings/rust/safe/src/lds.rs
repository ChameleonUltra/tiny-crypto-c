// SPDX-License-Identifier: GPL-2.0-or-later
//! Read ICAO LDS security objects and check their data-group digests.
//!
//! Authenticate the containing CMS object and bind group numbers to the
//! protocol's data before relying on a digest match.

#![cfg_attr(
    tc_capability = "lds-hash-check-sha256",
    doc = r#"
```no_run
use tiny_crypto_rust::{lds::{self, DataPart, Frames, GroupNumber, Limits, WorkBudget}, Error};

fn check_dg1(der: &[u8], dg1: &[u8]) -> Result<bool, Error> {
    let limits = Limits { max_input: 4096, max_value: 4096, max_elements: 128, max_depth: 8 };
    let mut frames = Frames::<8>::new();
    let mut budget = WorkBudget::new(32_768);
    let group = GroupNumber::new(1).unwrap();
    let parts = [DataPart::new(dg1)];
    Ok(lds::check_group_hash(der, group, &parts, limits, &mut frames, &mut budget)? == Some(true))
}
```
"#
)]

use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

#[cfg(tc_lds_hash_check)]
pub use crate::byte_part::BytePart as DataPart;
pub use crate::tlv::{Frames, Limits};
use crate::{borrowed_span, span, status, DigestAlgorithm, Error};

/// A remaining LDS work allowance. Storage checks, parsing and digest work
/// charge this allowance, including work performed before a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkBudget(usize);

impl WorkBudget {
    /// Create a budget measured in implementation work units.
    pub const fn new(units: usize) -> Self {
        Self(units)
    }

    /// Work units remaining after completed and failed operations.
    pub const fn remaining(&self) -> usize {
        self.0
    }
}

/// A data-group number from 1 through 16.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupNumber(u8);

impl GroupNumber {
    /// Create a data-group number in the ICAO range 1 through 16.
    pub const fn new(number: u8) -> Option<Self> {
        if number == 0 || number > 16 {
            None
        } else {
            Some(Self(number))
        }
    }

    /// Return the encoded data-group number.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// The security object version and its optional version strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version<'input> {
    /// LDS Security Object without version information.
    V0,
    /// LDS Security Object carrying version information.
    V1 {
        /// The four decimal digits of the LDS version.
        lds: &'input str,
        /// The six decimal digits of the Unicode version.
        unicode: &'input str,
    },
}

/// An LDS object borrowing its DER encoding. It can be used with fresh
/// traversal scratch for each subsequent group lookup or check.
pub struct SecurityObject<'input> {
    native: ffi::TC_LDS_security_object,
    encoded: &'input [u8],
    version: Version<'input>,
    digest_algorithm: DigestAlgorithm,
}

impl<'input> SecurityObject<'input> {
    /// Parse the complete DER LDSSecurityObject carried as CMS eContent.
    #[cfg(tc_capability = "lds-read")]
    pub fn read_der<const N: usize>(
        input: &'input [u8],
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut WorkBudget,
    ) -> Result<Self, Error> {
        Self::from_der(input, limits, frames, work, ffi::TC_LDS_read)
    }

    /// Read the complete BER OCTET STRING that encloses the DER object.
    /// A single content chunk is borrowed. Fragmented contents use `buffer`,
    /// which can hold the joined bytes when it is as large as `octets`.
    /// The buffer may change on failure.
    #[cfg(tc_capability = "lds-read-content")]
    pub fn read_content<const N: usize>(
        octets: &'input [u8],
        buffer: &'input mut [u8],
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut WorkBudget,
    ) -> Result<Self, Error> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: Exclusive scratch and output borrows keep the native inputs disjoint.
        let native = unsafe {
            status(ffi::TC_LDS_read_content(
                span(octets),
                &limits.into(),
                frames.native(),
                &mut work.0,
                crate::buffer(buffer),
                raw.as_mut_ptr(),
            ))?;
            raw.assume_init()
        };
        let span_in = |source: &'input [u8]| {
            borrowed_span(
                source,
                ffi::TC_bytes {
                    data: native.encoded.data,
                    length: native.encoded.length,
                },
            )
        };
        let encoded = span_in(octets).or_else(|_| span_in(buffer))?;
        Self::from_native(encoded, native)
    }

    /// The original DER object, without the enclosing OCTET STRING.
    pub const fn encoded(&self) -> &'input [u8] {
        self.encoded
    }

    /// Version number encoded in the LDS Security Object.
    pub const fn version(&self) -> Version<'input> {
        self.version
    }

    /// The declared digest algorithm. The build may parse an object without
    /// enabling this algorithm for data-group checks.
    pub const fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest_algorithm
    }

    /// Visit the declared group numbers in ascending order.
    pub fn groups(&self) -> impl Iterator<Item = GroupNumber> {
        let present = self.native.groups;
        (1..=16).filter_map(move |number| {
            (present & (1u16 << (number - 1)) != 0).then_some(GroupNumber(number))
        })
    }

    /// Find a declared digest, or return `None` when the group is absent.
    #[cfg(tc_capability = "lds-hash-find")]
    pub fn group_hash<const N: usize>(
        &self,
        group: GroupNumber,
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut WorkBudget,
    ) -> Result<Option<&'input [u8]>, Error> {
        let mut digest = MaybeUninit::uninit();
        // SAFETY: The lookup borrows the validated object and writes the digest span on success.
        let result = unsafe {
            ffi::TC_LDS_hash_find(
                &self.native,
                group.0.into(),
                &limits.into(),
                frames.native(),
                &mut work.0,
                digest.as_mut_ptr(),
            )
        };
        if result == ffi::TC_result_TC_RESULT_END {
            return Ok(None);
        }
        status(result)?;
        // SAFETY: Only a successful lookup initializes the span. Check its range before slicing.
        borrowed_span(self.encoded, unsafe { digest.assume_init() }).map(Some)
    }

    /// Compare the digest of ordered data pieces with the declared group digest.
    /// `None` means the group is absent. `Some(false)` means its digest differs.
    #[cfg(tc_lds_hash_check)]
    pub fn check_group<const N: usize>(
        &self,
        group: GroupNumber,
        parts: &[DataPart<'_>],
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut WorkBudget,
    ) -> Result<Option<bool>, Error> {
        let mut matched = 0;
        // SAFETY: The part descriptors keep their immutable byte slices alive for this call.
        let result = unsafe {
            ffi::TC_LDS_hash_check(
                &self.native,
                group.0.into(),
                DataPart::native_parts(parts),
                parts.len(),
                &limits.into(),
                frames.native(),
                &mut work.0,
                &mut matched,
            )
        };
        if result == ffi::TC_result_TC_RESULT_END {
            return Ok(None);
        }
        status(result)?;
        Ok(Some(matched != 0))
    }

    #[cfg(any(
        tc_capability = "lds-read",
        tc_capability = "lds-hash-find",
        tc_lds_hash_check
    ))]
    fn from_der<const N: usize>(
        input: &'input [u8],
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut WorkBudget,
        parse: unsafe extern "C" fn(
            ffi::TC_bytes,
            *const ffi::TC_TLV_limits,
            ffi::TC_TLV_frames,
            *mut usize,
            *mut ffi::TC_LDS_security_object,
        ) -> ffi::TC_TLV_result,
    ) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: The decoder initializes the object on success and retains no scratch pointer.
        let native = unsafe {
            status(parse(
                span(input),
                &limits.into(),
                frames.native(),
                &mut work.0,
                output.as_mut_ptr(),
            ))?;
            output.assume_init()
        };
        Self::from_native(input, native)
    }

    fn from_native(
        encoded: &'input [u8],
        native: ffi::TC_LDS_security_object,
    ) -> Result<Self, Error> {
        fn digits<'input>(
            input: &'input [u8],
            bytes: &ffi::TC_bytes,
        ) -> Result<&'input str, Error> {
            let bytes = borrowed_span(
                input,
                ffi::TC_bytes {
                    data: bytes.data,
                    length: bytes.length,
                },
            )?;
            core::str::from_utf8(bytes).map_err(|_| Error::NativeFailure)
        }
        let version = match native.version {
            0 => Version::V0,
            1 => Version::V1 {
                lds: digits(encoded, &native.lds_version)?,
                unicode: digits(encoded, &native.unicode_version)?,
            },
            _ => return Err(Error::NativeFailure),
        };
        let digest_algorithm = DigestAlgorithm::from_native(native.hash)?;
        Ok(Self {
            native,
            encoded,
            version,
            digest_algorithm,
        })
    }
}

/// Parse and find one digest directly from DER. This also works in a lookup-only build.
#[cfg(tc_capability = "lds-hash-find")]
pub fn find_group_hash<'input, const N: usize>(
    input: &'input [u8],
    group: GroupNumber,
    limits: Limits,
    frames: &mut Frames<N>,
    work: &mut WorkBudget,
) -> Result<Option<&'input [u8]>, Error> {
    SecurityObject::from_der(input, limits, frames, work, ffi::tc_lds_read)?
        .group_hash(group, limits, frames, work)
}

/// Parse and check one data group directly from DER. This also works in a check-only build.
#[cfg(tc_lds_hash_check)]
pub fn check_group_hash<const N: usize>(
    input: &[u8],
    group: GroupNumber,
    parts: &[DataPart<'_>],
    limits: Limits,
    frames: &mut Frames<N>,
    work: &mut WorkBudget,
) -> Result<Option<bool>, Error> {
    SecurityObject::from_der(input, limits, frames, work, ffi::tc_lds_read)?
        .check_group(group, parts, limits, frames, work)
}
