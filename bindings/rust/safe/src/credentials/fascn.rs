// SPDX-License-Identifier: GPL-2.0-or-later
//! FASC-N numeric fields and the 25-byte PACS encoding.

#[cfg(tc_capability = "fascn-read")]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

#[cfg(any(tc_capability = "fascn-read", tc_capability = "fascn-write"))]
use crate::{status, Error};

/// A FASC-N identifier. Field widths are expressed in decimal digits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fascn {
    /// Ten digits.
    pub person: u64,
    /// Six digits.
    pub credential: u32,
    /// Four digits.
    pub agency: u16,
    /// Four digits.
    pub system: u16,
    /// Four digits.
    pub organization: u16,
    /// One digit.
    pub series: u8,
    /// One digit.
    pub issue: u8,
    /// One digit.
    pub category: u8,
    /// One digit.
    pub association: u8,
}

impl Fascn {
    /// Decode one complete FASC-N. Checks parity, separators, digits and checksum.
    #[cfg(tc_capability = "fascn-read")]
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut fields = MaybeUninit::uninit();
        // SAFETY: The decoder initializes the fields only on success.
        let fields = unsafe {
            status(ffi::TC_FASCN_read(crate::span(bytes), fields.as_mut_ptr()))?;
            fields.assume_init()
        };
        Ok(Self {
            person: fields.person,
            credential: fields.credential,
            agency: fields.agency,
            system: fields.system,
            organization: fields.organization,
            series: fields.series,
            issue: fields.issue,
            category: fields.category,
            association: fields.association,
        })
    }

    /// Encode one FASC-N, restoring leading zeros and calculating its checksum.
    #[cfg(tc_capability = "fascn-write")]
    pub fn encode(&self) -> Result<[u8; 25], Error> {
        let mut output = [0; 25];
        // SAFETY: The native writer gets exactly 25 disjoint output bytes.
        unsafe {
            status(ffi::TC_FASCN_write(
                &self.native(),
                crate::buffer(&mut output),
            ))?;
        }
        Ok(output)
    }

    #[cfg(any(tc_capability = "fascn-write", tc_capability = "twic-uuid-match"))]
    pub(super) fn native(self) -> ffi::TC_FASCN {
        ffi::TC_FASCN {
            person: self.person,
            credential: self.credential,
            agency: self.agency,
            system: self.system,
            organization: self.organization,
            series: self.series,
            issue: self.issue,
            category: self.category,
            association: self.association,
        }
    }
}
