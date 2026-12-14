// SPDX-License-Identifier: GPL-2.0-or-later
//! Bounded decompression of complete GZIP members.
//!
//! Supply an output buffer large enough for the full decoded data. The
//! decoder uses that buffer for DEFLATE back-references and verifies each
//! member's CRC and size before it returns a slice of the decoded bytes.
#![cfg_attr(
    tc_capability = "gzip-decode",
    doc = r#"
```no_run
use tiny_crypto_rust::{gzip::{WorkBudget, Workspace}, Error};

fn unpack<'out>(
    compressed: &[u8],
    output: &'out mut [u8],
) -> Result<&'out mut [u8], Error> {
    let mut workspace = Workspace::new();
    let mut work = WorkBudget::new(60_000);
    workspace.decode(compressed, output, &mut work)
}
```
"#
)]

#[cfg(tc_capability = "gzip-decode")]
use crate::{buffer, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Remaining decompression work in native `usize` units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkBudget(usize);

impl WorkBudget {
    /// Reserve at most `units` of work for decoding.
    pub const fn new(units: usize) -> Self {
        Self(units)
    }

    /// Work still available after the last call, including on failure.
    pub const fn remaining(&self) -> usize {
        self.0
    }

    #[cfg(tc_piv_certificate_decode)]
    pub(crate) fn remaining_mut(&mut self) -> &mut usize {
        &mut self.0
    }
}

/// Reusable scratch for one GZIP decoder.
pub struct Workspace {
    native: MaybeUninit<sys::TC_GZIP_workspace>,
}

impl Workspace {
    /// Reserve scratch without initializing it.
    pub const fn new() -> Self {
        Self {
            native: MaybeUninit::uninit(),
        }
    }

    /// Decode and check one or more complete members.
    ///
    /// Returns [Error::Limit] when the buffer or work budget runs out.
    /// Once decoding begins, any failure clears the entire output buffer.
    /// Scratch is cleared before return and can be reused on the next call.
    #[cfg(tc_capability = "gzip-decode")]
    pub fn decode<'out>(
        &mut self,
        input: &[u8],
        output: &'out mut [u8],
        work: &mut WorkBudget,
    ) -> Result<&'out mut [u8], Error> {
        let mut written = 0;
        // SAFETY: The decoder initializes scratch before use and retains no pointers.
        status(unsafe {
            sys::TC_GZIP_decode(
                span(input),
                self.native.as_mut_ptr(),
                &mut work.0,
                buffer(output),
                &mut written,
            )
        })?;
        output.get_mut(..written).ok_or(Error::NativeFailure)
    }

    #[cfg(tc_piv_certificate_decode)]
    pub(crate) fn native(&mut self) -> *mut sys::TC_GZIP_workspace {
        self.native.as_mut_ptr()
    }
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}
