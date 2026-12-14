// SPDX-License-Identifier: GPL-2.0-or-later
use crate::{status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

pub(super) fn read_native<R>(call: impl FnOnce(*mut R) -> sys::TC_TLV_result) -> Result<R, Error> {
    let mut output = MaybeUninit::uninit();
    status(call(output.as_mut_ptr()))?;
    // SAFETY: Each internal reader fills the entire output before returning success.
    Ok(unsafe { output.assume_init() })
}

#[cfg(any(tc_x509_extension_cursor, tc_x509_name_reader, tc_x509_anchor_list))]
pub(super) struct Cursor<'a, State> {
    input: &'a [u8],
    native: State,
    ended: bool,
}

#[cfg(any(tc_x509_extension_cursor, tc_x509_name_reader, tc_x509_anchor_list))]
impl<'a, State> Cursor<'a, State> {
    pub(super) fn new(
        input: &'a [u8],
        init: impl FnOnce(*mut State) -> sys::TC_TLV_result,
    ) -> Result<Self, Error> {
        Ok(Self {
            input,
            native: read_native(init)?,
            ended: false,
        })
    }

    pub(super) fn advance<Raw, View>(
        &mut self,
        next: unsafe extern "C" fn(*mut State, *mut Raw) -> sys::TC_TLV_result,
        view: impl FnOnce(&'a [u8], Raw) -> Result<View, Error>,
    ) -> Option<Result<View, Error>> {
        if self.ended {
            return None;
        }
        let mut output = MaybeUninit::uninit();
        // SAFETY: The paired reader owns its cursor state and writes to separate output storage.
        let result = unsafe { next(&mut self.native, output.as_mut_ptr()) };
        if result == sys::TC_result_TC_RESULT_END {
            self.ended = true;
            return None;
        }
        // SAFETY: End was handled above and only a successful read enters this conversion.
        let item = status(result).and_then(|()| view(self.input, unsafe { output.assume_init() }));
        self.ended = item.is_err();
        Some(item)
    }
}
