// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! One serial PIV or TWIC application link over a caller-owned transport.
use super::{
    apdu::LengthFormat,
    ffi,
    parse::{check, span, workspace, Error, Storage, BAD_LAYOUT},
    piv_objects::{ApplicationInfo, CardProfile, PivApplication},
};
use std::{
    cell::RefCell,
    panic::{catch_unwind, AssertUnwindSafe},
    rc::Rc,
};

/// Interface selection, APDU options and exchange limits for a card link.
pub struct Options {
    /// Length encoding for command APDUs.
    pub format: LengthFormat,
    /// Whether the exchange uses the contactless interface.
    pub contactless: bool,
    /// Whether to use a plain class byte for GET RESPONSE.
    pub plain_cla: bool,
    /// Number of command and response exchanges allowed.
    pub exchanges: usize,
    /// Maximum encoded command length in bytes.
    pub command_max: usize,
    /// Maximum encoded response length in bytes.
    pub response_max: usize,
    /// Expected response data length in bytes.
    pub ne: u32,
}

impl Options {
    /// Contact interface with short length fields and an explicit exchange limit.
    pub fn new(exchanges: usize) -> Self {
        Self {
            format: LengthFormat::Short,
            contactless: false,
            plain_cla: false,
            exchanges,
            command_max: 0,
            response_max: 0,
            ne: 0,
        }
    }
}

/// Snapshot of the current card link and its verification state.
pub struct Info {
    /// Whether the exchange uses the contactless interface.
    pub contactless: bool,
    /// Selected card application.
    pub application: PivApplication,
    /// Credential profile used to interpret this record.
    pub profile: CardProfile,
    /// Whether secure messaging protected this exchange.
    pub secured: bool,
    /// Whether the secure channel was lost during an exchange.
    pub lost: bool,
    /// Whether a virtual contact interface is active.
    pub vci: bool,
    /// Whether this link has established PIN verification.
    pub pin_verified: bool,
    /// Secure messaging suite selected for the link.
    pub suite: u8,
    /// Most recent card status when available.
    pub status: u16,
}

/// Result of a reference data status query or verification attempt.
pub struct Reference {
    /// Whether the card confirmed verification.
    pub verified: bool,
    /// Whether the reference data was sent to the card.
    pub submitted: bool,
    /// Remaining attempts reported by the card, if available.
    pub retries: Option<u8>,
}

/// Owns the transport and tracks application selection and protection state.
pub struct Link<F> {
    storage: Storage,
    _transport: Rc<RefCell<F>>,
}

unsafe extern "C" fn transmit<F: FnMut(&[u8], &mut [u8]) -> Option<usize>>(
    context: *mut core::ffi::c_void,
    command: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the link owns the RefCell at a stable address. The native transport
        // provides separate command and response buffers for one synchronous call.
        let (callback, input, output) = unsafe {
            let callback = &*context.cast::<RefCell<F>>();
            (
                callback,
                core::slice::from_raw_parts(command, length),
                core::slice::from_raw_parts_mut(response, capacity),
            )
        };
        let mut send = callback.try_borrow_mut().ok()?;
        send(input, output)
    }));
    if let Ok(Some(n)) = result {
        if n <= capacity {
            // SAFETY: the caller provides one writable length on each transmission.
            unsafe {
                *written = n;
            }
            return ffi::TC_FFI_OK;
        }
    }
    ffi::TC_FFI_ERROR
}

impl<F: FnMut(&[u8], &mut [u8]) -> Option<usize>> Link<F> {
    /// Return the response length including SW1 and SW2, or None on transport failure.
    pub fn new(transport: F, options: Options) -> Result<Self, Error> {
        // SAFETY: size and alignment are scalar queries.
        let mut storage = unsafe {
            Storage::new(
                ffi::TC_FFI_piv_link_size(),
                ffi::TC_FFI_piv_link_alignment(),
            )?
        };
        let owner = Rc::new(RefCell::new(transport));
        let job = workspace(storage.as_mut_slice());
        // SAFETY: the Rc allocation and native storage remain stable until link cleanup.
        check(unsafe {
            ffi::TC_FFI_piv_link_init(
                &job,
                Some(transmit::<F>),
                Rc::as_ptr(&owner).cast_mut().cast(),
                options.format as u32,
                options.contactless.into(),
                options.plain_cla.into(),
                options.exchanges,
                options.command_max,
                options.response_max,
                options.ne,
            )
        })?;
        Ok(Self {
            storage,
            _transport: owner,
        })
    }

    pub(crate) fn native(&mut self) -> ffi::TC_FFI_workspace {
        workspace(self.storage.as_mut_slice())
    }

    /// Return a snapshot of the link state without sending a command.
    pub fn info(&mut self) -> Result<Info, Error> {
        let mut row = [0usize; 9];
        // SAFETY: the output row is exclusive and disjoint from the live link.
        check(unsafe { ffi::TC_FFI_piv_link_info(&self.native(), row.as_mut_ptr(), row.len()) })?;
        let application = match row[1] {
            0 => PivApplication::None,
            1 => PivApplication::Piv,
            2 => PivApplication::Twic,
            _ => return Err(BAD_LAYOUT),
        };
        let profile = match row[2] as u32 {
            ffi::TC_FFI_CARD_PIV => CardProfile::Piv,
            ffi::TC_FFI_CARD_TWIC_LEGACY => CardProfile::TwicLegacy,
            ffi::TC_FFI_CARD_TWIC_NEXGEN => CardProfile::TwicNexgen,
            _ => return Err(BAD_LAYOUT),
        };
        Ok(Info {
            contactless: row[0] != 0,
            application,
            profile,
            secured: row[3] != 0,
            lost: row[4] != 0,
            vci: row[5] != 0,
            pin_verified: row[6] != 0,
            suite: row[7] as u8,
            status: row[8] as u16,
        })
    }

    /// Select the requested application and borrow the reply from `response`.
    pub fn select<'a>(
        &mut self,
        application: PivApplication,
        compatible: bool,
        response: &'a mut [u8],
    ) -> Result<ApplicationInfo<'a>, Error> {
        let mut row = [0; ffi::TC_FFI_PIV_APPLICATION_ENTRIES as usize];
        // SAFETY: response and row have separate exclusive borrows for the call.
        check(unsafe {
            ffi::TC_FFI_piv_select(
                &self.native(),
                application as u32,
                compatible.into(),
                workspace(response),
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        PivApplication::decode(response, &row)
    }

    /// Request the object by its encoded tag. The returned slice borrows `response`.
    pub fn get_data<'a>(&mut self, tag: &[u8], response: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let mut written = 0;
        // SAFETY: tag is read-only and output stays exclusive through the exchange.
        check(unsafe {
            ffi::TC_FFI_piv_get_data(&self.native(), span(tag), workspace(response), &mut written)
        })?;
        response.get(..written).ok_or(BAD_LAYOUT)
    }

    fn reference(&mut self, id: u8, pin: Option<&[u8]>, minimum: u8) -> Result<Reference, Error> {
        let mut row = [0; 4];
        // SAFETY: native code borrows the input and writes only to row and the link.
        check(unsafe {
            ffi::TC_FFI_piv_reference(
                &self.native(),
                id.into(),
                pin.is_some().into(),
                span(pin.unwrap_or_default()),
                minimum.into(),
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Ok(Reference {
            verified: row[0] != 0,
            submitted: row[1] != 0,
            retries: (row[2] != 0).then_some(row[3] as u8),
        })
    }

    /// Query reference status without submitting PIN bytes.
    pub fn verify_status(&mut self, id: u8) -> Result<Reference, Error> {
        self.reference(id, None, 0)
    }
    /// Submit the PIN subject to the caller's minimum retry threshold. Check the returned
    /// verification state.
    pub fn verify_pin(
        &mut self,
        id: u8,
        pin: &[u8],
        minimum_retries: u8,
    ) -> Result<Reference, Error> {
        self.reference(id, Some(pin), minimum_retries)
    }
}

impl<F> Drop for Link<F> {
    fn drop(&mut self) {
        // SAFETY: native storage and callback both remain live until cleanup returns.
        unsafe {
            ffi::TC_FFI_piv_link_clear(&workspace(self.storage.as_mut_slice()));
        }
    }
}
