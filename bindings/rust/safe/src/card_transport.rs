// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(tc_piv_application, tc_piv_link, tc_capability = "apdu-channel"))]
use core::num::NonZeroUsize;
#[cfg(tc_piv_link)]
use core::{
    ffi::c_void,
    slice::{from_raw_parts, from_raw_parts_mut},
};
#[cfg(any(
    tc_piv_link,
    tc_capability = "apdu-command",
    tc_capability = "apdu-channel"
))]
use tiny_crypto_c_sys as sys;

/// Length-field format supported by the card.
#[cfg(any(
    tc_piv_link,
    tc_capability = "apdu-command",
    tc_capability = "apdu-channel"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LengthFormat {
    /// Use short APDU lengths. Le zero represents 256 response bytes.
    Short,
    /// Use extended length fields only when short fields cannot represent the lengths.
    Extended,
}

#[cfg(any(
    tc_piv_link,
    tc_capability = "apdu-command",
    tc_capability = "apdu-channel"
))]
impl LengthFormat {
    pub(crate) fn native(self) -> sys::TC_APDU_length_format {
        match self {
            Self::Short => sys::TC_APDU_length_format_TC_APDU_SHORT,
            Self::Extended => sys::TC_APDU_length_format_TC_APDU_EXTENDED,
        }
    }
}

/// Scratch bytes sufficient for any short command fragment.
#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
pub const SHORT_COMMAND_SCRATCH_BYTES: usize = sys::TC_APDU_SHORT_COMMAND_MAX_BYTES as usize;

/// Delivery failed or may have failed.
#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportError;

/// A synchronous transport for complete command and response APDUs.
#[cfg(any(tc_piv_link, tc_capability = "apdu-channel"))]
pub trait Transport {
    /// Send a complete command and return the number of response bytes written.
    ///
    /// Include SW1 and SW2 and return an error if delivery failed or is uncertain.
    /// PIV application selection, data reads, and VERIFY support unwinding.
    /// Other PIV link operations require a panic-free transport.
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError>;
}

/// Card-advertised bounds on entire encoded APDUs.
#[cfg(any(tc_piv_application, tc_piv_link, tc_capability = "apdu-channel"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CardLimits {
    /// Maximum encoded command size, including the APDU header and length fields.
    pub command_bytes: Option<NonZeroUsize>,
    /// Maximum encoded response size, including SW1 and SW2.
    pub response_bytes: Option<NonZeroUsize>,
}

#[cfg(tc_piv_link)]
unsafe extern "C" fn transmit<T: Transport>(
    context: *mut c_void,
    command: sys::TC_bytes,
    response: sys::TC_buffer,
    length: *mut usize,
) -> sys::TC_status {
    // SAFETY: The channel keeps these borrows disjoint and limits them to the callback.
    let transport = unsafe { &mut *context.cast::<T>() };
    // SAFETY: The channel lends a complete, initialized command for this invocation.
    let command = unsafe { from_raw_parts(command.data, command.length) };
    // SAFETY: The response is exclusive scratch, separate from the command and transport.
    let output = unsafe { from_raw_parts_mut(response.data, response.capacity) };
    match transport.exchange(command, output) {
        Ok(written) if (2..=output.len()).contains(&written) => {
            // SAFETY: The caller supplies a writable count outside the response storage.
            unsafe { *length = written };
            sys::TC_result_TC_RESULT_OK
        }
        _ => sys::TC_result_TC_RESULT_ERROR,
    }
}

#[cfg(tc_piv_link)]
pub(crate) fn native_transport<T: Transport>(transport: &mut T) -> sys::TC_APDU_transport {
    sys::TC_APDU_transport {
        transmit: Some(transmit::<T>),
        context: (transport as *mut T).cast(),
    }
}

#[cfg(tc_apdu_exchange)]
pub(crate) struct Exchange(sys::TC_APDU_exchange);

#[cfg(tc_apdu_exchange)]
impl Exchange {
    pub(crate) fn new() -> Self {
        // SAFETY: The native exchange requires zero-initialized storage.
        Self(unsafe { core::mem::zeroed() })
    }

    pub(crate) fn native(&mut self) -> &mut sys::TC_APDU_exchange {
        &mut self.0
    }

    /// The caller must begin the exchange and keep its borrowed storage alive.
    pub(crate) unsafe fn run(
        &mut self,
        transport: &mut impl Transport,
        mut send: sys::TC_APDU_transmission,
    ) -> Result<sys::TC_APDU_response, sys::TC_APDU_result> {
        let mut response = core::mem::MaybeUninit::uninit();
        loop {
            let received = {
                // SAFETY: The caller keeps the current command buffer alive until resume.
                let command =
                    unsafe { core::slice::from_raw_parts(send.command.data, send.command.length) };
                // SAFETY: The response window is exclusively lent until the transport returns.
                let output = unsafe {
                    core::slice::from_raw_parts_mut(send.response.data, send.response.capacity)
                };
                transport
                    .exchange(command, output)
                    .map_err(|_| sys::TC_result_TC_RESULT_ERROR)?
            };
            // SAFETY: Both temporary slices have expired and C can reuse the exchange buffers.
            let result = unsafe {
                sys::TC_APDU_exchange_resume(
                    &mut self.0,
                    received,
                    &mut send,
                    response.as_mut_ptr(),
                )
            };
            if result != sys::TC_result_TC_RESULT_OK {
                return Err(result);
            }
            if send.command.length == 0 {
                // SAFETY: Success with no pending command marks a complete response descriptor.
                return Ok(unsafe { response.assume_init() });
            }
        }
    }
}

#[cfg(tc_apdu_exchange)]
impl Drop for Exchange {
    fn drop(&mut self) {
        // SAFETY: The channel, its scratch, and response outlive this guard.
        unsafe { sys::TC_APDU_exchange_abort(&mut self.0) }
    }
}
