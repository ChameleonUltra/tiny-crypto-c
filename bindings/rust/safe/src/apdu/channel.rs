// SPDX-License-Identifier: GPL-2.0-or-later
use super::{CardLimits, Command, LengthFormat, Response, Transport};
use crate::card_transport::Exchange;
use crate::{buffer, status, Error};
use core::{mem::MaybeUninit, num::NonZeroUsize};
use tiny_crypto_c_sys as sys;

/// Class byte used by a GET RESPONSE command.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GetResponseClass {
    /// Use the command class.
    #[default]
    Command,
    /// Keep only the logical channel bits.
    LogicalChannel,
}

impl GetResponseClass {
    fn flags(self) -> core::ffi::c_uint {
        match self {
            Self::Command => 0,
            Self::LogicalChannel => sys::TC_APDU_GET_RESPONSE_PLAIN_CLA,
        }
    }
}

/// Configuration for a bounded channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelOptions {
    /// Length encoding for command APDUs.
    pub format: LengthFormat,
    /// Number of command and response exchanges allowed.
    pub exchanges: NonZeroUsize,
    /// Bounds on command and response data.
    pub limits: CardLimits,
    /// Rule for choosing the GET RESPONSE class byte.
    pub get_response_class: GetResponseClass,
}

impl ChannelOptions {
    /// Set the length format and total exchange budget.
    pub fn new(format: LengthFormat, exchanges: NonZeroUsize) -> Self {
        Self {
            format,
            exchanges,
            limits: CardLimits::default(),
            get_response_class: GetResponseClass::default(),
        }
    }
}

/// An APDU channel borrowing a transport and command scratch buffer.
pub struct Channel<'a, T: Transport> {
    native: MaybeUninit<sys::TC_APDU_channel>,
    transport: &'a mut T,
    scratch: core::marker::PhantomData<&'a mut [u8]>,
}

impl<'a, T: Transport> Channel<'a, T> {
    /// Start a channel. Scratch holds one encoded command or chain fragment.
    /// [super::SHORT_COMMAND_SCRATCH_BYTES] covers every short fragment.
    pub fn new(
        transport: &'a mut T,
        scratch: &'a mut [u8],
        options: ChannelOptions,
    ) -> Result<Self, Error> {
        let raw_options = sys::TC_APDU_channel_options {
            format: options.format.native(),
            flags: options.get_response_class.flags(),
            exchanges: options.exchanges.get(),
            max_command_bytes: options.limits.command_bytes.map_or(0, NonZeroUsize::get),
            max_response_bytes: options.limits.response_bytes.map_or(0, NonZeroUsize::get),
        };
        let mut native = MaybeUninit::uninit();
        // SAFETY: The channel keeps the exclusive scratch borrow and copies its options.
        status(unsafe {
            sys::TC_APDU_channel_init_manual(native.as_mut_ptr(), &raw_options, buffer(scratch))
        })?;
        Ok(Self {
            native,
            transport,
            scratch: core::marker::PhantomData,
        })
    }

    /// Tighten the command and response limits and set the GET RESPONSE class.
    pub fn restrict(
        &mut self,
        limits: CardLimits,
        get_response_class: GetResponseClass,
    ) -> Result<(), Error> {
        // SAFETY: Only this channel can update its limits, and the new values are copied.
        status(unsafe {
            sys::TC_APDU_channel_restrict(
                self.native.as_mut_ptr(),
                limits.command_bytes.map_or(0, NonZeroUsize::get),
                limits.response_bytes.map_or(0, NonZeroUsize::get),
                get_response_class.flags(),
            )
        })
    }

    /// Remaining transmissions, including chain fragments and procedure steps.
    pub fn exchanges_left(&self) -> usize {
        // SAFETY: The shared borrow keeps the initialized channel live for the query.
        unsafe { sys::TC_APDU_channel_exchanges_left(self.native.as_ptr()) }
    }

    /// Send a command and collect its response into caller-owned storage.
    ///
    /// The returned response borrows `output`. Transport failure stops this
    /// channel. If the transport unwinds, the channel stops and wipes the
    /// partial response. Drop it and open a new channel to recover the transport.
    pub fn exchange<'out>(
        &mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<Response<'out>, Error> {
        self.run(command, output, false)
    }

    /// Send one proprietary command with the supplied CLA and Le. Any
    /// procedure status is returned to the caller without another send. An
    /// invalid response stops the channel, including data exceeding Le.
    pub fn exchange_proprietary<'out>(
        &mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<Response<'out>, Error> {
        self.run(command, output, true)
    }

    fn run<'out>(
        &mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
        proprietary: bool,
    ) -> Result<Response<'out>, Error> {
        let mut exchange = Exchange::new();
        let mut send = MaybeUninit::uninit();
        // SAFETY: All descriptors and the borrowed input and buffers are disjoint.
        status(unsafe {
            sys::TC_APDU_exchange_begin(
                self.native.as_mut_ptr(),
                exchange.native(),
                &command.native(),
                buffer(output),
                proprietary.into(),
                send.as_mut_ptr(),
            )
        })?;
        // SAFETY: Begin pinned the channel and borrowed buffers for this call.
        let response = unsafe { exchange.run(self.transport, send.assume_init()) }
            .map_err(|result| status(result).unwrap_err())?;
        Response::from_native(output, response)
    }
}

impl<T: Transport> Drop for Channel<'_, T> {
    fn drop(&mut self) {
        // SAFETY: The channel retains exclusive access to scratch through cleanup.
        unsafe { sys::TC_APDU_channel_clear(self.native.as_mut_ptr()) }
    }
}
