// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Frame APDUs or drive a bounded channel. Declare this module beside ffi and parse.

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, span, workspace, Storage, BAD_LAYOUT},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Length encoding to use for command data and expected response bytes.
pub enum LengthFormat {
    /// Use short APDU lengths. Le zero represents 256 response bytes.
    Short = ffi::TC_FFI_APDU_SHORT,
    /// Allow extended length fields when either length needs them.
    Extended = ffi::TC_FFI_APDU_EXTENDED,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Choice of interindustry or proprietary command class.
pub enum Kind {
    /// Encode an interindustry command.
    Standard = ffi::TC_FFI_APDU_STANDARD,
    /// Preserve a proprietary class byte with the high bit set.
    Proprietary = ffi::TC_FFI_APDU_PROPRIETARY,
}

#[derive(Debug, Clone, Copy)]
/// APDU fields and borrowed command payload for a single exchange.
pub struct Command<'a> {
    /// CLA, INS, P1 and P2 in wire order.
    pub header: [u8; 4],
    /// Command payload prior to encoding.
    pub data: &'a [u8],
    /// Expected response bytes. Zero omits Le.
    pub ne: u32,
    /// Length encoding for command APDUs.
    pub format: LengthFormat,
    /// Selects how the command class byte is interpreted.
    pub kind: Kind,
}

impl Command<'_> {
    /// Exact number of bytes required by encode_into.
    pub fn encoded_len(&self) -> Result<usize, Error> {
        let mut size = 0;
        // SAFETY: The input outlives the call and size is a separate local.
        check(unsafe {
            ffi::TC_FFI_apdu_command_size(
                self.header[0],
                span(self.data),
                self.ne,
                self.format as u32,
                self.kind as u32,
                &mut size,
            )
        })?;
        Ok(size)
    }

    /// Borrow the encoded prefix of output.
    pub fn encode_into<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let [cla, ins, p1, p2] = self.header;
        let mut written = 0;
        // SAFETY: The borrows keep data and output disjoint and live for this call.
        check(unsafe {
            ffi::TC_FFI_apdu_command_encode(
                cla,
                ins,
                p1,
                p2,
                span(self.data),
                self.ne,
                self.format as u32,
                self.kind as u32,
                workspace(output),
                &mut written,
            )
        })?;
        output.get(..written).ok_or(BAD_LAYOUT)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Reply payload and its trailing two-byte status word.
pub struct Response<'a> {
    /// Response bytes preceding SW1 and SW2.
    pub data: &'a [u8],
    /// Final status word returned with the reply.
    pub status_word: u16,
}

impl<'a> Response<'a> {
    /// Validate the status word and borrow the bytes preceding it.
    pub fn read(encoded: &'a [u8]) -> Result<Self, Error> {
        let mut status_word = 0;
        // SAFETY: The input outlives the call and the word is a disjoint local.
        check(unsafe { ffi::TC_FFI_apdu_response_read(span(encoded), &mut status_word) })?;
        let end = encoded.len().checked_sub(2).ok_or(BAD_LAYOUT)?;
        Ok(Self {
            data: &encoded[..end],
            status_word,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Interpretation of SW1 and SW2 for command processing.
pub enum StatusClass {
    /// Command completed successfully.
    Success,
    /// The card has additional bytes ready for GET RESPONSE.
    MoreData,
    /// The card returned a warning. Check the status before using the data.
    Warning,
    /// Caller-supplied entropy and work budgets for a credential authentication.
    Execution,
    /// The response length should be adjusted according to SW2.
    WrongLe,
    /// The card rejected the command during initial checks.
    Checking,
    /// Application-specific status requiring protocol interpretation.
    Proprietary,
    /// Status word outside the recognized response classes.
    Invalid,
}

/// Classify a raw status word, including invalid words.
pub fn classify_status(sw: u16) -> Result<StatusClass, Error> {
    let mut class = 0;
    // SAFETY: The destination is a writable local for the duration of the call.
    check(unsafe { ffi::TC_FFI_apdu_status_classify(sw, &mut class) })?;
    Ok(match class {
        ffi::TC_FFI_APDU_SW_SUCCESS => StatusClass::Success,
        ffi::TC_FFI_APDU_SW_MORE_DATA => StatusClass::MoreData,
        ffi::TC_FFI_APDU_SW_WARNING => StatusClass::Warning,
        ffi::TC_FFI_APDU_SW_EXECUTION => StatusClass::Execution,
        ffi::TC_FFI_APDU_SW_WRONG_LE => StatusClass::WrongLe,
        ffi::TC_FFI_APDU_SW_CHECKING => StatusClass::Checking,
        ffi::TC_FFI_APDU_SW_PROPRIETARY => StatusClass::Proprietary,
        ffi::TC_FFI_APDU_SW_INVALID => StatusClass::Invalid,
        _ => return Err(BAD_LAYOUT),
    })
}

/// Each send consumes one exchange. The response capacity includes SW1 SW2.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// Transmit the prepared command and supply the raw response.
    Send {
        /// Encoded APDU borrowed until the next exchange.
        command: &'a [u8],
        /// Maximum response bytes, including both status bytes.
        capacity: usize,
    },
    /// The operation finished and the result is available.
    Complete(Response<'a>),
}

/// Exclusive channel storage. Drop wipes the workspace and any pending exchange.
pub struct Channel {
    storage: Storage,
    native: ffi::TC_FFI_workspace,
    format: LengthFormat,
}

struct Frame {
    bytes: ffi::TC_FFI_bytes,
    capacity: usize,
    status_word: u16,
}

impl Frame {
    fn new() -> Self {
        Self {
            bytes: span(&[]),
            capacity: 0,
            status_word: 0,
        }
    }

    fn view<'a>(&self, channel: &'a Channel) -> Result<Step<'a>, Error> {
        let storage = channel.storage.as_slice();
        let offset = (self.bytes.data as usize)
            .checked_sub(storage.as_ptr() as usize)
            .ok_or(BAD_LAYOUT)?;
        let bytes = super::parse::field(storage, offset, self.bytes.length).ok_or(BAD_LAYOUT)?;
        if self.capacity == 0 {
            Ok(Step::Complete(Response {
                data: bytes,
                status_word: self.status_word,
            }))
        } else {
            Ok(Step::Send {
                command: bytes,
                capacity: self.capacity,
            })
        }
    }
}

impl Channel {
    /// Reserve max_data bytes of command input and response_bytes including SW1 SW2.
    pub fn new(
        format: LengthFormat,
        exchanges: usize,
        max_data: usize,
        response_bytes: usize,
    ) -> Result<Self, Error> {
        // SAFETY: Both layout queries accept only integer values.
        let (alignment, size) = unsafe {
            (
                ffi::TC_FFI_apdu_channel_alignment(),
                ffi::TC_FFI_apdu_channel_size(format as u32, max_data, response_bytes),
            )
        };
        if alignment == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        if size == 0 {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        let mut storage = Storage::new(size, alignment)?;
        let native = workspace(storage.as_mut_slice());
        // SAFETY: Storage owns the fixed allocation for the lifetime of the channel.
        check(unsafe {
            ffi::TC_FFI_apdu_channel_init(
                &native,
                format as u32,
                exchanges,
                max_data,
                response_bytes,
            )
        })?;
        Ok(Self {
            storage,
            native,
            format,
        })
    }

    /// Tighten card limits and select whether GET RESPONSE uses a plain CLA.
    pub fn restrict(
        &mut self,
        max_command: usize,
        max_response: usize,
        plain_cla: bool,
    ) -> Result<(), Error> {
        // SAFETY: The exclusive borrow prevents changes during the call.
        check(unsafe {
            ffi::TC_FFI_apdu_channel_restrict(
                &self.native,
                max_command,
                max_response,
                plain_cla.into(),
            )
        })
    }

    /// Return the remaining exchange allowance on this channel.
    pub fn exchanges_left(&self) -> Result<usize, Error> {
        let mut left = 0;
        // SAFETY: The query reads the channel and writes a separate local.
        check(unsafe { ffi::TC_FFI_apdu_channel_exchanges_left(&self.native, &mut left) })?;
        Ok(left)
    }

    fn start(&mut self, command: Command<'_>) -> Result<Frame, Error> {
        if command.format != self.format {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        let [cla, ins, p1, p2] = command.header;
        let mut frame = Frame::new();
        // SAFETY: C copies the input and writes two disjoint frame descriptors.
        check(unsafe {
            ffi::TC_FFI_apdu_exchange_begin(
                &self.native,
                cla,
                ins,
                p1,
                p2,
                span(command.data),
                command.ne,
                command.kind as u32,
                &mut frame.bytes,
                &mut frame.capacity,
            )
        })?;
        Ok(frame)
    }

    /// Begin manual transport. Call abort if delivery becomes uncertain.
    pub fn begin(&mut self, command: Command<'_>) -> Result<Step<'_>, Error> {
        self.start(command)?.view(self)
    }

    fn advance(&mut self, answer: &[u8]) -> Result<Frame, Error> {
        let mut frame = Frame::new();
        // SAFETY: The answer remains readable for this call. Each output has its own field.
        check(unsafe {
            ffi::TC_FFI_apdu_exchange_resume(
                &self.native,
                span(answer),
                &mut frame.bytes,
                &mut frame.capacity,
                &mut frame.status_word,
            )
        })?;
        Ok(frame)
    }

    /// Supply a complete wire response, including both status bytes.
    pub fn resume(&mut self, answer: &[u8]) -> Result<Step<'_>, Error> {
        self.advance(answer)?.view(self)
    }

    /// Stop the channel if an exchange is in progress.
    pub fn abort(&mut self) -> Result<(), Error> {
        // SAFETY: No borrowed frame can outlive this exclusive borrow.
        check(unsafe { ffi::TC_FFI_apdu_exchange_abort(&self.native) })
    }

    /// Drive an exchange. The transport returns one complete response per command.
    pub fn transceive(
        &mut self,
        command: Command<'_>,
        mut transmit: impl FnMut(&[u8], usize) -> Result<Vec<u8>, Error>,
    ) -> Result<Response<'_>, Error> {
        let mut frame = self.start(command)?;
        // A transport error or panic must stop a pending exchange before unwinding.
        struct Pending<'a> {
            channel: &'a mut Channel,
            complete: bool,
        }
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                if !self.complete {
                    let _ = self.channel.abort();
                }
            }
        }
        {
            let mut pending = Pending {
                channel: self,
                complete: false,
            };
            while let Step::Send { command, capacity } = frame.view(pending.channel)? {
                let answer = transmit(command, capacity)?;
                frame = pending.channel.advance(&answer)?;
            }
            pending.complete = true;
        }
        match frame.view(self)? {
            Step::Complete(response) => Ok(response),
            Step::Send { .. } => Err(BAD_LAYOUT),
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        // SAFETY: Storage remains allocated until the native channel has been wiped.
        unsafe { ffi::TC_FFI_apdu_channel_clear(&self.native) };
    }
}
