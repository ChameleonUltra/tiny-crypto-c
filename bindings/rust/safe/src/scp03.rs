// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

//! GlobalPlatform SCP03 authentication and protected APDU exchange.
//!
//! Each stage borrows the caller's session storage exclusively and clears its
//! native key material on drop.

pub mod primitives;

#[cfg(tc_capability = "scp03-host-core")]
use crate::apdu::{Channel, SecureExchangeScratch, Transport};
use crate::{
    apdu::{command_from_scp, scp_command_parts, Command, Response},
    buffer, span, status, Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

pub use crate::scp::KeyWidth;

/// The host role.
pub enum Host {}
/// The card role.
pub enum Card {}

/// A host with derived keys ready to send EXTERNAL AUTHENTICATE.
#[cfg(tc_capability = "scp03-host-core")]
pub struct HostHandshake<'a>(Storage<'a>);

/// A host awaiting the response to EXTERNAL AUTHENTICATE.
#[cfg(tc_capability = "scp03-host-core")]
pub struct PendingHostAuthentication<'a>(Storage<'a>);

/// A card with derived keys awaiting EXTERNAL AUTHENTICATE.
#[cfg(tc_capability = "scp03-card-core")]
pub struct CardHandshake<'a>(Storage<'a>);

/// A host ready to protect its next command.
#[cfg(tc_capability = "scp03-host-core")]
pub struct ActiveHost<'a>(Storage<'a>);

/// A card ready to verify its next command.
#[cfg(tc_capability = "scp03-card-core")]
pub struct ActiveCard<'a>(Storage<'a>);

/// A host awaiting a response to a protected command.
#[cfg(tc_capability = "scp03-host-core")]
pub struct PendingHostResponse<'a> {
    storage: Storage<'a>,
    clear_ne: u32,
}

/// A card ready to protect a response.
#[cfg(tc_capability = "scp03-card-core")]
pub struct PendingCardResponse<'a>(Storage<'a>);

/// The secure messaging requested in EXTERNAL AUTHENTICATE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SecurityLevel {
    /// No command or response protection requested.
    None = 0x00,
    /// Authenticate commands.
    CommandMac = 0x01,
    /// Authenticate and encrypt commands.
    CommandEncryption = 0x03,
    /// Authenticate both commands and responses.
    CommandAndResponseMac = 0x11,
    /// Encrypt commands and authenticate both directions.
    CommandEncryptionAndResponseMac = 0x13,
    /// Authenticate and encrypt both directions.
    CommandAndResponseEncryption = 0x33,
}

/// Protection added to responses for an SCP03 R-MAC session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ResponseProtection {
    /// Authenticate the response with a MAC.
    Mac = 0x10,
    /// Authenticate and encrypt the response.
    MacAndEncryption = 0x30,
}

/// The challenge pair exchanged during INITIALIZE UPDATE.
#[derive(Clone, Copy)]
pub struct Challenges<'a> {
    host: &'a [u8],
    card: &'a [u8],
}

impl<'a> Challenges<'a> {
    fn native(&self) -> sys::TC_SCP03_challenges {
        sys::TC_SCP03_challenges {
            host: span(self.host),
            card: span(self.card),
        }
    }

    #[cfg(tc_capability = "scp03-s8")]
    /// Pair the eight-byte challenges from one SCP03 exchange.
    pub fn s8(host: &'a [u8; 8], card: &'a [u8; 8]) -> Self {
        Self { host, card }
    }

    #[cfg(tc_capability = "scp03-s16")]
    /// Pair the sixteen-byte challenges from one SCP03 exchange.
    pub fn s16(host: &'a [u8; 16], card: &'a [u8; 16]) -> Self {
        Self { host, card }
    }
}

/// Reusable SCP03 parameters and provisioned static keys.
#[derive(Clone, Copy)]
pub struct Configuration<'a> {
    /// The implementation byte advertised by the card.
    pub implementation: u8,
    /// Static encryption key.
    pub encryption_key: &'a [u8],
    /// Static command authentication key.
    pub mac_key: &'a [u8],
}

impl Configuration<'_> {
    fn native(&self) -> sys::TC_SCP03_configuration {
        sys::TC_SCP03_configuration {
            implementation: self.implementation,
            static_encryption: span(self.encryption_key),
            static_mac: span(self.mac_key),
        }
    }
}

/// Native session size and alignment in bytes, or None for an unavailable width.
pub fn storage_layout(width: KeyWidth) -> Option<core::alloc::Layout> {
    // SAFETY: Both queries take only scalar arguments.
    unsafe {
        crate::scp::session_layout(
            sys::TC_SCP03_session_size(width.bytes()),
            sys::TC_SCP03_session_alignment(),
        )
    }
}

/// Required u64 words, or None if the width or slice alignment is unsupported.
pub fn storage_words(width: KeyWidth) -> Option<usize> {
    crate::scp::session_words(storage_layout(width)?)
}

struct Storage<'a>(&'a mut [u64]);

impl<'a> Storage<'a> {
    fn new(words: &'a mut [u64], configuration: &Configuration<'_>) -> Result<Self, Error> {
        if configuration.encryption_key.len() != configuration.mac_key.len() {
            return Err(Error::Argument);
        }
        let width =
            KeyWidth::from_bytes(configuration.encryption_key.len()).ok_or(Error::Unsupported)?;
        let required = storage_words(width).ok_or(Error::Unsupported)?;
        Ok(Self(words.get_mut(..required).ok_or(Error::Limit)?))
    }

    fn native(&mut self) -> sys::TC_buffer {
        sys::TC_buffer {
            data: self.0.as_mut_ptr().cast(),
            capacity: core::mem::size_of_val(self.0),
        }
    }

    fn message_capacity(
        &self,
        operation: sys::TC_SCP_message_operation,
        status_word: u16,
        length: usize,
    ) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.0,
            operation,
            status_word,
            length,
            sys::TC_SCP03_message_capacity,
        )
    }

    fn abort(mut self) {
        // SAFETY: The session exclusively borrows this storage.
        unsafe { sys::TC_SCP03_session_abort(self.native()) };
    }

    fn begin_rmac(&mut self, protection: ResponseProtection) -> Result<(), Error> {
        // SAFETY: The session exclusively borrows this storage.
        status(unsafe { sys::TC_SCP03_session_begin_rmac(self.native(), protection as u8) })
    }

    fn end_rmac(&mut self) -> Result<(), Error> {
        // SAFETY: The session exclusively borrows this storage.
        status(unsafe { sys::TC_SCP03_session_end_rmac(self.native()) })
    }
}

impl Drop for Storage<'_> {
    fn drop(&mut self) {
        // SAFETY: The session owns this initialized, aligned storage exclusively.
        unsafe { sys::TC_SCP03_session_clear(self.native()) };
    }
}

#[cfg(tc_capability = "scp03-host-core")]
impl Host {
    /// Derive session keys and verify the INITIALIZE UPDATE cryptogram.
    pub fn start<'storage>(
        words: &'storage mut [u64],
        configuration: &Configuration<'_>,
        challenges: Challenges<'_>,
        card_cryptogram: &[u8],
    ) -> Result<HostHandshake<'storage>, Error> {
        let mut storage = Storage::new(words, configuration)?;
        // SAFETY: The exclusively borrowed storage is disjoint from all inputs.
        status(unsafe {
            sys::TC_SCP03_host_begin(
                storage.native(),
                &configuration.native(),
                challenges.native(),
                span(card_cryptogram),
            )
        })?;
        Ok(HostHandshake(storage))
    }
}

#[cfg(tc_capability = "scp03-card-core")]
impl Card {
    /// Derive session keys and write the card's INITIALIZE UPDATE cryptogram.
    pub fn start<'storage, 'out>(
        words: &'storage mut [u64],
        configuration: &Configuration<'_>,
        challenges: Challenges<'_>,
        output: &'out mut [u8],
    ) -> Result<(CardHandshake<'storage>, &'out [u8]), Error> {
        let mut storage = Storage::new(words, configuration)?;
        let mut cryptogram = MaybeUninit::uninit();
        // SAFETY: Storage and output are disjoint exclusive borrows. The native
        // operation initializes the cryptogram descriptor on success.
        status(unsafe {
            sys::TC_SCP03_card_begin(
                storage.native(),
                &configuration.native(),
                challenges.native(),
                buffer(output),
                cryptogram.as_mut_ptr(),
            )
        })?;
        // SAFETY: The successful command writes the descriptor. Its length is checked below.
        let length = unsafe { cryptogram.assume_init() }.length;
        let data = output.get(..length).ok_or(Error::NativeFailure)?;
        Ok((CardHandshake(storage), data))
    }
}

#[cfg(tc_capability = "scp03-host-core")]
impl<'a> HostHandshake<'a> {
    /// Build the authentication command for the selected encoded class byte.
    /// Send the returned APDU, then pass its response to the pending session.
    pub fn external_authenticate<'out>(
        mut self,
        class: u8,
        security: SecurityLevel,
        output: &'out mut [u8],
    ) -> Result<(PendingHostAuthentication<'a>, Command<'out>), Error> {
        let mut command = MaybeUninit::uninit();
        // SAFETY: Native storage, output and the command descriptor are
        // independent exclusive borrows.
        status(unsafe {
            sys::TC_SCP03_host_external_command(
                self.0.native(),
                class,
                security as u8,
                buffer(output),
                command.as_mut_ptr(),
            )
        })?;
        // SAFETY: Successful authentication command generation initialized it.
        let command = unsafe { command.assume_init() };
        let apdu = command_from_scp(command, 0, output)?;
        Ok((PendingHostAuthentication(self.0), apdu))
    }
    /// Send EXTERNAL AUTHENTICATE over a bounded APDU channel. A failed
    /// authentication or ambiguous transmission clears the session.
    pub fn activate_over(
        self,
        channel: &mut Channel<'_, impl Transport>,
        class: u8,
        security: SecurityLevel,
    ) -> Result<ActiveHost<'a>, Error> {
        let mut body = [0; 32];
        let mut answer = [0; 2];
        let (pending, command) = self.external_authenticate(class, security, &mut body)?;
        let response = channel.exchange_proprietary(&command, &mut answer)?;
        pending.finish(response)
    }
}

#[cfg(tc_capability = "scp03-host-core")]
impl<'a> PendingHostAuthentication<'a> {
    /// Accept the response to EXTERNAL AUTHENTICATE. Failure clears the session.
    pub fn finish(mut self, response: Response<'_>) -> Result<ActiveHost<'a>, Error> {
        if !response.data().is_empty() {
            return Err(Error::Invalid);
        }
        // SAFETY: The pending session owns its native storage exclusively.
        status(unsafe {
            sys::TC_SCP03_host_external_finish(
                self.0.native(),
                u16::from_be_bytes(response.status().to_bytes()),
            )
        })?;
        Ok(ActiveHost(self.0))
    }
}

#[cfg(tc_capability = "scp03-card-core")]
impl<'a> CardHandshake<'a> {
    /// Verify the host cryptogram and command MAC, then activate the session.
    /// Failure clears the session.
    pub fn accept_external_authentication(
        mut self,
        command: &Command<'_>,
    ) -> Result<ActiveCard<'a>, Error> {
        let (command, expected) = scp_command_parts(command);
        if expected != 0 {
            return Err(Error::Invalid);
        }
        // SAFETY: Command data stays readable throughout verification and
        // is disjoint from the exclusively borrowed session.
        status(unsafe { sys::TC_SCP03_card_external_accept(self.0.native(), command) })?;
        Ok(ActiveCard(self.0))
    }
}

#[cfg(tc_capability = "scp03-host-core")]
impl<'a> ActiveHost<'a> {
    /// Return the bytes needed to protect this command.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn protect_command_capacity(&self, command: &Command<'_>) -> Result<usize, Error> {
        self.0.message_capacity(
            sys::TC_SCP_message_operation_TC_SCP_COMMAND_PROTECT,
            0,
            command.data().len(),
        )
    }

    /// Apply negotiated response protection at a command boundary.
    /// The application handles the BEGIN R-MAC SESSION exchange.
    pub fn begin_rmac(&mut self, protection: ResponseProtection) -> Result<(), Error> {
        self.0.begin_rmac(protection)
    }

    /// Restore the response protection selected at EXTERNAL AUTHENTICATE.
    /// The application handles the END R-MAC SESSION exchange.
    pub fn end_rmac(&mut self) -> Result<(), Error> {
        self.0.end_rmac()
    }

    /// Wipe the session keys and end the session.
    pub fn abort(self) {
        self.0.abort();
    }

    /// Protect one command. The returned command borrows output and requests enough
    /// wire bytes for the protected response. A short output returns the current stage. Other errors clear the session.
    pub fn protect_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(PendingHostResponse<'a>, Command<'out>), crate::TransitionError<Self>> {
        let required = self.protect_command_capacity(command)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let (command, clear_ne) = scp_command_parts(command);
        let mut protected_ne = 0;
        // SAFETY: Native storage and the result descriptor are disjoint.
        status(unsafe {
            sys::TC_SCP03_session_response_ne(self.0.native(), clear_ne, &mut protected_ne)
        })?;
        let mut protected = MaybeUninit::uninit();
        let mut written = 0;
        // SAFETY: Input, output and live session storage are disjoint.
        status(unsafe {
            sys::TC_SCP03_session_command_protect(
                self.0.native(),
                command,
                buffer(output),
                protected.as_mut_ptr(),
                &mut written,
            )
        })?;
        // SAFETY: Success initialized the protected command descriptor.
        let command = command_from_scp(unsafe { protected.assume_init() }, protected_ne, output)?;
        Ok((
            PendingHostResponse {
                storage: self.0,
                clear_ne,
            },
            command,
        ))
    }
    /// Send and verify one protected exchange. Scratch holds the protected
    /// command body and wire response. The returned response borrows output.
    /// On any error the session is cleared. Handle procedure status words
    /// at the application layer.
    pub fn exchange<'out>(
        self,
        channel: &mut Channel<'_, impl Transport>,
        command: &Command<'_>,
        scratch: &mut SecureExchangeScratch<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveHost<'a>, Response<'out>), Error> {
        let (pending, command) = self.protect_command(command, scratch.command)?;
        let response = channel.exchange_proprietary(&command, scratch.response)?;
        pending
            .unprotect_response(response, output)
            .map_err(Error::from)
    }
}

#[cfg(tc_capability = "scp03-host-core")]
impl<'a> PendingHostResponse<'a> {
    /// Return the padded capacity needed to authenticate and decrypt this response.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn unprotect_response_capacity(&self, response: Response<'_>) -> Result<usize, Error> {
        self.storage.message_capacity(
            sys::TC_SCP_message_operation_TC_SCP_RESPONSE_UNPROTECT,
            u16::from_be_bytes(response.status().to_bytes()),
            response.data().len(),
        )
    }

    /// Verify and decrypt the response. A short output returns the current stage. Other errors clear the session.
    /// Size `output` for the padded ciphertext length excluding the MAC.
    /// The returned response borrows the decrypted prefix.
    pub fn unprotect_response<'out>(
        mut self,
        response: Response<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveHost<'a>, Response<'out>), crate::TransitionError<Self>> {
        let required = self.unprotect_response_capacity(response)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let status_word = response.status();
        let mut written = 0;
        // SAFETY: Input, output and live session storage are disjoint.
        status(unsafe {
            sys::TC_SCP03_session_response_unprotect(
                self.storage.native(),
                span(response.data()),
                u16::from_be_bytes(status_word.to_bytes()),
                buffer(output),
                &mut written,
            )
        })?;
        let response =
            crate::apdu::checked_scp_response(output, written, self.clear_ne, status_word)?;
        Ok((ActiveHost(self.storage), response))
    }
}

#[cfg(tc_capability = "scp03-card-core")]
impl<'a> ActiveCard<'a> {
    /// Return the bytes needed to authenticate and decrypt this command.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn unprotect_command_capacity(&self, command: &Command<'_>) -> Result<usize, Error> {
        self.0.message_capacity(
            sys::TC_SCP_message_operation_TC_SCP_COMMAND_UNPROTECT,
            0,
            command.data().len(),
        )
    }

    /// Apply negotiated response protection at a command boundary.
    /// The application handles the BEGIN R-MAC SESSION exchange.
    pub fn begin_rmac(&mut self, protection: ResponseProtection) -> Result<(), Error> {
        self.0.begin_rmac(protection)
    }

    /// Restore the response protection selected at EXTERNAL AUTHENTICATE.
    /// The application handles the END R-MAC SESSION exchange.
    pub fn end_rmac(&mut self) -> Result<(), Error> {
        self.0.end_rmac()
    }

    /// Wipe the session keys and end the session.
    pub fn abort(self) {
        self.0.abort();
    }

    /// Verify and decrypt a command before dispatching it.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn unprotect_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(PendingCardResponse<'a>, Command<'out>), crate::TransitionError<Self>> {
        let required = self.unprotect_command_capacity(command)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let (command, expected) = scp_command_parts(command);
        let mut clear = MaybeUninit::uninit();
        // SAFETY: Input, output and live session storage are disjoint.
        status(unsafe {
            sys::TC_SCP03_session_command_unprotect(
                self.0.native(),
                command,
                buffer(output),
                clear.as_mut_ptr(),
            )
        })?;
        // SAFETY: Success initialized the clear command descriptor.
        let command = command_from_scp(unsafe { clear.assume_init() }, expected, output)?;
        Ok((PendingCardResponse(self.0), command))
    }
}

#[cfg(tc_capability = "scp03-card-core")]
impl<'a> PendingCardResponse<'a> {
    /// Return the bytes needed to protect this response.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn protect_response_capacity(&self, response: Response<'_>) -> Result<usize, Error> {
        self.0.message_capacity(
            sys::TC_SCP_message_operation_TC_SCP_RESPONSE_PROTECT,
            u16::from_be_bytes(response.status().to_bytes()),
            response.data().len(),
        )
    }

    /// Protect the response data and retain its status word.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn protect_response<'out>(
        mut self,
        response: Response<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveCard<'a>, Response<'out>), crate::TransitionError<Self>> {
        let required = self.protect_response_capacity(response)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let status_word = response.status();
        let mut written = 0;
        // SAFETY: Input, output and live session storage are disjoint.
        status(unsafe {
            sys::TC_SCP03_session_response_protect(
                self.0.native(),
                span(response.data()),
                u16::from_be_bytes(status_word.to_bytes()),
                buffer(output),
                &mut written,
            )
        })?;
        let data = output.get(..written).ok_or(Error::NativeFailure)?;
        Ok((ActiveCard(self.0), Response::from_parts(data, status_word)))
    }
}
