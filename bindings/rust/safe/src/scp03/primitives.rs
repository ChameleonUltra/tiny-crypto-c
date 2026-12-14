// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

//! SCP03 operations for callers that maintain the secure-channel transcript.
//!
//! Use the [session stages](crate::scp03) for complete exchanges. Here the caller
//! tracks authentication, security level, MAC chain and counters. Verify each MAC
//! before decryption.

use super::{Challenges, KeyWidth};
use crate::{
    apdu::{scp_command_parts, Command, Response},
    buffer, span, status, Error,
};
use core::{mem::MaybeUninit, num::NonZeroU32};
use tiny_crypto_c_sys as sys;

/// Selected challenge, cryptogram and wire MAC length in bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Mode {
    #[cfg(tc_capability = "scp03-s8")]
    /// Use eight-byte secure messaging MACs.
    S8 = sys::TC_SCP03_mode_TC_SCP03_S8 as u8,
    #[cfg(tc_capability = "scp03-s16")]
    /// Use 16-byte secure messaging MACs.
    S16 = sys::TC_SCP03_mode_TC_SCP03_S16 as u8,
}

impl Challenges<'_> {
    // Constructors require two equal, enabled challenge widths.
    fn native_mode(self) -> sys::TC_SCP03_mode {
        self.host.len() as sys::TC_SCP03_mode
    }
}

/// Check the implementation byte and whether its mode is enabled.
pub fn check_implementation(implementation: u8) -> Result<(), Error> {
    // SAFETY: The check takes a single byte.
    status(unsafe { sys::TC_SCP03_implementation_check(implementation) })
}

/// Derive the card challenge using an incremented nonzero counter and the invoking AID.
pub fn pseudorandom_card_challenge<'out>(
    static_encryption: &[u8],
    mode: Mode,
    sequence_counter: &[u8; 3],
    application_aid: &[u8],
    output: &'out mut [u8],
) -> Result<&'out mut [u8], Error> {
    // SAFETY: The output is exclusive and all input slices remain live for the call.
    status(unsafe {
        sys::TC_SCP03_pseudorandom_card_challenge(
            span(static_encryption),
            mode as sys::TC_SCP03_mode,
            span(sequence_counter),
            span(application_aid),
            buffer(output),
        )
    })?;
    output.get_mut(..mode as usize).ok_or(Error::NativeFailure)
}

/// Three session keys in caller-owned storage. Dropping the guard wipes the key bytes.
pub struct SessionKeys<'a> {
    encryption: &'a mut [u8],
    command_mac: &'a mut [u8],
    response_mac: &'a mut [u8],
}

impl<'a> SessionKeys<'a> {
    /// Number of storage bytes required for the selected AES key width.
    pub const fn storage_bytes(width: KeyWidth) -> usize {
        3 * width.bytes()
    }

    /// Derive S-ENC, S-MAC and S-RMAC using the challenge pair's mode.
    /// The static keys must have the same enabled AES width. Spare storage stays unchanged.
    pub fn derive(
        static_encryption: &[u8],
        static_mac: &[u8],
        challenges: Challenges<'_>,
        storage: &'a mut [u8],
    ) -> Result<Self, Error> {
        let width = KeyWidth::from_bytes(static_encryption.len()).ok_or(Error::Argument)?;
        let storage = storage
            .get_mut(..Self::storage_bytes(width))
            .ok_or(Error::Limit)?;
        let (encryption, rest) = storage.split_at_mut(width.bytes());
        let (command_mac, response_mac) = rest.split_at_mut(width.bytes());
        let mut native = MaybeUninit::uninit();
        // SAFETY: The three key buffers are disjoint. Successful initialization
        // fills the descriptor, which borrows them only for this derivation.
        unsafe {
            status(sys::TC_SCP03_session_keys_init(
                native.as_mut_ptr(),
                buffer(encryption),
                buffer(command_mac),
                buffer(response_mac),
            ))?;
            status(sys::TC_SCP03_session_keys_derive(
                span(static_encryption),
                span(static_mac),
                challenges.native_mode(),
                span(challenges.host),
                span(challenges.card),
                native.as_mut_ptr(),
            ))?;
        }
        Ok(Self {
            encryption,
            command_mac,
            response_mac,
        })
    }

    /// Borrow S-ENC for command and response encryption.
    pub fn encryption_key(&self) -> &[u8] {
        self.encryption
    }

    /// Borrow S-MAC for cryptograms and command authentication.
    pub fn command_mac_key(&self) -> &[u8] {
        self.command_mac
    }

    /// Borrow S-RMAC for response authentication.
    pub fn response_mac_key(&self) -> &[u8] {
        self.response_mac
    }
}

impl Drop for SessionKeys<'_> {
    fn drop(&mut self) {
        let mut native = sys::TC_SCP03_session_keys {
            key_length: self.encryption.len(),
            encryption: buffer(self.encryption),
            command_mac: buffer(self.command_mac),
            response_mac: buffer(self.response_mac),
        };
        // SAFETY: The original three disjoint buffers are still exclusively borrowed.
        unsafe { sys::TC_SCP03_session_keys_clear(&mut native) };
    }
}

#[cfg(tc_capability = "scp03-host-core")]
/// Verify the card cryptogram with S-MAC before sending a host cryptogram.
pub fn verify_card_cryptogram(
    session_mac: &[u8],
    challenges: Challenges<'_>,
    cryptogram: &[u8],
) -> Result<(), Error> {
    // SAFETY: All inputs are immutable borrows for this call.
    status(unsafe {
        sys::TC_SCP03_card_cryptogram_verify(
            span(session_mac),
            challenges.native_mode(),
            span(challenges.host),
            span(challenges.card),
            span(cryptogram),
        )
    })
}

#[cfg(tc_capability = "scp03-card-core")]
/// Verify the host cryptogram with S-MAC. Also check the command MAC.
pub fn verify_host_cryptogram(
    session_mac: &[u8],
    challenges: Challenges<'_>,
    cryptogram: &[u8],
) -> Result<(), Error> {
    // SAFETY: All inputs are immutable borrows for this call.
    status(unsafe {
        sys::TC_SCP03_host_cryptogram_verify(
            span(session_mac),
            challenges.native_mode(),
            span(challenges.host),
            span(challenges.card),
            span(cryptogram),
        )
    })
}

#[cfg(tc_capability = "scp03-host-core")]
/// Generate the host cryptogram for EXTERNAL AUTHENTICATE with S-MAC.
pub fn host_cryptogram<'out>(
    session_mac: &[u8],
    challenges: Challenges<'_>,
    output: &'out mut [u8],
) -> Result<&'out mut [u8], Error> {
    // SAFETY: The output is disjoint from the key and both challenges.
    status(unsafe {
        sys::TC_SCP03_host_cryptogram(
            span(session_mac),
            challenges.native_mode(),
            span(challenges.host),
            span(challenges.card),
            buffer(output),
        )
    })?;
    output
        .get_mut(..challenges.host.len())
        .ok_or(Error::NativeFailure)
}

#[cfg(tc_capability = "scp03-card-core")]
/// Generate the card cryptogram for INITIALIZE UPDATE with S-MAC.
pub fn card_cryptogram<'out>(
    session_mac: &[u8],
    challenges: Challenges<'_>,
    output: &'out mut [u8],
) -> Result<&'out mut [u8], Error> {
    // SAFETY: The output is disjoint from the key and both challenges.
    status(unsafe {
        sys::TC_SCP03_card_cryptogram(
            span(session_mac),
            challenges.native_mode(),
            span(challenges.host),
            span(challenges.card),
            buffer(output),
        )
    })?;
    output
        .get_mut(..challenges.host.len())
        .ok_or(Error::NativeFailure)
}

/// Return the wire C-MAC and full next chain. Pass the transmitted command data
/// before appending the MAC. Le is excluded from the authenticated input.
pub fn command_mac<'out>(
    session_mac: &[u8],
    mode: Mode,
    chain: &[u8; 16],
    command: &Command<'_>,
    output: &'out mut [u8],
) -> Result<(&'out mut [u8], [u8; 16]), Error> {
    let mut next = [0; 16];
    let (command, _) = scp_command_parts(command);
    // SAFETY: The tag and new chain are separate writable buffers disjoint from all inputs.
    status(unsafe {
        sys::TC_SCP03_command_mac(
            span(session_mac),
            mode as sys::TC_SCP03_mode,
            span(chain),
            command,
            buffer(output),
            buffer(&mut next),
        )
    })?;
    Ok((
        output
            .get_mut(..mode as usize)
            .ok_or(Error::NativeFailure)?,
        next,
    ))
}

/// Compute the wire R-MAC over the current full chain, response data and status word.
pub fn response_mac<'out>(
    session_rmac: &[u8],
    mode: Mode,
    chain: &[u8; 16],
    response: Response<'_>,
    output: &'out mut [u8],
) -> Result<&'out mut [u8], Error> {
    // SAFETY: The exclusive output is disjoint from the borrowed key, chain and data.
    status(unsafe {
        sys::TC_SCP03_response_mac(
            span(session_rmac),
            mode as sys::TC_SCP03_mode,
            span(chain),
            span(response.data()),
            u16::from_be_bytes(response.status().to_bytes()),
            buffer(output),
        )
    })?;
    output.get_mut(..mode as usize).ok_or(Error::NativeFailure)
}

/// Command and response encryption use distinct counter encodings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Command sent to the card.
    Command,
    /// Response returned by the card.
    Response,
}

impl Direction {
    /// Encrypt one data field with S-ENC. Start at one after authentication.
    /// A command and its response use the same counter in opposite directions.
    pub fn encrypt<'out>(
        self,
        encryption: &[u8],
        counter: NonZeroU32,
        plaintext: &[u8],
        output: &'out mut [u8],
    ) -> Result<&'out mut [u8], Error> {
        let encrypt = match self {
            Self::Command => sys::TC_SCP03_command_encrypt,
            Self::Response => sys::TC_SCP03_response_encrypt,
        };
        let mut written = 0;
        // SAFETY: The exclusive output and local count are separate from both inputs.
        status(unsafe {
            encrypt(
                span(encryption),
                counter.get(),
                span(plaintext),
                buffer(output),
                &mut written,
            )
        })?;
        output.get_mut(..written).ok_or(Error::NativeFailure)
    }

    /// Decrypt an authenticated data field in place. Pass the exact ciphertext slice.
    pub fn decrypt<'out>(
        self,
        encryption: &[u8],
        counter: NonZeroU32,
        ciphertext: &'out mut [u8],
    ) -> Result<&'out mut [u8], Error> {
        let decrypt = match self {
            Self::Command => sys::TC_SCP03_command_decrypt,
            Self::Response => sys::TC_SCP03_response_decrypt,
        };
        let mut written = 0;
        // SAFETY: Native decryption uses this exclusive buffer in place.
        status(unsafe {
            decrypt(
                span(encryption),
                counter.get(),
                buffer(ciphertext),
                &mut written,
            )
        })?;
        ciphertext.get_mut(..written).ok_or(Error::NativeFailure)
    }
}
