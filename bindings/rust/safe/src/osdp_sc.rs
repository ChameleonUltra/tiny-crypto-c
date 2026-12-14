// SPDX-License-Identifier: GPL-2.0-or-later
//! OSDP Secure Channel cryptography for an access control unit (ACU) or peripheral device (PD).
//!
//! The application encodes and validates frames, controls sequencing, and retains
//! bytes for retransmission. This module derives keys, exchanges handshake proofs,
//! and authenticates or encrypts payloads with a caller-supplied prefix.
use crate::{buffer, span};
use tiny_crypto_c_sys as sys;

/// A base key used to start the handshake.
#[derive(Clone, Copy)]
pub enum Key<'a> {
    /// A provisioned 128-bit Secure Channel base key.
    Provisioned(&'a [u8; 16]),
    /// The public default key for explicitly authorized installation.
    Installation,
}

impl Key<'_> {
    fn native(&self) -> sys::TC_OSDP_SC_key {
        let (source, scbk) = match self {
            Self::Provisioned(key) => (
                sys::TC_OSDP_SC_key_source_TC_OSDP_SC_PROVISIONED,
                span(*key),
            ),
            Self::Installation => (
                sys::TC_OSDP_SC_key_source_TC_OSDP_SC_INSTALLATION,
                span(&[]),
            ),
        };
        sys::TC_OSDP_SC_key { source, scbk }
    }
}

/// Failure from an OSDP cryptographic operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// An input or length was invalid.
    Argument,
    /// Supply a larger output buffer and retry.
    BufferTooSmall,
    /// The channel cannot perform this operation in its current phase.
    State,
    /// Authentication failed and the channel was cleared.
    Authentication,
    /// The native library returned an unrecognized result.
    NativeFailure,
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Argument => "invalid OSDP cryptographic argument",
            Self::BufferTooSmall => "OSDP buffer is too small",
            Self::State => "invalid OSDP channel state",
            Self::Authentication => "OSDP authentication failed",
            Self::NativeFailure => "native OSDP operation failed",
        })
    }
}

impl core::error::Error for Error {}

fn status(result: sys::TC_OSDP_SC_result) -> Result<(), Error> {
    match result {
        sys::TC_result_TC_RESULT_OK => Ok(()),
        sys::TC_result_TC_RESULT_ARGUMENT => Err(Error::Argument),
        sys::TC_result_TC_RESULT_LIMIT => Err(Error::BufferTooSmall),
        sys::TC_result_TC_RESULT_STATE => Err(Error::State),
        sys::TC_result_TC_RESULT_AUTH => Err(Error::Authentication),
        _ => Err(Error::NativeFailure),
    }
}

/// Number of ciphertext bytes needed for a payload, including padding.
/// Empty data needs zero bytes.
pub fn ciphertext_size(plaintext: usize) -> Result<usize, Error> {
    let mut length = 0;
    // SAFETY: C writes the size to a local output and retains no pointer.
    status(unsafe { sys::TC_OSDP_SC_ciphertext_size(plaintext, &mut length) })?;
    Ok(length)
}

/// Fixed caller-owned storage for one ACU or PD cryptographic session.
/// Each session borrows it exclusively and clears it on drop.
pub struct SessionStorage {
    raw: sys::TC_OSDP_SC_session,
}

impl SessionStorage {
    /// Create zeroed session storage.
    pub const fn new() -> Self {
        Self {
            // SAFETY: The native session is a byte array with a zero initial state.
            raw: unsafe { core::mem::zeroed() },
        }
    }

    fn clear(&mut self) {
        // SAFETY: The exclusive borrow covers the full native session, including keys.
        unsafe { sys::TC_OSDP_SC_clear(&mut self.raw) }
    }
}

impl Default for SessionStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SessionStorage {
    fn drop(&mut self) {
        self.clear();
    }
}

struct State<'session>(&'session mut SessionStorage);

impl<'session> State<'session> {
    fn new(storage: &'session mut SessionStorage) -> Self {
        storage.clear();
        Self(storage)
    }

    fn native(&mut self) -> &mut sys::TC_OSDP_SC_session {
        &mut self.0.raw
    }

    fn uses_installation_key(&self) -> bool {
        // SAFETY: The key selection flag is read from the borrowed live session.
        unsafe { sys::TC_OSDP_SC_uses_installation_key(&self.0.raw) != 0 }
    }
}

impl Drop for State<'_> {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// An ACU awaiting the PD random value and cryptogram.
pub struct AcuChallenge<'session>(State<'session>);

impl<'session> AcuChallenge<'session> {
    /// Prepare the ACU with a fresh, unpredictable random value to send to the PD.
    pub fn start(
        storage: &'session mut SessionStorage,
        key: Key<'_>,
        acu_random: &[u8; 8],
    ) -> Result<Self, Error> {
        let mut state = State::new(storage);
        // SAFETY: Start reads the key and challenge synchronously into exclusive storage.
        status(unsafe {
            sys::TC_OSDP_SC_acu_start(state.native(), &key.native(), span(acu_random))
        })?;
        Ok(Self(state))
    }

    /// Verify the PD's cryptogram and return the ACU cryptogram to send back.
    pub fn verify(
        mut self,
        pd_random: &[u8; 8],
        pd_proof: &[u8; 16],
    ) -> Result<(AcuConfirmation<'session>, [u8; 16]), Error> {
        let mut acu_proof = [0; 16];
        // SAFETY: The two proof buffers are disjoint and both exactly 16 bytes.
        status(unsafe {
            sys::TC_OSDP_SC_acu_verify(
                self.0.native(),
                span(pd_random),
                span(pd_proof),
                buffer(&mut acu_proof),
            )
        })?;
        Ok((AcuConfirmation(self.0), acu_proof))
    }
}

/// An ACU awaiting the PD's initial response MAC.
pub struct AcuConfirmation<'session>(State<'session>);

impl<'session> AcuConfirmation<'session> {
    /// Verify the initial response MAC and establish the ACU channel.
    pub fn complete(mut self, initial_rmac: &[u8; 16]) -> Result<Channel<'session>, Error> {
        // SAFETY: This stage owns the pending session and borrows a complete initial MAC.
        status(unsafe { sys::TC_OSDP_SC_acu_complete(self.0.native(), span(initial_rmac)) })?;
        Ok(Channel(self.0))
    }
}

/// A PD awaiting the ACU cryptogram.
pub struct PdChallenge<'session>(State<'session>);

impl<'session> PdChallenge<'session> {
    /// Derive keys from the ACU challenge and generate the PD cryptogram.
    /// Send the returned cryptogram with the fresh PD random value.
    pub fn start(
        storage: &'session mut SessionStorage,
        key: Key<'_>,
        acu_random: &[u8; 8],
        pd_random: &[u8; 8],
    ) -> Result<(Self, [u8; 16]), Error> {
        let mut state = State::new(storage);
        let mut pd_proof = [0; 16];
        // SAFETY: The local proof and session are disjoint from the borrowed key and randoms.
        status(unsafe {
            sys::TC_OSDP_SC_pd_start(
                state.native(),
                &key.native(),
                span(acu_random),
                span(pd_random),
                buffer(&mut pd_proof),
            )
        })?;
        Ok((Self(state), pd_proof))
    }

    /// Verify the ACU cryptogram and return the channel and initial response MAC.
    pub fn complete(
        mut self,
        acu_proof: &[u8; 16],
    ) -> Result<(Channel<'session>, [u8; 16]), Error> {
        let mut initial_rmac = [0; 16];
        // SAFETY: The consumed PD stage writes a full MAC to a separate 16-byte array.
        status(unsafe {
            sys::TC_OSDP_SC_pd_complete(self.0.native(), span(acu_proof), buffer(&mut initial_rmac))
        })?;
        Ok((Channel(self.0), initial_rmac))
    }
}

/// An established OSDP channel. Dropping it clears its session keys.
pub struct Channel<'session>(State<'session>);

impl Channel<'_> {
    /// Whether the established channel uses the public installation key.
    pub fn uses_installation_key(&self) -> bool {
        self.0.uses_installation_key()
    }

    /// Encrypt data into caller-owned storage. Authenticate the prefix followed
    /// by the ciphertext and return the ciphertext and four-byte tag.
    /// Pass empty plaintext to authenticate a prefix without encrypting data.
    pub fn seal<'out>(
        &mut self,
        prefix: &[u8],
        plaintext: &[u8],
        ciphertext: &'out mut [u8],
    ) -> Result<(&'out [u8], [u8; 4]), Error> {
        let length = ciphertext_size(plaintext.len())?;
        let output = ciphertext.get_mut(..length).ok_or(Error::BufferTooSmall)?;
        let mut tag = [0; 4];
        // SAFETY: The sized ciphertext prefix and tag have separate exclusive storage.
        status(unsafe {
            sys::TC_OSDP_SC_seal(
                self.0.native(),
                span(prefix),
                span(plaintext),
                buffer(output),
                buffer(&mut tag),
            )
        })?;
        Ok((output, tag))
    }

    /// Verify the prefix and ciphertext before publishing plaintext.
    /// Supply an output buffer with room for the entire ciphertext, including padding.
    pub fn open<'out>(
        &mut self,
        prefix: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 4],
        plaintext: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let mut length = 0;
        // SAFETY: C receives disjoint plaintext storage with its actual capacity.
        status(unsafe {
            sys::TC_OSDP_SC_open(
                self.0.native(),
                span(prefix),
                span(ciphertext),
                span(tag),
                buffer(plaintext),
                &mut length,
            )
        })?;
        plaintext.get(..length).ok_or(Error::NativeFailure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_pending_stage_clears_caller_storage() {
        let mut storage = SessionStorage::new();
        let pending =
            AcuChallenge::start(&mut storage, Key::Provisioned(&[0x3d; 16]), &[0x26; 8]).unwrap();
        drop(pending);
        assert!(storage.raw.storage.iter().all(|&byte| byte == 0));
    }
}
