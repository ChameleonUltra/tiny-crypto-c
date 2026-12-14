// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! OSDP Secure Channel on the installed host library. Declare beside `ffi` and `parse`.
//!
//! The access control unit (ACU) sends a challenge. The peripheral device (PD)
//! returns its own challenge and a proof. Each step takes ownership of the previous
//! step, so only an authenticated [Channel] can send or receive protected data.
//!
//! This example runs both peers together. In a deployment, each peer supplies
//! its own fresh random bytes and its provisioned copy of the base key. The
//! transport sends the proofs and initial response MAC between the two peers.
//!
//! ```rust
//! use tiny_crypto_host::osdp::{AcuChallenge, Error, Key, PdChallenge};
//!
//! fn exchange(key: &[u8; 16], acu_random: &[u8; 8], pd_random: &[u8; 8]) -> Result<(), Error> {
//!     let key = Key::Provisioned(key);
//!     let acu = AcuChallenge::start(key, acu_random)?;
//!     let (pd, pd_proof) = PdChallenge::start(key, acu_random, pd_random)?;
//!     let (acu, acu_proof) = acu.verify(pd_random, &pd_proof)?;
//!     let (mut pd, initial_rmac) = pd.complete(&acu_proof)?;
//!     let mut acu = acu.complete(&initial_rmac)?;
//!
//!     let prefix = [0x53, 1, 0x1d, 0, 9, 2, 0x17, 0x69];
//!     let mut ciphertext = [0; 16];
//!     let mut plaintext = [0; 16];
//!     let (data, tag) = acu.seal(&prefix, &[1, 2, 3], &mut ciphertext)?;
//!     assert_eq!(pd.open(&prefix, data, &tag, &mut plaintext)?, &[1, 2, 3]);
//!     Ok(())
//! }
//! ```
//!
//! The prefix includes the packet length. Here the 29 bytes are eight prefix
//! bytes, 16 ciphertext bytes, a four-byte tag and a one-byte link checksum.
//! The application checks framing, sequences packets and handles the checksum.

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, span, workspace, Storage, BAD_LAYOUT},
};

/// Base key selection for a single handshake.
#[derive(Clone, Copy)]
pub enum Key<'a> {
    /// The 16-byte key provisioned for the peripheral.
    Provisioned(&'a [u8; 16]),
    /// Public default key for explicitly authorized installation.
    Installation,
}

impl Key<'_> {
    fn native(self) -> (u32, ffi::TC_FFI_bytes) {
        match self {
            Self::Provisioned(key) => (ffi::TC_FFI_OSDP_SC_PROVISIONED, span(key)),
            Self::Installation => (ffi::TC_FFI_OSDP_SC_INSTALLATION, span(&[])),
        }
    }
}

/// Session size and alignment in bytes. Both are zero when support is disabled.
pub fn session_layout() -> (usize, usize) {
    // SAFETY: neither query uses caller memory.
    unsafe {
        (
            ffi::TC_FFI_osdp_sc_session_size(),
            ffi::TC_FFI_osdp_sc_session_alignment(),
        )
    }
}

/// Check for Secure Channel support before starting a handshake.
pub fn available() -> bool {
    let (size, alignment) = session_layout();
    size != 0 && alignment.is_power_of_two()
}

/// Bytes of ciphertext including padding. Empty plaintext needs zero bytes.
pub fn ciphertext_size(plaintext: usize) -> Result<usize, Error> {
    let mut size = 0;
    // SAFETY: size is a live, exclusive output.
    check(unsafe { ffi::TC_FFI_osdp_sc_ciphertext_size(plaintext, &mut size) })?;
    Ok(size)
}

struct Session(Storage);

impl Session {
    fn new() -> Result<Self, Error> {
        let (size, alignment) = session_layout();
        Ok(Self(Storage::new(size, alignment)?))
    }

    fn native(&mut self) -> ffi::TC_FFI_workspace {
        workspace(self.0.as_mut_slice())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: the aligned allocation remains live through the wipe.
        unsafe { ffi::TC_FFI_osdp_sc_clear(&self.native()) };
    }
}

/// Controller waiting for the peripheral's challenge and proof.
pub struct AcuChallenge(Session);

impl AcuChallenge {
    /// Use eight fresh, unpredictable bytes. Send these same bytes to the peripheral.
    pub fn start(key: Key<'_>, acu_random: &[u8; 8]) -> Result<Self, Error> {
        let (source, scbk) = key.native();
        let mut state = Session::new()?;
        // SAFETY: the key and challenge are borrowed only during initialization.
        check(unsafe {
            ffi::TC_FFI_osdp_sc_acu_start(&state.native(), source, scbk, span(acu_random))
        })?;
        Ok(Self(state))
    }

    /// Verify the peripheral's proof and return the controller's proof to transmit.
    pub fn verify(
        mut self,
        pd_random: &[u8; 8],
        pd_proof: &[u8; 16],
    ) -> Result<(AcuConfirmation, [u8; 16]), Error> {
        let mut proof = [0; 16];
        // SAFETY: both inputs are live and separate from the session and result.
        check(unsafe {
            ffi::TC_FFI_osdp_sc_acu_verify(
                &self.0.native(),
                span(pd_random),
                span(pd_proof),
                workspace(&mut proof),
            )
        })?;
        Ok((AcuConfirmation(self.0), proof))
    }
}

/// Controller waiting for the initial response message authentication code.
pub struct AcuConfirmation(Session);

impl AcuConfirmation {
    /// Verify the initial response MAC before sealing the first command.
    pub fn complete(mut self, initial_rmac: &[u8; 16]) -> Result<Channel, Error> {
        // SAFETY: the exclusive session and input MAC are disjoint.
        check(unsafe { ffi::TC_FFI_osdp_sc_acu_complete(&self.0.native(), span(initial_rmac)) })?;
        Ok(Channel(self.0))
    }
}

/// Peripheral waiting for the controller's proof.
pub struct PdChallenge(Session);

impl PdChallenge {
    /// Combine the received challenge with eight fresh peripheral random bytes.
    /// Send those random bytes and the returned proof to the controller.
    pub fn start(
        key: Key<'_>,
        acu_random: &[u8; 8],
        pd_random: &[u8; 8],
    ) -> Result<(Self, [u8; 16]), Error> {
        let mut state = Session::new()?;
        let (source, scbk) = key.native();
        let mut proof = [0; 16];
        // SAFETY: the proof and session have separate storage from the borrowed inputs.
        check(unsafe {
            ffi::TC_FFI_osdp_sc_pd_start(
                &state.native(),
                source,
                scbk,
                span(acu_random),
                span(pd_random),
                workspace(&mut proof),
            )
        })?;
        Ok((Self(state), proof))
    }

    /// Verify the controller's proof and return the initial response MAC to send.
    pub fn complete(mut self, acu_proof: &[u8; 16]) -> Result<(Channel, [u8; 16]), Error> {
        let mut initial_rmac = [0; 16];
        // SAFETY: both arrays are live, disjoint and exactly 16 bytes long.
        check(unsafe {
            ffi::TC_FFI_osdp_sc_pd_complete(
                &self.0.native(),
                span(acu_proof),
                workspace(&mut initial_rmac),
            )
        })?;
        Ok((Channel(self.0), initial_rmac))
    }
}

/// One end of an established exchange. Dropping any handshake stage or the
/// channel wipes its native session. Restart the handshake after `TC_FFI_AUTH`.
pub struct Channel(Session);

impl Channel {
    /// Report whether the current session uses the public installation key.
    /// A cleared session returns false.
    pub fn uses_installation_key(&mut self) -> Result<bool, Error> {
        let mut active = 0;
        // SAFETY: the status byte and the aligned session belong to separate allocations.
        check(unsafe { ffi::TC_FFI_osdp_sc_uses_installation_key(&self.0.native(), &mut active) })?;
        Ok(active != 0)
    }

    /// Encrypt and authenticate one payload. The result borrows only the bytes
    /// written into `ciphertext`. Pass empty plaintext to authenticate the prefix alone.
    /// Save the serialized packet for retries. Each successful seal advances the session.
    pub fn seal<'out>(
        &mut self,
        prefix: &[u8],
        plaintext: &[u8],
        ciphertext: &'out mut [u8],
    ) -> Result<(&'out [u8], [u8; 4]), Error> {
        let size = ciphertext_size(plaintext.len())?;
        let data = ciphertext.get_mut(..size).ok_or(Error(ffi::TC_FFI_LIMIT))?;
        let mut tag = [0; 4];
        // SAFETY: native code receives disjoint session, ciphertext and tag outputs.
        check(unsafe {
            ffi::TC_FFI_osdp_sc_seal(
                &self.0.native(),
                span(prefix),
                span(plaintext),
                workspace(data),
                workspace(&mut tag),
            )
        })?;
        Ok((data, tag))
    }

    /// Verify the prefix and ciphertext before publishing plaintext. Reserve the
    /// ciphertext length, including padding. A capacity error allows retry with
    /// a larger buffer. Read only the returned slice after success.
    pub fn open<'out>(
        &mut self,
        prefix: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 4],
        plaintext: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let mut written = 0;
        // SAFETY: native code gets the actual capacity and an exclusive output count.
        check(unsafe {
            ffi::TC_FFI_osdp_sc_open(
                &self.0.native(),
                span(prefix),
                span(ciphertext),
                span(tag),
                workspace(plaintext),
                &mut written,
            )
        })?;
        plaintext.get(..written).ok_or(BAD_LAYOUT)
    }
}
