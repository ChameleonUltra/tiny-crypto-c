// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! PIV secure messaging with application-owned framing, SP 800-73-5 Part 2 §4.
//! Authenticate the peer certificate independently before confirming keys.
//! Keep one session per exchange and clear it if delivery is uncertain.

pub use super::parse::Error;
use super::{
    drbg::fill_entropy,
    ffi,
    parse::{check, span, wipe, workspace, Storage, BAD_LAYOUT},
};

/// The suite agreed with the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Suite {
    /// PIV cipher suite 2 using a 65-byte public point.
    Cs2 = ffi::TC_FFI_PIV_SM_CS2,
    /// PIV cipher suite 7 using a 97-byte public point.
    Cs7 = ffi::TC_FFI_PIV_SM_CS7,
}

impl Suite {
    /// Bytes in the uncompressed SEC 1 host point, including its prefix.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Cs2 => 65,
            Self::Cs7 => 97,
        }
    }
}

/// One command can be pending at a time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No active session. Begin a fresh handshake.
    Idle,
    /// The handshake is waiting for peer authentication.
    Establishing,
    /// The session can protect the next command.
    Ready,
    /// A protected command is waiting for its response.
    Pending,
}

/// Original peer fields, including the complete card-verifiable certificate.
pub struct PeerResponse<'a> {
    /// Certificate bytes borrowed from the decoded object.
    pub certificate: &'a [u8],
    /// Nonce carried in this exchange.
    pub nonce: &'a [u8],
    /// Authentication cryptogram returned by the card.
    pub cryptogram: &'a [u8; 16],
    /// Control byte returned by the card during setup.
    pub card_control: u8,
}

/// Bytes authenticated immediately before and after the ciphertext.
/// The library inserts the ciphertext itself between these two slices.
#[derive(Clone, Copy, Default)]
pub struct Frame<'a> {
    /// Bytes authenticated before the ciphertext.
    pub prefix: &'a [u8],
    /// Bytes authenticated after the ciphertext.
    pub suffix: &'a [u8],
}

/// Ciphertext length including padding. Empty input produces empty ciphertext.
pub fn ciphertext_size(length: usize) -> Result<usize, Error> {
    let mut size = 0;
    // SAFETY: The only output is a writable local count.
    check(unsafe { ffi::TC_FFI_piv_sm_ciphertext_size(length, &mut size) })?;
    Ok(size)
}

/// Exclusive, aligned host state. Moving this owner leaves the allocation
/// in place. Dropping it ends the exchange and clears all session keys.
pub struct Session {
    storage: Storage,
}

impl Session {
    /// Allocate a zeroed idle session or report TC_FFI_UNSUPPORTED.
    pub fn new() -> Result<Self, Error> {
        // SAFETY: Both layout queries take no arguments.
        let storage = unsafe {
            Storage::new(
                ffi::TC_FFI_piv_sm_workspace_size(),
                ffi::TC_FFI_piv_sm_workspace_alignment(),
            )?
        };
        Ok(Self { storage })
    }

    fn native(&mut self) -> ffi::TC_FFI_workspace {
        workspace(self.storage.as_mut_slice())
    }

    /// Inspect the native state, including after a failed operation.
    pub fn state(&mut self) -> Result<State, Error> {
        let mut state = 0;
        // SAFETY: The output is separate from the exclusively borrowed session.
        check(unsafe { ffi::TC_FFI_piv_sm_get_state(&self.native(), &mut state) })?;
        match state {
            ffi::TC_FFI_PIV_SM_IDLE => Ok(State::Idle),
            ffi::TC_FFI_PIV_SM_ESTABLISHING => Ok(State::Establishing),
            ffi::TC_FFI_PIV_SM_READY => Ok(State::Ready),
            ffi::TC_FFI_PIV_SM_PENDING => Ok(State::Pending),
            _ => Err(BAD_LAYOUT),
        }
    }

    /// Abandon the exchange and return to idle. Clear before retrying
    /// after uncertain transport delivery.
    pub fn clear(&mut self) -> Result<(), Error> {
        // SAFETY: This session owns the entire live allocation.
        let result = check(unsafe { ffi::TC_FFI_piv_sm_clear(&self.native()) });
        if result.is_err() {
            wipe(self.storage.as_mut_slice());
        }
        result
    }

    /// Begin an exchange and return the public point to send with the host ID.
    /// The entropy callback must fill every requested byte from a fresh
    /// cryptographic source and return false on failure. It runs synchronously.
    pub fn begin<'out, F: FnMut(&mut [u8]) -> bool>(
        &mut self,
        suite: Suite,
        host_id: &[u8; 8],
        entropy: &mut F,
        public_key: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let source = ffi::TC_FFI_entropy {
            fill: Some(fill_entropy::<F>),
            context: core::ptr::from_mut(entropy).cast(),
        };
        // SAFETY: The callback's exclusive borrow lasts through begin. The
        // native call retains no pointers and both outputs are disjoint.
        check(unsafe {
            ffi::TC_FFI_piv_sm_begin(
                &self.native(),
                suite as u32,
                span(host_id),
                &source,
                workspace(public_key),
            )
        })?;
        public_key.get(..suite.public_key_len()).ok_or(BAD_LAYOUT)
    }

    /// Confirm keys against the independently authenticated SEC 1 point
    /// for this exact peer certificate. A mismatched cryptogram returns
    /// TC_FFI_AUTH and ends the session.
    pub fn finish(
        &mut self,
        peer: PeerResponse<'_>,
        authenticated_key: &[u8],
    ) -> Result<(), Error> {
        // SAFETY: All response fields and the authenticated point remain
        // readable for the call and are separate from the session.
        check(unsafe {
            ffi::TC_FFI_piv_sm_finish(
                &self.native(),
                span(peer.certificate),
                span(peer.nonce),
                span(peer.cryptogram),
                peer.card_control.into(),
                span(authenticated_key),
            )
        })
    }

    /// Check whether this exact certificate is bound to the live exchange.
    pub fn peer_matches(&mut self, certificate: &[u8]) -> Result<bool, Error> {
        // SAFETY: The input remains live and disjoint from the session.
        match unsafe { ffi::TC_FFI_piv_sm_peer_matches(&self.native(), span(certificate)) } {
            ffi::TC_FFI_OK => Ok(true),
            ffi::TC_FFI_INVALID => Ok(false),
            status => Err(Error(status)),
        }
    }

    /// Protect one command. Reserve [`ciphertext_size`] bytes. The returned
    /// slice contains only ciphertext. Supply the frame prefix and suffix
    /// separately when assembling the command with its eight-byte tag.
    pub fn protect<'out>(
        &mut self,
        plaintext: &[u8],
        frame: Frame<'_>,
        ciphertext: &'out mut [u8],
    ) -> Result<(&'out [u8], [u8; 8]), Error> {
        let size = ciphertext_size(plaintext.len())?;
        let mut tag = [0; 8];
        // SAFETY: Ciphertext, tag and session are exclusive and do not
        // overlap any of the borrowed input spans.
        check(unsafe {
            ffi::TC_FFI_piv_sm_protect(
                &self.native(),
                span(plaintext),
                span(frame.prefix),
                span(frame.suffix),
                workspace(ciphertext),
                workspace(&mut tag),
            )
        })?;
        Ok((ciphertext.get(..size).ok_or(BAD_LAYOUT)?, tag))
    }

    /// Verify the response before releasing plaintext. Reserve at least
    /// `ciphertext.len()` bytes. A short output returns `TC_FFI_LIMIT` and
    /// leaves the response pending for retry. `TC_FFI_AUTH` ends the session.
    pub fn unprotect<'out>(
        &mut self,
        ciphertext: &[u8],
        frame: Frame<'_>,
        tag: &[u8; 8],
        plaintext: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let mut written = 0;
        // SAFETY: Session, output and length occupy separate live storage.
        // Input slices are borrowed for this call only.
        check(unsafe {
            ffi::TC_FFI_piv_sm_unprotect(
                &self.native(),
                span(ciphertext),
                span(frame.prefix),
                span(frame.suffix),
                span(tag),
                workspace(plaintext),
                &mut written,
            )
        })?;
        plaintext.get(..written).ok_or(BAD_LAYOUT)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}
