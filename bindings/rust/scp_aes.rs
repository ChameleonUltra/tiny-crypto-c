// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! SCP03 authentication and SCP03/SCP11 messaging over the installed host ABI.
//! Declare this module alongside `ffi`, `parse`, `scp_tdea` and `scp11`. Verify
//! [ffi::layouts_match] when you load the library.
//!
//! The application transports the messages. After checking the card proof,
//! send the exact EXTERNAL AUTHENTICATE body with the selected class and
//! security level. Finish authentication with the status word from the card.
//!
//! ```
//! use tiny_crypto_host::scp_aes::{Error, Scp03, Session};
//!
//! fn authenticate(setup: Scp03<'_>, card_proof: &[u8],
//!     send: impl FnOnce([u8; 4], &[u8]) -> Result<u16, Error>)
//!     -> Result<Session<'static>, Error>
//! {
//!     let mut host = setup.begin_host(card_proof)?;
//!     let mut body = [0; 32];
//!     let n = host.external_command(0x84, 0x33, &mut body)?;
//!     let status = send([0x84, 0x82, 0x33, 0], &body[..n])?;
//!     host.external_finish(status)?;
//!     Ok(host)
//! }
//! ```

pub use super::parse::Error;
pub use super::scp_tdea::Proof;
use super::{
    ffi,
    parse::{check, span, workspace, Storage, BAD_LAYOUT},
    scp11::Policy,
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
/// Secure channel protocol used to interpret the session keys and command framing.
pub enum Protocol {
    /// GlobalPlatform SCP03 using symmetric AES keys.
    Scp03,
    /// GlobalPlatform SCP11 using elliptic curve key agreement.
    Scp11,
}

impl Protocol {
    /// Session size and alignment in bytes for the given AES key length.
    /// An unavailable width returns `None`.
    pub fn session_layout(self, key_length: usize) -> Option<(usize, usize)> {
        // SAFETY: Queries take only a byte count.
        let (size, align) = unsafe {
            match self {
                Self::Scp03 => (
                    ffi::TC_FFI_scp03_session_size(key_length),
                    ffi::TC_FFI_scp03_session_alignment(key_length),
                ),
                Self::Scp11 => (
                    ffi::TC_FFI_scp11_session_size(key_length),
                    ffi::TC_FFI_scp11_session_alignment(key_length),
                ),
            }
        };
        (size != 0).then_some((size, align))
    }
}

/// Secure messaging MAC width for the SCP11 handshake.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Mode {
    /// Use eight-byte secure messaging MACs.
    S8 = ffi::TC_FFI_SCP03_S8,
    /// Use 16-byte secure messaging MACs.
    S16 = ffi::TC_FFI_SCP03_S16,
}

/// Response protection selected by the SCP03 BEGIN R-MAC SESSION exchange.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum ResponseSecurity {
    /// Authenticate the response with a MAC.
    Mac = ffi::TC_FFI_SCP03_R_MAC,
    /// Authenticate and encrypt the response.
    Encryption = ffi::TC_FFI_SCP03_R_ENCRYPTION,
}

/// Borrow the two static keys and challenges for one INITIALIZE UPDATE exchange.
/// Use the card's implementation byte and fresh challenges of the selected width.
pub struct Scp03<'a> {
    /// Implementation option negotiated with the card.
    pub implementation: u8,
    /// Static encryption key used for session key derivation.
    pub static_encryption: &'a [u8],
    /// Static MAC key used for session key derivation.
    pub static_mac: &'a [u8],
    /// Challenge contributed by the host.
    pub host_challenge: &'a [u8],
    /// Challenge contributed by the card.
    pub card_challenge: &'a [u8],
}

/// Standalone SCP03 keys for callers managing their own counters and MAC chain.
/// Dropping this value wipes the keys and challenges.
pub struct SessionKeys(Storage);

impl Drop for SessionKeys {
    fn drop(&mut self) {
        // SAFETY: The exact allocation used for derivation remains exclusively owned.
        let result = unsafe { ffi::TC_FFI_scp03_keys_clear(&self.descriptor()) };
        if result != ffi::TC_FFI_OK {
            super::parse::wipe(self.0.as_mut_slice());
        }
    }
}

impl SessionKeys {
    fn descriptor(&mut self) -> ffi::TC_FFI_workspace {
        workspace(self.0.as_mut_slice())
    }

    /// Write the sender's proof at the width selected by the exchange.
    pub fn cryptogram(&mut self, sender: Proof, output: &mut [u8]) -> Result<(), Error> {
        // SAFETY: The proof buffer and the key storage are separate mutable borrows.
        check(unsafe {
            ffi::TC_FFI_scp03_cryptogram(&self.descriptor(), sender as u32, workspace(output))
        })
    }

    /// Verify a received proof with the opposite role's verification routine.
    pub fn verify(&mut self, sender: Proof, proof: &[u8]) -> Result<(), Error> {
        // SAFETY: The proof and the keys stay live throughout verification.
        check(unsafe {
            ffi::TC_FFI_scp03_verify_cryptogram(&self.descriptor(), sender as u32, span(proof))
        })
    }

    /// Write the transmitted tag and return the full next chaining value.
    pub fn command_mac(
        &mut self,
        chain: &[u8; 16],
        header: &[u8; 4],
        data: &[u8],
        tag: &mut [u8],
    ) -> Result<[u8; 16], Error> {
        let mut next = [0; 16];
        // SAFETY: Each output is exclusive and disjoint from the input slices and keys.
        check(unsafe {
            ffi::TC_FFI_scp03_command_mac(
                &self.descriptor(),
                span(chain),
                span(header),
                span(data),
                workspace(tag),
                workspace(&mut next),
            )
        })?;
        Ok(next)
    }

    /// Authenticate response data and status using the command's full chaining value.
    pub fn response_mac(
        &mut self,
        chain: &[u8; 16],
        data: &[u8],
        sw: u16,
        tag: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: All inputs remain live and the output tag is uniquely borrowed.
        check(unsafe {
            ffi::TC_FFI_scp03_response_mac(
                &self.descriptor(),
                span(chain),
                span(data),
                sw,
                workspace(tag),
            )
        })
    }

    /// Encrypt and pad a command (host) or response (card). Returns bytes written.
    pub fn encrypt(
        &mut self,
        sender: Proof,
        counter: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let mut written = 0;
        // SAFETY: Input, output, key storage, and byte count are disjoint and live.
        check(unsafe {
            ffi::TC_FFI_scp03_encrypt(
                &self.descriptor(),
                sender as u32,
                counter,
                span(input),
                workspace(output),
                &mut written,
            )
        })?;
        (written <= output.len())
            .then_some(written)
            .ok_or(BAD_LAYOUT)
    }

    /// Decrypt authenticated ciphertext in place. Use only the returned clear prefix.
    pub fn decrypt(
        &mut self,
        sender: Proof,
        counter: u32,
        data: &mut [u8],
    ) -> Result<usize, Error> {
        let mut written = 0;
        // SAFETY: The exact ciphertext slice is exclusive for the full in-place operation.
        check(unsafe {
            ffi::TC_FFI_scp03_decrypt(
                &self.descriptor(),
                sender as u32,
                counter,
                workspace(data),
                &mut written,
            )
        })?;
        (written <= data.len()).then_some(written).ok_or(BAD_LAYOUT)
    }
}

impl Scp03<'_> {
    /// Derive and own the session keys for this pair of challenges.
    pub fn derive_keys(&self) -> Result<SessionKeys, Error> {
        // SAFETY: This query takes no pointers. The key workspace uses byte alignment.
        let size = unsafe { ffi::TC_FFI_scp03_keys_size() };
        let mut keys = SessionKeys(Storage::new(size, 1)?);
        let (configuration, challenges) = self.inputs();
        // SAFETY: The input spans borrow self until the call returns. Keys own fresh storage.
        check(unsafe {
            ffi::TC_FFI_scp03_derive_keys(&keys.descriptor(), &configuration, &challenges)
        })?;
        Ok(keys)
    }

    /// Derive the card challenge from static ENC, the sequence counter and the
    /// security domain AID. Use an eight-byte output for S8 and sixteen for S16.
    pub fn derive_card_challenge(
        encryption: &[u8],
        counter: &[u8; 3],
        aid: &[u8],
        output: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: The challenge buffer is exclusive and the input slices outlive the call.
        check(unsafe {
            ffi::TC_FFI_scp03_derive_card_challenge(
                span(encryption),
                span(counter),
                span(aid),
                workspace(output),
            )
        })
    }

    /// Check the card's implementation byte before starting an exchange.
    pub fn check_implementation(implementation: u8) -> Result<(), Error> {
        // SAFETY: Only scalar values cross the ABI.
        check(unsafe { ffi::TC_FFI_scp03_implementation_check(implementation) })
    }

    fn inputs(
        &self,
    ) -> (
        ffi::TC_FFI_scp03_configuration,
        ffi::TC_FFI_scp03_challenges,
    ) {
        (
            ffi::TC_FFI_scp03_configuration {
                implementation: self.implementation,
                static_encryption: span(self.static_encryption),
                static_mac: span(self.static_mac),
            },
            ffi::TC_FFI_scp03_challenges {
                host: span(self.host_challenge),
                card: span(self.card_challenge),
            },
        )
    }

    /// Verify the card cryptogram before sending EXTERNAL AUTHENTICATE.
    pub fn begin_host(&self, card_cryptogram: &[u8]) -> Result<Session<'static>, Error> {
        let mut session = Session::new(Protocol::Scp03, self.static_encryption.len(), None)?;
        let (config, challenges) = self.inputs();
        // SAFETY: The key, proof and challenge slices remain live for this call.
        check(unsafe {
            ffi::TC_FFI_scp03_host_begin(
                &session.workspace(),
                &config,
                &challenges,
                &span(card_cryptogram),
            )
        })?;
        Ok(session)
    }

    /// Create a provisional card session and write its cryptogram.
    /// Send only the returned byte count to the host.
    pub fn begin_card(&self, output: &mut [u8]) -> Result<(Session<'static>, usize), Error> {
        let mut session = Session::new(Protocol::Scp03, self.static_encryption.len(), None)?;
        let (config, challenges) = self.inputs();
        let mut count = 0;
        // SAFETY: Inputs live through the call. Session, output and count are disjoint.
        check(unsafe {
            ffi::TC_FFI_scp03_card_begin(
                &session.workspace(),
                &config,
                &challenges,
                &workspace(output),
                &mut count,
            )
        })?;
        Ok((session, count))
    }
}

/// The capacity query accounts for the current session state.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u32)]
pub enum Operation {
    /// Apply the negotiated command protection.
    ProtectCommand = ffi::TC_FFI_SCP_COMMAND_PROTECT,
    /// Verify and recover the protected command.
    UnprotectCommand = ffi::TC_FFI_SCP_COMMAND_UNPROTECT,
    /// Apply the negotiated response protection.
    ProtectResponse = ffi::TC_FFI_SCP_RESPONSE_PROTECT,
    /// Verify and recover the protected response.
    UnprotectResponse = ffi::TC_FFI_SCP_RESPONSE_UNPROTECT,
}

/// One endpoint, used in message order. Process exactly one response after
/// each command. Drop the session after a transport failure or uncertain state.
/// An SCP11 card retains its authorization callback until cleanup.
pub struct Session<'a> {
    protocol: Protocol,
    storage: Storage,
    policy: Option<Policy<'a>>,
}

type CommandFn = unsafe extern "C" fn(
    *const ffi::TC_FFI_workspace,
    *mut u8,
    u8,
    u8,
    u8,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut usize,
) -> i32;
type ResponseFn = unsafe extern "C" fn(
    *const ffi::TC_FFI_workspace,
    u16,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut usize,
) -> i32;

impl<'a> Session<'a> {
    pub(crate) fn new(
        protocol: Protocol,
        key_length: usize,
        policy: Option<Policy<'a>>,
    ) -> Result<Self, Error> {
        let (size, alignment) = protocol
            .session_layout(key_length)
            .ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        Ok(Self {
            protocol,
            storage: Storage::new(size, alignment)?,
            policy,
        })
    }

    pub(crate) fn policy(&self) -> *const ffi::TC_FFI_scp11_policy {
        self.policy
            .as_ref()
            .map_or(core::ptr::null(), Policy::descriptor)
    }

    pub(crate) fn workspace(&mut self) -> ffi::TC_FFI_workspace {
        workspace(self.storage.as_mut_slice())
    }

    fn scp03(&mut self) -> Result<ffi::TC_FFI_workspace, Error> {
        if self.protocol != Protocol::Scp03 {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        Ok(self.workspace())
    }

    /// Write the SCP03 EXTERNAL AUTHENTICATE body. Use the same CLA and
    /// security level in the outgoing header, with INS 82 and P2 zero.
    pub fn external_command(
        &mut self,
        cla: u8,
        security_level: u8,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let mut written = 0;
        // SAFETY: Session and output have disjoint exclusive borrows.
        check(unsafe {
            ffi::TC_FFI_scp03_host_external_command(
                &self.scp03()?,
                cla,
                security_level,
                &workspace(output),
                &mut written,
            )
        })?;
        Ok(written)
    }

    /// Complete SCP03 host authentication with the status from the card.
    pub fn external_finish(&mut self, status_word: u16) -> Result<(), Error> {
        // SAFETY: This endpoint exclusively owns the SCP03 state.
        check(unsafe { ffi::TC_FFI_scp03_host_external_finish(&self.scp03()?, status_word) })
    }

    /// Verify EXTERNAL AUTHENTICATE on the SCP03 card endpoint.
    pub fn external_accept(
        &mut self,
        [cla, ins, p1, p2]: [u8; 4],
        body: &[u8],
    ) -> Result<(), Error> {
        // SAFETY: The body is borrowed for the call and disjoint from the session.
        check(unsafe {
            ffi::TC_FFI_scp03_card_external_accept(
                &self.scp03()?,
                cla,
                ins,
                p1,
                p2,
                body.as_ptr(),
                body.len(),
            )
        })
    }

    /// Apply the local state change after BEGIN R-MAC SESSION.
    pub fn begin_rmac(&mut self, protection: ResponseSecurity) -> Result<(), Error> {
        // SAFETY: This endpoint exclusively owns the SCP03 state.
        check(unsafe { ffi::TC_FFI_scp03_session_begin_rmac(&self.scp03()?, protection as u8) })
    }

    /// Apply the local state change after END R-MAC SESSION.
    pub fn end_rmac(&mut self) -> Result<(), Error> {
        // SAFETY: This endpoint exclusively owns the SCP03 state.
        check(unsafe { ffi::TC_FFI_scp03_session_end_rmac(&self.scp03()?) })
    }

    /// Measure the next output without advancing the session. For responses,
    /// supply the actual status word. Decryption needs room for padding.
    pub fn message_capacity(
        &mut self,
        operation: Operation,
        status_word: u16,
        input_length: usize,
    ) -> Result<usize, Error> {
        let mut size = 0;
        // SAFETY: The selected protocol owns the aligned storage and size is disjoint.
        check(unsafe {
            match self.protocol {
                Protocol::Scp03 => ffi::TC_FFI_scp03_message_capacity(
                    &self.workspace(),
                    operation as u32,
                    status_word,
                    input_length,
                    &mut size,
                ),
                Protocol::Scp11 => ffi::TC_FFI_scp11_message_capacity(
                    &self.workspace(),
                    operation as u32,
                    status_word,
                    input_length,
                    &mut size,
                ),
            }
        })?;
        Ok(size)
    }

    /// Protect a command body without Le. Send the updated header and
    /// the returned number of bytes from the output.
    pub fn protect_command(
        &mut self,
        header: &mut [u8; 4],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.command(
            header,
            input,
            output,
            ffi::TC_FFI_scp03_command_protect,
            ffi::TC_FFI_scp11_command_protect,
        )
    }

    /// Authenticate the received header and body before dispatch. The
    /// header changes only on success. Discard output on failure.
    pub fn unprotect_command(
        &mut self,
        header: &mut [u8; 4],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.command(
            header,
            input,
            output,
            ffi::TC_FFI_scp03_command_unprotect,
            ffi::TC_FFI_scp11_command_unprotect,
        )
    }

    fn command(
        &mut self,
        header: &mut [u8; 4],
        input: &[u8],
        output: &mut [u8],
        scp03: CommandFn,
        scp11: CommandFn,
    ) -> Result<usize, Error> {
        let call = match self.protocol {
            Protocol::Scp03 => scp03,
            Protocol::Scp11 => scp11,
        };
        let [mut cla, ins, p1, p2] = *header;
        let mut count = 0;
        // SAFETY: Input, output, header and session are disjoint. Any policy
        // passed to the native session stays live for the entire operation.
        check(unsafe {
            call(
                &self.workspace(),
                &mut cla,
                ins,
                p1,
                p2,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut count,
            )
        })?;
        if count > output.len() {
            return Err(BAD_LAYOUT);
        }
        header[0] = cla;
        Ok(count)
    }

    /// Protect the response data. Send the status word separately.
    pub fn protect_response(
        &mut self,
        status_word: u16,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.response(
            status_word,
            input,
            output,
            ffi::TC_FFI_scp03_response_protect,
            ffi::TC_FFI_scp11_response_protect,
        )
    }

    /// Verify a response body excluding SW1/SW2. Discard output on failure.
    pub fn unprotect_response(
        &mut self,
        status_word: u16,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.response(
            status_word,
            input,
            output,
            ffi::TC_FFI_scp03_response_unprotect,
            ffi::TC_FFI_scp11_response_unprotect,
        )
    }

    fn response(
        &mut self,
        status_word: u16,
        input: &[u8],
        output: &mut [u8],
        scp03: ResponseFn,
        scp11: ResponseFn,
    ) -> Result<usize, Error> {
        let call = match self.protocol {
            Protocol::Scp03 => scp03,
            Protocol::Scp11 => scp11,
        };
        let mut count = 0;
        // SAFETY: The selected session and output are exclusively borrowed.
        check(unsafe {
            call(
                &self.workspace(),
                status_word,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut count,
            )
        })?;
        if count > output.len() {
            return Err(BAD_LAYOUT);
        }
        Ok(count)
    }

    /// After protecting a command, size its short APDU response (0..=256).
    /// Enforce the clear limit separately after verifying the response.
    pub fn response_ne(&mut self, clear_ne: u32) -> Result<u32, Error> {
        let mut result = 0;
        // SAFETY: The session owns the workspace. The output is a separate local.
        check(unsafe {
            match self.protocol {
                Protocol::Scp03 => {
                    ffi::TC_FFI_scp03_session_response_ne(&self.workspace(), clear_ne, &mut result)
                }
                Protocol::Scp11 => {
                    ffi::TC_FFI_scp11_session_response_ne(&self.workspace(), clear_ne, &mut result)
                }
            }
        })?;
        Ok(result)
    }

    /// Wipe keys and mark the session aborted.
    pub fn abort(&mut self) -> Result<(), Error> {
        // SAFETY: The session owns the aligned workspace for this protocol.
        check(unsafe {
            match self.protocol {
                Protocol::Scp03 => ffi::TC_FFI_scp03_session_abort(&self.workspace()),
                Protocol::Scp11 => ffi::TC_FFI_scp11_session_abort(&self.workspace()),
            }
        })
    }

    /// Wipe the complete workspace. Dropping the session does this automatically.
    pub fn clear(&mut self) -> Result<(), Error> {
        // SAFETY: Storage and the optional policy both outlive native cleanup.
        check(unsafe {
            match self.protocol {
                Protocol::Scp03 => ffi::TC_FFI_scp03_session_clear(&self.workspace()),
                Protocol::Scp11 => ffi::TC_FFI_scp11_session_clear(&self.workspace()),
            }
        })
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}
