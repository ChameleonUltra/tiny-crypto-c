// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! GlobalPlatform SCP01 and SCP02 using the installed host library.
//! Declare this module beside `ffi` and `parse`.
//!
//! For an explicit exchange, verify the card proof before sending EXTERNAL
//! AUTHENTICATE. Pass the status word returned by the card to
//! [`HostConfirmation::finish`]. Only the resulting [`Host`] can protect commands.
//! For implicit SCP02, use [`Host::implicit`] or [`Card::implicit`] instead.
//!
//! ```
//! use tiny_crypto_host::scp_tdea::{CardAuthentication, Command, Error, Explicit, HostAuthentication};
//!
//! // Simulate a reader and a card that received the same exchange values.
//! fn exchange(values: Explicit<'_>, command: Command<'_>) -> Result<(), Error> {
//!     let (card, proof) = CardAuthentication::begin(values)?;
//!     let host = HostAuthentication::begin(values, &proof)?;
//!     let (pending, external) = host.external_authenticate(0x84, 0x03)?;
//!     let mut card = card.accept(external.command())?;
//!     let mut host = pending.finish(0x9000)?;
//!     let mut wire = [0; 260];
//!     let mut data = [0; 255];
//!     let protected = host.protect(command, &mut wire)?;
//!     assert_eq!(card.unprotect(protected, &mut data)?, command);
//!     Ok(())
//! }
//! ```
//!
//! Each session owns its key schedule and scratch space. Drop the session
//! if a transport failure leaves the next command or MAC state uncertain.

pub use super::parse::Error;
use super::{
    ffi::{self, constants},
    parse::{check, span, workspace, Storage, BAD_LAYOUT},
};

/// One two-key TDEA key.
pub type Key = [u8; constants::SCP_TDEA_KEY_BYTES];
/// The eight-byte peer proof or response MAC.
pub type Cryptogram = [u8; constants::SCP_TDEA_CRYPTOGRAM_BYTES];
/// An eight-byte host challenge or SCP01 card challenge.
pub type Challenge = [u8; constants::SCP_TDEA_CHALLENGE_BYTES];
/// The six-byte SCP02 card challenge.
pub type CardChallenge = [u8; constants::SCP02_CARD_CHALLENGE_BYTES];
/// SCP02 sequence counter in wire order.
pub type Counter = [u8; constants::SCP02_SEQUENCE_COUNTER_BYTES];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
/// Secure channel protocol used to interpret the session keys and command framing.
pub enum Protocol {
    /// GlobalPlatform SCP01 using TDEA keys.
    Scp01 = ffi::TC_FFI_SCP01,
    /// GlobalPlatform SCP02 using a sequence counter.
    Scp02 = ffi::TC_FFI_SCP02,
}

impl Protocol {
    /// Check the card's implementation byte before starting an exchange.
    pub fn check_implementation(self, implementation: u8) -> Result<(), Error> {
        // SAFETY: Only scalar values cross the ABI.
        check(unsafe { ffi::TC_FFI_scp_tdea_implementation_check(self as u32, implementation) })
    }

    /// Session size and alignment in bytes, or `None` if disabled.
    pub fn session_layout(self) -> Option<(usize, usize)> {
        // SAFETY: both queries take the same scalar protocol selector.
        let (size, align) = unsafe {
            (
                ffi::TC_FFI_scp_tdea_session_size(self as u32),
                ffi::TC_FFI_scp_tdea_session_alignment(self as u32),
            )
        };
        (size != 0).then_some((size, align))
    }
}

/// Static keys and implementation option provisioned for the security domain.
#[derive(Clone, Copy)]
pub struct Keys<'a> {
    /// Implementation option negotiated with the card.
    pub implementation: u8,
    /// Encryption key for the selected protocol.
    pub encryption: &'a Key,
    /// Static message authentication key.
    pub mac: &'a Key,
}

/// The keys and challenges from a single INITIALIZE UPDATE exchange.
#[derive(Clone, Copy)]
pub enum Explicit<'a> {
    /// GlobalPlatform SCP01 using TDEA keys.
    Scp01 {
        /// Static encryption and MAC keys for the security domain.
        keys: Keys<'a>,
        /// Host challenge bytes for this exchange.
        host: &'a Challenge,
        /// Card challenge bytes for this exchange.
        card: &'a Challenge,
    },
    /// GlobalPlatform SCP02 using a sequence counter.
    Scp02 {
        /// Static encryption and MAC keys for the security domain.
        keys: Keys<'a>,
        /// Data encryption key for protected payloads.
        data_encryption: &'a Key,
        /// Host challenge bytes for this exchange.
        host: &'a Challenge,
        /// Card challenge bytes for this exchange.
        card: &'a CardChallenge,
        /// Card sequence counter used to derive the session keys.
        sequence_counter: &'a Counter,
    },
}

/// Implicit SCP02 starts from a counter and the selected application's identifier.
#[derive(Clone, Copy)]
pub struct Implicit<'a> {
    /// Static encryption and MAC keys for the security domain.
    pub keys: Keys<'a>,
    /// Data encryption key for protected payloads.
    pub data_encryption: &'a Key,
    /// Card sequence counter used to derive the session keys.
    pub sequence_counter: &'a Counter,
    /// Identifier of the selected application.
    pub application_aid: &'a [u8],
}

/// Header bytes (CLA, INS, P1, P2) and unprotected command data. The transport handles Le.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Command<'a> {
    /// Four command bytes CLA, INS, P1 and P2.
    pub header: [u8; 4],
    /// Command payload prior to encoding.
    pub data: &'a [u8],
}

impl<'a> Command<'a> {
    fn native(self) -> ffi::TC_FFI_scp_tdea_command {
        let [cla, ins, p1, p2] = self.header;
        ffi::TC_FFI_scp_tdea_command {
            cla,
            ins,
            p1,
            p2,
            data: span(self.data),
        }
    }

    fn read(raw: ffi::TC_FFI_scp_tdea_command, output: &'a [u8]) -> Result<Self, Error> {
        if raw.data.length != 0 && raw.data.data != output.as_ptr() {
            return Err(BAD_LAYOUT);
        }
        Ok(Self {
            header: [raw.cla, raw.ins, raw.p1, raw.p2],
            data: output.get(..raw.data.length).ok_or(BAD_LAYOUT)?,
        })
    }
}

/// Data and status word after the SCP02 response check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response<'a> {
    /// Response bytes preceding SW1 and SW2.
    pub data: &'a [u8],
    /// Final status word returned with the reply.
    pub status_word: u16,
}

#[derive(Default)]
struct Challenges<'a> {
    host: &'a [u8],
    card: &'a [u8],
    sequence_counter: &'a [u8],
    application_aid: &'a [u8],
}

/// Sender of the authentication cryptogram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Proof {
    /// Host side of the exchange.
    Host = ffi::TC_FFI_SCP_HOST,
    /// Card side of this exchange.
    Card = ffi::TC_FFI_SCP_CARD,
}

/// Standalone session keys. Drop wipes the derived keys and scratch.
pub struct SessionKeys<'a> {
    state: State,
    challenges: Challenges<'a>,
}

impl<'a> Explicit<'a> {
    /// Derive standalone keys and retain the exchange's public challenges.
    pub fn derive_keys(self) -> Result<SessionKeys<'a>, Error> {
        let (protocol, keys, data_encryption, challenges) = self.parts();
        let state = State::new(protocol)?;
        let config = keys.native(protocol, 0, data_encryption);
        // SAFETY: The state is fresh, and all input spans remain borrowed during derivation.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_derive_keys(&state.descriptor, &config, &challenges.native())
        })?;
        Ok(SessionKeys { state, challenges })
    }

    fn parts(self) -> (Protocol, Keys<'a>, &'a [u8], Challenges<'a>) {
        match self {
            Self::Scp01 { keys, host, card } => (
                Protocol::Scp01,
                keys,
                &[],
                Challenges {
                    host,
                    card,
                    ..Default::default()
                },
            ),
            Self::Scp02 {
                keys,
                host,
                card,
                sequence_counter,
                data_encryption,
            } => (
                Protocol::Scp02,
                keys,
                data_encryption,
                Challenges {
                    host,
                    card,
                    sequence_counter,
                    ..Default::default()
                },
            ),
        }
    }
}

impl SessionKeys<'_> {
    /// Compute the sender's proof for this exchange.
    pub fn cryptogram(&mut self, sender: Proof) -> Result<Cryptogram, Error> {
        let mut output = [0; constants::SCP_TDEA_CRYPTOGRAM_BYTES];
        // SAFETY: The proof output is disjoint from the borrowed challenges and owned state.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_cryptogram(
                &self.state.descriptor,
                sender as u32,
                &self.challenges.native(),
                workspace(&mut output),
            )
        })?;
        Ok(output)
    }

    /// Check the sender's proof against this exchange's challenges.
    pub fn verify(&mut self, sender: Proof, proof: &Cryptogram) -> Result<(), Error> {
        // SAFETY: The state is exclusively borrowed and all proof inputs outlive the call.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_verify_cryptogram(
                &self.state.descriptor,
                sender as u32,
                &self.challenges.native(),
                span(proof),
            )
        })
    }
}

impl Keys<'_> {
    fn native(
        &self,
        protocol: Protocol,
        role: u32,
        data_encryption: &[u8],
    ) -> ffi::TC_FFI_scp_tdea_configuration {
        ffi::TC_FFI_scp_tdea_configuration {
            protocol: protocol as u32,
            role,
            implementation: self.implementation,
            encryption_key: span(self.encryption),
            mac_key: span(self.mac),
            data_encryption_key: span(data_encryption),
        }
    }
}

impl Challenges<'_> {
    fn native(&self) -> ffi::TC_FFI_scp_tdea_challenges {
        ffi::TC_FFI_scp_tdea_challenges {
            host: span(self.host),
            card: span(self.card),
            sequence_counter: span(self.sequence_counter),
            application_aid: span(self.application_aid),
        }
    }
}

// The C session retains an internal pointer to its own scratch. Take the
// descriptor once and move only its owner through the handshake stages.
struct State {
    _storage: Storage,
    descriptor: ffi::TC_FFI_workspace,
}

impl State {
    fn new(protocol: Protocol) -> Result<Self, Error> {
        if !ffi::layouts_match() {
            return Err(BAD_LAYOUT);
        }
        let (size, alignment) = protocol
            .session_layout()
            .ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        let mut storage = Storage::new(size, alignment)?;
        let descriptor = workspace(storage.as_mut_slice());
        Ok(Self {
            _storage: storage,
            descriptor,
        })
    }

    fn explicit(role: u32, input: Explicit<'_>) -> Result<Self, Error> {
        let (protocol, keys, data_encryption, challenges) = input.parts();
        Self::init(protocol, role, keys, data_encryption, challenges)
    }

    fn implicit(role: u32, input: Implicit<'_>) -> Result<Self, Error> {
        Self::init(
            Protocol::Scp02,
            role,
            input.keys,
            input.data_encryption,
            Challenges {
                sequence_counter: input.sequence_counter,
                application_aid: input.application_aid,
                ..Default::default()
            },
        )
    }

    fn init(
        protocol: Protocol,
        role: u32,
        keys: Keys<'_>,
        data_encryption: &[u8],
        challenges: Challenges<'_>,
    ) -> Result<Self, Error> {
        let state = Self::new(protocol)?;
        let config = keys.native(protocol, role, data_encryption);
        let challenges = challenges.native();
        // SAFETY: C borrows the keys and challenges only while initializing fresh state.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_session_init(&state.descriptor, &config, &challenges)
        })?;
        Ok(state)
    }

    fn abort(self) -> Result<(), Error> {
        // SAFETY: State owns the original allocation until Drop clears it.
        check(unsafe { ffi::TC_FFI_scp_tdea_session_abort(&self.descriptor) })
    }

    fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        // SAFETY: the clear command remains live through this state transition.
        check(unsafe { ffi::TC_FFI_scp02_begin_rmac(&self.descriptor, &command.native()) })
    }
}

impl Drop for State {
    fn drop(&mut self) {
        // SAFETY: the session allocation outlives this wipe, including on errors.
        unsafe { ffi::TC_FFI_scp_tdea_session_clear(&self.descriptor) };
    }
}

/// Derive the SCP02 pseudorandom challenge using the command MAC key and the
/// application identifier, before initializing either session.
pub fn derive_scp02_card_challenge(
    command_mac_key: &Key,
    application_aid: &[u8],
) -> Result<CardChallenge, Error> {
    let scratch = State::new(Protocol::Scp02)?;
    let mut output = CardChallenge::default();
    // SAFETY: the output and fresh scratch are disjoint from both inputs.
    check(unsafe {
        ffi::TC_FFI_scp02_derive_card_challenge(
            &scratch.descriptor,
            span(command_mac_key),
            span(application_aid),
            workspace(&mut output),
        )
    })?;
    Ok(output)
}

/// Reader after verification of the card cryptogram.
pub struct HostAuthentication(State);
/// Reader waiting for the actual EXTERNAL AUTHENTICATE status word.
pub struct HostConfirmation(State);
/// Card waiting to verify the host's EXTERNAL AUTHENTICATE command.
pub struct CardAuthentication(State);
/// Active reader session. Dropping it clears the keys.
pub struct Host(State);
/// Active card session. Dropping it clears the keys.
pub struct Card(State);

/// EXTERNAL AUTHENTICATE owns both the host cryptogram and its MAC.
pub struct ExternalAuthenticate {
    header: [u8; 4],
    data: [u8; 16],
}

impl ExternalAuthenticate {
    /// Borrow the command while sending it to the card.
    pub fn command(&self) -> Command<'_> {
        Command {
            header: self.header,
            data: &self.data,
        }
    }
}

impl HostAuthentication {
    /// Derive session keys and check the INITIALIZE UPDATE proof before proceeding.
    pub fn begin(input: Explicit<'_>, cryptogram: &Cryptogram) -> Result<Self, Error> {
        let state = State::explicit(ffi::TC_FFI_SCP_HOST, input)?;
        // SAFETY: the proof is separate from the private session allocation.
        check(unsafe { ffi::TC_FFI_scp_tdea_host_verify(&state.descriptor, span(cryptogram)) })?;
        Ok(Self(state))
    }

    /// Send the returned command with the requested class and security level.
    pub fn external_authenticate(
        self,
        cla: u8,
        security_level: u8,
    ) -> Result<(HostConfirmation, ExternalAuthenticate), Error> {
        let mut data = [0; 16];
        let mut raw = core::mem::MaybeUninit::uninit();
        // SAFETY: C receives separate storage for the data and result descriptor.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_host_external_command(
                &self.0.descriptor,
                cla,
                security_level,
                workspace(&mut data),
                raw.as_mut_ptr(),
            )
        })?;
        // SAFETY: the successful call initialized every command field.
        let command = Command::read(unsafe { raw.assume_init() }, &data)?;
        if command.data.len() != data.len() {
            return Err(BAD_LAYOUT);
        }
        Ok((
            HostConfirmation(self.0),
            ExternalAuthenticate {
                header: command.header,
                data,
            },
        ))
    }
}

impl HostConfirmation {
    /// Activate the session only after a successful status word.
    pub fn finish(self, status_word: u16) -> Result<Host, Error> {
        // SAFETY: this stage owns the session exclusively.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_host_external_finish(&self.0.descriptor, status_word)
        })?;
        Ok(Host(self.0))
    }
}

impl CardAuthentication {
    /// Return the card cryptogram to send in INITIALIZE UPDATE.
    pub fn begin(input: Explicit<'_>) -> Result<(Self, Cryptogram), Error> {
        let state = State::explicit(ffi::TC_FFI_SCP_CARD, input)?;
        let mut proof = Cryptogram::default();
        // SAFETY: the proof has separate writable storage.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_card_cryptogram(&state.descriptor, workspace(&mut proof))
        })?;
        Ok((Self(state), proof))
    }

    /// Verify the entire EXTERNAL AUTHENTICATE command before accepting messages.
    pub fn accept(self, command: Command<'_>) -> Result<Card, Error> {
        // SAFETY: the command and borrowed data remain live until the call returns.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_card_external_accept(&self.0.descriptor, &command.native())
        })?;
        Ok(Card(self.0))
    }
}

impl Host {
    /// Abort the exchange and wipe the session keys.
    pub fn abort(self) -> Result<(), Error> {
        self.0.abort()
    }

    /// Start an SCP02 session with an implicit-mode implementation option.
    pub fn implicit(input: Implicit<'_>) -> Result<Self, Error> {
        State::implicit(ffi::TC_FFI_SCP_HOST, input).map(Self)
    }

    /// Protect a short APDU through its data field. A 260-byte output holds
    /// any supported command. Append Le separately in the transport.
    pub fn protect<'a>(
        &mut self,
        command: Command<'_>,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let mut written = 0;
        // SAFETY: only the private state, output and separate count are writable.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_command_protect(
                &self.0.descriptor,
                &command.native(),
                workspace(output),
                &mut written,
            )
        })?;
        output.get(..written).ok_or(BAD_LAYOUT)
    }

    /// Process a complete SCP02 response including its status word. Pass the
    /// original unprotected command so the reader can check the response MAC.
    pub fn unprotect_response<'a>(
        &mut self,
        command: Command<'_>,
        response: &[u8],
        output: &'a mut [u8],
    ) -> Result<Response<'a>, Error> {
        let mut written = 0;
        let mut status_word = 0;
        // SAFETY: live inputs and all three outputs are separate from the session.
        check(unsafe {
            ffi::TC_FFI_scp02_response_unprotect(
                &self.0.descriptor,
                &command.native(),
                span(response),
                workspace(output),
                &mut written,
                &mut status_word,
            )
        })?;
        Ok(Response {
            status_word,
            data: output.get(..written).ok_or(BAD_LAYOUT)?,
        })
    }

    /// Enable response authentication after protecting the BEGIN R-MAC command.
    pub fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        self.0.begin_response_mac(command)
    }

    /// Verify END R-MAC with the status word and returned MAC. Rejection clears the session.
    pub fn finish_response_mac(
        &mut self,
        command: Command<'_>,
        status_word: u16,
        received: &[u8],
    ) -> Result<(), Error> {
        // SAFETY: both inputs stay borrowed during this exclusive transition.
        check(unsafe {
            ffi::TC_FFI_scp02_host_end_rmac(
                &self.0.descriptor,
                &command.native(),
                status_word,
                span(received),
            )
        })
    }
}

impl Card {
    /// Abort the exchange and wipe the session keys.
    pub fn abort(self) -> Result<(), Error> {
        self.0.abort()
    }

    /// Start an SCP02 session with an implicit-mode implementation option.
    pub fn implicit(input: Implicit<'_>) -> Result<Self, Error> {
        State::implicit(ffi::TC_FFI_SCP_CARD, input).map(Self)
    }

    /// Decode a protected short command. The returned data borrows `plaintext`.
    pub fn unprotect<'a>(
        &mut self,
        apdu: &[u8],
        plaintext: &'a mut [u8],
    ) -> Result<Command<'a>, Error> {
        let mut raw = core::mem::MaybeUninit::uninit();
        // SAFETY: the input, plaintext and result descriptor have separate storage.
        check(unsafe {
            ffi::TC_FFI_scp_tdea_command_unprotect(
                &self.0.descriptor,
                span(apdu),
                workspace(plaintext),
                raw.as_mut_ptr(),
            )
        })?;
        // SAFETY: only success exports the initialized command.
        Command::read(unsafe { raw.assume_init() }, plaintext)
    }

    /// Return an SCP02 response including status. Use the decoded command that
    /// produced this response when authenticating the data.
    pub fn protect_response<'a>(
        &mut self,
        command: Command<'_>,
        status_word: u16,
        data: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let mut written = 0;
        // SAFETY: the immutable command and data are separate from the outputs.
        check(unsafe {
            ffi::TC_FFI_scp02_response_protect(
                &self.0.descriptor,
                &command.native(),
                span(data),
                status_word,
                workspace(output),
                &mut written,
            )
        })?;
        output.get(..written).ok_or(BAD_LAYOUT)
    }

    /// Apply the decoded BEGIN R-MAC command before protecting its response.
    pub fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        self.0.begin_response_mac(command)
    }

    /// Apply END R-MAC and return the current MAC for verification by the host.
    pub fn end_response_mac(&mut self, command: Command<'_>) -> Result<Cryptogram, Error> {
        let mut result = Cryptogram::default();
        // SAFETY: the command is read-only and the fixed output is private.
        check(unsafe {
            ffi::TC_FFI_scp02_card_end_rmac(
                &self.0.descriptor,
                &command.native(),
                workspace(&mut result),
            )
        })?;
        Ok(result)
    }
}
