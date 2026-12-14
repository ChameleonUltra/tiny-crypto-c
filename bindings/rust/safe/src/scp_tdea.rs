// SPDX-License-Identifier: GPL-2.0-or-later
//! GlobalPlatform SCP01 and SCP02 for short APDUs.
//!
//! The caller transports the authentication and secured commands. The native
//! channel manages keys, chaining and authentication. Keep Le separate.
use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// Scratch for standalone derivation and cryptograms. Each native operation
/// wipes the scratch it used before returning. Reuse it across both protocols.
pub struct Workspace(sys::TC_SCP_TDEA_workspace);

impl Workspace {
    /// Initialize clear TDEA storage for the selected session.
    pub const fn new() -> Self {
        // SAFETY: The workspace consists of integer and byte arrays.
        Self(unsafe { core::mem::zeroed() })
    }
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! key_storage {
    ($keys:ident, $clear:ident) => {
        /// Caller-owned session keys. Derivation writes directly into this
        /// storage. Dropping or clearing the storage wipes every key.
        pub struct KeyStorage(sys::$keys);

        impl KeyStorage {
            /// Initialize clear TDEA storage for the selected session.
            pub const fn new() -> Self {
                // SAFETY: Native key storage contains only fixed-size byte arrays.
                Self(unsafe { core::mem::zeroed() })
            }

            /// Erase derived keys once the last borrowed view is no longer used.
            pub fn clear(&mut self) {
                // SAFETY: The owner lends its entire key storage exclusively for clearing.
                unsafe { sys::$clear(&mut self.0) }
            }
        }

        impl Default for KeyStorage {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Drop for KeyStorage {
            fn drop(&mut self) {
                self.clear();
            }
        }
    };
}

// Both native calls take the same challenge fields in the same argument order.
// Keep generation and peer verification together under the same role selector.
macro_rules! cryptograms {
    ($generate:ident => $write:ident, $verify:ident => $check:ident, $($field:ident),+) => {
        /// Generate this role's authentication cryptogram with the session encryption key.
        pub fn $generate(
            self,
            workspace: &mut Workspace,
            encryption: &[u8; 16],
        ) -> Result<[u8; 8], Error> {
            let mut proof = [0; 8];
            // SAFETY: The fixed-size output and scratch cannot overlap the borrowed challenges.
            status(unsafe {
                sys::$write(
                    &mut workspace.0,
                    span(encryption),
                    $(span(self.$field),)+
                    buffer(&mut proof),
                )
            })?;
            Ok(proof)
        }

        /// Check the peer's cryptogram in constant time. A mismatch returns [`Error::Invalid`].
        /// Verify the EXTERNAL AUTHENTICATE command MAC separately.
        pub fn $verify(
            self,
            workspace: &mut Workspace,
            encryption: &[u8; 16],
            received: &[u8; 8],
        ) -> Result<(), Error> {
            // SAFETY: The workspace is exclusive and every input spans a fixed-size array.
            status(unsafe {
                sys::$check(
                    &mut workspace.0,
                    span(encryption),
                    $(span(self.$field),)+
                    span(received),
                )
            })
        }
    };
}

#[cfg(tc_scp01)]
pub mod scp01;
#[cfg(tc_scp02)]
pub mod scp02;

/// A short command's header and data, with Le handled by the transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Command<'a> {
    /// Class, instruction, P1, and P2.
    pub header: [u8; 4],
    /// Command data, excluding Le.
    pub data: &'a [u8],
}

impl Command<'_> {
    fn native(self) -> sys::TC_SCP_command {
        let [cla, ins, p1, p2] = self.header;
        sys::TC_SCP_command {
            cla,
            ins,
            p1,
            p2,
            data: span(self.data),
        }
    }
}

#[cfg(tc_capability = "scp02-host")]
/// A response authenticated by SCP02 when response MAC protection is enabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response<'a> {
    /// Unprotected response data.
    pub data: &'a [u8],
    /// The received status word.
    pub status_word: u16,
}

/// Implementation option and static two-key TDEA keys.
pub struct Keys<'a> {
    /// The security domain's implementation option.
    pub implementation: u8,
    /// The 16-byte static encryption key.
    pub encryption: &'a [u8; 16],
    /// The 16-byte static MAC key.
    pub mac: &'a [u8; 16],
}

/// Static keys and exchange values for an explicit session.
pub enum Explicit<'a> {
    /// SCP01 with eight-byte host and card challenges.
    #[cfg(tc_scp01)]
    Scp01 {
        /// Provisioned keys and implementation.
        keys: Keys<'a>,
        /// The host's challenge.
        host: &'a [u8; 8],
        /// The card's challenge.
        card: &'a [u8; 8],
    },
    /// SCP02 with an eight-byte host challenge and six-byte card challenge.
    #[cfg(tc_scp02)]
    Scp02 {
        /// Provisioned keys and implementation.
        keys: Keys<'a>,
        /// Static data encryption key.
        data_encryption: &'a [u8; 16],
        /// The host's challenge.
        host: &'a [u8; 8],
        /// The card's challenge.
        card: &'a [u8; 6],
        /// The card's sequence counter in wire order.
        sequence_counter: &'a [u8; 2],
    },
}

#[cfg(tc_scp02)]
/// Static keys and exchange values for an implicit SCP02 session.
pub struct Implicit<'a> {
    /// Provisioned keys and an implicit-mode implementation.
    pub keys: Keys<'a>,
    /// Static data encryption key.
    pub data_encryption: &'a [u8; 16],
    /// The card's sequence counter in wire order.
    pub sequence_counter: &'a [u8; 2],
    /// Selected application's AID.
    pub application_aid: &'a [u8],
}

enum Native {
    Empty,
    #[cfg(tc_scp01)]
    Scp01(sys::TC_SCP01_session),
    #[cfg(tc_scp02)]
    Scp02(sys::TC_SCP02_session),
}

/// Caller-owned storage for one SCP01 or SCP02 session.
/// Pending and active stages borrow the storage exclusively and wipe it on drop.
pub struct SessionStorage {
    session: Native,
    scratch: Workspace,
}

impl SessionStorage {
    /// Creates empty, zeroed storage.
    pub const fn new() -> Self {
        Self {
            session: Native::Empty,
            scratch: Workspace::new(),
        }
    }

    /// Derives the six-byte card challenge for an SCP02 implementation that
    /// uses pseudorandom challenges. Supply its command MAC key and the
    /// selected security domain's 5–16 byte AID.
    #[cfg(tc_capability = "scp02-card")]
    pub fn derive_scp02_card_challenge(
        &mut self,
        command_mac_key: &[u8; 16],
        application_aid: &[u8],
    ) -> Result<[u8; 6], Error> {
        let mut challenge = [0; 6];
        // SAFETY: The six-byte challenge output is separate from scratch and key material.
        status(unsafe {
            sys::TC_SCP02_pseudorandom_challenge(
                &mut self.scratch.0,
                span(command_mac_key),
                span(application_aid),
                buffer(&mut challenge),
            )
        })?;
        Ok(challenge)
    }

    /// Erase the session and scratch. Dropping a session stage does this automatically.
    pub fn clear(&mut self) {
        // SAFETY: A forgotten guard can let storage move. Replace the native scratch
        // pointer before cleanup so C only accesses the current, exclusive borrow.
        unsafe {
            match &mut self.session {
                Native::Empty => sys::TC_secure_zero(
                    (&mut self.scratch.0 as *mut sys::TC_SCP_TDEA_workspace).cast(),
                    core::mem::size_of::<sys::TC_SCP_TDEA_workspace>(),
                ),
                #[cfg(tc_scp01)]
                Native::Scp01(raw) => {
                    raw.workspace = &mut self.scratch.0;
                    sys::TC_SCP01_session_clear(raw);
                }
                #[cfg(tc_scp02)]
                Native::Scp02(raw) => {
                    raw.workspace = &mut self.scratch.0;
                    sys::TC_SCP02_session_clear(raw);
                }
            }
        }
        self.session = Native::Empty;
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

// Native sessions retain a pointer to scratch. This borrow pins both fields
// for every native call, even when the Rust stage itself moves.
struct State<'a> {
    storage: &'a mut SessionStorage,
}

impl<'a> State<'a> {
    fn abort(self) {
        // SAFETY: The stage still exclusively borrows both the session and its scratch.
        unsafe {
            match &mut self.storage.session {
                #[cfg(tc_scp01)]
                Native::Scp01(raw) => sys::TC_SCP01_session_abort(raw),
                #[cfg(tc_scp02)]
                Native::Scp02(raw) => sys::TC_SCP02_session_abort(raw),
                Native::Empty => {}
            }
        }
    }

    fn explicit(
        storage: &'a mut SessionStorage,
        input: Explicit<'_>,
        role: sys::TC_SCP_role,
    ) -> Result<Self, Error> {
        storage.clear();
        let mut state = Self { storage };
        match input {
            #[cfg(tc_scp01)]
            Explicit::Scp01 { keys, host, card } => {
                state.init_scp01(keys, host, card, role)?;
            }
            #[cfg(tc_scp02)]
            Explicit::Scp02 {
                keys,
                data_encryption,
                host,
                card,
                sequence_counter,
            } => {
                let request = sys::TC_SCP02_session_request {
                    role,
                    implementation: keys.implementation,
                    static_encryption: span(keys.encryption),
                    static_mac: span(keys.mac),
                    static_data_encryption: span(data_encryption),
                    host_challenge: span(host),
                    card_challenge: span(card),
                    sequence_counter: span(sequence_counter),
                    application_aid: span(&[]),
                };
                state.init_scp02(&request)?;
            }
        }
        Ok(state)
    }

    #[cfg(tc_scp01)]
    fn init_scp01(
        &mut self,
        keys: Keys<'_>,
        host: &[u8; 8],
        card: &[u8; 8],
        role: sys::TC_SCP_role,
    ) -> Result<(), Error> {
        // SAFETY: The native session permits zeroed integers, byte arrays and null scratch.
        self.storage.session = Native::Scp01(unsafe { core::mem::zeroed() });
        let Native::Scp01(session) = &mut self.storage.session else {
            unreachable!()
        };
        let request = sys::TC_SCP01_session_request {
            role,
            implementation: keys.implementation,
            static_encryption: span(keys.encryption),
            static_mac: span(keys.mac),
            host_challenge: span(host),
            card_challenge: span(card),
        };
        // SAFETY: State keeps scratch stationary while C retains its pointer.
        status(unsafe {
            sys::TC_SCP01_session_init(session, &request, &mut self.storage.scratch.0)
        })
    }

    #[cfg(tc_scp02)]
    fn init_scp02(&mut self, request: &sys::TC_SCP02_session_request) -> Result<(), Error> {
        // SAFETY: The unkeyed session permits zeroed fields and a null scratch pointer.
        self.storage.session = Native::Scp02(unsafe { core::mem::zeroed() });
        let Native::Scp02(session) = &mut self.storage.session else {
            unreachable!()
        };
        // SAFETY: The request is consumed inline and State pins the retained scratch.
        status(unsafe { sys::TC_SCP02_session_init(session, request, &mut self.storage.scratch.0) })
    }

    #[cfg(tc_scp02)]
    fn implicit(
        storage: &'a mut SessionStorage,
        input: Implicit<'_>,
        role: sys::TC_SCP_role,
    ) -> Result<Self, Error> {
        storage.clear();
        let mut state = Self { storage };
        let request = sys::TC_SCP02_session_request {
            role,
            implementation: input.keys.implementation,
            static_encryption: span(input.keys.encryption),
            static_mac: span(input.keys.mac),
            static_data_encryption: span(input.data_encryption),
            host_challenge: span(&[]),
            card_challenge: span(&[]),
            sequence_counter: span(input.sequence_counter),
            application_aid: span(input.application_aid),
        };
        state.init_scp02(&request)?;
        Ok(state)
    }
}

impl Drop for State<'_> {
    fn drop(&mut self) {
        self.storage.clear();
    }
}

// Bind each operation only for the native protocol and role that implements it.
macro_rules! dispatch {
    ($state:expr, $one:literal => $f1:ident, $two:literal => $f2:ident $(, $arg:expr)+) => {
        match &mut $state.storage.session {
            #[cfg(tc_scp01)]
            Native::Scp01(raw) => {
                #[cfg(tc_capability = $one)]
                // SAFETY: The matched SCP01 stage owns the session and its backing scratch.
                { status(unsafe { sys::$f1(raw $(, $arg)+) }) }
                #[cfg(not(tc_capability = $one))]
                { let _ = raw; Err(Error::Unsupported) }
            }
            #[cfg(tc_scp02)]
            Native::Scp02(raw) => {
                #[cfg(tc_capability = $two)]
                // SAFETY: The matched SCP02 stage owns the session and its backing scratch.
                { status(unsafe { sys::$f2(raw $(, $arg)+) }) }
                #[cfg(not(tc_capability = $two))]
                { let _ = raw; Err(Error::Unsupported) }
            }
            Native::Empty => Err(Error::Invalid),
        }
    }
}

#[cfg(tc_scp_tdea_host)]
/// A host that has authenticated the card cryptogram.
pub struct HostAuthentication<'a>(State<'a>);

#[cfg(tc_scp_tdea_host)]
/// The EXTERNAL AUTHENTICATE command, including its 16-byte authenticated data field.
pub struct ExternalAuthenticate {
    header: [u8; 4],
    data: [u8; 16],
}

#[cfg(tc_scp_tdea_host)]
impl ExternalAuthenticate {
    /// Views the command for transport to the card.
    pub fn command(&self) -> Command<'_> {
        Command {
            header: self.header,
            data: &self.data,
        }
    }
}

#[cfg(tc_scp_tdea_host)]
impl<'a> HostAuthentication<'a> {
    /// Derive session keys and verify the card's INITIALIZE UPDATE cryptogram.
    pub fn begin(
        storage: &'a mut SessionStorage,
        input: Explicit<'_>,
        cryptogram: &[u8; 8],
    ) -> Result<Self, Error> {
        let state = State::explicit(storage, input, sys::TC_SCP_role_TC_SCP_ROLE_HOST)?;
        dispatch!(state, "scp01-host" => TC_SCP01_session_authenticate_peer,
                  "scp02-host" => TC_SCP02_session_authenticate_peer, span(cryptogram))?;
        Ok(Self(state))
    }

    /// Build EXTERNAL AUTHENTICATE with the secure messaging CLA and level byte.
    /// Send the returned command before using the confirmation stage.
    pub fn external_authenticate(
        self,
        cla: u8,
        security_level: u8,
    ) -> Result<(HostConfirmation<'a>, ExternalAuthenticate), Error> {
        let mut data = [0; 16];
        let mut native = core::mem::MaybeUninit::<sys::TC_SCP_command>::uninit();
        dispatch!(self.0, "scp01-host" => TC_SCP01_host_external_command,
                  "scp02-host" => TC_SCP02_host_external_command,
                  cla, security_level, buffer(&mut data), native.as_mut_ptr())?;
        // SAFETY: On success the native function initializes the command descriptor.
        let native = unsafe { native.assume_init() };
        let command = ExternalAuthenticate {
            header: [native.cla, native.ins, native.p1, native.p2],
            data,
        };
        Ok((HostConfirmation(self.0), command))
    }
}

#[cfg(tc_scp_tdea_host)]
/// A host awaiting the status word of EXTERNAL AUTHENTICATE.
pub struct HostConfirmation<'a>(State<'a>);

#[cfg(tc_scp_tdea_host)]
impl<'a> HostConfirmation<'a> {
    /// Confirm that the card accepted authentication and activate the host.
    pub fn finish(self, status_word: u16) -> Result<Host<'a>, Error> {
        dispatch!(self.0, "scp01-host" => TC_SCP01_host_external_finish,
                  "scp02-host" => TC_SCP02_host_external_finish, status_word)?;
        Ok(Host(self.0))
    }
}

#[cfg(tc_scp_tdea_card)]
/// A card awaiting an authenticated EXTERNAL AUTHENTICATE command.
pub struct CardAuthentication<'a>(State<'a>);

#[cfg(tc_scp_tdea_card)]
impl<'a> CardAuthentication<'a> {
    /// Derive the session keys and return the INITIALIZE UPDATE cryptogram.
    pub fn begin(
        storage: &'a mut SessionStorage,
        input: Explicit<'_>,
    ) -> Result<(Self, [u8; 8]), Error> {
        let state = State::explicit(storage, input, sys::TC_SCP_role_TC_SCP_ROLE_CARD)?;
        let mut data = [0; 8];
        dispatch!(state, "scp01-card" => TC_SCP01_card_session_cryptogram,
                  "scp02-card" => TC_SCP02_card_session_cryptogram, buffer(&mut data))?;
        Ok((Self(state), data))
    }

    /// Verify the complete EXTERNAL AUTHENTICATE command and activate the card.
    pub fn accept(self, command: Command<'_>) -> Result<Card<'a>, Error> {
        dispatch!(self.0, "scp01-card" => TC_SCP01_card_external_accept,
                  "scp02-card" => TC_SCP02_card_external_accept, command.native())?;
        Ok(Card(self.0))
    }
}

#[cfg(tc_scp_tdea_host)]
/// An active off-card secure channel. Dropping it wipes its session keys.
pub struct Host<'a>(State<'a>);

#[cfg(tc_scp_tdea_host)]
impl<'a> Host<'a> {
    /// Terminate an uncertain exchange and release the wiped session storage.
    pub fn abort(self) {
        self.0.abort();
    }

    /// Start an implicit SCP02 host session with the selected AID and counter.
    #[cfg(tc_capability = "scp02-host")]
    pub fn implicit(storage: &'a mut SessionStorage, input: Implicit<'_>) -> Result<Self, Error> {
        State::implicit(storage, input, sys::TC_SCP_role_TC_SCP_ROLE_HOST).map(Self)
    }

    /// Protect a short command APDU through its data field. Append Le in the transport.
    /// A 260-byte buffer holds any supported protected command.
    pub fn protect<'out>(
        &mut self,
        command: Command<'_>,
        output: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let mut written = 0;
        dispatch!(self.0, "scp01-host" => TC_SCP01_command_protect,
                  "scp02-host" => TC_SCP02_command_protect,
                  command.native(), buffer(output), &mut written)?;
        output.get(..written).ok_or(Error::NativeFailure)
    }

    /// Verify the received SCP02 response and extract its data and status word.
    /// Supply the original command and the complete response including its status word.
    #[cfg(tc_capability = "scp02-host")]
    pub fn unprotect_response<'out>(
        &mut self,
        command: Command<'_>,
        response: &[u8],
        output: &'out mut [u8],
    ) -> Result<Response<'out>, Error> {
        let Native::Scp02(raw) = &mut self.0.storage.session else {
            return Err(Error::Unsupported);
        };
        let mut written = 0;
        let mut status_word = 0;
        // SAFETY: The command and response stay borrowed while C writes separate outputs.
        status(unsafe {
            sys::TC_SCP02_response_unprotect(
                raw,
                command.native(),
                span(response),
                buffer(output),
                &mut written,
                &mut status_word,
            )
        })?;
        Ok(Response {
            data: output.get(..written).ok_or(Error::NativeFailure)?,
            status_word,
        })
    }

    /// Enable SCP02 R-MAC after protecting the BEGIN R-MAC command.
    #[cfg(tc_capability = "scp02-host")]
    pub fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        self.0.begin_response_mac(command)
    }

    /// Verify the card's END R-MAC response before applying the transition.
    /// Success requires status 0x9000 and an eight-byte MAC. Pass an empty slice
    /// if the card returned only a status word. Rejection wipes the session.
    #[cfg(tc_capability = "scp02-host")]
    pub fn finish_response_mac(
        &mut self,
        command: Command<'_>,
        status_word: u16,
        received: &[u8],
    ) -> Result<(), Error> {
        let Native::Scp02(raw) = &mut self.0.storage.session else {
            return Err(Error::Unsupported);
        };
        // SAFETY: C reads the original command and response MAC during this call only.
        status(unsafe {
            sys::TC_SCP02_host_end_rmac(raw, command.native(), status_word, span(received))
        })
    }
}

#[cfg(tc_scp_tdea_card)]
/// An active card-side secure channel. Dropping it wipes its session keys.
pub struct Card<'a>(State<'a>);

#[cfg(tc_scp_tdea_card)]
impl<'a> Card<'a> {
    /// Terminate an uncertain exchange and release the wiped session storage.
    pub fn abort(self) {
        self.0.abort();
    }

    /// Start an implicit SCP02 card session with the selected AID and counter.
    #[cfg(tc_capability = "scp02-card")]
    pub fn implicit(storage: &'a mut SessionStorage, input: Implicit<'_>) -> Result<Self, Error> {
        State::implicit(storage, input, sys::TC_SCP_role_TC_SCP_ROLE_CARD).map(Self)
    }

    /// Authenticate the received short APDU and return its header and borrowed data.
    pub fn unprotect<'out>(
        &mut self,
        apdu: &[u8],
        plaintext: &'out mut [u8],
    ) -> Result<Command<'out>, Error> {
        let mut decoded = core::mem::MaybeUninit::<sys::TC_SCP_command>::uninit();
        dispatch!(self.0, "scp01-card" => TC_SCP01_command_unprotect,
                  "scp02-card" => TC_SCP02_command_unprotect,
                  span(apdu), buffer(plaintext), decoded.as_mut_ptr())?;
        // SAFETY: The native command borrows a prefix of the caller's plaintext buffer.
        let decoded = unsafe { decoded.assume_init() };
        Ok(Command {
            header: [decoded.cla, decoded.ins, decoded.p1, decoded.p2],
            data: plaintext
                .get(..decoded.data.length)
                .ok_or(Error::NativeFailure)?,
        })
    }

    /// Protect an SCP02 response, including its status word.
    /// Supply the decoded command that produced this response.
    #[cfg(tc_capability = "scp02-card")]
    pub fn protect_response<'out>(
        &mut self,
        command: Command<'_>,
        status_word: u16,
        data: &[u8],
        output: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let Native::Scp02(raw) = &mut self.0.storage.session else {
            return Err(Error::Unsupported);
        };
        let mut written = 0;
        // SAFETY: C receives actual output capacity and disjoint command and data spans.
        status(unsafe {
            sys::TC_SCP02_response_protect(
                raw,
                command.native(),
                span(data),
                status_word,
                buffer(output),
                &mut written,
            )
        })?;
        output.get(..written).ok_or(Error::NativeFailure)
    }

    /// Enable SCP02 R-MAC after accepting the BEGIN R-MAC command.
    #[cfg(tc_capability = "scp02-card")]
    pub fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        self.0.begin_response_mac(command)
    }

    /// Return the current response MAC and apply the card's END R-MAC transition.
    #[cfg(tc_capability = "scp02-card")]
    pub fn end_response_mac(&mut self, command: Command<'_>) -> Result<[u8; 8], Error> {
        let Native::Scp02(raw) = &mut self.0.storage.session else {
            return Err(Error::Unsupported);
        };
        let mut value = [0; 8];
        // SAFETY: The session exclusively borrows scratch and the output holds a full MAC.
        status(unsafe { sys::TC_SCP02_card_end_rmac(raw, command.native(), buffer(&mut value)) })?;
        Ok(value)
    }
}

#[cfg(tc_scp02)]
impl State<'_> {
    fn begin_response_mac(&mut self, command: Command<'_>) -> Result<(), Error> {
        let Native::Scp02(raw) = &mut self.storage.session else {
            return Err(Error::Unsupported);
        };
        // SAFETY: The command spans remain live while C updates the owned session.
        status(unsafe { sys::TC_SCP02_begin_rmac(raw, command.native()) })
    }
}
