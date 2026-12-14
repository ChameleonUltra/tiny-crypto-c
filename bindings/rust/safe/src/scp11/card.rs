// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    buffer, command_from_scp, handshake_scratch_bytes, scp_command_parts, span, status, sys,
    Command, Curve, Error, HandshakeWorkspace, Identifiers, KeyWidth, MessagingStorage, Mode,
    NativePolicy, SessionKeys,
};
use crate::apdu::Response;
use crate::borrowed_span;
use core::{ffi::c_void, mem::MaybeUninit, ptr};

/// The card's keys and the public key authorized by its host certificate policy.
pub struct CardCredentials<'a> {
    /// The authorized host's SEC 1 point for mutual authentication. SCP11b uses None.
    pub trusted_host: Option<&'a [u8]>,
    /// Local long-term private scalar.
    pub static_private: &'a [u8],
    /// The card's ephemeral scalar for SCP11a and SCP11b.
    pub ephemeral_private: Option<&'a [u8]>,
    /// The card ephemeral point for SCP11a/b, or its static point for SCP11c.
    pub public_point: &'a [u8],
}

/// A parsed card authentication command. Its original bytes stay borrowed.
pub struct CardHandshake<'a> {
    curve: Curve,
    parameters: sys::TC_SCP11_auth_parameters,
    key_width: KeyWidth,
    host_id_length: usize,
    command: &'a [u8],
}

impl<'a> CardHandshake<'a> {
    /// Parse authentication command data with the key version from APDU P1.
    pub fn parse(curve: Curve, key_version: u8, command_data: &'a [u8]) -> Result<Self, Error> {
        let mut command = MaybeUninit::uninit();
        // SAFETY: Only the native output descriptor is writable.
        let mut parameters = unsafe {
            status(sys::TC_SCP11_auth_command_parse(
                curve as sys::TC_EC_curve,
                key_version,
                span(command_data),
                command.as_mut_ptr(),
            ))?;
            command.assume_init().parameters
        };
        let key_width =
            KeyWidth::from_bytes(parameters.key_length.into()).ok_or(Error::NativeFailure)?;
        let host_id_length = parameters.host_id.length;
        // The native reply operation reads identifiers from the original command.
        parameters.host_id = span(&[]);
        parameters.ca_klcc_id = span(&[]);
        Ok(Self {
            curve,
            parameters,
            key_width,
            host_id_length,
            command: command_data,
        })
    }

    /// Return the negotiated AES key width for this session.
    pub const fn key_width(&self) -> KeyWidth {
        self.key_width
    }

    /// Exact byte length for [HandshakeWorkspace::scratch] when replying to this command.
    pub fn scratch_bytes(&self, identifiers: Identifiers<'_>) -> Result<usize, Error> {
        handshake_scratch_bytes(
            self.curve,
            self.parameters.variant,
            self.host_id_length,
            identifiers,
        )
    }

    /// Generate the authentication reply and provisional keys.
    /// Use [Self::scratch_bytes] to size the handshake scratch for these identifiers.
    pub fn reply<'keys, 'reply>(
        self,
        credentials: CardCredentials<'_>,
        identifiers: Identifiers<'_>,
        key_storage: &'keys mut [u8],
        workspace: &mut HandshakeWorkspace<'_>,
        output: &'reply mut [u8],
    ) -> Result<CardReply<'keys, 'reply>, Error> {
        let mut keys = SessionKeys::new(self.key_width, key_storage)?;
        let mut reply = sys::TC_SCP11_card_response {
            output: buffer(output),
            encoded: span(&[]),
            receipt: span(&[]),
        };
        let (sin_or_group, sdin) = identifiers.parts(self.parameters.variant)?;
        let configuration = sys::TC_SCP11_configuration {
            curve: self.curve as sys::TC_EC_curve,
            key_version: self.parameters.key_version,
            sin_or_group: span(sin_or_group),
            sdin: span(sdin),
        };
        let request = sys::TC_SCP11_card_reply_request {
            command: span(self.command),
            peer_static_public: span(credentials.trusted_host.unwrap_or_default()),
            local_static_private: span(credentials.static_private),
            local_ephemeral_private: span(credentials.ephemeral_private.unwrap_or_default()),
            local_public: span(credentials.public_point),
        };
        // SAFETY: The keys, workspace, budget, scratch and output are disjoint
        // mutable borrows. The input slices stay readable through the call.
        status(unsafe {
            sys::TC_SCP11_card_reply(
                &configuration,
                &request,
                &mut keys.native(),
                workspace.ec.native_ptr(),
                &mut workspace.budget.0,
                buffer(workspace.scratch),
                &mut reply,
            )
        })?;
        let data = borrowed_span(output, reply.encoded)?;
        let receipt = borrowed_span(data, reply.receipt)?;
        Ok(CardReply {
            parameters: self.parameters,
            keys,
            data,
            receipt,
        })
    }
}

/// The encoded authentication reply and provisional card key material.
pub struct CardReply<'keys, 'reply> {
    parameters: sys::TC_SCP11_auth_parameters,
    keys: SessionKeys<'keys>,
    data: &'reply [u8],
    receipt: &'reply [u8],
}

impl CardReply<'_, '_> {
    /// Response body to send with status 9000.
    pub fn response_data(&self) -> &[u8] {
        self.data
    }

    /// Prepare to verify the first protected command. SCP11c requires a policy.
    pub fn activate<'storage>(
        self,
        words: &'storage mut [u64],
        mode: Mode,
        policy: Option<&'storage mut CardPolicy<'_>>,
    ) -> Result<ProvisionalCard<'storage>, Error> {
        let native_policy = if policy.is_some() {
            NativePolicy {
                callback: Some(defer_authorization),
                context: ptr::null_mut(),
            }
        } else {
            NativePolicy::NONE
        };
        let storage = self.keys.activate(
            words,
            mode,
            sys::TC_SCP_role_TC_SCP_ROLE_CARD,
            &self.parameters,
            self.receipt,
            native_policy,
        )?;
        Ok(ProvisionalCard(CardState {
            storage,
            policy: policy.map(|policy| CardPolicy(&mut *policy.0)),
            mac_bytes: mode as usize,
        }))
    }
}

/// Authenticated command fields supplied to the card authorization policy.
pub struct CardCommand<'a> {
    /// Command class byte (CLA).
    pub class: u8,
    /// Command instruction byte (INS).
    pub instruction: u8,
    /// First and second command parameter bytes P1 and P2.
    pub parameters: [u8; 2],
    /// Command data passed to the card policy.
    pub data: &'a [u8],
}

/// Command authorization invoked in Rust after the native core verifies and
/// decrypts a command. Returning false or unwinding clears the session and
/// the command plaintext.
pub struct CardPolicy<'a>(&'a mut dyn FnMut(CardCommand<'_>) -> bool);

impl<'a> CardPolicy<'a> {
    /// Borrow a callback that decides whether the card permits the supplied command.
    pub fn new(authorize: &'a mut dyn FnMut(CardCommand<'_>) -> bool) -> Self {
        Self(authorize)
    }
}

// The native core requires a policy acknowledgment for SCP11c. Application
// authorization runs in Rust before the authenticated command leaves this binding.
unsafe extern "C" fn defer_authorization(
    _: *mut c_void,
    _: *const sys::TC_SCP_command,
) -> sys::TC_SCP_result {
    sys::TC_result_TC_RESULT_OK
}

struct CommandOutput<'a> {
    bytes: &'a mut [u8],
    wipe: bool,
}

impl Drop for CommandOutput<'_> {
    fn drop(&mut self) {
        if self.wipe {
            // SAFETY: This guard exclusively borrows exactly what the native call wrote.
            unsafe { sys::TC_secure_zero(self.bytes.as_mut_ptr().cast(), self.bytes.len()) };
        }
    }
}

struct CardState<'a> {
    storage: MessagingStorage<'a>,
    policy: Option<CardPolicy<'a>>,
    mac_bytes: usize,
}

impl<'a> CardState<'a> {
    fn unprotect<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
        offline: bool,
    ) -> Result<(Self, Command<'out>), Error> {
        if self.storage.offline != offline {
            return Err(Error::Invalid);
        }
        let (command, expected) = scp_command_parts(command);
        let protected_length = command.data.length;
        let mut clear = MaybeUninit::uninit();
        // SAFETY: The session, command and output are disjoint. The native
        // acknowledgment is stateless and calls no application code.
        status(unsafe {
            sys::TC_SCP11_session_command_unprotect(
                self.storage.native(),
                command,
                buffer(output),
                clear.as_mut_ptr(),
            )
        })?;
        // SAFETY: Success initialized the clear command descriptor.
        let clear = unsafe { clear.assume_init() };
        if let Some(policy) = &mut self.policy {
            // All SCP11 command modes authenticate with a MAC. The native core
            // writes the rest of the payload, including any encryption padding.
            let written = protected_length
                .checked_sub(self.mac_bytes)
                .ok_or(Error::NativeFailure)?;
            let bytes = output.get_mut(..written).ok_or(Error::NativeFailure)?;
            let mut plaintext = CommandOutput { bytes, wipe: true };
            let data = plaintext
                .bytes
                .get(..clear.data.length)
                .ok_or(Error::NativeFailure)?;
            let approved = (policy.0)(CardCommand {
                class: clear.cla,
                instruction: clear.ins,
                parameters: [clear.p1, clear.p2],
                data,
            });
            if !approved {
                return Err(Error::Invalid);
            }
            plaintext.wipe = false;
        }
        let command = command_from_scp(clear, expected, output)?;
        Ok((self, command))
    }
}

/// A card awaiting the first protected command as proof of host key possession.
pub struct ProvisionalCard<'a>(CardState<'a>);

impl<'a> ProvisionalCard<'a> {
    /// Return the bytes needed to authenticate and decrypt this command.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn unprotect_command_capacity(&self, command: &Command<'_>) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.0.storage.words,
            sys::TC_SCP_message_operation_TC_SCP_COMMAND_UNPROTECT,
            0,
            command.data().len(),
            sys::TC_SCP11_message_capacity,
        )
    }

    /// Verify and decrypt the first command before allowing a response.
    pub fn unprotect_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(PendingCardResponse<'a>, Command<'out>), crate::TransitionError<Self>> {
        if self.0.storage.offline {
            return Err(Error::Invalid.into());
        }
        let required = self.unprotect_command_capacity(command)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let (state, command) = self.0.unprotect(command, output, false)?;
        Ok((PendingCardResponse(state), command))
    }

    /// Verify and decrypt a command in an SCP11c command-only session.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn unprotect_offline_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveCard<'a>, Command<'out>), crate::TransitionError<Self>> {
        if !self.0.storage.offline {
            return Err(Error::Invalid.into());
        }
        let required = self.unprotect_command_capacity(command)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let (state, command) = self.0.unprotect(command, output, true)?;
        Ok((ActiveCard(state), command))
    }
}

/// A card ready to authenticate another command.
pub struct ActiveCard<'a>(CardState<'a>);

impl<'a> ActiveCard<'a> {
    /// Return the bytes needed to authenticate and decrypt this command.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn unprotect_command_capacity(&self, command: &Command<'_>) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.0.storage.words,
            sys::TC_SCP_message_operation_TC_SCP_COMMAND_UNPROTECT,
            0,
            command.data().len(),
            sys::TC_SCP11_message_capacity,
        )
    }

    /// Wipe the session keys and end the session.
    pub fn abort(mut self) {
        // SAFETY: The session exclusively borrows this storage.
        unsafe { sys::TC_SCP11_session_abort(self.0.storage.native()) };
    }

    /// Verify and decrypt one command. A short output returns the current stage. Other errors clear the session.
    pub fn unprotect_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(PendingCardResponse<'a>, Command<'out>), crate::TransitionError<Self>> {
        if self.0.storage.offline {
            return Err(Error::Invalid.into());
        }
        let required = self.unprotect_command_capacity(command)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let (state, command) = self.0.unprotect(command, output, false)?;
        Ok((PendingCardResponse(state), command))
    }

    /// Verify and decrypt a command in an SCP11c command-only session.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn unprotect_offline_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveCard<'a>, Command<'out>), crate::TransitionError<Self>> {
        if !self.0.storage.offline {
            return Err(Error::Invalid.into());
        }
        let required = self.unprotect_command_capacity(command)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let (state, command) = self.0.unprotect(command, output, true)?;
        Ok((ActiveCard(state), command))
    }
}

/// A card that authenticated a command and owes a response.
pub struct PendingCardResponse<'a>(CardState<'a>);

impl<'a> PendingCardResponse<'a> {
    /// Return the bytes needed to protect this response.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn protect_response_capacity(&self, response: Response<'_>) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.0.storage.words,
            sys::TC_SCP_message_operation_TC_SCP_RESPONSE_PROTECT,
            u16::from_be_bytes(response.status().to_bytes()),
            response.data().len(),
            sys::TC_SCP11_message_capacity,
        )
    }

    /// Protect the response data and retain its status word for transport.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn protect_response<'out>(
        mut self,
        response: Response<'_>,
        output: &'out mut [u8],
    ) -> Result<(ActiveCard<'a>, Response<'out>), crate::TransitionError<Self>> {
        let required = self.protect_response_capacity(response)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let mut written = 0;
        // SAFETY: The response data, output and session are disjoint.
        status(unsafe {
            sys::TC_SCP11_session_response_protect(
                self.0.storage.native(),
                span(response.data()),
                u16::from_be_bytes(response.status().to_bytes()),
                buffer(output),
                &mut written,
            )
        })?;
        let protected = output.get(..written).ok_or(Error::NativeFailure)?;
        Ok((
            ActiveCard(self.0),
            Response::from_parts(protected, response.status()),
        ))
    }
}
