// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

//! GlobalPlatform SCP11 authentication and messaging with caller-owned storage.

#[cfg(tc_capability = "scp11-host-core")]
use crate::apdu::{Channel, Response, SecureExchangeScratch, Transport};
#[cfg(tc_capability = "scp11-host-core")]
use crate::borrowed_span;
use crate::{
    apdu::{command_from_scp, scp_command_parts, Command},
    buffer,
    ec::KeyWorkspace,
    execution::WorkBudget,
    span, status, Error,
};
use core::mem::size_of_val;
#[cfg(tc_capability = "scp11-host-core")]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

pub use crate::scp::KeyWidth;
mod agreement;
pub use agreement::{AgreementRole, KeyAgreement, SessionKeys};
mod authentication;
pub use authentication::{x963_sha256, AuthenticationResponse, Implementation, ReceiptInput};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::unnecessary_cast,
    reason = "bindgen uses signed C enums on MSVC"
)]
#[repr(u32)]
/// Named curve selecting the field size and encoded point length.
pub enum Curve {
    /// NIST P-256, with 32-byte coordinates.
    P256 = sys::TC_EC_curve_TC_EC_P256 as u32,
    /// NIST P-384, with 48-byte coordinates.
    P384 = sys::TC_EC_curve_TC_EC_P384 as u32,
    /// NIST P-521, with 66-byte coordinates.
    P521 = sys::TC_EC_curve_TC_EC_P521 as u32,
    /// Brainpool P256r1, with 32-byte coordinates.
    BrainpoolP256 = sys::TC_EC_curve_TC_EC_BRAINPOOL_P256 as u32,
    /// Brainpool P384r1, with 48-byte coordinates.
    BrainpoolP384 = sys::TC_EC_curve_TC_EC_BRAINPOOL_P384 as u32,
    /// Brainpool P512r1 with 64-byte coordinates.
    BrainpoolP512 = sys::TC_EC_curve_TC_EC_BRAINPOOL_P512 as u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::unnecessary_cast,
    reason = "bindgen uses signed C enums on MSVC"
)]
#[repr(u32)]
/// SCP11 authentication variant negotiated for the handshake.
pub enum Variant {
    /// SCP11a with mutual authentication.
    A = sys::TC_SCP11_variant_TC_SCP11_A as u32,
    /// SCP11b with card authentication.
    B = sys::TC_SCP11_variant_TC_SCP11_B as u32,
    /// SCP11c with mutual authentication and group support.
    C = sys::TC_SCP11_variant_TC_SCP11_C as u32,
}

impl KeyWidth {
    /// Storage for the five handshake keys, including the short-lived receipt key.
    pub const fn handshake_bytes(self) -> usize {
        5 * self.bytes()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
/// Combination of command and response protection requested during key agreement.
pub enum KeyUsage {
    /// Authenticate both commands and responses.
    CommandAndResponseMac = 0x34,
    /// Authenticate and encrypt both directions.
    CommandAndResponseEncryption = 0x3c,
    /// Authenticate and encrypt commands.
    CommandEncryption = 0x1c,
    /// Encrypt commands and authenticate both directions.
    CommandEncryptionAndResponseMac = 0x74,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::unnecessary_cast,
    reason = "bindgen uses signed C enums on MSVC"
)]
#[repr(u32)]
/// Select eight-byte or sixteen-byte MACs for secure messaging.
pub enum Mode {
    /// Use eight-byte secure messaging MACs.
    S8 = sys::TC_SCP03_mode_TC_SCP03_S8 as u32,
    /// Use 16-byte secure messaging MACs.
    S16 = sys::TC_SCP03_mode_TC_SCP03_S16 as u32,
}

#[derive(Clone, Copy)]
#[cfg(tc_capability = "scp11-host-core")]
struct HostSettings {
    variant: Variant,
    width: KeyWidth,
    usage: KeyUsage,
    version: u8,
}

#[cfg(tc_capability = "scp11-host-core")]
impl HostSettings {
    fn native(self, host_id: &[u8], ca_klcc_id: &[u8]) -> sys::TC_SCP11_auth_parameters {
        sys::TC_SCP11_auth_parameters {
            variant: self.variant as sys::TC_SCP11_variant,
            key_usage: self.usage as u8,
            key_length: self.width as u8,
            key_version: self.version,
            host_id: span(host_id),
            ca_klcc_id: span(ca_klcc_id),
        }
    }
}

/// Settings and optional identifiers used to encode host authentication.
#[derive(Clone, Copy)]
#[cfg(tc_capability = "scp11-host-core")]
pub struct Parameters<'a> {
    settings: HostSettings,
    /// Host identifier carried in the authentication command.
    pub host_id: Option<&'a [u8]>,
    /// CA identifier carried in the authentication command.
    pub ca_klcc_id: Option<&'a [u8]>,
}

#[cfg(tc_capability = "scp11-host-core")]
impl Parameters<'_> {
    fn native(&self) -> sys::TC_SCP11_auth_parameters {
        self.settings.native(
            self.host_id.unwrap_or_default(),
            self.ca_klcc_id.unwrap_or_default(),
        )
    }

    /// Encode the SharedInfo bound to this command's variant and identifiers.
    pub fn shared_info<'out>(
        &self,
        ids: Identifiers<'_>,
        out: &'out mut [u8],
    ) -> Result<&'out [u8], Error> {
        let p = self.native();
        let (sin, sdin) = ids.parts(p.variant)?;
        let mut written = 0;
        // SAFETY: all identifiers remain live and the output is exclusive.
        status(unsafe {
            sys::TC_SCP11_shared_info_encode(&p, span(sin), span(sdin), buffer(out), &mut written)
        })?;
        out.get(..written).ok_or(Error::NativeFailure)
    }

    /// Set the handshake variant, AES key width, protection level and key version.
    pub const fn new(variant: Variant, width: KeyWidth, usage: KeyUsage, version: u8) -> Self {
        Self {
            settings: HostSettings {
                variant,
                width,
                usage,
                version,
            },
            host_id: None,
            ca_klcc_id: None,
        }
    }
}

/// The authorized card key and the host's private scalars for this exchange.
#[cfg(tc_capability = "scp11-host-core")]
pub struct HostCredentials<'a> {
    /// The peer's SEC 1 public point from the application's certificate or key policy.
    pub trusted_card: &'a [u8],
    /// The host static scalar for mutual authentication. SCP11b uses None.
    pub static_private: Option<&'a [u8]>,
    /// The host scalar paired with the public point in the command.
    pub ephemeral_private: &'a [u8],
}

/// Card identifiers bound into SharedInfo when the command carries a HostID.
#[derive(Clone, Copy, Default)]
pub enum Identifiers<'a> {
    /// The exchange has no identifier binding.
    #[default]
    None,
    /// SCP11a or SCP11b identifiers.
    SecurityDomain {
        /// Security Domain Identifier (SIN).
        sin: &'a [u8],
        /// Security Domain Image Number (SDIN).
        sdin: &'a [u8],
    },
    /// SCP11c Card Group ID.
    CardGroup(&'a [u8]),
}

impl<'a> Identifiers<'a> {
    fn parts(self, variant: sys::TC_SCP11_variant) -> Result<(&'a [u8], &'a [u8]), Error> {
        let group = variant == sys::TC_SCP11_variant_TC_SCP11_C;
        match self {
            Self::None => Ok((&[], &[])),
            Self::SecurityDomain { sin, sdin } if !group => Ok((sin, sdin)),
            Self::CardGroup(id) if group => Ok((id, &[])),
            _ => Err(Error::Invalid),
        }
    }
}

/// Reusable working storage for one host or card authentication call.
pub struct HandshakeWorkspace<'a> {
    /// Curve arithmetic workspace.
    pub ec: &'a mut KeyWorkspace,
    /// Budget charged for key agreement.
    pub budget: &'a mut WorkBudget,
    /// Temporary shared secrets and encoded SharedInfo.
    pub scratch: &'a mut [u8],
}

fn handshake_scratch_bytes(
    curve: Curve,
    variant: sys::TC_SCP11_variant,
    host_id_length: usize,
    identifiers: Identifiers<'_>,
) -> Result<usize, Error> {
    let (sin_or_group, sdin) = identifiers.parts(variant)?;
    let mut required = 0;
    // SAFETY: The sizing query only writes the local count.
    status(unsafe {
        sys::TC_SCP11_handshake_scratch_size(
            curve as sys::TC_EC_curve,
            variant,
            host_id_length,
            sin_or_group.len(),
            sdin.len(),
            &mut required,
        )
    })?;
    Ok(required)
}

/// A prepared host authentication command. Its original bytes stay borrowed
/// until the response receipt has been verified.
#[cfg(tc_capability = "scp11-host-core")]
pub struct HostHandshake<'a> {
    curve: Curve,
    settings: HostSettings,
    host_id_length: usize,
    command: &'a [u8],
}

#[cfg(tc_capability = "scp11-host-core")]
impl<'a> HostHandshake<'a> {
    /// Encode the authentication command into `output` and retain it for receipt verification.
    pub fn prepare(
        curve: Curve,
        parameters: Parameters<'_>,
        ephemeral_point: &[u8],
        output: &'a mut [u8],
    ) -> Result<Self, Error> {
        let mut written = 0;
        let mut crt_length = 0;
        // SAFETY: All spans are valid and the output is exclusively borrowed.
        status(unsafe {
            sys::TC_SCP11_auth_command_data(
                curve as sys::TC_EC_curve,
                &parameters.native(),
                span(ephemeral_point),
                buffer(output),
                &mut written,
                &mut crt_length,
            )
        })?;
        Ok(Self {
            curve,
            settings: parameters.settings,
            host_id_length: parameters.host_id.map_or(0, <[u8]>::len),
            command: output.get(..written).ok_or(Error::NativeFailure)?,
        })
    }

    /// Authentication command body to send to the card.
    pub fn command_data(&self) -> &[u8] {
        self.command
    }

    /// Exact byte length for [HandshakeWorkspace::scratch] when confirming this command.
    pub fn scratch_bytes(&self, identifiers: Identifiers<'_>) -> Result<usize, Error> {
        handshake_scratch_bytes(
            self.curve,
            self.settings.variant as sys::TC_SCP11_variant,
            self.host_id_length,
            identifiers,
        )
    }

    /// Check the receipt in a successful authentication response body.
    /// The caller authorizes the card key. Only status 9000 permits receipt verification.
    /// Use [Self::scratch_bytes] to size the handshake scratch for these identifiers.
    pub fn confirm<'keys, 'receipt>(
        self,
        response: Response<'receipt>,
        credentials: HostCredentials<'_>,
        identifiers: Identifiers<'_>,
        key_storage: &'keys mut [u8],
        workspace: &mut HandshakeWorkspace<'_>,
    ) -> Result<ConfirmedHost<'keys, 'receipt>, Error> {
        if response.status().to_bytes() != [0x90, 0x00] {
            return Err(Error::Invalid);
        }
        let response = response.data();
        let mut keys = SessionKeys::new(self.settings.width, key_storage)?;
        let (sin_or_group, sdin) =
            identifiers.parts(self.settings.variant as sys::TC_SCP11_variant)?;
        let configuration = sys::TC_SCP11_configuration {
            curve: self.curve as sys::TC_EC_curve,
            key_version: self.settings.version,
            sin_or_group: span(sin_or_group),
            sdin: span(sdin),
        };
        let request = sys::TC_SCP11_host_confirm_request {
            command: span(self.command),
            response: span(response),
            trusted_sd_public: span(credentials.trusted_card),
            local_static_private: span(credentials.static_private.unwrap_or_default()),
            local_ephemeral_private: span(credentials.ephemeral_private),
        };
        let mut receipt = MaybeUninit::uninit();
        // SAFETY: The exclusive borrows of storage, workspace, budget and scratch
        // are disjoint from each other and from all borrowed input spans.
        status(unsafe {
            sys::TC_SCP11_host_confirm(
                &configuration,
                &request,
                &mut keys.native(),
                workspace.ec.native_ptr(),
                &mut workspace.budget.0,
                buffer(workspace.scratch),
                receipt.as_mut_ptr(),
            )
        })?;
        // SAFETY: Native confirmation publishes a borrowed receipt only after verification.
        let receipt = borrowed_span(response, unsafe { receipt.assume_init() })?;
        Ok(ConfirmedHost {
            settings: self.settings,
            keys,
            receipt,
        })
    }
}

/// Host key material after successful receipt verification.
#[cfg(tc_capability = "scp11-host-core")]
pub struct ConfirmedHost<'keys, 'receipt> {
    settings: HostSettings,
    keys: SessionKeys<'keys>,
    receipt: &'receipt [u8],
}

#[cfg(tc_capability = "scp11-host-core")]
impl ConfirmedHost<'_, '_> {
    /// Start secure messaging. The handshake keys are cleared on return.
    pub fn activate<'storage>(
        self,
        words: &'storage mut [u64],
        mode: Mode,
    ) -> Result<ActiveHost<'storage>, Error> {
        Ok(ActiveHost(self.keys.activate(
            words,
            mode,
            sys::TC_SCP_role_TC_SCP_ROLE_HOST,
            &self.settings.native(&[], &[]),
            self.receipt,
            NativePolicy::NONE,
        )?))
    }
}

/// Native session size and alignment in bytes, or None for an unavailable width.
pub fn storage_layout(width: KeyWidth) -> Option<core::alloc::Layout> {
    // SAFETY: Both queries take only scalar arguments.
    unsafe {
        crate::scp::session_layout(
            sys::TC_SCP11_session_size(width.bytes()),
            sys::TC_SCP11_session_alignment(),
        )
    }
}

/// Required u64 words, or None if the width or slice alignment is unsupported.
pub fn storage_words(width: KeyWidth) -> Option<usize> {
    crate::scp::session_words(storage_layout(width)?)
}

struct MessagingStorage<'a> {
    words: &'a mut [u64],
    offline: bool,
}

impl MessagingStorage<'_> {
    fn native(&mut self) -> sys::TC_buffer {
        sys::TC_buffer {
            data: self.words.as_mut_ptr().cast(),
            capacity: size_of_val(self.words),
        }
    }
}

impl Drop for MessagingStorage<'_> {
    fn drop(&mut self) {
        // SAFETY: This object exclusively borrows initialized storage.
        unsafe { sys::TC_SCP11_session_clear(self.native()) };
    }
}

struct NativePolicy {
    callback: sys::TC_SCP11_command_policy,
    context: *mut core::ffi::c_void,
}

impl NativePolicy {
    const NONE: Self = Self {
        callback: None,
        context: core::ptr::null_mut(),
    };
}

impl SessionKeys<'_> {
    fn activate<'storage>(
        mut self,
        words: &'storage mut [u64],
        mode: Mode,
        role: sys::TC_SCP_role,
        parameters: &sys::TC_SCP11_auth_parameters,
        receipt: &[u8],
        policy: NativePolicy,
    ) -> Result<MessagingStorage<'storage>, Error> {
        let width = KeyWidth::from_bytes(self.encryption_key().len()).ok_or(Error::Unsupported)?;
        let required = storage_words(width).ok_or(Error::Unsupported)?;
        let words = words.get_mut(..required).ok_or(Error::Limit)?;
        let storage = sys::TC_buffer {
            data: words.as_mut_ptr().cast(),
            capacity: size_of_val(words),
        };
        // SAFETY: Session storage, parameters, receipt and the owned keys are disjoint.
        // The caller retains any callback context until the session is cleared.
        status(unsafe {
            sys::TC_SCP11_messaging_init_with_policy(
                storage,
                role,
                mode as sys::TC_SCP03_mode,
                parameters,
                &self.native(),
                span(receipt),
                policy.callback,
                policy.context,
            )
        })?;
        Ok(MessagingStorage {
            words,
            offline: parameters.key_usage == KeyUsage::CommandEncryption as u8,
        })
    }
}

/// A verified host session. Dropping it wipes the borrowed native storage.
#[cfg(tc_capability = "scp11-host-core")]
pub struct ActiveHost<'a>(MessagingStorage<'a>);

#[cfg(tc_capability = "scp11-host-core")]
impl<'a> ActiveHost<'a> {
    /// Return the bytes needed to protect this command.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn protect_command_capacity(&self, command: &Command<'_>) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.0.words,
            sys::TC_SCP_message_operation_TC_SCP_COMMAND_PROTECT,
            0,
            command.data().len(),
            sys::TC_SCP11_message_capacity,
        )
    }

    /// Protect one command and request enough wire bytes for the protected response.
    /// The returned state must handle the response before another command can be sent.
    /// A short output returns the current stage. Other errors clear the session.
    pub fn protect_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(PendingHostResponse<'a>, Command<'out>), crate::TransitionError<Self>> {
        if self.0.offline {
            return Err(Error::Invalid.into());
        }
        let required = self.protect_command_capacity(command)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let (_, clear_ne) = scp_command_parts(command);
        let mut protected_ne = 0;
        // SAFETY: Native storage and the result descriptor are disjoint.
        status(unsafe {
            sys::TC_SCP11_session_response_ne(self.0.native(), clear_ne, &mut protected_ne)
        })?;
        let command = self.protect(command, protected_ne, output)?;
        Ok((
            PendingHostResponse {
                active: self,
                clear_ne,
            },
            command,
        ))
    }

    /// Protect a command in an SCP11c command-only session. No response is
    /// processed by secure messaging. A short output returns the current stage. Other errors clear the session.
    pub fn protect_offline_command<'out>(
        mut self,
        command: &Command<'_>,
        output: &'out mut [u8],
    ) -> Result<(Self, Command<'out>), crate::TransitionError<Self>> {
        if !self.0.offline {
            return Err(Error::Invalid.into());
        }
        let required = self.protect_command_capacity(command)?;
        self = crate::scp::check_output(self, required, output.len())?;
        let (_, expected) = scp_command_parts(command);
        let command = self.protect(command, expected, output)?;
        Ok((self, command))
    }

    fn protect<'out>(
        &mut self,
        command: &Command<'_>,
        response_length: u32,
        output: &'out mut [u8],
    ) -> Result<Command<'out>, Error> {
        let (command, _) = scp_command_parts(command);
        let mut protected = MaybeUninit::uninit();
        let mut written = 0;
        // SAFETY: Plaintext, output and active storage are disjoint.
        status(unsafe {
            sys::TC_SCP11_session_command_protect(
                self.0.native(),
                command,
                buffer(output),
                protected.as_mut_ptr(),
                &mut written,
            )
        })?;
        // SAFETY: Success initialized the command descriptor.
        command_from_scp(unsafe { protected.assume_init() }, response_length, output)
    }

    /// Send exactly one protected APDU and verify its response.
    /// Protected command and wire response scratch remain caller-owned.
    /// Any error clears the session.
    pub fn exchange<'out>(
        self,
        channel: &mut Channel<'_, impl Transport>,
        command: &Command<'_>,
        scratch: &mut SecureExchangeScratch<'_>,
        output: &'out mut [u8],
    ) -> Result<(Self, Response<'out>), Error> {
        let (pending, protected_command) = self.protect_command(command, scratch.command)?;
        let response = channel.exchange_proprietary(&protected_command, scratch.response)?;
        pending
            .unprotect_response(response, output)
            .map_err(Error::from)
    }

    /// Wipe the session keys and end the session.
    pub fn abort(mut self) {
        // SAFETY: The session exclusively borrows this storage.
        unsafe { sys::TC_SCP11_session_abort(self.0.native()) };
    }
}

/// A host that has protected a command and is awaiting its response.
/// Dropping it clears the session.
#[cfg(tc_capability = "scp11-host-core")]
pub struct PendingHostResponse<'a> {
    active: ActiveHost<'a>,
    clear_ne: u32,
}

#[cfg(tc_capability = "scp11-host-core")]
impl<'a> PendingHostResponse<'a> {
    /// Return the padded capacity needed to authenticate and decrypt this response.
    /// This borrows the session so a caller can resize its buffer before advancing it.
    pub fn unprotect_response_capacity(&self, response: Response<'_>) -> Result<usize, Error> {
        crate::scp::message_capacity(
            self.active.0.words,
            sys::TC_SCP_message_operation_TC_SCP_RESPONSE_UNPROTECT,
            u16::from_be_bytes(response.status().to_bytes()),
            response.data().len(),
            sys::TC_SCP11_message_capacity,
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
        // SAFETY: Response, output and active storage are disjoint.
        status(unsafe {
            sys::TC_SCP11_session_response_unprotect(
                self.active.0.native(),
                span(response.data()),
                u16::from_be_bytes(status_word.to_bytes()),
                buffer(output),
                &mut written,
            )
        })?;
        let response =
            crate::apdu::checked_scp_response(output, written, self.clear_ne, status_word)?;
        Ok((self.active, response))
    }
}

#[cfg(tc_capability = "scp11-card-core")]
mod card;
#[cfg(tc_capability = "scp11-card-core")]
pub use card::*;

pub mod authorization;
pub mod certificates;
