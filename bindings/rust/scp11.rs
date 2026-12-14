// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! SCP11 authentication and transcript operations. Declare this module alongside
//! `ffi`, `parse` and `scp_aes`. Authorize the peer's static key before starting.
//! Generate fresh ephemeral keys for each handshake and clear private bytes
//! after use. Keep the exact command bytes until the receipt has been checked.
//!
//! ```
//! use tiny_crypto_host::scp11::{Error, HostKeys, Settings, Transcript};
//! use tiny_crypto_host::scp_aes::Session;
//!
//! fn finish(sent: &Transcript<'_>, settings: Settings<'_>, keys: HostKeys<'_>,
//!           response: &[u8], status: u16) -> Result<Session<'static>, Error> {
//!     if response.len() != sent.requirements(settings)?.reply_bytes {
//!         return Err(Error(tiny_crypto_host::ffi::TC_FFI_INVALID));
//!     }
//!     sent.host_confirm(settings, keys, response, status)
//! }
//! ```

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, span, workspace as buffer, Storage, BAD_LAYOUT},
    scp_aes::{Mode, Protocol, Session},
};
use ffi::constants;
use std::{cell::RefCell, rc::Rc};

/// Prefix rule selected for the current command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AidRule {
    /// AID permission for a legacy installation request.
    LegacyInstall = constants::SCP11_AID_LEGACY_INSTALL as u8,
    /// AID permission to delete an object.
    Delete = constants::SCP11_AID_DELETE as u8,
    /// AID permission for an upgrade request.
    Upgrade = constants::SCP11_AID_UPGRADE as u8,
    /// Permission applying to an application AID.
    Application = constants::SCP11_AID_APPLICATION as u8,
    /// Permission applying to an executable load file AID.
    LoadFile = constants::SCP11_AID_LOAD_FILE as u8,
}

/// Select the cumulative memory ceiling for the new Security Domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MemoryKind {
    /// Memory released on power loss.
    Volatile = constants::SCP11_MEMORY_VOLATILE as u8,
    /// Persistent storage on the card.
    Nonvolatile = constants::SCP11_MEMORY_NONVOLATILE as u8,
}

/// Format of the reassembled STORE DATA field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum StoreDataFormat {
    /// Data group identifier framing.
    Dgi = constants::SCP11_STORE_DATA_DGI as u8,
    /// Tag, length and value framing.
    Tlv = constants::SCP11_STORE_DATA_TLV as u8,
}

/// BF20 templates borrowed from a certificate. Authenticate the certificate before use.
#[derive(Clone, Copy, Debug)]
pub struct Authorizations<'a> {
    registry: &'a [u8],
    system: &'a [u8],
}

impl<'a> Authorizations<'a> {
    /// Decode the BF20 value without its outer tag and length.
    pub fn parse(value: &'a [u8]) -> Result<Self, Error> {
        let mut row = [0; 4];
        // SAFETY: The writable offsets are disjoint from the borrowed value.
        check(unsafe {
            ffi::TC_FFI_scp11_authorizations_parse(span(value), row.as_mut_ptr(), row.len())
        })?;
        Self::from_layout(super::parse::Layout {
            input: value,
            row: &row,
        })
    }

    pub(crate) fn from_layout(layout: super::parse::Layout<'a, '_>) -> Result<Self, Error> {
        Ok(Self {
            registry: layout.optional(0)?.unwrap_or_default(),
            system: layout.optional(2)?.unwrap_or_default(),
        })
    }

    /// Require a matching prefix under the chosen rule.
    pub fn check_aid(&self, rule: AidRule, aid: &[u8]) -> Result<(), Error> {
        // SAFETY: All inputs stay readable throughout this call.
        check(unsafe {
            ffi::TC_FFI_scp11_authorizations_match_aid(
                span(self.registry),
                span(self.system),
                rule as u8,
                span(aid),
            )
        })
    }

    /// Check a validated three-byte privilege field against the registry template.
    pub fn check_privileges(&self, requested: [u8; 3]) -> Result<(), Error> {
        // SAFETY: Both inputs are borrowed only for this call.
        check(unsafe {
            ffi::TC_FFI_scp11_authorizations_check_privileges(span(self.registry), span(&requested))
        })
    }

    /// Supply the cumulative grant in bytes or None when no grant applies.
    pub fn check_memory(
        &self,
        kind: MemoryKind,
        effective_grant: Option<u32>,
    ) -> Result<(), Error> {
        let grant = effective_grant
            .as_ref()
            .map_or(std::ptr::null(), std::ptr::from_ref);
        // SAFETY: A present grant remains readable until the call returns.
        check(unsafe {
            ffi::TC_FFI_scp11_authorizations_check_memory(span(self.system), kind as u8, grant)
        })
    }

    /// Require each item in the complete STORE DATA field to be permitted.
    pub fn check_store_data(&self, format: StoreDataFormat, data: &[u8]) -> Result<(), Error> {
        // SAFETY: Neither borrowed input is retained by the native library.
        check(unsafe {
            ffi::TC_FFI_scp11_authorizations_store_data(span(self.system), format as u8, span(data))
        })
    }
}

/// The full SCP11 receipt.
pub type Receipt = [u8; 16];

/// Supported SCP11 point encodings, subject to the installed curve selection.
#[derive(Clone, Copy, Debug)]
#[repr(u32)]
pub enum Curve {
    /// NIST P-256, with 32-byte coordinates.
    P256 = ffi::TC_FFI_P256,
    /// NIST P-384, with 48-byte coordinates.
    P384 = ffi::TC_FFI_P384,
    /// NIST P-521, with 66-byte coordinates.
    P521 = ffi::TC_FFI_P521,
    /// Brainpool P256r1, with 32-byte coordinates.
    BrainpoolP256 = ffi::TC_FFI_BRAINPOOL_P256,
    /// Brainpool P384r1, with 48-byte coordinates.
    BrainpoolP384 = ffi::TC_FFI_BRAINPOOL_P384,
    /// Brainpool P512r1 with 64-byte coordinates.
    BrainpoolP512 = ffi::TC_FFI_BRAINPOOL_P512,
}

/// Unverified fields borrowing the original response without status bytes.
pub struct Response<'a> {
    /// Security domain public point for this exchange.
    pub sd_public: &'a [u8],
    /// Card receipt authenticating the key agreement transcript.
    pub receipt: &'a Receipt,
}

impl Curve {
    /// Required response body length in bytes, or zero if unavailable.
    pub fn response_size(self) -> usize {
        unsafe { ffi::TC_FFI_scp11_auth_response_size(self as u32) }
    }

    /// Encode the complete response without SW1/SW2 and borrow the written prefix.
    pub fn encode_response<'a>(
        self,
        point: &[u8],
        receipt: &Receipt,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let mut written = 0;
        check(unsafe {
            ffi::TC_FFI_scp11_auth_response(
                self as u32,
                span(point),
                span(receipt),
                buffer(output),
                &mut written,
            )
        })?;
        output.get(..written).ok_or(BAD_LAYOUT)
    }

    /// Parse framing only. Returned fields borrow the input.
    pub fn parse_response(self, input: &[u8]) -> Result<Response<'_>, Error> {
        let (mut offset, mut length, mut receipt) = (0, 0, 0);
        check(unsafe {
            ffi::TC_FFI_scp11_auth_response_parse(
                self as u32,
                span(input),
                &mut offset,
                &mut length,
                &mut receipt,
            )
        })?;
        Ok(Response {
            sd_public: super::parse::field(input, offset, length).ok_or(BAD_LAYOUT)?,
            receipt: input
                .get(receipt..)
                .ok_or(BAD_LAYOUT)?
                .try_into()
                .map_err(|_| Error(ffi::TC_FFI_INVALID))?,
        })
    }
}

/// Fill disjoint key storage. Clear the secret and derived bytes after use.
pub fn x963_sha256(secret: &[u8], info: &[u8], output: &mut [u8]) -> Result<(), Error> {
    check(unsafe { ffi::TC_FFI_scp11_x963_sha256(span(secret), span(info), buffer(output)) })
}

/// The local endpoint for key agreement or secure messaging.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Role {
    /// Host side of the exchange.
    Host = ffi::TC_FFI_SCP_HOST,
    /// Card side of this exchange.
    Card = ffi::TC_FFI_SCP_CARD,
}

/// Leave fields unused by this role and variant empty.
pub struct Agreement<'a> {
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
    /// SCP11 variant that determines which keys participate in agreement.
    pub variant: Variant,
    /// Local endpoint, host or card.
    pub role: Role,
    /// Local long-term private scalar.
    pub static_private: &'a [u8],
    /// Local one-use private scalar for this handshake.
    pub ephemeral_private: &'a [u8],
    /// Peer's authenticated long-term public point.
    pub peer_static: &'a [u8],
    /// Peer's ephemeral public point for this exchange.
    pub peer_ephemeral: &'a [u8],
}

impl Agreement<'_> {
    /// Write five equal-width AES keys in receipt, ENC, MAC, RMAC, DEK order.
    /// Clear the destination after use.
    pub fn derive_into(&self, info: &[u8], output: &mut [u8], work: &mut u32) -> Result<(), Error> {
        // SAFETY: Borrowed inputs outlive the call. Output and work are exclusive.
        check(unsafe {
            ffi::TC_FFI_scp11_derive_keys(
                self.curve as u32,
                self.variant as u32,
                self.role as u32,
                span(self.static_private),
                span(self.ephemeral_private),
                span(self.peer_static),
                span(self.peer_ephemeral),
                span(info),
                buffer(output),
                work,
            )
        })
    }
}

/// A borrowed command, parsed on each call to preserve the exact receipt input.
pub struct Transcript<'a> {
    curve: Curve,
    key_version: u8,
    command: &'a [u8],
}

impl<'a> Transcript<'a> {
    /// Supply the key version from APDU P1 and the original command data.
    pub fn new(curve: Curve, key_version: u8, command: &'a [u8]) -> Self {
        Self {
            curve,
            key_version,
            command,
        }
    }

    fn encode_info(
        &self,
        sin_or_group: &[u8],
        sdin: &[u8],
        output: ffi::TC_FFI_workspace,
    ) -> Result<usize, Error> {
        let mut written = 0;
        check(unsafe {
            ffi::TC_FFI_scp11_shared_info(
                self.curve as u32,
                self.key_version,
                span(self.command),
                span(sin_or_group),
                span(sdin),
                output,
                &mut written,
            )
        })?;
        Ok(written)
    }

    /// Return the exact SharedInfo length in bytes for the supplied identifiers.
    pub fn shared_info_size(&self, sin_or_group: &[u8], sdin: &[u8]) -> Result<usize, Error> {
        self.encode_info(
            sin_or_group,
            sdin,
            ffi::TC_FFI_workspace {
                data: core::ptr::null_mut(),
                capacity: 0,
            },
        )
    }

    /// Encode the selected identifiers and return the written prefix.
    pub fn shared_info<'b>(
        &self,
        sin_or_group: &[u8],
        sdin: &[u8],
        output: &'b mut [u8],
    ) -> Result<&'b [u8], Error> {
        let length = self.encode_info(sin_or_group, sdin, buffer(output))?;
        output.get(..length).ok_or(BAD_LAYOUT)
    }

    /// Compute the full receipt using the negotiated key width and the card point.
    pub fn receipt(&self, key: &[u8], point: &[u8]) -> Result<Receipt, Error> {
        let mut tag = Receipt::default();
        check(unsafe {
            ffi::TC_FFI_scp11_receipt(
                self.curve as u32,
                self.key_version,
                span(self.command),
                span(key),
                span(point),
                buffer(&mut tag),
            )
        })?;
        Ok(tag)
    }

    /// Return false for an invalid transcript or mismatched receipt.
    pub fn verify_receipt(&self, key: &[u8], response: &[u8]) -> Result<bool, Error> {
        let status = unsafe {
            ffi::TC_FFI_scp11_receipt_verify(
                self.curve as u32,
                self.key_version,
                span(self.command),
                span(key),
                span(response),
            )
        };
        match status {
            ffi::TC_FFI_OK => Ok(true),
            ffi::TC_FFI_INVALID => Ok(false),
            other => Err(Error(other)),
        }
    }
}

/// SCP11 variant negotiated with the peer.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Variant {
    /// SCP11a with mutual authentication.
    A = ffi::TC_FFI_SCP11_A,
    /// SCP11b with card authentication.
    B = ffi::TC_FFI_SCP11_B,
    /// SCP11c with mutual authentication and group support.
    C = ffi::TC_FFI_SCP11_C,
}

/// Fields for the authentication command. Borrow the public point from a
/// fresh host key pair. Supply empty slices for absent identifiers.
pub struct AuthCommand<'a> {
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
    /// SCP11 variant that determines which keys participate in agreement.
    pub variant: Variant,
    /// Version number identifying the selected key set.
    pub key_version: u8,
    /// Requested SCP11 protection level.
    pub key_usage: u8,
    /// Key length in bytes.
    pub key_length: u8,
    /// Host identifier carried in the command.
    pub host_id: &'a [u8],
    /// Certification authority key identifier for certificate selection.
    pub ca_klcc_id: &'a [u8],
    /// Encoded public point corresponding to the ephemeral scalar.
    pub ephemeral_public: &'a [u8],
}

impl AuthCommand<'_> {
    fn write(&self, output: Option<&mut [u8]>) -> Result<usize, Error> {
        let request = ffi::TC_FFI_scp11_auth_command_request {
            curve: self.curve as u32,
            variant: self.variant as u32,
            key_version: self.key_version,
            key_usage: self.key_usage,
            key_length: self.key_length,
            host_id: span(self.host_id),
            ca_klcc_id: span(self.ca_klcc_id),
            ephemeral_public: span(self.ephemeral_public),
        };
        let destination = output.map(buffer);
        let mut written = 0;
        // SAFETY: Input descriptors borrow self. A null descriptor selects
        // measurement. Otherwise the output is exclusive until return.
        check(unsafe {
            ffi::TC_FFI_scp11_auth_command(
                &request,
                destination
                    .as_ref()
                    .map_or(core::ptr::null(), core::ptr::from_ref),
                &mut written,
            )
        })?;
        Ok(written)
    }

    /// Measure the exact command body in bytes.
    pub fn encoded_size(&self) -> Result<usize, Error> {
        self.write(None)
    }

    /// Send this command body unchanged with the configured key version in P1.
    pub fn encode<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let n = self.write(Some(output))?;
        output.get(..n).ok_or(BAD_LAYOUT)
    }
}

/// Use SIN and SDIN when the command includes HostID. For SCP11c use the
/// Card Group ID in `sin_or_group`. Omit identifiers with empty slices.
#[derive(Clone, Copy)]
pub struct Settings<'a> {
    /// Secure messaging MAC width, S8 or S16.
    pub mode: Mode,
    /// Units of computation available for this operation.
    pub work_units: u32,
    /// Security domain image number or group identifier.
    pub sin_or_group: &'a [u8],
    /// Security domain identification number.
    pub sdin: &'a [u8],
}

/// Lengths in bytes after decoding the authentication command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Requirements {
    /// Key length in bytes.
    pub key_length: usize,
    /// Size of temporary storage in bytes.
    pub scratch_bytes: usize,
    /// Number of bytes required for the encoded reply.
    pub reply_bytes: usize,
}

/// Host key material. The trusted card point uses SEC 1 encoding.
/// SCP11b takes an empty host static private key.
#[derive(Clone, Copy)]
pub struct HostKeys<'a> {
    /// Trusted card key material used to authenticate the peer.
    pub trusted_card: &'a [u8],
    /// Local long-term private scalar.
    pub static_private: &'a [u8],
    /// Local one-use private scalar for this handshake.
    pub ephemeral_private: &'a [u8],
}

/// Card key material. For SCP11b leave the trusted host empty. For SCP11c
/// use the static card point and leave the ephemeral key empty. Otherwise
/// supply a fresh ephemeral private key and matching public point.
#[derive(Clone, Copy)]
pub struct CardKeys<'a> {
    /// Trusted host key material used to authenticate the peer.
    pub trusted_host: &'a [u8],
    /// Local long-term private scalar.
    pub static_private: &'a [u8],
    /// Local one-use private scalar for this handshake.
    pub ephemeral_private: &'a [u8],
    /// Card public point paired with the private key.
    pub card_public: &'a [u8],
}

/// Decide whether an authenticated command may be dispatched. The data
/// borrow lasts for this invocation. Rejection or a panic aborts the session.
pub type Authorize<'a> = Box<dyn FnMut([u8; 4], &[u8]) -> bool + 'a>;

// The native session retains both addresses. Rc keeps them stable when
// Session moves. The callback can borrow application state for its lifetime.
pub(crate) struct Policy<'a> {
    descriptor: Rc<ffi::TC_FFI_scp11_policy>,
    _context: Rc<RefCell<Authorize<'a>>>,
}

impl<'a> Policy<'a> {
    fn new(callback: Authorize<'a>) -> Self {
        let context = Rc::new(RefCell::new(callback));
        let descriptor = Rc::new(ffi::TC_FFI_scp11_policy {
            authorize: Some(authorize),
            context: Rc::as_ptr(&context).cast_mut().cast(),
        });
        Self {
            descriptor,
            _context: context,
        }
    }

    pub(crate) fn descriptor(&self) -> *const ffi::TC_FFI_scp11_policy {
        Rc::as_ptr(&self.descriptor)
    }
}

unsafe extern "C" fn authorize(
    context: *mut core::ffi::c_void,
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: *const u8,
    length: usize,
) -> i32 {
    if context.is_null() || (length != 0 && data.is_null()) || length > isize::MAX as usize {
        return ffi::TC_FFI_INVALID;
    }
    // SAFETY: Policy owns this context through native session cleanup.
    // The C callback borrows authenticated bytes only during this call.
    let cell = unsafe { &*context.cast::<RefCell<Authorize<'_>>>() };
    let body = if length == 0 {
        &[][..]
    } else {
        // SAFETY: Native command data lies within the live plaintext output.
        unsafe { core::slice::from_raw_parts(data, length) }
    };
    let Ok(mut callback) = cell.try_borrow_mut() else {
        return ffi::TC_FFI_INVALID;
    };
    super::parse::callback_status(|| callback([cla, ins, p1, p2], body), ffi::TC_FFI_INVALID)
}

impl Curve {
    /// EC workspace size and alignment in bytes, or `None` when disabled.
    pub fn ec_layout(self) -> Option<(usize, usize)> {
        // SAFETY: Both selectors are passed by value.
        let (size, alignment) = unsafe {
            (
                ffi::TC_FFI_scp11_ec_workspace_size(self as u32),
                ffi::TC_FFI_scp11_ec_workspace_alignment(self as u32),
            )
        };
        (size != 0).then_some((size, alignment))
    }
}

impl Transcript<'_> {
    fn configuration(&self, settings: Settings<'_>) -> ffi::TC_FFI_scp11_configuration {
        ffi::TC_FFI_scp11_configuration {
            curve: self.curve as u32,
            mode: settings.mode as u32,
            work_units: settings.work_units,
            key_version: self.key_version,
            sin_or_group: span(settings.sin_or_group),
            sdin: span(settings.sdin),
        }
    }

    /// Measure the scratch and reply sizes before handling any private keys.
    pub fn requirements(&self, settings: Settings<'_>) -> Result<Requirements, Error> {
        let (mut key_length, mut scratch_bytes, mut reply_bytes) = (0, 0, 0);
        // SAFETY: The command and identifiers remain live and the three
        // local outputs are distinct from the descriptors and each other.
        check(unsafe {
            ffi::TC_FFI_scp11_handshake_requirements(
                &self.configuration(settings),
                &span(self.command),
                &mut key_length,
                &mut scratch_bytes,
                &mut reply_bytes,
            )
        })?;
        Ok(Requirements {
            key_length,
            scratch_bytes,
            reply_bytes,
        })
    }

    /// Start messaging from confirmed key material and an authenticated receipt.
    /// The returned session owns its key copies and any card authorization callback.
    pub fn messaging<'a>(
        &self,
        role: Role,
        mode: Mode,
        material: &[u8],
        receipt: &Receipt,
        authorize: Option<Authorize<'a>>,
    ) -> Result<Session<'a>, Error> {
        if !matches!(material.len(), 80 | 120 | 160) {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        let mut session = Session::new(
            Protocol::Scp11,
            material.len() / 5,
            authorize.map(Policy::new),
        )?;
        // SAFETY: The session owns disjoint storage and retains only its own policy descriptor.
        check(unsafe {
            ffi::TC_FFI_scp11_messaging_init(
                &session.workspace(),
                self.curve as u32,
                self.key_version,
                span(self.command),
                role as u32,
                mode as u32,
                span(material),
                span(receipt),
                session.policy(),
            )
        })?;
        Ok(session)
    }

    fn allocate<'a>(
        &self,
        settings: Settings<'_>,
        policy: Option<Authorize<'a>>,
    ) -> Result<(Session<'a>, Storage, Storage), Error> {
        let sizes = self.requirements(settings)?;
        let (bytes, alignment) = self
            .curve
            .ec_layout()
            .ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        Ok((
            Session::new(Protocol::Scp11, sizes.key_length, policy.map(Policy::new))?,
            Storage::new(bytes, alignment)?,
            Storage::new(sizes.scratch_bytes, 1)?,
        ))
    }

    /// Check receipt and status against the exact sent command before returning
    /// an active host. The native handshake wipes EC and scratch storage.
    pub fn host_confirm(
        &self,
        settings: Settings<'_>,
        keys: HostKeys<'_>,
        response: &[u8],
        status_word: u16,
    ) -> Result<Session<'static>, Error> {
        let (mut session, mut ec, mut scratch) = self.allocate(settings, None)?;
        let request = ffi::TC_FFI_scp11_host_request {
            status_word,
            command: span(self.command),
            response: span(response),
            trusted_card: span(keys.trusted_card),
            static_private: span(keys.static_private),
            ephemeral_private: span(keys.ephemeral_private),
        };
        // SAFETY: Each allocation is exclusive and aligned. Input borrows
        // end after the synchronous handshake. Failure drops the session.
        check(unsafe {
            ffi::TC_FFI_scp11_host_confirm(
                &session.workspace(),
                &buffer(ec.as_mut_slice()),
                &self.configuration(settings),
                &request,
                &buffer(scratch.as_mut_slice()),
            )
        })?;
        Ok(session)
    }

    /// Prepare the provisional card endpoint. Send only the returned response
    /// prefix with status 9000. Authenticate the first protected command before
    /// dispatch. SCP11c requires a callback to enforce transaction state.
    pub fn card_reply<'a>(
        &self,
        settings: Settings<'_>,
        keys: CardKeys<'_>,
        authorize: Option<Authorize<'a>>,
        output: &mut [u8],
    ) -> Result<(Session<'a>, usize), Error> {
        let (mut session, mut ec, mut scratch) = self.allocate(settings, authorize)?;
        let request = ffi::TC_FFI_scp11_card_request {
            command: span(self.command),
            trusted_host: span(keys.trusted_host),
            static_private: span(keys.static_private),
            ephemeral_private: span(keys.ephemeral_private),
            card_public: span(keys.card_public),
        };
        let mut written = 0;
        // SAFETY: The native session retains only the callback descriptor and
        // context owned by session. All writable storage is disjoint and aligned.
        check(unsafe {
            ffi::TC_FFI_scp11_card_reply(
                &session.workspace(),
                &buffer(ec.as_mut_slice()),
                &self.configuration(settings),
                &request,
                session.policy(),
                &buffer(scratch.as_mut_slice()),
                &buffer(output),
                &mut written,
            )
        })?;
        Ok((session, written))
    }
}
