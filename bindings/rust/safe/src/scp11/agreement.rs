// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

use super::{Curve, HandshakeWorkspace, KeyWidth, Variant};
use crate::{buffer, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Local endpoint for the two SCP11 key-agreement operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgreementRole {
    #[cfg(tc_capability = "scp11-host-core")]
    /// Host side of the exchange.
    Host,
    #[cfg(tc_capability = "scp11-card-core")]
    /// Card side of this exchange.
    Card,
}

/// Inputs for standalone key derivation. Supply trusted peer points and the exact
/// SharedInfo encoding for the negotiated variant, usage, width and identifiers.
/// Use the handshake API when establishing a secure channel.
pub struct KeyAgreement<'a> {
    /// Local endpoint for the key agreement.
    pub role: AgreementRole,
    /// SCP11 variant that determines which keys participate in agreement.
    pub variant: Variant,
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
    /// Required except on the SCP11b host.
    pub local_static_private: Option<&'a [u8]>,
    /// Required except on the SCP11c card.
    pub local_ephemeral_private: Option<&'a [u8]>,
    /// Uncompressed SEC 1 point. Omit on the SCP11b card.
    pub peer_static_public: Option<&'a [u8]>,
    /// Uncompressed SEC 1 point. Omit on the SCP11c host.
    pub peer_ephemeral_public: Option<&'a [u8]>,
    /// Context bytes bound into the shared secret derivation.
    pub shared_info: &'a [u8],
}

impl KeyAgreement<'_> {
    /// Two curve coordinates in bytes. Derivation checks the enabled SCP11 profile.
    pub fn scratch_bytes(&self) -> Result<usize, Error> {
        // SAFETY: The public sizing query has no pointer inputs.
        match unsafe { sys::TC_EC_coordinate_bytes(self.curve as sys::TC_EC_curve) } {
            0 => Err(Error::Unsupported),
            width => Ok(2 * width),
        }
    }

    /// Derive five keys into [KeyWidth::handshake_bytes] bytes of caller storage.
    /// Size the temporary secrets with [Self::scratch_bytes]. The native operation
    /// wipes scratch after ECDH. Authenticate the peer and receipt separately.
    pub fn derive<'keys>(
        &self,
        width: KeyWidth,
        storage: &'keys mut [u8],
        workspace: &mut HandshakeWorkspace<'_>,
    ) -> Result<SessionKeys<'keys>, Error> {
        let request = sys::TC_SCP11_key_agreement_request {
            variant: self.variant as sys::TC_SCP11_variant,
            role: match self.role {
                #[cfg(tc_capability = "scp11-host-core")]
                AgreementRole::Host => sys::TC_SCP_role_TC_SCP_ROLE_HOST,
                #[cfg(tc_capability = "scp11-card-core")]
                AgreementRole::Card => sys::TC_SCP_role_TC_SCP_ROLE_CARD,
            },
            curve: self.curve as sys::TC_EC_curve,
            local_static_private: span(self.local_static_private.unwrap_or_default()),
            local_ephemeral_private: span(self.local_ephemeral_private.unwrap_or_default()),
            peer_static_public: span(self.peer_static_public.unwrap_or_default()),
            peer_ephemeral_public: span(self.peer_ephemeral_public.unwrap_or_default()),
            shared_info: span(self.shared_info),
        };
        let mut keys = SessionKeys::new(width, storage)?;
        // SAFETY: The request borrows readable input for this call. The five key
        // slices, workspace, work budget and scratch are disjoint mutable borrows.
        status(unsafe {
            sys::TC_SCP11_session_keys_derive(
                &request,
                &mut keys.native(),
                workspace.ec.native_ptr(),
                &mut workspace.budget.0,
                buffer(workspace.scratch),
            )
        })?;
        Ok(keys)
    }
}

/// Five provisional SCP11 keys in caller storage. Dropping the guard wipes them.
/// Standalone derivation provides no receipt or certificate validation.
pub struct SessionKeys<'a> {
    receipt: &'a mut [u8],
    encryption: &'a mut [u8],
    command_mac: &'a mut [u8],
    response_mac: &'a mut [u8],
    data_encryption: &'a mut [u8],
}

impl<'a> SessionKeys<'a> {
    pub(super) fn new(width: KeyWidth, storage: &'a mut [u8]) -> Result<Self, Error> {
        let storage = storage
            .get_mut(..width.handshake_bytes())
            .ok_or(Error::Limit)?;
        let (receipt, rest) = storage.split_at_mut(width.bytes());
        let (encryption, rest) = rest.split_at_mut(width.bytes());
        let (command_mac, rest) = rest.split_at_mut(width.bytes());
        let (response_mac, data_encryption) = rest.split_at_mut(width.bytes());
        let mut native = MaybeUninit::uninit();
        // SAFETY: Initialization checks the configured width and clears exactly
        // five disjoint slices. Retain Rust borrows between native calls.
        status(unsafe {
            sys::TC_SCP11_session_keys_init(
                native.as_mut_ptr(),
                buffer(receipt),
                buffer(encryption),
                buffer(command_mac),
                buffer(response_mac),
                buffer(data_encryption),
            )
        })?;
        Ok(Self {
            receipt,
            encryption,
            command_mac,
            response_mac,
            data_encryption,
        })
    }

    pub(super) fn native(&mut self) -> sys::TC_SCP11_session_keys {
        sys::TC_SCP11_session_keys {
            key_length: self.receipt.len(),
            receipt: buffer(self.receipt),
            encryption: buffer(self.encryption),
            command_mac: buffer(self.command_mac),
            response_mac: buffer(self.response_mac),
            data_encryption: buffer(self.data_encryption),
        }
    }

    /// Short-lived receipt key for the authentication transcript.
    pub fn receipt_key(&self) -> &[u8] {
        self.receipt
    }
    /// S-ENC for command and response encryption.
    pub fn encryption_key(&self) -> &[u8] {
        self.encryption
    }
    /// S-MAC for command authentication.
    pub fn command_mac_key(&self) -> &[u8] {
        self.command_mac
    }
    /// S-RMAC for response authentication.
    pub fn response_mac_key(&self) -> &[u8] {
        self.response_mac
    }
    /// S-DEK for data encryption.
    pub fn data_encryption_key(&self) -> &[u8] {
        self.data_encryption
    }
}

impl Drop for SessionKeys<'_> {
    fn drop(&mut self) {
        // SAFETY: All five original key slices remain exclusively borrowed.
        unsafe { sys::TC_SCP11_session_keys_clear(&mut self.native()) };
    }
}
