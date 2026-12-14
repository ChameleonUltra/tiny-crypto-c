// SPDX-License-Identifier: GPL-2.0-or-later
//! Standalone SCP02 operations for explicit initiation.

use super::{buffer, span, status, sys, Error, Workspace};

/// Check the provisioned implementation option before starting a handshake.
pub fn check_implementation(option: u8) -> Result<(), Error> {
    // SAFETY: The native checker accepts any option byte by value.
    status(unsafe { sys::TC_SCP02_implementation_check(option) })
}

key_storage!(TC_SCP02_session_keys, TC_SCP02_session_keys_clear);

/// Read-only views of the keys held by [`KeyStorage`].
pub struct SessionKeys<'a> {
    /// Encryption key for the selected protocol.
    pub encryption: &'a [u8; 16],
    /// Session key for authenticating commands.
    pub command_mac: &'a [u8; 16],
    /// Session key for authenticating responses.
    pub response_mac: &'a [u8; 16],
    /// Data encryption key for protected payloads.
    pub data_encryption: &'a [u8; 16],
}

impl KeyStorage {
    /// Derive explicit-initiation keys using the two counter bytes in wire order.
    /// Only the key storage remains borrowed on success.
    pub fn derive(
        &mut self,
        workspace: &mut Workspace,
        encryption: &[u8; 16],
        mac: &[u8; 16],
        data_encryption: &[u8; 16],
        sequence_counter: &[u8; 2],
    ) -> Result<SessionKeys<'_>, Error> {
        // SAFETY: The two-byte counter and keys remain readable while C fills separate storage.
        status(unsafe {
            sys::TC_SCP02_session_keys_derive(
                &mut workspace.0,
                span(encryption),
                span(mac),
                span(data_encryption),
                span(sequence_counter),
                &mut self.0,
            )
        })?;
        Ok(SessionKeys {
            encryption: &self.0.encryption,
            command_mac: &self.0.command_mac,
            response_mac: &self.0.response_mac,
            data_encryption: &self.0.data_encryption,
        })
    }
}

/// INITIALIZE UPDATE inputs. Use the same sequence counter as in derivation
/// and supply S-ENC for all proofs.
#[derive(Clone, Copy)]
pub struct Challenges<'a> {
    /// Host challenge bytes for this exchange.
    pub host: &'a [u8; 8],
    /// Card sequence counter used to derive the session keys.
    pub sequence_counter: &'a [u8; 2],
    /// Card challenge bytes for this exchange.
    pub card: &'a [u8; 6],
}

impl Challenges<'_> {
    #[cfg(tc_capability = "scp02-host")]
    cryptograms!(
        host_cryptogram => TC_SCP02_host_cryptogram,
        verify_card_cryptogram => TC_SCP02_card_cryptogram_verify,
        host, sequence_counter, card
    );

    #[cfg(tc_capability = "scp02-card")]
    cryptograms!(
        card_cryptogram => TC_SCP02_card_cryptogram,
        verify_host_cryptogram => TC_SCP02_host_cryptogram_verify,
        host, sequence_counter, card
    );
}
