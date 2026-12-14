// SPDX-License-Identifier: GPL-2.0-or-later
//! Standalone SCP01 operations for callers that manage their own handshake.

use super::{buffer, span, status, sys, Error, Workspace};

/// Check the provisioned implementation option before starting a handshake.
pub fn check_implementation(option: u8) -> Result<(), Error> {
    // SAFETY: The native checker accepts any option byte by value.
    status(unsafe { sys::TC_SCP01_implementation_check(option) })
}

key_storage!(TC_SCP01_session_keys, TC_SCP01_session_keys_clear);

/// Read-only views of the keys held by [`KeyStorage`].
pub struct SessionKeys<'a> {
    /// Encryption key for the selected protocol.
    pub encryption: &'a [u8; 16],
    /// Session key for authenticating commands.
    pub command_mac: &'a [u8; 16],
}

impl KeyStorage {
    /// Derive S-ENC and S-MAC. Only the key storage remains borrowed on success.
    pub fn derive(
        &mut self,
        workspace: &mut Workspace,
        encryption: &[u8; 16],
        mac: &[u8; 16],
        challenges: Challenges<'_>,
    ) -> Result<SessionKeys<'_>, Error> {
        // SAFETY: Scratch and key output are exclusive, with disjoint fixed-size challenges.
        status(unsafe {
            sys::TC_SCP01_session_keys_derive(
                &mut workspace.0,
                span(encryption),
                span(mac),
                span(challenges.host),
                span(challenges.card),
                &mut self.0,
            )
        })?;
        Ok(SessionKeys {
            encryption: &self.0.encryption,
            command_mac: &self.0.command_mac,
        })
    }
}

/// The challenges exchanged during INITIALIZE UPDATE. Use S-ENC for all proofs.
#[derive(Clone, Copy)]
pub struct Challenges<'a> {
    /// Host challenge bytes for this exchange.
    pub host: &'a [u8; 8],
    /// Card challenge bytes for this exchange.
    pub card: &'a [u8; 8],
}

impl Challenges<'_> {
    #[cfg(tc_capability = "scp01-host")]
    cryptograms!(
        host_cryptogram => TC_SCP01_host_cryptogram,
        verify_card_cryptogram => TC_SCP01_card_cryptogram_verify,
        host, card
    );

    #[cfg(tc_capability = "scp01-card")]
    cryptograms!(
        card_cryptogram => TC_SCP01_card_cryptogram,
        verify_host_cryptogram => TC_SCP01_host_cryptogram_verify,
        host, card
    );
}
