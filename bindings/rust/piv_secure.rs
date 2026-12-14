// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Key confirmation and protected PIV discovery on an application-selected link.
use super::{
    drbg::fill_entropy,
    ffi::{self, constants},
    parse::{check, span, workspace, Error, ParseLimits, BAD_LAYOUT},
    piv_link::Link,
    piv_objects::ObjectProfile,
    piv_sm::{PeerResponse, Suite},
};

/// Discovery policy from the selected application. Check secured before relying on it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Discovery {
    /// Application identifier returned by the card.
    pub aid: [u8; 11],
    /// PIN usage policy advertised by the card.
    pub policy: u8,
    /// Preferred PIN reference advertised by the application.
    pub preference: u8,
    /// Whether secure messaging protected this exchange.
    pub secured: bool,
}

/// How the virtual contact interface was established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VciMode {
    /// Establish virtual contact using the pairing code.
    Paired,
    /// Establish virtual contact when the card permits it without pairing.
    WithoutPairing,
}

impl<F: FnMut(&[u8], &mut [u8]) -> Option<usize>> Link<F> {
    /// Send the host point. Supply fresh cryptographic randomness. The
    /// returned fields borrow output. The link retains its own copy.
    pub fn sm_key_request<'a, E: FnMut(&mut [u8]) -> bool>(
        &mut self,
        suite: Suite,
        host_id: &[u8; 8],
        entropy: &mut E,
        output: &'a mut [u8; ffi::TC_FFI_PIV_PEER_BYTES as usize],
    ) -> Result<PeerResponse<'a>, Error> {
        let source = ffi::TC_FFI_entropy {
            fill: Some(fill_entropy::<E>),
            context: core::ptr::from_mut(entropy).cast(),
        };
        let mut written = 0;
        // SAFETY: Both callbacks and all disjoint buffers live through the call.
        check(unsafe {
            ffi::TC_FFI_piv_sm_key_request(
                &self.native(),
                suite as u32,
                span(host_id),
                &source,
                workspace(output),
                &mut written,
            )
        })?;
        let tag = match suite {
            Suite::Cs2 => 17,
            Suite::Cs7 => 25,
        };
        Ok(PeerResponse {
            card_control: output[0],
            nonce: &output[1..tag],
            cryptogram: output[tag..tag + 16].try_into().map_err(|_| BAD_LAYOUT)?,
            certificate: output.get(tag + 16..written).ok_or(BAD_LAYOUT)?,
        })
    }

    /// Confirm the retained response under a validated DER content signer.
    pub fn sm_authenticate_response(
        &mut self,
        signer: &[u8],
        intermediate: Option<&[u8]>,
        expected_uuid: Option<&[u8; 16]>,
        limits: &mut ParseLimits,
    ) -> Result<(), Error> {
        // SAFETY: Inputs are borrowed for this call. Work and link have separate owners.
        check(unsafe {
            ffi::TC_FFI_piv_sm_authenticate_response(
                &self.native(),
                span(signer),
                span(intermediate.unwrap_or_default()),
                span(expected_uuid.map_or(&[], |id| id.as_slice())),
                limits.native(),
                &mut limits.work,
            )
        })
    }

    /// Protect subsequent commands after confirming the card key.
    pub fn secure(&mut self) -> Result<(), Error> {
        // SAFETY: The link exclusively owns the session and scratch space.
        check(unsafe { ffi::TC_FFI_piv_link_secure(&self.native()) })
    }

    /// End the session and explicitly return to plain commands.
    pub fn unsecure(&mut self) -> Result<(), Error> {
        // SAFETY: The link exclusively owns the session and scratch space.
        check(unsafe { ffi::TC_FFI_piv_link_unsecure(&self.native()) })
    }

    /// Compare the complete card CVC with the authenticated peer.
    pub fn sm_peer_matches(&mut self, certificate: &[u8]) -> Result<bool, Error> {
        // SAFETY: The link is exclusive and the certificate is borrowed only for this check.
        match unsafe { ffi::TC_FFI_piv_link_sm_peer_matches(&self.native(), span(certificate)) } {
            ffi::TC_FFI_OK => Ok(true),
            ffi::TC_FFI_INVALID => Ok(false),
            status => Err(Error(status)),
        }
    }

    /// Read the selected application's policy and keep it for this session only.
    pub fn discovery_get(&mut self, profile: ObjectProfile) -> Result<Discovery, Error> {
        let mut bytes = [0; ffi::TC_FFI_PIV_POLICY_BYTES as usize];
        // SAFETY: The output lives through the call and is disjoint from the link.
        check(unsafe {
            ffi::TC_FFI_piv_discovery_get(&self.native(), profile as u32, workspace(&mut bytes))
        })?;
        Ok(Discovery {
            aid: bytes[..11].try_into().map_err(|_| BAD_LAYOUT)?,
            policy: bytes[11],
            preference: bytes[12],
            secured: bytes[13] != 0,
        })
    }

    /// Use this session's secured Discovery policy. Supply eight digits if required.
    pub fn vci_establish(&mut self, pairing_code: Option<&[u8; 8]>) -> Result<VciMode, Error> {
        let mut mode = 0;
        // SAFETY: The code is borrowed during the call. The output is a disjoint local.
        check(unsafe {
            ffi::TC_FFI_piv_vci_establish(
                &self.native(),
                span(pairing_code.map_or(&[], |code| code.as_slice())),
                &mut mode,
            )
        })?;
        match mode as i32 {
            constants::PIV_VCI_PAIRED => Ok(VciMode::Paired),
            constants::PIV_VCI_WITHOUT_PAIRING => Ok(VciMode::WithoutPairing),
            _ => Err(BAD_LAYOUT),
        }
    }
}
