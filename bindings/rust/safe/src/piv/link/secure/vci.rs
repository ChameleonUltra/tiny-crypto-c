// SPDX-License-Identifier: GPL-2.0-or-later
use super::{CardError, ProtectedLink, Transport};
use crate::{span, Error};
use core::{marker::PhantomData, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

/// Response scratch for the protected Discovery Object.
pub const DISCOVERY_RESPONSE_BYTES: usize =
    sys::tc_rust_piv_vci_sizes_TC_RUST_PIV_VCI_DISCOVERY_RESPONSE as usize;

/// The card's authenticated virtual contact interface policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VciPolicy {
    /// Virtual contact cannot be established.
    Unavailable,
    /// The card requires a pairing code before virtual contact.
    PairingRequired,
    /// Establish virtual contact when the card permits it without pairing.
    WithoutPairing,
}

/// How the virtual contact interface was opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VciMode {
    /// Establish virtual contact using the pairing code.
    Paired,
    /// Establish virtual contact when the card permits it without pairing.
    WithoutPairing,
}

/// Discovery Object read under the currently bound secure messaging session.
///
/// Holds the response buffer and protected link until it is dropped.
///
/// ```compile_fail,E0506
/// use tiny_crypto_rust::piv::{secure::{ProtectedLink, DISCOVERY_RESPONSE_BYTES}, Transport};
///
/// fn overwrite<T: Transport>(link: &mut ProtectedLink<'_, '_, T>) {
///     let mut scratch = [0; DISCOVERY_RESPONSE_BYTES];
///     let discovery = link.read_vci_discovery(&mut scratch).unwrap();
///     scratch[0] = 0;
///     let _ = discovery.policy();
/// }
/// ```
pub struct VciDiscovery<'read, 'secure, 'link, T: Transport> {
    protected: &'read mut ProtectedLink<'secure, 'link, T>,
    discovery: sys::TC_PIV_discovery,
    response: PhantomData<&'read mut [u8]>,
}

impl<'secure, 'link, T: Transport> ProtectedLink<'secure, 'link, T> {
    /// Read the PIV Discovery Object under secure messaging.
    ///
    /// Supply at least [DISCOVERY_RESPONSE_BYTES] bytes of response scratch.
    /// The same session must remain bound while using the result.
    /// A transport failure clears the response and ends the session.
    pub fn read_vci_discovery<'read>(
        &'read mut self,
        response: &'read mut [u8],
    ) -> Result<VciDiscovery<'read, 'secure, 'link, T>, CardError> {
        self.require_ready()?;
        if response.len() < DISCOVERY_RESPONSE_BYTES {
            return Err(Error::Limit.into());
        }
        let mut discovery = MaybeUninit::uninit();
        let out = discovery.as_mut_ptr();
        let mut state = MaybeUninit::uninit();
        let state = state.as_mut_ptr();
        let profile = sys::TC_PIV_discovery_profile_TC_PIV_DISCOVERY_PIV;
        let (data, capacity) = (response.as_mut_ptr(), response.len());
        self.link.drive(
            // SAFETY: The discovery buffer and output remain exclusively lent through completion.
            |link, exchange, send| unsafe {
                sys::tc_piv_discovery_begin(
                    link,
                    profile,
                    sys::TC_buffer { data, capacity },
                    out,
                    state,
                    exchange,
                    send,
                )
            },
            // SAFETY: The driver has finished writing and the original discovery storage remains live.
            |link, outcome| unsafe {
                let (result, answer) = super::super::raw_answer(&outcome);
                sys::tc_piv_discovery_finish(
                    link,
                    profile,
                    sys::TC_buffer { data, capacity },
                    out,
                    state,
                    result,
                    answer,
                )
            },
        )?;
        // The descriptor borrows the response scratch for 'read.
        Ok(VciDiscovery {
            protected: self,
            // SAFETY: Successful discovery initialized this descriptor with spans into the held response.
            discovery: unsafe { discovery.assume_init() },
            response: PhantomData,
        })
    }
}

impl<T: Transport> VciDiscovery<'_, '_, '_, T> {
    /// Return the pairing requirement from the discovery object.
    pub fn policy(&self) -> VciPolicy {
        let policy = u32::from(self.discovery.policy);
        if policy & sys::TC_PIV_POLICY_VCI == 0 {
            VciPolicy::Unavailable
        } else if policy & sys::TC_PIV_POLICY_VCI_WITHOUT_PAIRING != 0 {
            VciPolicy::WithoutPairing
        } else {
            VciPolicy::PairingRequired
        }
    }

    /// Open the VCI. Supply exactly eight ASCII digits if policy requires pairing.
    ///
    /// An inner `6300` clears the VCI and keeps the session ready for a caller
    /// retry. A secure messaging failure ends the session. The library wipes
    /// its own pairing-code copies. The caller owns and clears the input code.
    pub fn establish(&mut self, pairing_code: Option<&[u8; 8]>) -> Result<VciMode, CardError> {
        self.protected.require_ready()?;
        let mut mode = MaybeUninit::uninit();
        let out = mode.as_mut_ptr();
        let code: &[u8] = pairing_code.map_or(&[], |digits| digits.as_slice());
        let mut needs_pairing = 0;
        let link = &mut self.protected.link;
        // SAFETY: The discovery response stays borrowed and mode has a dedicated output slot.
        let result = unsafe {
            sys::tc_piv_vci_prepare(
                link.workspace.0.as_mut_ptr(),
                &self.discovery,
                span(code),
                out,
                &mut needs_pairing,
            )
        };
        link.check(result)?;
        if needs_pairing != 0 {
            let mut state = MaybeUninit::uninit();
            let state = state.as_mut_ptr();
            link.drive(
                // SAFETY: The pairing state and immutable code live through the exchange.
                |link, exchange, send| unsafe {
                    sys::tc_piv_pairing_begin(link, span(code), state, exchange, send)
                },
                // SAFETY: The completed exchange and the original pairing state are still live.
                |link, outcome| unsafe {
                    let (result, answer) = super::super::raw_answer(&outcome);
                    sys::tc_piv_pairing_finish(link, out, state, result, answer)
                },
            )?;
        }
        // SAFETY: Either preparation or successful pairing wrote the selected mode.
        match unsafe { mode.assume_init() } {
            sys::TC_PIV_vci_mode_TC_PIV_VCI_PAIRED => Ok(VciMode::Paired),
            sys::TC_PIV_vci_mode_TC_PIV_VCI_WITHOUT_PAIRING => Ok(VciMode::WithoutPairing),
            _ => Err(Error::NativeFailure.into()),
        }
    }
}
