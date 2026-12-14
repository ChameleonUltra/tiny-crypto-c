// SPDX-License-Identifier: GPL-2.0-or-later
//! Standalone authentication fields. Use the handshake for peer authentication.

use super::{Curve, Mode};
use crate::{borrowed_span, buffer, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Options advertised in the last one or two protocol OID octets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Implementation {
    /// Decoded A, B and C support bits in positions 0 through 2.
    pub variants: u8,
    /// Decoded TC_SCP11 capability bits from the native interface.
    pub capabilities: u8,
    /// Secure messaging MAC width, S8 or S16.
    pub mode: Mode,
}

impl Implementation {
    /// Parse just the implementation option octets.
    pub fn parse(encoded: &[u8]) -> Result<Self, Error> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: raw is separate from the input and initialized on success.
        status(unsafe { sys::TC_SCP11_implementation_parse(span(encoded), raw.as_mut_ptr()) })?;
        // SAFETY: parsing succeeded.
        let raw = unsafe { raw.assume_init() };
        let mode = match raw.mode {
            sys::TC_SCP03_mode_TC_SCP03_S8 => Mode::S8,
            sys::TC_SCP03_mode_TC_SCP03_S16 => Mode::S16,
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            variants: raw.variants,
            capabilities: raw.capabilities,
            mode,
        })
    }
}

/// Borrowed response fields, excluding the APDU status word.
pub struct AuthenticationResponse<'a> {
    /// Uncompressed SD public point, static for SCP11c and ephemeral for a/b.
    pub sd_public: &'a [u8],
    /// Card receipt authenticating the key agreement transcript.
    pub receipt: &'a [u8; 16],
}

impl<'a> AuthenticationResponse<'a> {
    /// Required response bytes for an enabled curve.
    pub fn encoded_size(curve: Curve) -> Option<usize> {
        // SAFETY: Curve has the native discriminants.
        match unsafe { sys::TC_SCP11_auth_response_size(curve as sys::TC_EC_curve) } {
            0 => None,
            size => Some(size),
        }
    }

    /// Return the encoded prefix. On failure the output stays unchanged.
    pub fn encode<'out>(&self, curve: Curve, out: &'out mut [u8]) -> Result<&'out [u8], Error> {
        let mut written = 0;
        // SAFETY: out and written are exclusive and disjoint from both inputs.
        status(unsafe {
            sys::TC_SCP11_auth_response_data(
                curve as sys::TC_EC_curve,
                span(self.sd_public),
                span(self.receipt),
                buffer(out),
                &mut written,
            )
        })?;
        out.get(..written).ok_or(Error::NativeFailure)
    }

    /// Parse the wire format. Validate the point and authenticate the receipt before use.
    pub fn parse(curve: Curve, input: &'a [u8]) -> Result<Self, Error> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: raw is a separate output and input lives for the returned borrows.
        status(unsafe {
            sys::TC_SCP11_auth_response_parse(
                curve as sys::TC_EC_curve,
                span(input),
                raw.as_mut_ptr(),
            )
        })?;
        // SAFETY: the parser initialized both spans on success.
        let raw = unsafe { raw.assume_init() };
        Ok(Self {
            sd_public: borrowed_span(input, raw.sd_public)?,
            receipt: borrowed_span(input, raw.receipt)?
                .try_into()
                .map_err(|_| Error::NativeFailure)?,
        })
    }
}

/// Derive exactly the requested number of bytes under SCP11 v1.4 section 3.1.2.
/// The caller owns and clears both the shared secret and derived key material.
pub fn x963_sha256(secret: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    // SAFETY: the exclusive output cannot overlap either input.
    status(unsafe { sys::TC_SCP11_x963_sha256(span(secret), span(info), buffer(out)) })
}

/// Receipt transcript. Preserve the command's exact A6 object and uncompressed points.
pub struct ReceiptInput<'a> {
    /// Control reference template used in the transcript.
    pub crt: &'a [u8],
    /// Off-card entity public point for this exchange.
    pub oce_public: &'a [u8],
    /// Security domain public point for this exchange.
    pub sd_public: &'a [u8],
}
impl ReceiptInput<'_> {
    /// Compute the full receipt with the handshake receipt key.
    pub fn receipt(&self, key: &[u8]) -> Result<[u8; 16], Error> {
        let mut out = [0; 16];
        // SAFETY: local output is separate from the borrowed transcript and key.
        status(unsafe {
            sys::TC_SCP11_receipt(
                span(key),
                span(self.crt),
                span(self.oce_public),
                span(self.sd_public),
                buffer(&mut out),
            )
        })?;
        Ok(out)
    }

    /// Verify all 16 receipt bytes with the native verifier.
    pub fn verify(&self, key: &[u8], receipt: &[u8; 16]) -> Result<(), Error> {
        // SAFETY: all spans remain readable through the call.
        status(unsafe {
            sys::TC_SCP11_receipt_verify(
                span(key),
                span(self.crt),
                span(self.oce_public),
                span(self.sd_public),
                span(receipt),
            )
        })
    }
}
