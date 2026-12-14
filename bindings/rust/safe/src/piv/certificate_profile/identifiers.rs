// SPDX-License-Identifier: GPL-2.0-or-later
//! Standalone GeneralNames parsing and comparison with a CHUID.

use super::{Identifiers, Profile};
use crate::{
    span, status,
    tlv::{Frames, Limits},
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Select the slot and identifier requirements at the application boundary.
#[derive(Clone, Copy, Debug)]
pub enum IdentifierRules<'a> {
    /// Strict 9E card profile. TWIC NEXGEN requires a FASC-N-derived UUID.
    CardAuthentication(Profile),
    /// PIV 9A requires a UUID matching the authenticated CHUID GUID.
    PivAuthentication {
        /// Card GUID to match against the certificate identity.
        card_guid: &'a [u8; 16],
    },
    /// TWIC Legacy 9E reader policy permits an absent UUID.
    #[cfg(tc_capability = "twic-certificate-profile")]
    TwicLegacyCardReader,
    /// TWIC NEXGEN 9E reader policy checks a UUID when present.
    #[cfg(tc_capability = "twic-certificate-profile")]
    TwicNexgenCardReader,
    /// TWIC 9A reader policy checks a present UUID against the CHUID GUID.
    #[cfg(tc_capability = "twic-certificate-profile")]
    TwicAuthenticationReader {
        /// Card GUID to match against the certificate identity.
        card_guid: &'a [u8; 16],
    },
}

/// Identifiers borrowed from a GeneralNames value, with their matching policy.
#[derive(Debug)]
pub struct SubjectAltName<'a> {
    identifiers: Identifiers<'a>,
    #[cfg(tc_capability = "twic-certificate-profile")]
    twic_reader: bool,
}

impl<'a> SubjectAltName<'a> {
    /// Parse the inner DER GeneralNames sequence of a subjectAltName extension.
    /// Frames are reusable on return. Failure may consume work.
    /// Authenticate the certificate and check key purpose separately.
    pub fn read<const N: usize>(
        encoded: &'a [u8],
        rules: IdentifierRules<'_>,
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        let names = span(encoded);
        let limits = &limits.into();
        let frames = frames.native();
        let mut output = MaybeUninit::uninit();
        let out = output.as_mut_ptr();
        // SAFETY: Every reader borrows only the SAN and initializes the record on success.
        status(unsafe {
            match rules {
                IdentifierRules::CardAuthentication(profile) => sys::TC_PIV_card_identifiers_read(
                    names,
                    profile.native(),
                    limits,
                    frames,
                    work,
                    out,
                ),
                IdentifierRules::PivAuthentication { card_guid } => {
                    sys::TC_PIV_authentication_identifiers_read(
                        names,
                        span(card_guid),
                        limits,
                        frames,
                        work,
                        out,
                    )
                }
                #[cfg(tc_capability = "twic-certificate-profile")]
                IdentifierRules::TwicLegacyCardReader | IdentifierRules::TwicNexgenCardReader => {
                    let profile = if matches!(rules, IdentifierRules::TwicLegacyCardReader) {
                        Profile::TwicLegacy
                    } else {
                        Profile::TwicNexgen
                    };
                    sys::TC_TWIC_card_identifiers_read(
                        names,
                        profile.native(),
                        limits,
                        frames,
                        work,
                        out,
                    )
                }
                #[cfg(tc_capability = "twic-certificate-profile")]
                IdentifierRules::TwicAuthenticationReader { card_guid } => {
                    sys::TC_TWIC_authentication_identifiers_read(
                        names,
                        span(card_guid),
                        limits,
                        frames,
                        work,
                        out,
                    )
                }
            }
        })?;
        Ok(Self {
            // SAFETY: The successful reader initialized the identifiers from the borrowed encoding.
            identifiers: Identifiers::from_native(encoded, unsafe { output.assume_init() })?,
            #[cfg(tc_capability = "twic-certificate-profile")]
            twic_reader: matches!(
                rules,
                IdentifierRules::TwicLegacyCardReader
                    | IdentifierRules::TwicNexgenCardReader
                    | IdentifierRules::TwicAuthenticationReader { .. }
            ),
        })
    }

    /// Return the original fields including the encoded FASC-N OID.
    pub const fn identifiers(&self) -> Identifiers<'a> {
        self.identifiers
    }

    /// Compare with an authenticated CHUID using the rules selected at read time.
    /// TWIC readers require the full FASC-N and compare any present card UUID.
    /// A mismatch returns `Ok(false)`. Work exhaustion returns an error.
    pub fn matches_chuid(
        &self,
        fascn: &[u8; 25],
        guid: &[u8; 16],
        work: &mut usize,
    ) -> Result<bool, Error> {
        let compare = sys::TC_PIV_card_identifiers_match;
        #[cfg(tc_capability = "twic-certificate-profile")]
        let compare = if self.twic_reader {
            sys::TC_TWIC_card_identifiers_match
        } else {
            compare
        };
        let mut matched = 0;
        // SAFETY: Both identifier sets remain readable and the comparison flag is local.
        status(unsafe {
            compare(
                &self.identifiers.native(),
                span(fascn),
                span(guid),
                work,
                &mut matched,
            )
        })?;
        Ok(matched != 0)
    }
}
