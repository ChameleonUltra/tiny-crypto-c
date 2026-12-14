// SPDX-License-Identifier: GPL-2.0-or-later
//! PIV and TWIC application properties, card commands, status words and PIV card objects.
//!
//! Select individual operations in a TOML build profile.
//! The caller supplies the transport, command scratch and response storage.
//! An application or object returned by a command borrows its response buffer.

#[cfg(tc_piv_application)]
mod application;
#[cfg(tc_piv_application)]
pub use application::*;
#[cfg(tc_piv_biometric_authentication)]
pub mod biometric_authentication;
#[cfg(tc_capability = "piv-card-certificate-validation")]
pub mod card_certificate_validation;
#[cfg(tc_piv_card_report)]
pub mod card_report;
#[cfg(tc_piv_catalog)]
pub mod catalog;
#[cfg(tc_piv_certificate_identity)]
pub mod certificate_profile;
#[cfg(tc_capability = "piv-chuid-authenticate")]
pub mod chuid_authentication;
#[cfg(tc_capability = "piv-credential-validation")]
pub mod credential_validation;
#[cfg(any(tc_capability = "piv-cvc-read", tc_piv_cvc_verify))]
pub mod cvc;
#[cfg(tc_piv_link)]
mod link;
#[cfg(tc_piv_objects)]
pub mod objects;
#[cfg(tc_piv_sm)]
pub mod secure_messaging;
#[cfg(tc_capability = "piv-security-authenticate")]
pub mod security_authentication;
#[cfg(tc_piv_cms)]
pub mod signed_objects;
#[cfg(any(tc_piv_application, tc_piv_link))]
pub use crate::card_transport::CardLimits;
#[cfg(tc_piv_link)]
pub use link::*;
#[cfg(tc_piv_status)]
mod status_word;
#[cfg(tc_piv_status)]
pub use status_word::*;

/// PIN references supported by PIV VERIFY.
#[cfg(any(tc_piv_verify, tc_piv_discovery_pin))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinReference {
    /// Use the application-specific PIN reference.
    Application,
    /// Use the card-wide PIN reference.
    Global,
}

#[cfg(tc_piv_verify)]
impl PinReference {
    fn native(self) -> u8 {
        match self {
            Self::Application => 0x80,
            Self::Global => 0x00,
        }
    }
}

#[cfg(any(tc_piv_application, tc_capability = "piv-link-state"))]
use tiny_crypto_c_sys as sys;

/// Data model identified by the selected application's AID.
#[cfg(any(tc_piv_application, tc_capability = "piv-link-state", tc_piv_key_proof))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CardProfile {
    /// Federal Personal Identity Verification (PIV) profile.
    Piv,
    /// Legacy TWIC profile.
    TwicLegacy,
    /// NEXGEN TWIC profile.
    TwicNexgen,
}

#[cfg(any(tc_piv_application, tc_capability = "piv-link-state"))]
impl CardProfile {
    fn from_native(value: sys::TC_PIV_card_profile) -> Result<Self, crate::Error> {
        match value {
            sys::TC_PIV_card_profile_TC_PIV_CARD => Ok(Self::Piv),
            sys::TC_PIV_card_profile_TC_TWIC_LEGACY_CARD => Ok(Self::TwicLegacy),
            sys::TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD => Ok(Self::TwicNexgen),
            _ => Err(crate::Error::NativeFailure),
        }
    }
}

/// Policy for TWIC AIDs with an unrecognized version 01 sub-version.
#[cfg(any(
    tc_capability = "twic-application",
    tc_capability = "twic-select",
    tc_capability = "twic-get-data"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TwicCompatibility {
    /// Accept only the defined Legacy and NEXGEN AIDs.
    #[default]
    Strict,
    /// Read another version 01 sub-version using the Legacy data model.
    LegacyVersionOne,
}

#[cfg(any(
    tc_capability = "twic-application",
    tc_capability = "twic-select",
    tc_capability = "twic-get-data"
))]
impl TwicCompatibility {
    fn native(self) -> core::ffi::c_uint {
        match self {
            Self::Strict => 0,
            Self::LegacyVersionOne => tiny_crypto_c_sys::TC_PIV_SELECT_TWIC_SUBVERSION_COMPATIBLE,
        }
    }
}

#[cfg(all(tc_capability = "piv-get-data", not(tc_capability = "piv-select")))]
#[doc = r#"
Standalone GET DATA includes application preparation. Reading SELECT
metadata requires the separate `piv-select` capability.

```compile_fail
use tiny_crypto_rust::piv::{Link, Transport};

fn read_properties<T: Transport>(link: &mut Link<'_, T>, response: &mut [u8]) {
    let _ = link.select_piv(response);
}
```
"#]
mod get_data_only {}
