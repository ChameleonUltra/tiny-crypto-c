// SPDX-License-Identifier: GPL-2.0-or-later
//! Inspect retained PIV and TWIC checks and apply explicit requirements.
//! Only a trusted producer establishes the provenance of a report.
//!
//! ```
//! use core::num::NonZeroU8;
//! use tiny_crypto_c_sys::TC_PIV_card_report;
//! use tiny_crypto_rust::{Error, piv::card_report::{Kind, Report, Requirement}};
//!
//! fn checked_path(native: &TC_PIV_card_report, key: NonZeroU8) -> Result<bool, Error> {
//!     let report = Report::from_native(native)?;
//!     Ok(report.accepts(&[
//!         Requirement::new(Kind::CertificatePath).for_key(key),
//!         Requirement::new(Kind::Revocation).for_key(key),
//!     ]))
//! }
//! ```

use crate::Error;
use core::num::{NonZeroU16, NonZeroU8};
use tiny_crypto_c_sys as sys;

macro_rules! report_field {
    ($name:ident, $repr:ident, $($variant:ident = $constant:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr($repr)]
        pub enum $name {
            $($variant = sys::$constant as $repr),+
        }

        impl $name {
            fn decode(value: $repr) -> Option<Self> {
                match value {
                    $(n if n == Self::$variant as $repr => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

report_field!(
    Kind,
    u8,
    MandatoryObject = TC_PIV_check_kind_TC_PIV_CHECK_MANDATORY_OBJECT,
    CertificatePath = TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_PATH,
    Revocation = TC_PIV_check_kind_TC_PIV_CHECK_REVOCATION,
    CertificateIdentifiers = TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_IDENTIFIERS,
    Chuid = TC_PIV_check_kind_TC_PIV_CHECK_CHUID,
    SecuritySignature = TC_PIV_check_kind_TC_PIV_CHECK_SECURITY_SIGNATURE,
    SecurityDigest = TC_PIV_check_kind_TC_PIV_CHECK_SECURITY_DIGEST,
    Biometric = TC_PIV_check_kind_TC_PIV_CHECK_BIOMETRIC,
    PrintedExpiration = TC_PIV_check_kind_TC_PIV_CHECK_PRINTED_EXPIRATION,
    DiscoveryConsistency = TC_PIV_check_kind_TC_PIV_CHECK_DISCOVERY_CONSISTENCY,
    SecureMessagingSigner = TC_PIV_check_kind_TC_PIV_CHECK_SM_SIGNER,
    SecureMessagingCvc = TC_PIV_check_kind_TC_PIV_CHECK_SM_CVC,
    KeyProof = TC_PIV_check_kind_TC_PIV_CHECK_KEY_PROOF,
    CopyMatch = TC_PIV_check_kind_TC_PIV_CHECK_COPY_MATCH,
);

report_field!(
    Outcome,
    u8,
    Passed = TC_PIV_check_outcome_TC_PIV_CHECK_PASSED,
    Failed = TC_PIV_check_outcome_TC_PIV_CHECK_FAILED,
    NotCheckable = TC_PIV_check_outcome_TC_PIV_CHECK_NOT_CHECKABLE,
);

report_field!(
    Reason,
    u8,
    None = TC_PIV_check_reason_TC_PIV_REASON_NONE,
    Absent = TC_PIV_check_reason_TC_PIV_REASON_ABSENT,
    Empty = TC_PIV_check_reason_TC_PIV_REASON_EMPTY,
    Restricted = TC_PIV_check_reason_TC_PIV_REASON_RESTRICTED,
    Denied = TC_PIV_check_reason_TC_PIV_REASON_DENIED,
    NoEvidence = TC_PIV_check_reason_TC_PIV_REASON_NO_EVIDENCE,
    Unsupported = TC_PIV_check_reason_TC_PIV_REASON_UNSUPPORTED,
    Dependency = TC_PIV_check_reason_TC_PIV_REASON_DEPENDENCY,
    NotRequested = TC_PIV_check_reason_TC_PIV_REASON_NOT_REQUESTED,
    Limit = TC_PIV_check_reason_TC_PIV_REASON_LIMIT,
    CardStatus = TC_PIV_check_reason_TC_PIV_REASON_CARD_STATUS,
    Oversized = TC_PIV_check_reason_TC_PIV_REASON_OVERSIZED,
);

report_field!(
    Status,
    i32,
    Valid = TC_result_TC_RESULT_OK,
    Invalid = TC_result_TC_RESULT_INVALID,
    Revoked = TC_result_TC_RESULT_REVOKED,
    Unavailable = TC_result_TC_RESULT_UNAVAILABLE,
    Unsupported = TC_result_TC_RESULT_UNSUPPORTED,
    Limit = TC_result_TC_RESULT_LIMIT,
);

/// One scalar result, independent of the report's backing storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Check {
    pub kind: Kind,
    pub outcome: Outcome,
    pub reason: Reason,
    pub status: Status,
    pub container: Option<NonZeroU16>,
    pub key_reference: Option<NonZeroU8>,
    pub card_status: Option<NonZeroU16>,
}

impl Check {
    fn decode(raw: &sys::TC_PIV_check) -> Option<Self> {
        Some(Self {
            kind: Kind::decode(raw.kind)?,
            outcome: Outcome::decode(raw.outcome)?,
            reason: Reason::decode(raw.reason)?,
            status: Status::decode(raw.status)?,
            container: NonZeroU16::new(raw.container),
            key_reference: NonZeroU8::new(raw.key_reference),
            card_status: NonZeroU16::new(raw.card_status),
        })
    }
}

/// Match a check kind, optionally narrowed to a key and container ID.
#[repr(transparent)]
pub struct Requirement(sys::TC_PIV_check_requirement);

impl Requirement {
    /// Match every key and container of this kind.
    pub const fn new(kind: Kind) -> Self {
        Self(sys::TC_PIV_check_requirement {
            kind: kind as u8,
            key_reference: 0,
            container: 0,
        })
    }

    #[must_use]
    pub fn for_key(&self, key: NonZeroU8) -> Self {
        let mut result = self.clone();
        result.0.key_reference = key.get();
        result
    }

    #[must_use]
    pub fn for_container(&self, id: NonZeroU16) -> Self {
        let mut result = self.clone();
        result.0.container = id.get();
        result
    }
}

impl Clone for Requirement {
    fn clone(&self) -> Self {
        Self(sys::TC_PIV_check_requirement {
            kind: self.0.kind,
            key_reference: self.0.key_reference,
            container: self.0.container,
        })
    }
}

/// An immutable view of a completed native card report.
pub struct Report<'a>(&'a sys::TC_PIV_card_report);

impl<'a> Report<'a> {
    /// Borrow a report produced by a trusted native card check.
    /// Checks the count and scalar codes without following any retained pointers.
    pub fn from_native(native: &'a sys::TC_PIV_card_report) -> Result<Self, Error> {
        let entries = native.checks.get(..native.count).ok_or(Error::Invalid)?;
        if entries.iter().any(|raw| Check::decode(raw).is_none()) {
            return Err(Error::Invalid);
        }
        Ok(Self(native))
    }

    /// Each entry in the order in which it was checked.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Check> + '_ {
        self.0.checks[..self.0.count]
            .iter()
            .map(|raw| Check::decode(raw).expect("entry validated on construction"))
    }

    /// Return the first matching entry. Use [Self::accepts] for a decision.
    pub fn find(&self, requirement: &Requirement) -> Option<Check> {
        // SAFETY: A non-null result points into the borrowed report.
        unsafe { sys::TC_PIV_card_report_find(self.0, &requirement.0).as_ref() }
            .and_then(Check::decode)
    }

    /// Require a nonempty list, at least one match per requirement and
    /// a passing outcome on every match, including duplicates.
    pub fn accepts(&self, required: &[Requirement]) -> bool {
        // SAFETY: The transparent requirement array stays borrowed for the call.
        unsafe {
            sys::TC_PIV_card_report_accepts(self.0, required.as_ptr().cast(), required.len()) == 1
        }
    }
}
