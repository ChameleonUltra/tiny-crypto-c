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
    ($(#[$doc:meta])* $name:ident, $repr:ident, $($(#[$note:meta])* $variant:ident = $constant:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr($repr)]
        $(#[$doc])*
        pub enum $name {
            $($(#[$note])* $variant = sys::$constant as $repr),+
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
    /// Verification step associated with a report entry.
    Kind,
    u8,
    /// Require the object selected by the active profile.
    MandatoryObject = TC_PIV_check_kind_TC_PIV_CHECK_MANDATORY_OBJECT,
    /// Check the certificate path against the configured trust anchors.
    CertificatePath = TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_PATH,
    /// Check certificate status using revocation evidence.
    Revocation = TC_PIV_check_kind_TC_PIV_CHECK_REVOCATION,
    /// Compare the card and certificate identifiers.
    CertificateIdentifiers = TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_IDENTIFIERS,
    /// Cardholder Unique Identifier object.
    Chuid = TC_PIV_check_kind_TC_PIV_CHECK_CHUID,
    /// Check the Security Object signer and signature.
    SecuritySignature = TC_PIV_check_kind_TC_PIV_CHECK_SECURITY_SIGNATURE,
    /// Match object bytes to the signed digest list.
    SecurityDigest = TC_PIV_check_kind_TC_PIV_CHECK_SECURITY_DIGEST,
    /// Biometric data and its accompanying signature.
    Biometric = TC_PIV_check_kind_TC_PIV_CHECK_BIOMETRIC,
    /// Compare the printed expiration date with the authenticated date.
    PrintedExpiration = TC_PIV_check_kind_TC_PIV_CHECK_PRINTED_EXPIRATION,
    /// Check the advertised application and access settings for consistency.
    DiscoveryConsistency = TC_PIV_check_kind_TC_PIV_CHECK_DISCOVERY_CONSISTENCY,
    /// Certificate for authenticating the secure messaging signer.
    SecureMessagingSigner = TC_PIV_check_kind_TC_PIV_CHECK_SM_SIGNER,
    /// Verify the card-verifiable certificate used for secure messaging.
    SecureMessagingCvc = TC_PIV_check_kind_TC_PIV_CHECK_SM_CVC,
    /// Check possession of the private key in the selected slot.
    KeyProof = TC_PIV_check_kind_TC_PIV_CHECK_KEY_PROOF,
    /// Compare multiple copies of the same object.
    CopyMatch = TC_PIV_check_kind_TC_PIV_CHECK_COPY_MATCH,
);

report_field!(
    /// Whether the requested check passed, failed or lacked evidence.
    Outcome,
    u8,
    /// The check succeeded.
    Passed = TC_PIV_check_outcome_TC_PIV_CHECK_PASSED,
    /// The supplied evidence failed this check.
    Failed = TC_PIV_check_outcome_TC_PIV_CHECK_FAILED,
    /// The check could not establish a result.
    NotCheckable = TC_PIV_check_outcome_TC_PIV_CHECK_NOT_CHECKABLE,
);

report_field!(
    /// Explanation for the recorded outcome.
    Reason,
    u8,
    /// No additional reason was reported.
    None = TC_PIV_check_reason_TC_PIV_REASON_NONE,
    /// The requested object was absent.
    Absent = TC_PIV_check_reason_TC_PIV_REASON_ABSENT,
    /// The response contained an empty object.
    Empty = TC_PIV_check_reason_TC_PIV_REASON_EMPTY,
    /// Access to the object requires additional authorization.
    Restricted = TC_PIV_check_reason_TC_PIV_REASON_RESTRICTED,
    /// The card denied access.
    Denied = TC_PIV_check_reason_TC_PIV_REASON_DENIED,
    /// Required evidence was unavailable.
    NoEvidence = TC_PIV_check_reason_TC_PIV_REASON_NO_EVIDENCE,
    /// The source or algorithm cannot support this request.
    Unsupported = TC_PIV_check_reason_TC_PIV_REASON_UNSUPPORTED,
    /// A prerequisite check did not succeed.
    Dependency = TC_PIV_check_reason_TC_PIV_REASON_DEPENDENCY,
    /// The caller did not request this check.
    NotRequested = TC_PIV_check_reason_TC_PIV_REASON_NOT_REQUESTED,
    /// A configured resource bound was reached.
    Limit = TC_PIV_check_reason_TC_PIV_REASON_LIMIT,
    /// The card returned a status preventing completion.
    CardStatus = TC_PIV_check_reason_TC_PIV_REASON_CARD_STATUS,
    /// The object exceeded the configured size bound.
    Oversized = TC_PIV_check_reason_TC_PIV_REASON_OVERSIZED,
);

report_field!(
    /// Underlying validation status for this result.
    Status,
    i32,
    /// The verification succeeded.
    Valid = TC_result_TC_RESULT_OK,
    /// The supplied data failed verification.
    Invalid = TC_result_TC_RESULT_INVALID,
    /// Evidence records this certificate as revoked.
    Revoked = TC_result_TC_RESULT_REVOKED,
    /// Required evidence was unavailable.
    Unavailable = TC_result_TC_RESULT_UNAVAILABLE,
    /// The source or algorithm cannot support this request.
    Unsupported = TC_result_TC_RESULT_UNSUPPORTED,
    /// A configured resource bound was reached.
    Limit = TC_result_TC_RESULT_LIMIT,
);

/// One scalar result, independent of the report's backing storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Check {
    /// Category of the requested check.
    pub kind: Kind,
    /// Disposition of this individual check.
    pub outcome: Outcome,
    /// Reason this check passed, failed or could not run.
    pub reason: Reason,
    /// Underlying validation status for the reported outcome.
    pub status: Status,
    /// Data object identifier, when the check targets a specific container.
    pub container: Option<NonZeroU16>,
    /// Card key reference associated with this item.
    pub key_reference: Option<NonZeroU8>,
    /// Card response status, when an exchange occurred.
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
    /// Restrict this requirement to the given key reference.
    pub fn for_key(&self, key: NonZeroU8) -> Self {
        let mut result = self.clone();
        result.0.key_reference = key.get();
        result
    }

    #[must_use]
    /// Restrict this requirement to the specified object container.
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
