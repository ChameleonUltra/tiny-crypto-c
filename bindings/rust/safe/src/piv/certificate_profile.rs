// SPDX-License-Identifier: GPL-2.0-or-later
//! Card certificate identifiers and key-purpose requirements.

use crate::{
    optional_borrowed_span, optional_span, span, status,
    tlv::Limits,
    x509::{CertificateWorkspace, UtcTime},
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

mod identifiers;
pub use identifiers::{IdentifierRules, SubjectAltName};

/// CertiPath `id-civContentSigning` OID contents for use as an initial policy.
///
/// Supplying this policy for CIV validation requires the signer and its path
/// to assert it explicitly.
pub fn civ_content_signing_policy_oid() -> &'static [u8] {
    // SAFETY: The policy accessor takes no arguments and returns static OID storage.
    let oid = unsafe { sys::TC_PIV_civ_content_signing_policy() };
    // SAFETY: The native accessor returns a non-null, immutable span with static lifetime.
    unsafe { core::slice::from_raw_parts(oid.data, oid.length) }
}

/// Credential rules for the certificate. Select the profile you expect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// Federal Personal Identity Verification (PIV) profile.
    Piv,
    /// PIV-Interoperable profile.
    PivI,
    /// Commercial identity verification profile.
    Civ,
    #[cfg(tc_capability = "twic-certificate-profile")]
    /// Legacy TWIC profile.
    TwicLegacy,
    #[cfg(tc_capability = "twic-certificate-profile")]
    /// NEXGEN TWIC profile.
    TwicNexgen,
}

/// Meaning of an OID under the selected profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OidRole {
    /// Policy for a digital signature certificate.
    DigitalSignaturePolicy,
    /// Federal Common Policy identifier.
    CommonPolicy,
    /// Policy for a device certificate.
    DevicesPolicy,
    /// Policy for the PIV authentication certificate.
    AuthenticationPolicy,
    /// Policy for the card authentication certificate.
    CardAuthenticationPolicy,
    /// Content type for the signed CHUID.
    ChuidContent,
    /// Content type for a signed biometric.
    BiometricContent,
    /// Attribute identifying the signer.
    SignerName,
    /// Attribute carrying the FASC-N.
    Fascn,
    /// Extended key usage for signing card content.
    ContentSigning,
    /// Extended key usage for card authentication.
    CardAuthentication,
    /// Background check identifier.
    BackgroundCheck,
    /// Policy for a content signing certificate.
    ContentSigningPolicy,
    /// Policy for a software-based certificate.
    SoftwarePolicy,
}

impl Profile {
    /// Classify exact OID contents without the DER tag or length.
    /// TWIC profiles accept the registered pairs in TWIC Part 2 section 6.
    /// Keep the original encoded OID for signature and policy checks.
    pub fn identify_oid(self, contents: &[u8]) -> Option<OidRole> {
        let profile = match self {
            Self::Piv => sys::TC_PIV_oid_profile_TC_PIV_OIDS_ONLY,
            Self::PivI => sys::TC_PIV_oid_profile_TC_PIV_OIDS_PIVI,
            Self::Civ => sys::TC_PIV_oid_profile_TC_PIV_OIDS_CIV,
            #[cfg(tc_capability = "twic-certificate-profile")]
            Self::TwicLegacy | Self::TwicNexgen => {
                sys::TC_PIV_oid_profile_TC_PIV_OIDS_TWIC_COMPATIBLE
            }
        };
        // SAFETY: The classifier reads the borrowed OID contents only during the call.
        let role = unsafe { sys::TC_PIV_oid_identify(span(contents), profile) };
        Some(match role {
            sys::TC_PIV_oid_TC_PIV_OID_POLICY_DIGITAL_SIGNATURE => OidRole::DigitalSignaturePolicy,
            sys::TC_PIV_oid_TC_PIV_OID_POLICY_COMMON => OidRole::CommonPolicy,
            sys::TC_PIV_oid_TC_PIV_OID_POLICY_DEVICES => OidRole::DevicesPolicy,
            sys::TC_PIV_oid_TC_PIV_OID_POLICY_AUTHENTICATION => OidRole::AuthenticationPolicy,
            sys::TC_PIV_oid_TC_PIV_OID_POLICY_CARD_AUTHENTICATION => {
                OidRole::CardAuthenticationPolicy
            }
            sys::TC_PIV_oid_TC_PIV_OID_CHUID_CONTENT => OidRole::ChuidContent,
            sys::TC_PIV_oid_TC_PIV_OID_BIOMETRIC_CONTENT => OidRole::BiometricContent,
            sys::TC_PIV_oid_TC_PIV_OID_SIGNER_NAME => OidRole::SignerName,
            sys::TC_PIV_oid_TC_PIV_OID_FASCN => OidRole::Fascn,
            sys::TC_PIV_oid_TC_PIV_OID_CONTENT_SIGNING => OidRole::ContentSigning,
            sys::TC_PIV_oid_TC_PIV_OID_CARD_AUTHENTICATION => OidRole::CardAuthentication,
            sys::TC_PIV_oid_TC_PIV_OID_BACKGROUND_CHECK => OidRole::BackgroundCheck,
            sys::TC_PIV_oid_TC_PIV_OID_POLICY_CONTENT_SIGNING => OidRole::ContentSigningPolicy,
            sys::TC_PIV_oid_TC_PIV_OID_POLICY_SOFTWARE => OidRole::SoftwarePolicy,
            _ => return None,
        })
    }

    pub(super) fn native(self) -> sys::TC_PIV_card_profile {
        match self {
            Self::Piv => sys::TC_PIV_card_profile_TC_PIV_CARD,
            Self::PivI => sys::TC_PIV_card_profile_TC_PIVI_CARD,
            Self::Civ => sys::TC_PIV_card_profile_TC_CIV_CARD,
            #[cfg(tc_capability = "twic-certificate-profile")]
            Self::TwicLegacy => sys::TC_PIV_card_profile_TC_TWIC_LEGACY_CARD,
            #[cfg(tc_capability = "twic-certificate-profile")]
            Self::TwicNexgen => sys::TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD,
        }
    }
    #[cfg(any(
        tc_capability = "piv-chuid-authenticate",
        tc_capability = "piv-card-certificate-validation"
    ))]
    pub(super) fn is_twic(self) -> bool {
        match self {
            Self::Piv | Self::PivI | Self::Civ => false,
            #[cfg(tc_capability = "twic-certificate-profile")]
            Self::TwicLegacy | Self::TwicNexgen => true,
        }
    }
}

/// Which authentication key the certificate describes.
#[derive(Clone, Copy)]
pub enum Usage<'a> {
    /// Card Authentication, slot 9E.
    CardAuthentication,
    /// PIV Authentication, slot 9A in the PIV application.
    PivAuthentication {
        /// Card GUID from the authenticated CHUID.
        card_guid: &'a [u8; 16],
    },
}

impl Usage<'_> {
    pub(super) fn native(self) -> (u8, sys::TC_bytes) {
        match self {
            Usage::CardAuthentication => (0x9e, optional_span(None)),
            Usage::PivAuthentication { card_guid } => (0x9a, span(card_guid)),
        }
    }
}

/// Borrowed fields of the certificate's subjectAltName.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identifiers<'a> {
    /// Federal Agency Smart Credential Number.
    pub fascn: Option<&'a [u8]>,
    /// Encoded FASC-N OID contents, including the namespace actually used.
    pub fascn_oid: Option<&'a [u8]>,
    /// Card UUID in URN form.
    pub card_uuid_urn: Option<&'a [u8]>,
    /// Optional cardholder UUID in URN form.
    pub cardholder_uuid_urn: Option<&'a [u8]>,
}

impl<'a> Identifiers<'a> {
    pub(super) fn from_native(
        input: &'a [u8],
        value: sys::TC_PIV_card_identifiers,
    ) -> Result<Self, Error> {
        Ok(Self {
            fascn: optional_borrowed_span(input, value.fascn)?,
            fascn_oid: optional_borrowed_span(input, value.fascn_oid)?,
            card_uuid_urn: optional_borrowed_span(input, value.uuid_urn)?,
            cardholder_uuid_urn: optional_borrowed_span(input, value.cardholder_uuid_urn)?,
        })
    }

    pub(super) fn native(self) -> sys::TC_PIV_card_identifiers {
        sys::TC_PIV_card_identifiers {
            fascn: optional_span(self.fascn),
            fascn_oid: optional_span(self.fascn_oid),
            uuid_urn: optional_span(self.card_uuid_urn),
            cardholder_uuid_urn: optional_span(self.cardholder_uuid_urn),
        }
    }
}

/// A certificate that matches the selected identifier and key-purpose rules.
#[derive(Debug)]
pub struct Identity<'a> {
    certificate: &'a [u8],
    profile: Profile,
    not_after: UtcTime,
    identifiers: Identifiers<'a>,
    extended_key_usage: Option<&'a [u8]>,
    required_key_usage: u16,
}

impl<'a> Identity<'a> {
    /// Original certificate DER. Use these bytes for path validation.
    pub const fn certificate_der(&self) -> &'a [u8] {
        self.certificate
    }

    /// Return the profile used for this credential.
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// The expiration encoded in the certificate.
    pub const fn not_after(&self) -> UtcTime {
        self.not_after
    }

    /// Return the identifiers selected for this certificate profile.
    pub const fn identifiers(&self) -> Identifiers<'a> {
        self.identifiers
    }

    /// Required KeyUsage mask in the native X.509 numbering.
    pub const fn required_key_usage(&self) -> u16 {
        self.required_key_usage
    }

    /// Exact card-authentication EKU contents for 9E. Use them as the
    /// required path purpose and inhibit anyExtendedKeyUsage.
    pub const fn extended_key_usage(&self) -> Option<&'a [u8]> {
        self.extended_key_usage
    }
}

/// Read identifiers and check the certificate's key purpose for its slot.
///
/// Both slots require digitalSignature. 9E requires one recognized
/// card-authentication EKU. For 9A, the path policy requires no specific
/// EKU. TWIC profiles use their reader's SAN rules for the PIV application
/// as well as the TWIC application where applicable. The reader accepts
/// an absent TWIC Card UUID and validates any UUID that is present.
///
/// The result borrows the original DER and survives workspace reuse.
/// Validate the signature, trust path, validity, and revocation separately.
/// Use a fresh challenge if the operation requires proof of possession.
pub fn read<'der, const DEPTH: usize, const OIDS: usize>(
    certificate: &'der [u8],
    profile: Profile,
    usage: Usage<'_>,
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, OIDS>,
    work: &mut usize,
) -> Result<Identity<'der>, Error> {
    let (key_reference, card_guid) = usage.native();
    let request = sys::TC_PIV_certificate_identity_request {
        certificate: span(certificate),
        card_guid,
        profile: profile.native(),
        key_reference,
    };
    let mut native = MaybeUninit::uninit();
    // SAFETY: Certificate bytes stay live and the reader writes to a distinct identity record.
    status(unsafe {
        sys::TC_PIV_certificate_identity_read(
            &request,
            &limits.into(),
            &workspace.native(),
            work,
            native.as_mut_ptr(),
        )
    })?;
    // SAFETY: Success initializes the record. All returned spans are checked before
    // borrowing them from the original certificate.
    let native = unsafe { native.assume_init() };
    Ok(Identity {
        certificate,
        profile,
        not_after: UtcTime::from_native_ref(&native.not_after)?,
        identifiers: Identifiers::from_native(certificate, native.identifiers)?,
        extended_key_usage: optional_borrowed_span(certificate, native.extended_key_usage)?,
        required_key_usage: native.required_key_usage,
    })
}
