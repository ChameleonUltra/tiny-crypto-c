// SPDX-License-Identifier: GPL-2.0-or-later
//! Data object tags and access rules for PIV and TWIC card applications.

use core::num::NonZeroU8;
use tiny_crypto_c_sys as ffi;

/// The set of readable objects for one card application and profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Catalog {
    /// PIV, PIV-I and CIV application objects.
    #[cfg(any(tc_capability = "piv-catalog", tc_capability = "piv-inventory"))]
    Piv,
    /// TWIC application objects on a Legacy card.
    #[cfg(any(
        tc_capability = "twic-catalog-legacy",
        tc_capability = "twic-inventory-legacy"
    ))]
    TwicLegacy,
    /// TWIC application objects on a NEXGEN card.
    #[cfg(any(
        tc_capability = "twic-catalog-nexgen",
        tc_capability = "twic-inventory-nexgen"
    ))]
    TwicNexgen,
}

/// Access rule recorded for one card interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// Read access requires no additional verification.
    Always,
    /// Cardholder PIN verification.
    Pin,
    /// Either the PIN or on-card comparison.
    PinOrOcc,
    /// Requires an established virtual contact interface.
    Vci,
    /// Requires virtual contact and PIN verification.
    VciAndPin,
    /// A virtual contact interface and either the PIN or on-card comparison.
    VciAndPinOrOcc,
    /// This interface disallows access.
    Never,
}

impl Access {
    fn from_native(value: u8) -> Option<Self> {
        Some(match ffi::TC_PIV_access::from(value) {
            ffi::TC_PIV_access_TC_PIV_ACCESS_ALWAYS => Self::Always,
            ffi::TC_PIV_access_TC_PIV_ACCESS_PIN => Self::Pin,
            ffi::TC_PIV_access_TC_PIV_ACCESS_PIN_OR_OCC => Self::PinOrOcc,
            ffi::TC_PIV_access_TC_PIV_ACCESS_VCI => Self::Vci,
            ffi::TC_PIV_access_TC_PIV_ACCESS_VCI_PIN => Self::VciAndPin,
            ffi::TC_PIV_access_TC_PIV_ACCESS_VCI_PIN_OR_OCC => Self::VciAndPinOrOcc,
            ffi::TC_PIV_access_TC_PIV_ACCESS_NEVER => Self::Never,
            _ => return None,
        })
    }
}

/// Presence requirement for an object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Requirement {
    /// This object is required by the profile.
    Mandatory,
    /// This object is required under the profile's stated conditions.
    Conditional,
    /// A card may omit this object.
    Optional,
}

impl Requirement {
    fn from_native(value: u8) -> Option<Self> {
        Some(match ffi::TC_PIV_requirement::from(value) {
            ffi::TC_PIV_requirement_TC_PIV_MANDATORY => Self::Mandatory,
            ffi::TC_PIV_requirement_TC_PIV_CONDITIONAL => Self::Conditional,
            ffi::TC_PIV_requirement_TC_PIV_OPTIONAL => Self::Optional,
            _ => return None,
        })
    }
}

/// Contents of the object, for choosing a reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectKind {
    /// Data model and application capability information.
    CardCapabilityContainer,
    /// Cardholder Unique Identifier object.
    Chuid,
    /// CHUID copy without an attached signature.
    UnsignedChuid,
    /// Certificate object associated with a key slot.
    Certificate,
    /// Fingerprint biometric data.
    Fingerprints,
    /// Facial image object.
    Face,
    /// Iris biometric data.
    Iris,
    /// Security Object carrying the signed data group hashes.
    Security,
    /// Information printed on the credential.
    Printed,
    /// Application discovery and PIN usage policy.
    Discovery,
    /// References to current and retired key management certificates.
    KeyHistory,
    /// Biometric information template group.
    BitGroup,
    /// Certificate for authenticating the secure messaging signer.
    SecureMessagingSigner,
    /// Reference data for virtual contact pairing.
    PairingCode,
    /// Key protecting TWIC personal and biometric data.
    TwicPrivacyKey,
    /// TWIC personal information object.
    TwicPersonal,
    /// TWIC holder's signature image.
    TwicSignatureImage,
}

impl ObjectKind {
    fn from_native(value: u8) -> Option<Self> {
        Some(match ffi::TC_PIV_object_kind::from(value) {
            ffi::TC_PIV_object_kind_TC_PIV_KIND_CCC => Self::CardCapabilityContainer,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_CHUID => Self::Chuid,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_UNSIGNED_CHUID => Self::UnsignedChuid,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_CERTIFICATE => Self::Certificate,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_FINGERPRINTS => Self::Fingerprints,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_FACE => Self::Face,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_IRIS => Self::Iris,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_SECURITY => Self::Security,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_PRINTED => Self::Printed,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_DISCOVERY => Self::Discovery,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_KEY_HISTORY => Self::KeyHistory,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_BIT_GROUP => Self::BitGroup,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_SM_SIGNER => Self::SecureMessagingSigner,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_PAIRING_CODE => Self::PairingCode,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_TWIC_PRIVACY_KEY => Self::TwicPrivacyKey,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_TWIC_PERSONAL => Self::TwicPersonal,
            ffi::TC_PIV_object_kind_TC_PIV_KIND_TWIC_SIGNATURE_IMAGE => Self::TwicSignatureImage,
            _ => return None,
        })
    }
}

/// One entry in the card application catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    /// The encoded GET DATA tag.
    pub tag: &'static [u8],
    /// Catalog object type.
    pub kind: ObjectKind,
    /// Access policy on the contact interface.
    pub contact: Access,
    /// Access policy on the contactless interface.
    pub contactless: Access,
    /// Whether the selected profile requires this object.
    pub requirement: Requirement,
    /// Card key reference associated with this item.
    pub key_reference: Option<NonZeroU8>,
    /// Whether the card value carries a secret, such as a pairing code.
    pub secret: bool,
    /// Identifier of the data object on the card.
    pub container_id: u16,
    /// Catalog capacity in bytes. A PIV card can store a larger object.
    pub minimum_capacity: u16,
}

impl Entry {
    pub(super) fn from_native(entry: &'static ffi::TC_PIV_object_info) -> Option<Self> {
        Some(Self {
            tag: entry.tag.get(..usize::from(entry.tag_length))?,
            kind: ObjectKind::from_native(entry.kind)?,
            contact: Access::from_native(entry.contact)?,
            contactless: Access::from_native(entry.contactless)?,
            requirement: Requirement::from_native(entry.requirement)?,
            key_reference: NonZeroU8::new(entry.key_reference),
            secret: u32::from(entry.flags) & ffi::TC_PIV_OBJECT_SECRET != 0,
            container_id: entry.container,
            minimum_capacity: entry.minimum_capacity,
        })
    }
}

impl Catalog {
    const fn native(self) -> (ffi::TC_PIV_application_id, ffi::TC_PIV_card_profile) {
        match self {
            #[cfg(any(tc_capability = "piv-catalog", tc_capability = "piv-inventory"))]
            Self::Piv => (
                ffi::TC_PIV_application_id_TC_PIV_APPLICATION_PIV,
                ffi::TC_PIV_card_profile_TC_PIV_CARD,
            ),
            #[cfg(any(
                tc_capability = "twic-catalog-legacy",
                tc_capability = "twic-inventory-legacy"
            ))]
            Self::TwicLegacy => (
                ffi::TC_PIV_application_id_TC_PIV_APPLICATION_TWIC,
                ffi::TC_PIV_card_profile_TC_TWIC_LEGACY_CARD,
            ),
            #[cfg(any(
                tc_capability = "twic-catalog-nexgen",
                tc_capability = "twic-inventory-nexgen"
            ))]
            Self::TwicNexgen => (
                ffi::TC_PIV_application_id_TC_PIV_APPLICATION_TWIC,
                ffi::TC_PIV_card_profile_TC_TWIC_NEXGEN_CARD,
            ),
        }
    }

    /// Number of objects in the catalog.
    pub fn len(self) -> usize {
        let (application, profile) = self.native();
        // SAFETY: the arguments select a static catalog.
        unsafe { ffi::TC_PIV_catalog_count(application, profile) }
    }

    /// Whether the selected catalog has no objects.
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Read an entry by its zero-based position in the catalog.
    pub fn get(self, index: usize) -> Option<Entry> {
        let (application, profile) = self.native();
        // SAFETY: the native function returns null or a pointer into a constant table.
        unsafe { ffi::TC_PIV_catalog_at(application, profile, index).as_ref() }
            .and_then(Entry::from_native)
    }

    #[cfg(tc_capability = "piv-federal-authenticate")]
    pub(super) fn digest_target_for_link(
        self,
        container: u16,
        link: &ffi::TC_PIV_link_info,
    ) -> Option<(Entry, bool)> {
        let (application, profile) = self.native();
        // SAFETY: Catalog lookup returns a static entry or null for an unknown target.
        let raw =
            unsafe { ffi::tc_piv_catalog_digest_target(application, profile, container).as_ref() }?;
        // SAFETY: The access check reads this static descriptor without retaining new state.
        let allowed = unsafe { ffi::tc_piv_catalog_access_met(raw, link) } != 0;
        Some((Entry::from_native(raw)?, allowed))
    }

    /// Visit the objects in the catalog's published order.
    pub fn entries(self) -> impl Iterator<Item = Entry> {
        (0..self.len()).filter_map(move |index| self.get(index))
    }

    /// Find the entry for a GET DATA tag.
    #[cfg_attr(
        tc_capability = "piv-catalog",
        doc = r#"
```
use tiny_crypto_rust::piv::catalog::{Catalog, ObjectKind};

let chuid = Catalog::Piv.find(&[0x5f, 0xc1, 0x02]).unwrap();
assert_eq!(chuid.kind, ObjectKind::Chuid);
```
"#
    )]
    pub fn find(self, tag: &[u8]) -> Option<Entry> {
        let (application, profile) = self.native();
        // SAFETY: the tag borrows live bytes; the result points only into a constant table.
        unsafe { ffi::TC_PIV_catalog_find(application, profile, crate::span(tag)).as_ref() }
            .and_then(Entry::from_native)
    }
}
