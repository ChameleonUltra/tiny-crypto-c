// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Look up PIV and TWIC data objects and read recorded metadata.
//! Catalogs describe the application's object definitions. A catalog lookup
//! does not establish presence on a particular card or authenticate the data.
//!
//! ```
//! use tiny_crypto_host::piv_objects::{CardProfile, Catalog, Error, PivApplication};
//! # fn main() -> Result<(), Error> {
//! let piv = Catalog::new(PivApplication::Piv, CardProfile::Piv);
//! let identifier = piv.find(&[0x5f, 0xc1, 2])?.expect("PIV catalog enabled");
//! assert_eq!(identifier.container_id, 0x3000);
//! # Ok(())
//! # }
//! ```

use super::{
    ffi::{self, constants},
    parse::{check, layout_enum, narrow, span, Layout, BAD_LAYOUT},
    validation::UtcTime,
};
pub use super::{parse::Error, validation::CardProfile};
use core::num::NonZeroU8;

/// Application selected on the card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum PivApplication {
    /// No application is selected.
    None = constants::PIV_APPLICATION_NONE,
    /// Federal Personal Identity Verification (PIV) profile.
    Piv = constants::PIV_APPLICATION_PIV,
    /// Transportation Worker Identification Credential profile.
    Twic = constants::PIV_APPLICATION_TWIC,
}

/// Select the accepted OID namespace before classifying an identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum OidProfile {
    /// Federal Personal Identity Verification (PIV) profile.
    Piv = constants::PIV_OIDS_ONLY as u32,
    /// Recognize the permitted TWIC and PIV identifier pairs.
    TwicCompatible = constants::PIV_OIDS_TWIC_COMPATIBLE as u32,
    /// PIV-Interoperable profile.
    PivI = constants::PIV_OIDS_PIVI as u32,
    /// Commercial identity verification profile.
    Civ = constants::PIV_OIDS_CIV as u32,
}

layout_enum!(
    /// Registered meaning under the selected profile. A policy and an
    /// extended key usage can name the same purpose with different OIDs.
    OidRole {
        /// Policy for a digital signature certificate.
        DigitalSignaturePolicy = PIV_OID_POLICY_DIGITAL_SIGNATURE,
        /// Federal Common Policy identifier.
        CommonPolicy = PIV_OID_POLICY_COMMON,
        /// Policy for a device certificate.
        DevicesPolicy = PIV_OID_POLICY_DEVICES,
        /// Policy for the PIV authentication certificate.
        AuthenticationPolicy = PIV_OID_POLICY_AUTHENTICATION,
        /// Policy for the card authentication certificate.
        CardAuthenticationPolicy = PIV_OID_POLICY_CARD_AUTHENTICATION,
        /// Content type for the signed CHUID.
        ChuidContent = PIV_OID_CHUID_CONTENT,
        /// Content type for a signed biometric.
        BiometricContent = PIV_OID_BIOMETRIC_CONTENT,
        /// Attribute identifying the signer.
        SignerName = PIV_OID_SIGNER_NAME,
        /// Attribute carrying the FASC-N.
        Fascn = PIV_OID_FASCN,
        /// Extended key usage for signing card content.
        ContentSigning = PIV_OID_CONTENT_SIGNING,
        /// Extended key usage for card authentication.
        CardAuthentication = PIV_OID_CARD_AUTHENTICATION,
        /// Background check identifier.
        BackgroundCheck = PIV_OID_BACKGROUND_CHECK,
        /// Policy for a content signing certificate.
        ContentSigningPolicy = PIV_OID_POLICY_CONTENT_SIGNING,
        /// Policy for a software-based certificate.
        SoftwarePolicy = PIV_OID_POLICY_SOFTWARE,
    }
);

impl OidProfile {
    /// Pass only the OID contents. Malformed or unrecognized input yields
    /// Ok(None). Classification alone cannot authenticate a certificate.
    pub fn identify_oid(self, contents: &[u8]) -> Result<Option<OidRole>, Error> {
        let mut role = 0;
        // SAFETY: The input remains borrowed and role is a separate writable value.
        check(unsafe { ffi::TC_FFI_piv_oid_identify(span(contents), self as u32, &mut role) })?;
        if role == constants::PIV_OID_UNKNOWN as usize {
            Ok(None)
        } else {
            OidRole::try_from(role).map(Some)
        }
    }
}

/// Return the CertiPath CIV content-signing policy OID contents.
pub fn civ_content_signing_policy_oid(
) -> Result<[u8; ffi::TC_FFI_PIV_CIV_POLICY_BYTES as usize], Error> {
    let mut bytes = [0; ffi::TC_FFI_PIV_CIV_POLICY_BYTES as usize];
    // SAFETY: The policy accessor receives exactly the writable array capacity.
    check(unsafe { ffi::TC_FFI_piv_civ_content_signing_policy(bytes.as_mut_ptr(), bytes.len()) })?;
    Ok(bytes)
}

#[path = "piv_biometric.rs"]
pub mod biometric;
#[path = "piv_certificate.rs"]
pub mod certificate;
#[path = "piv_identifiers.rs"]
pub mod identifiers;
#[path = "piv_inventory.rs"]
pub mod inventory;
#[path = "piv_report.rs"]
pub mod report;

layout_enum!(
    /// Contents of the object, used to choose its reader.
    PivObjectKind {
        /// Capability container describing the application and data model.
        Ccc = PIV_KIND_CCC,
        /// Cardholder Unique Identifier object.
        Chuid = PIV_KIND_CHUID,
        /// CHUID copy without an attached signature.
        UnsignedChuid = PIV_KIND_UNSIGNED_CHUID,
        /// Certificate object associated with a key slot.
        Certificate = PIV_KIND_CERTIFICATE,
        /// Fingerprint biometric data.
        Fingerprints = PIV_KIND_FINGERPRINTS,
        /// Facial image object.
        Face = PIV_KIND_FACE,
        /// Iris biometric data.
        Iris = PIV_KIND_IRIS,
        /// Security Object carrying the signed data group hashes.
        Security = PIV_KIND_SECURITY,
        /// Information printed on the credential.
        Printed = PIV_KIND_PRINTED,
        /// Application discovery and PIN usage policy.
        Discovery = PIV_KIND_DISCOVERY,
        /// References to current and retired key management certificates.
        KeyHistory = PIV_KIND_KEY_HISTORY,
        /// Biometric information template group.
        BitGroup = PIV_KIND_BIT_GROUP,
        /// Authenticate the secure messaging signer.
        SmSigner = PIV_KIND_SM_SIGNER,
        /// Reference data for virtual contact pairing.
        PairingCode = PIV_KIND_PAIRING_CODE,
        /// Key protecting TWIC personal and biometric data.
        TwicPrivacyKey = PIV_KIND_TWIC_PRIVACY_KEY,
        /// TWIC personal information object.
        TwicPersonal = PIV_KIND_TWIC_PERSONAL,
        /// TWIC holder's signature image.
        TwicSignatureImage = PIV_KIND_TWIC_SIGNATURE_IMAGE,
    }
);

layout_enum!(
    /// Interface policy. VCI means virtual contact interface and OCC means on-card comparison.
    PivAccess {
        /// Read access requires no additional verification.
        Always = PIV_ACCESS_ALWAYS,
        /// Cardholder PIN verification.
        Pin = PIV_ACCESS_PIN,
        /// Requires PIN verification or on-card comparison.
        PinOrOcc = PIV_ACCESS_PIN_OR_OCC,
        /// Requires an established virtual contact interface.
        Vci = PIV_ACCESS_VCI,
        /// Requires virtual contact and a verified PIN.
        VciPin = PIV_ACCESS_VCI_PIN,
        /// Requires virtual contact plus a PIN or on-card comparison.
        VciPinOrOcc = PIV_ACCESS_VCI_PIN_OR_OCC,
        /// This interface disallows access.
        Never = PIV_ACCESS_NEVER,
    }
);

layout_enum!(
    /// Whether the selected profile requires the object.
    PivRequirement {
        /// This object is required by the profile.
        Mandatory = PIV_MANDATORY,
        /// This object is required under the profile's stated conditions.
        Conditional = PIV_CONDITIONAL,
        /// A card may omit this object.
        Optional = PIV_OPTIONAL,
    }
);

/// An owned description of a readable object, including the rules for each interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    tag: [u8; 3],
    tag_len: usize,
    /// Catalog object type.
    pub kind: PivObjectKind,
    /// Access policy on the contact interface.
    pub contact: PivAccess,
    /// Access policy on the contactless interface.
    pub contactless: PivAccess,
    /// Whether the selected profile requires this object.
    pub requirement: PivRequirement,
    /// Card key reference associated with this item.
    pub key_reference: Option<NonZeroU8>,
    /// The object contains secret data, such as a pairing code.
    pub secret: bool,
    /// Identifier of the data object on the card.
    pub container_id: u16,
    /// Catalog capacity in bytes. A PIV object may be larger.
    pub minimum_capacity: u16,
}

type CatalogRow = [usize; ffi::TC_FFI_PIV_CATALOG_ENTRIES as usize];

impl Entry {
    /// The one to three tag bytes used in a GET DATA request.
    pub fn tag(&self) -> &[u8] {
        &self.tag[..self.tag_len]
    }

    fn decode(status: i32, row: CatalogRow) -> Result<Option<Self>, Error> {
        if status == ffi::TC_FFI_END {
            return Ok(None);
        }
        check(status)?;
        let [tag_len, a, b, c, kind, contact, contactless, requirement, key, flags, container, capacity] =
            row;
        if !(1..=3).contains(&tag_len) || flags & !(constants::PIV_OBJECT_SECRET as usize) != 0 {
            return Err(BAD_LAYOUT);
        }
        Ok(Some(Self {
            tag: [narrow(a)?, narrow(b)?, narrow(c)?],
            tag_len,
            kind: kind.try_into()?,
            contact: contact.try_into()?,
            contactless: contactless.try_into()?,
            requirement: requirement.try_into()?,
            key_reference: NonZeroU8::new(narrow(key)?),
            secret: flags != 0,
            container_id: narrow(container)?,
            minimum_capacity: narrow(capacity)?,
        }))
    }
}

/// Select the catalog by both application and card profile.
#[derive(Clone, Copy, Debug)]
pub struct Catalog {
    application: PivApplication,
    profile: CardProfile,
}

impl Catalog {
    /// Select catalog entries for this application and card profile.
    pub const fn new(application: PivApplication, profile: CardProfile) -> Self {
        Self {
            application,
            profile,
        }
    }

    /// Zero when the library has no table for this combination.
    pub fn len(self) -> usize {
        // SAFETY: Both selectors are passed by value.
        unsafe { ffi::TC_FFI_piv_catalog_count(self.application as u32, self.profile as u32) }
    }

    /// Return whether the collection contains no entries.
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Look up a zero-based position. An absent entry returns `Ok(None)`.
    pub fn get(self, index: usize) -> Result<Option<Entry>, Error> {
        let mut row: CatalogRow = [0; ffi::TC_FFI_PIV_CATALOG_ENTRIES as usize];
        // SAFETY: The output array has exactly the declared capacity.
        let status = unsafe {
            ffi::TC_FFI_piv_catalog_at(
                self.application as u32,
                self.profile as u32,
                index,
                row.as_mut_ptr(),
                row.len(),
            )
        };
        Entry::decode(status, row)
    }

    /// Look up a GET DATA tag. An absent tag returns `Ok(None)`. If the
    /// installed library omits all catalogs, the native error is propagated.
    pub fn find(self, tag: &[u8]) -> Result<Option<Entry>, Error> {
        let mut row: CatalogRow = [0; ffi::TC_FFI_PIV_CATALOG_ENTRIES as usize];
        // SAFETY: The tag remains live and disjoint from the output array.
        let status = unsafe {
            ffi::TC_FFI_piv_catalog_find(
                self.application as u32,
                self.profile as u32,
                span(tag),
                row.as_mut_ptr(),
                row.len(),
            )
        };
        Entry::decode(status, row)
    }

    /// Iterate in published order. An unexpected gap in the table is an error.
    pub fn entries(self) -> impl ExactSizeIterator<Item = Result<Entry, Error>> {
        (0..self.len()).map(move |index| self.get(index)?.ok_or(BAD_LAYOUT))
    }
}

type Reader = unsafe extern "C" fn(ffi::TC_FFI_bytes, u32, *mut usize, usize) -> i32;

fn read<const N: usize>(input: &[u8], selector: u32, reader: Reader) -> Result<[usize; N], Error> {
    let mut row = [0; N];
    // SAFETY: The object readers borrow input only during this call.
    // Each receives a separate layout of the size specified by the ABI.
    check(unsafe { reader(span(input), selector, row.as_mut_ptr(), N) })?;
    Ok(row)
}

fn optional_byte(value: usize) -> Result<Option<u8>, Error> {
    match value {
        usize::MAX => Ok(None),
        _ => narrow(value).map(Some),
    }
}

/// Application-specific parsing rules for Discovery and Printed Information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ObjectProfile {
    /// Federal Personal Identity Verification (PIV) profile.
    Piv = constants::PIV_DISCOVERY_PIV as u32,
    /// Transportation Worker Identification Credential profile.
    Twic = constants::PIV_DISCOVERY_TWIC as u32,
}

/// Select a complete tag 53 container or its inner fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ContainerEncoding {
    /// Parse only the contents of the data object.
    Contents = constants::PIV_PRINTED_CONTENTS as u32,
    /// Parse the complete data object including its outer tag and length.
    Container = constants::PIV_PRINTED_CONTAINER as u32,
}

/// Reference selected by the native Discovery Object policy reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PinReference {
    /// Use the card-wide PIN reference.
    Global = constants::PIV_REFERENCE_GLOBAL as u8,
    /// Use the application-specific PIN reference.
    Application = constants::PIV_REFERENCE_PIV as u8,
}

/// Application identifier and policy bytes from a tag 7E object.
/// Authenticate the Discovery Object before relying on the advertised policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Discovery<'a> {
    /// Application identifier returned by the card.
    pub aid: &'a [u8; 11],
    /// PIN usage policy advertised by the card.
    pub policy: u8,
    /// Preferred PIN reference advertised by the application.
    pub preference: u8,
    /// Absent when the build omits preferred-reference selection.
    pub preferred_pin: Option<PinReference>,
}

impl<'a> Discovery<'a> {
    /// The TWIC profile allows either application identifier. Compare the
    /// returned AID with the application that supplied the object.
    pub fn read(input: &'a [u8], profile: ObjectProfile) -> Result<Self, Error> {
        let row = read::<{ ffi::TC_FFI_PIV_DISCOVERY_ENTRIES as usize }>(
            input,
            profile as u32,
            ffi::TC_FFI_piv_discovery_read,
        )?;
        let layout = Layout { input, row: &row };
        Ok(Self {
            aid: layout.required(0)?.try_into().map_err(|_| BAD_LAYOUT)?,
            policy: narrow(row[2])?,
            preference: narrow(row[3])?,
            preferred_pin: match optional_byte(row[4])? {
                None => None,
                Some(v) if v == PinReference::Global as u8 => Some(PinReference::Global),
                Some(v) if v == PinReference::Application as u8 => Some(PinReference::Application),
                _ => return Err(BAD_LAYOUT),
            },
        })
    }
}

/// Calendar date in the Printed Information object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpirationDate {
    /// Calendar year.
    pub year: u16,
    /// Month number, starting with January as 1.
    pub month: u8,
    /// Day of the month, starting at 1.
    pub day: u8,
}

impl ExpirationDate {
    /// Compare with eight authenticated CHUID date bytes (YYYYMMDD).
    /// Returns false on mismatch or after the last UTC second of this date.
    pub fn check_expiration(self, chuid_date: &[u8; 8], at: UtcTime) -> Result<bool, Error> {
        // Keep each component in its decimal field. Native code checks the calendar.
        if self.month > 99 || self.day > 99 {
            return Err(Error(ffi::TC_FFI_INVALID));
        }
        let date = u32::from(self.year) * 10000 + u32::from(self.month) * 100 + u32::from(self.day);
        let fields = at.fields();
        let mut valid = 0;
        // SAFETY: Both inputs remain live and disjoint from the local output.
        check(unsafe {
            ffi::TC_FFI_piv_printed_expiration_check(
                date,
                span(chuid_date),
                fields.as_ptr(),
                fields.len(),
                &mut valid,
            )
        })?;
        match valid {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BAD_LAYOUT),
        }
    }
}

/// Borrowed text from a PIV Printed Information object or decrypted TWIC DFC109.
/// An absent organization line is `None`. An empty line is `Some("")`.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PrintedInformation<'a> {
    /// Printed cardholder name.
    pub name: &'a str,
    /// Printed affiliation of the cardholder.
    pub employee_affiliation: &'a str,
    /// Original text of the printed expiration date.
    pub expiration_text: &'a str,
    /// Serial number printed on the card.
    pub card_serial_number: &'a str,
    /// Printed identification of the issuer.
    pub issuer_identification: &'a str,
    /// First printed organization line.
    pub organization_1: Option<&'a str>,
    /// Second printed organization line.
    pub organization_2: Option<&'a str>,
    /// Expiration date as supplied by the issuer.
    pub expiration: ExpirationDate,
}

impl<'a> PrintedInformation<'a> {
    /// Parse under the supplied application's rules. Verify the Security
    /// Object separately before relying on these fields.
    pub fn read(
        input: &'a [u8],
        encoding: ContainerEncoding,
        profile: ObjectProfile,
    ) -> Result<Self, Error> {
        let mut row = [0; ffi::TC_FFI_PIV_PRINTED_ENTRIES as usize];
        // SAFETY: The output row is exclusive and the input lives through the call.
        check(unsafe {
            ffi::TC_FFI_piv_printed_read(
                span(input),
                encoding as u32,
                profile as u32,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        let layout = Layout { input, row: &row };
        let required = |i| core::str::from_utf8(layout.required(i)?).map_err(|_| BAD_LAYOUT);
        Ok(Self {
            name: required(0)?,
            employee_affiliation: required(2)?,
            expiration_text: required(4)?,
            card_serial_number: required(6)?,
            issuer_identification: required(8)?,
            organization_1: layout.optional_text(10)?,
            organization_2: layout.optional_text(12)?,
            expiration: ExpirationDate {
                year: narrow(row[14])?,
                month: narrow(row[15])?,
                day: narrow(row[16])?,
            },
        })
    }
}

/// Card Capability Container fields borrowed from the response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CardCapabilityContainer<'a> {
    /// Empty or a 21-byte identifier.
    pub card_identifier: &'a [u8],
    /// URL recorded for the card.
    pub card_url: &'a [u8],
    /// Empty or 17 bytes of access rules.
    pub access_control_rules: &'a [u8],
    /// Card capability container version.
    pub container_version: Option<u8>,
    /// Version of the card's grammar.
    pub grammar_version: Option<u8>,
    /// Whether the card advertises PKCS #15 support.
    pub pkcs15: Option<u8>,
    /// Data model declared by the card.
    pub data_model: u8,
}

impl<'a> CardCapabilityContainer<'a> {
    /// Set `wrapped` for the complete tag 53 response. Pass false for its contents.
    pub fn read(input: &'a [u8], wrapped: bool) -> Result<Self, Error> {
        let row = read::<{ ffi::TC_FFI_PIV_CCC_ENTRIES as usize }>(
            input,
            u32::from(wrapped),
            ffi::TC_FFI_piv_ccc_read,
        )?;
        let layout = Layout { input, row: &row };
        Ok(Self {
            card_identifier: layout.optional(0)?.unwrap_or_default(),
            card_url: layout.optional(2)?.unwrap_or_default(),
            access_control_rules: layout.optional(4)?.unwrap_or_default(),
            container_version: optional_byte(row[6])?,
            grammar_version: optional_byte(row[7])?,
            pkcs15: optional_byte(row[8])?,
            data_model: narrow(row[9])?,
        })
    }
}

/// Retired key management certificate counts and a borrowed location.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyHistory<'a> {
    /// Number of retired keys whose certificates remain on the card.
    pub on_card: u8,
    /// Number whose certificates are stored elsewhere.
    pub off_card: u8,
    /// Address supplied by the card for additional data.
    pub url: Option<&'a str>,
}

impl<'a> KeyHistory<'a> {
    /// Set `wrapped` for a tag 53 response. Treat the URL as untrusted input.
    pub fn read(input: &'a [u8], wrapped: bool) -> Result<Self, Error> {
        let row = read::<{ ffi::TC_FFI_PIV_KEY_HISTORY_ENTRIES as usize }>(
            input,
            u32::from(wrapped),
            ffi::TC_FFI_piv_key_history_read,
        )?;
        let layout = Layout { input, row: &row };
        Ok(Self {
            on_card: narrow(row[0])?,
            off_card: narrow(row[1])?,
            url: layout.optional_text(2)?,
        })
    }
}

/// Zero to two finger templates borrowed from a tag 7F61 object.
pub struct BitGroup<'a> {
    templates: [&'a [u8]; 2],
    count: usize,
}

impl<'a> BitGroup<'a> {
    /// Parse the entire BIT group including its tag and length.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let mut row = [0; ffi::TC_FFI_PIV_BIT_GROUP_ENTRIES as usize];
        // SAFETY: The borrowed object remains live and the row is exclusive.
        check(unsafe { ffi::TC_FFI_piv_bit_group_read(span(input), row.as_mut_ptr(), row.len()) })?;
        let layout = Layout { input, row: &row };
        let count = row[0];
        let mut templates = [&[][..]; 2];
        for (i, slot) in templates
            .get_mut(..count)
            .ok_or(BAD_LAYOUT)?
            .iter_mut()
            .enumerate()
        {
            *slot = layout.required(1 + 2 * i)?;
        }
        Ok(Self { templates, count })
    }

    /// Return the templates in card order. Each slice borrows the input.
    pub fn templates(&self) -> &[&'a [u8]] {
        &self.templates[..self.count]
    }
}

layout_enum!(
    /// Command whose response supplied the status word.
    Command {
        /// Select an application.
        Select = PIV_COMMAND_SELECT,
        /// Read a card data object.
        GetData = PIV_COMMAND_GET_DATA,
        /// Check reference data or query verification status.
        Verify = PIV_COMMAND_VERIFY,
        /// Run the card's authentication operation.
        GeneralAuthenticate = PIV_COMMAND_GENERAL_AUTHENTICATE,
    }
);

layout_enum!(
    /// Meaning of the status word for this command and application.
    Status {
        /// Command completed successfully.
        Success = PIV_SW_SUCCESS,
        /// The read reached the end of the object.
        EndOfObject = PIV_SW_END_OF_OBJECT,
        /// Reference verification failed. Inspect the retry count before retrying.
        VerifyFailed = PIV_SW_VERIFY_FAILED,
        /// The card does not support this secure messaging request.
        SmUnsupported = PIV_SW_SM_UNSUPPORTED,
        /// Security requirements for the command were unmet.
        SecurityStatus = PIV_SW_SECURITY_STATUS,
        /// The card blocked further attempts.
        Blocked = PIV_SW_BLOCKED,
        /// A required secure messaging object was absent.
        SmMissing = PIV_SW_SM_MISSING,
        /// The card rejected the secure messaging objects.
        SmIncorrect = PIV_SW_SM_INCORRECT,
        /// The card rejected the command data.
        WrongData = PIV_SW_WRONG_DATA,
        /// The card does not implement the requested operation.
        NotSupported = PIV_SW_NOT_SUPPORTED,
        /// The card could not find the requested object.
        NotFound = PIV_SW_NOT_FOUND,
        /// Available card storage is insufficient.
        NoMemory = PIV_SW_NO_MEMORY,
        /// The command parameters P1 or P2 were invalid.
        WrongP1P2 = PIV_SW_WRONG_P1P2,
        /// The selected key or reference data was unavailable.
        ReferenceNotFound = PIV_SW_REFERENCE_NOT_FOUND,
        /// Unclassified status. Inspect the raw response word.
        Other = PIV_SW_OTHER,
    }
);

/// The card can report a failed verification without a retry count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommandStatus {
    /// Command-specific interpretation of the response status word.
    pub status: Status,
    /// Remaining attempts reported by the card, if available.
    pub retries: Option<u8>,
}

impl PivApplication {
    /// Interpret a card status word using the selected application and command.
    pub fn classify(self, command: Command, sw: u16) -> Result<CommandStatus, Error> {
        let mut row = [0; ffi::TC_FFI_PIV_STATUS_ENTRIES as usize];
        // SAFETY: All selectors are integers and the output has the ABI's declared size.
        check(unsafe {
            ffi::TC_FFI_piv_status_classify(
                sw,
                command as u32,
                self as u32,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Ok(CommandStatus {
            status: Status::try_from(row[0])?,
            retries: optional_byte(row[1])?,
        })
    }

    /// Read SELECT response data without status bytes. Enable the legacy
    /// fallback only for an unknown TWIC version 01 subversion.
    pub fn read(
        self,
        input: &[u8],
        allow_twic_subversion: bool,
    ) -> Result<ApplicationInfo<'_>, Error> {
        let mut row = [0; ffi::TC_FFI_PIV_APPLICATION_ENTRIES as usize];
        // SAFETY: The response and writable layout are live and disjoint.
        check(unsafe {
            ffi::TC_FFI_piv_application_read(
                span(input),
                self as u32,
                allow_twic_subversion.into(),
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Self::decode(input, &row)
    }

    pub(crate) fn decode<'a>(input: &'a [u8], row: &[usize]) -> Result<ApplicationInfo<'a>, Error> {
        let layout = Layout { input, row };
        let profile = match narrow::<u32>(row[10])? {
            ffi::TC_FFI_CARD_PIV => CardProfile::Piv,
            ffi::TC_FFI_CARD_TWIC_LEGACY => CardProfile::TwicLegacy,
            ffi::TC_FFI_CARD_TWIC_NEXGEN => CardProfile::TwicNexgen,
            _ => return Err(BAD_LAYOUT),
        };
        Ok(ApplicationInfo {
            aid: layout.required(0)?.try_into().map_err(|_| BAD_LAYOUT)?,
            label: layout.optional(2)?,
            url: layout.optional(4)?,
            algorithms: layout.optional(6)?,
            max_command_bytes: row[8],
            max_response_bytes: row[9],
            profile,
            sm_suite: NonZeroU8::new(narrow(row[11])?),
        })
    }
}

/// Properties borrowed from a card's SELECT response.
pub struct ApplicationInfo<'a> {
    /// Application identifier returned by the card.
    pub aid: &'a [u8; 11],
    /// Human-readable application label, if present.
    pub label: Option<&'a [u8]>,
    /// URL published by the application.
    pub url: Option<&'a [u8]>,
    /// Algorithm identifiers advertised by the application.
    pub algorithms: Option<&'a [u8]>,
    /// Maximum encoded command length in bytes.
    pub max_command_bytes: usize,
    /// Maximum encoded response length in bytes.
    pub max_response_bytes: usize,
    /// Credential profile used to interpret this record.
    pub profile: CardProfile,
    /// Secure messaging suite selected for the link.
    pub sm_suite: Option<NonZeroU8>,
}

impl ApplicationInfo<'_> {
    /// Return the two version bytes advertised by the application.
    pub fn version(&self) -> [u8; 2] {
        [self.aid[9], self.aid[10]]
    }
}

/// Borrow the validated ASCII digits without allocating a string.
pub fn pairing_code(
    input: &[u8],
    encoding: ContainerEncoding,
) -> Result<&[u8; constants::PIV_PAIRING_CODE_BYTES], Error> {
    let [offset] = read::<1>(input, encoding as u32, ffi::TC_FFI_piv_pairing_code_read)?;
    super::parse::field(input, offset, constants::PIV_PAIRING_CODE_BYTES)
        .ok_or(BAD_LAYOUT)?
        .try_into()
        .map_err(|_| BAD_LAYOUT)
}
