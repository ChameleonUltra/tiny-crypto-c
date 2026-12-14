// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Bounded readers for the DER inside each X.509 `extnValue` OCTET STRING.
//! These readers check the encoding. Use certificate path validation to
//! decide whether to trust a certificate for a particular purpose.
//!
//! ```
//! use tiny_crypto_host::x509_extensions::{basic_constraints, Error, ParseLimits};
//! # fn main() -> Result<(), Error> {
//! let limits = ParseLimits {
//!     max_input: 32, max_value: 32, max_elements: 8, max_depth: 4, work: 0,
//! };
//! let ca = basic_constraints(&[0x30, 6, 1, 1, 0xff, 2, 1, 0], limits)?;
//! assert!(ca.ca);
//! assert_eq!(ca.path_length, Some(0));
//! # Ok(())
//! # }
//! ```

pub use super::parse::{Error, ParseLimits};
use super::{
    ffi::{self, constants},
    parse::{check, flag, read_bounded as read, span, Layout, BAD_LAYOUT},
};

fn optional_count(present: usize, value: usize) -> Result<Option<u32>, Error> {
    if flag(present)? {
        Ok(Some(value.try_into().map_err(|_| BAD_LAYOUT)?))
    } else {
        Ok(None)
    }
}

/// CA status and the optional path length constraint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicConstraints {
    /// Whether basic constraints designate a certification authority.
    pub ca: bool,
    /// Maximum number of subordinate CA certificates, when present.
    pub path_length: Option<u32>,
}

/// Preserve the distinction between an absent limit and an explicit zero.
pub fn basic_constraints(input: &[u8], limits: ParseLimits) -> Result<BasicConstraints, Error> {
    let [ca, present, length] = read::<{ ffi::TC_FFI_X509_BASIC_ENTRIES as usize }>(
        input,
        limits,
        ffi::TC_FFI_x509_basic_constraints_read,
    )?;
    Ok(BasicConstraints {
        ca: flag(ca)?,
        path_length: optional_count(present, length)?,
    })
}

/// Bit positions in the same order as the safe crate's KeyPurpose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum KeyPurpose {
    /// Verify digital signatures other than certificate and CRL signatures.
    DigitalSignature = constants::KEY_USAGE_DIGITAL_SIGNATURE.trailing_zeros() as u8,
    /// Verify signatures used for content commitment.
    ContentCommitment = constants::KEY_USAGE_CONTENT_COMMITMENT.trailing_zeros() as u8,
    /// Encrypt key material for transport.
    KeyEncipherment = constants::KEY_USAGE_KEY_ENCIPHERMENT.trailing_zeros() as u8,
    /// Encrypt application data directly.
    DataEncipherment = constants::KEY_USAGE_DATA_ENCIPHERMENT.trailing_zeros() as u8,
    /// Key agreement with the peer's public key.
    KeyAgreement = constants::KEY_USAGE_KEY_AGREEMENT.trailing_zeros() as u8,
    /// Verify signatures on certificates.
    CertificateSigning = constants::KEY_USAGE_CERT_SIGN.trailing_zeros() as u8,
    /// Verify signatures on revocation lists.
    CrlSigning = constants::KEY_USAGE_CRL_SIGN.trailing_zeros() as u8,
    /// Restrict key agreement to encipherment.
    EncipherOnly = constants::KEY_USAGE_ENCIPHER_ONLY.trailing_zeros() as u8,
    /// Restrict key agreement to decipherment.
    DecipherOnly = constants::KEY_USAGE_DECIPHER_ONLY.trailing_zeros() as u8,
}

/// Allowed uses encoded in KeyUsage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyUsage(u16);

impl KeyUsage {
    pub(crate) fn from_bits(bits: usize) -> Result<Self, Error> {
        if bits & !(constants::KEY_USAGE_ALL as usize) != 0 {
            return Err(BAD_LAYOUT);
        }
        Ok(Self(bits as u16))
    }

    /// Return the native `TC_KEY_USAGE_*` mask.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Return whether this certificate's usage bits include the requested purpose.
    pub const fn contains(self, purpose: KeyPurpose) -> bool {
        self.bits() & (1u16 << purpose as u8) != 0
    }
}

/// Decode the DER bit string into named key purposes.
pub fn key_usage(input: &[u8], limits: ParseLimits) -> Result<KeyUsage, Error> {
    let [bits] = read::<{ ffi::TC_FFI_X509_USAGE_ENTRIES as usize }>(
        input,
        limits,
        ffi::TC_FFI_x509_key_usage_read,
    )?;
    KeyUsage::from_bits(bits)
}

/// Borrow the identifier contents without assuming a specific digest length.
pub fn subject_key_identifier(input: &[u8], limits: ParseLimits) -> Result<&[u8], Error> {
    let row = read::<{ ffi::TC_FFI_X509_SKI_ENTRIES as usize }>(
        input,
        limits,
        ffi::TC_FFI_x509_subject_key_identifier_read,
    )?;
    Layout { input, row: &row }.required(0)
}

/// Issuer GeneralNames contents and the original certificate serial bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityCertificate<'a> {
    /// Alternative names used to identify the issuing certificate.
    pub issuer_names: &'a [u8],
    /// Certificate serial number as encoded by the issuer.
    pub serial: &'a [u8],
    /// Whether the ASN.1 INTEGER sign bit indicates a negative serial.
    pub serial_negative: bool,
}

/// Issuer key identifier, issuer certificate reference, or both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityKeyIdentifier<'a> {
    /// Key identifier octets used to find the issuer.
    pub key_identifier: Option<&'a [u8]>,
    /// Optional issuer and serial number identifying the authority certificate.
    pub certificate: Option<AuthorityCertificate<'a>>,
}

/// Read the issuer references. Matching a key identifier alone does not verify a signature.
pub fn authority_key_identifier(
    input: &[u8],
    limits: ParseLimits,
) -> Result<AuthorityKeyIdentifier<'_>, Error> {
    let row = read::<{ ffi::TC_FFI_X509_AKI_ENTRIES as usize }>(
        input,
        limits,
        ffi::TC_FFI_x509_authority_key_identifier_read,
    )?;
    let layout = Layout { input, row: &row };
    authority_from_layout(&layout, 0, flag(row[6])?, flag(row[7])?)
}

pub(crate) fn authority_from_layout<'a>(
    layout: &Layout<'a, '_>,
    at: usize,
    has_key: bool,
    serial_negative: bool,
) -> Result<AuthorityKeyIdentifier<'a>, Error> {
    let key_identifier = layout.optional(at)?;
    if has_key != key_identifier.is_some() {
        return Err(BAD_LAYOUT);
    }
    let certificate = match (layout.optional(at + 2)?, layout.optional(at + 4)?) {
        (Some(issuer_names), Some(serial)) => Some(AuthorityCertificate {
            issuer_names,
            serial,
            serial_negative,
        }),
        (None, None) if !serial_negative => None,
        _ => return Err(BAD_LAYOUT),
    };
    Ok(AuthorityKeyIdentifier {
        key_identifier,
        certificate,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Limits on implicit policy and policy mapping in subordinate certificates.
pub struct PolicyConstraints {
    /// Number of additional certificates before an explicit policy is required.
    pub require_explicit_policy: Option<u32>,
    /// Number of additional certificates before policy mapping is inhibited.
    pub inhibit_policy_mapping: Option<u32>,
}

/// An explicit zero means the corresponding requirement takes effect immediately.
pub fn policy_constraints(input: &[u8], limits: ParseLimits) -> Result<PolicyConstraints, Error> {
    let [explicit, required, inhibit, mapping] =
        read::<{ ffi::TC_FFI_X509_POLICY_ENTRIES as usize }>(
            input,
            limits,
            ffi::TC_FFI_x509_policy_constraints_read,
        )?;
    Ok(PolicyConstraints {
        require_explicit_policy: optional_count(explicit, required)?,
        inhibit_policy_mapping: optional_count(inhibit, mapping)?,
    })
}

/// Encoded GeneralSubtrees contents, borrowed from the extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NameConstraints<'a> {
    /// Allowed name subtrees.
    pub permitted: Option<&'a [u8]>,
    /// Name subtrees excluded by the issuer.
    pub excluded: Option<&'a [u8]>,
}

/// Decode the subtree lists. Path validation applies them to subordinate names.
pub fn name_constraints(input: &[u8], limits: ParseLimits) -> Result<NameConstraints<'_>, Error> {
    let row = read::<{ ffi::TC_FFI_X509_NAMES_ENTRIES as usize }>(
        input,
        limits,
        ffi::TC_FFI_x509_name_constraints_read,
    )?;
    let layout = Layout { input, row: &row };
    Ok(NameConstraints {
        permitted: layout.optional(0)?,
        excluded: layout.optional(2)?,
    })
}

/// Borrow every key-purpose OID in encoded order, including unknown purposes.
/// Temporary storage is bounded by the input and the element limit.
pub fn extended_key_usage(input: &[u8], limits: ParseLimits) -> Result<Vec<&[u8]>, Error> {
    rows(List::KeyPurposes, Some(input), limits, |layout| {
        layout.required(0)
    })
}

#[derive(Clone, Copy)]
#[repr(u32)]
enum List {
    KeyPurposes = ffi::TC_FFI_X509_LIST_KEY_PURPOSES,
    Rdns = ffi::TC_FFI_X509_LIST_RDNS,
    Attributes = ffi::TC_FFI_X509_LIST_ATTRIBUTES,
    Extensions = ffi::TC_FFI_X509_LIST_EXTENSIONS,
    Policies = ffi::TC_FFI_X509_LIST_POLICIES,
    Qualifiers = ffi::TC_FFI_X509_LIST_QUALIFIERS,
    Mappings = ffi::TC_FFI_X509_LIST_MAPPINGS,
    GeneralNames = ffi::TC_FFI_X509_LIST_GENERAL_NAMES,
    GeneralNamesContents = ffi::TC_FFI_X509_LIST_GENERAL_NAMES_CONTENTS,
    Subtrees = ffi::TC_FFI_X509_LIST_SUBTREES,
}

fn rows<'a, T>(
    kind: List,
    encoded: Option<&'a [u8]>,
    limits: ParseLimits,
    decode: impl Fn(Layout<'a, '_>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let selector = kind as u32;
    let input = encoded.unwrap_or_default();
    let bytes = encoded.map_or(
        ffi::TC_FFI_bytes {
            data: core::ptr::null(),
            length: 0,
        },
        span,
    );
    let width = if !matches!(kind, List::KeyPurposes) {
        ffi::TC_FFI_X509_ROW_ENTRIES as usize
    } else {
        2
    };
    // SAFETY: The capacity query takes only scalar fields and limits by value.
    let slots = unsafe { ffi::TC_FFI_x509_list_capacity(selector, input.len(), limits.native()) };
    let limit = Error(ffi::TC_FFI_LIMIT);
    let mut scratch = Vec::<ffi::TC_FFI_bytes>::new();
    let work = if matches!(kind, List::KeyPurposes | List::Policies) {
        scratch.try_reserve_exact(slots).map_err(|_| limit)?;
        Some(ffi::TC_FFI_workspace {
            data: scratch.as_mut_ptr().cast(),
            capacity: slots * core::mem::size_of::<ffi::TC_FFI_bytes>(),
        })
    } else {
        None
    };

    let mut table = Vec::<usize>::new();
    let entries = slots
        .checked_mul(width)
        .and_then(|n| n.checked_add(1))
        .ok_or(limit)?;
    table.try_reserve_exact(entries).map_err(|_| limit)?;
    table.resize(entries, 0);
    let workspace = work.as_ref().map_or(core::ptr::null(), core::ptr::from_ref);
    // SAFETY: The reserved descriptor slots are aligned and only native code
    // accesses them during this call. Input, scratch and table are disjoint.
    check(unsafe {
        ffi::TC_FFI_x509_list_read(
            selector,
            bytes,
            limits.native(),
            workspace,
            table.as_mut_ptr(),
            table.len(),
        )
    })?;
    drop(scratch);
    let count = table[0];
    if count > slots || (count == 0 && matches!(kind, List::KeyPurposes)) {
        return Err(BAD_LAYOUT);
    }
    let mut output = Vec::new();
    output.try_reserve_exact(count).map_err(|_| limit)?;
    for row in table[1..].chunks_exact(width).take(count) {
        output.push(decode(Layout { input, row })?);
    }
    Ok(output)
}

/// Contents of one RelativeDistinguishedName SET.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelativeDistinguishedName<'a>(&'a [u8]);

impl<'a> RelativeDistinguishedName<'a> {
    /// Borrowed value bytes, excluding the tag and length.
    pub fn contents(self) -> &'a [u8] {
        self.0
    }

    /// Read all attributes under a fresh budget.
    pub fn attributes(self, limits: ParseLimits) -> Result<Vec<Attribute<'a>>, Error> {
        attributes(self.0, limits)
    }
}

/// Read a complete DER Name and borrow the contents of each SET in order.
pub fn rdns(
    input: &[u8],
    limits: ParseLimits,
) -> Result<Vec<RelativeDistinguishedName<'_>>, Error> {
    rows(List::Rdns, Some(input), limits, |layout| {
        Ok(RelativeDistinguishedName(layout.required(0)?))
    })
}

/// One AttributeTypeAndValue. The OID omits its tag and length, while
/// the attribute value retains both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attribute<'a> {
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Encoded attribute value including its ASN.1 tag and length.
    pub value: &'a [u8],
}

/// Supply the contents of one RDN SET, without the SET header.
pub fn attributes(input: &[u8], limits: ParseLimits) -> Result<Vec<Attribute<'_>>, Error> {
    rows(List::Attributes, Some(input), limits, |layout| {
        Ok(Attribute {
            encoded: layout.required(0)?,
            oid: layout.required(2)?,
            value: layout.required(4)?,
        })
    })
}

/// Borrowed extension fields. Pass the value directly to its type-specific reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension<'a> {
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Contents of the extension's OCTET STRING.
    pub value: &'a [u8],
    /// Whether an unrecognized extension requires rejection.
    pub critical: bool,
}

/// Read all entries of the Extensions SEQUENCE. Pass `None` for an absent list.
pub fn extensions(input: Option<&[u8]>, limits: ParseLimits) -> Result<Vec<Extension<'_>>, Error> {
    rows(List::Extensions, input, limits, |layout| {
        Ok(Extension {
            oid: layout.required(0)?,
            value: layout.required(2)?,
            critical: flag(layout.row[4])?,
        })
    })
}

/// Policy OID contents and the optional, complete qualifier SEQUENCE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy<'a> {
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Optional policy qualifiers in the source encoding.
    pub qualifiers: Option<&'a [u8]>,
}

/// Read all certificate policies. Duplicate policy identifiers reject the list.
pub fn policies(input: &[u8], limits: ParseLimits) -> Result<Vec<Policy<'_>>, Error> {
    rows(List::Policies, Some(input), limits, |layout| {
        Ok(Policy {
            oid: layout.required(0)?,
            qualifiers: layout.optional(2)?,
        })
    })
}

/// One qualifier with its full DER value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyQualifier<'a> {
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Value borrowed from the original encoding.
    pub value: &'a [u8],
}

/// Pass [`Policy::qualifiers`] directly. Absent qualifiers yield an empty vector.
pub fn policy_qualifiers(
    input: Option<&[u8]>,
    limits: ParseLimits,
) -> Result<Vec<PolicyQualifier<'_>>, Error> {
    rows(List::Qualifiers, input, limits, |layout| {
        Ok(PolicyQualifier {
            oid: layout.required(0)?,
            value: layout.required(2)?,
        })
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Corresponding policy identifiers in the issuer and subject domains.
pub struct PolicyMapping<'a> {
    /// Policy OID in the issuing authority's domain.
    pub issuer_policy: &'a [u8],
    /// Policy OID in the subject authority's domain.
    pub subject_policy: &'a [u8],
}

/// Read issuer and subject OID contents from a complete PolicyMappings SEQUENCE.
pub fn policy_mappings(input: &[u8], limits: ParseLimits) -> Result<Vec<PolicyMapping<'_>>, Error> {
    rows(List::Mappings, Some(input), limits, |layout| {
        Ok(PolicyMapping {
            issuer_policy: layout.required(0)?,
            subject_policy: layout.required(2)?,
        })
    })
}

/// Context-specific tag numbers in the GeneralName CHOICE (RFC 5280 §4.2.1.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum GeneralNameKind {
    /// Name form identified by a separate OID.
    OtherName = ffi::TC_FFI_X509_NAME_OTHER_NAME,
    /// Mailbox name.
    Rfc822Name = ffi::TC_FFI_X509_NAME_RFC822_NAME,
    /// Domain name encoded as an IA5String.
    DnsName = ffi::TC_FFI_X509_NAME_DNS_NAME,
    /// X.400 address.
    X400Address = ffi::TC_FFI_X509_NAME_X400_ADDRESS,
    /// Distinguished name encoded as a Name.
    DirectoryName = ffi::TC_FFI_X509_NAME_DIRECTORY_NAME,
    /// Electronic data interchange party name.
    EdiPartyName = ffi::TC_FFI_X509_NAME_EDI_PARTY_NAME,
    /// Uniform Resource Identifier.
    Uri = ffi::TC_FFI_X509_NAME_URI,
    /// IPv4 or IPv6 address, with mask for a name constraint.
    IpAddress = ffi::TC_FFI_X509_NAME_IP_ADDRESS,
    /// Registered object identifier.
    RegisteredId = ffi::TC_FFI_X509_NAME_REGISTERED_ID,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Parsed name choice with its original value bytes.
pub struct GeneralNameValue<'a> {
    /// GeneralName choice identifying the value encoding.
    pub kind: GeneralNameKind,
    /// Borrowed value bytes, excluding the tag and length.
    pub contents: &'a [u8],
}

/// A name with its complete tagged encoding and borrowed contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneralName<'a> {
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Value borrowed from the original encoding.
    pub value: GeneralNameValue<'a>,
}

fn general_name<'a>(layout: Layout<'a, '_>) -> Result<GeneralName<'a>, Error> {
    use GeneralNameKind::*;
    let kind = match u32::try_from(layout.row[4]).map_err(|_| BAD_LAYOUT)? {
        ffi::TC_FFI_X509_NAME_OTHER_NAME => OtherName,
        ffi::TC_FFI_X509_NAME_RFC822_NAME => Rfc822Name,
        ffi::TC_FFI_X509_NAME_DNS_NAME => DnsName,
        ffi::TC_FFI_X509_NAME_X400_ADDRESS => X400Address,
        ffi::TC_FFI_X509_NAME_DIRECTORY_NAME => DirectoryName,
        ffi::TC_FFI_X509_NAME_EDI_PARTY_NAME => EdiPartyName,
        ffi::TC_FFI_X509_NAME_URI => Uri,
        ffi::TC_FFI_X509_NAME_IP_ADDRESS => IpAddress,
        ffi::TC_FFI_X509_NAME_REGISTERED_ID => RegisteredId,
        _ => return Err(BAD_LAYOUT),
    };
    Ok(GeneralName {
        encoded: layout.required(0)?,
        value: GeneralNameValue {
            kind,
            contents: layout.required(2)?,
        },
    })
}

/// Read the complete GeneralNames SEQUENCE, for example a subjectAltName value.
pub fn general_names(input: &[u8], limits: ParseLimits) -> Result<Vec<GeneralName<'_>>, Error> {
    rows(List::GeneralNames, Some(input), limits, general_name)
}

/// Read fields without the SEQUENCE wrapper, such as [`AuthorityCertificate::issuer_names`].
pub fn general_names_contents(
    input: &[u8],
    limits: ParseLimits,
) -> Result<Vec<GeneralName<'_>>, Error> {
    rows(
        List::GeneralNamesContents,
        Some(input),
        limits,
        general_name,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Name constraint base and allowed distance range.
pub struct SubtreeValue<'a> {
    /// Name at the root of the subtree.
    pub base: GeneralNameValue<'a>,
    /// Minimum distance from the subtree root.
    pub minimum: u32,
    /// Maximum distance from the subtree root, when specified.
    pub maximum: Option<u32>,
}

/// A GeneralSubtree with its original tagged base and decoded distances.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneralSubtree<'a> {
    /// Original encoding of the subtree's base name.
    pub encoded_base: &'a [u8],
    /// Value borrowed from the original encoding.
    pub value: SubtreeValue<'a>,
}

/// Read one permitted or excluded list from [`NameConstraints`].
pub fn general_subtrees(
    input: &[u8],
    limits: ParseLimits,
) -> Result<Vec<GeneralSubtree<'_>>, Error> {
    rows(List::Subtrees, Some(input), limits, |layout| {
        let minimum = u32::try_from(layout.row[5]).map_err(|_| BAD_LAYOUT)?;
        let maximum = optional_count(layout.row[6], layout.row[7])?;
        let base = general_name(layout)?;
        Ok(GeneralSubtree {
            encoded_base: base.encoded,
            value: SubtreeValue {
                base: base.value,
                minimum,
                maximum,
            },
        })
    })
}
