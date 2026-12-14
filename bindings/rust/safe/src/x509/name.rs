// SPDX-License-Identifier: GPL-2.0-or-later
//! Distinguished Names, alternative names, and name constraints.
//!
//! Readers borrow the DER bytes. Consume a reader through its last item to
//! check the complete sequence. Comparison functions use the same bounded
//! matching rules as the C library.

#[cfg(tc_x509_name_reader)]
mod reader;
#[cfg(tc_x509_name_reader)]
pub use reader::*;

#[cfg(any(
    tc_x509_crl_prepare,
    tc_capability = "x509-name-equal",
    tc_capability = "x509-name-within",
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-constraints-check"
))]
mod compare;
#[cfg(any(
    tc_x509_crl_prepare,
    tc_capability = "x509-name-equal",
    tc_capability = "x509-name-within",
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-constraints-check"
))]
pub use compare::*;

/// ASN.1 choice in a GeneralName.
#[cfg(tc_x509_general_name)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum GeneralNameKind {
    /// Name form identified by a separate OID.
    OtherName = 0,
    /// Mailbox name.
    Rfc822Name = 1,
    /// Domain name encoded as an IA5String.
    DnsName = 2,
    /// X.400 address.
    X400Address = 3,
    /// Distinguished name encoded as a Name.
    DirectoryName = 4,
    /// Electronic data interchange party name.
    EdiPartyName = 5,
    /// Uniform Resource Identifier.
    Uri = 6,
    /// IPv4 or IPv6 address, with mask for a name constraint.
    IpAddress = 7,
    /// Registered object identifier.
    RegisteredId = 8,
}

/// A GeneralName choice and the bytes inside its context-specific tag.
///
/// For directoryName, these bytes contain a complete DER Name. In a
/// subtree, an IP value contains the address followed by its mask.
#[cfg(tc_x509_general_name)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneralNameValue<'a> {
    /// GeneralName choice identifying the value encoding.
    pub kind: GeneralNameKind,
    /// Borrowed value bytes, excluding the tag and length.
    pub contents: &'a [u8],
}

/// A subtree base and its optional distances.
#[cfg(any(
    tc_capability = "x509-name-subtree-read",
    tc_capability = "x509-name-general-within"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubtreeValue<'a> {
    /// Name at the root of the subtree.
    pub base: GeneralNameValue<'a>,
    /// Minimum distance from the subtree root.
    pub minimum: u32,
    /// Maximum distance from the subtree root, when specified.
    pub maximum: Option<u32>,
}
