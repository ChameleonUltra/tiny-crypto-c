// SPDX-License-Identifier: GPL-2.0-or-later
use super::super::cursor::Cursor;
#[cfg(tc_capability = "x509-extension-policies")]
use super::OidWorkspace;
use super::{borrowed_span, sys, Error, Limits};
use core::iter::FusedIterator;
#[cfg(tc_capability = "x509-extension-policies")]
use core::marker::PhantomData;
#[cfg(tc_capability = "x509-extension-policies")]
use core::mem::MaybeUninit;

/// One certificate extension. The value is the contents of extnValue.
#[cfg(tc_capability = "x509-extension-iterate")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension<'a> {
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Contents of the extension's OCTET STRING.
    pub value: &'a [u8],
    /// Whether an unrecognized extension requires rejection.
    pub critical: bool,
}

/// Read a complete Extensions SEQUENCE, or pass None for an absent sequence.
#[cfg(tc_capability = "x509-extension-iterate")]
pub struct Extensions<'a>(Cursor<'a, sys::TC_TLV_reader>);

#[cfg(tc_capability = "x509-extension-iterate")]
impl<'a> Extensions<'a> {
    /// Start bounded traversal of the optional encoded extension sequence.
    pub fn new(input: Option<&'a [u8]>, limits: Limits) -> Result<Self, Error> {
        // SAFETY: The cursor retains the optional extension bytes and copies the supplied limits.
        Cursor::new(input.unwrap_or_default(), |out| unsafe {
            sys::TC_X509_extensions_init(out, crate::optional_span(input), &limits.into())
        })
        .map(Self)
    }
}

#[cfg(tc_capability = "x509-extension-iterate")]
impl<'a> Iterator for Extensions<'a> {
    type Item = Result<Extension<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .advance(sys::TC_X509_extension_next, |input, extension| {
                Ok(Extension {
                    oid: borrowed_span(input, extension.oid)?,
                    value: borrowed_span(input, extension.value)?,
                    critical: extension.critical != 0,
                })
            })
    }
}

#[cfg(tc_capability = "x509-extension-iterate")]
impl FusedIterator for Extensions<'_> {}

/// The two policy OIDs in one PolicyMappings entry.
#[cfg(tc_capability = "x509-extension-policy-mappings")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyMapping<'a> {
    /// Policy OID in the issuing authority's domain.
    pub issuer_policy: &'a [u8],
    /// Policy OID in the subject authority's domain.
    pub subject_policy: &'a [u8],
}

#[cfg(tc_capability = "x509-extension-policy-mappings")]
/// Iterate issuer-to-subject policy mappings, reporting malformed entries.
pub struct PolicyMappings<'a>(Cursor<'a, sys::TC_TLV_reader>);

#[cfg(tc_capability = "x509-extension-policy-mappings")]
impl<'a> PolicyMappings<'a> {
    /// Open a nonempty PolicyMappings sequence.
    pub fn new(input: &'a [u8], limits: Limits) -> Result<Self, Error> {
        // SAFETY: The policy cursor keeps the encoded sequence borrowed through iteration.
        Cursor::new(input, |out| unsafe {
            sys::TC_X509_policy_mappings_init(out, crate::span(input), &limits.into())
        })
        .map(Self)
    }
}

#[cfg(tc_capability = "x509-extension-policy-mappings")]
impl<'a> Iterator for PolicyMappings<'a> {
    type Item = Result<PolicyMapping<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .advance(sys::TC_X509_policy_mapping_next, |input, mapping| {
                Ok(PolicyMapping {
                    issuer_policy: borrowed_span(input, mapping.issuer_policy)?,
                    subject_policy: borrowed_span(input, mapping.subject_policy)?,
                })
            })
    }
}

#[cfg(tc_capability = "x509-extension-policy-mappings")]
impl FusedIterator for PolicyMappings<'_> {}

/// One policy identifier and its optional complete qualifiers SEQUENCE.
#[cfg(tc_capability = "x509-extension-policies")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy<'a> {
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Optional policy qualifiers in the source encoding.
    pub qualifiers: Option<&'a [u8]>,
}

/// Bounded CertificatePolicies reader that checks for duplicate OIDs.
#[cfg(tc_capability = "x509-extension-policies")]
pub struct Policies<'a, 'scratch> {
    cursor: Cursor<'a, sys::TC_X509_policy_reader>,
    scratch: PhantomData<&'scratch mut [MaybeUninit<sys::TC_bytes>]>,
}

#[cfg(tc_capability = "x509-extension-policies")]
impl<'a, 'scratch> Policies<'a, 'scratch> {
    /// Open a nonempty policy list. Reserve one slot per policy.
    pub fn new<const N: usize>(
        input: &'a [u8],
        limits: Limits,
        workspace: &'scratch mut OidWorkspace<N>,
    ) -> Result<Self, Error> {
        // SAFETY: The policy iterator holds both the input and exclusive OID scratch borrow.
        let cursor = Cursor::new(input, |out| unsafe {
            sys::TC_X509_policies_init(
                out,
                crate::span(input),
                &limits.into(),
                workspace.slots.as_mut_ptr().cast(),
                N,
            )
        })?;
        Ok(Self {
            cursor,
            scratch: PhantomData,
        })
    }
}

#[cfg(tc_capability = "x509-extension-policies")]
impl<'a> Iterator for Policies<'a, '_> {
    type Item = Result<Policy<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.cursor
            .advance(sys::TC_X509_policy_next, |input, policy| {
                Ok(Policy {
                    oid: borrowed_span(input, policy.oid)?,
                    qualifiers: crate::optional_borrowed_span(input, policy.qualifiers)?,
                })
            })
    }
}

#[cfg(tc_capability = "x509-extension-policies")]
impl FusedIterator for Policies<'_, '_> {}

/// One qualifier identifier and full DER value under that identifier.
#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyQualifier<'a> {
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Value borrowed from the original encoding.
    pub value: &'a [u8],
}

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
/// Iterate policy qualifier identifiers and encoded values.
pub struct PolicyQualifiers<'a>(Cursor<'a, sys::TC_TLV_reader>);

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
impl<'a> PolicyQualifiers<'a> {
    /// Open a qualifier sequence, or pass None for absent qualifiers.
    pub fn new(input: Option<&'a [u8]>, limits: Limits) -> Result<Self, Error> {
        // SAFETY: The qualifier cursor retains the sequence when present and copies the limits.
        Cursor::new(input.unwrap_or_default(), |out| unsafe {
            sys::TC_X509_policy_qualifiers_init(out, crate::optional_span(input), &limits.into())
        })
        .map(Self)
    }
}

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
impl<'a> Iterator for PolicyQualifiers<'a> {
    type Item = Result<PolicyQualifier<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .advance(sys::TC_X509_policy_qualifier_next, |input, qualifier| {
                Ok(PolicyQualifier {
                    oid: borrowed_span(input, qualifier.oid)?,
                    value: borrowed_span(input, qualifier.value)?,
                })
            })
    }
}

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
impl FusedIterator for PolicyQualifiers<'_> {}
