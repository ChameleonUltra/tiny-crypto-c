// SPDX-License-Identifier: GPL-2.0-or-later
use super::super::cursor::Cursor;
#[cfg(tc_capability = "x509-name-subtree-read")]
use super::SubtreeValue;
#[cfg(tc_x509_general_reader)]
use super::{GeneralNameKind, GeneralNameValue};
#[cfg(tc_x509_general_reader)]
use crate::tlv::Frames;
use crate::tlv::Limits;
use crate::{borrowed_span, span, Error};
use core::iter::FusedIterator;
#[cfg(tc_x509_general_reader)]
use core::marker::PhantomData;
use tiny_crypto_c_sys as sys;

/// Iterate the RDNs in a complete DER Name SEQUENCE.
#[cfg(tc_capability = "x509-name-distinguished-read")]
pub struct DistinguishedName<'a>(Cursor<'a, sys::TC_TLV_reader>);

#[cfg(tc_capability = "x509-name-distinguished-read")]
impl<'a> DistinguishedName<'a> {
    /// Read a DER distinguished name with the given parsing limits.
    pub fn new(input: &'a [u8], limits: Limits) -> Result<Self, Error> {
        // SAFETY: The cursor borrows the encoded name and copies the parsing limits.
        Cursor::new(input, |out| unsafe {
            sys::TC_X509_name_init(out, span(input), &limits.into())
        })
        .map(Self)
    }
}

#[cfg(tc_capability = "x509-name-distinguished-read")]
impl<'a> Iterator for DistinguishedName<'a> {
    type Item = Result<RelativeDistinguishedName<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.advance(sys::TC_X509_rdn_next, |input, contents| {
            Ok(RelativeDistinguishedName(borrowed_span(input, contents)?))
        })
    }
}

#[cfg(tc_capability = "x509-name-distinguished-read")]
impl FusedIterator for DistinguishedName<'_> {}

/// The validated contents of one RelativeDistinguishedName SET.
#[cfg(tc_capability = "x509-name-distinguished-read")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelativeDistinguishedName<'a>(&'a [u8]);

#[cfg(tc_capability = "x509-name-distinguished-read")]
impl<'a> RelativeDistinguishedName<'a> {
    /// Borrowed value bytes, excluding the tag and length.
    pub fn contents(self) -> &'a [u8] {
        self.0
    }

    /// Iterate validated attributes with a fresh element and depth budget.
    pub fn attributes(self, limits: Limits) -> Result<Attributes<'a>, Error> {
        // SAFETY: The attribute cursor retains the original borrowed RDN bytes.
        Cursor::new(self.0, |out| unsafe {
            sys::TC_X509_rdn_attributes_init(out, span(self.0), &limits.into())
        })
        .map(Attributes)
    }
}

/// One AttributeTypeAndValue. The OID omits its tag and the value retains it.
#[cfg(tc_capability = "x509-name-distinguished-read")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attribute<'a> {
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Encoded attribute value including its ASN.1 tag and length.
    pub value: &'a [u8],
}

/// Iterate the attributes in one RDN.
#[cfg(tc_capability = "x509-name-distinguished-read")]
pub struct Attributes<'a>(Cursor<'a, sys::TC_TLV_reader>);

#[cfg(tc_capability = "x509-name-distinguished-read")]
impl<'a> Iterator for Attributes<'a> {
    type Item = Result<Attribute<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.advance(sys::TC_X509_attribute_next, |input, raw| {
            Ok(Attribute {
                encoded: borrowed_span(input, raw.encoded)?,
                oid: borrowed_span(input, raw.oid)?,
                value: borrowed_span(input, raw.value)?,
            })
        })
    }
}

#[cfg(tc_capability = "x509-name-distinguished-read")]
impl FusedIterator for Attributes<'_> {}

/// One decoded GeneralName, including the original context-specific field.
#[cfg(tc_x509_general_reader)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneralName<'a> {
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Value borrowed from the original encoding.
    pub value: GeneralNameValue<'a>,
}

#[cfg(tc_x509_general_reader)]
fn general_name(input: &[u8], raw: sys::TC_X509_general_name) -> Result<GeneralName<'_>, Error> {
    let kind = match raw.type_ {
        0 => GeneralNameKind::OtherName,
        1 => GeneralNameKind::Rfc822Name,
        2 => GeneralNameKind::DnsName,
        3 => GeneralNameKind::X400Address,
        4 => GeneralNameKind::DirectoryName,
        5 => GeneralNameKind::EdiPartyName,
        6 => GeneralNameKind::Uri,
        7 => GeneralNameKind::IpAddress,
        8 => GeneralNameKind::RegisteredId,
        _ => return Err(Error::NativeFailure),
    };
    Ok(GeneralName {
        encoded: borrowed_span(input, raw.encoded)?,
        value: GeneralNameValue {
            kind,
            contents: borrowed_span(input, raw.value)?,
        },
    })
}

/// Iterate GeneralNames using caller-owned nesting scratch.
#[cfg(any(
    tc_capability = "x509-name-general-read",
    tc_capability = "x509-name-general-contents-read"
))]
pub struct GeneralNames<'a, 'scratch> {
    cursor: Cursor<'a, sys::TC_X509_general_names_reader>,
    scratch: PhantomData<&'scratch mut sys::TC_TLV_frame>,
}

#[cfg(any(
    tc_capability = "x509-name-general-read",
    tc_capability = "x509-name-general-contents-read"
))]
impl<'a, 'scratch> GeneralNames<'a, 'scratch> {
    /// Open a complete nonempty GeneralNames SEQUENCE.
    #[cfg(tc_capability = "x509-name-general-read")]
    pub fn new<const N: usize>(
        input: &'a [u8],
        limits: Limits,
        frames: &'scratch mut Frames<N>,
    ) -> Result<Self, Error> {
        // SAFETY: The cursor keeps the GeneralNames sequence alive throughout traversal.
        let cursor = Cursor::new(input, |out| unsafe {
            sys::TC_X509_general_names_init(out, span(input), &limits.into(), frames.native())
        })?;
        Ok(Self {
            cursor,
            scratch: PhantomData,
        })
    }

    /// Open fields without their SEQUENCE header. An empty input has no items.
    #[cfg(tc_capability = "x509-name-general-contents-read")]
    pub fn from_contents<const N: usize>(
        input: &'a [u8],
        limits: Limits,
        frames: &'scratch mut Frames<N>,
    ) -> Result<Self, Error> {
        // SAFETY: The cursor borrows the implicit contents and copies the parsing limits.
        let cursor = Cursor::new(input, |out| unsafe {
            sys::TC_X509_general_names_contents_init(
                out,
                span(input),
                &limits.into(),
                frames.native(),
            )
        })?;
        Ok(Self {
            cursor,
            scratch: PhantomData,
        })
    }
}

#[cfg(any(
    tc_capability = "x509-name-general-read",
    tc_capability = "x509-name-general-contents-read"
))]
impl<'a> Iterator for GeneralNames<'a, '_> {
    type Item = Result<GeneralName<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.cursor
            .advance(sys::TC_X509_general_name_next, general_name)
    }
}

#[cfg(any(
    tc_capability = "x509-name-general-read",
    tc_capability = "x509-name-general-contents-read"
))]
impl FusedIterator for GeneralNames<'_, '_> {}

/// One decoded subtree with its original encoded base.
#[cfg(tc_capability = "x509-name-subtree-read")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneralSubtree<'a> {
    /// Original encoding of the subtree's base name.
    pub encoded_base: &'a [u8],
    /// Value borrowed from the original encoding.
    pub value: SubtreeValue<'a>,
}

/// Iterate one permitted or excluded subtree list using caller-owned scratch.
#[cfg(tc_capability = "x509-name-subtree-read")]
pub struct GeneralSubtrees<'a, 'scratch> {
    cursor: Cursor<'a, sys::TC_X509_general_subtrees_reader>,
    scratch: PhantomData<&'scratch mut sys::TC_TLV_frame>,
}

#[cfg(tc_capability = "x509-name-subtree-read")]
impl<'a, 'scratch> GeneralSubtrees<'a, 'scratch> {
    /// Open GeneralSubtrees fields without their SEQUENCE header.
    pub fn from_contents<const N: usize>(
        input: &'a [u8],
        limits: Limits,
        frames: &'scratch mut Frames<N>,
    ) -> Result<Self, Error> {
        // SAFETY: The subtree iterator retains its input and owns the initialized reader state.
        let cursor = Cursor::new(input, |out| unsafe {
            sys::TC_X509_general_subtrees_init(out, span(input), &limits.into(), frames.native())
        })?;
        Ok(Self {
            cursor,
            scratch: PhantomData,
        })
    }
}

#[cfg(tc_capability = "x509-name-subtree-read")]
impl<'a> Iterator for GeneralSubtrees<'a, '_> {
    type Item = Result<GeneralSubtree<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.cursor
            .advance(sys::TC_X509_general_subtree_next, |input, raw| {
                let base = general_name(input, raw.base)?;
                Ok(GeneralSubtree {
                    encoded_base: base.encoded,
                    value: SubtreeValue {
                        base: base.value,
                        minimum: raw.minimum,
                        maximum: (raw.has_maximum != 0).then_some(raw.maximum),
                    },
                })
            })
    }
}

#[cfg(tc_capability = "x509-name-subtree-read")]
impl FusedIterator for GeneralSubtrees<'_, '_> {}
