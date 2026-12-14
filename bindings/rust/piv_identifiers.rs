// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow the identifiers encoded in a subjectAltName or certificate.
//! Authenticate the certificate and CHUID before relying on a match.
use super::super::{
    parse::{flag, ParseLimits},
    x509_extensions::KeyUsage,
};
use super::{check, ffi, span, CardProfile, Error, Layout, UtcTime};

/// Reader rules for an authenticated TWIC may accept an absent card UUID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    /// Require the identifiers defined by the selected profile.
    Strict,
    /// Apply the TWIC reader rules for paired PIV and TWIC identifiers.
    TwicReader,
}

impl Policy {
    fn flag(self) -> u32 {
        u32::from(self == Self::TwicReader)
    }
}

#[derive(Clone, Copy)]
/// FASC-N and UUID values extracted from certificate names.
pub struct Identifiers<'a> {
    /// Federal Agency Smart Credential Number.
    pub fascn: Option<&'a [u8]>,
    /// Encoded OID contents, excluding the ASN.1 tag and length.
    pub fascn_oid: Option<&'a [u8]>,
    /// Card UUID in URN form.
    pub uuid_urn: Option<&'a [u8]>,
    /// Optional cardholder UUID in URN form.
    pub cardholder_uuid_urn: Option<&'a [u8]>,
}

impl<'a> Identifiers<'a> {
    fn decode(layout: &Layout<'a, '_>) -> Result<Self, Error> {
        Ok(Self {
            fascn: layout.optional(0)?,
            fascn_oid: layout.optional(2)?,
            uuid_urn: layout.optional(4)?,
            cardholder_uuid_urn: layout.optional(6)?,
        })
    }

    /// Read DER GeneralNames from a Card Authentication certificate (9E).
    pub fn card(
        names: &'a [u8],
        profile: CardProfile,
        policy: Policy,
        limits: &mut ParseLimits,
    ) -> Result<Self, Error> {
        let mut row = [0; ffi::TC_FFI_PIV_IDENTIFIERS_ENTRIES as usize];
        // SAFETY: The budget and layout are disjoint from the borrowed input.
        check(unsafe {
            ffi::TC_FFI_piv_card_identifiers_read(
                span(names),
                profile as u32,
                policy.flag(),
                limits.native(),
                &mut limits.work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Self::decode(&Layout {
            input: names,
            row: &row,
        })
    }

    /// Select the card UUID in a PIV Authentication certificate (9A) by CHUID GUID.
    pub fn authentication(
        names: &'a [u8],
        guid: &[u8; 16],
        policy: Policy,
        limits: &mut ParseLimits,
    ) -> Result<Self, Error> {
        let mut row = [0; ffi::TC_FFI_PIV_IDENTIFIERS_ENTRIES as usize];
        // SAFETY: The GUID is read during this call. Only names supplies borrowed outputs.
        check(unsafe {
            ffi::TC_FFI_piv_authentication_identifiers_read(
                span(names),
                span(guid),
                policy.flag(),
                limits.native(),
                &mut limits.work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Self::decode(&Layout {
            input: names,
            row: &row,
        })
    }

    /// Compare parsed identifiers to the authenticated CHUID's FASC-N and GUID.
    pub fn matches(
        &self,
        fascn: &[u8; 25],
        guid: &[u8; 16],
        policy: Policy,
        work: &mut usize,
    ) -> Result<bool, Error> {
        let mut matched = 0;
        // SAFETY: All inputs are readable and both output locations are exclusive.
        check(unsafe {
            ffi::TC_FFI_piv_card_identifiers_match(
                span(self.fascn.unwrap_or_default()),
                span(self.uuid_urn.unwrap_or_default()),
                span(fascn),
                span(guid),
                policy.flag(),
                work,
                &mut matched,
            )
        })?;
        flag(matched as usize)
    }
}

/// Select the slot. PIV Authentication needs the GUID from the authenticated CHUID.
pub enum Slot<'a> {
    /// Card authentication key in slot 9E.
    CardAuthentication,
    /// PIV authentication key in slot 9A.
    PivAuthentication(&'a [u8; 16]),
}

/// Slot usage and identifiers. Certificate trust requires separate validation.
pub struct CertificateIdentity<'a> {
    /// Identity values extracted from the certificate.
    pub identifiers: Identifiers<'a>,
    /// Extended purpose constraints asserted by the certificate.
    pub extended_key_usage: Option<&'a [u8]>,
    /// End of the certificate validity period.
    pub not_after: UtcTime,
    /// Key usage bits required for the selected certificate role.
    pub required_key_usage: KeyUsage,
}

impl<'a> CertificateIdentity<'a> {
    /// Read identity values for this slot and profile. Check the certificate path separately.
    pub fn read(
        input: &'a [u8],
        profile: CardProfile,
        slot: Slot<'_>,
        limits: &mut ParseLimits,
    ) -> Result<Self, Error> {
        let (reference, guid) = match slot {
            Slot::CardAuthentication => (ffi::TC_FFI_CARD_KEY_CARD_AUTHENTICATION, span(&[])),
            Slot::PivAuthentication(guid) => (ffi::TC_FFI_CARD_KEY_PIV_AUTHENTICATION, span(guid)),
        };
        let mut row = [0; ffi::TC_FFI_PIV_CERTIFICATE_IDENTITY_ENTRIES as usize];
        // SAFETY: Native code returns offsets into input and only borrows guid during the call.
        check(unsafe {
            ffi::TC_FFI_piv_certificate_identity_read(
                span(input),
                profile as u32,
                reference,
                guid,
                limits.native(),
                &mut limits.work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        let layout = Layout { input, row: &row };
        Ok(Self {
            identifiers: Identifiers::decode(&layout)?,
            extended_key_usage: layout.optional(8)?,
            not_after: UtcTime::from_fields(&row[10..16])?,
            required_key_usage: KeyUsage::from_bits(row[16])?,
        })
    }
}
