// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrowed views of Extended Access Control card-verifiable certificates.
//! These readers check the encoding. Signature verification, date checks
//! and authorization under a trusted issuer remain separate decisions.

pub use super::parse::{Error, ParseLimits};
use super::{
    ffi::{self, constants},
    parse::{check, flag, layout_enum, narrow, read_bounded, span, Layout, BAD_LAYOUT},
};

layout_enum!(
    /// Algorithm declared by the public key template.
    Algorithm{
        RsaV15=EAC_RSA_V15,
        RsaPss=EAC_RSA_PSS,
        Ecdsa=EAC_ECDSA,
        Ecdh=EAC_ECDH,
    }
);
layout_enum!(
    /// Role in the authorization template.
    Role {
        Terminal=EAC_TERMINAL,
        ForeignDocumentVerifier=EAC_DV_FOREIGN,
        DomesticDocumentVerifier=EAC_DV_DOMESTIC,
        CertificationAuthority=EAC_CVCA,
    }
);
layout_enum!(
    /// Terminal type in the authorization template.
    TerminalType{
        Inspection=EAC_IS,
        Authentication=EAC_AT,
        Signature=EAC_ST,
    }
);

/// Algorithm and original public key fields. Only explicit EC parameters
/// appear here. Resolve omitted parameters from the issuer chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey<'a> {
    pub algorithm_oid: &'a [u8],
    pub algorithm: Algorithm,
    pub hash_bits: u16,
    pub modulus: Option<&'a [u8]>,
    pub exponent: Option<&'a [u8]>,
    pub prime: Option<&'a [u8]>,
    pub a: Option<&'a [u8]>,
    pub b: Option<&'a [u8]>,
    pub generator: Option<&'a [u8]>,
    pub order: Option<&'a [u8]>,
    pub point: Option<&'a [u8]>,
    pub cofactor: Option<&'a [u8]>,
    pub has_domain: bool,
}

const KEY_ENTRIES: usize = ffi::TC_FFI_EAC_CVC_KEY_ENTRIES as usize;

impl<'a> PublicKey<'a> {
    /// Read a standalone 7F49 public key template, including its tag and length.
    pub fn read(input: &'a [u8], limits: ParseLimits) -> Result<Self, Error> {
        let row = read_bounded::<KEY_ENTRIES>(input, limits, ffi::TC_FFI_eac_cvc_public_key_read)?;
        Self::from_layout(input, &row)
    }

    fn from_layout(input: &'a [u8], row: &[usize; KEY_ENTRIES]) -> Result<Self, Error> {
        let layout = Layout { input, row };
        Ok(Self {
            algorithm_oid: layout.required(0)?,
            modulus: layout.optional(2)?,
            exponent: layout.optional(4)?,
            prime: layout.optional(6)?,
            a: layout.optional(8)?,
            b: layout.optional(10)?,
            generator: layout.optional(12)?,
            order: layout.optional(14)?,
            point: layout.optional(16)?,
            cofactor: layout.optional(18)?,
            algorithm: Algorithm::try_from(row[20])?,
            hash_bits: narrow(row[21])?,
            has_domain: flag(row[22])?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl Date {
    fn from_layout(row: &[usize]) -> Result<Self, Error> {
        let &[year, month, day] = row else {
            return Err(BAD_LAYOUT);
        };
        Ok(Self {
            year: narrow(year)?,
            month: narrow(month)?,
            day: narrow(day)?,
        })
    }
}

/// A complete 7F21 certificate. References and permissions borrow the original bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Certificate<'a> {
    pub encoded: &'a [u8],
    /// Original certificate body including its 7F4E tag and length.
    pub signed_data: &'a [u8],
    pub issuer: &'a [u8],
    pub holder: &'a [u8],
    pub authorization_oid: &'a [u8],
    pub authorization: &'a [u8],
    /// Optional tag 65 template, ready to pass to [extensions].
    pub extension_template: Option<&'a [u8]>,
    pub signature: &'a [u8],
    pub public_key: PublicKey<'a>,
    pub effective: Date,
    pub expiration: Date,
    pub role: Role,
    pub terminal_type: TerminalType,
}

impl<'a> Certificate<'a> {
    /// Bound the entire tree, including nested extensions. Parsing consumes no work units.
    pub fn read(input: &'a [u8], limits: ParseLimits) -> Result<Self, Error> {
        let row = read_bounded::<{ ffi::TC_FFI_EAC_CVC_ENTRIES as usize }>(
            input,
            limits,
            ffi::TC_FFI_eac_cvc_read,
        )?;
        let layout = Layout { input, row: &row };
        Ok(Self {
            encoded: input,
            signed_data: layout.required(0)?,
            issuer: layout.required(2)?,
            holder: layout.required(4)?,
            authorization_oid: layout.required(6)?,
            authorization: layout.required(8)?,
            extension_template: layout.optional(10)?,
            signature: layout.required(12)?,
            effective: Date::from_layout(&row[14..17])?,
            expiration: Date::from_layout(&row[17..20])?,
            role: Role::try_from(row[20])?,
            terminal_type: TerminalType::try_from(row[21])?,
            public_key: PublicKey::from_layout(
                input,
                row[22..].try_into().map_err(|_| BAD_LAYOUT)?,
            )?,
        })
    }

    /// Check the subject point and signature widths. Supply the resolved issuer
    /// key and an inherited prime only for a subject with omitted EC parameters.
    /// Verify the signature separately over [Self::signed_data].
    pub fn check_encoding(
        &self,
        issuer: &PublicKey<'_>,
        inherited_prime: Option<&[u8]>,
    ) -> Result<(), Error> {
        let subject = &self.public_key;
        // SAFETY: All byte spans borrow live input for the duration of this read-only call.
        check(unsafe {
            ffi::TC_FFI_eac_cvc_check_encoding(
                subject.algorithm as u32,
                span(subject.point.unwrap_or_default()),
                span(subject.prime.unwrap_or_default()),
                span(self.signature),
                issuer.algorithm as u32,
                span(issuer.modulus.unwrap_or_default()),
                span(issuer.order.unwrap_or_default()),
                span(inherited_prime.unwrap_or_default()),
            )
        })
    }
}

/// An extension OID and its original context-specific fields, in wire order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension<'a> {
    pub oid: &'a [u8],
    pub fields: &'a [u8],
}

/// Validate a complete tag 65 template and borrow its extensions. Pass None
/// for an absent template. Each extension, OID and immediate field uses one element.
pub fn extensions(
    encoded: Option<&[u8]>,
    limits: ParseLimits,
) -> Result<Vec<Extension<'_>>, Error> {
    let input = encoded.unwrap_or_default();
    let mut count = 0;
    // SAFETY: The capacity query borrows input and writes only to count.
    check(unsafe {
        ffi::TC_FFI_eac_cvc_extensions(
            span(input),
            limits.native(),
            core::ptr::null_mut(),
            0,
            &mut count,
        )
    })?;
    if count == 0 {
        return Ok(Vec::new());
    }
    let limit = Error(ffi::TC_FFI_LIMIT);
    const WIDTH: usize = ffi::TC_FFI_EAC_CVC_EXTENSION_ENTRIES as usize;
    let entries = count.checked_mul(WIDTH).ok_or(limit)?;
    let mut table = Vec::new();
    table.try_reserve_exact(entries).map_err(|_| limit)?;
    table.resize(entries, 0);
    let mut written = 0;
    // SAFETY: Input, the allocated table and the written count have separate storage.
    check(unsafe {
        ffi::TC_FFI_eac_cvc_extensions(
            span(input),
            limits.native(),
            table.as_mut_ptr(),
            table.len(),
            &mut written,
        )
    })?;
    if written != count {
        return Err(BAD_LAYOUT);
    }
    let mut items = Vec::new();
    items.try_reserve_exact(count).map_err(|_| limit)?;
    for row in table.chunks_exact(WIDTH) {
        let layout = Layout { input, row };
        items.push(Extension {
            oid: layout.required(0)?,
            fields: layout.required(2)?,
        });
    }
    Ok(items)
}
