// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Inspect DER X.509 certificate revocation lists (CRLs).
//! Both readers borrow input and charge the same remaining work budget,
//! including on failure. The host supplies 32 frames and 128 extension OID slots.
//! Verify the signature, issuer, scope and freshness before applying a CRL.

pub use super::parse::{Error, ParseLimits};
use super::{
    ffi::{self, constants},
    parse::{check, flag, narrow, span, Algorithm, Layout, BAD_LAYOUT},
    validation::UtcTime,
    x509_extensions::{authority_from_layout, AuthorityKeyIdentifier},
};

type Reader = unsafe extern "C" fn(
    ffi::TC_FFI_bytes,
    ffi::TC_FFI_limits,
    *mut usize,
    *mut usize,
    usize,
) -> i32;
fn read<const N: usize>(
    input: &[u8],
    limits: &mut ParseLimits,
    reader: Reader,
) -> Result<[usize; N], Error> {
    let mut row = [0; N];
    // SAFETY: The work counter, input and output row are disjoint and live throughout the call.
    check(unsafe {
        reader(
            span(input),
            limits.native(),
            &mut limits.work,
            row.as_mut_ptr(),
            row.len(),
        )
    })?;
    Ok(row)
}

/// Fields of one complete DER CertificateList.
#[derive(Debug)]
pub struct RevocationList<'a> {
    pub encoded: &'a [u8],
    /// The original TBSCertList, including its tag and length.
    pub signed_bytes: &'a [u8],
    pub issuer: &'a [u8],
    pub signature: &'a [u8],
    pub signature_algorithm: Algorithm<'a>,
    /// The entire revokedCertificates SEQUENCE, if present.
    pub revoked_certificates: Option<&'a [u8]>,
    /// Pass this complete SEQUENCE to [read_crl_extensions].
    pub extensions: Option<&'a [u8]>,
    pub this_update: UtcTime,
    pub next_update: Option<UtcTime>,
    pub version: u8,
}

/// Check the structure of the list and each revoked entry.
pub fn read_revocation_list<'a>(
    input: &'a [u8],
    limits: &mut ParseLimits,
) -> Result<RevocationList<'a>, Error> {
    let row = read::<{ ffi::TC_FFI_X509_CRL_ENTRIES as usize }>(
        input,
        limits,
        ffi::TC_FFI_x509_crl_read,
    )?;
    let layout = Layout { input, row: &row };
    Ok(RevocationList {
        encoded: input,
        signed_bytes: layout.required(0)?,
        issuer: layout.required(2)?,
        signature: layout.required(4)?,
        revoked_certificates: layout.optional(6)?,
        extensions: layout.optional(8)?,
        signature_algorithm: layout.algorithm(10)?,
        this_update: UtcTime::from_fields(&row[14..20])?,
        next_update: flag(row[27])?
            .then(|| UtcTime::from_fields(&row[20..26]))
            .transpose()?,
        version: narrow(row[26])?,
    })
}

/// Recognized CRL extension types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum CrlExtension {
    Number = constants::X509_CRL_EXT_NUMBER as u32,
    DeltaIndicator = constants::X509_CRL_EXT_DELTA as u32,
    AuthorityKeyIdentifier = constants::X509_CRL_EXT_AUTHORITY as u32,
    IssuingDistributionPoint = constants::X509_CRL_EXT_DISTRIBUTION as u32,
    FreshestCrl = constants::X509_CRL_EXT_FRESHEST as u32,
    IssuerAlternativeName = constants::X509_CRL_EXT_ISSUER_ALT as u32,
}

/// A set of recognized extension types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtensionSet(u32);
impl ExtensionSet {
    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn contains(self, kind: CrlExtension) -> bool {
        self.0 & kind as u32 != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DistributionScope {
    Any,
    EndEntity,
    CertificateAuthority,
    AttributeCertificate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DistributionName<'a> {
    pub encoded: &'a [u8],
    /// GeneralNames contents, or an RDN relative to the issuer.
    pub contents: &'a [u8],
    pub relative: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IssuingDistributionPoint<'a> {
    pub encoded: &'a [u8],
    pub name: Option<DistributionName<'a>>,
    pub scope: DistributionScope,
    /// ReasonFlags positions, with bit zero reserved.
    pub reasons: Option<u16>,
    pub indirect: bool,
}

fn distribution<'a>(
    layout: &Layout<'a, '_>,
) -> Result<Option<IssuingDistributionPoint<'a>>, Error> {
    let Some(encoded) = layout.optional(4)? else {
        return Ok(None);
    };
    let row = layout.row;
    let name = match (layout.optional(18)?, layout.optional(20)?, flag(row[26])?) {
        (Some(encoded), Some(contents), relative) => Some(DistributionName {
            encoded,
            contents,
            relative,
        }),
        (None, None, false) => None,
        _ => return Err(BAD_LAYOUT),
    };
    let scope = match (flag(row[29])?, flag(row[30])?, flag(row[32])?) {
        (false, false, false) => DistributionScope::Any,
        (true, false, false) => DistributionScope::EndEntity,
        (false, true, false) => DistributionScope::CertificateAuthority,
        (false, false, true) => DistributionScope::AttributeCertificate,
        _ => return Err(BAD_LAYOUT),
    };
    Ok(Some(IssuingDistributionPoint {
        encoded,
        name,
        scope,
        reasons: flag(row[28])?.then(|| narrow(row[27])).transpose()?,
        indirect: flag(row[31])?,
    }))
}

/// CRL extension fields borrowed from the original Extensions SEQUENCE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrlExtensions<'a> {
    /// DER INTEGER contents, including any sign octet.
    pub number: Option<&'a [u8]>,
    pub base_number: Option<&'a [u8]>,
    pub authority_key_identifier: Option<AuthorityKeyIdentifier<'a>>,
    pub issuing_distribution_point: Option<IssuingDistributionPoint<'a>>,
    pub freshest: Option<&'a [u8]>,
    pub issuer_alternative_names: Option<&'a [u8]>,
    /// First unknown critical OID. Reject unsupported critical extensions before use.
    pub unknown_critical_oid: Option<&'a [u8]>,
    pub present: ExtensionSet,
    pub critical: ExtensionSet,
}

/// Check extension syntax and uniqueness. Pass None for an absent sequence.
pub fn read_crl_extensions<'a>(
    encoded: Option<&'a [u8]>,
    limits: &mut ParseLimits,
) -> Result<CrlExtensions<'a>, Error> {
    let input = encoded.unwrap_or_default();
    let row = read::<{ ffi::TC_FFI_X509_CRL_EXTENSIONS_ENTRIES as usize }>(
        input,
        limits,
        ffi::TC_FFI_x509_crl_extensions_read,
    )?;
    let layout = Layout { input, row: &row };
    let present = ExtensionSet(narrow(row[22])?);
    let authority_key_identifier = if present.contains(CrlExtension::AuthorityKeyIdentifier) {
        Some(authority_from_layout(
            &layout,
            12,
            flag(row[24])?,
            flag(row[25])?,
        )?)
    } else {
        None
    };
    Ok(CrlExtensions {
        number: layout.optional(0)?,
        base_number: layout.optional(2)?,
        issuing_distribution_point: distribution(&layout)?,
        freshest: layout.optional(6)?,
        issuer_alternative_names: layout.optional(8)?,
        unknown_critical_oid: layout.optional(10)?,
        authority_key_identifier,
        present,
        critical: ExtensionSet(narrow(row[23])?),
    })
}
