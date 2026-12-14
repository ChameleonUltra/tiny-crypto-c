// SPDX-License-Identifier: GPL-2.0-or-later
use super::{AuthorityKeyIdentifier, OidWorkspace};
use crate::tlv::{Frames, Limits};
use crate::{borrowed_span, optional_borrowed_span, read_status, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// A recognized extension of a certificate revocation list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum CrlExtension {
    /// CRL sequence number assigned by the issuer.
    Number = sys::TC_X509_CRL_EXT_NUMBER,
    /// Identifies the base number required by a delta CRL.
    DeltaIndicator = sys::TC_X509_CRL_EXT_DELTA,
    /// Identifies the public key used to sign the CRL.
    AuthorityKeyIdentifier = sys::TC_X509_CRL_EXT_AUTHORITY,
    /// CRL scope and issuer restrictions carried by this extension.
    IssuingDistributionPoint = sys::TC_X509_CRL_EXT_DISTRIBUTION,
    /// Identifies where to obtain delta CRLs.
    FreshestCrl = sys::TC_X509_CRL_EXT_FRESHEST,
    /// Additional names for the CRL issuer.
    IssuerAlternativeName = sys::TC_X509_CRL_EXT_ISSUER_ALT,
}

/// Certificate classes covered by an issuing distribution point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DistributionScope {
    /// Covers all applicable certificate classes.
    Any,
    /// Restrict the scope to end-entity certificates.
    EndEntity,
    /// Restrict the scope to certification authority certificates.
    CertificateAuthority,
    /// Restrict the scope to attribute certificates.
    AttributeCertificate,
}

/// The two encodings of an issuing distribution point name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DistributionName<'der> {
    /// GeneralNames contents.
    Full(&'der [u8]),
    /// RelativeDistinguishedName SET contents, relative to the issuer.
    RelativeToIssuer(&'der [u8]),
}

/// An issuing distribution point and the scope it declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IssuingDistributionPoint<'der> {
    /// Full encoding borrowed from the input.
    pub encoded: &'der [u8],
    /// Distribution point name limiting the CRL scope.
    pub name: Option<DistributionName<'der>>,
    /// Certificate classes covered by this distribution point.
    pub scope: DistributionScope,
    /// Bitmap of ReasonFlags positions, with bit 0 reserved by RFC 5280.
    pub reasons: Option<u16>,
    /// Whether this list may cover certificates from other issuers.
    pub indirect: bool,
}

/// Decoded fields of a CRL's Extensions SEQUENCE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrlExtensions<'der> {
    /// DER INTEGER contents, including any required sign octet.
    pub number: Option<&'der [u8]>,
    /// Base CRL number from a delta indicator, as DER INTEGER contents.
    pub base_number: Option<&'der [u8]>,
    /// Identifier of the key used to sign this list.
    pub authority_key_identifier: Option<AuthorityKeyIdentifier<'der>>,
    /// Issuer-defined scope of the list.
    pub issuing_distribution_point: Option<IssuingDistributionPoint<'der>>,
    /// DER CRLDistributionPoints SEQUENCE.
    pub freshest: Option<&'der [u8]>,
    /// Issuer GeneralNames contents.
    pub issuer_alternative_names: Option<&'der [u8]>,
    /// Encoded OID value of the first unrecognized critical extension.
    pub unknown_critical_oid: Option<&'der [u8]>,
    critical: u32,
}

impl CrlExtensions<'_> {
    /// Whether a recognized extension was present and marked critical.
    pub const fn is_critical(&self, extension: CrlExtension) -> bool {
        self.critical & extension as u32 != 0
    }
}

/// Decode a CRL's Extensions SEQUENCE, checking syntax and duplicate OIDs.
///
/// Pass `None` if the CRL omits the extension sequence. Reserve one scratch
/// slot per extension. Results borrow the DER and release both scratch
/// buffers at return. The caller applies criticality and scope policy.
/// A truncated outer sequence returns [Error::Truncated].
pub fn read_crl_extensions<'der, const DEPTH: usize, const OIDS: usize>(
    encoded: Option<&'der [u8]>,
    limits: Limits,
    frames: &mut Frames<DEPTH>,
    oids: &mut OidWorkspace<OIDS>,
    work: &mut usize,
) -> Result<CrlExtensions<'der>, Error> {
    let workspace = sys::TC_X509_workspace {
        frames: frames.native(),
        extension_oids: oids.slots.as_mut_ptr().cast(),
        extension_capacity: OIDS,
    };
    let absent = sys::TC_bytes {
        data: core::ptr::null(),
        length: 0,
    };
    let mut output = MaybeUninit::uninit();
    // SAFETY: C borrows the immutable DER and writes only to exclusive scratch and output.
    read_status(unsafe {
        sys::TC_X509_crl_extensions_read(
            encoded.map_or(absent, span),
            &limits.into(),
            &workspace,
            work,
            output.as_mut_ptr(),
        )
    })?;
    // SAFETY: The reader initialized the extension view, including any absent fields.
    let raw = unsafe { output.assume_init() };
    let input = encoded.unwrap_or_default();
    let authority = if raw.present & sys::TC_X509_CRL_EXT_AUTHORITY != 0 {
        Some(AuthorityKeyIdentifier::from_native(input, raw.authority)?)
    } else {
        None
    };
    let distribution = if let Some(der) = optional_borrowed_span(input, raw.distribution_encoded)? {
        let distribution = raw.distribution;
        let name = if distribution.name.encoded.length != 0 {
            let contents = borrowed_span(input, distribution.name.contents)?;
            Some(if distribution.name.relative != 0 {
                DistributionName::RelativeToIssuer(contents)
            } else {
                DistributionName::Full(contents)
            })
        } else {
            None
        };
        let scope = match (
            distribution.user_only,
            distribution.ca_only,
            distribution.attribute_only,
        ) {
            (1, 0, 0) => DistributionScope::EndEntity,
            (0, 1, 0) => DistributionScope::CertificateAuthority,
            (0, 0, 1) => DistributionScope::AttributeCertificate,
            (0, 0, 0) => DistributionScope::Any,
            _ => return Err(Error::NativeFailure),
        };
        Some(IssuingDistributionPoint {
            encoded: der,
            name,
            scope,
            reasons: (distribution.has_reasons != 0).then_some(distribution.reasons),
            indirect: distribution.indirect != 0,
        })
    } else {
        None
    };
    Ok(CrlExtensions {
        number: optional_borrowed_span(input, raw.number)?,
        base_number: optional_borrowed_span(input, raw.base_number)?,
        authority_key_identifier: authority,
        issuing_distribution_point: distribution,
        freshest: optional_borrowed_span(input, raw.freshest)?,
        issuer_alternative_names: optional_borrowed_span(input, raw.issuer_alt)?,
        unknown_critical_oid: optional_borrowed_span(input, raw.unknown_critical_oid)?,
        critical: raw.critical,
    })
}
