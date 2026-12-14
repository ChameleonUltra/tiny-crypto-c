// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Inspect RFC 5914 TrustAnchorList records and their normalized path controls.
//! The application authorizes each proposed anchor independently before use.

pub use super::parse::{Error, ParseLimits};
use super::{
    ffi::{self, constants},
    parse::{check, flag, layout_enum, narrow, span, Algorithm, Layout, BAD_LAYOUT},
    x509_extensions::NameConstraints,
};
use core::num::NonZeroU32;

layout_enum!(
    /// X.509 key metadata uses native curve identifiers, including curves
    /// outside the installed point-operation API.
    NamedCurve {
        P192=EC_P192,
        P224=EC_P224,
        P256=EC_P256,
        P384=EC_P384,
        P521=EC_P521,
        Secp256k1=EC_SECP256K1,
        BrainpoolP256=EC_BRAINPOOL_P256,
        BrainpoolP384=EC_BRAINPOOL_P384,
        BrainpoolP512=EC_BRAINPOOL_P512,
    }
);

/// Decoded key fields. Unknown algorithms retain the original OID and key bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicKeyKind<'a> {
    Rsa {
        modulus: &'a [u8],
        exponent: &'a [u8],
        pss_only: bool,
    },
    Ec {
        curve: Option<NamedCurve>,
        curve_oid: &'a [u8],
    },
    Dsa,
    Ed25519,
    Ed448,
    X25519,
    X448,
    Unknown,
}

#[derive(Debug)]
pub struct PublicKey<'a> {
    pub algorithm: Algorithm<'a>,
    pub encoded_key: &'a [u8],
    pub kind: PublicKeyKind<'a>,
    pub bits: Option<NonZeroU32>,
}

impl<'a> PublicKey<'a> {
    /// Decode DER SubjectPublicKeyInfo, borrowing its encoded fields.
    /// Check EC point membership separately before key agreement.
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let mut row = [0usize; 15];
        // SAFETY: The fixed layout is writable and disjoint from the input.
        check(unsafe {
            ffi::TC_FFI_x509_subject_public_key(span(input), row.as_mut_ptr(), row.len())
        })?;
        Self::from_layout(input, &row[..12], &row[12..])
    }

    fn from_layout(input: &'a [u8], row: &[usize], metadata: &[usize]) -> Result<Self, Error> {
        let layout = Layout { input, row };
        let key_type = narrow::<i32>(metadata[0])?;
        let kind = match key_type {
            constants::KEY_RSA | constants::KEY_RSA_PSS => PublicKeyKind::Rsa {
                modulus: layout.required(6)?,
                exponent: layout.required(8)?,
                pss_only: key_type == constants::KEY_RSA_PSS,
            },
            constants::KEY_EC => PublicKeyKind::Ec {
                curve: if metadata[1] == constants::EC_UNKNOWN as usize {
                    None
                } else {
                    Some(NamedCurve::try_from(metadata[1])?)
                },
                curve_oid: layout.required(10)?,
            },
            constants::KEY_DSA => PublicKeyKind::Dsa,
            constants::KEY_ED25519 => PublicKeyKind::Ed25519,
            constants::KEY_ED448 => PublicKeyKind::Ed448,
            constants::KEY_X25519 => PublicKeyKind::X25519,
            constants::KEY_X448 => PublicKeyKind::X448,
            constants::KEY_UNKNOWN => PublicKeyKind::Unknown,
            _ => return Err(BAD_LAYOUT),
        };
        Ok(Self {
            algorithm: layout.algorithm(0)?,
            encoded_key: layout.required(4)?,
            kind,
            bits: NonZeroU32::new(narrow(metadata[2])?),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PolicyFlags {
    pub require_explicit_policy: bool,
    pub inhibit_mapping: bool,
    pub inhibit_any_policy: bool,
}

/// Controls in certPath that replace corresponding certificate constraints.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReplacedControls {
    pub policy_set: bool,
    pub policy_flags: bool,
    pub name_constraints: bool,
    pub path_length: bool,
}

/// A candidate anchor. All byte and text fields borrow the original list.
#[derive(Debug)]
pub struct TrustAnchor<'a> {
    /// Complete DER Name when path controls are present.
    pub subject: Option<&'a [u8]>,
    pub public_key: PublicKey<'a>,
    pub names: NameConstraints<'a>,
    pub key_identifier: Option<&'a [u8]>,
    pub title: Option<&'a str>,
    pub title_language: Option<&'a str>,
    /// CertificatePolicies SEQUENCE contents.
    pub policy_set: Option<&'a [u8]>,
    pub policy_flags: PolicyFlags,
    pub allows_crl_signing: bool,
    pub replaced_controls: ReplacedControls,
    /// Maximum number of non-self-issued intermediates below the anchor.
    pub path_length: Option<usize>,
    /// True for a TrustAnchorInfo without certPath.
    pub x509_unusable: bool,
    /// TrustAnchorInfo extensions, separate from the certificate's own extensions.
    pub extensions: Option<&'a [u8]>,
    pub certificate_extensions: Option<&'a [u8]>,
}

impl<'a> TrustAnchor<'a> {
    fn from_layout(input: &'a [u8], row: &[usize]) -> Result<Self, Error> {
        let layout = Layout { input, row };
        let policy = narrow::<i32>(row[33])?;
        let usage = narrow::<i32>(row[34])?;
        let replaced = narrow::<i32>(row[35])?;
        // Unknown control bits could change the constraints carried by the anchor.
        if policy
            & !(constants::X509_PATH_REQUIRE_EXPLICIT_POLICY
                | constants::X509_PATH_INHIBIT_MAPPING
                | constants::X509_PATH_INHIBIT_ANY_POLICY)
            != 0
            || usage & !constants::X509_ANCHOR_USAGE_CRL_SIGN != 0
            || replaced
                & !(constants::X509_ANCHOR_REPLACED_POLICY_SET
                    | constants::X509_ANCHOR_REPLACED_POLICY_FLAGS
                    | constants::X509_ANCHOR_REPLACED_NAMES
                    | constants::X509_ANCHOR_REPLACED_PATH_LEN)
                != 0
        {
            return Err(BAD_LAYOUT);
        }
        Ok(Self {
            subject: layout.optional(0)?,
            public_key: PublicKey::from_layout(input, &row[2..14], &row[30..33])?,
            names: NameConstraints {
                permitted: layout.optional(14)?,
                excluded: layout.optional(16)?,
            },
            key_identifier: layout.optional(18)?,
            title: layout.optional_text(20)?,
            title_language: layout.optional_text(22)?,
            policy_set: layout.optional(24)?,
            extensions: layout.optional(26)?,
            certificate_extensions: layout.optional(28)?,
            policy_flags: PolicyFlags {
                require_explicit_policy: policy & constants::X509_PATH_REQUIRE_EXPLICIT_POLICY != 0,
                inhibit_mapping: policy & constants::X509_PATH_INHIBIT_MAPPING != 0,
                inhibit_any_policy: policy & constants::X509_PATH_INHIBIT_ANY_POLICY != 0,
            },
            allows_crl_signing: usage & constants::X509_ANCHOR_USAGE_CRL_SIGN != 0,
            replaced_controls: ReplacedControls {
                policy_set: replaced & constants::X509_ANCHOR_REPLACED_POLICY_SET != 0,
                policy_flags: replaced & constants::X509_ANCHOR_REPLACED_POLICY_FLAGS != 0,
                name_constraints: replaced & constants::X509_ANCHOR_REPLACED_NAMES != 0,
                path_length: replaced & constants::X509_ANCHOR_REPLACED_PATH_LEN != 0,
            },
            path_length: flag(row[37])?.then_some(row[36]),
            x509_unusable: flag(row[38])?,
        })
    }
}

/// Decode all anchors or return one error. Set max_anchors to a nonzero
/// limit for this list. The reader charges no work units and retains no scratch.
pub fn read_trust_anchors(
    input: &[u8],
    limits: ParseLimits,
    max_anchors: usize,
) -> Result<Vec<TrustAnchor<'_>>, Error> {
    if max_anchors == 0 {
        return Err(Error(ffi::TC_FFI_ARGUMENT));
    }
    let limit = Error(ffi::TC_FFI_LIMIT);
    // Each choice needs an element with at least a tag and length. Reserve
    // one slot for malformed inputs so the native reader can report the error.
    let slots = max_anchors
        .min(limits.max_elements)
        .min(limits.max_input.min(input.len()) / 2)
        .max(1);
    const WIDTH: usize = ffi::TC_FFI_X509_TRUST_ANCHOR_ENTRIES as usize;
    let capacity = slots.checked_mul(WIDTH).ok_or(limit)?;
    let mut table = Vec::new();
    table.try_reserve_exact(capacity).map_err(|_| limit)?;
    table.resize(capacity, 0);
    let mut count = 0;
    // SAFETY: The DER, full writable table and record count have disjoint live storage.
    check(unsafe {
        ffi::TC_FFI_x509_trust_anchors_read(
            span(input),
            limits.native(),
            table.as_mut_ptr(),
            table.len(),
            &mut count,
        )
    })?;
    if count == 0 || count > slots {
        return Err(BAD_LAYOUT);
    }
    let mut anchors = Vec::new();
    anchors.try_reserve_exact(count).map_err(|_| limit)?;
    for row in table[..count * WIDTH].chunks_exact(WIDTH) {
        anchors.push(TrustAnchor::from_layout(input, row)?);
    }
    Ok(anchors)
}
