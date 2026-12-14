// SPDX-License-Identifier: GPL-2.0-or-later
//! Read configured trust anchors and their normalized certificate path controls.
//!
//! Load anchors from a trusted source. These readers check encoding and policy
//! fields. The application decides which anchors to trust.

#[cfg(tc_capability = "x509-trust-anchor-from-certificate")]
use super::cursor::read_native;
#[cfg(tc_x509_anchor_list)]
use super::cursor::Cursor;
#[cfg(tc_x509_anchor_read)]
use super::CertificateWorkspace;
use super::PublicKey;
#[cfg(tc_x509_anchor_read)]
use crate::optional_borrowed_span;
use crate::span;
#[cfg(tc_x509_anchor_read)]
use crate::tlv::Limits;
#[cfg(tc_x509_anchor_read)]
use crate::Error;
#[cfg(tc_x509_anchor_list)]
use core::{iter::FusedIterator, marker::PhantomData};
use tiny_crypto_c_sys as sys;

/// The path policy flags attached to an anchor.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PolicyFlags {
    /// Require the path to retain an explicit policy.
    pub require_explicit_policy: bool,
    /// Prevent policy mappings below this anchor.
    pub inhibit_mapping: bool,
    /// Prevent `anyPolicy` below this anchor.
    pub inhibit_any_policy: bool,
}

/// Fields of CertPathControls that replace the corresponding certificate values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReplacedControls {
    /// The anchor's policy set replaces the certificate value.
    pub policy_set: bool,
    /// The anchor's policy flags replace the certificate values.
    pub policy_flags: bool,
    /// The anchor's name constraints replace the certificate values.
    pub name_constraints: bool,
    /// The anchor's path length replaces the certificate value.
    pub path_length: bool,
}

/// A borrowed trust anchor and its normalized path rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustAnchor<'a> {
    /// A complete DER Name. A TrustAnchorInfo without certPath has no subject.
    pub subject: Option<&'a [u8]>,
    /// Public key trusted for certificates issued by this anchor.
    pub public_key: PublicKey<'a>,
    /// Optional key identifier used to match the anchor.
    pub key_identifier: Option<&'a [u8]>,
    /// Optional human-readable anchor title.
    pub title: Option<&'a str>,
    /// Optional language tag for `title`.
    pub title_language: Option<&'a str>,
    /// GeneralSubtrees contents. The SEQUENCE headers are omitted.
    pub permitted_subtrees: Option<&'a [u8]>,
    /// Name subtrees excluded by the issuer.
    pub excluded_subtrees: Option<&'a [u8]>,
    /// The contents of the normalized CertificatePolicies sequence.
    pub policy_set: Option<&'a [u8]>,
    /// Policy processing flags applied below this anchor.
    pub policy_flags: PolicyFlags,
    /// Maximum non-self-issued intermediates below the anchor.
    /// Honor any unreplaced `basicConstraints` path length in the extensions.
    pub path_length: Option<usize>,
    /// Whether this anchor is authorized to sign CRLs.
    pub allows_crl_signing: bool,
    /// Which anchor controls replace certificate extension values.
    pub replaced_controls: ReplacedControls,
    /// TrustAnchorInfo and certificate extension sequences, without their headers.
    pub extensions: Option<&'a [u8]>,
    /// Extensions from the certificate used to define this anchor, if present.
    pub certificate_extensions: Option<&'a [u8]>,
}

#[cfg(tc_x509_anchor_read)]
fn text(input: &[u8], raw: sys::TC_bytes) -> Result<Option<&str>, Error> {
    optional_borrowed_span(input, raw)?
        .map(|bytes| core::str::from_utf8(bytes).map_err(|_| Error::NativeFailure))
        .transpose()
}

#[cfg(tc_x509_anchor_read)]
fn anchor(input: &[u8], raw: sys::TC_X509_store_anchor) -> Result<TrustAnchor<'_>, Error> {
    let flags = raw.policy_flags;
    let replaced = raw.replaced_controls;
    Ok(TrustAnchor {
        subject: optional_borrowed_span(input, raw.trust.name)?,
        public_key: PublicKey::from_native(input, raw.trust.public_key)?,
        key_identifier: optional_borrowed_span(input, raw.key_id)?,
        title: text(input, raw.title)?,
        title_language: text(input, raw.title_language)?,
        permitted_subtrees: optional_borrowed_span(input, raw.names.permitted)?,
        excluded_subtrees: optional_borrowed_span(input, raw.names.excluded)?,
        policy_set: optional_borrowed_span(input, raw.policy_set)?,
        policy_flags: PolicyFlags {
            require_explicit_policy: flags & sys::TC_X509_PATH_REQUIRE_EXPLICIT_POLICY != 0,
            inhibit_mapping: flags & sys::TC_X509_PATH_INHIBIT_MAPPING != 0,
            inhibit_any_policy: flags & sys::TC_X509_PATH_INHIBIT_ANY_POLICY != 0,
        },
        path_length: (raw.has_path_len != 0).then_some(raw.path_len),
        allows_crl_signing: raw.usage & sys::TC_X509_ANCHOR_USAGE_CRL_SIGN != 0,
        replaced_controls: ReplacedControls {
            policy_set: replaced & sys::TC_X509_ANCHOR_REPLACED_POLICY_SET != 0,
            policy_flags: replaced & sys::TC_X509_ANCHOR_REPLACED_POLICY_FLAGS != 0,
            name_constraints: replaced & sys::TC_X509_ANCHOR_REPLACED_NAMES != 0,
            path_length: replaced & sys::TC_X509_ANCHOR_REPLACED_PATH_LEN != 0,
        },
        extensions: optional_borrowed_span(input, raw.extensions)?,
        certificate_extensions: optional_borrowed_span(input, raw.certificate_extensions)?,
    })
}

#[cfg(any(tc_x509_path, tc_x509_store_snapshot))]
impl<'a> TrustAnchor<'a> {
    /// Configure an anchor subject Name and its public key.
    ///
    /// `subject` must be a complete DER Name. The application decides whether
    /// this name and key belong in its trust store.
    pub fn new(subject: &'a [u8], public_key: PublicKey<'a>) -> Self {
        Self {
            subject: Some(subject),
            public_key,
            key_identifier: None,
            title: None,
            title_language: None,
            permitted_subtrees: None,
            excluded_subtrees: None,
            policy_set: None,
            policy_flags: PolicyFlags::default(),
            path_length: None,
            allows_crl_signing: false,
            replaced_controls: ReplacedControls::default(),
            extensions: None,
            certificate_extensions: None,
        }
    }

    pub(super) fn native(self) -> sys::TC_X509_store_anchor {
        let optional = |value: Option<&[u8]>| {
            value.map_or(
                sys::TC_bytes {
                    data: core::ptr::null(),
                    length: 0,
                },
                span,
            )
        };
        sys::TC_X509_store_anchor {
            trust: sys::TC_X509_trust_anchor {
                name: optional(self.subject),
                public_key: self.public_key.native(),
            },
            names: sys::TC_X509_name_constraints {
                permitted: optional(self.permitted_subtrees),
                excluded: optional(self.excluded_subtrees),
            },
            key_id: optional(self.key_identifier),
            title: optional(self.title.map(str::as_bytes)),
            title_language: optional(self.title_language.map(str::as_bytes)),
            policy_set: optional(self.policy_set),
            extensions: optional(self.extensions),
            certificate_extensions: optional(self.certificate_extensions),
            policy_flags: (u32::from(self.policy_flags.require_explicit_policy)
                * sys::TC_X509_PATH_REQUIRE_EXPLICIT_POLICY)
                | (u32::from(self.policy_flags.inhibit_mapping)
                    * sys::TC_X509_PATH_INHIBIT_MAPPING)
                | (u32::from(self.policy_flags.inhibit_any_policy)
                    * sys::TC_X509_PATH_INHIBIT_ANY_POLICY),
            usage: u32::from(self.allows_crl_signing) * sys::TC_X509_ANCHOR_USAGE_CRL_SIGN,
            replaced_controls: (u32::from(self.replaced_controls.policy_set)
                * sys::TC_X509_ANCHOR_REPLACED_POLICY_SET)
                | (u32::from(self.replaced_controls.policy_flags)
                    * sys::TC_X509_ANCHOR_REPLACED_POLICY_FLAGS)
                | (u32::from(self.replaced_controls.name_constraints)
                    * sys::TC_X509_ANCHOR_REPLACED_NAMES)
                | (u32::from(self.replaced_controls.path_length)
                    * sys::TC_X509_ANCHOR_REPLACED_PATH_LEN),
            path_len: self.path_length.unwrap_or_default(),
            has_path_len: self.path_length.is_some().into(),
            x509_unusable: self.subject.is_none().into(),
        }
    }
}

/// Iterate an RFC 5914 TrustAnchorList.
///
/// Scratch stays exclusively borrowed while the iterator is in use. A
/// returned anchor borrows the input and can outlive the iterator.
#[cfg(tc_x509_anchor_list)]
pub struct TrustAnchors<'a, 'scratch> {
    cursor: Cursor<'a, sys::TC_X509_trust_anchor_reader>,
    workspace: PhantomData<&'scratch mut sys::TC_X509_workspace>,
}

#[cfg(tc_x509_anchor_list)]
impl<'a, 'scratch> TrustAnchors<'a, 'scratch> {
    /// Open a complete nonempty DER list. Consume it to check every anchor.
    ///
    /// A choice omitted from the build returns `Error::Unsupported`.
    pub fn new<const DEPTH: usize, const EXTENSIONS: usize>(
        input: &'a [u8],
        limits: Limits,
        workspace: &'scratch mut CertificateWorkspace<DEPTH, EXTENSIONS>,
    ) -> Result<Self, Error> {
        let descriptor = workspace.bind_anchor_reader();
        // SAFETY: The iterator holds the input and exclusive workspace descriptor for its lifetime.
        let cursor = Cursor::new(input, |out| unsafe {
            sys::TC_X509_trust_anchor_list_init(out, span(input), &limits.into(), descriptor)
        })?;
        Ok(Self {
            cursor,
            workspace: PhantomData,
        })
    }
}

#[cfg(tc_x509_anchor_list)]
impl<'a> Iterator for TrustAnchors<'a, '_> {
    type Item = Result<TrustAnchor<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.cursor.advance(sys::TC_X509_trust_anchor_next, anchor)
    }
}

#[cfg(tc_x509_anchor_list)]
impl FusedIterator for TrustAnchors<'_, '_> {}

/// Derive an anchor and path controls from one complete DER certificate.
///
/// The result borrows `input`, and `workspace` can be reused after this call.
/// The application decides whether the resulting name and key are trusted.
#[cfg(tc_capability = "x509-trust-anchor-from-certificate")]
pub fn from_certificate_der<'a, const DEPTH: usize, const EXTENSIONS: usize>(
    input: &'a [u8],
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, EXTENSIONS>,
) -> Result<TrustAnchor<'a>, Error> {
    let limits = limits.into();
    let native_workspace = workspace.native();
    // SAFETY: The workspace is exclusive and the parsed certificate borrows the input.
    let certificate = read_native(|out| unsafe {
        sys::tc_x509_read(span(input), &limits, &native_workspace, out)
    })
    .map_err(|error| {
        if error == Error::Truncated {
            Error::Invalid
        } else {
            error
        }
    })?;
    // SAFETY: The certificate remains live while the anchor reader reuses parsing scratch.
    let output = read_native(|out| unsafe {
        sys::TC_X509_store_anchor_from_certificate(&certificate, &limits, &native_workspace, out)
    })?;
    anchor(input, output)
}
