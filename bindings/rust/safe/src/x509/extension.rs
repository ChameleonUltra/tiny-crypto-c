// SPDX-License-Identifier: GPL-2.0-or-later
//! X.509 extension values and bounded readers.
//!
//! Supply the bytes in the extension's extnValue OCTET STRING. The decoders
//! preserve unknown OIDs and leave application policy to the caller.

#[cfg(any(
    tc_capability = "x509-extension-subject-key-id",
    tc_capability = "x509-extension-iterate",
    tc_capability = "x509-extension-name-constraints",
    tc_capability = "x509-extension-policy-mappings",
    tc_capability = "x509-extension-policies",
    tc_capability = "x509-extension-policy-qualifiers",
    tc_capability = "x509-extension-extended-key-usage"
))]
use crate::borrowed_span;
use crate::tlv::Limits;
use crate::Error;
#[cfg(tc_capability = "x509-extension-extended-key-usage")]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(tc_x509_extension_cursor)]
mod cursor;
#[cfg(tc_x509_extension_cursor)]
pub use cursor::*;

/// Decode the subject key identifier, preserving its arbitrary length.
#[cfg(tc_capability = "x509-extension-subject-key-id")]
pub fn subject_key_identifier(input: &[u8], limits: Limits) -> Result<&[u8], Error> {
    // SAFETY: The identifier span borrows input and the decoder writes only its descriptor.
    let identifier = super::cursor::read_native(|out| unsafe {
        sys::TC_X509_subject_key_identifier_read(crate::span(input), &limits.into(), out)
    })?;
    borrowed_span(input, identifier)
}

#[cfg(tc_capability = "x509-extension-authority-key-id")]
pub use super::{AuthorityCertificate, AuthorityKeyIdentifier};

#[cfg(tc_capability = "x509-extension-authority-key-id")]
/// Parse the AuthorityKeyIdentifier extension, borrowing identifiers from the input.
pub fn authority_key_identifier(
    input: &[u8],
    limits: Limits,
) -> Result<AuthorityKeyIdentifier<'_>, Error> {
    // SAFETY: The authority fields borrow the input and the output is separately allocated.
    let decoded = super::cursor::read_native(|out| unsafe {
        sys::TC_X509_authority_key_identifier_read(crate::span(input), &limits.into(), out)
    })?;
    AuthorityKeyIdentifier::from_native(input, decoded)
}

/// Encoded GeneralSubtrees contents of a name-constraints extension.
#[cfg(tc_capability = "x509-extension-name-constraints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NameConstraints<'a> {
    /// Allowed name subtrees.
    pub permitted: Option<&'a [u8]>,
    /// Name subtrees excluded by the issuer.
    pub excluded: Option<&'a [u8]>,
}

#[cfg(tc_capability = "x509-extension-name-constraints")]
/// Decode permitted and excluded subtrees from the extension value.
pub fn name_constraints(input: &[u8], limits: Limits) -> Result<NameConstraints<'_>, Error> {
    // SAFETY: The constraint spans remain backed by the original extension bytes.
    let constraints = super::cursor::read_native(|out| unsafe {
        sys::TC_X509_name_constraints_read(crate::span(input), &limits.into(), out)
    })?;
    Ok(NameConstraints {
        permitted: crate::optional_borrowed_span(input, constraints.permitted)?,
        excluded: crate::optional_borrowed_span(input, constraints.excluded)?,
    })
}

/// CA bit and optional maximum length of the subordinate CA path.
#[cfg(tc_capability = "x509-extension-basic-constraints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicConstraints {
    /// Whether basic constraints designate a certification authority.
    pub ca: bool,
    /// Maximum number of subordinate CA certificates, when present.
    pub path_length: Option<u32>,
}

#[cfg(tc_capability = "x509-extension-basic-constraints")]
/// Read the CA indicator and optional path length limit from an extension value.
pub fn basic_constraints(input: &[u8], limits: Limits) -> Result<BasicConstraints, Error> {
    // SAFETY: The decoder writes its flags and path limit to a separate record.
    let constraints = super::cursor::read_native(|out| unsafe {
        sys::TC_X509_basic_constraints_read(crate::span(input), &limits.into(), out)
    })?;
    Ok(BasicConstraints {
        ca: constraints.ca != 0,
        path_length: (constraints.has_path_length != 0).then_some(constraints.path_length),
    })
}

/// One purpose carried by the KeyUsage bit string.
#[cfg(tc_capability = "x509-extension-key-usage")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum KeyPurpose {
    /// Verify digital signatures other than certificate and CRL signatures.
    DigitalSignature,
    /// Verify signatures used for content commitment.
    ContentCommitment,
    /// Encrypt key material for transport.
    KeyEncipherment,
    /// Encrypt application data directly.
    DataEncipherment,
    /// Key agreement with the peer's public key.
    KeyAgreement,
    /// Verify signatures on certificates.
    CertificateSigning,
    /// Verify signatures on revocation lists.
    CrlSigning,
    /// Restrict key agreement to encipherment.
    EncipherOnly,
    /// Restrict key agreement to decipherment.
    DecipherOnly,
}

/// Allowed uses decoded from the KeyUsage extension.
#[cfg(tc_capability = "x509-extension-key-usage")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyUsage(u16);

#[cfg(tc_capability = "x509-extension-key-usage")]
impl KeyUsage {
    /// Return the native `TC_KEY_USAGE_*` mask used by path validation.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Test whether the certificate lists this purpose.
    pub const fn contains(self, purpose: KeyPurpose) -> bool {
        self.bits() & (1u16 << purpose as u8) != 0
    }
}

#[cfg(tc_capability = "x509-extension-key-usage")]
/// Decode the certificate's permitted key operations from the extension value.
pub fn key_usage(input: &[u8], limits: Limits) -> Result<KeyUsage, Error> {
    // SAFETY: The decoder reads the usage bits into a dedicated output slot.
    super::cursor::read_native(|out| unsafe {
        sys::TC_X509_key_usage_read(crate::span(input), &limits.into(), out)
    })
    .map(KeyUsage)
}

/// Counts used by certificate policy. Zero applies immediately.
#[cfg(tc_capability = "x509-extension-policy-constraints")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyConstraints {
    /// Number of additional certificates before an explicit policy is required.
    pub require_explicit_policy: Option<u32>,
    /// Number of additional certificates before policy mapping is inhibited.
    pub inhibit_policy_mapping: Option<u32>,
}

#[cfg(tc_capability = "x509-extension-policy-constraints")]
/// Parse the explicit policy and mapping limits from the extension value.
pub fn policy_constraints(input: &[u8], limits: Limits) -> Result<PolicyConstraints, Error> {
    // SAFETY: C reads the extension and writes the policy counters to separate storage.
    let constraints = super::cursor::read_native(|out| unsafe {
        sys::TC_X509_policy_constraints_read(crate::span(input), &limits.into(), out)
    })?;
    Ok(PolicyConstraints {
        require_explicit_policy: (constraints.has_require_explicit_policy != 0)
            .then_some(constraints.require_explicit_policy),
        inhibit_policy_mapping: (constraints.has_inhibit_policy_mapping != 0)
            .then_some(constraints.inhibit_policy_mapping),
    })
}

#[cfg(any(
    tc_capability = "x509-extension-policies",
    tc_capability = "x509-extension-extended-key-usage"
))]
pub use super::OidWorkspace;

/// A validated list of key-purpose identifiers borrowed from the extension.
#[cfg(tc_capability = "x509-extension-extended-key-usage")]
pub struct ExtendedKeyUsage<'input, 'scratch> {
    input: &'input [u8],
    oids: &'scratch [MaybeUninit<sys::TC_bytes>],
}

#[cfg(tc_capability = "x509-extension-extended-key-usage")]
impl<'input> ExtendedKeyUsage<'input, '_> {
    /// Iterate over the OID contents in their encoded order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Result<&'input [u8], Error>> + '_ {
        self.oids.iter().map(|oid| {
            // SAFETY: Only the successfully populated prefix of the OID scratch is retained.
            let oid = unsafe { oid.assume_init_ref() };
            borrowed_span(
                self.input,
                sys::TC_bytes {
                    data: oid.data,
                    length: oid.length,
                },
            )
        })
    }
}

/// Decode every purpose in the extension into caller-owned OID slots.
#[cfg(tc_capability = "x509-extension-extended-key-usage")]
pub fn extended_key_usage<'input, 'scratch, const N: usize>(
    input: &'input [u8],
    limits: Limits,
    workspace: &'scratch mut OidWorkspace<N>,
) -> Result<ExtendedKeyUsage<'input, 'scratch>, Error> {
    // SAFETY: The OID slots are exclusive and the count is written to a separate output.
    let count = super::cursor::read_native(|count| unsafe {
        sys::TC_X509_extended_key_usage_read(
            crate::span(input),
            &limits.into(),
            workspace.slots.as_mut_ptr().cast(),
            N,
            count,
        )
    })?;
    let oids = workspace.slots.get(..count).ok_or(Error::NativeFailure)?;
    Ok(ExtendedKeyUsage { input, oids })
}
