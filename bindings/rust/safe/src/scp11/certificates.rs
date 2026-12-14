// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

//! Borrowed SCP11 certificates, signature checks and chain authorization.

use crate::{borrowed_span, optional_borrowed_span, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(tc_capability = "scp11-gp-certificates-core")]
pub use crate::digest_algorithm::DigestAlgorithm;
#[cfg(tc_capability = "scp11-gp-certificates-core")]
use crate::{
    ec::{VerificationWorkspace, WorkBudget},
    scp11::Curve,
};

/// Intended use declared in a GlobalPlatform certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpUsage {
    /// Key agreement with the peer's public key.
    KeyAgreement,
    /// Check signatures made with the corresponding private key.
    SignatureVerification,
}

/// Fields of one 7F21 GlobalPlatform certificate. Parsing checks the encoding only.
/// Apply issuer trust, identity, usage, date and revocation policy before using its key.
pub struct GpCertificate<'a> {
    encoded: &'a [u8],
    usage: GpUsage,
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    effective_date: Option<&'a [u8]>,
    expiration_date: &'a [u8],
    authorizations: Option<&'a [u8]>,
    public_key: &'a [u8],
    key_parameter_reference: &'a [u8],
    signature: &'a [u8],
    signed_data: &'a [u8],
}

impl<'a> GpCertificate<'a> {
    /// Parse a complete certificate. Every field borrows the original encoding.
    pub fn parse(encoded: &'a [u8]) -> Result<Self, Error> {
        let mut parsed = MaybeUninit::uninit();
        // SAFETY: The output is disjoint from encoded and initialized on success.
        let parsed = unsafe {
            status(sys::TC_SCP11_gp_certificate_parse(
                span(encoded),
                parsed.as_mut_ptr(),
            ))?;
            parsed.assume_init()
        };
        let usage = match parsed.usage {
            sys::TC_SCP11_gp_usage_TC_SCP11_GP_KEY_AGREEMENT => GpUsage::KeyAgreement,
            sys::TC_SCP11_gp_usage_TC_SCP11_GP_SIGNATURE_VERIFICATION => {
                GpUsage::SignatureVerification
            }
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            encoded,
            usage,
            serial: borrowed_span(encoded, parsed.serial)?,
            issuer: borrowed_span(encoded, parsed.issuer)?,
            subject: borrowed_span(encoded, parsed.subject)?,
            effective_date: optional_borrowed_span(encoded, parsed.effective_date)?,
            expiration_date: borrowed_span(encoded, parsed.expiration_date)?,
            authorizations: optional_borrowed_span(encoded, parsed.authorizations)?,
            public_key: borrowed_span(encoded, parsed.point)?,
            key_parameter_reference: borrowed_span(encoded, parsed.key_parameter_reference)?,
            signature: borrowed_span(encoded, parsed.signature)?,
            signed_data: borrowed_span(encoded, parsed.signed_data)?,
        })
    }

    /// Check only the fixed-width r || s signature with a trusted issuer's SEC 1 point.
    /// Supply the issuer's SHA-256, SHA-384 or SHA-512 algorithm. The native verifier
    /// reads the original certificate again. Use [CertificateStore::authorize_gp] for a chain.
    #[cfg(tc_capability = "scp11-gp-certificates-core")]
    pub fn verify_signature(
        &self,
        issuer_curve: Curve,
        digest: DigestAlgorithm,
        issuer_public: &[u8],
        workspace: &mut VerificationWorkspace,
        budget: &mut WorkBudget,
    ) -> Result<(), Error> {
        // SAFETY: The workspace and budget are exclusive. Both inputs remain readable.
        status(unsafe {
            sys::TC_SCP11_gp_certificate_verify_signature(
                span(self.encoded),
                issuer_curve as sys::TC_EC_curve,
                digest.native(),
                span(issuer_public),
                workspace.native_ptr(),
                &mut budget.0,
            )
        })
    }

    /// Complete original 7F21 object.
    pub const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Operations authorized by the key usage bits.
    pub const fn usage(&self) -> GpUsage {
        self.usage
    }
    /// Certificate serial number as encoded by the issuer.
    pub const fn serial(&self) -> &'a [u8] {
        self.serial
    }
    /// Issuer identifier in the original encoding.
    pub const fn issuer(&self) -> &'a [u8] {
        self.issuer
    }
    /// Certificate subject identifier.
    pub const fn subject(&self) -> &'a [u8] {
        self.subject
    }
    /// Optional packed BCD date in YYYYMMDD order.
    pub const fn effective_date(&self) -> Option<&'a [u8]> {
        self.effective_date
    }
    /// Packed BCD date in YYYYMMDD order.
    pub const fn expiration_date(&self) -> &'a [u8] {
        self.expiration_date
    }
    /// Optional BF20 contents. Authenticate the chain before applying any grants.
    pub const fn authorizations(&self) -> Option<&'a [u8]> {
        self.authorizations
    }
    /// Uncompressed SEC 1 point. Check the key parameters and point before use.
    pub const fn public_key(&self) -> &'a [u8] {
        self.public_key
    }
    /// Identifier of the public key parameters.
    pub const fn key_parameter_reference(&self) -> &'a [u8] {
        self.key_parameter_reference
    }
    /// Raw contents of tag 5F37.
    pub const fn signature(&self) -> &'a [u8] {
        self.signature
    }
    /// Exact TLVs covered by the signature, excluding the 7F21 header and 5F37 field.
    pub const fn signed_data(&self) -> &'a [u8] {
        self.signed_data
    }
}

/// The encoding used by all certificates in one BF21 store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateFormat {
    /// Use the GlobalPlatform certificate format.
    GlobalPlatform,
    /// Use X.509 certificates.
    X509,
}

/// A parsed BF21 certificate store. All certificate bytes remain borrowed.
pub struct CertificateStore<'a> {
    #[cfg(any(
        tc_capability = "scp11-gp-certificates-core",
        tc_capability = "scp11-x509-certificates-core"
    ))]
    encoded: &'a [u8],
    count: usize,
    format: CertificateFormat,
    intermediates: &'a [u8],
    leaf: &'a [u8],
}

impl<'a> CertificateStore<'a> {
    /// Parse a BF21 response body within the supplied certificate-count limit.
    pub fn parse(encoded: &'a [u8], max_certificates: usize) -> Result<Self, Error> {
        let mut parsed = MaybeUninit::uninit();
        // SAFETY: The output descriptor is exclusively borrowed.
        let parsed = unsafe {
            status(sys::TC_SCP11_certificate_store_parse(
                span(encoded),
                max_certificates,
                parsed.as_mut_ptr(),
            ))?;
            parsed.assume_init()
        };
        let format = match parsed.format {
            sys::TC_SCP11_certificate_format_TC_SCP11_CERTIFICATE_GP => {
                CertificateFormat::GlobalPlatform
            }
            sys::TC_SCP11_certificate_format_TC_SCP11_CERTIFICATE_X509 => CertificateFormat::X509,
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            #[cfg(any(
                tc_capability = "scp11-gp-certificates-core",
                tc_capability = "scp11-x509-certificates-core"
            ))]
            encoded,
            count: parsed.count,
            format,
            intermediates: borrowed_span(encoded, parsed.intermediates)?,
            leaf: borrowed_span(encoded, parsed.leaf)?,
        })
    }

    /// Return the number of certificates in this store.
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Encoding of the certificates in this store.
    pub const fn format(&self) -> CertificateFormat {
        self.format
    }

    /// Encoded intermediates in wire order, starting closest to the trust anchor.
    pub const fn intermediates(&self) -> &'a [u8] {
        self.intermediates
    }

    /// Encoded leaf certificate. Validate the chain before using its key.
    pub const fn leaf(&self) -> &'a [u8] {
        self.leaf
    }

    /// Write borrowed X.509 descriptors in anchor-to-leaf validation order.
    /// Use the expected SCP11 role in the path options before using the leaf key.
    #[cfg(tc_capability = "scp11-x509-certificates-core")]
    pub fn x509_chain<'out>(
        &self,
        output: &'out mut [crate::x509::path::CertificateDer<'a>],
    ) -> Result<&'out [crate::x509::path::CertificateDer<'a>], Error> {
        if self.format != CertificateFormat::X509 {
            return Err(Error::Unsupported);
        }
        let mut written = 0;
        // SAFETY: CertificateDer is transparent over TC_bytes. The native
        // function writes borrowed descriptors into this exclusive output
        // and all referenced bytes come from the encoded store.
        status(unsafe {
            sys::TC_SCP11_certificate_store_chain(
                span(self.encoded),
                output.as_mut_ptr().cast(),
                output.len(),
                &mut written,
            )
        })?;
        output.get(..written).ok_or(Error::NativeFailure)
    }

    /// Verify the chain against a trusted anchor and expected leaf subject.
    /// The deployment applies its revocation policy before using the returned key.
    /// Supply today's date in YYYYMMDD form.
    #[cfg(tc_capability = "scp11-gp-certificates-core")]
    pub fn authorize_gp(
        &self,
        anchor: GpAnchor<'_>,
        expected_subject: &[u8],
        today: u32,
        workspace: &mut VerificationWorkspace,
        budget: &mut WorkBudget,
    ) -> Result<AuthorizedGpPeer<'a>, Error> {
        if self.format != CertificateFormat::GlobalPlatform {
            return Err(Error::Unsupported);
        }
        let anchor = sys::TC_SCP11_gp_anchor {
            identifier: span(anchor.identifier),
            point: span(anchor.public_key),
            curve: anchor.curve as sys::TC_EC_curve,
        };
        let mut leaf = MaybeUninit::uninit();
        // SAFETY: The workspace, budget and descriptor are exclusively borrowed.
        // The encoded store, anchor inputs and expected subject remain readable.
        let leaf = unsafe {
            status(sys::TC_SCP11_gp_store_authorize(
                span(self.encoded),
                self.count,
                &anchor,
                span(expected_subject),
                today,
                workspace.native_ptr(),
                &mut budget.0,
                leaf.as_mut_ptr(),
            ))?;
            leaf.assume_init()
        };
        Ok(AuthorizedGpPeer {
            public_key: borrowed_span(self.leaf, leaf.point)?,
            subject: borrowed_span(self.leaf, leaf.subject)?,
            serial: borrowed_span(self.leaf, leaf.serial)?,
            authorizations: optional_borrowed_span(self.leaf, leaf.authorizations)?.unwrap_or(&[]),
        })
    }
}

/// A provisioned GlobalPlatform trust anchor.
#[cfg(tc_capability = "scp11-gp-certificates-core")]
#[derive(Clone, Copy)]
pub struct GpAnchor<'a> {
    /// Identifier used to select the correct public key.
    pub identifier: &'a [u8],
    /// Public key associated with the certificate.
    pub public_key: &'a [u8],
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
}

/// The key-agreement leaf of a validated GlobalPlatform chain.
#[cfg(tc_capability = "scp11-gp-certificates-core")]
pub struct AuthorizedGpPeer<'a> {
    public_key: &'a [u8],
    subject: &'a [u8],
    serial: &'a [u8],
    authorizations: &'a [u8],
}

#[cfg(tc_capability = "scp11-gp-certificates-core")]
impl<'a> AuthorizedGpPeer<'a> {
    /// SEC 1 point for the SCP11 handshake, subject to deployment revocation policy.
    pub const fn public_key(&self) -> &'a [u8] {
        self.public_key
    }

    /// Certificate subject identifier.
    pub const fn subject(&self) -> &'a [u8] {
        self.subject
    }

    /// Certificate serial number as encoded by the issuer.
    pub const fn serial(&self) -> &'a [u8] {
        self.serial
    }

    /// Decode the leaf's BF20 restrictions for use in a card policy.
    pub fn authorization_rules(&self) -> Result<super::authorization::Authorizations<'a>, Error> {
        super::authorization::Authorizations::parse(self.authorizations)
    }

    /// BF20 contents to apply when evaluating command authorization.
    pub const fn authorizations(&self) -> &'a [u8] {
        self.authorizations
    }
}
