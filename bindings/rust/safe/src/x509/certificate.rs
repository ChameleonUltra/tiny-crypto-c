// SPDX-License-Identifier: GPL-2.0-or-later
use super::{AlgorithmIdentifier, CertificateWorkspace, PublicKey, UtcTime};
use crate::optional_borrowed_span;
use crate::tlv::Limits;
use crate::{borrowed_span, complete_read_status, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Parsed X.509 certificate. Byte slices preserve the original encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Certificate<'der> {
    encoded: &'der [u8],
    /// The complete TBSCertificate DER, including the tag and length.
    signed_bytes: &'der [u8],
    /// DER two's-complement INTEGER contents, including a sign octet if present.
    serial: &'der [u8],
    serial_negative: bool,
    issuer: &'der [u8],
    subject: &'der [u8],
    subject_public_key_info: &'der [u8],
    /// The complete Extensions SEQUENCE when present.
    extensions: Option<&'der [u8]>,
    /// The signature BIT STRING's byte-aligned payload.
    signature: &'der [u8],
    signature_algorithm: AlgorithmIdentifier<'der>,
    public_key: PublicKey<'der>,
    not_before: UtcTime,
    not_after: UtcTime,
    version: u8,
}

impl<'der> Certificate<'der> {
    #[cfg(tc_x509_certificate_native)]
    pub(crate) fn native(&self) -> sys::TC_X509_certificate {
        sys::TC_X509_certificate {
            encoded: span(self.encoded),
            tbs: span(self.signed_bytes),
            serial: span(self.serial),
            issuer: span(self.issuer),
            subject: span(self.subject),
            spki: span(self.subject_public_key_info),
            extensions: self.extensions.map_or(
                sys::TC_bytes {
                    data: core::ptr::null(),
                    length: 0,
                },
                span,
            ),
            signature: span(self.signature),
            signature_algorithm: self.signature_algorithm.native(),
            public_key: self.public_key.native(),
            not_before: self.not_before.native(),
            not_after: self.not_after.native(),
            version: self.version.into(),
            serial_negative: self.serial_negative.into(),
        }
    }

    pub const fn encoded(&self) -> &'der [u8] {
        self.encoded
    }

    pub const fn signed_bytes(&self) -> &'der [u8] {
        self.signed_bytes
    }

    pub const fn serial(&self) -> &'der [u8] {
        self.serial
    }

    pub const fn serial_negative(&self) -> bool {
        self.serial_negative
    }

    pub const fn issuer(&self) -> &'der [u8] {
        self.issuer
    }

    pub const fn subject(&self) -> &'der [u8] {
        self.subject
    }

    pub const fn subject_public_key_info(&self) -> &'der [u8] {
        self.subject_public_key_info
    }

    pub const fn extensions(&self) -> Option<&'der [u8]> {
        self.extensions
    }

    pub const fn signature(&self) -> &'der [u8] {
        self.signature
    }

    pub const fn signature_algorithm(&self) -> AlgorithmIdentifier<'der> {
        self.signature_algorithm
    }

    pub const fn public_key(&self) -> PublicKey<'der> {
        self.public_key
    }

    pub const fn not_before(&self) -> UtcTime {
        self.not_before
    }

    pub const fn not_after(&self) -> UtcTime {
        self.not_after
    }

    /// Check the inclusive validity interval only. A reversed interval is invalid.
    #[cfg(all(
        tc_capability = "x509-time-valid-at",
        tc_capability = "x509-certificate-read"
    ))]
    pub fn valid_at(&self, at: UtcTime) -> Result<bool, Error> {
        let mut valid = 0;
        // SAFETY: The certificate and instant stay borrowed while C updates the local flag.
        crate::status(unsafe { sys::TC_X509_valid_at(&self.native(), &at.native(), &mut valid) })?;
        Ok(valid != 0)
    }

    pub const fn version(&self) -> u8 {
        self.version
    }
}

/// Parse one complete DER certificate under the supplied limits.
///
/// Verify the signature, trust path, validity interval and applicable
/// revocation policy before relying on a certificate.
#[cfg(any(tc_capability = "x509-certificate-read", tc_piv_key_proof))]
pub fn read_certificate<'a, const DEPTH: usize, const EXTENSIONS: usize>(
    der: &'a [u8],
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, EXTENSIONS>,
) -> Result<Certificate<'a>, Error> {
    parse(der, limits, workspace)
}

pub(crate) fn parse<'a, const DEPTH: usize, const EXTENSIONS: usize>(
    der: &'a [u8],
    limits: Limits,
    workspace: &mut CertificateWorkspace<DEPTH, EXTENSIONS>,
) -> Result<Certificate<'a>, Error> {
    let mut output = MaybeUninit::uninit();
    let native_workspace = workspace.native();
    #[cfg(any(tc_capability = "x509-certificate-read", tc_piv_key_proof))]
    let read = sys::TC_X509_read;
    #[cfg(not(any(tc_capability = "x509-certificate-read", tc_piv_key_proof)))]
    let read = sys::tc_x509_read;
    // SAFETY: The caller lends exclusive frames and OID slots separate from the input DER.
    let result = unsafe {
        read(
            span(der),
            &limits.into(),
            &native_workspace,
            output.as_mut_ptr(),
        )
    };
    complete_read_status(result, Error::Invalid)?;
    // SAFETY: Complete parsing wrote a certificate whose spans borrow der.
    Certificate::from_native(der, unsafe { output.assume_init() })
}

impl<'a> Certificate<'a> {
    pub(crate) fn from_native(
        der: &'a [u8],
        certificate: sys::TC_X509_certificate,
    ) -> Result<Self, Error> {
        Ok(Self {
            encoded: borrowed_span(der, certificate.encoded)?,
            signed_bytes: borrowed_span(der, certificate.tbs)?,
            serial: borrowed_span(der, certificate.serial)?,
            serial_negative: certificate.serial_negative != 0,
            issuer: borrowed_span(der, certificate.issuer)?,
            subject: borrowed_span(der, certificate.subject)?,
            subject_public_key_info: borrowed_span(der, certificate.spki)?,
            extensions: optional_borrowed_span(der, certificate.extensions)?,
            signature: borrowed_span(der, certificate.signature)?,
            signature_algorithm: AlgorithmIdentifier::from_native(
                der,
                certificate.signature_algorithm,
            )?,
            public_key: PublicKey::from_native(der, certificate.public_key)?,
            not_before: UtcTime::from_native(certificate.not_before)?,
            not_after: UtcTime::from_native(certificate.not_after)?,
            version: u8::try_from(certificate.version).map_err(|_| Error::NativeFailure)?,
        })
    }
}
