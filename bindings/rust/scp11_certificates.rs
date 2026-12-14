// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! SCP11 certificate stores and rules. Authenticate the issuer independently
//! before accepting a peer. Apply revocation policy to each authorized leaf.

use super::{
    ffi::{self, constants},
    hashing::Algorithm,
    parse::{check, narrow, span, Error, Layout, BAD_LAYOUT},
    scp11::{Authorizations, Curve},
    scp_aes::Mode,
};

/// Implementation option octets from the SCP11 protocol OID.
#[derive(Clone, Copy, Debug)]
pub struct Implementation {
    /// Bitwise combination of SCP11_SUPPORT_A, B and C.
    pub variants: u8,
    /// Native SCP11 capability flags, including supported certificate formats.
    pub capabilities: u8,
    /// Secure messaging MAC width, S8 or S16.
    pub mode: Mode,
}

impl Implementation {
    /// Decode the card's implementation option and supported messaging mode.
    pub fn parse(option: &[u8]) -> Result<Self, Error> {
        let mut row = [0; 3];
        // SAFETY: The input and writable result are disjoint.
        check(unsafe {
            ffi::TC_FFI_scp11_implementation_parse(span(option), row.as_mut_ptr(), row.len())
        })?;
        Ok(Self {
            variants: narrow(row[0])?,
            capabilities: narrow(row[1])?,
            mode: match narrow(row[2])? {
                ffi::TC_FFI_SCP03_S8 => Mode::S8,
                ffi::TC_FFI_SCP03_S16 => Mode::S16,
                _ => return Err(BAD_LAYOUT),
            },
        })
    }
}

/// Encoding shared by all certificates in a BF21 store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateFormat {
    /// Use the GlobalPlatform certificate format.
    GlobalPlatform,
    /// Use X.509 certificates.
    X509,
}

/// Permitted use of the subject key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpUsage {
    /// Key agreement with the peer's public key.
    KeyAgreement,
    /// Check signatures made with the corresponding private key.
    SignatureVerification,
}

/// A framed BF21 field. All slices include complete certificate encodings.
#[derive(Debug)]
pub struct CertificateStore<'a> {
    encoded: &'a [u8],
    count: usize,
    /// Encoding of the certificates in this store.
    pub format: CertificateFormat,
    /// Intermediate certificates available for path building.
    pub intermediates: &'a [u8],
    /// End-entity certificate to authenticate.
    pub leaf: &'a [u8],
}

impl<'a> CertificateStore<'a> {
    /// Exclude the APDU status word. This checks framing and format consistency.
    pub fn parse(encoded: &'a [u8], max_certificates: usize) -> Result<Self, Error> {
        let mut row = [0; 6];
        // SAFETY: The input stays readable while the ABI populates the row.
        check(unsafe {
            ffi::TC_FFI_scp11_certificate_store_parse(
                span(encoded),
                max_certificates,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        let layout = Layout {
            input: encoded,
            row: &row,
        };
        Ok(Self {
            encoded,
            count: row[5],
            format: match narrow::<i32>(row[4])? {
                constants::SCP11_CERTIFICATE_GP => CertificateFormat::GlobalPlatform,
                constants::SCP11_CERTIFICATE_X509 => CertificateFormat::X509,
                _ => return Err(BAD_LAYOUT),
            },
            intermediates: layout.required(0)?,
            leaf: layout.required(2)?,
        })
    }

    /// Return the number of certificates in this store.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Borrow each complete certificate, starting nearest the anchor. The host
    /// indexes up to TC_FFI_VALIDATION_MAX_CANDIDATES certificates at once.
    pub fn chain(&self) -> Result<Vec<&'a [u8]>, Error> {
        let slots = self
            .count
            .min(ffi::TC_FFI_VALIDATION_MAX_CANDIDATES as usize);
        let mut row = vec![0; 1 + slots * 2];
        // SAFETY: The ABI receives the row's actual capacity and stable input.
        check(unsafe {
            ffi::TC_FFI_scp11_certificate_store_chain(
                span(self.encoded),
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        if row[0] != self.count || row[0] > slots {
            return Err(BAD_LAYOUT);
        }
        let layout = Layout {
            input: self.encoded,
            row: &row,
        };
        (0..self.count)
            .map(|i| layout.required(1 + 2 * i))
            .collect()
    }

    /// Check the chain against a provisioned anchor, expected subject and YYYYMMDD date.
    pub fn authorize_gp(
        &self,
        anchor: GpAnchor<'_>,
        expected_subject: &[u8],
        today: u32,
        work: &mut u32,
    ) -> Result<AuthorizedGpPeer<'a>, Error> {
        let mut row = [0; 8];
        // SAFETY: The counter and row are exclusively borrowed, and all inputs remain live.
        check(unsafe {
            ffi::TC_FFI_scp11_gp_store_authorize(
                span(self.encoded),
                self.count,
                anchor.curve as u32,
                span(anchor.identifier),
                span(anchor.public_key),
                span(expected_subject),
                today,
                work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        let layout = Layout {
            input: self.encoded,
            row: &row,
        };
        Ok(AuthorizedGpPeer {
            public_key: layout.required(0)?,
            subject: layout.required(2)?,
            serial: layout.required(4)?,
            authorizations: layout.optional(6)?,
        })
    }
}

/// A provisioned GlobalPlatform trust anchor.
#[derive(Clone, Copy, Debug)]
pub struct GpAnchor<'a> {
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
    /// Identifier used to select the correct public key.
    pub identifier: &'a [u8],
    /// Public key associated with the certificate.
    pub public_key: &'a [u8],
}

/// A verified key agreement leaf, subject to the deployment's revocation policy.
#[derive(Debug)]
pub struct AuthorizedGpPeer<'a> {
    /// Public key associated with the certificate.
    pub public_key: &'a [u8],
    /// Certificate subject identifier.
    pub subject: &'a [u8],
    /// Certificate serial number as encoded by the issuer.
    pub serial: &'a [u8],
    /// Permissions encoded in the GlobalPlatform certificate.
    pub authorizations: Option<&'a [u8]>,
}

/// Borrowed fields of an unverified 7F21 certificate.
#[derive(Debug)]
pub struct GpCertificate<'a> {
    encoded: &'a [u8],
    /// Operations authorized by the key usage bits.
    pub usage: GpUsage,
    /// Certificate serial number as encoded by the issuer.
    pub serial: &'a [u8],
    /// Issuer identifier in the original encoding.
    pub issuer: &'a [u8],
    /// Certificate subject identifier.
    pub subject: &'a [u8],
    /// Start of the certificate validity period.
    pub effective_date: Option<&'a [u8]>,
    /// End of the certificate validity period.
    pub expiration_date: &'a [u8],
    /// Permissions encoded in the GlobalPlatform certificate.
    pub authorizations: Option<&'a [u8]>,
    /// Public key associated with the certificate.
    pub public_key: &'a [u8],
    /// Identifier of the public key parameters.
    pub key_parameter_reference: &'a [u8],
    /// Signature bytes to check against the original signed data.
    pub signature: &'a [u8],
    /// Original encoding covered by the signature. Preserve it byte for byte.
    pub signed_data: &'a [u8],
}

impl<'a> GpCertificate<'a> {
    /// Borrow the fields of a GlobalPlatform certificate. Verify its issuer before relying on its
    /// permissions.
    pub fn parse(encoded: &'a [u8]) -> Result<Self, Error> {
        let mut row = [0; 21];
        // SAFETY: The native parser writes only into the exclusive result row.
        check(unsafe {
            ffi::TC_FFI_scp11_gp_certificate_parse(span(encoded), row.as_mut_ptr(), row.len())
        })?;
        let layout = Layout {
            input: encoded,
            row: &row,
        };
        Ok(Self {
            encoded,
            usage: match narrow::<i32>(row[20])? {
                constants::SCP11_GP_KEY_AGREEMENT => GpUsage::KeyAgreement,
                constants::SCP11_GP_SIGNATURE_VERIFICATION => GpUsage::SignatureVerification,
                _ => return Err(BAD_LAYOUT),
            },
            serial: layout.required(0)?,
            issuer: layout.required(2)?,
            subject: layout.required(4)?,
            effective_date: layout.optional(6)?,
            expiration_date: layout.required(8)?,
            authorizations: layout.optional(10)?,
            public_key: layout.required(12)?,
            key_parameter_reference: layout.required(14)?,
            signature: layout.required(16)?,
            signed_data: layout.required(18)?,
        })
    }

    /// Check only the signature under a trusted issuer point and SHA-2 digest.
    pub fn verify_signature(
        &self,
        curve: Curve,
        hash: Algorithm,
        issuer: &[u8],
        work: &mut u32,
    ) -> Result<(), Error> {
        // SAFETY: No input aliases the exclusively borrowed counter.
        check(unsafe {
            ffi::TC_FFI_scp11_gp_certificate_verify_signature(
                span(self.encoded),
                curve as u32,
                hash as u32,
                span(issuer),
                work,
            )
        })
    }
}

/// Decoded SCP11 critical extension. Validate the path before applying it.
pub enum CertificateExtension<'a> {
    /// Extension carrying the peer's permissions.
    Authorization(Authorizations<'a>),
    /// Extension identifying the certificate subject.
    SubjectId(&'a [u8]),
}

impl<'a> CertificateExtension<'a> {
    /// Pass the OID contents and the original extnValue contents.
    pub fn parse(oid: &[u8], critical: bool, value: &'a [u8]) -> Result<Self, Error> {
        let mut row = [0; 7];
        // SAFETY: The native parser borrows the inputs and writes a disjoint row.
        check(unsafe {
            ffi::TC_FFI_scp11_x509_extension_parse(
                span(oid),
                critical.into(),
                span(value),
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        let layout = Layout {
            input: value,
            row: &row,
        };
        match narrow::<i32>(row[6])? {
            constants::SCP11_X509_AUTHORIZATION => {
                Ok(Self::Authorization(Authorizations::from_layout(layout)?))
            }
            constants::SCP11_X509_SUBJECT_ID => Ok(Self::SubjectId(layout.required(4)?)),
            _ => Err(BAD_LAYOUT),
        }
    }
}
