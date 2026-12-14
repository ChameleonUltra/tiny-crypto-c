// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow BSI TR-03110 EAC card verifiable certificates and keys.
//!
//! The readers check the encoded profile and limits. Use the exact signed bytes
//! for signature verification and apply your application's trust and date rules.

#[cfg(any(tc_capability = "eac-cvc-read", tc_capability = "eac-cvc-public-key"))]
use crate::optional_borrowed_span;
#[cfg(tc_capability = "eac-cvc-read")]
use crate::tlv::Frames;
#[cfg(tc_eac_cvc_parser)]
use crate::{borrowed_span, tlv::Limits};
#[cfg(tc_capability = "eac-cvc-extensions")]
use crate::{complete_read_status, optional_span};
use crate::{status, Error};
#[cfg(tc_eac_cvc_parser)]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// The purpose of an elliptic-curve key in this profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EcUsage {
    Signature,
    KeyAgreement,
}

/// Explicit prime-field parameters. A child certificate can inherit them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EcDomain<'a> {
    pub prime: &'a [u8],
    pub a: &'a [u8],
    pub b: &'a [u8],
    pub generator: &'a [u8],
    pub order: &'a [u8],
    pub cofactor: Option<&'a [u8]>,
}

/// RSA padding identified by the encoded key algorithm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RsaPadding {
    Pkcs1v15,
    Pss,
}

/// Public key material in the encoding used by TR-03110.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Key<'a> {
    Rsa {
        padding: RsaPadding,
        modulus: &'a [u8],
        exponent: &'a [u8],
    },
    Ec {
        usage: EcUsage,
        /// Uncompressed SEC 1 point, including its `04` prefix.
        point: &'a [u8],
        domain: Option<EcDomain<'a>>,
    },
}

/// A borrowed public key and the algorithm declared by its OID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey<'a> {
    /// OID value octets, without the tag or length.
    pub algorithm_oid: &'a [u8],
    /// Hash output size in bits, as declared by the algorithm.
    pub hash_bits: u16,
    pub key: Key<'a>,
}

#[cfg(any(tc_capability = "eac-cvc-read", tc_capability = "eac-cvc-public-key"))]
impl<'a> PublicKey<'a> {
    fn from_native(input: &'a [u8], key: sys::TC_EAC_CVC_public_key) -> Result<Self, Error> {
        let bytes = |value| borrowed_span(input, value);
        let material = match key.algorithm {
            sys::TC_EAC_algorithm_TC_EAC_RSA_V15 | sys::TC_EAC_algorithm_TC_EAC_RSA_PSS => {
                Key::Rsa {
                    padding: if key.algorithm == sys::TC_EAC_algorithm_TC_EAC_RSA_PSS {
                        RsaPadding::Pss
                    } else {
                        RsaPadding::Pkcs1v15
                    },
                    modulus: bytes(key.modulus)?,
                    exponent: bytes(key.exponent)?,
                }
            }
            sys::TC_EAC_algorithm_TC_EAC_ECDSA | sys::TC_EAC_algorithm_TC_EAC_ECDH => {
                let domain = if key.has_domain != 0 {
                    Some(EcDomain {
                        prime: bytes(key.p)?,
                        a: bytes(key.a)?,
                        b: bytes(key.b)?,
                        generator: bytes(key.generator)?,
                        order: bytes(key.order)?,
                        cofactor: optional_borrowed_span(input, key.cofactor)?,
                    })
                } else {
                    None
                };
                Key::Ec {
                    usage: if key.algorithm == sys::TC_EAC_algorithm_TC_EAC_ECDSA {
                        EcUsage::Signature
                    } else {
                        EcUsage::KeyAgreement
                    },
                    point: bytes(key.point)?,
                    domain,
                }
            }
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            algorithm_oid: bytes(key.oid)?,
            hash_bits: u16::try_from(key.hash_bits).map_err(|_| Error::NativeFailure)?,
            key: material,
        })
    }

    /// Read one complete `7F49` public key. All fields borrow `encoded`.
    #[cfg(tc_capability = "eac-cvc-public-key")]
    pub fn read(encoded: &'a [u8], limits: Limits) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: The native reader initializes its output only on success.
        status(unsafe {
            sys::TC_EAC_CVC_public_key_read(
                crate::span(encoded),
                &limits.into(),
                output.as_mut_ptr(),
            )
        })?;
        // SAFETY: The successful read initialized the borrowed descriptor.
        Self::from_native(encoded, unsafe { output.assume_init() })
    }
}

#[cfg(tc_capability = "eac-cvc-read")]
/// An encoded certificate date in the range 2000 through 2099.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

#[cfg(tc_capability = "eac-cvc-read")]
impl Date {
    fn from_native(date: sys::TC_EAC_date) -> Result<Self, Error> {
        Ok(Self {
            year: u16::try_from(date.year).map_err(|_| Error::NativeFailure)?,
            month: date.month,
            day: date.day,
        })
    }
}

#[cfg(tc_capability = "eac-cvc-read")]
/// Role encoded in the holder authorization bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Terminal,
    ForeignDocumentVerifier,
    DomesticDocumentVerifier,
    CertificationAuthority,
}

#[cfg(tc_capability = "eac-cvc-read")]
/// Terminal type identified by the holder authorization OID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalType {
    Inspection,
    Authentication,
    Signature,
}

#[cfg(tc_capability = "eac-cvc-read")]
/// Borrowed certificate fields from the original `7F21` container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Certificate<'a> {
    pub encoded: &'a [u8],
    /// Complete `7F4E` TLV covered by the signature.
    pub signed_data: &'a [u8],
    /// Certification Authority Reference (CAR).
    pub issuer: &'a [u8],
    /// Certificate Holder Reference (CHR).
    pub holder: &'a [u8],
    pub authorization_oid: &'a [u8],
    pub authorization: &'a [u8],
    /// Complete `65` extension template, if present.
    pub extension_template: Option<&'a [u8]>,
    pub signature: &'a [u8],
    pub public_key: PublicKey<'a>,
    pub effective: Date,
    pub expiration: Date,
    pub role: Role,
    pub terminal_type: TerminalType,
}

#[cfg(tc_capability = "eac-cvc-read")]
impl<'a> Certificate<'a> {
    /// Read a complete certificate with one frame per constructed level.
    /// The returned view borrows only `encoded`, so scratch can be reused.
    pub fn read<const DEPTH: usize>(
        encoded: &'a [u8],
        limits: Limits,
        frames: &mut Frames<DEPTH>,
    ) -> Result<Self, Error> {
        let workspace = sys::TC_EAC_CVC_workspace {
            frames: frames.native(),
        };
        let mut output = MaybeUninit::uninit();
        // SAFETY: The call borrows the frames during parsing and writes the result on success.
        status(unsafe {
            sys::TC_EAC_CVC_read(
                crate::span(encoded),
                &limits.into(),
                &workspace,
                output.as_mut_ptr(),
            )
        })?;
        // SAFETY: The complete certificate was written before the reader reported success.
        let cert = unsafe { output.assume_init() };
        let role = match cert.role {
            sys::TC_EAC_role_TC_EAC_TERMINAL => Role::Terminal,
            sys::TC_EAC_role_TC_EAC_DV_FOREIGN => Role::ForeignDocumentVerifier,
            sys::TC_EAC_role_TC_EAC_DV_DOMESTIC => Role::DomesticDocumentVerifier,
            sys::TC_EAC_role_TC_EAC_CVCA => Role::CertificationAuthority,
            _ => return Err(Error::NativeFailure),
        };
        let terminal_type = match cert.terminal_type {
            sys::TC_EAC_terminal_type_TC_EAC_IS => TerminalType::Inspection,
            sys::TC_EAC_terminal_type_TC_EAC_AT => TerminalType::Authentication,
            sys::TC_EAC_terminal_type_TC_EAC_ST => TerminalType::Signature,
            _ => return Err(Error::NativeFailure),
        };
        let bytes = |value| borrowed_span(encoded, value);
        Ok(Self {
            encoded: bytes(cert.encoded)?,
            signed_data: bytes(cert.signed_data)?,
            issuer: bytes(cert.issuer)?,
            holder: bytes(cert.holder)?,
            authorization_oid: bytes(cert.authorization_oid)?,
            authorization: bytes(cert.authorization)?,
            extension_template: optional_borrowed_span(encoded, cert.extensions)?,
            signature: bytes(cert.signature)?,
            public_key: PublicKey::from_native(encoded, cert.public_key)?,
            effective: Date::from_native(cert.effective)?,
            expiration: Date::from_native(cert.expiration)?,
            role,
            terminal_type,
        })
    }
}

/// Check widths that depend on the issuer and inherited subject domain.
/// Resolve the issuer's EC order before calling. For a subject without
/// explicit parameters, provide its inherited domain as `inherited`.
/// Provide the signature octets from the certificate's `5F37` value.
/// Use certificate signature keys. Key-agreement keys return `Error::Unsupported`.
#[cfg(tc_capability = "eac-cvc-check-encoding")]
pub fn check_encoding(
    subject: &PublicKey<'_>,
    signature: &[u8],
    issuer: &PublicKey<'_>,
    inherited: Option<&EcDomain<'_>>,
) -> Result<(), Error> {
    if signature.is_empty() {
        return Err(Error::Argument);
    }
    // SAFETY: The width checker uses only the signature and the key fields below.
    // All other fields are C spans or integer fields with a valid zero value.
    let mut cert: sys::TC_EAC_CVC = unsafe { core::mem::zeroed() };
    cert.signature = crate::span(signature);
    cert.public_key = width_key(&subject.key);
    let issuer = width_key(&issuer.key);
    let inherited = inherited.map(|domain| {
        width_key(&Key::Ec {
            usage: EcUsage::Signature,
            point: &[],
            domain: Some(*domain),
        })
    });
    // SAFETY: Both descriptors refer to live key and signature bytes for this check.
    status(unsafe {
        sys::TC_EAC_CVC_check_encoding(
            &cert,
            &issuer,
            inherited
                .as_ref()
                .map_or(core::ptr::null(), core::ptr::from_ref),
        )
    })
}

#[cfg(tc_capability = "eac-cvc-check-encoding")]
fn width_key(key: &Key<'_>) -> sys::TC_EAC_CVC_public_key {
    // SAFETY: Fields unused by the width checker are zeroed C spans or integers.
    let mut raw: sys::TC_EAC_CVC_public_key = unsafe { core::mem::zeroed() };
    match key {
        Key::Rsa {
            padding, modulus, ..
        } => {
            raw.algorithm = match padding {
                RsaPadding::Pkcs1v15 => sys::TC_EAC_algorithm_TC_EAC_RSA_V15,
                RsaPadding::Pss => sys::TC_EAC_algorithm_TC_EAC_RSA_PSS,
            };
            raw.modulus = crate::span(modulus);
        }
        Key::Ec {
            usage,
            point,
            domain,
        } => {
            raw.algorithm = match usage {
                EcUsage::Signature => sys::TC_EAC_algorithm_TC_EAC_ECDSA,
                EcUsage::KeyAgreement => sys::TC_EAC_algorithm_TC_EAC_ECDH,
            };
            raw.point = crate::span(point);
            if let Some(domain) = domain {
                raw.has_domain = 1;
                raw.p = crate::span(domain.prime);
                raw.order = crate::span(domain.order);
            }
        }
    }
    raw
}

/// One discretionary data template (tag `73`).
#[cfg(tc_capability = "eac-cvc-extensions")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension<'a> {
    pub oid: &'a [u8],
    /// Encoded context-specific fields following the OID.
    pub fields: &'a [u8],
}

/// Iterate the discretionary templates in a complete `65` extension template.
#[cfg(tc_capability = "eac-cvc-extensions")]
pub struct Extensions<'a> {
    input: &'a [u8],
    reader: sys::TC_TLV_reader,
    ended: bool,
}

#[cfg(tc_capability = "eac-cvc-extensions")]
impl<'a> Extensions<'a> {
    /// Set `encoded` to `None` when the certificate has no extension template.
    pub fn new(encoded: Option<&'a [u8]>, limits: Limits) -> Result<Self, Error> {
        let mut reader = MaybeUninit::uninit();
        let input = optional_span(encoded);
        // SAFETY: The cursor copies its limits and retains only this borrowed input.
        let result =
            unsafe { sys::TC_EAC_CVC_extensions_init(reader.as_mut_ptr(), input, &limits.into()) };
        complete_read_status(result, Error::Invalid)?;
        Ok(Self {
            input: encoded.unwrap_or_default(),
            // SAFETY: The complete-read check above ensures the cursor was initialized.
            reader: unsafe { reader.assume_init() },
            ended: false,
        })
    }
}

#[cfg(tc_capability = "eac-cvc-extensions")]
impl<'a> Iterator for Extensions<'a> {
    type Item = Result<Extension<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended {
            return None;
        }
        let mut extension = MaybeUninit::uninit();
        // SAFETY: The cursor owns its position and its input outlives this iteration.
        let result =
            unsafe { sys::TC_EAC_CVC_extension_next(&mut self.reader, extension.as_mut_ptr()) };
        if result == sys::TC_result_TC_RESULT_END {
            self.ended = true;
            return None;
        }
        let item = status(result).and_then(|()| {
            // SAFETY: After excluding end of input, success supplies a complete extension.
            let extension = unsafe { extension.assume_init() };
            Ok(Extension {
                oid: borrowed_span(self.input, extension.oid)?,
                fields: borrowed_span(self.input, extension.fields)?,
            })
        });
        self.ended = item.is_err();
        Some(item)
    }
}

#[cfg(tc_capability = "eac-cvc-extensions")]
impl core::iter::FusedIterator for Extensions<'_> {}
