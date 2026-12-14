// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! PIV card verifiable certificates (CVCs) for secure messaging.
//!
//! [Certificate::read] inspects the fields of a 7F21 container.
//! [Chain::validate] authenticates the card key under a trusted signer.
//! Complete key confirmation before sending protected commands.
use super::{
    ffi,
    parse::{check, span, Algorithm, Error, Layout, ParseLimits, BAD_LAYOUT},
    validation::{CardProfile, Trust},
};

type Row = [usize; 22];

/// Choose the curve negotiated for secure messaging.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Curve {
    /// NIST P-256, with 32-byte coordinates.
    P256 = ffi::TC_FFI_P256,
    /// NIST P-384, with 48-byte coordinates.
    P384 = ffi::TC_FFI_P384,
}

/// The role determines the size and meaning of the subject identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Subject<'a> {
    /// Card identifier carried by the subject.
    Card(&'a [u8; 16]),
    /// Intermediate authority in the verification chain.
    Intermediate(&'a [u8; 8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Algorithm-specific representation of the issuer's signature.
pub enum Signature<'a> {
    /// Original DER sequence and unsigned integer magnitudes.
    Ecdsa {
        /// Complete encoded ECDSA signature.
        der: &'a [u8],
        /// First ECDSA signature integer.
        r: &'a [u8],
        /// Second ECDSA signature integer.
        s: &'a [u8],
    },
    /// RSA signature using SHA-256.
    RsaSha256(&'a [u8]),
}

/// A borrowed view of one encoded card or intermediate certificate.
#[derive(Debug, Eq, PartialEq)]
pub struct Certificate<'a> {
    /// Original bytes covered by the signature.
    pub signed_data: &'a [u8],
    /// Issuer reference in the encoded certificate.
    pub issuer: &'a [u8; 8],
    /// Card or intermediate subject identified by this certificate.
    pub subject: Subject<'a>,
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
    /// Encoded OID contents, excluding the ASN.1 tag and length.
    pub curve_oid: &'a [u8],
    /// Uncompressed SEC 1 point.
    pub public_key: &'a [u8],
    /// Algorithm used by the issuer to sign this certificate.
    pub signature_algorithm: Algorithm<'a>,
    /// Issuer signature covering this certificate.
    pub signature: Signature<'a>,
}

impl<'a> Certificate<'a> {
    /// Parse one complete CVC. Use [Chain::validate] before trusting the key.
    pub fn read(encoded: &'a [u8]) -> Result<Self, Error> {
        let mut row = Row::default();
        // SAFETY: encoded stays readable and row is an independent output of the advertised size.
        check(unsafe { ffi::TC_FFI_piv_cvc_read(span(encoded), row.as_mut_ptr(), row.len()) })?;
        Self::from_layout(encoded, &row)
    }

    fn from_layout(input: &'a [u8], row: &Row) -> Result<Self, Error> {
        let layout = Layout { input, row };
        let curve = match u32::try_from(row[20]).map_err(|_| BAD_LAYOUT)? {
            ffi::TC_FFI_P256 => Curve::P256,
            ffi::TC_FFI_P384 => Curve::P384,
            _ => return Err(BAD_LAYOUT),
        };
        let id = layout.required(4)?;
        let bytes = layout.required(14)?;
        let (subject, signature) = match i32::try_from(row[21]).map_err(|_| BAD_LAYOUT)? {
            ffi::constants::PIV_CVC_CARD_APPLICATION => (
                Subject::Card(id.try_into().map_err(|_| BAD_LAYOUT)?),
                Signature::Ecdsa {
                    der: bytes,
                    r: layout.required(16)?,
                    s: layout.required(18)?,
                },
            ),
            ffi::constants::PIV_CVC_INTERMEDIATE => (
                Subject::Intermediate(id.try_into().map_err(|_| BAD_LAYOUT)?),
                Signature::RsaSha256(bytes),
            ),
            _ => return Err(BAD_LAYOUT),
        };
        Ok(Self {
            signed_data: layout.required(0)?,
            issuer: layout.required(2)?.try_into().map_err(|_| BAD_LAYOUT)?,
            subject,
            curve,
            curve_oid: layout.required(6)?,
            public_key: layout.required(8)?,
            signature_algorithm: layout.algorithm(10)?,
            signature,
        })
    }
}

/// The card certificate and the optional intermediate supplied by the card.
/// Use a UUID from an independent, authenticated source to bind a particular card.
#[derive(Clone, Copy, Debug)]
pub struct Chain<'card, 'request> {
    /// Card challenge bytes for this exchange.
    pub card: &'card [u8],
    /// Use None for a direct signature by the content signer.
    pub intermediate: Option<&'request [u8]>,
    /// None omits the UUID comparison.
    pub expected_uuid: Option<&'request [u8; 16]>,
    /// Curve that determines point format and scalar width.
    pub curve: Curve,
}

/// The card fields borrow only the original card certificate.
#[derive(Debug, Eq, PartialEq)]
pub struct Validated<'a> {
    /// Verified card certificate.
    pub certificate: Certificate<'a>,
    /// Unspent units from the verification budget.
    pub remaining: usize,
}

impl<'card> Chain<'card, '_> {
    fn inputs(&self) -> Result<(ffi::TC_FFI_bytes, ffi::TC_FFI_bytes), Error> {
        if self.intermediate == Some(&[]) {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        Ok((
            span(self.intermediate.unwrap_or_default()),
            span(self.expected_uuid.map_or(&[][..], |uuid| uuid)),
        ))
    }

    /// Verify a chain after validating the DER signer's path, usage, time,
    /// policy and revocation. [Trust::validate_content_signer] does those checks.
    /// Each signer byte costs one unit before parsing. The remaining work
    /// budget stays in `limits.work` even when verification fails.
    pub fn verify_with_validated_signer(
        &self,
        signer: &[u8],
        limits: &mut ParseLimits,
    ) -> Result<Certificate<'card>, Error> {
        let (intermediate, uuid) = self.inputs()?;
        let mut row = Row::default();
        // SAFETY: self and signer keep the byte spans alive. The work counter and row are disjoint.
        check(unsafe {
            ffi::TC_FFI_piv_cvc_chain_verify(
                span(self.card),
                intermediate,
                uuid,
                span(signer),
                self.curve as u32,
                limits.native(),
                &mut limits.work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Certificate::from_layout(self.card, &row)
    }

    /// Validate the DER signer under the selected card profile, then verify the chain.
    /// [Trust::new] requires revocation evidence. When accepting missing evidence,
    /// call [Trust::validate_content_signer] to see whether revocation was checked.
    pub fn validate(
        &self,
        signer: &[u8],
        profile: CardProfile,
        trust: &Trust<'_>,
    ) -> Result<Validated<'card>, Error> {
        let (intermediate, uuid) = self.inputs()?;
        let mut row = Row::default();
        let mut remaining = trust.work;
        trust.with_native(|sources, scratch| {
            // SAFETY: all input slices and trust records live through the call.
            // Scratch, remaining and row each have their own writable storage.
            unsafe {
                ffi::TC_FFI_piv_cvc_validate(
                    span(self.card),
                    intermediate,
                    uuid,
                    span(signer),
                    self.curve as u32,
                    profile as u32,
                    sources,
                    &mut remaining,
                    scratch,
                    row.as_mut_ptr(),
                    row.len(),
                )
            }
        })?;
        Ok(Validated {
            certificate: Certificate::from_layout(self.card, &row)?,
            remaining,
        })
    }
}
