// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow CMS fields from an unchanged input. Verify signatures and trust separately.

use super::{
    ffi,
    parse::{check, span, Layout, ParseLimits, BAD_LAYOUT},
};

pub use super::parse::{Algorithm, Error};

/// Envelope framing. Constructed OCTET STRINGs require BER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Encoding {
    Der = ffi::TC_FFI_TLV_DER,
    Ber = ffi::TC_FFI_TLV_BER,
}

/// Original fields from a ContentInfo carrying SignedData.
#[derive(Debug, Eq, PartialEq)]
pub struct SignedData<'a> {
    pub version: u32,
    pub digest_algorithms: &'a [u8],
    /// OID contents without the tag and length.
    pub content_type: &'a [u8],
    /// Complete encoded OCTET STRING, or None for detached content.
    pub content: Option<&'a [u8]>,
    pub certificates: Option<&'a [u8]>,
    pub revocations: Option<&'a [u8]>,
    pub signers: &'a [u8],
}

/// A single SignerInfo. Key identifiers and signatures retain their tags.
#[derive(Debug, Eq, PartialEq)]
pub struct SignerInfo<'a> {
    pub version: u32,
    pub encoded: &'a [u8],
    pub issuer: Option<&'a [u8]>,
    /// INTEGER contents, including any sign padding.
    pub serial: Option<&'a [u8]>,
    pub serial_negative: bool,
    pub subject_key_id: Option<&'a [u8]>,
    pub digest_algorithm: Algorithm<'a>,
    pub signature_algorithm: Algorithm<'a>,
    pub signed_attributes: Option<&'a [u8]>,
    pub unsigned_attributes: Option<&'a [u8]>,
    pub signature: &'a [u8],
}

/// Content to authenticate against one SignerInfo.
pub enum Input<'a> {
    Raw(&'a [u8]),
    Octets(&'a [u8]),
    Digest(&'a [u8]),
}

/// Signature policy and expected eContentType OID contents.
pub struct Verification<'a> {
    pub content_type: &'a [u8],
    pub oids: AttributeOids,
    pub other: OtherAttributes,
    pub compatibility: super::validation::ValidationCompatibility,
}

impl SignerInfo<'_> {
    /// Verify under a supplied DER SubjectPublicKeyInfo. Check identity and trust separately.
    pub fn verify(
        &self,
        spki: &[u8],
        input: Input<'_>,
        policy: &Verification<'_>,
        limits: ParseLimits,
    ) -> Result<(), Error> {
        let (kind, bytes) = match input {
            Input::Raw(bytes) => (ffi::TC_FFI_CMS_INPUT_RAW, bytes),
            Input::Octets(bytes) => (ffi::TC_FFI_CMS_INPUT_OCTETS, bytes),
            Input::Digest(bytes) => (ffi::TC_FFI_CMS_INPUT_DIGEST, bytes),
        };
        let mut work = limits.work;
        // SAFETY: All input spans remain borrowed, and the counter is local.
        check(unsafe {
            ffi::TC_FFI_cms_signer_verify(
                span(self.encoded),
                span(policy.content_type),
                span(spki),
                span(bytes),
                kind,
                policy.compatibility.0,
                policy.oids as u32,
                policy.other as u32,
                limits.native(),
                &mut work,
            )
        })
    }
}

const WIDTH: usize = ffi::TC_FFI_CMS_SIGNER_ENTRIES as usize;

/// Caller-owned scratch for one signer. Supply one slot per expected member.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct SignerSlot([usize; WIDTH]);

impl SignerSlot {
    pub const EMPTY: Self = Self([0; WIDTH]);
}

impl<'a> Layout<'a, '_> {
    fn signer(self) -> Result<SignerInfo<'a>, Error> {
        Ok(SignerInfo {
            version: u32::try_from(self.row[0]).map_err(|_| BAD_LAYOUT)?,
            serial_negative: self.row[1] != 0,
            encoded: self.required(2)?,
            issuer: self.optional(4)?,
            serial: self.optional(6)?,
            subject_key_id: self.optional(8)?,
            digest_algorithm: self.algorithm(10)?,
            signature_algorithm: self.algorithm(14)?,
            signed_attributes: self.optional(18)?,
            unsigned_attributes: self.optional(20)?,
            signature: self.required(22)?,
        })
    }
}

impl Encoding {
    /// Parse one complete ContentInfo and keep its original encodings.
    pub fn read_signed_data(
        self,
        input: &[u8],
        limits: ParseLimits,
    ) -> Result<SignedData<'_>, Error> {
        let mut work = limits.work;
        let mut row = [0; ffi::TC_FFI_CMS_SIGNED_DATA_ENTRIES as usize];
        // The input is immutable and the two writable regions are disjoint.
        check(unsafe {
            ffi::TC_FFI_cms_signed_data_read(
                input.as_ptr(),
                input.len(),
                self as u32,
                limits.native(),
                &mut work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Self::decode_signed_data(input, &row)
    }

    fn decode_signed_data<'a>(input: &'a [u8], row: &[usize]) -> Result<SignedData<'a>, Error> {
        let fields = Layout { input, row };
        Ok(SignedData {
            version: u32::try_from(row[0]).map_err(|_| BAD_LAYOUT)?,
            digest_algorithms: fields.required(2)?,
            content_type: fields.required(4)?,
            content: fields.optional(6)?,
            certificates: fields.optional(8)?,
            revocations: fields.optional(10)?,
            signers: fields.required(12)?,
        })
    }

    /// Parse one complete SignerInfo.
    pub fn read_signer_info(
        self,
        input: &[u8],
        limits: ParseLimits,
    ) -> Result<SignerInfo<'_>, Error> {
        let mut work = limits.work;
        let mut row = [0; WIDTH];
        // All pointers remain valid for this call. Only offsets survive it.
        check(unsafe {
            ffi::TC_FFI_cms_signer_info_read(
                input.as_ptr(),
                input.len(),
                self as u32,
                limits.native(),
                &mut work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        Layout { input, row: &row }.signer()
    }

    /// Parse the entire SET once. A short slot slice returns LIMIT.
    /// Each iterator item checks its offsets before borrowing the input.
    pub fn read_signers<'a: 's, 's>(
        self,
        input: &'a [u8],
        limits: ParseLimits,
        slots: &'s mut [SignerSlot],
    ) -> Result<impl ExactSizeIterator<Item = Result<SignerInfo<'a>, Error>> + 's, Error> {
        let mut work = limits.work;
        let mut count = 0;
        // SignerSlot is transparent over a contiguous array of WIDTH size_t entries.
        check(unsafe {
            ffi::TC_FFI_cms_signers_read(
                input.as_ptr(),
                input.len(),
                self as u32,
                limits.native(),
                &mut work,
                slots.as_mut_ptr().cast(),
                slots.len() * WIDTH,
                &mut count,
            )
        })?;
        Ok(slots
            .get(..count)
            .ok_or(BAD_LAYOUT)?
            .iter()
            .map(move |slot| {
                Layout {
                    input,
                    row: &slot.0,
                }
                .signer()
            }))
    }
}

/// Hashes permitted for CMS content by the installed ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DigestAlgorithm {
    Sha1 = ffi::TC_FFI_SHA1,
    Sha224 = ffi::TC_FFI_SHA224,
    Sha256 = ffi::TC_FFI_SHA256,
    Sha384 = ffi::TC_FFI_SHA384,
    Sha512 = ffi::TC_FFI_SHA512,
}

/// Attribute encoding is independent of the ContentInfo envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AttributeEncoding {
    Der = ffi::TC_FFI_CMS_ATTRIBUTES_DER,
    /// Preserve definite lengths and the original order of SET members.
    BerDefiniteOrder = ffi::TC_FFI_CMS_ATTRIBUTES_BER_DEFINITE_ORDER,
}

/// Identifiers to interpret when reading signed attributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AttributeOids {
    Cms = ffi::TC_FFI_CMS_OIDS_CMS,
    Piv = ffi::TC_FFI_CMS_OIDS_PIV,
    PivTwic = ffi::TC_FFI_CMS_OIDS_PIV_TWIC,
}

/// Skipped attributes stay covered by the signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum OtherAttributes {
    /// Skip only cmsAlgorithmProtection, signingCertificate and signingCertificateV2.
    SkipListed = ffi::TC_FFI_CMS_OTHER_SKIP_LISTED,
    Reject = ffi::TC_FFI_CMS_OTHER_REJECT,
    SkipAll = ffi::TC_FFI_CMS_OTHER_SKIP_ALL,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttributePolicy {
    pub encoding: AttributeEncoding,
    pub oids: AttributeOids,
    pub other_attributes: OtherAttributes,
}

/// UTC time asserted by the signer. Establish trusted time separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

/// Original PIV or TWIC OID contents and encoded OCTET STRING.
#[derive(Debug, Eq, PartialEq)]
pub struct FascnAttribute<'a> {
    pub oid: &'a [u8],
    pub octets: &'a [u8],
}

/// Parsed fields borrow the complete implicit `[0]` signedAttrs encoding.
#[derive(Debug, Eq, PartialEq)]
pub struct SignedAttributes<'a> {
    /// OID contents without the tag and length.
    pub content_type: &'a [u8],
    pub message_digest: &'a [u8],
    pub signing_time: Option<SigningTime>,
    /// Feed the SET OF tag, then the original length and contents to the verifier.
    pub signature_input: [&'a [u8]; 2],
    pub smime_capabilities: Option<&'a [u8]>,
    pub signer_name: Option<&'a [u8]>,
    pub fascn: Option<FascnAttribute<'a>>,
    pub entry_uuid_octets: Option<&'a [u8]>,
}

impl SignedData<'_> {
    /// Check a signer's digest identifier and parameters against digestAlgorithms
    /// (RFC 5652 section 5.1). Hashing separately checks provider availability.
    pub fn check_digest_algorithm(
        &self,
        algorithm: &Algorithm<'_>,
        limits: ParseLimits,
    ) -> Result<DigestAlgorithm, Error> {
        let parameters = algorithm.parameters.map(span).unwrap_or(ffi::TC_FFI_bytes {
            data: core::ptr::null(),
            length: 0,
        });
        let mut work = limits.work;
        let mut id = 0;
        // Inputs stay borrowed and both writable regions are separate.
        check(unsafe {
            ffi::TC_FFI_cms_digest_algorithms_check(
                span(self.digest_algorithms),
                span(algorithm.oid),
                parameters,
                limits.native(),
                &mut work,
                &mut id,
            )
        })?;
        match id {
            ffi::TC_FFI_SHA1 => Ok(DigestAlgorithm::Sha1),
            ffi::TC_FFI_SHA224 => Ok(DigestAlgorithm::Sha224),
            ffi::TC_FFI_SHA256 => Ok(DigestAlgorithm::Sha256),
            ffi::TC_FFI_SHA384 => Ok(DigestAlgorithm::Sha384),
            ffi::TC_FFI_SHA512 => Ok(DigestAlgorithm::Sha512),
            _ => Err(BAD_LAYOUT),
        }
    }
}

/// Read a complete signedAttrs field. Authenticate the signature and signer separately.
pub fn read_signed_attributes(
    encoded: &[u8],
    policy: AttributePolicy,
    limits: ParseLimits,
) -> Result<SignedAttributes<'_>, Error> {
    let mut work = limits.work;
    let mut row = [0; ffi::TC_FFI_CMS_ATTRIBUTE_ENTRIES as usize];
    // The native reader returns offsets into the unchanged input.
    check(unsafe {
        ffi::TC_FFI_cms_signed_attributes_read(
            span(encoded),
            policy.encoding as u32,
            policy.oids as u32,
            policy.other_attributes as u32,
            limits.native(),
            &mut work,
            row.as_mut_ptr(),
            row.len(),
        )
    })?;
    decode_attributes(encoded, &row)
}

fn decode_attributes<'a>(encoded: &'a [u8], row: &[usize]) -> Result<SignedAttributes<'a>, Error> {
    let fields = Layout {
        input: encoded,
        row,
    };
    let signing_time = match row[0] {
        0 => None,
        1 => Some(SigningTime {
            year: row[1].try_into().map_err(|_| BAD_LAYOUT)?,
            month: row[2].try_into().map_err(|_| BAD_LAYOUT)?,
            day: row[3].try_into().map_err(|_| BAD_LAYOUT)?,
            hour: row[4].try_into().map_err(|_| BAD_LAYOUT)?,
            minute: row[5].try_into().map_err(|_| BAD_LAYOUT)?,
            second: row[6].try_into().map_err(|_| BAD_LAYOUT)?,
        }),
        _ => return Err(BAD_LAYOUT),
    };
    // RFC 5652 section 5.4 replaces only the implicit tag.
    if row[7] != 0x31 || row[12] != 1 || row[13].checked_add(1) != Some(encoded.len()) {
        return Err(BAD_LAYOUT);
    }
    let fascn = match (fields.optional(18)?, fields.optional(20)?) {
        (None, None) => None,
        (Some(oid), Some(octets)) => Some(FascnAttribute { oid, octets }),
        _ => return Err(BAD_LAYOUT),
    };
    Ok(SignedAttributes {
        content_type: fields.required(8)?,
        message_digest: fields.required(10)?,
        signature_input: [b"\x31", fields.required(12)?],
        signing_time,
        smime_capabilities: fields.optional(14)?,
        signer_name: fields.optional(16)?,
        fascn,
        entry_uuid_octets: fields.optional(22)?,
    })
}

/// Hash the value bytes of a complete OCTET STRING, excluding BER framing.
/// Return the written prefix. Errors leave the output unchanged.
pub fn content_digest<'out>(
    encoded: &[u8],
    algorithm: DigestAlgorithm,
    limits: ParseLimits,
    output: &'out mut [u8],
) -> Result<&'out [u8], Error> {
    let mut work = limits.work;
    let mut written = 0;
    // The caller lends exclusive output storage for this synchronous call.
    check(unsafe {
        ffi::TC_FFI_cms_content_digest(
            span(encoded),
            algorithm as u32,
            limits.native(),
            &mut work,
            output.as_mut_ptr(),
            output.len(),
            &mut written,
        )
    })?;
    output.get(..written).ok_or(BAD_LAYOUT)
}

impl SignedAttributes<'_> {
    /// Compare the expected content type OID contents and full digest.
    /// A mismatch returns Ok(false). A wrong digest length is an argument error.
    pub fn check_content_digest(
        &self,
        expected_type: &[u8],
        algorithm: DigestAlgorithm,
        digest: &[u8],
        mut work: usize,
    ) -> Result<bool, Error> {
        let mut matched = 0;
        // All borrowed slices stay valid and the scalar outputs are disjoint.
        check(unsafe {
            ffi::TC_FFI_cms_content_digest_check(
                span(self.content_type),
                span(self.message_digest),
                span(expected_type),
                algorithm as u32,
                span(digest),
                &mut work,
                &mut matched,
            )
        })?;
        match matched {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BAD_LAYOUT),
        }
    }
}

/// Signed object profile selected by the application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PivCmsKind {
    Chuid = ffi::constants::PIV_CMS_CHUID as u32,
    Biometric = ffi::constants::PIV_CMS_BIOMETRIC as u32,
    BiometricFips201_1 = ffi::constants::PIV_CMS_BIOMETRIC_FIPS201_1 as u32,
    Security = ffi::constants::PIV_CMS_SECURITY as u32,
}

/// A single-signer CMS object. Validate the content, signature and trust separately.
pub struct PivCms<'a> {
    pub envelope: SignedData<'a>,
    pub signer: SignerInfo<'a>,
    pub attributes: SignedAttributes<'a>,
    pub certificate: Option<&'a [u8]>,
    /// None when no FASC-N and GUID were supplied.
    pub identifiers_match: Option<bool>,
}

impl Encoding {
    /// Parse a PIV or TWIC envelope, optionally comparing the signed identifier
    /// attributes against the supplied CHUID's FASC-N and GUID.
    pub fn read_piv<'a>(
        self,
        input: &'a [u8],
        kind: PivCmsKind,
        policy: AttributePolicy,
        identifiers: Option<(&[u8; 25], &[u8; 16])>,
        limits: ParseLimits,
    ) -> Result<PivCms<'a>, Error> {
        let (fascn, guid): (&[u8], &[u8]) = match identifiers {
            Some((fascn, guid)) => (fascn, guid),
            None => (&[], &[]),
        };
        let mut row = [0; ffi::TC_FFI_PIV_CMS_ENTRIES as usize];
        let mut work = limits.work;
        // SAFETY: Inputs outlive the call and both output buffers are exclusive.
        check(unsafe {
            ffi::TC_FFI_piv_cms_read(
                span(input),
                kind as u32,
                self as u32,
                policy.encoding as u32,
                policy.oids as u32,
                policy.other_attributes as u32,
                span(fascn),
                span(guid),
                limits.native(),
                &mut work,
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        let (data, tail) = row.split_at(ffi::TC_FFI_CMS_SIGNED_DATA_ENTRIES as usize);
        let (info, tail) = tail.split_at(WIDTH);
        let (attrs, tail) = tail.split_at(ffi::TC_FFI_CMS_ATTRIBUTE_ENTRIES as usize);
        let signer = Layout { input, row: info }.signer()?;
        let attributes = decode_attributes(signer.signed_attributes.ok_or(BAD_LAYOUT)?, attrs)?;
        let identifiers_match = match tail[2] {
            usize::MAX if identifiers.is_none() => None,
            0 | 1 if identifiers.is_some() => Some(tail[2] == 1),
            _ => return Err(BAD_LAYOUT),
        };
        Ok(PivCms {
            envelope: Self::decode_signed_data(input, data)?,
            signer,
            attributes,
            certificate: Layout { input, row: tail }.optional(0)?,
            identifiers_match,
        })
    }
}
