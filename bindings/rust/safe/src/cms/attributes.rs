// SPDX-License-Identifier: GPL-2.0-or-later
use super::AttributePolicy;
use crate::optional_borrowed_span as optional_span;
use crate::tlv::{Frames, Limits};
use crate::x509::UtcTime;
use crate::{borrowed_span, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// A FASC-N attribute in its original PIV or TWIC encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FascnAttribute<'input> {
    /// Contents of the attribute type's OBJECT IDENTIFIER.
    pub oid: &'input [u8],
    /// Encoded OCTET STRING, including any BER chunk headers.
    pub octets: &'input [u8],
}

/// Checked signed-attribute fields that borrow from the original input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedAttributes<'input> {
    /// Contents of the signed contentType OBJECT IDENTIFIER.
    pub content_type_oid: &'input [u8],
    /// Contents of the signed messageDigest OCTET STRING.
    pub message_digest: &'input [u8],
    /// Time asserted by the signer.
    pub signing_time: Option<UtcTime>,
    /// Encoded SMIMECapabilities SEQUENCE.
    pub smime_capabilities: Option<&'input [u8]>,
    /// Encoded Name from the pivSigner-DN attribute.
    pub signer_name: Option<&'input [u8]>,
    /// Federal Agency Smart Credential Number.
    pub fascn: Option<FascnAttribute<'input>>,
    /// Encoded entryUUID OCTET STRING, including any BER chunks.
    pub entry_uuid_octets: Option<&'input [u8]>,
    /// Signature input in order: a universal SET OF tag and the original
    /// length and contents. Feed both slices to the verifier without re-encoding.
    pub signature_input: [&'input [u8]; 2],
}

impl SignedAttributes<'_> {
    /// Compare the content-type OID value and full digest with the signed
    /// attributes (RFC 5652 section 11.2). External digests are accepted.
    ///
    /// A mismatch returns `Ok(false)`. An empty expected OID or wrong digest
    /// length returns `Error::Argument`. Verify the signature and trust separately.
    pub fn check_content_digest(
        &self,
        expected_type_oid: &[u8],
        algorithm: crate::DigestAlgorithm,
        digest: &[u8],
        work: &mut usize,
    ) -> Result<bool, Error> {
        // Only these two spans participate. All other fields are nullable
        // spans or integer fields that admit an empty zero value.
        let attributes = sys::TC_CMS_signed_attributes {
            content_type: span(self.content_type_oid),
            message_digest: span(self.message_digest),
            // SAFETY: Unused attribute fields contain only integers and nullable pointers.
            ..unsafe { core::mem::zeroed() }
        };
        let mut matched = 0;
        // SAFETY: The supplied digest and attributes stay readable and matched is separate.
        status(unsafe {
            sys::TC_CMS_content_digest_check(
                &attributes,
                span(expected_type_oid),
                algorithm.native(),
                span(digest),
                work,
                &mut matched,
            )
        })?;
        Ok(matched != 0)
    }
}

/// Check and interpret one complete implicit `[0]` signedAttrs field.
///
/// Select `cms-attributes-der` or `cms-attributes-ber-definite`. Both require
/// exactly one content type and message digest. Malformed, repeated, or
/// disordered DER attributes return `Error::Invalid`. Disallowed attributes
/// return `Error::Unsupported`. Exhausted frames, limits or work return
/// `Error::Limit`. Frames and work may change on failure.
///
/// To authenticate the message, compare the type and digest against the
/// content, verify the signature input, and establish signer trust.
pub fn read_signed_attributes<'input, const DEPTH: usize>(
    encoded: &'input [u8],
    policy: AttributePolicy,
    limits: Limits,
    frames: &mut Frames<DEPTH>,
    work: &mut usize,
) -> Result<SignedAttributes<'input>, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: Scratch and output are exclusive, and input stays borrowed through conversion.
    status(unsafe {
        sys::TC_CMS_signed_attributes_read(
            span(encoded),
            &policy.native(sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_DER),
            &limits.into(),
            frames.native(),
            work,
            output.as_mut_ptr(),
        )
    })?;
    // SAFETY: Successful parsing fills the descriptor before any span is inspected.
    let raw = unsafe { output.assume_init() };
    let fascn = if let Some(octets) = optional_span(encoded, raw.fascn_octets)? {
        Some(FascnAttribute {
            oid: borrowed_span(encoded, raw.fascn_oid)?,
            octets,
        })
    } else {
        None
    };
    let [_, signed_tail] = raw.signature_input;
    Ok(SignedAttributes {
        content_type_oid: borrowed_span(encoded, raw.content_type)?,
        message_digest: borrowed_span(encoded, raw.message_digest)?,
        signing_time: if raw.has_signing_time != 0 {
            Some(UtcTime::from_native(raw.signing_time)?)
        } else {
            None
        },
        smime_capabilities: optional_span(encoded, raw.smime_capabilities)?,
        signer_name: optional_span(encoded, raw.signer_name)?,
        fascn,
        entry_uuid_octets: optional_span(encoded, raw.entry_uuid_octets)?,
        signature_input: [b"\x31", borrowed_span(encoded, signed_tail)?],
    })
}
