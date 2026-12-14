// SPDX-License-Identifier: GPL-2.0-or-later
use super::read_policy;
use crate::tlv::{Frames, Limits};
use crate::{borrowed_span, span, status, Error};
use crate::{der_algorithm::AlgorithmIdentifier, optional_borrowed_span};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Encoding of a SignerInfo or its parent SignerInfos SET.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeEncoding {
    /// Strict DER framing.
    #[cfg(tc_capability = "cms-signers-der")]
    Der,
    /// BER framing, including constructed OCTET STRINGs.
    #[cfg(tc_capability = "cms-signers-ber")]
    Ber,
}

impl EnvelopeEncoding {
    fn native(self) -> sys::TC_CMS_envelope_encoding {
        match self {
            #[cfg(tc_capability = "cms-signers-der")]
            Self::Der => sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_DER,
            #[cfg(tc_capability = "cms-signers-ber")]
            Self::Ber => sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_BER,
        }
    }
}

/// Identifier carried by the signer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignerIdentifier<'input> {
    /// A version 1 identifier.
    IssuerAndSerial {
        /// Complete encoded Name.
        issuer: &'input [u8],
        /// INTEGER contents, including the original sign octet when present.
        serial: &'input [u8],
        /// Whether the ASN.1 INTEGER sign bit indicates a negative serial.
        serial_negative: bool,
    },
    /// A version 3 identifier. Holds the complete implicit OCTET STRING.
    SubjectKeyIdentifier(&'input [u8]),
}

/// Borrowed SignerInfo. Signature and attribute fields retain their wire encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignerInfo<'input> {
    /// Full encoding borrowed from the input.
    pub encoded: &'input [u8],
    /// Issuer and serial or subject key identifier used to locate the signer.
    pub identifier: SignerIdentifier<'input>,
    /// Algorithm used to hash the content.
    pub digest_algorithm: AlgorithmIdentifier<'input>,
    /// Algorithm identifier for the signature, including any parameters.
    pub signature_algorithm: AlgorithmIdentifier<'input>,
    /// Complete OCTET STRING, including any BER chunks.
    pub signature: &'input [u8],
    /// Complete implicit `[0]` signedAttrs field, when present.
    pub signed_attributes: Option<&'input [u8]>,
    /// Complete implicit `[1]` unsignedAttrs field, when present.
    pub unsigned_attributes: Option<&'input [u8]>,
}

impl<'input> SignerInfo<'input> {
    fn from_native(input: &'input [u8], data: sys::TC_CMS_signer_info) -> Result<Self, Error> {
        let identifier = match data.version {
            1 => SignerIdentifier::IssuerAndSerial {
                issuer: borrowed_span(input, data.issuer)?,
                serial: borrowed_span(input, data.serial)?,
                serial_negative: data.serial_negative != 0,
            },
            3 => SignerIdentifier::SubjectKeyIdentifier(borrowed_span(input, data.subject_key_id)?),
            _ => return Err(Error::NativeFailure),
        };
        Ok(Self {
            encoded: borrowed_span(input, data.encoded)?,
            identifier,
            digest_algorithm: AlgorithmIdentifier::from_native(input, data.digest_algorithm)?,
            signature_algorithm: AlgorithmIdentifier::from_native(input, data.signature_algorithm)?,
            signature: borrowed_span(input, data.signature)?,
            signed_attributes: optional_borrowed_span(input, data.signed_attributes)?,
            unsigned_attributes: optional_borrowed_span(input, data.unsigned_attributes)?,
        })
    }
}

/// Read one complete SignerInfo with the selected DER or BER framing.
///
/// Use `cms-signers-der` or `cms-signers-ber`. The view borrows `encoded`.
/// The parser checks identifier and field syntax. Verify the signature and
/// establish trust in the signer before relying on the content.
pub fn read_signer_info<'input, const DEPTH: usize>(
    encoded: &'input [u8],
    encoding: EnvelopeEncoding,
    limits: Limits,
    frames: &mut Frames<DEPTH>,
    work: &mut usize,
) -> Result<SignerInfo<'input>, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: Output and scratch are exclusive, and input stays borrowed for the call.
    status(unsafe {
        sys::TC_CMS_signer_info_read(
            span(encoded),
            &read_policy(encoding.native()),
            &limits.into(),
            frames.native(),
            work,
            output.as_mut_ptr(),
        )
    })?;
    // SAFETY: The decoder populated the signer descriptor on success.
    SignerInfo::from_native(encoded, unsafe { output.assume_init() })
}

/// Cursor over the SignerInfos SET from a CMS SignedData envelope.
///
/// Records borrow the original SET and can outlive this cursor.
///
/// ```
/// use tiny_crypto_rust::{
///     cms::{EnvelopeEncoding, Signers},
///     tlv::{Frames, Limits},
///     Error,
/// };
///
/// fn count_signers(set: &[u8], encoding: EnvelopeEncoding) -> Result<usize, Error> {
///     let limits = Limits { max_input: 4096, max_value: 4096, max_elements: 128, max_depth: 12 };
///     let mut frames = Frames::<12>::new();
///     let mut work = 32_768;
///     let mut signers = Signers::new(set, encoding, limits, &mut frames, &mut work)?;
///     let mut count = 0;
///     while signers.next(&mut frames, &mut work)?.is_some() {
///         count += 1;
///     }
///     Ok(count)
/// }
///
/// let set = [0x31, 0x17, 0x30, 0x15, 2, 1, 3, 0x80, 1, 0xaa, 0x30, 4,
///            6, 2, 0x2a, 3, 0x30, 4, 6, 2, 0x2a, 3, 4, 1, 0xbb];
/// # #[cfg(tc_capability = "cms-signers-der")]
/// assert_eq!(count_signers(&set, EnvelopeEncoding::Der), Ok(1));
/// # #[cfg(tc_capability = "cms-signers-ber")]
/// # assert_eq!(count_signers(&set, EnvelopeEncoding::Ber), Ok(1));
/// ```
pub struct Signers<'input> {
    encoded: &'input [u8],
    reader: sys::TC_TLV_reader,
}

impl<'input> Signers<'input> {
    /// Open a complete SignerInfos SET, including its tag and length.
    ///
    /// Pass the same remaining work budget to `new` and `next`. Frames can
    /// be reused after each call. An empty SET is valid.
    pub fn new<const DEPTH: usize>(
        encoded: &'input [u8],
        encoding: EnvelopeEncoding,
        limits: Limits,
        frames: &mut Frames<DEPTH>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        let mut reader = MaybeUninit::uninit();
        // SAFETY: The cursor borrows the encoded SET; native copies the parsing limits.
        status(unsafe {
            sys::TC_CMS_signers_init(
                span(encoded),
                &read_policy(encoding.native()),
                &limits.into(),
                frames.native(),
                work,
                reader.as_mut_ptr(),
            )
        })?;
        Ok(Self {
            encoded,
            // SAFETY: Successful cursor initialization captured the borrowed input range.
            reader: unsafe { reader.assume_init() },
        })
    }

    /// Read the next SignerInfo. Exhaustion returns `Ok(None)` without using work.
    ///
    /// This cursor stays at the same record on a native parsing failure. The
    /// work budget and frames may change on failure.
    pub fn next<const DEPTH: usize>(
        &mut self,
        frames: &mut Frames<DEPTH>,
        work: &mut usize,
    ) -> Result<Option<SignerInfo<'input>>, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: The cursor keeps its borrowed input alive; scratch and output are exclusive.
        let result = unsafe {
            sys::TC_CMS_signer_next(&mut self.reader, frames.native(), work, output.as_mut_ptr())
        };
        if result == sys::TC_result_TC_RESULT_END {
            return Ok(None);
        }
        status(result)?;
        // SAFETY: The end result was handled above, so success denotes a complete signer.
        SignerInfo::from_native(self.encoded, unsafe { output.assume_init() }).map(Some)
    }
}
