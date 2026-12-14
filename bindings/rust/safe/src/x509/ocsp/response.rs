// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrowed syntax reader for DER OCSP responses.

use crate::optional_borrowed_span;
use crate::tlv::{Frames, Limits};
use crate::x509::{AlgorithmIdentifier, UtcTime};
use crate::{borrowed_span, read_status, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// An OCSP responder's protocol error code. It carries no certificate status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseError {
    /// The responder rejected the request syntax.
    MalformedRequest,
    /// The responder encountered an internal error.
    InternalError,
    /// The responder asked the caller to try again later.
    TryLater,
    /// The responder requires a signed request.
    SignatureRequired,
    /// The responder refused to answer the request.
    Unauthorized,
}

/// Responder identifier as encoded in the signed response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponderId<'der> {
    /// Complete DER Name.
    ByName(&'der [u8]),
    /// SHA-1 key hash stored in the response.
    ByKey(&'der [u8; 20]),
}

/// A parsed response with its signed bytes and collections borrowed from DER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicResponse<'der> {
    /// Complete DER ResponseData covered by the signature.
    pub signed_bytes: &'der [u8],
    /// Byte-aligned signature payload.
    pub signature: &'der [u8],
    /// Algorithm identifier for the signature, including any parameters.
    pub signature_algorithm: AlgorithmIdentifier<'der>,
    /// Identifier used to locate the responder's signing key.
    pub responder: ResponderId<'der>,
    /// Time the responder signed the OCSP response.
    pub produced_at: UtcTime,
    /// Complete SEQUENCE of SingleResponse records.
    pub responses: &'der [u8],
    /// Number of SingleResponse records in the OCSP response.
    pub response_count: usize,
    /// Complete SEQUENCE of embedded certificates, if supplied.
    pub certificates: Option<&'der [u8]>,
    /// Complete responseExtensions SEQUENCE, if supplied.
    pub extensions: Option<&'der [u8]>,
}

/// Outer OCSP response. Success indicates the presence of signed data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response<'der> {
    /// Parsed BasicOCSPResponse. Verify the signature and freshness before use.
    Basic(BasicResponse<'der>),
    /// Responder reported an error instead of returning a signed answer.
    Unsuccessful(ResponseError),
}

/// Read one complete DER OCSPResponse with the `x509-ocsp-read` selector.
///
/// Pass a nonzero `max_responses` and one frame per constructed nesting
/// level. The result borrows `encoded`. You can reuse `frames` after the
/// call. Verify the signature and responder authorization, match the
/// certificate, and check freshness before relying on a response.
/// A truncated outer sequence returns [Error::Truncated].
///
/// ```
/// use tiny_crypto_rust::{tlv::{Frames, Limits}, x509::ocsp::{read_response, Response, ResponseError}};
///
/// let der = [0x30, 3, 0x0a, 1, 3]; // OCSP tryLater
/// let limits = Limits { max_input: 16, max_value: 16, max_elements: 4, max_depth: 2 };
/// let result = read_response(&der, limits, &mut Frames::<2>::new(), 1, &mut 64);
/// assert_eq!(result, Ok(Response::Unsuccessful(ResponseError::TryLater)));
/// ```
pub fn read_response<'der, const DEPTH: usize>(
    encoded: &'der [u8],
    limits: Limits,
    frames: &mut Frames<DEPTH>,
    max_responses: usize,
    work: &mut usize,
) -> Result<Response<'der>, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: Frames, work, and output each have exclusive storage for this call.
    read_status(unsafe {
        sys::TC_X509_ocsp_response_read(
            span(encoded),
            &limits.into(),
            frames.native(),
            max_responses,
            work,
            output.as_mut_ptr(),
        )
    })?;
    // SAFETY: Successful parsing filled the response descriptor and its status code.
    let native = unsafe { output.assume_init() };
    let error = match native.code {
        sys::TC_X509_ocsp_response_code_TC_X509_OCSP_SUCCESSFUL => {
            let responder = borrowed_span(encoded, native.responder)?;
            let responder = if native.responder_by_key != 0 {
                ResponderId::ByKey(responder.try_into().map_err(|_| Error::NativeFailure)?)
            } else {
                ResponderId::ByName(responder)
            };
            return Ok(Response::Basic(BasicResponse {
                signed_bytes: borrowed_span(encoded, native.signed_bytes)?,
                signature: borrowed_span(encoded, native.signature)?,
                signature_algorithm: AlgorithmIdentifier::from_native(
                    encoded,
                    native.signature_algorithm,
                )?,
                responder,
                produced_at: UtcTime::from_native(native.produced_at)?,
                responses: borrowed_span(encoded, native.responses)?,
                response_count: native.response_count,
                certificates: optional_borrowed_span(encoded, native.certificates)?,
                extensions: optional_borrowed_span(encoded, native.extensions)?,
            }));
        }
        sys::TC_X509_ocsp_response_code_TC_X509_OCSP_MALFORMED_REQUEST => {
            ResponseError::MalformedRequest
        }
        sys::TC_X509_ocsp_response_code_TC_X509_OCSP_INTERNAL_ERROR => ResponseError::InternalError,
        sys::TC_X509_ocsp_response_code_TC_X509_OCSP_TRY_LATER => ResponseError::TryLater,
        sys::TC_X509_ocsp_response_code_TC_X509_OCSP_SIG_REQUIRED => {
            ResponseError::SignatureRequired
        }
        sys::TC_X509_ocsp_response_code_TC_X509_OCSP_UNAUTHORIZED => ResponseError::Unauthorized,
        _ => return Err(Error::NativeFailure),
    };
    Ok(Response::Unsuccessful(error))
}
