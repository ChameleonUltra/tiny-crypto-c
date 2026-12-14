// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Encode a single-certificate OCSP request and inspect the responder's reply.
//! A parsed BasicOCSPResponse still requires authentication, freshness checks
//! and a match against the requested issuer, serial number and nonce.

pub use super::parse::{Error, ParseLimits};
use super::{
    ffi::{self, constants},
    parse::{check, flag, layout_enum, span, workspace, Algorithm, Layout, BAD_LAYOUT},
    validation::UtcTime,
};

/// Hash the certificate's DER issuer Name and the issuer public key BIT STRING
/// payload using the same algorithm. Exclude the unused-bit count from the key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuerHashes<'a> {
    /// SHA-1 for legacy profiles.
    Sha1 {
        /// Digest of the issuer's encoded distinguished name.
        name: &'a [u8; 20],
        /// Digest of the issuer public key bits.
        key: &'a [u8; 20],
    },
    /// SHA-256 with a 32-byte digest.
    Sha256 {
        /// Digest of the issuer's encoded distinguished name.
        name: &'a [u8; 32],
        /// Digest of the issuer public key bits.
        key: &'a [u8; 32],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// OCSP certificate identifier combining issuer hashes with a serial number.
pub struct CertId<'a> {
    /// Hashes that identify the issuer of the target certificate.
    pub issuer: IssuerHashes<'a>,
    /// Positive DER INTEGER contents, including any required leading zero.
    pub serial: &'a [u8],
}

/// An unsigned OCSP request. Leave the nonce empty or supply 32 to 128 random bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    /// Issuer hashes and certificate serial identifying the query target.
    pub cert_id: CertId<'a>,
    /// Nonce to include in this request.
    pub nonce: &'a [u8],
}

impl Request<'_> {
    /// Query the exact DER output size without modifying a destination.
    pub fn encoded_size(&self) -> Result<usize, Error> {
        match self.write(&mut []) {
            (Err(Error(ffi::TC_FFI_LIMIT)), size) if size > 0 => Ok(size),
            (Err(error), _) => Err(error),
            (Ok(()), _) => Err(BAD_LAYOUT),
        }
    }

    /// Return the written prefix. Failure preserves the destination.
    pub fn encode<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let (status, size) = self.write(output);
        status?;
        output.get(..size).ok_or(BAD_LAYOUT)
    }

    fn write(&self, output: &mut [u8]) -> (Result<(), Error>, usize) {
        let (hash, name, key): (_, &[u8], &[u8]) = match self.cert_id.issuer {
            IssuerHashes::Sha1 { name, key } => (ffi::TC_FFI_SHA1, name, key),
            IssuerHashes::Sha256 { name, key } => (ffi::TC_FFI_SHA256, name, key),
        };
        let mut length = 0;
        // SAFETY: Input spans remain live. The output and length have exclusive borrows.
        let status = check(unsafe {
            ffi::TC_FFI_x509_ocsp_request_write(
                hash,
                span(name),
                span(key),
                span(self.cert_id.serial),
                span(self.nonce),
                workspace(output),
                &mut length,
            )
        });
        (status, length)
    }
}

layout_enum!(
    /// Protocol errors carry no certificate status.
    ResponseError{
        /// The responder rejected the request syntax.
        MalformedRequest=X509_OCSP_MALFORMED_REQUEST,
        /// The responder encountered an internal error.
        InternalError=X509_OCSP_INTERNAL_ERROR,
        /// The responder asked the caller to try again later.
        TryLater=X509_OCSP_TRY_LATER,
        /// The responder requires a signed request.
        SignatureRequired=X509_OCSP_SIG_REQUIRED,
        /// The responder refused to answer the request.
        Unauthorized=X509_OCSP_UNAUTHORIZED,
    }
);

/// Responder identity in the signed response data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponderId<'a> {
    /// Complete DER Name.
    ByName(&'a [u8]),
    /// SHA-1 key hash.
    ByKey(&'a [u8; 20]),
}

/// A structurally checked BasicOCSPResponse. Each slice borrows the input.
#[derive(Debug)]
pub struct BasicResponse<'a> {
    /// Original ResponseData, including the DER SEQUENCE header.
    pub signed_bytes: &'a [u8],
    /// Signature bytes to check against the original signed data.
    pub signature: &'a [u8],
    /// Algorithm identifier for the signature, including any parameters.
    pub signature_algorithm: Algorithm<'a>,
    /// Identifier used to locate the responder's signing key.
    pub responder: ResponderId<'a>,
    /// Time the responder signed the OCSP response.
    pub produced_at: UtcTime,
    /// Entire SEQUENCE of SingleResponse records.
    pub responses: &'a [u8],
    /// Number of SingleResponse records in the OCSP response.
    pub response_count: usize,
    /// Certificates carried by the OCSP responder.
    pub certificates: Option<&'a [u8]>,
    /// Extensions carried by this object.
    pub extensions: Option<&'a [u8]>,
}

#[derive(Debug)]
/// OCSP reply carrying either a signed basic response or a responder error.
pub enum Response<'a> {
    /// Parsed BasicOCSPResponse. Verify the signature and freshness before use.
    Basic(BasicResponse<'a>),
    /// Responder reported an error instead of returning a signed answer.
    Unsuccessful(ResponseError),
}

/// Read a full DER reply. Set max_responses to a nonzero limit on SingleResponse
/// records. The host supplies up to 32 frames. Work may decrease on failure.
pub fn read_response<'a>(
    encoded: &'a [u8],
    limits: &mut ParseLimits,
    max_responses: usize,
) -> Result<Response<'a>, Error> {
    let mut row = [0; ffi::TC_FFI_X509_OCSP_RESPONSE_ENTRIES as usize];
    // SAFETY: The DER, work counter and fixed-capacity layout occupy separate live storage.
    check(unsafe {
        ffi::TC_FFI_x509_ocsp_response_read(
            span(encoded),
            limits.native(),
            max_responses,
            &mut limits.work,
            row.as_mut_ptr(),
            row.len(),
        )
    })?;
    if row[22] != constants::X509_OCSP_SUCCESSFUL as usize {
        return Ok(Response::Unsuccessful(ResponseError::try_from(row[22])?));
    }
    let layout = Layout {
        input: encoded,
        row: &row,
    };
    let identifier = layout.required(8)?;
    let responder = if flag(row[23])? {
        ResponderId::ByKey(identifier.try_into().map_err(|_| BAD_LAYOUT)?)
    } else {
        ResponderId::ByName(identifier)
    };
    Ok(Response::Basic(BasicResponse {
        signed_bytes: layout.required(0)?,
        signature: layout.required(2)?,
        signature_algorithm: layout.algorithm(4)?,
        responder,
        responses: layout.required(10)?,
        certificates: layout.optional(12)?,
        extensions: layout.optional(14)?,
        produced_at: UtcTime::from_fields(&row[16..22])?,
        response_count: row[24],
    }))
}
