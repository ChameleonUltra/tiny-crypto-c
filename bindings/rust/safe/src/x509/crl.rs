// SPDX-License-Identifier: GPL-2.0-or-later
use super::{AlgorithmIdentifier, UtcTime};
use crate::optional_borrowed_span;
use crate::tlv::{Frames, Limits};
use crate::{borrowed_span, read_status, span, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Fields borrowed from a DER X.509 certificate revocation list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevocationList<'der> {
    encoded: &'der [u8],
    signed_bytes: &'der [u8],
    issuer: &'der [u8],
    signature: &'der [u8],
    signature_algorithm: AlgorithmIdentifier<'der>,
    revoked_certificates: Option<&'der [u8]>,
    extensions: Option<&'der [u8]>,
    this_update: UtcTime,
    next_update: Option<UtcTime>,
    version: u8,
}

impl<'der> RevocationList<'der> {
    /// Complete original certificate revocation list encoding.
    pub const fn encoded(&self) -> &'der [u8] {
        self.encoded
    }

    /// Complete DER TBSCertList as it appeared in the signed input.
    pub const fn signed_bytes(&self) -> &'der [u8] {
        self.signed_bytes
    }

    /// Encoded issuer Name.
    pub const fn issuer(&self) -> &'der [u8] {
        self.issuer
    }

    /// Byte-aligned signature payload.
    pub const fn signature(&self) -> &'der [u8] {
        self.signature
    }

    /// Algorithm identifier for the signature, including any parameters.
    pub const fn signature_algorithm(&self) -> AlgorithmIdentifier<'der> {
        self.signature_algorithm
    }

    /// Complete revokedCertificates SEQUENCE when present.
    pub const fn revoked_certificates(&self) -> Option<&'der [u8]> {
        self.revoked_certificates
    }

    /// Complete Extensions SEQUENCE when present.
    pub const fn extensions(&self) -> Option<&'der [u8]> {
        self.extensions
    }

    /// Time for which the issuer asserted this status.
    pub const fn this_update(&self) -> UtcTime {
        self.this_update
    }

    /// Time a newer status is expected, if supplied.
    pub const fn next_update(&self) -> Option<UtcTime> {
        self.next_update
    }

    /// One for v1 or two for v2.
    pub const fn version(&self) -> u8 {
        self.version
    }
}

/// Read a complete DER CertificateList and check the framing of its entries.
///
/// Allow one frame per constructed nesting level and pass the remaining work
/// in `work`. The result borrows `encoded`, so you can reuse `frames` as soon
/// as the call returns. Check the CRL's signature, issuer trust, freshness and
/// applicability before using it.
/// A truncated outer sequence returns [Error::Truncated].
pub fn read_revocation_list<'der, const DEPTH: usize>(
    encoded: &'der [u8],
    limits: Limits,
    frames: &mut Frames<DEPTH>,
    work: &mut usize,
) -> Result<RevocationList<'der>, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: The output and both writable scratch arguments are disjoint.
    read_status(unsafe {
        sys::TC_X509_crl_read(
            span(encoded),
            &limits.into(),
            frames.native(),
            work,
            output.as_mut_ptr(),
        )
    })?;
    // SAFETY: The CRL decoder populated its borrowed record on success.
    let native = unsafe { output.assume_init() };
    Ok(RevocationList {
        encoded: borrowed_span(encoded, native.encoded)?,
        signed_bytes: borrowed_span(encoded, native.tbs)?,
        issuer: borrowed_span(encoded, native.issuer)?,
        signature: borrowed_span(encoded, native.signature)?,
        signature_algorithm: AlgorithmIdentifier::from_native(encoded, native.signature_algorithm)?,
        revoked_certificates: optional_borrowed_span(encoded, native.revoked)?,
        extensions: optional_borrowed_span(encoded, native.extensions)?,
        this_update: UtcTime::from_native(native.this_update)?,
        next_update: (native.has_next_update != 0)
            .then(|| UtcTime::from_native(native.next_update))
            .transpose()?,
        version: u8::try_from(native.version).map_err(|_| Error::NativeFailure)?,
    })
}
