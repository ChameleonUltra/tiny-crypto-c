// SPDX-License-Identifier: GPL-2.0-or-later
use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// Hashes that identify the certificate issuer in an OCSP request.
///
/// Use the same algorithm for both inputs. Hash the complete DER issuer Name
/// from the certificate being checked, and hash the issuer public key's BIT
/// STRING payload without its tag, length, or unused-bits octet.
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

/// Inputs identifying one certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertId<'a> {
    /// Hashes that identify the issuer of the target certificate.
    pub issuer: IssuerHashes<'a>,
    /// Positive DER INTEGER contents, including a leading zero if required.
    pub serial: &'a [u8],
}

/// An unsigned request for one certificate. Select `x509-ocsp-request`.
///
/// The caller supplies the issuer hashes. Pass an empty nonce or 32 to 128
/// random bytes. The encoder writes into caller-provided storage.
///
/// ```
/// use tiny_crypto_rust::x509::ocsp::{CertId, IssuerHashes, Request};
///
/// # fn example(name_hash: &[u8; 32], key_hash: &[u8; 32]) -> Result<(), tiny_crypto_rust::Error> {
/// let request = Request {
///     cert_id: CertId {
///         issuer: IssuerHashes::Sha256 { name: name_hash, key: key_hash },
///         serial: &[0, 0x80],
///     },
///     nonce: &[],
/// };
/// let mut storage = [0; 256];
/// let der = request.encode(&mut storage)?;
/// assert_eq!(der.len(), request.encoded_size()?);
/// # Ok(())
/// # }
/// # example(&[0x12; 32], &[0x34; 32]).unwrap();
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    /// Issuer hashes and certificate serial identifying the query target.
    pub cert_id: CertId<'a>,
    /// Nonce to include in this request.
    pub nonce: &'a [u8],
}

impl Request<'_> {
    /// Measure the complete DER request without writing any bytes.
    pub fn encoded_size(&self) -> Result<usize, Error> {
        match self.write(&mut []) {
            (Err(Error::Limit), size) if size != 0 => Ok(size),
            (Ok(()), _) => Err(Error::NativeFailure),
            (Err(error), _) => Err(error),
        }
    }

    /// Encode the request and return the prefix written.
    ///
    /// A short buffer returns `Error::Limit`. An invalid nonce length returns
    /// `Error::Argument` and an invalid serial number returns `Error::Invalid`.
    /// The output stays unchanged on failure.
    pub fn encode<'out>(&self, output: &'out mut [u8]) -> Result<&'out [u8], Error> {
        let (result, size) = self.write(output);
        result?;
        output.get(..size).ok_or(Error::NativeFailure)
    }

    fn write(&self, output: &mut [u8]) -> (Result<(), Error>, usize) {
        let (hash, name, key): (_, &[u8], &[u8]) = match self.cert_id.issuer {
            IssuerHashes::Sha1 { name, key } => (sys::TC_hash_algorithm_TC_HASH_SHA1, name, key),
            IssuerHashes::Sha256 { name, key } => {
                (sys::TC_hash_algorithm_TC_HASH_SHA256, name, key)
            }
        };
        let id = sys::TC_X509_ocsp_cert_id {
            hash,
            issuer_name_hash: span(name),
            issuer_key_hash: span(key),
            serial: span(self.cert_id.serial),
        };
        let mut length = 0;
        // SAFETY: Output and length are exclusive, and borrowed inputs stay live for the call.
        let result = status(unsafe {
            sys::TC_X509_ocsp_request_write(&id, span(self.nonce), buffer(output), &mut length)
        });
        (result, length)
    }
}
