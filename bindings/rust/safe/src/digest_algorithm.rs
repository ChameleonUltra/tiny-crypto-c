// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_c_sys as ffi;

/// SHA algorithm identifiers carried in keys and signed data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-1 for legacy profiles.
    Sha1,
    /// SHA-224 with a 28-byte digest.
    Sha224,
    /// SHA-256 with a 32-byte digest.
    Sha256,
    /// SHA-384 with a 48-byte digest.
    Sha384,
    /// SHA-512 with a 64-byte digest.
    Sha512,
}

impl DigestAlgorithm {
    /// Full digest length in bytes, independent of the selected hash providers.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    #[cfg(any(
        all(tc_cms_signed_data, tc_cms_signers),
        tc_lds,
        tc_x509_crl_prepare,
        tc_x509_resolved_digest_callback
    ))]
    pub(crate) fn from_native(value: ffi::TC_hash_algorithm) -> Result<Self, crate::Error> {
        match value {
            ffi::TC_hash_algorithm_TC_HASH_SHA1 => Ok(Self::Sha1),
            ffi::TC_hash_algorithm_TC_HASH_SHA224 => Ok(Self::Sha224),
            ffi::TC_hash_algorithm_TC_HASH_SHA256 => Ok(Self::Sha256),
            ffi::TC_hash_algorithm_TC_HASH_SHA384 => Ok(Self::Sha384),
            ffi::TC_hash_algorithm_TC_HASH_SHA512 => Ok(Self::Sha512),
            _ => Err(crate::Error::Unsupported),
        }
    }

    #[cfg(any(
        tc_cms_attributes,
        tc_cms_verify_content,
        tc_capability = "der-rsa-key-signature-check",
        tc_capability = "x509-signature-digest",
        tc_capability = "x509-signature-native-digest",
        all(
            tc_capability = "scp11-gp-certificates-core",
            any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core")
        ),
        tc_key_challenge
    ))]
    pub(crate) const fn native(self) -> ffi::TC_hash_algorithm {
        match self {
            Self::Sha1 => ffi::TC_hash_algorithm_TC_HASH_SHA1,
            Self::Sha224 => ffi::TC_hash_algorithm_TC_HASH_SHA224,
            Self::Sha256 => ffi::TC_hash_algorithm_TC_HASH_SHA256,
            Self::Sha384 => ffi::TC_hash_algorithm_TC_HASH_SHA384,
            Self::Sha512 => ffi::TC_hash_algorithm_TC_HASH_SHA512,
        }
    }
}
