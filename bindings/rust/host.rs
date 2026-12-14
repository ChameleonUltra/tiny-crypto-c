// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Standalone clients for the installed Tiny-Crypto host ABI.
//!
//! Call [ffi::layouts_match] before using the library. The installed profile
//! determines which operations are available. Keep the raw declarations and
//! the shared library at the same revision.

pub mod aamva;
pub mod aead;
pub mod apdu;
pub mod asymmetric;
pub mod cipher;
pub mod cms;
pub mod der;
pub mod drbg;
pub mod eac_cvc;
pub mod ffi;
pub mod gcm;
pub mod gzip;
pub mod hashing;
pub mod identity;
pub mod kdf;
pub mod key_challenge;
pub mod lds;
pub mod mac;
pub mod osdp;
pub mod parse;
pub mod piv_cvc;
pub mod piv_link;
pub mod piv_objects;
pub mod piv_proof;
pub mod piv_secure;
pub mod piv_security;
pub mod piv_sm;
pub mod rsa_operations;
pub mod scp11;
pub mod scp11_certificates;
pub mod scp_aes;
pub mod scp_tdea;
pub mod siv;
pub mod stream_cipher;
pub mod tlv;
pub mod twic_ccl;
pub mod validation;
pub mod wrap;
pub mod x509_checks;
pub mod x509_crl;
pub mod x509_crl_prepare;
pub mod x509_extensions;
pub mod x509_ocsp;
pub mod x509_path;
pub mod x509_store;
pub mod x509_trust_anchor;
