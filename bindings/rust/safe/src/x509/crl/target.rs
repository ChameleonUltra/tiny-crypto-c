// SPDX-License-Identifier: GPL-2.0-or-later
use crate::span;
use core::{marker::PhantomData, slice};
use tiny_crypto_c_sys as sys;

/// One certificate serial number and complete issuer Name.
#[repr(transparent)]
pub struct CrlTarget<'a>(sys::TC_X509_crl_target, PhantomData<&'a [u8]>);

impl<'a> CrlTarget<'a> {
    /// DER INTEGER value octets, including sign padding.
    pub fn serial(&self) -> &'a [u8] {
        // SAFETY: Both constructors retain the source bytes for the target lifetime.
        unsafe { slice::from_raw_parts(self.0.serial.data, self.0.serial.length) }
    }

    /// Complete DER issuer Name, including its SEQUENCE wrapper.
    pub fn issuer(&self) -> &'a [u8] {
        // SAFETY: Both constructors retain the source bytes for the target lifetime.
        unsafe { slice::from_raw_parts(self.0.issuer.data, self.0.issuer.length) }
    }

    /// `serial` contains the DER INTEGER value octets, including sign padding.
    pub const fn new(serial: &'a [u8], issuer: &'a [u8]) -> Self {
        Self(
            sys::TC_X509_crl_target {
                serial: span(serial),
                issuer: span(issuer),
            },
            PhantomData,
        )
    }
}
