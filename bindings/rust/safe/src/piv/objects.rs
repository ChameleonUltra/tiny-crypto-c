// SPDX-License-Identifier: GPL-2.0-or-later
//! Read PIV card object structure from a borrowed response buffer.
//!
//! Use the card's Security Object or a secure read when the application needs
//! integrity. These readers expose decoded fields and perform structural checks.

#[cfg(any(
    tc_capability = "piv-object-ccc",
    tc_capability = "piv-object-bit-group",
    tc_capability = "piv-object-pairing-code"
))]
use crate::borrowed_span;
#[cfg(tc_piv_object_reads)]
use crate::read_status;
#[cfg(tc_piv_simple_objects)]
use crate::{span, Error};
#[cfg(tc_piv_simple_objects)]
use core::mem::MaybeUninit;
#[cfg(tc_piv_simple_objects)]
use tiny_crypto_c_sys as ffi;

#[cfg(any(tc_piv_certificate_read, tc_piv_certificate_decode))]
pub mod certificate;

#[cfg(any(tc_piv_face, tc_capability = "piv-object-fingerprint"))]
pub mod biometric;
#[cfg(tc_piv_cbeff)]
pub mod cbeff;
#[cfg(tc_piv_printed)]
pub mod printed;
#[cfg(tc_piv_security)]
pub mod security;

#[cfg(any(tc_piv_discovery, tc_piv_discovery_pin))]
mod discovery;
#[cfg(any(tc_piv_discovery, tc_piv_discovery_pin))]
pub use discovery::PinUsage;
#[cfg(tc_piv_discovery)]
pub use discovery::{Discovery, DiscoveryProfile};

#[cfg(tc_piv_chuid)]
mod chuid;
#[cfg(all(tc_piv_chuid, tc_piv_card_report, tc_piv_certificate_identity))]
pub use chuid::ChuidApplication;
#[cfg(tc_piv_chuid_signature)]
pub use chuid::ChuidSignature;
#[cfg(tc_piv_chuid)]
pub use chuid::{Chuid, ChuidProfile};

#[cfg(any(tc_piv_chuid, tc_piv_security))]
pub(super) fn span_descriptor(bytes: &tiny_crypto_c_sys::TC_bytes) -> tiny_crypto_c_sys::TC_bytes {
    tiny_crypto_c_sys::TC_bytes {
        data: bytes.data,
        length: bytes.length,
    }
}

/// Framing for a card object carried in a `53` template.
#[cfg(any(
    tc_piv_chuid,
    tc_piv_printed,
    tc_piv_security,
    tc_capability = "piv-object-ccc",
    tc_capability = "piv-object-key-history",
    tc_capability = "piv-object-pairing-code"
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainerEncoding {
    /// Begin at the first data element inside the template.
    Contents,
    /// Read the complete template as returned by GET DATA.
    Container,
}

#[cfg(any(
    tc_capability = "piv-object-ccc",
    tc_capability = "piv-object-key-history",
    tc_capability = "piv-object-pairing-code"
))]
impl ContainerEncoding {
    const fn native(self) -> ffi::TC_PIV_container_encoding {
        match self {
            Self::Contents => ffi::TC_PIV_container_encoding_TC_PIV_CONTENTS,
            Self::Container => ffi::TC_PIV_container_encoding_TC_PIV_CONTAINER,
        }
    }
}

/// Fields of a Card Capability Container (SP 800-73-5 Part 1, Table 9).
#[cfg(tc_capability = "piv-object-ccc")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CardCapabilityContainer<'a> {
    /// Empty or the 21-byte card identifier.
    pub card_identifier: &'a [u8],
    /// Encoded CardURL bytes, possibly empty.
    pub card_url: &'a [u8],
    /// Empty or the 17-byte access-control rules.
    pub access_control_rules: &'a [u8],
    /// Container version, if present.
    pub container_version: Option<u8>,
    /// Grammar version, if present.
    pub grammar_version: Option<u8>,
    /// PKCS #15 element value, if present.
    pub pkcs15: Option<u8>,
    /// Encoded data model number. PIV cards use `0x10`.
    pub data_model: u8,
}

#[cfg(tc_capability = "piv-object-ccc")]
impl<'a> CardCapabilityContainer<'a> {
    /// Read the container, accepting the legacy optional `E3` and `B4` elements.
    pub fn read(input: &'a [u8], encoding: ContainerEncoding) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and output is a separate writable value.
        read_status(unsafe {
            ffi::TC_PIV_CCC_read(span(input), encoding.native(), output.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes the output when it returns OK.
        let raw = unsafe { output.assume_init() };
        Ok(Self {
            card_identifier: borrowed_span(input, raw.card_identifier)?,
            card_url: borrowed_span(input, raw.card_url)?,
            access_control_rules: borrowed_span(input, raw.access_control_rules)?,
            container_version: optional_byte(raw.container_version)?,
            grammar_version: optional_byte(raw.grammar_version)?,
            pkcs15: optional_byte(raw.pkcs15)?,
            data_model: raw.data_model,
        })
    }
}

#[cfg(tc_capability = "piv-object-ccc")]
fn optional_byte(value: core::ffi::c_int) -> Result<Option<u8>, Error> {
    if value == -1 {
        return Ok(None);
    }
    u8::try_from(value)
        .map(Some)
        .map_err(|_| Error::NativeFailure)
}

/// Counts and certificate URL for retired PIV key management keys.
#[cfg(tc_capability = "piv-object-key-history")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyHistory<'a> {
    /// Keys with certificates on the card.
    pub on_card: u8,
    /// Keys with certificates held off the card.
    pub off_card: u8,
    /// Optional `http://<DNS name>/<64 hexadecimal digits>` certificate URL.
    pub url: Option<&'a str>,
}

#[cfg(tc_capability = "piv-object-key-history")]
impl<'a> KeyHistory<'a> {
    /// Check the counts and URL requirements of SP 800-73-5 Part 1, Table 20.
    pub fn read(input: &'a [u8], encoding: ContainerEncoding) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and output is a separate writable value.
        read_status(unsafe {
            ffi::TC_PIV_key_history_read(span(input), encoding.native(), output.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes the output when it returns OK.
        let raw = unsafe { output.assume_init() };
        let url = crate::optional_borrowed_span(input, raw.url)?
            .map(core::str::from_utf8)
            .transpose()
            .map_err(|_| Error::NativeFailure)?;
        Ok(Self {
            on_card: raw.on_card,
            off_card: raw.off_card,
            url,
        })
    }
}

/// The finger templates in a PIV BIT group.
#[cfg(tc_capability = "piv-object-bit-group")]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BitGroup<'a> {
    templates: [&'a [u8]; 2],
    count: usize,
}

#[cfg(tc_capability = "piv-object-bit-group")]
impl<'a> BitGroup<'a> {
    /// Read the complete `7F61` template as returned by GET DATA.
    ///
    /// Check that the Discovery Object advertises on-card comparison when
    /// the group contains finger templates.
    ///
    /// ```
    /// use tiny_crypto_rust::piv::objects::BitGroup;
    ///
    /// # fn main() -> Result<(), tiny_crypto_rust::Error> {
    /// let response = [0x7f, 0x61, 0x03, 0x02, 0x01, 0x00];
    /// let group = BitGroup::read(&response)?;
    /// assert!(group.templates().is_empty());
    /// # Ok(())
    /// # }
    /// ```
    pub fn read(input: &'a [u8]) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and output is a separate writable value.
        read_status(unsafe { ffi::TC_PIV_bit_group_read(span(input), output.as_mut_ptr()) })?;
        // SAFETY: the reader initializes the output when it returns OK.
        let raw = unsafe { output.assume_init() };
        let count = usize::try_from(raw.fingers).map_err(|_| Error::NativeFailure)?;
        let mut templates = [b"".as_slice(); 2];
        let selected = templates.get_mut(..count).ok_or(Error::NativeFailure)?;
        for (slot, encoded) in selected.iter_mut().zip(raw.templates) {
            *slot = borrowed_span(input, encoded)?;
        }
        Ok(Self { templates, count })
    }

    /// Return the zero, one or two finger templates in card order.
    pub fn templates(&self) -> &[&'a [u8]] {
        &self.templates[..self.count]
    }
}

/// Eight ASCII digits borrowed from a PIN-gated Pairing Code object.
///
/// Wipe the input buffer after the last use of the code.
#[cfg(tc_capability = "piv-object-pairing-code")]
pub struct PairingCode<'a>(&'a [u8; 8]);

#[cfg(tc_capability = "piv-object-pairing-code")]
impl<'a> PairingCode<'a> {
    /// Read the code from its `99` element.
    pub fn read(input: &'a [u8], encoding: ContainerEncoding) -> Result<Self, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and output is a separate writable value.
        read_status(unsafe {
            ffi::TC_PIV_pairing_code_read(span(input), encoding.native(), output.as_mut_ptr())
        })?;
        // SAFETY: the reader initializes the output when it returns OK.
        let raw = unsafe { output.assume_init() };
        let code = borrowed_span(input, raw)?
            .try_into()
            .map_err(|_| Error::NativeFailure)?;
        Ok(Self(code))
    }

    /// Borrow the eight ASCII digits for use with the card.
    pub const fn as_ascii_digits(&self) -> &'a [u8; 8] {
        self.0
    }
}
