// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! FASC-N, TWIC UUID, privacy key and CHUID operations. Declare beside ffi and parse.

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, span, wipe, workspace},
};

/// Numeric FASC-N fields in PACS order. Encoding restores fixed decimal widths.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fascn {
    /// FASC-N agency code.
    pub agency: u16,
    /// FASC-N system code.
    pub system: u16,
    /// FASC-N credential number.
    pub credential: u32,
    /// Credential series code.
    pub series: u8,
    /// Individual credential issue number.
    pub issue: u8,
    /// FASC-N person identifier.
    pub person: u64,
    /// Organizational category code.
    pub category: u8,
    /// Organizational identifier from the FASC-N.
    pub organization: u16,
    /// Person-to-organization association category.
    pub association: u8,
}

fn narrow<T: TryFrom<u64>>(value: u64) -> Result<T, Error> {
    value.try_into().map_err(|_| Error(ffi::TC_FFI_ERROR))
}

impl Fascn {
    /// Decode the complete FASC-N and check delimiters, parity, digits and LRC.
    pub fn read(encoded: &[u8]) -> Result<Self, Error> {
        let mut fields = [0u64; ffi::TC_FFI_FASCN_FIELDS as usize];
        // The input slice and separate output array stay live for this call.
        check(unsafe {
            ffi::TC_FFI_fascn_read(
                encoded.as_ptr(),
                encoded.len(),
                fields.as_mut_ptr(),
                fields.len(),
            )
        })?;
        Ok(Self {
            agency: narrow(fields[0])?,
            system: narrow(fields[1])?,
            credential: narrow(fields[2])?,
            series: narrow(fields[3])?,
            issue: narrow(fields[4])?,
            person: fields[5],
            category: narrow(fields[6])?,
            organization: narrow(fields[7])?,
            association: narrow(fields[8])?,
        })
    }

    /// Encode one FASC-N. Fields outside their decimal widths return ARGUMENT.
    pub fn encode(&self) -> Result<[u8; ffi::TC_FFI_FASCN_BYTES as usize], Error> {
        let fields: [u64; ffi::TC_FFI_FASCN_FIELDS as usize] = [
            self.agency.into(),
            self.system.into(),
            self.credential.into(),
            self.series.into(),
            self.issue.into(),
            self.person,
            self.category.into(),
            self.organization.into(),
            self.association.into(),
        ];
        let mut bytes = [0; ffi::TC_FFI_FASCN_BYTES as usize];
        // Both arrays are local and disjoint.
        check(unsafe {
            ffi::TC_FFI_fascn_write(
                fields.as_ptr(),
                fields.len(),
                bytes.as_mut_ptr(),
                bytes.len(),
            )
        })?;
        Ok(bytes)
    }
}

/// TWIC NEXGEN identifier in the fixed namespace from TWIC Part 2 v5 Appendix D.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NexgenUuid(u64);

impl NexgenUuid {
    /// Check the UUID namespace and decimal range.
    pub fn decode(encoded: &[u8; ffi::TC_FFI_TWIC_UUID_BYTES as usize]) -> Result<Self, Error> {
        let mut number = 0;
        // SAFETY: The borrowed UUID and separate output remain live for this call.
        check(unsafe { ffi::TC_FFI_twic_uuid_read(span(encoded), &mut number) })?;
        Ok(Self(number))
    }

    /// Four agency digits, four system digits and six credential digits, concatenated.
    pub const fn number(self) -> u64 {
        self.0
    }

    /// Encode a decimal number from 0 through 99,999,999,999,999.
    pub fn encode(number: u64) -> Result<[u8; ffi::TC_FFI_TWIC_UUID_BYTES as usize], Error> {
        let mut encoded = [0; ffi::TC_FFI_TWIC_UUID_BYTES as usize];
        // SAFETY: The writer has exclusive access to the full UUID array.
        check(unsafe { ffi::TC_FFI_twic_uuid_write(number, workspace(&mut encoded)) })?;
        Ok(encoded)
    }

    /// Compare the three shared fields of a TWIC UUID and an encoded FASC-N.
    /// Malformed encodings return an error. A valid mismatch returns `Ok(false)`.
    pub fn matches_fascn(
        encoded: &[u8; ffi::TC_FFI_TWIC_UUID_BYTES as usize],
        fascn: &[u8; ffi::TC_FFI_FASCN_BYTES as usize],
    ) -> Result<bool, Error> {
        let mut matched = 0;
        // SAFETY: Both encodings are borrowed and the result is a separate local.
        check(unsafe { ffi::TC_FFI_twic_uuid_match(span(encoded), span(fascn), &mut matched) })?;
        match matched {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error(ffi::TC_FFI_ERROR)),
        }
    }
}

/// TWIC Privacy Key. Drop clears the owned bytes. Clear the source separately.
pub struct PrivacyKey([u8; ffi::TC_FFI_TWIC_TPK_BYTES as usize]);

impl PrivacyKey {
    /// Take a raw 16-byte key.
    pub const fn new(bytes: [u8; ffi::TC_FFI_TWIC_TPK_BYTES as usize]) -> Self {
        Self(bytes)
    }

    /// Decode the complete DFC101 card container.
    pub fn from_card(encoded: &[u8]) -> Result<Self, Error> {
        Self::read(encoded, ffi::TC_FFI_TWIC_TPK_CARD)
    }

    /// Decode the C0, C1 and C2 fields inside the card container.
    pub fn from_contents(encoded: &[u8]) -> Result<Self, Error> {
        Self::read(encoded, ffi::TC_FFI_TWIC_TPK_CONTENTS)
    }

    /// Decode the hexadecimal ZTA field from an AAMVA barcode.
    pub fn from_barcode(field: &str) -> Result<Self, Error> {
        Self::read(field.as_bytes(), ffi::TC_FFI_TWIC_TPK_BARCODE_HEX)
    }

    fn read(input: &[u8], encoding: u32) -> Result<Self, Error> {
        let mut key = Self::new([0; ffi::TC_FFI_TWIC_TPK_BYTES as usize]);
        // SAFETY: The borrowed source and private destination are disjoint and live for the call.
        check(unsafe { ffi::TC_FFI_twic_tpk_read(span(input), encoding, workspace(&mut key.0)) })?;
        Ok(key)
    }

    /// Borrow the key until its owner is dropped.
    pub const fn as_bytes(&self) -> &[u8; ffi::TC_FFI_TWIC_TPK_BYTES as usize] {
        &self.0
    }

    /// Include a full block of padding when the plaintext ends on a block boundary.
    pub fn encrypted_len(plaintext_len: usize) -> Result<usize, Error> {
        plaintext_len
            .checked_add(16 - plaintext_len % 16)
            .ok_or(Error(ffi::TC_FFI_LIMIT))
    }

    /// Encrypt the plaintext prefix. Reserve space for padding with encrypted_len.
    pub fn encrypt_in_place<'a>(
        &self,
        buffer: &'a mut [u8],
        plaintext_len: usize,
    ) -> Result<&'a [u8], Error> {
        let mut written = 0;
        // SAFETY: The key, exclusive buffer and output length occupy separate storage.
        check(unsafe {
            ffi::TC_FFI_twic_object_encrypt(
                span(&self.0),
                workspace(buffer),
                plaintext_len,
                &mut written,
            )
        })?;
        buffer.get(..written).ok_or(Error(ffi::TC_FFI_ERROR))
    }

    /// Decrypt the exact ciphertext slice. Verify the recovered object's signature separately.
    /// A padding failure clears the buffer and returns TC_FFI_ERROR.
    pub fn decrypt_in_place<'a>(&self, ciphertext: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let mut written = 0;
        // SAFETY: The complete ciphertext is exclusively borrowed and the size is a separate local.
        check(unsafe {
            ffi::TC_FFI_twic_object_decrypt(span(&self.0), workspace(ciphertext), &mut written)
        })?;
        ciphertext.get(..written).ok_or(Error(ffi::TC_FFI_ERROR))
    }
}

impl Drop for PrivacyKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Select the complete 53 object or its contents.
#[derive(Clone, Copy, Debug)]
pub enum Encoding {
    /// Parse only the contents of the data object.
    Contents = 0,
    /// Parse the complete data object including its outer tag and length.
    Container = 1,
}

/// Explicit CHUID schema selected by the application.
#[derive(Clone, Copy, Debug)]
#[repr(u32)]
pub enum ChuidProfile {
    /// Federal Personal Identity Verification (PIV) profile.
    Piv = ffi::TC_FFI_CHUID_PIV,
    /// Use the signed TWIC CHUID schema.
    TwicSigned = ffi::TC_FFI_CHUID_TWIC_SIGNED,
    /// Use the unsigned TWIC CHUID schema.
    TwicUnsigned = ffi::TC_FFI_CHUID_TWIC_UNSIGNED,
    /// Use the SP 800-73-4 PIV CHUID schema.
    PivSp800_73_4 = ffi::TC_FFI_CHUID_PIV_SP800_73_4,
}

/// Borrowed, unauthenticated fields. Verify the signature before using the key map.
pub struct Chuid<'a> {
    /// Federal Agency Smart Credential Number.
    pub fascn: &'a [u8],
    /// Card UUID bytes from the CHUID.
    pub card_uuid: &'a [u8],
    /// Optional UUID identifying the cardholder.
    pub cardholder_uuid: Option<&'a [u8]>,
    /// Expiration date as supplied by the issuer.
    pub expiration: &'a [u8],
    /// Signature bytes to check against the original signed data.
    pub signature: Option<&'a [u8]>,
    /// Authentication key mapping, when included by this profile.
    pub authentication_key_map: Option<&'a [u8]>,
    /// Feed these exact spans in order to the detached verifier. None for unsigned TWIC.
    pub signed_content: Option<[&'a [u8]; 2]>,
}

impl ChuidProfile {
    /// Check the selected schema and return slices of the original input.
    pub fn read(self, encoded: &[u8], encoding: Encoding) -> Result<Chuid<'_>, Error> {
        let mut layout = [0usize; ffi::TC_FFI_CHUID_LAYOUT_ENTRIES as usize];
        // The native parser writes offset/length pairs into a separate array.
        check(unsafe {
            ffi::TC_FFI_piv_chuid_read(
                encoded.as_ptr(),
                encoded.len(),
                encoding as u32,
                self as u32,
                layout.as_mut_ptr(),
                layout.len(),
            )
        })?;
        let field = |index: usize| {
            encoded
                .get(layout[index]..)
                .and_then(|rest| rest.get(..layout[index + 1]))
                .ok_or(Error(ffi::TC_FFI_ERROR))
        };
        let optional = |index: usize| {
            (layout[index] != usize::MAX)
                .then(|| field(index))
                .transpose()
        };
        let signature = optional(8)?;
        Ok(Chuid {
            fascn: field(0)?,
            card_uuid: field(2)?,
            cardholder_uuid: optional(4)?,
            expiration: field(6)?,
            signature,
            authentication_key_map: optional(10)?,
            signed_content: if signature.is_some() {
                Some([field(12)?, field(14)?])
            } else {
                None
            },
        })
    }
}
