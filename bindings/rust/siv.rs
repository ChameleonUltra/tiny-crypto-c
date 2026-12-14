// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! RFC 5297 AES-SIV on the installed host ABI. Declare this module beside `ffi` and `parse`.
//! Pass the combined CMAC and CTR key and an ordered slice of associated-data
//! components. An empty component counts. A protocol nonce belongs last.

use super::{ffi, parse::buffers};

/// The detached synthetic IV.
pub type Tag = [u8; ffi::TC_FFI_SIV_TAG_LENGTH as usize];

/// Native status. INVALID means authentication failed on opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(pub i32);

/// Check combined key length in bytes for encryption.
pub fn can_seal(key_length: usize) -> bool {
    unsafe { ffi::TC_FFI_siv_can_seal(key_length) != 0 }
}

/// Check combined key length in bytes for decryption.
pub fn can_open(key_length: usize) -> bool {
    unsafe { ffi::TC_FFI_siv_can_open(key_length) != 0 }
}

// Allocate only bounded descriptors. The caller keeps every component borrowed
// for the duration of the synchronous native call.
fn components(ad: &[&[u8]]) -> Result<Vec<ffi::TC_FFI_bytes>, Error> {
    if ad.len() > ffi::TC_FFI_SIV_MAX_AD as usize {
        return Err(Error(ffi::TC_FFI_LIMIT));
    }
    Ok(ad
        .iter()
        .map(|part| ffi::TC_FFI_bytes {
            data: part.as_ptr(),
            length: part.len(),
        })
        .collect())
}

fn seal_to(
    key: &[u8],
    ad: &[&[u8]],
    input: Option<&[u8]>,
    output: &mut [u8],
) -> Result<Tag, Error> {
    let parts = components(ad)?;
    let mut tag = Tag::default();
    let (src, length, dest, capacity) = buffers(input, output);
    // Text is disjoint or exactly in place. The local tag and descriptors are separate.
    let status = unsafe {
        ffi::TC_FFI_siv_seal(
            key.as_ptr(),
            key.len(),
            parts.as_ptr(),
            parts.len(),
            src,
            length,
            dest,
            capacity,
            tag.as_mut_ptr(),
            tag.len(),
        )
    };
    match status {
        ffi::TC_FFI_OK => Ok(tag),
        other => Err(Error(other)),
    }
}

/// Write one byte per plaintext byte and return the separate tag.
pub fn seal(
    key: &[u8],
    ad: &[&[u8]],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> Result<Tag, Error> {
    seal_to(key, ad, Some(plaintext), ciphertext)
}

/// Replace plaintext with ciphertext and return the separate tag.
pub fn seal_in_place(key: &[u8], ad: &[&[u8]], text: &mut [u8]) -> Result<Tag, Error> {
    seal_to(key, ad, None, text)
}

fn open_to<'a>(
    key: &[u8],
    ad: &[&[u8]],
    input: Option<&[u8]>,
    tag: &Tag,
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let parts = components(ad)?;
    let (src, length, dest, capacity) = buffers(input, output);
    // Text is disjoint or exactly in place. Keep the tag and all inputs borrowed.
    let status = unsafe {
        ffi::TC_FFI_siv_open(
            key.as_ptr(),
            key.len(),
            parts.as_ptr(),
            parts.len(),
            src,
            length,
            tag.as_ptr(),
            tag.len(),
            dest,
            capacity,
        )
    };
    match status {
        ffi::TC_FFI_OK => Ok(&output[..length]),
        other => Err(Error(other)),
    }
}

/// Return only authenticated plaintext. A mismatch clears the candidate bytes.
pub fn open<'a>(
    key: &[u8],
    ad: &[&[u8]],
    ciphertext: &[u8],
    tag: &Tag,
    plaintext: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    open_to(key, ad, Some(ciphertext), tag, plaintext)
}

/// Replace ciphertext with plaintext. A mismatch clears the entire slice.
pub fn open_in_place(key: &[u8], ad: &[&[u8]], text: &mut [u8], tag: &Tag) -> Result<(), Error> {
    open_to(key, ad, None, tag, text).map(|_| ())
}
