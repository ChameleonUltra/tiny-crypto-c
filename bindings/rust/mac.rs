// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Message authentication with the installed host library. Declare this module beside
//! `ffi` and `parse`. Keep the key and expected tag length under application control.
//!
//! For a complete message, call `generate` or `verify`. For a message split into
//! packets, start one stream and supply each packet in order. The tag covers their
//! concatenation. This example generates a full SHA-256 HMAC across two packets.
//!
//! ```rust
//! use tiny_crypto_host::mac::{Algorithm, Error, TagPolicy};
//!
//! fn authenticate(key: &[u8]) -> Result<[u8; 32], Error> {
//!     let mut stream = Algorithm::HmacSha256.stream(key)?;
//!     stream.update(b"Hi ")?;
//!     stream.update(b"There")?;
//!     let mut tag = [0; 32];
//!     stream.finish(&mut tag)?;
//!     Algorithm::HmacSha256.verify(key, b"Hi There", TagPolicy::Default, &tag)?;
//!     Ok(tag)
//! }
//! ```

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, workspace},
};

/// The host can build each direction independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Operation {
    /// Compute a new authentication tag.
    Generate = ffi::TC_FFI_MAC_GENERATE,
    /// Check a supplied tag against the computed MAC.
    Verify = ffi::TC_FFI_MAC_VERIFY,
    /// Process the message in several updates.
    Stream = ffi::TC_FFI_MAC_STREAM,
}

/// Select the protocol's tag policy before accepting a message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum TagPolicy {
    /// Enforce the minimum configured in the native library.
    Default = ffi::TC_FFI_MAC_DEFAULT,
    /// For protocols that require a shorter tag and limit failed attempts per key.
    Short = ffi::TC_FFI_MAC_SHORT,
}

/// HMAC and CMAC with a fixed full tag length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Algorithm {
    /// HMAC using SHA-1.
    HmacSha1 = ffi::TC_FFI_HMAC_SHA1,
    /// HMAC using SHA-224.
    HmacSha224 = ffi::TC_FFI_HMAC_SHA224,
    /// HMAC using SHA-256.
    HmacSha256 = ffi::TC_FFI_HMAC_SHA256,
    /// HMAC using SHA-384.
    HmacSha384 = ffi::TC_FFI_HMAC_SHA384,
    /// HMAC using SHA-512.
    HmacSha512 = ffi::TC_FFI_HMAC_SHA512,
    /// Compute CMAC using AES.
    AesCmac = ffi::TC_FFI_AES_CMAC,
    /// Compute CMAC using DES or TDEA.
    DesCmac = ffi::TC_FFI_DES_CMAC,
    /// Select AES key width at runtime. Generate by streaming and verify in one call.
    AesDynamicCmac = ffi::TC_FFI_AES_DYNAMIC_CMAC,
}

impl Algorithm {
    /// Minimum one-shot tag bytes, or `None` if neither direction supports this policy.
    pub fn minimum_tag_len(self, policy: TagPolicy) -> Option<usize> {
        // SAFETY: the native query takes only scalar selectors.
        let size = unsafe { ffi::TC_FFI_mac_minimum_size(self as u32, policy as u32) };
        (size != 0).then_some(size)
    }

    /// Full tag size in bytes, or `None` when this direction is disabled.
    pub fn tag_len(self, operation: Operation) -> Option<usize> {
        // SAFETY: the three capability queries receive only scalar selectors.
        let size = unsafe {
            match operation {
                Operation::Generate => ffi::TC_FFI_mac_generate_size(self as u32),
                Operation::Verify => ffi::TC_FFI_mac_verify_size(self as u32),
                Operation::Stream => ffi::TC_FFI_mac_stream_size(self as u32),
            }
        };
        (size != 0).then_some(size)
    }

    /// Bytes allocated by [Self::stream], or zero when streaming is disabled.
    pub fn workspace_size(self) -> usize {
        // SAFETY: this query takes only the algorithm selector.
        unsafe { ffi::TC_FFI_mac_stream_workspace_size(self as u32) }
    }

    /// Write exactly `tag.len()` bytes. Use the output only after success.
    pub fn generate(
        self,
        key: &[u8],
        message: &[u8],
        policy: TagPolicy,
        tag: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: all pointers refer to live slices. The output is exclusively borrowed.
        check(unsafe {
            ffi::TC_FFI_mac_generate(
                self as u32,
                policy as u32,
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                tag.as_mut_ptr(),
                tag.len(),
            )
        })
    }

    /// Verify the protocol-sized tag. A mismatch returns `Error(TC_FFI_INVALID)`.
    pub fn verify(
        self,
        key: &[u8],
        message: &[u8],
        policy: TagPolicy,
        tag: &[u8],
    ) -> Result<(), Error> {
        // SAFETY: all three byte slices stay readable through the call.
        check(unsafe {
            ffi::TC_FFI_mac_verify(
                self as u32,
                policy as u32,
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                tag.as_ptr(),
                tag.len(),
            )
        })
    }

    /// Start full-tag generation. The library absorbs the key during initialization.
    pub fn stream(self, key: &[u8]) -> Result<Stream, Error> {
        let len = self
            .tag_len(Operation::Stream)
            .ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        Stream::new(self.workspace_size(), Some(len), |state| {
            // SAFETY: the input and fresh workspace are live and disjoint.
            unsafe { ffi::TC_FFI_mac_stream_init(self as u32, key.as_ptr(), key.len(), state) }
        })
    }
}

/// KMAC256 includes the customization bytes and the requested tag length in the MAC.
/// Use the same values at both ends. Use an empty slice for no customization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Kmac256<'a> {
    /// KMAC customization string used for domain separation.
    pub customization: &'a [u8],
}

impl Kmac256<'_> {
    /// Minimum tag bytes for this policy, or `None` if KMAC256 is disabled.
    pub fn minimum_tag_len(self, policy: TagPolicy) -> Option<usize> {
        // SAFETY: the native query takes only scalar selectors.
        let size = unsafe { ffi::TC_FFI_kmac256_minimum_size(policy as u32) };
        (size != 0).then_some(size)
    }

    /// Whether the native profile supports the selected operation.
    pub fn available(self, operation: Operation) -> bool {
        // SAFETY: this query takes a scalar operation selector.
        unsafe { ffi::TC_FFI_kmac256_available(operation as u32) != 0 }
    }

    /// Bytes allocated by [Self::stream], or zero when streaming is disabled.
    pub fn workspace_size(self) -> usize {
        // SAFETY: the size query has no pointer inputs.
        unsafe { ffi::TC_FFI_kmac256_workspace_size() }
    }

    /// Generate a tag of exactly `tag.len()` bytes. Changing this length changes the MAC.
    pub fn generate(
        self,
        key: &[u8],
        message: &[u8],
        policy: TagPolicy,
        tag: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: all inputs remain readable and disjoint from the mutable tag.
        check(unsafe {
            ffi::TC_FFI_kmac256_generate(
                policy as u32,
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                self.customization.as_ptr(),
                self.customization.len(),
                tag.as_mut_ptr(),
                tag.len(),
            )
        })
    }

    /// Check both the message and customization against a tag of the expected length.
    pub fn verify(
        self,
        key: &[u8],
        message: &[u8],
        policy: TagPolicy,
        tag: &[u8],
    ) -> Result<(), Error> {
        // SAFETY: the four slices remain readable for the duration of verification.
        check(unsafe {
            ffi::TC_FFI_kmac256_verify(
                policy as u32,
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                self.customization.as_ptr(),
                self.customization.len(),
                tag.as_ptr(),
                tag.len(),
            )
        })
    }

    /// Absorb the key and customization. Choose the tag size at finalization.
    pub fn stream(self, key: &[u8]) -> Result<Stream, Error> {
        Stream::new(self.workspace_size(), None, |state| {
            // SAFETY: both slices remain live and separate from the new workspace.
            unsafe {
                ffi::TC_FFI_kmac256_init(
                    key.as_ptr(),
                    key.len(),
                    self.customization.as_ptr(),
                    self.customization.len(),
                    state,
                )
            }
        })
    }
}

/// Legacy ISO/IEC 9797-1 TDEA keying options.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum IsoAlgorithm {
    /// Accepts a 16- or 24-byte key.
    Algorithm1 = ffi::TC_FFI_ISO9797_ALG1,
    /// Retail MAC with a 16-byte key.
    Algorithm3 = ffi::TC_FFI_ISO9797_ALG3,
    /// Extension for a 24-byte key.
    Algorithm3ThreeKey = ffi::TC_FFI_ISO9797_ALG3_3KEY_EXTENSION,
}

/// Padding applied at the end of the message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Padding {
    /// Require a positive multiple of eight bytes.
    None = ffi::TC_FFI_ISO9797_PAD_NONE,
    /// Pad a partial block with zero bits.
    Method1 = ffi::TC_FFI_ISO9797_PAD1,
    /// Append a one bit and enough zero bits to reach a block boundary.
    Method2 = ffi::TC_FFI_ISO9797_PAD2,
}

/// Authentication for protocols specifying ISO/IEC 9797-1 and TDEA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Iso9797 {
    /// MAC construction and its key length constraints.
    pub algorithm: IsoAlgorithm,
    /// Padding rule applied to the final block.
    pub padding: Padding,
}

impl Iso9797 {
    /// Query the exact combination of operation, padding and key size in bytes.
    pub fn available(self, operation: Operation, key_len: usize) -> bool {
        // SAFETY: the query takes only scalar selectors and a key size.
        unsafe {
            ffi::TC_FFI_iso9797_available(
                operation as u32,
                self.algorithm as u32,
                self.padding as u32,
                key_len,
            ) != 0
        }
    }

    /// Native workspace size in bytes. Check [Self::available] for each key width.
    pub fn workspace_size(self) -> usize {
        // SAFETY: the query has no pointer inputs.
        unsafe { ffi::TC_FFI_iso9797_workspace_size() }
    }

    /// Write eight bytes by default. Short tags use four to seven leading bytes.
    pub fn generate(
        self,
        key: &[u8],
        message: &[u8],
        policy: TagPolicy,
        tag: &mut [u8],
    ) -> Result<(), Error> {
        // SAFETY: the two input slices are live and disjoint from the output.
        check(unsafe {
            ffi::TC_FFI_iso9797_generate(
                self.algorithm as u32,
                self.padding as u32,
                policy as u32,
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                tag.as_mut_ptr(),
                tag.len(),
            )
        })
    }

    /// Check the protocol-sized tag using the selected padding.
    pub fn verify(
        self,
        key: &[u8],
        message: &[u8],
        policy: TagPolicy,
        tag: &[u8],
    ) -> Result<(), Error> {
        // SAFETY: all three slices stay readable through verification.
        check(unsafe {
            ffi::TC_FFI_iso9797_verify(
                self.algorithm as u32,
                self.padding as u32,
                policy as u32,
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                tag.as_ptr(),
                tag.len(),
            )
        })
    }

    /// Start a stream that produces a complete eight-byte tag.
    pub fn stream(self, key: &[u8]) -> Result<Stream, Error> {
        Stream::new(
            self.workspace_size(),
            Some(ffi::constants::DES_BLOCKLEN),
            |state| {
                // SAFETY: the key remains readable and separate from the new workspace.
                unsafe {
                    ffi::TC_FFI_iso9797_init(
                        self.algorithm as u32,
                        self.padding as u32,
                        key.as_ptr(),
                        key.len(),
                        state,
                    )
                }
            },
        )
    }
}

/// Incremental generation for one message. Drop the stream to wipe unfinished state.
pub struct Stream {
    storage: Vec<u8>,
    // KMAC256 binds the caller's chosen length when the stream is finalized.
    fixed_len: Option<usize>,
}

impl Stream {
    fn new(
        size: usize,
        fixed_len: Option<usize>,
        init: impl FnOnce(&ffi::TC_FFI_workspace) -> i32,
    ) -> Result<Self, Error> {
        if size == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        let mut stream = Self {
            storage: vec![0; size],
            fixed_len,
        };
        check(init(&workspace(&mut stream.storage)))?;
        Ok(stream)
    }

    /// Supply a protocol-defined CMAC chaining block before the first nonempty update.
    /// Use 16 bytes for AES or eight for DES. Other algorithms reject this call.
    pub fn set_iv(&mut self, iv: &[u8]) -> Result<(), Error> {
        // SAFETY: the workspace is exclusively owned and separate from the IV.
        check(unsafe {
            ffi::TC_FFI_mac_stream_set_iv(&workspace(&mut self.storage), iv.as_ptr(), iv.len())
        })
    }

    /// Append the next chunk in wire order. An empty chunk leaves the message unchanged.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), Error> {
        // SAFETY: the input stays readable while native code updates the owned state.
        check(unsafe {
            ffi::TC_FFI_mac_stream_update(
                &workspace(&mut self.storage),
                chunk.as_ptr(),
                chunk.len(),
            )
        })
    }

    /// Write the complete tag and return its byte count. For KMAC256, `tag.len()`
    /// selects the exact output size. For other algorithms it is the available capacity.
    ///
    /// Success consumes and wipes native state. Retry a short buffer (`TC_FFI_LIMIT`)
    /// or a KMAC256 length error with a corrected slice. With ISO 9797 and no
    /// padding, a misaligned or empty message consumes the state and returns an error.
    pub fn finish(&mut self, tag: &mut [u8]) -> Result<usize, Error> {
        if let Some(len) = self.fixed_len {
            // SAFETY: the native length check precedes any write into the output slice.
            check(unsafe {
                ffi::TC_FFI_mac_stream_final(
                    &workspace(&mut self.storage),
                    tag.as_mut_ptr(),
                    tag.len(),
                )
            })?;
            Ok(len)
        } else {
            self.finish_kmac(TagPolicy::Default, tag)
        }
    }

    /// Request a KMAC256 tag between four bytes and the native minimum minus one.
    /// Fixed-length streams support only [Self::finish].
    pub fn finish_short(&mut self, tag: &mut [u8]) -> Result<usize, Error> {
        if self.fixed_len.is_some() {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        self.finish_kmac(TagPolicy::Short, tag)
    }

    fn finish_kmac(&mut self, policy: TagPolicy, tag: &mut [u8]) -> Result<usize, Error> {
        // SAFETY: the native call receives separate live storage for state and tag.
        check(unsafe {
            ffi::TC_FFI_kmac256_final(
                &workspace(&mut self.storage),
                policy as u32,
                tag.as_mut_ptr(),
                tag.len(),
            )
        })?;
        Ok(tag.len())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: storage is still owned here, including after a failed initialization.
        unsafe { ffi::TC_FFI_mac_stream_clear(&workspace(&mut self.storage)) };
    }
}
