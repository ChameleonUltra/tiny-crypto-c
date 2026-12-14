// SPDX-License-Identifier: GPL-2.0-or-later
//! DES and TDEA ciphers for protocols that require them.
//!
//! Select the key width, mode, and direction used by the protocol. These
//! primitives operate in place. Handle padding and authentication separately.

#![cfg_attr(
    all(
        tc_capability = "des-block-encrypt",
        tc_capability = "tdea3-block-decrypt",
        not(tc_capability = "des-block-decrypt")
    ),
    doc = r#"
DES encryption and three-key TDEA decryption can coexist in one build.

```compile_fail,E0599
use tiny_crypto_rust::des::Des;

let key = Des::new(&[0; 8]).unwrap();
key.decrypt_block(&mut [0; 8]).unwrap();
```
"#
)]
#![cfg_attr(
    tc_capability = "tdea3-cbc-decrypt",
    doc = r#"
Decrypt a legacy CBC message in chunks with `tdea3-cbc-decrypt`. Pass the
same IV that was used for encryption and process only complete blocks.

```
use tiny_crypto_rust::{des::Tdea3Key, Error};

fn decrypt(
    key: &[u8; 24],
    iv: [u8; 8],
    header: &mut [u8; 8],
    body: &mut [u8],
) -> Result<(), Error> {
    let key = Tdea3Key::new(key)?;
    let mut message = key.cbc_decryptor(iv);
    message.process_in_place(header)?;
    message.process_in_place(body)
}
```
"#
)]
#![cfg_attr(
    tc_capability = "tdea2-cfb64-decrypt",
    doc = r#"
With `tdea2-cfb64-decrypt`, pass complete segments to `process_in_place`
and leave any partial segment for `finish`.

```
use tiny_crypto_rust::{des::Tdea2Key, Error};

fn decrypt(key: &[u8; 16], iv: [u8; 8], data: &mut [u8]) -> Result<(), Error> {
    let key = Tdea2Key::new(key)?;
    let mut message = key.cfb64_decryptor(iv);
    let complete = data.len() / 8 * 8;
    let (blocks, tail) = data.split_at_mut(complete);
    message.process_in_place(blocks)?;
    message.finish(tail)
}
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "des-cfb8-encrypt",
        tc_capability = "tdea3-cfb1-decrypt",
        not(tc_capability = "des-cfb8-decrypt")
    ),
    doc = r#"
DES CFB8 encryption and three-key TDEA CFB1 decryption are separate selections.

```compile_fail,E0599
use tiny_crypto_rust::des::Des;

let key = Des::new(b"DES test").unwrap();
let mut message = key.cfb8_decryptor(*b"test IV!");
message.process_in_place(&mut [0; 8]).unwrap();
```
"#
)]

use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// An expanded DES or TDEA key. Select one of the named key types.
#[repr(C)]
pub struct DesKey<const KEY_BYTES: usize, const ROUND_KEYS: usize> {
    schedule: [sys::TC_DES_round_key; ROUND_KEYS],
    key_bytes: u8,
}

impl<const KEY_BYTES: usize, const ROUND_KEYS: usize> DesKey<KEY_BYTES, ROUND_KEYS> {
    const NATIVE_BYTES: usize = core::mem::size_of::<[sys::TC_DES_round_key; ROUND_KEYS]>() + 1;

    /// Storage occupied by the expanded key, including alignment.
    pub const SCHEDULE_BYTES: usize = core::mem::size_of::<Self>();

    fn prepare(key: &[u8; KEY_BYTES]) -> Result<Self, Error> {
        // SAFETY: Every field is an integer or an array of integers.
        let mut prepared: Self = unsafe { core::mem::zeroed() };
        // SAFETY: The C layout puts the tag directly after the aligned schedule. Tail
        // padding is outside the span.
        let storage = unsafe {
            core::slice::from_raw_parts_mut((&mut prepared as *mut Self).cast(), Self::NATIVE_BYTES)
        };
        // SAFETY: The schedule storage is writable and disjoint from the input key.
        status(unsafe { sys::tc_des_binding_key_init(buffer(storage), span(key)) })?;
        Ok(prepared)
    }

    fn prepared(&self) -> &[u8] {
        // SAFETY: The initialized bytes end with the width tag, before any padding.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast(), Self::NATIVE_BYTES) }
    }
}

impl<const KEY_BYTES: usize, const ROUND_KEYS: usize> Drop for DesKey<KEY_BYTES, ROUND_KEYS> {
    fn drop(&mut self) {
        // SAFETY: The key owns the writable schedule and its width tag.
        unsafe { sys::TC_secure_zero((self as *mut Self).cast(), core::mem::size_of::<Self>()) };
    }
}

#[cfg(tc_des_stream)]
struct Stream<'a, State, Apply> {
    schedule: &'a [u8],
    // These are C stream states. MaybeUninit lets Drop wipe their bytes
    // without running a destructor over the cleared state.
    state: core::mem::MaybeUninit<State>,
    apply: Apply,
}

#[cfg(tc_des_stream)]
impl<'a, State, Apply> Stream<'a, State, Apply> {
    fn new(schedule: &'a [u8], state: State, apply: Apply) -> Self {
        Self {
            schedule,
            state: core::mem::MaybeUninit::new(state),
            apply,
        }
    }
}

#[cfg(tc_des_stream)]
impl<State, Apply> Drop for Stream<'_, State, Apply> {
    fn drop(&mut self) {
        // SAFETY: The session owns writable native state.
        unsafe {
            sys::TC_secure_zero(
                self.state.as_mut_ptr().cast(),
                core::mem::size_of::<State>(),
            )
        };
    }
}

#[cfg(tc_des_byte_stream)]
type ByteOperation<State> =
    unsafe extern "C" fn(sys::TC_bytes, *mut State, sys::TC_buffer) -> sys::TC_status;
#[cfg(tc_des_byte_stream)]
type ByteStream<'a, State> = Stream<'a, State, ByteOperation<State>>;

#[cfg(tc_des_byte_stream)]
impl<State> ByteStream<'_, State> {
    fn process(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        // SAFETY: Rust keeps the borrowed schedule, native state and mutable bytes disjoint.
        status(unsafe { (self.apply)(span(self.schedule), self.state.as_mut_ptr(), buffer(bytes)) })
    }
}

/// A CBC message that borrows a prepared key and owns its chaining state.
#[cfg(tc_des_cbc)]
pub struct CbcSession<'a, const ENCRYPTING: bool>(ByteStream<'a, sys::tc_des_cbc_stream>);

/// A CBC encryption session, with a fixed block primitive for the message.
#[cfg(tc_des_cbc_encrypt)]
pub type CbcEncryptor<'a> = CbcSession<'a, true>;

/// A CBC decryption session, with a fixed block primitive for the message.
#[cfg(tc_des_cbc_decrypt)]
pub type CbcDecryptor<'a> = CbcSession<'a, false>;

#[cfg(tc_des_cbc)]
impl<'a, const ENCRYPTING: bool> CbcSession<'a, ENCRYPTING> {
    fn new(schedule: &'a [u8], iv: [u8; 8], apply: ByteOperation<sys::tc_des_cbc_stream>) -> Self {
        Self(Stream::new(
            schedule,
            sys::tc_des_cbc_stream { iv, active: 1 },
            apply,
        ))
    }

    /// Process complete eight-byte blocks in place and advance the chaining value.
    ///
    /// A partial block returns `Error::Argument` with the input and session
    /// unchanged. Call this method repeatedly to process one message in chunks.
    pub fn process_in_place(&mut self, blocks: &mut [u8]) -> Result<(), Error> {
        self.0.process(blocks)
    }
}

/// A CTR message that borrows a prepared key and keeps its counter state.
#[cfg(tc_des_ctr)]
pub struct Ctr<'a>(ByteStream<'a, sys::tc_des_ctr_stream>);

#[cfg(tc_des_ctr)]
impl Ctr<'_> {
    /// Apply the keystream to these bytes and keep the unused bytes for the next call.
    ///
    /// Returns `Error::Limit` without changing data or state if the request
    /// would reuse a counter block.
    pub fn apply_in_place(&mut self, data: &mut [u8]) -> Result<(), Error> {
        self.0.process(data)
    }
}

/// An OFB message that borrows a prepared key and keeps its feedback state.
#[cfg(tc_des_ofb)]
pub struct Ofb<'a>(ByteStream<'a, sys::tc_des_ofb_stream>);

#[cfg(tc_des_ofb)]
impl Ofb<'_> {
    /// Apply the keystream to these bytes and keep the unused bytes for the next call.
    pub fn apply_in_place(&mut self, data: &mut [u8]) -> Result<(), Error> {
        self.0.process(data)
    }
}

#[cfg(tc_des_cfb1)]
type BitOperation = unsafe extern "C" fn(
    sys::TC_bytes,
    *mut sys::tc_des_cfb_stream,
    sys::TC_buffer,
    usize,
) -> sys::TC_status;

/// A CFB1 message with its direction set at construction.
#[cfg(tc_des_cfb1)]
pub struct Cfb1Session<'a, const ENCRYPTING: bool>(
    Stream<'a, sys::tc_des_cfb_stream, BitOperation>,
);

#[cfg(tc_des_cfb1)]
impl<const ENCRYPTING: bool> Cfb1Session<'_, ENCRYPTING> {
    /// Process the first `bits` bits in place, most significant bit first.
    ///
    /// Bits beyond the requested length remain unchanged. Start each call
    /// at the first bit of its input slice, packing chunks as needed.
    pub fn process_bits_in_place(&mut self, data: &mut [u8], bits: usize) -> Result<(), Error> {
        let stream = &mut self.0;
        // SAFETY: The native call checks the packed length before using the buffer.
        status(unsafe {
            (stream.apply)(
                span(stream.schedule),
                stream.state.as_mut_ptr(),
                buffer(data),
                bits,
            )
        })
    }
}

/// A CFB8 message with its direction set at construction.
#[cfg(tc_des_cfb8)]
pub struct Cfb8Session<'a, const ENCRYPTING: bool>(ByteStream<'a, sys::tc_des_cfb_stream>);

#[cfg(tc_des_cfb8)]
impl<const ENCRYPTING: bool> Cfb8Session<'_, ENCRYPTING> {
    /// Process bytes in place and advance the feedback register.
    pub fn process_in_place(&mut self, data: &mut [u8]) -> Result<(), Error> {
        self.0.process(data)
    }
}

/// A CFB64 message with its direction set at construction.
#[cfg(tc_des_cfb64)]
pub struct Cfb64Session<'a, const ENCRYPTING: bool>(ByteStream<'a, sys::tc_des_cfb64_stream>);

#[cfg(tc_des_cfb64)]
impl<const ENCRYPTING: bool> Cfb64Session<'_, ENCRYPTING> {
    /// Process complete eight-byte segments. A partial segment leaves the message unchanged.
    pub fn process_in_place(&mut self, data: &mut [u8]) -> Result<(), Error> {
        if data.len() % 8 != 0 {
            return Err(Error::Argument);
        }
        self.0.process(data)
    }

    /// Process the rest of the message, including a possible short final segment.
    pub fn finish(mut self, data: &mut [u8]) -> Result<(), Error> {
        self.0.process(data)
    }
}

macro_rules! des_key {
    (
        $name:ident, $label:literal, $key_bytes:literal, $rows:literal,
        $encrypt:literal, $decrypt:literal, $cbc_encrypt:literal, $cbc_decrypt:literal,
        $cbc_encrypt_inverse:literal, $cbc_decrypt_inverse:literal,
        $ctr:literal, $ofb:literal, $cfb1_encrypt:literal, $cfb1_decrypt:literal,
        $cfb8_encrypt:literal, $cfb8_decrypt:literal, $cfb64_encrypt:literal, $cfb64_decrypt:literal
    ) => {
        #[cfg(any(
                    tc_capability = $encrypt, tc_capability = $decrypt,
                    tc_capability = $cbc_encrypt, tc_capability = $cbc_decrypt,
                    tc_capability = $cbc_encrypt_inverse, tc_capability = $cbc_decrypt_inverse,
                    tc_capability = $ctr, tc_capability = $ofb,
                    tc_capability = $cfb1_encrypt, tc_capability = $cfb1_decrypt,
                    tc_capability = $cfb8_encrypt, tc_capability = $cfb8_decrypt,
                    tc_capability = $cfb64_encrypt, tc_capability = $cfb64_decrypt
                ))]
        #[doc = $label]
        pub type $name = DesKey<$key_bytes, $rows>;

        #[cfg(any(
                    tc_capability = $encrypt, tc_capability = $decrypt,
                    tc_capability = $cbc_encrypt, tc_capability = $cbc_decrypt,
                    tc_capability = $cbc_encrypt_inverse, tc_capability = $cbc_decrypt_inverse,
                    tc_capability = $ctr, tc_capability = $ofb,
                    tc_capability = $cfb1_encrypt, tc_capability = $cfb1_decrypt,
                    tc_capability = $cfb8_encrypt, tc_capability = $cfb8_decrypt,
                    tc_capability = $cfb64_encrypt, tc_capability = $cfb64_decrypt
                ))]
        impl DesKey<$key_bytes, $rows> {
            /// Expand a key for the operations enabled by the build.
            pub fn new(key: &[u8; $key_bytes]) -> Result<Self, Error> {
                Self::prepare(key)
            }

            #[cfg(tc_capability = $encrypt)]
            /// Encrypt one complete block in place.
            pub fn encrypt_block(&self, block: &mut [u8; 8]) -> Result<(), Error> {
                // SAFETY: The initialized schedule and the mutable block are disjoint.
                status(unsafe {
                    sys::tc_des_binding_encrypt_block(span(self.prepared()), buffer(block))
                })
            }

            #[cfg(tc_capability = $decrypt)]
            /// Decrypt one complete block in place.
            pub fn decrypt_block(&self, block: &mut [u8; 8]) -> Result<(), Error> {
                // SAFETY: The initialized schedule and the mutable block are disjoint.
                status(unsafe {
                    sys::tc_des_binding_decrypt_block(span(self.prepared()), buffer(block))
                })
            }

            #[cfg(tc_capability = $cbc_encrypt)]
            /// Start a CBC message with an unpredictable IV.
            pub fn cbc_encryptor(&self, iv: [u8; 8]) -> CbcEncryptor<'_> {
                CbcSession::new(self.prepared(), iv, sys::tc_des_binding_cbc_encrypt)
            }

            #[cfg(tc_capability = $cbc_decrypt)]
            /// Start a CBC message with the IV used for encryption.
            pub fn cbc_decryptor(&self, iv: [u8; 8]) -> CbcDecryptor<'_> {
                CbcSession::new(self.prepared(), iv, sys::tc_des_binding_cbc_decrypt)
            }

            #[cfg(tc_capability = $cbc_encrypt_inverse)]
            /// Start CBC encryption with the inverse block cipher for legacy protocols.
            pub fn cbc_inverse_encryptor(&self, iv: [u8; 8]) -> CbcEncryptor<'_> {
                CbcSession::new(self.prepared(), iv, sys::tc_des_binding_cbc_encrypt_inverse)
            }

            #[cfg(tc_capability = $cbc_decrypt_inverse)]
            /// Start CBC decryption with the forward block cipher for legacy protocols.
            pub fn cbc_inverse_decryptor(&self, iv: [u8; 8]) -> CbcDecryptor<'_> {
                CbcSession::new(self.prepared(), iv, sys::tc_des_binding_cbc_decrypt_inverse)
            }

            #[cfg(tc_capability = $ctr)]
            /// Start CTR with a big-endian counter whose blocks are unique under this key.
            pub fn ctr(&self, counter: [u8; 8]) -> Ctr<'_> {
                let state = sys::tc_des_ctr_stream { counter, keystream: [0; 8], used: 8, exhausted: 0 };
                Ctr(Stream::new(self.prepared(), state, sys::tc_des_binding_ctr_apply))
            }

            #[cfg(tc_capability = $ofb)]
            /// Start OFB using an IV that is unique under this key.
            pub fn ofb(&self, iv: [u8; 8]) -> Ofb<'_> {
                let state = sys::tc_des_ofb_stream { feedback: iv, used: 8 };
                Ofb(Stream::new(self.prepared(), state, sys::tc_des_binding_ofb_apply))
            }

            #[cfg(tc_capability = $cfb1_encrypt)]
            /// Start CFB1 encryption with an unpredictable IV.
            pub fn cfb1_encryptor(&self, iv: [u8; 8]) -> Cfb1Session<'_, true> {
                let state = sys::tc_des_cfb_stream { iv };
                Cfb1Session(Stream::new(self.prepared(), state, sys::tc_des_binding_cfb1_encrypt))
            }

            #[cfg(tc_capability = $cfb1_decrypt)]
            /// Start CFB1 decryption with the IV used for encryption.
            pub fn cfb1_decryptor(&self, iv: [u8; 8]) -> Cfb1Session<'_, false> {
                let state = sys::tc_des_cfb_stream { iv };
                Cfb1Session(Stream::new(self.prepared(), state, sys::tc_des_binding_cfb1_decrypt))
            }

            #[cfg(tc_capability = $cfb8_encrypt)]
            /// Start CFB8 encryption with an unpredictable IV.
            pub fn cfb8_encryptor(&self, iv: [u8; 8]) -> Cfb8Session<'_, true> {
                let state = sys::tc_des_cfb_stream { iv };
                Cfb8Session(Stream::new(self.prepared(), state, sys::tc_des_binding_cfb8_encrypt))
            }

            #[cfg(tc_capability = $cfb8_decrypt)]
            /// Start CFB8 decryption with the IV used for encryption.
            pub fn cfb8_decryptor(&self, iv: [u8; 8]) -> Cfb8Session<'_, false> {
                let state = sys::tc_des_cfb_stream { iv };
                Cfb8Session(Stream::new(self.prepared(), state, sys::tc_des_binding_cfb8_decrypt))
            }

            #[cfg(tc_capability = $cfb64_encrypt)]
            /// Start CFB64 encryption with an unpredictable IV.
            pub fn cfb64_encryptor(&self, iv: [u8; 8]) -> Cfb64Session<'_, true> {
                let state = sys::tc_des_cfb64_stream { iv, finished: 0 };
                Cfb64Session(Stream::new(self.prepared(), state, sys::tc_des_binding_cfb64_encrypt))
            }

            #[cfg(tc_capability = $cfb64_decrypt)]
            /// Start CFB64 decryption with the IV used for encryption.
            pub fn cfb64_decryptor(&self, iv: [u8; 8]) -> Cfb64Session<'_, false> {
                let state = sys::tc_des_cfb64_stream { iv, finished: 0 };
                Cfb64Session(Stream::new(self.prepared(), state, sys::tc_des_binding_cfb64_decrypt))
            }
        }
    };
}

des_key!(
    Des,
    "Single DES with an eight-byte key.",
    8,
    16,
    "des-block-encrypt",
    "des-block-decrypt",
    "des-cbc-encrypt",
    "des-cbc-decrypt",
    "des-cbc-encrypt-inverse",
    "des-cbc-decrypt-inverse",
    "des-ctr",
    "des-ofb",
    "des-cfb1-encrypt",
    "des-cfb1-decrypt",
    "des-cfb8-encrypt",
    "des-cfb8-decrypt",
    "des-cfb64-encrypt",
    "des-cfb64-decrypt"
);

des_key!(
    Tdea2Key,
    "Two-key TDEA with a 16-byte K1 || K2 bundle.",
    16,
    48,
    "tdea2-block-encrypt",
    "tdea2-block-decrypt",
    "tdea2-cbc-encrypt",
    "tdea2-cbc-decrypt",
    "tdea2-cbc-encrypt-inverse",
    "tdea2-cbc-decrypt-inverse",
    "tdea2-ctr",
    "tdea2-ofb",
    "tdea2-cfb1-encrypt",
    "tdea2-cfb1-decrypt",
    "tdea2-cfb8-encrypt",
    "tdea2-cfb8-decrypt",
    "tdea2-cfb64-encrypt",
    "tdea2-cfb64-decrypt"
);

des_key!(
    Tdea3Key,
    "Three-key TDEA with a 24-byte K1 || K2 || K3 bundle.",
    24,
    48,
    "tdea3-block-encrypt",
    "tdea3-block-decrypt",
    "tdea3-cbc-encrypt",
    "tdea3-cbc-decrypt",
    "tdea3-cbc-encrypt-inverse",
    "tdea3-cbc-decrypt-inverse",
    "tdea3-ctr",
    "tdea3-ofb",
    "tdea3-cfb1-encrypt",
    "tdea3-cfb1-decrypt",
    "tdea3-cfb8-encrypt",
    "tdea3-cfb8-decrypt",
    "tdea3-cfb64-encrypt",
    "tdea3-cfb64-decrypt"
);
