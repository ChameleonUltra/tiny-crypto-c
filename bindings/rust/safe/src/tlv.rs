// SPDX-License-Identifier: GPL-2.0-or-later
//! Bounded TLV framing for DER, ASN.1 BER, and ISO/IEC 7816-4.
//!
//! Encodings expose only the operations selected by the build. These readers
//! check tag and length encoding, value bounds, and, for traversal operations,
//! nesting. Schema and value validation belong to the caller.

#![cfg_attr(
    tc_capability = "tlv-read-der",
    doc = r#"
```
use tiny_crypto_rust::tlv::{Der, Limits};

# fn main() -> Result<(), tiny_crypto_rust::Error> {
let bytes = [0x04, 0x02, b'O', b'K'];
let limits = Limits { max_input: 16, max_value: 8, max_elements: 2, max_depth: 1 };
let item = Der::read(&bytes, limits)?;
assert_eq!(item.header().tag(), &[0x04]);
assert_eq!(item.value(), b"OK");
assert_eq!(item.encoded(), &bytes);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    all(tc_capability = "tlv-read-der", not(tc_capability = "tlv-walk-der")),
    doc = r#"
Select `tlv-walk-der` to add whole-tree traversal to a definite-element reader.

```compile_fail,E0599
use tiny_crypto_rust::tlv::Der;
let _walk = Der::walk::<0>;
```
"#
)]
#![cfg_attr(
    tc_capability = "tlv-stream-ber",
    doc = r#"
`tlv-stream-ber` accepts fragmented BER fields with caller-provided nesting storage.

```
use tiny_crypto_rust::{tlv::{Ber, EventKind, Frames, Limits}, Error};

# fn main() -> Result<(), Error> {
let mut frames = Frames::<2>::new();
let limits = Limits { max_input: 32, max_value: 16, max_elements: 4, max_depth: 2 };
let mut decoder = Ber::stream(limits, &mut frames)?;
let mut primitive_bytes = 0;
for chunk in [&[0x30, 0x80, 0x04][..], &[0x01, 0xAA, 0x00, 0x00]] {
    decoder.push(chunk, |event| {
        if event.kind == EventKind::Value {
            primitive_bytes += event.bytes.len();
        }
    })?;
}
decoder.finish()?;
assert_eq!(primitive_bytes, 1);
# Ok(())
# }
```

Stream events borrow the current fragment or temporary parser storage.

```compile_fail,E0521
use tiny_crypto_rust::tlv::Stream;

fn save(decoder: &mut Stream<'_>) {
    let mut saved = &[][..];
    decoder.push(&[0x04, 0xAA], |event| saved = event.bytes).unwrap();
    assert_eq!(saved, &[0xAA]);
}
```
"#
)]
#![cfg_attr(
    tc_capability = "tlv-encode-der",
    doc = r#"
`tlv-encode-der` writes definite-length elements to caller-owned storage.

```
use tiny_crypto_rust::{tlv::Der, Error};

# fn main() -> Result<(), Error> {
let mut buffer = [0; 8];
let octets = Der::encode(&[0x04], b"OK", &mut buffer)?;
assert_eq!(octets, &[0x04, 0x02, b'O', b'K']);
# Ok(())
# }
```
"#
)]

#[cfg(any(tc_tlv_header, tc_tlv_read))]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as ffi;

#[cfg(any(tc_tlv_read, tc_tlv_cursor, tc_tlv_tree))]
use crate::borrowed_span as checked_span;
#[cfg(any(tc_tlv_header, tc_tlv_read, tc_tlv_cursor, tc_tlv_tree))]
use crate::read_status;
#[cfg(any(tc_tlv_encode, tc_tlv_walk, tc_tlv_stream))]
use crate::status;
#[cfg(tc_tlv)]
use crate::{span, Error};

macro_rules! cfg_items {
    ($condition:meta; $($item:item)*) => {
        $(
            #[cfg($condition)]
            $item
        )*
    };
}

#[cfg(tc_tlv_cursor)]
mod cursor;
#[cfg(tc_tlv_cursor)]
pub use cursor::Cursor;
cfg_items! {
    any(
        tc_tlv_tree,
        tc_tlv_walk,
        tc_tlv_stream,
        tc_lds,
        tc_capability = "eac-cvc-read",
        tc_x509_certificate,
        tc_piv_certificate_identity,
        tc_x509_crl_target,
        tc_capability = "x509-crl-read",
        tc_capability = "x509-crl-extensions",
        tc_capability = "x509-crl-index",
        tc_capability = "x509-ocsp-read",
        tc_x509_name_frames,
        tc_cms_signed_data,
        tc_piv_cms,
        tc_cms_signers,
        tc_cms_attributes,
        tc_cms_verify,
        tc_x509_anchor_read
    );
    mod frames;
    pub use frames::Frames;
}

#[cfg(any(tc_tlv_tree, tc_tlv_walk, tc_tlv_stream))]
mod traversal;
#[cfg(any(tc_tlv_walk, tc_tlv_stream))]
pub use traversal::{Event, EventKind};
#[cfg(tc_tlv_stream)]
pub use traversal::{Progress, Stream};

cfg_items! {
    any(
        tc_tlv_decode,
        tc_eac_cvc_parser,
        tc_lds,
        tc_x509_certificate,
        tc_piv_certificate_identity,
        tc_x509_crl_target,
        tc_capability = "x509-crl-read",
        tc_capability = "x509-crl-extensions",
        tc_capability = "x509-crl-index",
        tc_capability = "x509-ocsp-read",
        tc_x509_ocsp_issuer,
        tc_x509_extension,
        tc_x509_name,
        tc_cms_signed_data,
        tc_piv_cms,
        tc_cms_signers,
        tc_cms_attributes,
        tc_cms_verify,
        tc_x509_anchor
    );

    /// Inclusive resource limits for one decode. Zero permits zero of that resource.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Limits {
        /// Total input bytes, including tag and length fields.
        pub max_input: usize,
        /// Bytes in any single value. This excludes its own end-of-contents marker.
        pub max_value: usize,
        /// Elements per cursor or across a traversal.
        pub max_elements: usize,
        /// Constructed nesting levels when checking a tree.
        pub max_depth: usize,
    }

    impl From<Limits> for ffi::TC_TLV_limits {
        fn from(limits: Limits) -> Self {
            Self {
                max_input: limits.max_input,
                max_value: limits.max_value,
                max_elements: limits.max_elements,
                max_depth: limits.max_depth,
            }
        }
    }
}

/// The class encoded in the high two bits of a tag.
#[cfg(tc_tlv_decode)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TagClass {
    /// ASN.1 universal type.
    Universal,
    /// Application-defined type.
    Application,
    /// Type scoped by the enclosing schema.
    ContextSpecific,
    /// Type reserved for private use.
    Private,
}

/// An encoded tag and its length field.
#[cfg(tc_tlv_decode)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    tag: [u8; 6],
    tag_length: u8,
    header_length: u8,
    class: TagClass,
    number: u32,
    constructed: bool,
    value_length: Option<usize>,
}

#[cfg(tc_tlv_decode)]
impl Header {
    /// The exact tag octets, including the class and constructed bit.
    pub fn tag(&self) -> &[u8] {
        &self.tag[..usize::from(self.tag_length)]
    }

    /// The number independently of its class and its wire representation.
    pub const fn number(&self) -> u32 {
        self.number
    }

    /// Class encoded in the first tag octet.
    pub const fn class(&self) -> TagClass {
        self.class
    }

    /// Whether the tag encodes a constructed value.
    pub const fn is_constructed(&self) -> bool {
        self.constructed
    }

    /// Number of octets in the encoded tag and length fields.
    pub const fn encoded_len(&self) -> usize {
        self.header_length as usize
    }

    /// The declared value length, or `None` for an indefinite BER header.
    pub const fn value_len(&self) -> Option<usize> {
        self.value_length
    }
}

#[cfg(tc_tlv_decode)]
impl Header {
    fn from_native(header: &ffi::TC_TLV_header) -> Self {
        Self {
            tag: header.tag,
            tag_length: header.tag_length,
            header_length: header.header_length,
            class: match header.tag_class {
                0 => TagClass::Universal,
                1 => TagClass::Application,
                2 => TagClass::ContextSpecific,
                _ => TagClass::Private,
            },
            number: header.number,
            constructed: header.constructed != 0,
            value_length: (header.indefinite == 0).then_some(header.length),
        }
    }
}

#[cfg(any(tc_tlv_read, tc_tlv_cursor, tc_tlv_tree))]
/// An element whose encoded bytes and value borrow the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Element<'input> {
    header: Header,
    encoded: &'input [u8],
    value: &'input [u8],
    #[cfg(tc_tlv_cursor)]
    profile: ffi::TC_TLV_profile,
}

#[cfg(any(tc_tlv_read, tc_tlv_cursor, tc_tlv_tree))]
impl<'input> Element<'input> {
    /// Parsed tag and length metadata.
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// The complete encoding, including the end-of-contents marker for indefinite BER.
    pub const fn encoded(&self) -> &'input [u8] {
        self.encoded
    }

    /// The contents between the outer header and any end-of-contents marker.
    pub const fn value(&self) -> &'input [u8] {
        self.value
    }

    fn from_native(
        input: &'input [u8],
        element: ffi::TC_TLV_element,
        _profile: ffi::TC_TLV_profile,
    ) -> Result<Self, Error> {
        let encoded = checked_span(input, element.encoded)?;
        Ok(Self {
            header: Header::from_native(&element.header),
            encoded,
            value: checked_span(encoded, element.value)?,
            #[cfg(tc_tlv_cursor)]
            profile: _profile,
        })
    }
}

#[cfg(tc_tlv_header)]
fn read_header(
    input: &[u8],
    profile: ffi::TC_TLV_profile,
    limits: Limits,
) -> Result<Header, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: The native reader borrows input and initializes output on success.
    unsafe {
        read_status(ffi::TC_TLV_header_read(
            span(input),
            profile,
            &limits.into(),
            output.as_mut_ptr(),
        ))?;
        Ok(Header::from_native(&output.assume_init()))
    }
}

#[cfg(tc_tlv_read)]
fn read(input: &[u8], profile: ffi::TC_TLV_profile, limits: Limits) -> Result<Element<'_>, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: Both native result spans borrow input. Check their bounds before slicing.
    unsafe {
        read_status(ffi::TC_TLV_read(
            span(input),
            profile,
            &limits.into(),
            output.as_mut_ptr(),
        ))?;
        Element::from_native(input, output.assume_init(), profile)
    }
}

macro_rules! encoding {
    ($type:ident, $profile:ident, $description:literal, $header:literal, $read:literal,
     $cursor:literal, $tree:literal, $walk:literal, $stream:literal, $encode:literal) => {
        #[doc = $description]
        #[cfg(any(tc_capability = $header, tc_capability = $read, tc_capability = $cursor,
                          tc_capability = $tree, tc_capability = $walk, tc_capability = $stream,
                          tc_capability = $encode))]
        pub struct $type;

        #[cfg(any(tc_capability = $header, tc_capability = $read, tc_capability = $cursor,
                          tc_capability = $tree, tc_capability = $walk, tc_capability = $stream,
                          tc_capability = $encode))]
        impl $type {
            /// Read the first header. The value can extend past the available input.
            #[cfg(tc_capability = $header)]
            pub fn read_header(input: &[u8], limits: Limits) -> Result<Header, Error> {
                read_header(input, ffi::$profile, limits)
            }

            /// Read the first definite-length element. Its value remains opaque.
            #[cfg(tc_capability = $read)]
            pub fn read(input: &[u8], limits: Limits) -> Result<Element<'_>, Error> {
                read(input, ffi::$profile, limits)
            }

            /// Iterate over definite-length siblings in one data field.
            #[cfg(tc_capability = $cursor)]
            pub fn cursor(input: &[u8], limits: Limits) -> Result<Cursor<'_>, Error> {
                Cursor::new(input, ffi::$profile, limits)
            }

            /// Read the first element and check its constructed boundaries.
            #[cfg(tc_capability = $tree)]
            pub fn read_tree<'input, const N: usize>(
                input: &'input [u8],
                limits: Limits,
                frames: &mut Frames<N>,
            ) -> Result<Element<'input>, Error> {
                traversal::read_tree(input, ffi::$profile, limits, frames)
            }

            /// Visit a complete field with one shared nesting and element budget.
            /// The callback must return normally. Discard its events on error.
            #[cfg(tc_capability = $walk)]
            pub fn walk<'input, const N: usize>(
                input: &'input [u8],
                limits: Limits,
                frames: &mut Frames<N>,
                visit: impl FnMut(Event<'input>),
            ) -> Result<(), Error> {
                traversal::walk(input, ffi::$profile, limits, frames, visit)
            }

            /// Start a decoder for fragments of one field.
            #[cfg(tc_capability = $stream)]
            pub fn stream<const N: usize>(
                limits: Limits,
                frames: &mut Frames<N>,
            ) -> Result<Stream<'_>, Error> {
                Stream::new(ffi::$profile, limits, frames)
            }

            /// Size a definite-length element with the given encoded tag.
            #[cfg(tc_capability = $encode)]
            pub fn encoded_len(tag: &[u8], value_len: usize) -> Result<usize, Error> {
                let mut size = 0;
                // SAFETY: The native encoder checks the tag and sets the size on success.
                unsafe {
                    status(ffi::TC_TLV_encoded_size(
                        span(tag),
                        value_len,
                        ffi::$profile,
                        &mut size,
                    ))?;
                }
                Ok(size)
            }

            /// Write a tag, minimal definite length, and opaque value. Return
            /// the written portion of `output`. Errors leave `output` untouched.
            #[cfg(tc_capability = $encode)]
            pub fn encode<'output>(
                tag: &[u8],
                value: &[u8],
                output: &'output mut [u8],
            ) -> Result<&'output [u8], Error> {
                let mut written = 0;
                // SAFETY: The mutable borrow gives C disjoint writable storage for this call.
                unsafe {
                    status(ffi::TC_TLV_encode(
                        span(tag),
                        span(value),
                        ffi::$profile,
                        crate::buffer(output),
                        &mut written,
                    ))?;
                }
                output.get(..written).ok_or(Error::NativeFailure)
            }
        }
    };
}

encoding!(
    Der,
    TC_TLV_profile_TC_TLV_DER,
    "ASN.1 DER framing with minimal definite lengths.",
    "tlv-header-der",
    "tlv-read-der",
    "tlv-cursor-der",
    "tlv-tree-der",
    "tlv-walk-der",
    "tlv-stream-der",
    "tlv-encode-der"
);
encoding!(
    Iso7816,
    TC_TLV_profile_TC_TLV_ISO7816,
    "ISO/IEC 7816-4 data objects.",
    "tlv-header-iso7816",
    "tlv-read-iso7816",
    "tlv-cursor-iso7816",
    "tlv-tree-iso7816",
    "tlv-walk-iso7816",
    "tlv-stream-iso7816",
    "tlv-encode-iso7816"
);
encoding!(
    Ber,
    TC_TLV_profile_TC_TLV_BER,
    "ASN.1 BER. Tree, walk, and stream support indefinite lengths.",
    "tlv-header-ber",
    "tlv-read-ber",
    "tlv-cursor-ber",
    "tlv-tree-ber",
    "tlv-walk-ber",
    "tlv-stream-ber",
    "tlv-encode-ber"
);
encoding!(
    Iso7816Zero,
    TC_TLV_profile_TC_TLV_ISO7816_PAD_ZERO,
    "ISO/IEC 7816-4 with zero padding between roots.",
    "tlv-header-iso7816-zero",
    "tlv-read-iso7816-zero",
    "tlv-cursor-iso7816-zero",
    "tlv-tree-iso7816-zero",
    "tlv-walk-iso7816-zero",
    "tlv-stream-iso7816-zero",
    "tlv-encode-iso7816-zero"
);
encoding!(
    Iso7816ZeroFf,
    TC_TLV_profile_TC_TLV_ISO7816_PAD_ZERO_FF,
    "ISO/IEC 7816-4 with 00 and FF padding between roots.",
    "tlv-header-iso7816-zero-ff",
    "tlv-read-iso7816-zero-ff",
    "tlv-cursor-iso7816-zero-ff",
    "tlv-tree-iso7816-zero-ff",
    "tlv-walk-iso7816-zero-ff",
    "tlv-stream-iso7816-zero-ff",
    "tlv-encode-iso7816-zero-ff"
);
