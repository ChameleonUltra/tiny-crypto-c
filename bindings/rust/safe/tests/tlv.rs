// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_tlv)]

#[cfg(tc_tlv_decode)]
use tiny_crypto_rust::tlv::Limits;
use tiny_crypto_rust::Error;

#[cfg(tc_tlv_decode)]
const LIMITS: Limits = Limits {
    max_input: 24,
    max_value: 16,
    max_elements: 4,
    max_depth: 2,
};
#[cfg(tc_tlv_decode)]
const FIELD: [u8; 7] = [0x30, 3, 4, 1, 0xA5, 4, 0];

macro_rules! suite {
    ($module:ident, $encoding:ident, $header:literal, $read:literal, $cursor:literal,
     $tree:literal, $walk:literal, $stream:literal, $encode:literal) => {
        #[cfg(any(tc_capability = $header, tc_capability = $read, tc_capability = $cursor,
                          tc_capability = $tree, tc_capability = $walk, tc_capability = $stream,
                          tc_capability = $encode))]
        mod $module {
            use super::*;
            use tiny_crypto_rust::tlv::$encoding;

            #[cfg(tc_capability = $encode)]
            #[test]
            fn encode_is_minimal_and_errors_leave_the_destination_untouched() {
                let value = [0xA5; 128];
                let mut output = [0xFF; 132];
                assert_eq!($encoding::encoded_len(&[4], value.len()).unwrap(), 131);
                assert_eq!(
                    $encoding::encode(&[4], &value, &mut output[..130]),
                    Err(Error::Limit)
                );
                assert_eq!(
                    $encoding::encode(&[4, 1], &value, &mut output),
                    Err(Error::Invalid)
                );
                assert_eq!(output, [0xFF; 132]);
                let written = $encoding::encode(&[4], &value, &mut output).unwrap();
                assert_eq!(&written[..3], &[4, 0x81, 0x80]);
                assert_eq!(&written[3..], &value);
                assert_eq!(output[131], 0xFF);
            }

            #[cfg(tc_capability = $header)]
            #[test]
            fn header_needs_only_the_prefix() {
                use tiny_crypto_rust::tlv::TagClass;
                let header = $encoding::read_header(&[0x7F, 0x21, 3], LIMITS).unwrap();
                assert_eq!(header.tag(), &[0x7F, 0x21]);
                assert_eq!(header.class(), TagClass::Application);
                assert_eq!(header.number(), 0x21);
                assert_eq!(header.encoded_len(), 3);
                assert_eq!(header.value_len(), Some(3));
                assert!(header.is_constructed());
                assert_eq!(
                    $encoding::read_header(&FIELD[..1], LIMITS),
                    Err(Error::Truncated)
                );
                let tight = Limits {
                    max_value: 2,
                    ..LIMITS
                };
                assert_eq!($encoding::read_header(&FIELD, tight), Err(Error::Limit));
            }

            #[cfg(tc_capability = $read)]
            #[test]
            fn definite_element_borrows_input_without_validating_children() {
                let element = $encoding::read(&FIELD, LIMITS).unwrap();
                assert_eq!(element.encoded(), &FIELD[..5]);
                assert_eq!(element.encoded().as_ptr(), FIELD.as_ptr());
                assert_eq!(element.value(), &FIELD[2..5]);
                assert_eq!(
                    $encoding::read(&[0x30, 1, 0], LIMITS).unwrap().value(),
                    &[0]
                );
                assert_eq!($encoding::read(&FIELD[..4], LIMITS), Err(Error::Truncated));
            }

            #[cfg(tc_capability = $cursor)]
            #[test]
            fn sibling_iteration_and_child_errors() {
                let mut cursor = $encoding::cursor(&FIELD, LIMITS).unwrap();
                let root = cursor.next().unwrap().unwrap();
                let primitive = cursor.next().unwrap().unwrap();
                assert_eq!(cursor.children(&primitive).err(), Some(Error::Argument));
                assert!(cursor.next().is_none());
                let mut child = cursor.children(&root).unwrap();
                assert_eq!(child.next().unwrap().unwrap().value(), &[0xA5]);
                assert!(child.next().is_none());
                let mut cursor = $encoding::cursor(&FIELD[..4], LIMITS).unwrap();
                assert_eq!(cursor.next(), Some(Err(Error::Truncated)));
                assert!(cursor.next().is_none());
                let malformed = [0x30, 1, 4];
                let mut cursor = $encoding::cursor(&malformed, LIMITS).unwrap();
                let root = cursor.next().unwrap().unwrap();
                let mut child = cursor.children(&root).unwrap();
                assert_eq!(child.next(), Some(Err(Error::Invalid)));
                assert!(child.next().is_none());
                let outside = [0x30, 0];
                let other = $encoding::cursor(&outside, LIMITS)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap();
                assert_eq!(cursor.children(&other).err(), Some(Error::Argument));
                let mut cursor = $encoding::cursor(&outside, LIMITS).unwrap();
                let empty = cursor.next().unwrap().unwrap();
                assert!(cursor.children(&empty).unwrap().next().is_none());
            }

            #[cfg(tc_capability = $tree)]
            #[test]
            fn tree_checks_constructed_boundaries_and_scratch() {
                use tiny_crypto_rust::tlv::Frames;
                let mut frames = Frames::<1>::new();
                let first = $encoding::read_tree(&FIELD, LIMITS, &mut frames).unwrap();
                assert_eq!(first.encoded(), &FIELD[..5]);
                assert_eq!(first.value(), &FIELD[2..5]);
                assert_eq!(
                    $encoding::read_tree(&[0x30, 1, 4], LIMITS, &mut frames),
                    Err(Error::Invalid)
                );
                assert_eq!(
                    $encoding::read_tree(&FIELD[..4], LIMITS, &mut frames),
                    Err(Error::Truncated)
                );
                let mut frames = Frames::<0>::new();
                assert_eq!(
                    $encoding::read_tree(&FIELD, LIMITS, &mut frames),
                    Err(Error::Limit)
                );
                assert!($encoding::read_tree(&FIELD[5..], LIMITS, &mut frames).is_ok());
            }

            #[cfg(tc_capability = $walk)]
            #[test]
            fn walk_events_borrow_input_and_share_a_budget() {
                use tiny_crypto_rust::tlv::{EventKind, Frames};
                let mut frames = Frames::<2>::new();
                let mut primitive = None;
                let mut starts = 0;
                $encoding::walk(&FIELD, LIMITS, &mut frames, |event| {
                    if let EventKind::Begin(_) = event.kind {
                        starts += 1;
                    }
                    if event.kind == EventKind::Value {
                        assert_eq!((event.offset, event.depth), (4, 1));
                        primitive = Some(event.bytes);
                    }
                })
                .unwrap();
                assert_eq!(starts, 3);
                assert_eq!(primitive, Some(&FIELD[4..5]));
                assert_eq!(
                    $encoding::walk(&FIELD[..4], LIMITS, &mut frames, |_| {}),
                    Err(Error::Invalid)
                );
                let tight = Limits {
                    max_elements: 2,
                    ..LIMITS
                };
                assert_eq!(
                    $encoding::walk(&FIELD, tight, &mut frames, |_| {}),
                    Err(Error::Limit)
                );
            }

            #[cfg(tc_capability = $stream)]
            #[test]
            fn incremental_parser_handles_every_split_and_sticky_errors() {
                use tiny_crypto_rust::tlv::{EventKind, Frames, Progress};
                let mut frames = Frames::<2>::new();
                for split in 0..=FIELD.len() {
                    let mut stream = $encoding::stream(LIMITS, &mut frames).unwrap();
                    let mut events = 0;
                    let mut byte = 0;
                    let mut visit = |event: tiny_crypto_rust::tlv::Event<'_>| {
                        events += 1;
                        if event.kind == EventKind::Value {
                            byte = event.bytes[0];
                        }
                    };
                    stream.push(&FIELD[..split], &mut visit).unwrap();
                    assert_eq!(
                        stream.push(&FIELD[split..], &mut visit),
                        Ok(Progress::AtBoundary)
                    );
                    stream.finish().unwrap();
                    assert_eq!((events, byte), (7, 0xA5));
                }
                let mut stream = $encoding::stream(LIMITS, &mut frames).unwrap();
                assert_eq!(stream.push(&[4], |_| {}), Ok(Progress::InElement));
                assert_eq!(stream.finish(), Err(Error::Invalid));
                let mut stream = $encoding::stream(LIMITS, &mut frames).unwrap();
                assert_eq!(stream.push(&[0x1F, 0x80, 0], |_| {}), Err(Error::Invalid));
                assert_eq!(stream.push(&FIELD, |_| {}), Err(Error::Invalid));
                assert_eq!(stream.finish(), Err(Error::Invalid));
            }
        }
    };
}

suite!(
    der,
    Der,
    "tlv-header-der",
    "tlv-read-der",
    "tlv-cursor-der",
    "tlv-tree-der",
    "tlv-walk-der",
    "tlv-stream-der",
    "tlv-encode-der"
);
suite!(
    iso,
    Iso7816,
    "tlv-header-iso7816",
    "tlv-read-iso7816",
    "tlv-cursor-iso7816",
    "tlv-tree-iso7816",
    "tlv-walk-iso7816",
    "tlv-stream-iso7816",
    "tlv-encode-iso7816"
);
suite!(
    ber,
    Ber,
    "tlv-header-ber",
    "tlv-read-ber",
    "tlv-cursor-ber",
    "tlv-tree-ber",
    "tlv-walk-ber",
    "tlv-stream-ber",
    "tlv-encode-ber"
);
suite!(
    zero,
    Iso7816Zero,
    "tlv-header-iso7816-zero",
    "tlv-read-iso7816-zero",
    "tlv-cursor-iso7816-zero",
    "tlv-tree-iso7816-zero",
    "tlv-walk-iso7816-zero",
    "tlv-stream-iso7816-zero",
    "tlv-encode-iso7816-zero"
);
suite!(
    zero_ff,
    Iso7816ZeroFf,
    "tlv-header-iso7816-zero-ff",
    "tlv-read-iso7816-zero-ff",
    "tlv-cursor-iso7816-zero-ff",
    "tlv-tree-iso7816-zero-ff",
    "tlv-walk-iso7816-zero-ff",
    "tlv-stream-iso7816-zero-ff",
    "tlv-encode-iso7816-zero-ff"
);

#[cfg(tc_capability = "tlv-stream-ber")]
#[test]
fn ber_stream_split_end_of_contents_uses_callback_scope() {
    use tiny_crypto_rust::tlv::{Ber, EventKind, Frames, Progress};
    let mut frames = Frames::<1>::new();
    let mut stream = Ber::stream(LIMITS, &mut frames).unwrap();
    assert_eq!(
        stream.push(&[0x30, 0x80, 4, 0, 0], |_| {}).unwrap(),
        Progress::InElement
    );
    let mut saw_end = false;
    stream
        .push(&[0], |event| {
            assert_eq!(
                (event.offset, event.depth, event.kind),
                (4, 0, EventKind::Close)
            );
            assert_eq!(event.bytes, &[0, 0]);
            saw_end = true;
        })
        .unwrap();
    stream.finish().unwrap();
    assert!(saw_end);
}

#[cfg(tc_capability = "tlv-tree-ber")]
#[test]
fn ber_tree_keeps_eoc_in_encoding_and_stops_before_sibling() {
    use tiny_crypto_rust::tlv::{Ber, Frames};
    let field = [0x30, 0x80, 4, 2, 0, 0, 0, 0, 4, 0];
    let tree = Ber::read_tree(&field, LIMITS, &mut Frames::<1>::new()).unwrap();
    assert_eq!(tree.header().value_len(), None);
    assert_eq!(tree.encoded(), &field[..8]);
    assert_eq!(tree.value(), &field[2..6]);
}

#[cfg(tc_capability = "tlv-cursor-iso7816-zero-ff")]
#[test]
fn padded_iso_cursor_skips_only_root_padding() {
    use tiny_crypto_rust::tlv::Iso7816ZeroFf;
    let field = [0xFF, 0x30, 3, 0, 4, 0, 0xFF];
    let mut cursor = Iso7816ZeroFf::cursor(&field, LIMITS).unwrap();
    let item = cursor.next().unwrap().unwrap();
    assert!(cursor.next().is_none());
    assert_eq!(
        cursor.children(&item).unwrap().next(),
        Some(Err(Error::Invalid))
    );
}
