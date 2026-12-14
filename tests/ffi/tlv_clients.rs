// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    ffi::*,
    tlv::{Error, Event, EventKind, ParseLimits, Profile::*, Progress, SinkError},
};

const INPUT: &[u8] = &[0x30, 4, 4, 2, b'A', b'B', 5, 0];
const LIMITS: ParseLimits = ParseLimits {
    max_input: 8,
    max_value: 4,
    max_elements: 3,
    max_depth: 2,
    work: 0,
};

#[derive(Default)]
struct Visits {
    headers: Vec<(usize, usize, u32, Option<usize>)>,
    values: Vec<u8>,
    closes: Vec<(usize, usize)>,
}

impl Visits {
    fn visit(&mut self, event: Event<'_>) -> Result<(), SinkError> {
        let start = event.offset;
        assert_eq!(event.bytes, &INPUT[start..start + event.bytes.len()]);
        match event.kind {
            EventKind::Begin(header) => {
                assert_eq!(header.encoded, event.bytes);
                self.headers
                    .push((start, event.depth, header.number, header.value_len));
            }
            EventKind::Value => self.values.extend_from_slice(event.bytes),
            EventKind::Close => self.closes.push((start, event.depth)),
        }
        Ok(())
    }

    fn check(&self) {
        assert_eq!(
            self.headers,
            [(0, 0, 16, Some(4)), (2, 1, 4, Some(2)), (6, 0, 5, Some(0))]
        );
        assert_eq!(self.values, b"AB");
        assert_eq!(self.closes, [(6, 1), (6, 0), (8, 0)]);
    }
}

pub fn check(mode: &str) {
    let unsupported = Error(TC_FFI_UNSUPPORTED);
    assert_eq!(super::tlv::Stream::workspace_size() > 0, mode == "full");
    for profile in [Der, Ber, Iso7816, Iso7816PadZero, Iso7816PadZeroFf] {
        let mut cursor = profile.cursor(INPUT, LIMITS);
        if mode == "disabled" || (mode == "enabled" && profile == Ber) {
            assert_eq!(cursor.next(), Some(Err(unsupported)));
            assert_eq!(cursor.next(), None);
            assert_eq!(
                profile.children(&INPUT[..6], LIMITS).next(),
                Some(Err(unsupported))
            );
            assert_eq!(profile.walk(INPUT, LIMITS, |_| Ok(())), Err(unsupported));
            assert_eq!(profile.validate(INPUT, LIMITS), Err(unsupported));
        } else {
            let first = cursor.next().unwrap().unwrap();
            assert_eq!(first.encoded.as_ptr(), INPUT.as_ptr());
            assert_eq!(first.value, &INPUT[2..6]);
            let mut children = profile.children(first.encoded, LIMITS);
            let child = children.next().unwrap().unwrap();
            assert_eq!(child.value, b"AB");
            assert_eq!(child.encoded.as_ptr(), INPUT[2..].as_ptr());
            assert_eq!(children.next(), None);
            assert_eq!(cursor.next().unwrap().unwrap().encoded, &[5, 0]);
            assert_eq!(cursor.next(), None);
            assert_eq!(cursor.next(), None);
            profile.validate(INPUT, LIMITS).unwrap();
            let mut visits = Visits::default();
            profile
                .walk(INPUT, LIMITS, |event| visits.visit(event))
                .unwrap();
            visits.check();
        }
        if mode != "full" {
            assert_eq!(profile.stream(LIMITS).err(), Some(unsupported));
            continue;
        }
        for width in 1..=INPUT.len() {
            let mut stream = profile.stream(LIMITS).unwrap();
            let mut visits = Visits::default();
            for (i, chunk) in INPUT.chunks(width).enumerate() {
                let progress = stream.push(chunk, |event| visits.visit(event)).unwrap();
                let end = (i * width) + chunk.len();
                assert_eq!(
                    progress,
                    if matches!(end, 6 | 8) {
                        Progress::AtBoundary
                    } else {
                        Progress::InElement
                    }
                );
            }
            stream.finish().unwrap();
            visits.check();
        }
    }
    if mode == "disabled" {
        return;
    }

    let padded = [0, 0xff, 4, 1, 0, 0, 5, 0];
    let roots = Iso7816PadZeroFf
        .cursor(&padded, LIMITS)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(roots.len(), 2);
    assert_eq!(roots[0].value, &[0]);
    assert_eq!(roots[1].encoded, &[5, 0]);
    assert_eq!(
        Iso7816PadZeroFf
            .children(&[0x30, 3, 0, 5, 0], LIMITS)
            .next(),
        Some(Err(Error(TC_FFI_INVALID)))
    );
    for invalid_parent in [&INPUT[2..6], INPUT] {
        assert_eq!(
            Der.children(invalid_parent, LIMITS).next(),
            Some(Err(Error(TC_FFI_ARGUMENT)))
        );
    }
    let mut truncated = Der.cursor(&INPUT[..7], LIMITS);
    assert_eq!(truncated.next().unwrap().unwrap().encoded, &INPUT[..6]);
    assert_eq!(truncated.next(), Some(Err(Error(TC_FFI_MORE))));
    assert_eq!(truncated.next(), None);
    let tight = ParseLimits {
        max_elements: 1,
        ..LIMITS
    };
    let mut limited = Der.cursor(INPUT, tight);
    assert!(limited.next().unwrap().is_ok());
    assert_eq!(limited.next(), Some(Err(Error(TC_FFI_LIMIT))));
    assert_eq!(Der.validate(INPUT, tight), Err(Error(TC_FFI_LIMIT)));
    assert_eq!(
        Der.validate(&INPUT[..7], LIMITS),
        Err(Error(TC_FFI_INVALID))
    );
    let mut calls = 0;
    assert_eq!(
        Der.walk(INPUT, LIMITS, |_| {
            calls += 1;
            Err(SinkError)
        }),
        Err(Error(TC_FFI_SINK_ERROR))
    );
    assert_eq!(calls, 1);
    if matches!(mode, "card" | "full") {
        let ber = [0x30, 0x80, 4, 2, b'A', b'B', 0, 0];
        let mut eoc = false;
        Ber.walk(&ber, LIMITS, |event| {
            if event.depth == 0 {
                match event.kind {
                    EventKind::Begin(header) => assert_eq!(header.value_len, None),
                    EventKind::Close => eoc = event.bytes == [0, 0],
                    _ => unreachable!(),
                }
            }
            Ok(())
        })
        .unwrap();
        assert!(eoc);
    }
    if mode == "full" {
        let mut partial = Der.stream(LIMITS).unwrap();
        assert_eq!(
            partial.push(&INPUT[..7], |_| Ok(())),
            Ok(Progress::InElement)
        );
        assert_eq!(partial.finish(), Err(Error(TC_FFI_INVALID)));

        let mut rejected = Der.stream(LIMITS).unwrap();
        assert_eq!(
            rejected.push(INPUT, |_| Err(SinkError)),
            Err(Error(TC_FFI_SINK_ERROR))
        );
        assert_eq!(
            rejected.push(&[], |_| unreachable!()),
            Err(Error(TC_FFI_SINK_ERROR))
        );
        assert_eq!(rejected.finish(), Err(Error(TC_FFI_SINK_ERROR)));

        #[cfg(panic = "unwind")]
        {
            use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
            let mut aborted = Der.stream(LIMITS).unwrap();
            let panic = catch_unwind(AssertUnwindSafe(|| {
                aborted.push(INPUT, |_| resume_unwind(Box::new(42usize)))
            }))
            .unwrap_err();
            assert_eq!(panic.downcast_ref::<usize>(), Some(&42));
            assert_eq!(aborted.finish(), Err(Error(TC_FFI_SINK_ERROR)));
        }
    }
}
