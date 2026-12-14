// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "gzip-decode")]

use tiny_crypto_rust::{
    gzip::{WorkBudget, Workspace},
    Error,
};

#[path = "support/c_byte_fixture.rs"]
mod c_byte_fixture;

// GZIP members produced by zlib with stored, fixed, and dynamic blocks.
const MESSAGE: &[u8] = b"decode with a bounded workspace\n";
const STORED: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x13, 0x01, 0x20, 0x00, 0xdf, 0xff, 0x64,
    0x65, 0x63, 0x6f, 0x64, 0x65, 0x20, 0x77, 0x69, 0x74, 0x68, 0x20, 0x61, 0x20, 0x62, 0x6f, 0x75,
    0x6e, 0x64, 0x65, 0x64, 0x20, 0x77, 0x6f, 0x72, 0x6b, 0x73, 0x70, 0x61, 0x63, 0x65, 0x0a, 0xb5,
    0x57, 0xa3, 0x4b, 0x20, 0x00, 0x00, 0x00,
];
const FIXED: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x13, 0x4b, 0x49, 0x4d, 0xce, 0x4f, 0x49,
    0x55, 0x28, 0xcf, 0x2c, 0xc9, 0x50, 0x48, 0x54, 0x48, 0xca, 0x2f, 0xcd, 0x4b, 0x49, 0x4d, 0x51,
    0x28, 0xcf, 0x2f, 0xca, 0x2e, 0x2e, 0x48, 0x4c, 0x4e, 0xe5, 0x02, 0x00, 0xb5, 0x57, 0xa3, 0x4b,
    0x20, 0x00, 0x00, 0x00,
];
const DYNAMIC: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x13, 0xed, 0xc9, 0x41, 0x0a, 0x80, 0x30,
    0x0c, 0x45, 0xc1, 0xbd, 0xa7, 0xc8, 0xd5, 0xda, 0xfc, 0x80, 0xa5, 0x60, 0x44, 0x2b, 0xb9, 0xbe,
    0xe7, 0x28, 0xbc, 0xd9, 0x8e, 0xc2, 0x53, 0x61, 0x35, 0xd6, 0x69, 0xcd, 0x7a, 0x7e, 0x97, 0x42,
    0x56, 0xf9, 0xcc, 0xf7, 0x6e, 0x1e, 0x87, 0x78, 0x9e, 0xe7, 0x79, 0x9e, 0xe7, 0x79, 0x9e, 0xe7,
    0x79, 0x9e, 0xdf, 0xfe, 0x7f, 0x27, 0x73, 0xc7, 0x3e, 0x00, 0x10, 0x00, 0x00,
];
const EMPTY: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

#[test]
fn decodes_all_block_types_and_concatenated_members() {
    let mut scratch = Workspace::new();
    let mut output = [0x55; 5000];
    for (member, repeat) in [(STORED, 1), (FIXED, 1), (DYNAMIC, 128), (EMPTY, 0)] {
        let mut work = WorkBudget::new(30_000);
        let decoded = scratch.decode(member, &mut output, &mut work).unwrap();
        assert_eq!(decoded, MESSAGE.repeat(repeat));
        assert!(work.remaining() < 30_000);
        assert_eq!(output[MESSAGE.len() * repeat], 0x55);
        output.fill(0x55);
    }

    let mut work = WorkBudget::new(30_000);
    let members = [STORED, EMPTY, FIXED].concat();
    let decoded = scratch.decode(&members, &mut output, &mut work).unwrap();
    assert_eq!(decoded, MESSAGE.repeat(2));
    assert_eq!(output[MESSAGE.len() * 2], 0x55);
    assert!(scratch
        .decode(EMPTY, &mut [], &mut work)
        .unwrap()
        .is_empty());
}

#[test]
fn accepts_unused_reserved_distance_entries() {
    let Some(member) = c_byte_fixture::read_bytes("gzip/dynamic_32_distances.inc") else {
        return;
    };
    let mut scratch = Workspace::new();
    let mut output = [0; 1];
    let mut work = WorkBudget::new(4096);
    assert_eq!(
        scratch.decode(&member, &mut output, &mut work).unwrap(),
        b"A"
    );
}

#[test]
fn clears_output_on_invalid_input_or_exhausted_limits() {
    let mut scratch = Workspace::new();
    let mut output = [0x55; 128];
    let mut unsupported = FIXED.to_vec();
    unsupported[2] = 7;
    let mut bad_crc = FIXED.to_vec();
    let trailer = bad_crc.len() - 8;
    bad_crc[trailer] ^= 1;
    let mut bad_size = FIXED.to_vec();
    let last = bad_size.len() - 1;
    bad_size[last] ^= 1;
    let mut trailing = FIXED.to_vec();
    trailing.push(0);
    for (input, error) in [
        (unsupported.as_slice(), Error::Unsupported),
        (bad_crc.as_slice(), Error::Invalid),
        (bad_size.as_slice(), Error::Invalid),
        (trailing.as_slice(), Error::Invalid),
        (&FIXED[..FIXED.len() - 1], Error::Invalid),
        (&[][..], Error::Invalid),
    ] {
        let mut work = WorkBudget::new(30_000);
        assert_eq!(scratch.decode(input, &mut output, &mut work), Err(error));
        assert_eq!(output, [0; 128]);
        output.fill(0x55);
    }

    let mut work = WorkBudget::new(1);
    assert_eq!(
        scratch.decode(FIXED, &mut output, &mut work),
        Err(Error::Limit)
    );
    assert_eq!(output, [0; 128]);
    let mut work = WorkBudget::new(30_000);
    output.fill(0x55);
    assert_eq!(
        scratch.decode(FIXED, &mut output[..8], &mut work),
        Err(Error::Limit)
    );
    assert_eq!(output[..8], [0; 8]);
    assert_eq!(output[8..], [0x55; 120]);
}
