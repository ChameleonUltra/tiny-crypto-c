// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "blake2")]

use tiny_crypto_rust::{
    blake2::{Blake2b, Blake2s},
    Error,
};

#[test]
fn separate_keyed_and_unkeyed_streams() {
    // Python hashlib, digest_size=16 and key=b"key" for the keyed streams.
    let mut b = Blake2b::new_keyed(16, b"key").unwrap();
    let mut s = Blake2s::new_keyed(16, b"key").unwrap();
    for part in [&b"a"[..], b"", b"bc"] {
        b.update(part).unwrap();
        s.update(part).unwrap();
    }
    let mut digest = [0; 16];
    b.finalize_into(&mut digest).unwrap();
    assert_eq!(digest, 0x2cf02ae16ac225ee731f9d359d8a1c38u128.to_be_bytes());
    s.finalize_into(&mut digest).unwrap();
    assert_eq!(digest, 0x94fdf6f35b9999920dcdcaee361ad435u128.to_be_bytes());

    let mut short = [0];
    let mut b = Blake2b::new(1).unwrap();
    let mut s = Blake2s::new(1).unwrap();
    b.update(b"abc").unwrap();
    s.update(b"abc").unwrap();
    b.finalize_into(&mut short).unwrap();
    assert_eq!(short, [0x6b]);
    s.finalize_into(&mut short).unwrap();
    assert_eq!(short, [0x0d]);
}

#[test]
fn reject_invalid_lengths_before_writing() {
    assert!(matches!(Blake2b::new(0), Err(Error::Argument)));
    assert!(matches!(Blake2s::new(33), Err(Error::Argument)));
    assert!(matches!(Blake2s::new_keyed(32, b""), Err(Error::Argument)));
    assert!(matches!(
        Blake2b::new_keyed(64, &[0; 65]),
        Err(Error::Argument)
    ));
    assert!(matches!(
        Blake2s::new_keyed(32, &[0; 33]),
        Err(Error::Argument)
    ));
    let mut sentinel = [0xa5; 32];
    assert_eq!(
        Blake2b::new(64).unwrap().finalize_into(&mut sentinel),
        Err(Error::Argument)
    );
    assert_eq!(
        Blake2s::new(16).unwrap().finalize_into(&mut sentinel),
        Err(Error::Argument)
    );
    assert_eq!(sentinel, [0xa5; 32]);
}
