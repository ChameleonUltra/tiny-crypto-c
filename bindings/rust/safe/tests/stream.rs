// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_capability = "chacha20", tc_capability = "salsa20"))]

use tiny_crypto_rust::{stream, Error};

#[cfg(tc_capability = "chacha20")]
#[test]
fn chacha20_resumes_at_a_byte_offset() {
    // RFC 8439 section 2.3.2.
    let key = core::array::from_fn(|i| i as u8);
    let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let mut cipher = stream::ChaCha20::new(&key, &nonce, 1).unwrap();
    let mut data = [0; 65];
    cipher.apply_keystream(&mut data[..63]).unwrap();
    cipher.apply_keystream(&mut data[63..]).unwrap();
    assert_eq!(&data[..4], &[0x10, 0xf1, 0xe7, 0xe4]);
    assert_eq!(&data[60..64], &[0xa2, 0x50, 0x3c, 0x4e]);
    stream::ChaCha20::new(&key, &nonce, 1)
        .unwrap()
        .apply_keystream(&mut data)
        .unwrap();
    assert_eq!(data, [0; 65]);

    let mut last = stream::ChaCha20::new(&key, &nonce, u32::MAX).unwrap();
    assert_eq!(last.apply_keystream(&mut data), Err(Error::Limit));
    assert_eq!(data, [0; 65]);
    last.apply_keystream(&mut data[..64]).unwrap();
    assert_eq!(last.apply_keystream(&mut data[64..]), Err(Error::Limit));
    last.apply_keystream(&mut []).unwrap();
}

#[cfg(tc_capability = "salsa20")]
#[test]
fn salsa20_honors_a_full_width_counter() {
    // Bernstein, Salsa20 specification section 9, 32-byte key.
    let key = core::array::from_fn(|i| if i < 16 { i as u8 + 1 } else { i as u8 + 185 });
    let nonce = core::array::from_fn(|i| i as u8 + 101);
    let mut data = [0; 64];
    let mut cipher = stream::Salsa20::new(&key, &nonce, 0x7473_7271_706f_6e6d).unwrap();
    cipher.apply_keystream(&mut data).unwrap();
    assert_eq!(&data[..4], &[0x45, 0x25, 0x44, 0x27]);
    assert_eq!(&data[60..], &[0xea, 0x67, 0xf6, 0x4a]);

    let mut last = stream::Salsa20::new(&key, &nonce, u64::MAX).unwrap();
    last.apply_keystream(&mut data[..1]).unwrap();
    let saved = data;
    assert_eq!(last.apply_keystream(&mut data), Err(Error::Limit));
    assert_eq!(data, saved);
    last.apply_keystream(&mut data[1..]).unwrap();
    assert_eq!(last.apply_keystream(&mut data[..1]), Err(Error::Limit));
    last.apply_keystream(&mut []).unwrap();
}
