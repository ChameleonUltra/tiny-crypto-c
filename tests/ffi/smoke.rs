// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

#[path = "../../bindings/rust/host.rs"]
pub mod host;
use host::*;

mod crl_prepare_clients;
mod crypto_clients;
mod cvc_clients;
mod hash_clients;
mod mac_clients;
mod osdp_clients;
mod path_clients;
#[path = "piv_objects.rs"]
mod piv_object_clients;
mod piv_proof_clients;
mod scp_aes_clients;
mod tdea_clients;
mod tlv_clients;
mod x509_check_clients;
mod x509_extension_clients;

use ffi::*;
use std::path::Path;

include!("exports.rs");

fn decode_hex(value: &str) -> Vec<u8> {
    assert!(value.len() % 2 == 0 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn check_digest(enabled: bool) {
    let input = b"abc";
    let mut output = [0xa5; 32];
    let digest = |out: &mut [u8]| unsafe {
        TC_FFI_digest(
            TC_FFI_SHA256,
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    let size = unsafe { TC_FFI_digest_size(TC_FFI_SHA256) };
    if !enabled {
        assert_eq!(size, 0);
        assert_eq!(digest(&mut output), TC_FFI_UNSUPPORTED);
        assert_eq!(output, [0xa5; 32]);
        return;
    }

    assert_eq!(size, output.len());
    assert_eq!(digest(&mut output[..size - 1]), TC_FFI_LIMIT);
    assert_eq!(output, [0xa5; 32]);
    assert_eq!(digest(&mut output), TC_FFI_OK);
    assert_eq!(output.as_slice(), decode_hex(SHA256_ABC));
}

fn check_blake2(full: bool) {
    for (algorithm, expected) in [
        (TC_FFI_BLAKE2B, "2cf02ae16ac225ee731f9d359d8a1c38"),
        (TC_FFI_BLAKE2S, "94fdf6f35b9999920dcdcaee361ad435"),
    ] {
        let size = unsafe { TC_FFI_blake2_workspace_size(algorithm) };
        assert_eq!(size != 0, full);
        let init = |scratch: &TC_FFI_workspace| unsafe {
            TC_FFI_blake2_init(algorithm, 16, b"key".as_ptr(), 3, scratch)
        };
        if !full {
            check_unavailable_init(init);
            continue;
        }
        let mut storage = vec![0xa5u8; size + 1];
        let data = storage.as_mut_ptr().wrapping_add(1);
        let mut scratch = TC_FFI_workspace {
            data: data.cast(),
            capacity: size - 1,
        };
        let mut output = [0xa5u8; 17];
        assert_eq!(init(&scratch), TC_FFI_LIMIT);
        scratch.capacity = size;
        assert_eq!(init(&scratch), TC_FFI_OK);
        unsafe {
            assert_eq!(
                TC_FFI_blake2_init(algorithm, 16, data, 3, &scratch),
                TC_FFI_ARGUMENT
            );
            assert_eq!(
                TC_FFI_blake2_init(algorithm, usize::MAX, std::ptr::null(), 0, &scratch),
                TC_FFI_ARGUMENT
            );
            assert_eq!(
                TC_FFI_mac_stream_update(&scratch, b"abc".as_ptr(), 3),
                TC_FFI_ARGUMENT
            );
            assert_eq!(TC_FFI_hash_update(&scratch, b"abc".as_ptr(), 3), TC_FFI_OK);
            assert_eq!(TC_FFI_hash_final(&scratch, data, 16), TC_FFI_ARGUMENT);
            assert_eq!(
                TC_FFI_hash_final(&scratch, output.as_mut_ptr(), 15),
                TC_FFI_LIMIT
            );
            assert_eq!(output, [0xa5; 17]);
            assert_eq!(
                TC_FFI_hash_final(&scratch, output.as_mut_ptr(), 17),
                TC_FFI_OK
            );
            assert_eq!(&output[..16], decode_hex(expected));
            assert_eq!(output[16], 0xa5);
            assert_eq!(storage[0], 0xa5);
            assert!(storage[1..].iter().all(|&n| n == 0));
            assert_eq!(
                TC_FFI_hash_update(&scratch, b"abc".as_ptr(), 3),
                TC_FFI_ARGUMENT
            );
            assert_eq!(init(&scratch), TC_FFI_OK);
            assert_eq!(TC_FFI_hash_clear(&scratch), TC_FFI_OK);
            assert!(storage[1..].iter().all(|&n| n == 0));
        }
    }
}

fn check_hashes(mode: &str) {
    let cases = [
        (TC_FFI_MD5, "900150983cd24fb0d6963f7d28e17f72"),
        (TC_FFI_SHA1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            TC_FFI_SHA224,
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        ),
        (TC_FFI_SHA256, SHA256_ABC),
        (
            TC_FFI_SHA384,
            concat!(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163",
                "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            ),
        ),
        (
            TC_FFI_SHA512,
            concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            ),
        ),
        (u32::MAX, ""),
    ];
    for (algorithm, abc) in cases {
        let supported = !abc.is_empty()
            && (mode == "full" || (mode == "enabled" && algorithm == TC_FFI_SHA256));
        let digest = unsafe { TC_FFI_hash_size(algorithm) };
        let size = unsafe { TC_FFI_hash_workspace_size(algorithm) };
        if supported {
            assert_eq!(digest, abc.len() / 2, "algorithm {algorithm}");
            assert!(size > 0);
            check_hash_stream(algorithm, size, &decode_hex(abc));
        } else {
            assert_eq!((digest, size), (0, 0), "algorithm {algorithm}");
            check_unavailable_init(|scratch| unsafe { TC_FFI_hash_init(algorithm, scratch) });
        }
    }
}

fn check_hash_stream(algorithm: u32, size: usize, expected: &[u8]) {
    use std::ptr::{null, null_mut};

    // Exercise a byte-aligned address with sentinels on both sides.
    let len = expected.len();
    let capacity = size.max(len) + 7;
    let mut storage = vec![0xa5u8; capacity + 2];
    let data = storage.as_mut_ptr().wrapping_add(1);
    let mut scratch = TC_FFI_workspace {
        data: data.cast(),
        capacity: size - 1,
    };
    let mut digest = [0xa5u8; 65];
    // Deliberate overlaps stay inside the allocation. No Rust references to
    // its contents are live during the native calls.
    unsafe {
        assert_eq!(TC_FFI_hash_init(algorithm, null()), TC_FFI_ARGUMENT);
        assert_eq!(TC_FFI_hash_update(null(), null(), 0), TC_FFI_ARGUMENT);
        assert_eq!(
            TC_FFI_hash_final(null(), digest.as_mut_ptr(), len),
            TC_FFI_ARGUMENT
        );
        assert_eq!(TC_FFI_hash_clear(null()), TC_FFI_ARGUMENT);
        assert_eq!(TC_FFI_hash_init(algorithm, &scratch), TC_FFI_LIMIT);
        assert!(storage.iter().all(|&byte| byte == 0xa5));
        scratch.capacity = size;
        assert_eq!(TC_FFI_hash_init(algorithm, &scratch), TC_FFI_OK);
        let discarded = [0x42; 129];
        assert_eq!(
            TC_FFI_hash_update(&scratch, discarded.as_ptr(), discarded.len()),
            TC_FFI_OK
        );
        // Reinitialization replaces a live stream, including any buffered tail.
        assert_eq!(TC_FFI_hash_init(algorithm, &scratch), TC_FFI_OK);
        assert_eq!(TC_FFI_hash_update(&scratch, b"a".as_ptr(), 1), TC_FFI_OK);
        assert_eq!(TC_FFI_hash_update(&scratch, null(), 0), TC_FFI_OK);
        assert_eq!(TC_FFI_hash_update(&scratch, null(), 1), TC_FFI_ARGUMENT);
        assert_eq!(TC_FFI_hash_update(&scratch, data, 1), TC_FFI_ARGUMENT);
        let descriptor = std::ptr::from_ref(&scratch).cast();
        assert_eq!(TC_FFI_hash_update(&scratch, descriptor, 1), TC_FFI_ARGUMENT);
        assert_eq!(TC_FFI_hash_update(&scratch, b"bc".as_ptr(), 2), TC_FFI_OK);
        assert_eq!(
            TC_FFI_hash_final(&scratch, null_mut(), len),
            TC_FFI_ARGUMENT
        );
        assert_eq!(TC_FFI_hash_final(&scratch, data, len), TC_FFI_ARGUMENT);
        assert_eq!(
            TC_FFI_hash_final(&scratch, digest.as_mut_ptr(), len - 1),
            TC_FFI_LIMIT
        );
        assert_eq!(digest, [0xa5; 65]);

        // All preflight failures above leave the same stream available for retry.
        assert_eq!(
            TC_FFI_hash_final(&scratch, digest.as_mut_ptr(), digest.len()),
            TC_FFI_OK
        );
        assert_eq!(&digest[..len], expected);
        assert!(digest[len..].iter().all(|&byte| byte == 0xa5));
        assert_eq!(storage[0], 0xa5);
        assert!(storage[1..=size].iter().all(|&byte| byte == 0));
        assert!(storage[size + 1..].iter().all(|&byte| byte == 0xa5));
        assert_eq!(
            TC_FFI_hash_update(&scratch, b"x".as_ptr(), 1),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_hash_final(&scratch, digest.as_mut_ptr(), len),
            TC_FFI_ARGUMENT
        );
        assert_eq!(&digest[..len], expected);

        // Clearing also covers the unused sentinel bytes in a larger workspace.
        scratch.capacity = capacity;
        assert_eq!(TC_FFI_hash_clear(&scratch), TC_FFI_OK);
        assert!(storage[1..=capacity].iter().all(|&byte| byte == 0));
        assert_eq!(TC_FFI_hash_init(algorithm, &scratch), TC_FFI_OK);
        assert_eq!(TC_FFI_hash_update(&scratch, b"x".as_ptr(), 1), TC_FFI_OK);
        assert_eq!(TC_FFI_hash_clear(&scratch), TC_FFI_OK);
        assert!(storage[1..=capacity].iter().all(|&byte| byte == 0));
        assert_eq!(TC_FFI_hash_clear(&scratch), TC_FFI_OK);
        assert_eq!(
            TC_FFI_hash_update(&scratch, b"x".as_ptr(), 1),
            TC_FFI_ARGUMENT
        );
        assert_eq!(storage[0], 0xa5);
        assert_eq!(storage[capacity + 1], 0xa5);
    }
}

fn check_gcm_stream(full: bool) {
    use gcm::{Error, GcmSealer};
    let key = [0; 16];
    let iv = [0; 12];
    let size = unsafe { TC_FFI_gcm_workspace_size(key.len()) };
    let stream = GcmSealer::new(&key, &iv, 16);
    assert_eq!(GcmSealer::is_available(key.len()), full);
    let bytes = |data: &[u8]| TC_FFI_bytes {
        data: data.as_ptr(),
        length: data.len(),
    };
    let init = |ws: &TC_FFI_workspace| unsafe {
        TC_FFI_gcm_init(TC_FFI_AEAD_DEFAULT, bytes(&key), bytes(&iv), 16, ws)
    };
    if !full {
        assert_eq!(size, 0);
        assert_eq!(stream.err(), Some(Error(TC_FFI_UNSUPPORTED)));
        check_unavailable_init(init);
        return;
    }
    let mut sealer = stream.unwrap();
    sealer.update_aad(&[]).unwrap();
    let mut data = [0; 16];
    sealer.update(&mut data[..5]).unwrap();
    sealer.update(&mut data[5..]).unwrap();
    assert_eq!(
        data.as_slice(),
        decode_hex("0388dace60b6a392f328c2b971b2fe78")
    );
    assert_eq!(
        sealer.finish().unwrap(),
        decode_hex("ab6e47d42cec13bdf53a67b21257bddf")
    );
    assert_eq!(
        GcmSealer::new(&key, &iv, 8).err(),
        Some(Error(TC_FFI_ARGUMENT))
    );
    let short = GcmSealer::with_short_tag(&key, &[1; 12], 8).unwrap();
    assert_eq!(short.finish().unwrap().len(), 8);

    // Exercise the raw ABI on an unaligned workspace and retain the extra guard bytes.
    let mut arena = vec![0xa5u8; size + 2];
    let mut ws = TC_FFI_workspace {
        data: arena[1..].as_mut_ptr().cast(),
        capacity: size - 1,
    };
    assert_eq!(init(&ws), TC_FFI_LIMIT);
    ws.capacity = size;
    assert_eq!(init(&ws), TC_FFI_OK);
    let alias = ws.data.cast::<u8>();
    let mut tag = [0xa5; 16];
    unsafe {
        let inside = TC_FFI_bytes {
            data: alias,
            length: key.len(),
        };
        assert_eq!(
            TC_FFI_gcm_init(TC_FFI_AEAD_DEFAULT, inside, bytes(&iv), 16, &ws),
            TC_FFI_ARGUMENT
        );
        assert_eq!(TC_FFI_gcm_update(&ws, alias, 1), TC_FFI_ARGUMENT);
        assert_eq!(TC_FFI_gcm_aad_update(&ws, alias, 1), TC_FFI_ARGUMENT);
        assert_eq!(TC_FFI_gcm_finish(&ws, alias, 16), TC_FFI_ARGUMENT);
        assert_eq!(
            TC_FFI_cipher_update(&ws, tag.as_mut_ptr(), 16),
            TC_FFI_ARGUMENT
        );
        assert_ne!(TC_FFI_hash_update(&ws, tag.as_ptr(), 16), TC_FFI_OK);
        assert_eq!(TC_FFI_gcm_finish(&ws, tag.as_mut_ptr(), 15), TC_FFI_LIMIT);
        assert_eq!(tag, [0xa5; 16]);
        assert_eq!(TC_FFI_gcm_finish(&ws, tag.as_mut_ptr(), 16), TC_FFI_OK);
        assert_eq!(
            tag.as_slice(),
            decode_hex("58e2fccefa7e3061367f1d57a4e7455a")
        );
        assert!(arena[1..=size].iter().all(|b| *b == 0));
        assert_eq!(
            TC_FFI_gcm_update(&ws, tag.as_mut_ptr(), 16),
            TC_FFI_ARGUMENT
        );
        assert_eq!(init(&ws), TC_FFI_OK);
        assert_eq!(
            TC_FFI_gcm_init(2, bytes(&key), bytes(&iv), 16, &ws),
            TC_FFI_ARGUMENT
        );
        assert!(arena[1..=size].iter().all(|b| *b == 0));
        assert_eq!(TC_FFI_hash_init(TC_FFI_SHA256, &ws), TC_FFI_OK);
        assert_eq!(
            TC_FFI_gcm_update(&ws, tag.as_mut_ptr(), 16),
            TC_FFI_ARGUMENT
        );
        assert_eq!(TC_FFI_hash_clear(&ws), TC_FFI_OK);
        assert_eq!(init(&ws), TC_FFI_OK);
        assert_eq!(TC_FFI_gcm_clear(&ws), TC_FFI_OK);
    }
    assert!(arena[1..=size].iter().all(|b| *b == 0));
    assert_eq!((arena[0], arena[size + 1]), (0xa5, 0xa5));
}

fn check_stream_ciphers(full: bool) {
    use stream_cipher::{Algorithm, Error, StreamCipher};
    for (algorithm, nonce_length, last) in [
        (Algorithm::ChaCha20, 12, u32::MAX as u64),
        (Algorithm::Salsa20, 8, u64::MAX),
    ] {
        let key = [0u8; 32];
        let nonce = vec![0u8; nonce_length];
        let stream = StreamCipher::new(algorithm, &key, &nonce, last);
        let id = algorithm as u32;
        let size = unsafe { TC_FFI_stream_cipher_workspace_size(id) };
        assert_eq!(StreamCipher::is_available(algorithm), full);
        let bytes = |input: &[u8]| TC_FFI_bytes {
            data: input.as_ptr(),
            length: input.len(),
        };
        let init = |workspace: &TC_FFI_workspace| unsafe {
            TC_FFI_stream_cipher_init(id, bytes(&key), bytes(&nonce), last, workspace)
        };
        if !full {
            assert_eq!(size, 0);
            assert_eq!(stream.err(), Some(Error(TC_FFI_UNSUPPORTED)));
            check_unavailable_init(init);
            continue;
        }
        let mut cipher = stream.unwrap();
        let mut data = [0u8; 65];
        assert_eq!(cipher.apply_keystream(&mut data), Err(Error(TC_FFI_LIMIT)));
        assert_eq!(data, [0; 65]);
        cipher.apply_keystream(&mut data[..64]).unwrap();
        assert_ne!(&data[..64], &[0; 64]);
        assert_eq!(
            cipher.apply_keystream(&mut data[64..]),
            Err(Error(TC_FFI_LIMIT))
        );

        // Unaligned storage and a larger-than-required workspace with guard bytes.
        let mut storage = vec![0xa5u8; size + 9];
        let ptr = storage.as_mut_ptr().wrapping_add(1);
        let mut ws = TC_FFI_workspace {
            data: ptr.cast(),
            capacity: size - 1,
        };
        assert_eq!(init(&ws), TC_FFI_LIMIT);
        assert!(storage.iter().all(|b| *b == 0xa5));
        ws.capacity = size + 7;
        assert_eq!(init(&ws), TC_FFI_OK);
        unsafe {
            let alias = TC_FFI_bytes {
                data: ptr,
                length: key.len(),
            };
            assert_eq!(
                TC_FFI_stream_cipher_init(id, alias, bytes(&nonce), last, &ws),
                TC_FFI_ARGUMENT
            );
            assert_eq!(TC_FFI_cipher_update(&ws, ptr, 1), TC_FFI_ARGUMENT);
            assert_eq!(
                TC_FFI_cipher_set_iv(&ws, nonce.as_ptr(), nonce.len()),
                TC_FFI_ARGUMENT
            );
            assert_eq!(
                TC_FFI_cipher_update_bits(&ws, data.as_mut_ptr(), 1, 1),
                TC_FFI_ARGUMENT
            );
            assert_eq!(TC_FFI_cipher_update(&ws, data.as_mut_ptr(), 64), TC_FFI_OK);
            assert_eq!(data, [0; 65]);
            assert_eq!(
                TC_FFI_stream_cipher_init(id, bytes(&key[1..]), bytes(&nonce), last, &ws),
                TC_FFI_ARGUMENT
            );
            assert!(storage[1..=ws.capacity].iter().all(|b| *b == 0));
            assert_eq!(init(&ws), TC_FFI_OK);
            assert_eq!(TC_FFI_cipher_clear(&ws), TC_FFI_OK);
            assert!(storage[1..=ws.capacity].iter().all(|b| *b == 0));
            assert_eq!((storage[0], storage[ws.capacity + 1]), (0xa5, 0xa5));
            assert_eq!(
                TC_FFI_cipher_update(&ws, data.as_mut_ptr(), 1),
                TC_FFI_ARGUMENT
            );
        }
    }
}

fn check_cipher(profile: &str) {
    // SP 800-38A Appendix F, then the one-bit DES case from edge_cases.json.
    let check =
        |mode, key: &[u8], iv: &[u8], text: &mut [u8], bits, expected: &[u8], enabled: bool| {
            let size = unsafe { TC_FFI_cipher_workspace_size(mode, TC_FFI_ENCRYPT, key.len()) };
            assert_eq!(size != 0, enabled);
            let mut storage = vec![0xa5u8; size];
            let ws = TC_FFI_workspace {
                data: storage.as_mut_ptr().cast(),
                capacity: size,
            };
            // The descriptor, key, IV, mutable text and private storage are disjoint.
            unsafe {
                let result = TC_FFI_cipher_init(mode, TC_FFI_ENCRYPT, key.as_ptr(), key.len(), &ws);
                if !enabled {
                    assert_eq!(result, TC_FFI_UNSUPPORTED);
                    return;
                }
                assert_eq!(result, TC_FFI_OK);
                if !iv.is_empty() {
                    assert_eq!(TC_FFI_cipher_set_iv(&ws, iv.as_ptr(), iv.len()), TC_FFI_OK);
                }
                let data = text.as_mut_ptr();
                if iv.is_empty() {
                    assert_eq!(TC_FFI_cipher_update(&ws, data, text.len()), TC_FFI_OK);
                } else if bits == 0 {
                    assert_eq!(TC_FFI_cipher_update(&ws, data, 3), TC_FFI_OK);
                    assert_eq!(
                        TC_FFI_cipher_update(&ws, data.add(3), text.len() - 3),
                        TC_FFI_OK
                    );
                } else {
                    assert_eq!(
                        TC_FFI_cipher_update_bits(&ws, data, text.len(), bits),
                        TC_FFI_OK
                    );
                }
                assert_eq!(text, expected);
                assert_eq!(TC_FFI_cipher_clear(&ws), TC_FFI_OK);
                assert!(storage.iter().all(|&byte| byte == 0));
            }
        };
    let key = decode_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let message = decode_hex("6bc1bee22e409f96e93d7e117393172a");
    let block = decode_hex("3ad77bb40d7a3660a89ecaf32466ef97");
    for (mode, enabled) in [
        (TC_FFI_AES_ECB, profile == "full"),
        (TC_FFI_AES_DYNAMIC_BLOCK, profile != "disabled"),
    ] {
        check(mode, &key, &[], &mut message.clone(), 0, &block, enabled);
    }
    check(
        TC_FFI_AES_CTR,
        &key,
        &decode_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
        &mut message.clone(),
        0,
        &decode_hex("874d6191b620e3261bef6864990db6ce"),
        profile != "disabled",
    );
    check(
        TC_FFI_DES_CFB1,
        &decode_hex("0123456789abcdef"),
        &[0; 8],
        &mut [0xa5, 0xc3],
        1,
        &[0x25, 0xc3],
        profile == "full",
    );
}

fn check_aead<const N: usize>(mode: &str, algorithm: u32, policy: u32) {
    let key = [N as u8; 16];
    let nonce = [algorithm as u8; 12];
    let mut block = [0xa5; 16];
    let mut tag = [0u8; N];
    let supported = u32::from(mode == "full");
    assert_eq!(
        unsafe { TC_FFI_aead_can_open(algorithm, key.len()) },
        supported
    );
    assert_eq!(
        unsafe { TC_FFI_aead_can_seal(algorithm, key.len()) },
        supported
    );
    if supported == 0 {
        return;
    }
    // The native contract permits exact in-place text aliasing.
    let seal = |block: &mut [u8], tag: &mut [u8], capacity| unsafe {
        let text = block.as_mut_ptr();
        TC_FFI_aead_seal(
            algorithm,
            policy,
            key.as_ptr(),
            key.len(),
            nonce.as_ptr(),
            nonce.len(),
            std::ptr::null(),
            0,
            text,
            block.len(),
            text,
            capacity,
            tag.as_mut_ptr(),
            tag.len(),
        )
    };
    assert_eq!(seal(&mut block, &mut tag, 15), TC_FFI_LIMIT);
    assert_eq!(block, [0xa5; 16]);
    assert_eq!(tag, [0; N]);
    assert_eq!(seal(&mut block, &mut tag, 16), TC_FFI_OK);
    let open = |block: &mut [u8], tag: &[u8]| unsafe {
        let text = block.as_mut_ptr();
        TC_FFI_aead_open(
            algorithm,
            policy,
            key.as_ptr(),
            key.len(),
            nonce.as_ptr(),
            nonce.len(),
            std::ptr::null(),
            0,
            text,
            block.len(),
            tag.as_ptr(),
            tag.len(),
            text,
            block.len(),
        )
    };
    let mut valid = block;
    assert_eq!(open(&mut valid, &tag), TC_FFI_OK);
    assert_eq!(valid, [0xa5; 16]);
    tag[0] ^= 1;
    assert_eq!(open(&mut block, &tag), TC_FFI_INVALID);
    assert_eq!(block, [0; 16]);
}

fn check_key_wrap(mode: &str) {
    let kek = [0u8; 16];
    for algorithm in [TC_FFI_AES_KW, TC_FFI_AES_KWP] {
        for length in [0, 15, 17, 31, 33, usize::MAX] {
            assert_eq!(unsafe { TC_FFI_key_can_wrap(algorithm, length) }, 0);
            assert_eq!(unsafe { TC_FFI_key_can_unwrap(algorithm, length) }, 0);
        }
        assert_eq!(
            unsafe { TC_FFI_key_can_wrap(algorithm, 16) },
            u32::from(mode == "full")
        );
        assert_eq!(
            unsafe { TC_FFI_key_can_unwrap(algorithm, 16) },
            u32::from(mode == "full")
        );
        assert_eq!(unsafe { TC_FFI_key_wrap_size(algorithm, usize::MAX) }, 0);
        assert_eq!(unsafe { TC_FFI_key_unwrap_size(algorithm, 7) }, 0);
        if mode != "full" {
            continue;
        }
        let mut block = [0xa5u8; 24];
        let data = block.as_mut_ptr();
        let wrap = |capacity| unsafe {
            TC_FFI_key_wrap(algorithm, kek.as_ptr(), kek.len(), data, 16, data, capacity)
        };
        assert_eq!(wrap(23), TC_FFI_LIMIT);
        assert_eq!(block, [0xa5; 24]);
        assert_eq!(wrap(24), TC_FFI_OK);
        block[0] ^= 1;
        let mut written = usize::MAX;
        let result = unsafe {
            TC_FFI_key_unwrap(
                algorithm,
                kek.as_ptr(),
                kek.len(),
                data,
                24,
                data,
                16,
                &mut written,
            )
        };
        assert_eq!(result, TC_FFI_INVALID);
        assert_eq!(written, usize::MAX);
        assert_eq!(block[..16], [0; 16]);
    }
}

fn check_an10922(full: bool) {
    let key = decode_hex("00112233445566778899aabbccddeeff0102030405060708");
    let input = decode_hex("04782e21801d803042f54e585020416275");
    for (algorithm, length, expected) in [
        (
            TC_FFI_AN10922_AES128,
            17,
            "a8dd63a3b89d54b37ca802473fda9175",
        ),
        (
            TC_FFI_AN10922_TDEA_2KEY,
            15,
            "16f9587d9e8910c96b9648d006107dd7",
        ),
        (
            TC_FFI_AN10922_TDEA_3KEY,
            13,
            "2e0dd03774d3fa9b5705ab0bda91ca0b55b8e07fcdbf10ec",
        ),
    ] {
        let expected = decode_hex(expected);
        let size = expected.len();
        assert_eq!(
            unsafe { TC_FFI_an10922_size(algorithm) },
            if full { size } else { 0 }
        );
        let derive = |out: &mut [u8]| {
            // SAFETY: Inputs are live prefixes and disjoint from the writable output.
            let master = &key[..size];
            let data = &input[..length];
            unsafe {
                TC_FFI_an10922_diversify(
                    algorithm,
                    master.as_ptr(),
                    master.len(),
                    data.as_ptr(),
                    data.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            }
        };
        let mut output = [0xa5; 25];
        if full {
            assert_eq!(derive(&mut output[..size - 1]), TC_FFI_LIMIT);
            assert_eq!(output, [0xa5; 25]);
            assert_eq!(derive(&mut output), TC_FFI_OK);
            assert_eq!(&output[..size], expected);
            assert!(output[size..].iter().all(|&byte| byte == 0xa5));
        } else {
            assert_eq!(derive(&mut output), TC_FFI_UNSUPPORTED);
            assert_eq!(output, [0xa5; 25]);
        }
    }
}

fn check_pbkdf2(full: bool) {
    use std::ptr::null;
    let mut result = [0xa5; 8];
    let algorithm = TC_FFI_SHA256;
    unsafe {
        assert_eq!(TC_FFI_pbkdf2_size(algorithm), if full { 32 } else { 0 });
        assert_eq!(TC_FFI_pbkdf2_size(u32::MAX), 0);
        let ptr = result.as_mut_ptr();
        let derive = |password, length, rounds, size| {
            TC_FFI_pbkdf2_derive_bounded(
                algorithm,
                password,
                length,
                b"s\0t".as_ptr(),
                3,
                rounds,
                3,
                ptr,
                size,
            )
        };
        let invalid = if full {
            TC_FFI_ARGUMENT
        } else {
            TC_FFI_UNSUPPORTED
        };
        if full {
            assert_eq!(derive(null(), 0, 4, 8), TC_FFI_LIMIT);
        }
        assert_eq!(derive(null(), 1, 1, 8), invalid);
        assert_eq!(derive(null(), 0, 0, 8), invalid);
        assert_eq!(derive(ptr, 1, 1, 8), invalid);
        assert_eq!(derive(null(), 0, 1, 0), invalid);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(derive(null(), 0, 1, u32::MAX as usize * 32 + 1), invalid);
        assert_eq!(result, [0xa5; 8]);
        let expected = if full { TC_FFI_OK } else { TC_FFI_UNSUPPORTED };
        assert_eq!(derive(b"p\0w".as_ptr(), 3, 3, 8), expected);
        if full {
            assert_eq!(result, [0x89, 0x18, 0xe6, 0x9c, 0xef, 0xa4, 0xe5, 0xda]);
        }
    }
}

fn check_sskdf_parts(mode: &str) {
    use hashing::Algorithm::Sha256;
    use kdf::{sskdf_parts, KDF_MAX_PARTS};
    use parse::Error;

    let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
    let parts: &[&[u8]] = &[b"v", &[], b"1"];
    let mut output = [0xa5; 65];
    let mut fields = [&[][..]; KDF_MAX_PARTS + 1];
    fields[0] = b"v";
    fields[KDF_MAX_PARTS - 1] = b"1";
    if mode != "full" {
        for info in [parts, &fields[..]] {
            assert_eq!(
                sskdf_parts(Sha256, &secret, info, &mut output),
                Err(Error(TC_FFI_UNSUPPORTED))
            );
        }
        assert_eq!(output, [0xa5; 65]);
        return;
    }
    assert_eq!(
        sskdf_parts(Sha256, &secret, &fields, &mut output),
        Err(Error(TC_FFI_LIMIT))
    );
    assert_eq!(
        sskdf_parts(Sha256, &[], parts, &mut output),
        Err(Error(TC_FFI_ARGUMENT))
    );
    assert_eq!(output, [0xa5; 65]);

    // Three SHA-256 blocks over big-endian counter || secret || "v1".
    let expected = decode_hex(concat!(
        "b0f2f3c75f3d1ba73c52f0e598fac243269d1098c15e2a502ef8704dc8cd5e04",
        "82f30be9bc8d9425a567969f0d8800849bfeb79f7cbcb139742f35228612faec",
        "52",
    ));
    for info in [parts, &fields[..KDF_MAX_PARTS]] {
        output.fill(0xa5);
        sskdf_parts(Sha256, &secret, info, &mut output).unwrap();
        assert_eq!(output.as_slice(), expected);
    }
    let mut empty_info = [0; 65];
    kdf::sskdf(Sha256, &secret, &[], &mut empty_info).unwrap();
    sskdf_parts(Sha256, &secret, &[], &mut output).unwrap();
    assert_eq!(output, empty_info);
}

fn check_hkdf(mode: &str) {
    use hashing::Algorithm::Sha256;
    use kdf::{hkdf_derive_parts, hkdf_extract_parts, KDF_MAX_PARTS};
    use parse::Error;
    // RFC 5869 A.1
    let algorithm = TC_FFI_SHA256;
    let ikm = [0x0b; 22];
    let parts: &[&[u8]] = &[&ikm[..11], &[], &ikm[11..]];
    let salt = decode_hex("000102030405060708090a0b0c");
    let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
    let mut prk = [0xa5; 32];
    let mut out = [0xa5; 42];
    for operation in [TC_FFI_HKDF_EXTRACT, TC_FFI_HKDF_EXPAND, TC_FFI_HKDF_DERIVE] {
        assert_eq!(
            unsafe { TC_FFI_hkdf_size(algorithm, operation) },
            if mode == "full" { 32 } else { 0 }
        );
    }
    let extract = |prk: &mut [u8]| unsafe {
        TC_FFI_hkdf_extract(
            algorithm,
            salt.as_ptr(),
            salt.len(),
            ikm.as_ptr(),
            ikm.len(),
            prk.as_mut_ptr(),
            prk.len(),
        )
    };
    if mode != "full" {
        assert_eq!(extract(&mut prk), TC_FFI_UNSUPPORTED);
        assert_eq!(
            hkdf_extract_parts(Sha256, &salt, parts, &mut prk),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(
            hkdf_derive_parts(Sha256, &salt, parts, &info, &mut out),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(out, [0xa5; 42]);
        assert_eq!(prk, [0xa5; 32]);
        return;
    }
    assert_eq!(extract(&mut prk[..31]), TC_FFI_LIMIT);
    assert_eq!(prk, [0xa5; 32]);
    assert_eq!(extract(&mut prk), TC_FFI_OK);
    assert_eq!(
        prk.as_slice(),
        decode_hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let expected = decode_hex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
    let expand = unsafe {
        TC_FFI_hkdf_expand(
            algorithm,
            prk.as_ptr(),
            prk.len(),
            info.as_ptr(),
            info.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert_eq!(expand, TC_FFI_OK);
    assert_eq!(out.as_slice(), expected);
    out.fill(0);
    let derive = unsafe {
        TC_FFI_hkdf_derive(
            algorithm,
            salt.as_ptr(),
            salt.len(),
            ikm.as_ptr(),
            ikm.len(),
            info.as_ptr(),
            info.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert_eq!(derive, TC_FFI_OK);
    assert_eq!(out.as_slice(), expected);
    let mut material = [0xa5; 33];
    assert_eq!(
        hkdf_extract_parts(Sha256, &salt, parts, &mut material[..31]),
        Err(Error(TC_FFI_LIMIT))
    );
    let excessive = [&[][..]; KDF_MAX_PARTS + 1];
    assert_eq!(
        hkdf_extract_parts(Sha256, &salt, &excessive, &mut material),
        Err(Error(TC_FFI_LIMIT))
    );
    assert_eq!(material, [0xa5; 33]);
    assert_eq!(
        hkdf_extract_parts(Sha256, &salt, parts, &mut material).unwrap(),
        prk
    );
    assert_eq!(material[32], 0xa5);
    out.fill(0xa5);
    assert_eq!(
        hkdf_derive_parts(Sha256, &salt, &excessive, &info, &mut out),
        Err(Error(TC_FFI_LIMIT))
    );
    assert_eq!(out, [0xa5; 42]);
    hkdf_derive_parts(Sha256, &salt, parts, &info, &mut out).unwrap();
    assert_eq!(out.as_slice(), expected);

    // Distinct bytes expose reordering that the repeated RFC input cannot.
    let ordered: &[&[u8]] = &[b"alpha", b"\0", b"beta"];
    for (whole, split) in [
        (b"alpha\0beta".as_slice(), ordered),
        (&[], &[]),
        (&[], &excessive[..KDF_MAX_PARTS]),
    ] {
        kdf::hkdf_extract(Sha256, &salt, whole, &mut prk).unwrap();
        assert_eq!(
            hkdf_extract_parts(Sha256, &salt, split, &mut material).unwrap(),
            prk
        );
        kdf::hkdf_expand(Sha256, &prk, &info, &mut out).unwrap();
        let mut combined = [0; 42];
        hkdf_derive_parts(Sha256, &salt, split, &info, &mut combined).unwrap();
        assert_eq!(combined, out);
    }
}

fn check_mac_streams(mode: &str) {
    // RFC 2202 section 3 and RFC 4231 section 4.2, test case 1.
    let hmacs = [
        (TC_FFI_HMAC_SHA1, "b617318655057264e28bc0b6fb378c8ef146be00"),
        (
            TC_FFI_HMAC_SHA224,
            "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
        ),
        (
            TC_FFI_HMAC_SHA256,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            TC_FFI_HMAC_SHA384,
            concat!(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec6",
                "82aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
            ),
        ),
        (
            TC_FFI_HMAC_SHA512,
            concat!(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde",
                "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
            ),
        ),
    ];
    // RFC 4493 section 4, example 2 and CAVS CMACGenTDES3.rsp, count 24.
    let cmacs = [
        (
            TC_FFI_AES_CMAC,
            "2b7e151628aed2a6abf7158809cf4f3c",
            "6bc1bee22e409f96e93d7e117393172a",
            "070a16b46b4d4144f79bdd9dd04a287c",
        ),
        (
            TC_FFI_DES_CMAC,
            "01c125c279cbe90ddfc2c1b04ca8ae491616ad64433d834a",
            "0a258b6719e2e0079b780a0863ff115b",
            "a7bcbe720ac2a7e5",
        ),
    ];
    let dynamic = TC_FFI_AES_DYNAMIC_CMAC;
    if mode == "disabled" {
        check_unavailable_mac_stream(dynamic);
    } else {
        let (_, k, m, t) = cmacs[0];
        let (key, message, tag) = (decode_hex(k), decode_hex(m), decode_hex(t));
        check_mac_stream(MacStream::Fixed(dynamic), &key, &message, None, &tag);
        unsafe {
            assert_eq!(TC_FFI_mac_generate_size(dynamic), 0);
            assert_eq!(
                TC_FFI_mac_verify_size(dynamic),
                if mode == "full" { 16 } else { 0 }
            );
            let verify = |policy, length, message_len| {
                TC_FFI_mac_verify(
                    dynamic,
                    policy,
                    key.as_ptr(),
                    key.len(),
                    message.as_ptr(),
                    message_len,
                    tag.as_ptr(),
                    length,
                )
            };
            if mode == "full" {
                assert_eq!(verify(TC_FFI_MAC_DEFAULT, 16, message.len()), TC_FFI_OK);
                assert_eq!(verify(TC_FFI_MAC_DEFAULT, 16, 0), TC_FFI_INVALID);
                assert_eq!(
                    verify(TC_FFI_MAC_DEFAULT, 15, message.len()),
                    TC_FFI_ARGUMENT
                );
                assert_eq!(verify(TC_FFI_MAC_SHORT, 4, message.len()), TC_FFI_ARGUMENT);
            } else {
                assert_eq!(
                    verify(TC_FFI_MAC_DEFAULT, 16, message.len()),
                    TC_FFI_UNSUPPORTED
                );
            }
        }
    }
    check_unavailable_mac_stream(u32::MAX);
    if mode != "full" {
        for (algorithm, _) in hmacs {
            check_unavailable_mac_stream(algorithm);
        }
        for (algorithm, ..) in cmacs {
            check_unavailable_mac_stream(algorithm);
        }
        return;
    }

    check_hash_rejects_mac_calls();
    for (algorithm, tag) in hmacs {
        check_mac_stream(
            MacStream::Fixed(algorithm),
            &[0x0b; 20],
            b"Hi There",
            None,
            &decode_hex(tag),
        );
    }
    check_mac_stream(
        MacStream::Fixed(TC_FFI_HMAC_SHA256),
        &[],
        &[],
        None,
        &decode_hex("b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"),
    );
    for (algorithm, key, message, tag) in cmacs {
        let key = decode_hex(key);
        let mut message = decode_hex(message);
        let tag = decode_hex(tag);
        check_one_shot_mac(mode, algorithm, &key, &message, &tag);
        check_mac_stream(MacStream::Fixed(algorithm), &key, &message, None, &tag);

        // CMAC XORs the IV with block one. Moving that block into the IV
        // preserves the published tag while exercising nonzero chaining.
        let iv = message[..tag.len()].to_vec();
        message[..iv.len()].fill(0);
        check_mac_stream(MacStream::Fixed(algorithm), &key, &message, Some(&iv), &tag);
    }
}

fn check_unavailable_init(init: impl FnOnce(&TC_FFI_workspace) -> i32) {
    let mut byte = 0xa5u8;
    let scratch = TC_FFI_workspace {
        data: std::ptr::from_mut(&mut byte).cast(),
        capacity: 1,
    };
    assert_eq!(init(&scratch), TC_FFI_UNSUPPORTED);
    assert_eq!(byte, 0xa5);
}

fn check_unavailable_mac_stream(algorithm: u32) {
    let key = [0x42; 16];
    unsafe {
        assert_eq!(TC_FFI_mac_stream_size(algorithm), 0);
        assert_eq!(TC_FFI_mac_stream_workspace_size(algorithm), 0);
        check_unavailable_init(|scratch| {
            TC_FFI_mac_stream_init(algorithm, key.as_ptr(), key.len(), scratch)
        });
    }
}

fn check_hash_rejects_mac_calls() {
    // Provide enough space for either stream so only the kind distinguishes them.
    unsafe {
        let capacity = TC_FFI_hash_workspace_size(TC_FFI_SHA256)
            .max(TC_FFI_mac_stream_workspace_size(TC_FFI_HMAC_SHA256));
        let mut storage = vec![0u8; capacity];
        let scratch = TC_FFI_workspace {
            data: storage.as_mut_ptr().cast(),
            capacity,
        };
        let mut output = [0xa5; 64];
        assert_eq!(TC_FFI_hash_init(TC_FFI_SHA256, &scratch), TC_FFI_OK);
        assert_eq!(TC_FFI_hash_update(&scratch, b"abc".as_ptr(), 3), TC_FFI_OK);
        let before = storage.clone();
        assert_eq!(
            TC_FFI_mac_stream_update(&scratch, b"x".as_ptr(), 1),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_mac_stream_set_iv(&scratch, [1; 16].as_ptr(), 16),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_mac_stream_final(&scratch, output.as_mut_ptr(), output.len()),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_kmac256_final(
                &scratch,
                TC_FFI_MAC_DEFAULT,
                output.as_mut_ptr(),
                output.len()
            ),
            TC_FFI_ARGUMENT
        );
        assert_eq!(storage, before);
        assert_eq!(output, [0xa5; 64]);
        assert_eq!(
            TC_FFI_hash_final(&scratch, output.as_mut_ptr(), output.len()),
            TC_FFI_OK
        );
        assert_eq!(&output[..32], decode_hex(SHA256_ABC));
    }
}

#[derive(Clone, Copy, Debug)]
enum MacStream<'a> {
    Fixed(u32),
    Kmac { custom: &'a [u8], policy: u32 },
    Iso9797 { algorithm: u32, padding: u32 },
}

fn check_mac_stream(
    stream: MacStream<'_>,
    key: &[u8],
    message: &[u8],
    iv: Option<&[u8]>,
    expected: &[u8],
) {
    use std::ptr::null;
    let len = expected.len();
    let size = unsafe {
        match stream {
            MacStream::Fixed(algorithm) => {
                assert_eq!(TC_FFI_mac_stream_size(algorithm), len);
                TC_FFI_mac_stream_workspace_size(algorithm)
            }
            MacStream::Kmac { .. } => TC_FFI_kmac256_workspace_size(),
            MacStream::Iso9797 { .. } => TC_FFI_iso9797_workspace_size(),
        }
    };
    assert!(size > 0);
    let mut storage = vec![0xa5u8; size.max(len).max(key.len()) + 9];
    let data = storage.as_mut_ptr().wrapping_add(1);
    let mut scratch = TC_FFI_workspace {
        data: data.cast(),
        capacity: size - 1,
    };
    let key_ptr = if key.is_empty() { null() } else { key.as_ptr() };
    let mut output = [0xa5; 65];
    let cmac = matches!(stream, MacStream::Fixed(TC_FFI_AES_CMAC | TC_FFI_DES_CMAC));
    // Keep even the deliberately overlapping spans inside the allocation.
    unsafe {
        let init_with = |input, workspace| match stream {
            MacStream::Fixed(algorithm) => {
                TC_FFI_mac_stream_init(algorithm, input, key.len(), workspace)
            }
            MacStream::Kmac { custom, .. } => {
                TC_FFI_kmac256_init(input, key.len(), custom.as_ptr(), custom.len(), workspace)
            }
            MacStream::Iso9797 { algorithm, padding } => {
                TC_FFI_iso9797_init(algorithm, padding, input, key.len(), workspace)
            }
        };
        let init = |workspace| init_with(key_ptr, workspace);
        assert_eq!(init(&scratch), TC_FFI_LIMIT);
        assert!(storage.iter().all(|&b| b == 0xa5));
        scratch.capacity = size;
        if !key.is_empty() {
            assert_eq!(init_with(data, &scratch), TC_FFI_ARGUMENT);
        }
        let update = |input, length| TC_FFI_mac_stream_update(&scratch, input, length);
        let set_iv = |input, length| TC_FFI_mac_stream_set_iv(&scratch, input, length);
        let finish = |tag, capacity| TC_FFI_mac_stream_final(&scratch, tag, capacity);
        assert_eq!(init(&scratch), TC_FFI_OK);
        assert_eq!(update(b"discard".as_ptr(), 7), TC_FFI_OK);
        if let MacStream::Fixed(TC_FFI_AES_DYNAMIC_CMAC) = stream {
            assert_eq!(
                TC_FFI_mac_stream_init(TC_FFI_AES_DYNAMIC_CMAC, key_ptr, key.len() - 1, &scratch),
                TC_FFI_ARGUMENT
            );
            assert!(storage[1..=size].iter().all(|&b| b == 0));
            assert_eq!(update(null(), 0), TC_FFI_ARGUMENT);
        }
        assert_eq!(init(&scratch), TC_FFI_OK);
        assert_eq!(update(null(), 0), TC_FFI_OK);
        let before = storage.clone();
        if cmac {
            assert_eq!(set_iv(output.as_ptr(), len + 1), TC_FFI_ARGUMENT);
            assert_eq!(set_iv(output.as_ptr(), len - 1), TC_FFI_ARGUMENT);
            assert_eq!(set_iv(data, len), TC_FFI_ARGUMENT);
        } else {
            assert_eq!(set_iv(output.as_ptr(), 16), TC_FFI_UNSUPPORTED);
        }
        assert_eq!(storage, before);
        if let Some(iv) = iv {
            assert_eq!(set_iv(iv.as_ptr(), iv.len()), TC_FFI_OK);
        }
        if let Some((first, rest)) = message.split_first() {
            assert_eq!(update(first, 1), TC_FFI_OK);
            if cmac {
                let before = storage.clone();
                assert_eq!(set_iv(output.as_ptr(), len), TC_FFI_ERROR);
                assert_eq!(storage, before);
            }
            assert_eq!(update(rest.as_ptr(), rest.len()), TC_FFI_OK);
        }

        let before = storage.clone();
        assert_eq!(
            TC_FFI_hash_update(&scratch, b"x".as_ptr(), 1),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_hash_final(&scratch, output.as_mut_ptr(), output.len()),
            TC_FFI_ARGUMENT
        );
        assert_eq!(update(null(), 1), TC_FFI_ARGUMENT);
        assert_eq!(update(data, 1), TC_FFI_ARGUMENT);
        let kmac_final = |policy, tag, length| TC_FFI_kmac256_final(&scratch, policy, tag, length);
        if let MacStream::Kmac { policy, .. } = stream {
            // KMAC binds the requested length into the tag. Any valid
            // length consumes the stream, including short tags.
            assert_eq!(finish(output.as_mut_ptr(), output.len()), TC_FFI_ARGUMENT);
            assert_eq!(kmac_final(policy, data, len), TC_FFI_ARGUMENT);
            assert_eq!(
                kmac_final(u32::MAX, output.as_mut_ptr(), len),
                TC_FFI_ARGUMENT
            );
            assert_eq!(
                kmac_final(TC_FFI_MAC_DEFAULT, output.as_mut_ptr(), 7),
                TC_FFI_ARGUMENT
            );
            assert_eq!(
                kmac_final(TC_FFI_MAC_SHORT, output.as_mut_ptr(), 8),
                TC_FFI_ARGUMENT
            );
            assert_eq!(storage, before);
            assert_eq!(output, [0xa5; 65]);
            assert_eq!(kmac_final(policy, output.as_mut_ptr(), len), TC_FFI_OK);
            assert_eq!(
                kmac_final(policy, output.as_mut_ptr(), len),
                TC_FFI_ARGUMENT
            );
        } else {
            assert_eq!(
                kmac_final(TC_FFI_MAC_DEFAULT, output.as_mut_ptr(), 8),
                if TC_FFI_kmac256_workspace_size() == 0 {
                    TC_FFI_UNSUPPORTED
                } else {
                    TC_FFI_ARGUMENT
                }
            );
            assert_eq!(finish(data, len), TC_FFI_ARGUMENT);
            assert_eq!(finish(output.as_mut_ptr(), len - 1), TC_FFI_LIMIT);
            assert_eq!(storage, before);
            assert_eq!(output, [0xa5; 65]);
            assert_eq!(finish(output.as_mut_ptr(), output.len()), TC_FFI_OK);
        }
        assert_eq!(&output[..len], expected, "{stream:?}");
        assert!(output[len..].iter().all(|&b| b == 0xa5));
        assert!(storage[1..=size].iter().all(|&b| b == 0));
        assert!(storage[size + 1..].iter().all(|&b| b == 0xa5));
        assert_eq!(finish(output.as_mut_ptr(), len), TC_FFI_ARGUMENT);

        scratch.capacity = storage.len() - 2;
        assert_eq!(init(&scratch), TC_FFI_OK);
        assert_eq!(
            TC_FFI_mac_stream_update(&scratch, b"x".as_ptr(), 1),
            TC_FFI_OK
        );
        assert_eq!(TC_FFI_mac_stream_clear(&scratch), TC_FFI_OK);
        assert!(storage[1..=scratch.capacity].iter().all(|&b| b == 0));
        assert_eq!(TC_FFI_mac_stream_clear(&scratch), TC_FFI_OK);
        assert_eq!(
            TC_FFI_mac_stream_update(&scratch, b"x".as_ptr(), 1),
            TC_FFI_ARGUMENT
        );
        assert_eq!(storage[0], 0xa5);
        assert_eq!(storage[scratch.capacity + 1], 0xa5);
    }
}

fn check_mac_tags(
    enabled: bool,
    key: &[u8],
    generate_raw: impl Fn(u32, *const u8, *mut u8, usize) -> i32,
    verify: impl Fn(u32, &[u8]) -> i32,
    full: &[u8],
    short: [&[u8]; 2],
) {
    let generate =
        |policy, tag: &mut [u8]| generate_raw(policy, key.as_ptr(), tag.as_mut_ptr(), tag.len());
    let mut tag = vec![0xa5; full.len()];
    if !enabled {
        assert_eq!(generate(TC_FFI_MAC_DEFAULT, &mut tag), TC_FFI_UNSUPPORTED);
        assert_eq!(verify(TC_FFI_MAC_DEFAULT, full), TC_FFI_UNSUPPORTED);
        assert!(tag.iter().all(|&byte| byte == 0xa5));
        return;
    }
    // Keep both spans inside one allocation while the tag overlaps the key.
    let mut overlap = key.to_vec();
    assert!(overlap.len() >= 8);
    let data = overlap.as_mut_ptr();
    assert_eq!(
        generate_raw(TC_FFI_MAC_DEFAULT, data, data, 8),
        TC_FFI_ARGUMENT
    );
    assert_eq!(overlap, key);
    for (policy, len) in [
        (TC_FFI_MAC_DEFAULT, 7),
        (TC_FFI_MAC_SHORT, 3),
        (TC_FFI_MAC_SHORT, 8),
        (u32::MAX, 8),
    ] {
        assert_eq!(generate(policy, &mut tag[..len]), TC_FFI_ARGUMENT);
        assert_eq!(verify(policy, &full[..len]), TC_FFI_ARGUMENT);
        assert!(tag.iter().all(|&byte| byte == 0xa5));
    }
    for (policy, expected) in [
        (TC_FFI_MAC_DEFAULT, full),
        (TC_FFI_MAC_SHORT, short[0]),
        (TC_FFI_MAC_SHORT, short[1]),
    ] {
        tag.fill(0xa5);
        let (value, tail) = tag.split_at_mut(expected.len());
        assert_eq!(generate(policy, value), TC_FFI_OK);
        assert_eq!(value, expected);
        assert!(tail.iter().all(|&byte| byte == 0xa5));
        assert_eq!(verify(policy, value), TC_FFI_OK);
        value[expected.len() - 1] ^= 1;
        assert_eq!(verify(policy, value), TC_FFI_INVALID);
    }
}

const MAC_OPERATIONS: [u32; 3] = [TC_FFI_MAC_GENERATE, TC_FFI_MAC_VERIFY, TC_FFI_MAC_STREAM];

fn check_kmac256(enabled: bool) {
    use std::ptr::null;
    // NIST SP 800-185 KMAC sample 4. OpenSSL KMAC-256 supplies independent
    // answers for the same inputs with sizes of 4, 7 and 8 bytes.
    let key: Vec<u8> = (0x40..0x60).collect();
    let message = [0, 1, 2, 3];
    let custom = b"My Tagged Application";
    let full = decode_hex(concat!(
        "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7",
        "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
    ));
    let short = decode_hex("d1e2b3fc");
    unsafe {
        for op in MAC_OPERATIONS {
            assert_eq!(TC_FFI_kmac256_available(op), u32::from(enabled));
        }
        assert_eq!(TC_FFI_kmac256_available(0), 0);
        assert_eq!(TC_FFI_kmac256_workspace_size() > 0, enabled);
        let generate = |policy, key_ptr, tag, length| {
            TC_FFI_kmac256_generate(
                policy,
                key_ptr,
                key.len(),
                message.as_ptr(),
                message.len(),
                custom.as_ptr(),
                custom.len(),
                tag,
                length,
            )
        };
        let verify = |policy, tag: &[u8]| {
            TC_FFI_kmac256_verify(
                policy,
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                custom.as_ptr(),
                custom.len(),
                tag.as_ptr(),
                tag.len(),
            )
        };
        check_mac_tags(
            enabled,
            &key,
            generate,
            verify,
            &full,
            [&short, &decode_hex("6063f3f33c40d7")],
        );
        if !enabled {
            check_unavailable_init(|scratch| {
                TC_FFI_kmac256_init(
                    key.as_ptr(),
                    key.len(),
                    custom.as_ptr(),
                    custom.len(),
                    scratch,
                )
            });
            return;
        }
        assert_eq!(verify(TC_FFI_MAC_SHORT, &full[..4]), TC_FFI_INVALID);
        let mut empty = [0u8; 8];
        assert_eq!(
            TC_FFI_kmac256_generate(
                TC_FFI_MAC_DEFAULT,
                null(),
                0,
                null(),
                0,
                null(),
                0,
                empty.as_mut_ptr(),
                empty.len()
            ),
            TC_FFI_OK
        );
        assert_eq!(
            TC_FFI_kmac256_verify(
                TC_FFI_MAC_DEFAULT,
                null(),
                0,
                null(),
                0,
                null(),
                0,
                empty.as_ptr(),
                empty.len()
            ),
            TC_FFI_OK
        );
        check_mac_stream(
            MacStream::Kmac {
                custom: &[],
                policy: TC_FFI_MAC_DEFAULT,
            },
            &[],
            &[],
            None,
            &empty,
        );
    }
    for (policy, tag) in [
        (TC_FFI_MAC_DEFAULT, full),
        (TC_FFI_MAC_DEFAULT, decode_hex("2820be6ada810d2d")),
        (TC_FFI_MAC_SHORT, short),
    ] {
        check_mac_stream(
            MacStream::Kmac { custom, policy },
            &key,
            &message,
            None,
            &tag,
        );
    }
}

fn check_iso9797(enabled: bool) {
    let keys = decode_hex("0123456789abcdeffedcba98765432100011223344556677");
    let message = b"Now is the time for all ";
    let size = unsafe { TC_FFI_iso9797_workspace_size() };
    assert_eq!(size > 0, enabled);
    for (alg, pad, width) in [
        (TC_FFI_ISO9797_ALG1, TC_FFI_ISO9797_PAD1, 8),
        (TC_FFI_ISO9797_ALG3, TC_FFI_ISO9797_PAD2, 24),
        (TC_FFI_ISO9797_ALG3_3KEY_EXTENSION, TC_FFI_ISO9797_PAD2, 16),
        (TC_FFI_ISO9797_ALG1, 3, 16),
        (u32::MAX, TC_FFI_ISO9797_PAD1, 16),
    ] {
        for op in MAC_OPERATIONS {
            assert_eq!(unsafe { TC_FFI_iso9797_available(op, alg, pad, width) }, 0);
        }
        check_unavailable_init(|scratch| unsafe {
            TC_FFI_iso9797_init(alg, pad, keys.as_ptr(), width, scratch)
        });
    }
    // OpenSSL DES-EDE-CBC and DES-EDE3-CBC final blocks for Algorithm 1.
    // Algorithm 3 uses ISO/IEC 9797-1:2011 Annex B.4. The three-key
    // extension uses the independent CBC/ECB reference in tests/des/test.c.
    for (algorithm, padding, key, input, expected) in [
        (
            TC_FFI_ISO9797_ALG1,
            TC_FFI_ISO9797_PAD1,
            &keys[..16],
            &message[..],
            "93462a6db9b4a4d1",
        ),
        (
            TC_FFI_ISO9797_ALG1,
            TC_FFI_ISO9797_PAD1,
            &keys[..],
            &message[..23],
            "4407a01fa87c18e2",
        ),
        (
            TC_FFI_ISO9797_ALG3,
            TC_FFI_ISO9797_PAD_NONE,
            &keys[..16],
            &message[..],
            "a1c72e74ea3fa9b6",
        ),
        (
            TC_FFI_ISO9797_ALG3_3KEY_EXTENSION,
            TC_FFI_ISO9797_PAD2,
            &keys[..],
            &message[..23],
            "5ccd8f7a05c80522",
        ),
    ] {
        let tag = decode_hex(expected);
        unsafe {
            for op in MAC_OPERATIONS {
                assert_eq!(
                    TC_FFI_iso9797_available(op, algorithm, padding, key.len()),
                    u32::from(enabled)
                );
            }
            let generate = |policy, key_ptr, tag, length| {
                TC_FFI_iso9797_generate(
                    algorithm,
                    padding,
                    policy,
                    key_ptr,
                    key.len(),
                    input.as_ptr(),
                    input.len(),
                    tag,
                    length,
                )
            };
            let verify = |policy, tag: &[u8]| {
                TC_FFI_iso9797_verify(
                    algorithm,
                    padding,
                    policy,
                    key.as_ptr(),
                    key.len(),
                    input.as_ptr(),
                    input.len(),
                    tag.as_ptr(),
                    tag.len(),
                )
            };
            check_mac_tags(enabled, key, generate, verify, &tag, [&tag[..4], &tag[..7]]);
            if !enabled {
                check_unavailable_init(|scratch| {
                    TC_FFI_iso9797_init(algorithm, padding, key.as_ptr(), key.len(), scratch)
                });
                continue;
            }
            assert_eq!(
                generate(TC_FFI_MAC_DEFAULT, key.as_ptr(), [0; 9].as_mut_ptr(), 9),
                TC_FFI_ARGUMENT
            );
            assert_eq!(verify(TC_FFI_MAC_DEFAULT, &[0; 9]), TC_FFI_ARGUMENT);
        }
        check_mac_stream(
            MacStream::Iso9797 { algorithm, padding },
            key,
            input,
            None,
            &tag,
        );
    }
    if enabled {
        check_iso9797_padding_error(size, &keys[..16], &[]);
        check_iso9797_padding_error(size, &keys[..16], b"x");
    }
}

fn check_iso9797_padding_error(size: usize, key: &[u8], message: &[u8]) {
    let mut storage = vec![0xa5u8; size];
    let scratch = TC_FFI_workspace {
        data: storage.as_mut_ptr().cast(),
        capacity: size,
    };
    let mut tag = [0xa5; 8];
    unsafe {
        assert_eq!(
            TC_FFI_iso9797_init(
                TC_FFI_ISO9797_ALG3,
                TC_FFI_ISO9797_PAD_NONE,
                key.as_ptr(),
                key.len(),
                &scratch
            ),
            TC_FFI_OK
        );
        assert_eq!(
            TC_FFI_mac_stream_update(&scratch, message.as_ptr(), message.len()),
            TC_FFI_OK
        );
        assert_eq!(
            TC_FFI_mac_stream_final(&scratch, tag.as_mut_ptr(), tag.len()),
            TC_FFI_ERROR
        );
        assert_eq!(tag, [0xa5; 8]);
        assert!(storage.iter().all(|&byte| byte == 0));
        assert_eq!(
            TC_FFI_mac_stream_update(&scratch, b"x".as_ptr(), 1),
            TC_FFI_ARGUMENT
        );
    }
}

fn check_mac(mode: &str) {
    let expected = decode_hex("5031fe3d989c6d1537a013fa6e739da23463fdaec3b70137d828e36ace221bd0");
    check_one_shot_mac(mode, TC_FFI_HMAC_SHA256, b"key", b"data", &expected);
}

fn check_one_shot_mac(mode: &str, algorithm: u32, key: &[u8], message: &[u8], expected: &[u8]) {
    let mut output = [0xa5; 32];
    let generate = |policy, tag: &mut [u8]| unsafe {
        TC_FFI_mac_generate(
            algorithm,
            policy,
            key.as_ptr(),
            key.len(),
            message.as_ptr(),
            message.len(),
            tag.as_mut_ptr(),
            tag.len(),
        )
    };
    if mode == "disabled" {
        assert_eq!(unsafe { TC_FFI_mac_generate_size(algorithm) }, 0);
        assert_eq!(unsafe { TC_FFI_mac_verify_size(algorithm) }, 0);
        assert_eq!(
            generate(TC_FFI_MAC_DEFAULT, &mut output),
            TC_FFI_UNSUPPORTED
        );
        assert_eq!(output, [0xa5; 32]);
    } else if mode == "full" {
        let output = &mut output[..expected.len()];
        assert_eq!(generate(2, output), TC_FFI_ARGUMENT);
        assert_eq!(
            generate(TC_FFI_MAC_DEFAULT, &mut output[..4]),
            TC_FFI_ARGUMENT
        );
        assert!(output.iter().all(|b| *b == 0xa5));
        assert_eq!(generate(TC_FFI_MAC_DEFAULT, output), TC_FFI_OK);
        assert_eq!(output, expected);
        let verify = |tag: &[u8]| unsafe {
            TC_FFI_mac_verify(
                algorithm,
                TC_FFI_MAC_DEFAULT,
                key.as_ptr(),
                key.len(),
                message.as_ptr(),
                message.len(),
                tag.as_ptr(),
                tag.len(),
            )
        };
        assert_eq!(verify(output), TC_FFI_OK);
        output[0] ^= 1;
        assert_eq!(verify(output), TC_FFI_INVALID);
    }
}

fn check_ecdsa(enabled: bool, key: &[u8], digest: &[u8], mut signature: Vec<u8>) {
    let size = unsafe { TC_FFI_ecdsa_workspace_size(TC_FFI_P256) };
    let alignment = unsafe { TC_FFI_ecdsa_workspace_alignment(TC_FFI_P256) };
    let verify = |signature: &[u8], storage: &mut [u8]| {
        let workspace = TC_FFI_workspace {
            data: storage.as_mut_ptr().cast(),
            capacity: storage.len(),
        };
        unsafe {
            TC_FFI_ecdsa_verify(
                TC_FFI_P256,
                key.as_ptr(),
                key.len(),
                digest.as_ptr(),
                digest.len(),
                signature.as_ptr(),
                signature.len(),
                &workspace,
            )
        }
    };

    if !enabled {
        assert_eq!((size, alignment), (0, 0));
        let mut scratch = [0xa5];
        assert_eq!(verify(&signature, &mut scratch), TC_FFI_UNSUPPORTED);
        assert_eq!(scratch, [0xa5]);
        return;
    }

    assert!(size > 0 && alignment.is_power_of_two());
    let mut scratch = vec![0; size.checked_add(alignment - 1).unwrap()];
    let offset = scratch.as_mut_ptr().align_offset(alignment);
    let storage = &mut scratch[offset..offset + size];
    assert_eq!(verify(&signature, storage), TC_FFI_OK);
    // The RFC 6979 sample still has two in-range scalars after this change.
    *signature.last_mut().unwrap() ^= 1;
    assert_eq!(verify(&signature, storage), TC_FFI_INVALID);
}

fn check_signing(enabled: bool, full: bool, key: &[u8], digest: &[u8], expected: &[u8]) {
    use asymmetric::Curve;
    use hashing::Algorithm;
    let scalar = decode_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
    let nonce = decode_hex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
    let mut remaining = u32::MAX;
    let curve = Curve::P256;
    if full || !enabled {
        let mut private = [0; 32];
        let mut public = [0; 65];
        curve
            .generate_key_pair(
                &mut private,
                &mut public,
                &mut |output| {
                    output.copy_from_slice(&scalar);
                    true
                },
                1,
                &mut remaining,
            )
            .unwrap();
        assert_eq!(private.as_slice(), scalar);
        assert_eq!(public.as_slice(), key);
        assert!(remaining < u32::MAX);
    }
    if enabled {
        let signer = asymmetric::SigningKey {
            curve,
            private: &scalar,
            public: key,
        };
        let mut output = [0; 64];
        signer
            .sign_digest(Algorithm::Sha256, digest, &mut output, 1, &mut remaining)
            .unwrap();
        assert_eq!(output.as_slice(), expected);
        output.fill(0);
        signer
            .sign_digest_random(
                digest,
                &mut output,
                &mut |bytes| {
                    bytes.copy_from_slice(&nonce);
                    true
                },
                1,
                &mut remaining,
            )
            .unwrap();
        assert_eq!(output.as_slice(), expected);
    }
}

fn check_ec_points(full: bool, fixture: &[std::ffi::OsString]) {
    // ICAO Doc 9303 Part 11 Appendix G.1, brainpoolP256r1.
    let [nonce, generator, shared, mapped] = fixture else {
        unreachable!()
    };
    let decode = |s: &std::ffi::OsString| decode_hex(s.to_str().unwrap());
    let (nonce, generator, shared, mapped) = (
        decode(nonce),
        decode(generator),
        decode(shared),
        decode(mapped),
    );
    let curve = TC_FFI_BRAINPOOL_P256;
    let (mul, add, length, size, align) = unsafe {
        (
            TC_FFI_ec_point_work(curve, TC_FFI_EC_POINT_MULTIPLY),
            TC_FFI_ec_point_work(curve, TC_FFI_EC_POINT_ADD),
            TC_FFI_ec_point_size(curve),
            TC_FFI_ec_point_workspace_size(curve),
            TC_FFI_ec_point_workspace_alignment(curve),
        )
    };
    let bytes = |input: &[u8]| TC_FFI_bytes {
        data: input.as_ptr(),
        length: input.len(),
    };
    let run = |op, a: &[u8], b: &[u8], out: &mut [u8], scratch, budget: &mut u32| unsafe {
        TC_FFI_ec_point(
            curve,
            op,
            bytes(a),
            bytes(b),
            TC_FFI_workspace {
                data: out.as_mut_ptr().cast(),
                capacity: out.len(),
            },
            scratch,
            budget,
        )
    };
    let mut output = [0xa5; 66];
    if !full {
        assert_eq!((mul, add), (0, 0));
        let has_keys = [TC_FFI_EC_PUBLIC_KEY, TC_FFI_EC_VALIDATE, TC_FFI_EC_ECDH]
            .iter()
            // SAFETY: Both inputs are scalar selectors.
            .any(|&op| unsafe { TC_FFI_ec_point_work(curve, op) != 0 });
        if has_keys {
            assert_eq!(length, 65);
            assert!(size > 0 && align.is_power_of_two());
        } else {
            assert_eq!((length, size, align), (0, 0, 0));
        }
        for op in [TC_FFI_EC_POINT_MULTIPLY, TC_FFI_EC_POINT_ADD] {
            let mut remaining = 99;
            assert_eq!(
                run(
                    op,
                    &nonce,
                    &generator,
                    &mut output,
                    std::ptr::null(),
                    &mut remaining
                ),
                TC_FFI_UNSUPPORTED
            );
            assert_eq!(remaining, 99);
            assert_eq!(output, [0xa5; 66]);
        }
        return;
    }

    assert_eq!((mul, add, length), (513, 258, 65));
    assert!(size > 0 && align.is_power_of_two());
    let mut storage = vec![0xa5u8; size + align];
    let offset = storage.as_mut_ptr().align_offset(align);
    let data = storage[offset..].as_mut_ptr();
    let mut scratch = TC_FFI_workspace {
        data: data.cast(),
        capacity: size - 1,
    };
    let mut remaining = mul + add;
    let mut scaled = [0xa5; 65];
    let multiply = |buffer: &mut [u8], workspace: &TC_FFI_workspace, work: &mut u32| {
        run(
            TC_FFI_EC_POINT_MULTIPLY,
            &nonce,
            &generator,
            buffer,
            workspace,
            work,
        )
    };
    assert_eq!(
        multiply(&mut scaled, &scratch, &mut remaining),
        TC_FFI_LIMIT
    );
    scratch.capacity = size;
    assert_eq!(
        multiply(&mut scaled[..64], &scratch, &mut remaining),
        TC_FFI_LIMIT
    );
    if align > 1 {
        scratch.data = data.wrapping_add(1).cast();
        assert_eq!(
            multiply(&mut scaled, &scratch, &mut remaining),
            TC_FFI_ARGUMENT
        );
        scratch.data = data.cast();
    }
    assert_eq!(remaining, mul + add);
    assert_eq!(scaled, [0xa5; 65]);
    assert!(storage.iter().all(|&byte| byte == 0xa5));
    assert_eq!(multiply(&mut scaled, &scratch, &mut remaining), TC_FFI_OK);
    assert_eq!(remaining, add);
    assert!(storage[offset..offset + size].iter().all(|&byte| byte == 0));
    assert_eq!(
        run(
            TC_FFI_EC_POINT_ADD,
            &scaled,
            &shared,
            &mut output,
            &scratch,
            &mut remaining
        ),
        TC_FFI_OK
    );
    assert_eq!(remaining, 0);
    assert_eq!(&output[..length], mapped);
    assert_eq!(output[length], 0xa5);
    assert_eq!(storage[offset + size], 0xa5);
}

fn check_rsa(full: bool, fixture: &[std::ffi::OsString]) {
    let inputs: Vec<_> = fixture
        .iter()
        .map(|s| decode_hex(s.to_str().unwrap()))
        .collect();
    let [n, e, digest, v15, pss] = inputs.as_slice() else {
        unreachable!()
    };
    for (scheme, mgf, salt, signature) in [
        (TC_FFI_RSA_V15, 0, 0, v15),
        (TC_FFI_RSA_PSS, TC_FFI_SHA1, 20, pss),
    ] {
        let size = unsafe { TC_FFI_rsa_workspace_size(scheme, n.len()) };
        let alignment = unsafe { TC_FFI_rsa_workspace_alignment(scheme, n.len()) };
        assert_eq!(unsafe { TC_FFI_rsa_workspace_size(scheme, usize::MAX) }, 0);
        let verify = |workspace, hash: &[u8]| unsafe {
            TC_FFI_rsa_verify_digest(
                scheme,
                TC_FFI_SHA256,
                mgf,
                salt,
                n.as_ptr(),
                n.len(),
                e.as_ptr(),
                e.len(),
                hash.as_ptr(),
                hash.len(),
                signature.as_ptr(),
                signature.len(),
                workspace,
            )
        };
        if !full {
            assert_eq!((size, alignment), (0, 0));
            assert_eq!(verify(std::ptr::null(), digest), TC_FFI_UNSUPPORTED);
            continue;
        }
        assert!(size > 0 && alignment.is_power_of_two());
        let mut scratch = vec![0xa5u8; size + alignment];
        let offset = scratch.as_mut_ptr().align_offset(alignment);
        let data = scratch[offset..].as_mut_ptr();
        let mut workspace = TC_FFI_workspace {
            data: data.cast(),
            capacity: size - 1,
        };
        assert_eq!(verify(&workspace, digest), TC_FFI_LIMIT);
        assert!(scratch.iter().all(|&byte| byte == 0xa5));
        workspace.capacity = size;
        if alignment > 1 {
            workspace.data = data.wrapping_add(1).cast();
            assert_eq!(verify(&workspace, digest), TC_FFI_ARGUMENT);
            workspace.data = data.cast();
        }
        assert_eq!(
            verify(&workspace, &scratch[offset..offset + digest.len()]),
            TC_FFI_ARGUMENT
        );
        assert!(scratch.iter().all(|&byte| byte == 0xa5));
        assert_eq!(verify(&workspace, digest), TC_FFI_OK);
        assert!(scratch[offset..offset + size].iter().all(|&byte| byte == 0));
        assert_eq!(scratch[offset + size], 0xa5);
    }
}

fn check_scp11_transcript(enabled: bool) {
    use scp11::{Curve, Error, Transcript};
    // Same published transcript as tests/scp/scp11_test.c.
    let curve = Curve::P256;
    let command = decode_hex(concat!(
        "a60d9002110195013c8001888101105f4941",
        "0470b0bd7863e90e32da5401188354d1f41999442fdfdcba7472b7f1e5dbbf8a32",
        "f92d9d4f9d55c60d57d39bd6d7973306cea55f7a86884096651a9ccac8239c92"
    ));
    let point = decode_hex(concat!(
        "0492cafd79d7e39ea433611e9aad9742d85b3bd06f3d6055d7cde28fc44d0ab556",
        "bc0f94d2100d87727fdfa2b49033c78f07a30aa8d5a6a505e59f99fcdfb25266"
    ));
    let tx = Transcript::new(curve, 0x11, &command);
    let key = decode_hex("72c54b9c68a196b6eda4b0f9cf7733fe");
    let mut info = [0xa5; 3];
    if !enabled {
        assert_eq!(curve.response_size(), 0);
        assert_eq!(
            tx.shared_info(&[], &[], &mut info),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(info, [0xa5; 3]);
        return;
    }
    assert_eq!(tx.shared_info_size(&[], &[]), Ok(3));
    assert_eq!(
        tx.shared_info(&[], &[], &mut info).unwrap(),
        &[0x3c, 0x88, 0x10]
    );
    let secret = decode_hex(concat!(
        "3fba9cc3aad3f57736e3c339f28f84fccc9ecf78bde33acbe783a43c7fdee71a",
        "7c7306e02b167a061dbd9ea1f0438c4c3895d375389ed2ced7c2a1115b46084c"
    ));
    let mut derived = [0; 16];
    scp11::x963_sha256(&secret, &info, &mut derived).unwrap();
    assert_eq!(derived.as_slice(), key);
    let receipt = tx.receipt(&key, &point).unwrap();
    assert_eq!(
        receipt.as_slice(),
        decode_hex("0b63c42c2d5138936ff5894f10c1234f")
    );
    let mut wire = [0xa5; 86];
    assert_eq!(curve.response_size(), wire.len());
    assert_eq!(
        curve.encode_response(&point, &receipt, &mut wire[..85]),
        Err(Error(TC_FFI_LIMIT))
    );
    assert_eq!(wire, [0xa5; 86]);
    let response = curve.encode_response(&point, &receipt, &mut wire).unwrap();
    let fields = curve.parse_response(response).unwrap();
    assert_eq!(fields.sd_public, point);
    assert_eq!(fields.receipt, &receipt);
    assert_eq!(tx.verify_receipt(&key, response), Ok(true));
    wire[85] ^= 1;
    assert_eq!(tx.verify_receipt(&key, &wire), Ok(false));
    let mut offset = usize::MAX;
    let mut size = 0;
    let mut tag = 0;
    let bytes = TC_FFI_bytes {
        data: wire.as_ptr(),
        length: 85,
    };
    assert_eq!(
        unsafe {
            TC_FFI_scp11_auth_response_parse(TC_FFI_P256, bytes, &mut offset, &mut size, &mut tag)
        },
        TC_FFI_INVALID
    );
    assert_eq!((offset, size, tag), (usize::MAX, 0, 0));
}

fn check_siv(full: bool) {
    // RFC 5297 Appendix A.1.
    let key = decode_hex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let ad = decode_hex("101112131415161718191a1b1c1d1e1f2021222324252627");
    let plain = decode_hex("112233445566778899aabbccddee");
    let cipher = decode_hex("40c02b9690c4dc04daef7f6afe5c");
    let tag: siv::Tag = decode_hex("85632d07c6e8f37f950acd320a2ecc93")
        .try_into()
        .unwrap();
    let mut output = [0xa5; 15];
    for width in [0, 16, 31, 32, 33, 48, 64, 65] {
        let expected = full && matches!(width, 32 | 48 | 64);
        assert_eq!(siv::can_seal(width), expected);
        assert_eq!(siv::can_open(width), expected);
    }
    if !full {
        assert_eq!(
            siv::seal(&key, &[&ad], &plain, &mut output),
            Err(siv::Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(
            siv::open(&key, &[&ad], &cipher, &tag, &mut output),
            Err(siv::Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(output, [0xa5; 15]);
        return;
    }
    assert_eq!(
        siv::seal(&key, &[&ad], &plain, &mut output[..13]),
        Err(siv::Error(TC_FFI_LIMIT))
    );
    assert_eq!(
        siv::seal(&key, &[b"".as_slice(); 127], &plain, &mut output),
        Err(siv::Error(TC_FFI_LIMIT))
    );
    assert_eq!(output, [0xa5; 15]);
    assert_eq!(siv::seal(&key, &[&ad], &plain, &mut output), Ok(tag));
    assert_eq!(&output[..14], cipher);
    assert_eq!(
        siv::open(&key, &[&ad], &cipher, &tag, &mut output).unwrap(),
        plain
    );
    assert_eq!(
        siv::open(&key, &[b"", &ad], &cipher, &tag, &mut output),
        Err(siv::Error(TC_FFI_INVALID))
    );
    assert_eq!(&output[..14], &[0; 14]);
    assert_eq!(output[14], 0xa5);

    let mut data = *b"payload";
    let parts: &[&[u8]] = &[b"left", b"", b"right"];
    let tag = siv::seal_in_place(&key, parts, &mut data).unwrap();
    siv::open_in_place(&key, parts, &mut data, &tag).unwrap();
    assert_eq!(&data, b"payload");

    let mut raw_tag = [0xa5; 17];
    let mut raw_output = [0xa5; 14];
    for (count, size, status) in [
        (0, 15, TC_FFI_ARGUMENT),
        (0, 17, TC_FFI_ARGUMENT),
        (1, 16, TC_FFI_ARGUMENT),
        (127, 16, TC_FFI_LIMIT),
    ] {
        assert_eq!(
            unsafe {
                TC_FFI_siv_seal(
                    key.as_ptr(),
                    key.len(),
                    core::ptr::null(),
                    count,
                    plain.as_ptr(),
                    plain.len(),
                    raw_output.as_mut_ptr(),
                    raw_output.len(),
                    raw_tag.as_mut_ptr(),
                    size,
                )
            },
            status
        );
    }
    assert_eq!(raw_output, [0xa5; 14]);
    assert_eq!(raw_tag, [0xa5; 17]);
}

fn check_piv_secure() {
    use piv_link::{Link, Options};
    use piv_objects::{ObjectProfile, PivApplication};
    use piv_sm::{Error, Suite};
    let apt = decode_hex(concat!(
        "612A4F0BA00000030800001000010079074F05A000000308500A49442D4F6E6520504956",
        "AC068001270601007F6608020203F802027FFF9000"
    ));
    let policy = decode_hex("7E124F0BA0000003080000100001005F2F024C009000");
    let root =
        std::path::PathBuf::from(std::env::var_os("TC_VALIDATION_VECTORS").unwrap()).join("piv");
    let fixture = std::fs::read_to_string(root.join("synthetic/sm/p256.txt")).unwrap();
    let records: Vec<_> = fixture.lines().map(decode_hex).collect();
    let size = (33 + records[1].len()) as u8;
    let mut response = vec![0x7c, 0x81, size + 3, 0x82, 0x81, size, 0];
    for part in [&records[2], &records[3], &records[1]] {
        response.extend_from_slice(part);
    }
    response.extend_from_slice(&[0x90, 0]);
    let mut answers = [apt, policy, response].into_iter();
    let transport = move |_: &[u8], out: &mut [u8]| {
        let reply = answers.next()?;
        out.get_mut(..reply.len())?.copy_from_slice(&reply);
        Some(reply.len())
    };
    let mut link = Link::new(
        transport,
        Options {
            contactless: true,
            ..Options::new(10)
        },
    )
    .unwrap();
    link.select(PivApplication::Piv, false, &mut [0; 512])
        .unwrap();
    let discovery = link.discovery_get(ObjectProfile::Piv).unwrap();
    assert!(!discovery.secured);
    assert_eq!(discovery.policy, 0x4c);
    assert_eq!(link.vci_establish(None), Err(Error(TC_FFI_STATE)));
    let mut output = [0; TC_FFI_PIV_PEER_BYTES as usize];
    let peer = link
        .sm_key_request(
            Suite::Cs2,
            &[0; 8],
            &mut |scalar| {
                scalar.fill(0);
                *scalar.last_mut().unwrap() = 1;
                true
            },
            &mut output,
        )
        .unwrap();
    assert_eq!(peer.certificate, records[1]);
    assert_eq!(peer.nonce, records[2]);
    assert_eq!(peer.cryptogram.as_slice(), records[3]);
    assert!(!link.sm_peer_matches(peer.certificate).unwrap());
    let signer =
        std::fs::read(root.join("vci_trust_anchors/card-2-direct/content-signing-certificate.der"))
            .unwrap();
    let mut limits = parse::ParseLimits {
        max_input: 8192,
        max_value: 8192,
        max_elements: 4096,
        max_depth: 32,
        work: 200_000_000,
    };
    assert_eq!(
        link.sm_authenticate_response(&signer, None, None, &mut limits),
        Err(Error(TC_FFI_INVALID))
    );
    assert_eq!(link.secure(), Err(Error(TC_FFI_ARGUMENT)));
    link.unsecure().unwrap();
}

fn check_piv_sm(full: bool) {
    use piv_sm::{ciphertext_size, Error, Frame, PeerResponse, Session, State, Suite};
    if !full {
        assert!(matches!(Session::new(), Err(Error(TC_FFI_UNSUPPORTED))));
        return;
    }
    for (input, expected) in [(0, 0), (1, 16), (16, 32)] {
        assert_eq!(ciphertext_size(input), Ok(expected));
    }
    let root = std::path::PathBuf::from(std::env::var_os("TC_VALIDATION_VECTORS").unwrap());
    let mut session = Session::new().unwrap();
    for (suite, bits) in [(Suite::Cs2, 256), (Suite::Cs7, 384)] {
        let path = root.join(format!("piv/synthetic/sm/p{bits}.txt"));
        let fixture = std::fs::read_to_string(path).unwrap();
        let records: Vec<_> = fixture.lines().map(decode_hex).collect();
        let [point, cvc, nonce, confirmation, command_mac, response_mac, command, command_tag, response, response_tag] =
            records.as_slice()
        else {
            panic!("invalid synthetic fixture")
        };
        // Scalar one reproduces the public test transcript. Never use it for a live exchange.
        let mut synthetic = |out: &mut [u8]| {
            out.fill(0);
            *out.last_mut().unwrap() = 1;
            true
        };
        let mut public = [0xa5; 98];
        let peer = |cryptogram| PeerResponse {
            certificate: cvc,
            nonce,
            cryptogram,
            card_control: 0,
        };
        assert_eq!(session.state(), Ok(State::Idle));
        assert_eq!(
            session.protect(&[], Frame::default(), &mut []),
            Err(Error(TC_FFI_STATE))
        );
        assert_eq!(
            session.begin(suite, &[0; 8], &mut |_| false, &mut public),
            Err(Error(TC_FFI_ENTROPY))
        );
        assert_eq!(session.state(), Ok(State::Idle));
        assert_eq!(
            session.begin(
                suite,
                &[0; 8],
                &mut synthetic,
                &mut public[..point.len() - 1]
            ),
            Err(Error(TC_FFI_LIMIT))
        );
        assert_eq!(
            session
                .begin(suite, &[0; 8], &mut synthetic, &mut public)
                .unwrap(),
            point
        );
        assert_eq!(public[point.len()], 0xa5);
        assert_eq!(session.state(), Ok(State::Establishing));
        assert_eq!(
            session.finish(peer(&[0; 16]), point),
            Err(Error(TC_FFI_AUTH))
        );
        assert_eq!(session.state(), Ok(State::Idle));
        let mut establish = |session: &mut Session| {
            let mut public = [0; 97];
            assert_eq!(
                session
                    .begin(suite, &[0; 8], &mut synthetic, &mut public)
                    .unwrap(),
                point
            );
            // Only the pinned synthetic certificate and point are accepted here.
            session
                .finish(peer(confirmation.as_slice().try_into().unwrap()), point)
                .unwrap();
            assert_eq!(session.state(), Ok(State::Ready));
            assert_eq!(session.peer_matches(cvc), Ok(true));
            assert_eq!(session.peer_matches(&cvc[1..]), Ok(false));
        };
        let empty = Frame {
            prefix: &[0x0c, 0x20, 0, 0x80, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            suffix: &[],
        };
        let status = Frame {
            prefix: &[],
            suffix: &[0x99, 2, 0x90, 0],
        };
        establish(&mut session);
        let (data, tag) = session.protect(&[], empty, &mut []).unwrap();
        assert!(data.is_empty());
        assert_eq!(&tag, command_mac.as_slice());
        assert_eq!(session.state(), Ok(State::Pending));
        assert_eq!(
            session.protect(&[], empty, &mut []),
            Err(Error(TC_FFI_STATE))
        );
        let verified = session
            .unprotect(
                &[],
                status,
                response_mac.as_slice().try_into().unwrap(),
                &mut [],
            )
            .unwrap();
        assert!(verified.is_empty());
        assert_eq!(session.state(), Ok(State::Ready));

        let request = Frame {
            prefix: &[
                0x0c, 0xcb, 0x3f, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x87, 0x11, 1,
            ],
            suffix: &[0x97, 1, 0],
        };
        let reply = Frame {
            prefix: &[0x87, 0x11, 1],
            ..status
        };
        let message = [0x5c, 3, 0x5f, 0xc1, 2];
        let mut ciphertext = [0xa5; 17];
        assert_eq!(
            session.protect(&message, request, &mut ciphertext[..15]),
            Err(Error(TC_FFI_LIMIT))
        );
        assert_eq!(session.state(), Ok(State::Ready));
        let (encrypted, tag) = session.protect(&message, request, &mut ciphertext).unwrap();
        assert_eq!(encrypted, command);
        assert_eq!(ciphertext[16], 0xa5);
        assert_eq!(&tag, command_tag.as_slice());
        let tag = response_tag.as_slice().try_into().unwrap();
        let mut plaintext = [0xa5; 16];
        assert_eq!(
            session.unprotect(response, reply, tag, &mut plaintext[..1]),
            Err(Error(TC_FFI_LIMIT))
        );
        assert_eq!(session.state(), Ok(State::Pending));
        assert_eq!(
            session
                .unprotect(response, reply, tag, &mut plaintext)
                .unwrap(),
            b"PIV response"
        );
        session.clear().unwrap();
        assert_eq!(session.state(), Ok(State::Idle));
        establish(&mut session);
        session.protect(&[], empty, &mut []).unwrap();
        assert_eq!(
            session.unprotect(&[], status, &[0; 8], &mut []),
            Err(Error(TC_FFI_AUTH))
        );
        assert_eq!(session.state(), Ok(State::Idle));
    }
}

fn check_tlv_readers(mode: &str) {
    use tlv::{Error, ParseLimits, Profile::*, TagClass};
    let limits = ParseLimits {
        max_input: 7,
        max_value: 5,
        max_elements: 3,
        max_depth: 2,
        work: 0,
    };
    let input = [0x30, 3, 4, 1, b'A', 5, 0];
    for profile in [Der, Ber, Iso7816, Iso7816PadZero, Iso7816PadZeroFf] {
        let supported = mode != "disabled" && (profile != Ber || mode != "enabled");
        if !supported {
            assert_eq!(
                profile.read_header(&input, limits),
                Err(Error(TC_FFI_UNSUPPORTED))
            );
            assert_eq!(profile.read(&input, limits), Err(Error(TC_FFI_UNSUPPORTED)));
            assert_eq!(
                profile.read_tree(&input, limits),
                Err(Error(TC_FFI_UNSUPPORTED))
            );
            continue;
        }
        let header = profile.read_header(&input[..2], limits).unwrap();
        assert_eq!(header.tag, &[0x30]);
        assert_eq!(header.encoded, &input[..2]);
        assert_eq!(header.number, 16);
        assert_eq!(header.class, TagClass::Universal);
        assert!(header.constructed);
        assert_eq!(header.value_len, Some(3));
        let first = profile.read(&input, limits).unwrap();
        assert_eq!(first.header, header);
        assert_eq!(first.value, &input[2..5]);
        assert_eq!(first.encoded.as_ptr(), input.as_ptr());
        assert_eq!(first.value.as_ptr(), input[2..].as_ptr());
        assert_eq!(profile.read_tree(&input, limits), Ok(first));
        let next = profile.read(&input[first.encoded.len()..], limits).unwrap();
        assert_eq!(next.encoded, &[5, 0]);
        assert_eq!(next.header.value_len, Some(0));
        let bad = [0x30, 3, 4, 2, b'A'];
        assert!(profile.read(&bad, limits).is_ok());
        assert_eq!(profile.read_tree(&bad, limits), Err(Error(TC_FFI_INVALID)));
        assert_eq!(
            profile.read_header(&input[..1], limits),
            Err(Error(TC_FFI_MORE))
        );
        let tight = ParseLimits {
            max_elements: 1,
            ..limits
        };
        assert_eq!(profile.read_tree(&input, tight), Err(Error(TC_FFI_LIMIT)));
    }
    if matches!(mode, "full" | "card") {
        let indefinite = [0x30, 0x80, 4, 1, b'A', 0, 0];
        let header = Ber.read_header(&indefinite[..2], limits).unwrap();
        assert_eq!(header.value_len, None);
        assert_eq!(
            Ber.read(&indefinite, limits),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        let element = Ber.read_tree(&indefinite, limits).unwrap();
        assert_eq!(element.header, header);
        assert_eq!(element.encoded, indefinite);
        assert_eq!(element.value, &indefinite[2..5]);
        assert_eq!(
            Der.read_tree(&indefinite, limits),
            Err(Error(TC_FFI_INVALID))
        );
    }
    if mode != "disabled" {
        let card = [0x7f, 0x21, 0];
        let header = Iso7816.read_header(&card, limits).unwrap();
        assert_eq!(header.class, TagClass::Application);
        assert_eq!(header.tag, &card[..2]);
        assert_eq!(header.number, 33);
        assert!(header.constructed);
        for (first, class) in [(0x81, TagClass::ContextSpecific), (0xc1, TagClass::Private)] {
            let field = [first, 0];
            let header = Der.read_header(&field, limits).unwrap();
            assert_eq!(header.class, class);
            assert!(!header.constructed);
            assert_eq!(header.number, 1);
        }
    }
}

fn check_tlv(enabled: bool, full: bool) {
    use tlv::{Error, Profile::*};
    let tag = &[0x5f, 0x20];
    let mut output = [0xa5; 5];
    for profile in [Der, Iso7816, Ber, Iso7816PadZero, Iso7816PadZeroFf] {
        if full || (enabled && profile == Iso7816) {
            assert_eq!(profile.encoded_size(tag, 128), Ok(132));
            let mut exact = [0; 3];
            assert_eq!(
                profile.encode(tag, &[], &mut exact).unwrap(),
                &[0x5f, 0x20, 0]
            );
        } else {
            assert_eq!(profile.encoded_size(tag, 0), Err(Error(TC_FFI_UNSUPPORTED)));
            assert_eq!(
                profile.encode(tag, &[], &mut output),
                Err(Error(TC_FFI_UNSUPPORTED))
            );
        }
    }
    assert_eq!(output, [0xa5; 5]);
    if !enabled {
        return;
    }
    assert_eq!(
        Iso7816.encoded_size(tag, usize::MAX),
        Err(Error(TC_FFI_LIMIT))
    );
    assert_eq!(
        Iso7816.encode(&[0x5f], &[], &mut output),
        Err(Error(TC_FFI_INVALID))
    );
    assert_eq!(
        Iso7816.encode(tag, b"abc", &mut output),
        Err(Error(TC_FFI_LIMIT))
    );
    assert_eq!(output, [0xa5; 5]);

    // Check the raw count on failure, including output aliasing hidden by safe slices.
    let mut count = usize::MAX;
    let profile = TC_FFI_TLV_ISO7816;
    unsafe {
        assert_eq!(
            TC_FFI_tlv_encoded_size(u32::MAX, tag.as_ptr(), tag.len(), 0, &mut count),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_tlv_encoded_size(profile, tag.as_ptr(), tag.len(), 0, core::ptr::null_mut()),
            TC_FFI_ARGUMENT
        );
        let bytes = output.as_mut_ptr();
        assert_eq!(
            TC_FFI_tlv_encode(
                profile,
                tag.as_ptr(),
                tag.len(),
                bytes,
                1,
                bytes,
                5,
                &mut count
            ),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_tlv_encode(
                profile,
                tag.as_ptr(),
                tag.len(),
                tag.as_ptr(),
                2,
                bytes,
                4,
                &mut count
            ),
            TC_FFI_LIMIT
        );
    }
    assert_eq!(count, usize::MAX);
    assert_eq!(output, [0xa5; 5]);
    assert_eq!(
        Iso7816.encode(tag, b"x", &mut output).unwrap(),
        b"\x5f\x20\x01x"
    );
    assert_eq!(output[4], 0xa5);
}

fn check_aamva(full: bool) {
    use aamva::{find_field, find_subfile, Error};

    let payload = b"@\n\x1e\rANSI 999999100002ID00410003ZT00440017ID\rZT\nZTA012345\nZTB\r";
    let subfile = find_subfile(payload, b"ZT");
    if !full {
        assert_eq!(subfile, Err(Error(TC_FFI_UNSUPPORTED)));
        assert_eq!(
            find_field(&payload[44..], b"ZTA"),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        return;
    }

    let zt = subfile.unwrap().unwrap();
    assert_eq!(zt, &payload[44..]);
    assert_eq!(zt.as_ptr(), payload[44..].as_ptr());
    assert_eq!(find_subfile(payload, b"DL"), Ok(None));
    assert_eq!(find_subfile(payload, b"Zt"), Err(Error(TC_FFI_ARGUMENT)));
    assert_eq!(
        find_subfile(&payload[..60], b"ZT"),
        Err(Error(TC_FFI_INVALID))
    );

    let mut legacy = *payload;
    legacy[15..17].copy_from_slice(b"00");
    assert_eq!(find_subfile(&legacy, b"ZT"), Err(Error(TC_FFI_UNSUPPORTED)));

    let value = find_field(zt, b"ZTA").unwrap().unwrap();
    assert_eq!(value, "012345");
    assert_eq!(value.as_ptr(), payload[50..].as_ptr());
    assert_eq!(find_field(zt, b"ZTB"), Ok(Some("")));
    assert_eq!(find_field(zt, b"ZTC"), Ok(None));
    assert_eq!(find_field(zt, b"ZT0"), Err(Error(TC_FFI_ARGUMENT)));
    assert_eq!(
        find_field(b"ZT\nZTA1\nZTA2\r", b"ZTA"),
        Err(Error(TC_FFI_INVALID))
    );
}

fn check_gzip(full: bool) {
    assert_eq!(
        (gzip::CODE_BITS, gzip::LITERAL_CODES, gzip::DISTANCE_CODES),
        (15, 288, 32)
    );
    let member = decode_hex("1f8b08000000000002ff4b4c4a0600c241243503000000");
    let mut output = [0xa5; 7];
    let mut work = 100_000;
    if !full {
        assert_eq!(
            gzip::decode(&member, &mut output, &mut work),
            Err(gzip::Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(output, [0xa5; 7]);
        assert_eq!(work, 100_000);
        return;
    }
    let mut pair = member.repeat(2);
    assert_eq!(
        gzip::decode(&pair, &mut output, &mut work).unwrap(),
        b"abcabc"
    );
    assert_eq!(output[6], 0xa5);
    let cost = 100_000 - work;
    let mut short = cost - 1;
    assert_eq!(
        gzip::decode(&pair, &mut output, &mut short),
        Err(gzip::Error(TC_FFI_LIMIT))
    );
    assert!(short < cost - 1);
    assert_eq!(output, [0; 7]);
    assert_eq!(
        gzip::decode(&pair, &mut output[..5], &mut work),
        Err(gzip::Error(TC_FFI_LIMIT))
    );
    let crc = pair.len() - 8;
    pair[crc] ^= 1;
    output.fill(0xa5);
    assert_eq!(
        gzip::decode(&pair, &mut output, &mut work),
        Err(gzip::Error(TC_FFI_INVALID))
    );
    assert_eq!(output, [0; 7]);

    let mut written = usize::MAX;
    let destination = parse::workspace(&mut output);
    let aliased = std::ptr::addr_of_mut!(written);
    // SAFETY: Both pointers refer to one live usize. The adapter must reject
    // overlapping output storage before modifying either counter.
    assert_eq!(
        unsafe { TC_FFI_gzip_decode(parse::span(&member), aliased, destination, aliased) },
        TC_FFI_ARGUMENT
    );
    assert_eq!(written, usize::MAX);
    let destination = parse::workspace(&mut output);
    // SAFETY: Both counters and the output buffer remain separate and live.
    assert_eq!(
        unsafe { TC_FFI_gzip_decode(parse::span(&pair), &mut work, destination, &mut written) },
        TC_FFI_INVALID
    );
    assert_eq!(written, usize::MAX);
}

fn check_apdu(full: bool) {
    use apdu::{classify_status, Command, Error, Kind, LengthFormat, Response, StatusClass::*};
    use apdu::{Channel, Step};
    let command = Command {
        header: [0, 0xa4, 4, 0],
        data: &[0x12, 0x34],
        ne: 256,
        format: LengthFormat::Short,
        kind: Kind::Standard,
    };
    let mut output = [0xa5; 11];
    if !full {
        let disabled = Error(ffi::TC_FFI_UNSUPPORTED);
        assert_eq!(command.encoded_len(), Err(disabled));
        assert!(matches!(Channel::new(LengthFormat::Short, 3, 255, 258), Err(e) if e == disabled));
        assert_eq!(command.encode_into(&mut output), Err(disabled));
        assert_eq!(Response::read(&[0x90, 0]), Err(disabled));
        assert_eq!(classify_status(0x9000), Err(disabled));
        assert_eq!(output, [0xa5; 11]);
        return;
    }
    assert_eq!(command.encoded_len(), Ok(8));
    let mut channel = Channel::new(LengthFormat::Short, 3, 255, 258).unwrap();
    channel.restrict(0, 4, false).unwrap();
    assert!(
        matches!(channel.begin(command).unwrap(), Step::Send { command: bytes, .. }
        if bytes == decode_hex("00a4040002123402"))
    );
    assert!(
        matches!(channel.resume(&[0xaa, 0x61, 1]).unwrap(), Step::Send { command: bytes, .. }
        if bytes == decode_hex("00c0000001"))
    );
    assert!(matches!(
        channel.resume(&[0xbb, 0x90, 0]).unwrap(),
        Step::Complete(Response {
            data: [0xaa, 0xbb],
            status_word: 0x9000
        })
    ));
    assert_eq!(channel.exchanges_left().unwrap(), 1);
    let proprietary = Command {
        header: [0x90, 1, 2, 3],
        kind: Kind::Proprietary,
        ..command
    };
    let reply = channel
        .transceive(proprietary, |_, _| Ok(vec![0x61, 1]))
        .unwrap();
    assert_eq!(reply.status_word, 0x6101);
    let mut aborted = Channel::new(LengthFormat::Short, 2, 255, 258).unwrap();
    aborted.begin(command).unwrap();
    aborted.abort().unwrap();
    assert!(aborted.begin(command).is_err());
    assert_eq!(
        command.encode_into(&mut output[..7]),
        Err(Error(ffi::TC_FFI_LIMIT))
    );
    assert_eq!(output, [0xa5; 11]);
    assert_eq!(
        command.encode_into(&mut output).unwrap(),
        decode_hex("00a4040002123400")
    );
    let custom = Command {
        header: [0x90, 1, 2, 3],
        ne: 65536,
        format: LengthFormat::Extended,
        kind: Kind::Proprietary,
        ..command
    };
    assert_eq!(custom.encoded_len(), Ok(11));
    assert_eq!(
        custom.encode_into(&mut output).unwrap(),
        decode_hex("9001020300000212340000")
    );
    assert_eq!(
        Command {
            kind: Kind::Standard,
            ..custom
        }
        .encoded_len(),
        Err(Error(ffi::TC_FFI_UNSUPPORTED))
    );
    assert_eq!(
        Command { ne: 257, ..command }.encoded_len(),
        Err(Error(ffi::TC_FFI_ARGUMENT))
    );
    let frame = decode_hex("deadbeef9000");
    let response = Response::read(&frame).unwrap();
    assert_eq!(response.data, &frame[..4]);
    assert_eq!(response.status_word, 0x9000);
    for (sw, class) in [
        (0x9000, Success),
        (0x6102, MoreData),
        (0x6282, Warning),
        (0x6500, Execution),
        (0x6c10, WrongLe),
        (0x6a82, Checking),
        (0x9100, Proprietary),
        (0x6000, Invalid),
    ] {
        assert_eq!(classify_status(sw), Ok(class));
    }
    for bad in ["90", "6000", "016a82"] {
        assert_eq!(
            Response::read(&decode_hex(bad)),
            Err(Error(ffi::TC_FFI_INVALID))
        );
    }
}

fn check_twic_privacy(full: bool) {
    use identity::{Error, PrivacyKey};

    let card = decode_hex("dfc10118c010000102030405060708090a0b0c0d0e0fc10108c20100");
    let barcode = "DCF10118C010000102030405060708090A0B0C0D0E0FC10108C20100";
    let key_bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
    let mut buffer = [0xee; 32];
    let plain = b"TWIC synthetic";
    buffer[..plain.len()].copy_from_slice(plain);
    let before = buffer;
    let key = PrivacyKey::new(key_bytes);
    let decoded = [
        PrivacyKey::from_card(&card),
        PrivacyKey::from_contents(&card[4..]),
        PrivacyKey::from_barcode(barcode),
    ];
    if !full {
        for result in decoded {
            assert_eq!(result.err(), Some(Error(TC_FFI_UNSUPPORTED)));
        }
        assert_eq!(
            key.encrypt_in_place(&mut buffer, plain.len()),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(
            key.decrypt_in_place(&mut buffer),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(buffer, before);
        return;
    }
    for result in decoded {
        assert_eq!(result.unwrap().as_bytes(), &key_bytes);
    }
    let decode = |encoding, output: &mut [u8]| {
        let key = TC_FFI_workspace {
            data: output.as_mut_ptr().cast(),
            capacity: output.len(),
        };
        // SAFETY: The card bytes and exclusive destination stay disjoint for this call.
        unsafe { TC_FFI_twic_tpk_read(bytes(&card), encoding, key) }
    };
    let mut output = [0xa5; 17];
    assert_eq!(
        decode(TC_FFI_TWIC_TPK_CARD, &mut output[..15]),
        TC_FFI_LIMIT
    );
    assert_eq!(decode(u32::MAX, &mut output), TC_FFI_ARGUMENT);
    assert_eq!(output, [0xa5; 17]);
    assert_eq!(decode(TC_FFI_TWIC_TPK_CARD, &mut output), TC_FFI_OK);
    assert_eq!(&output[..16], &key_bytes);
    assert_eq!(output[16], 0xa5);
    assert_eq!(
        PrivacyKey::from_card(&card[4..]).err(),
        Some(Error(TC_FFI_INVALID))
    );
    assert_eq!(
        PrivacyKey::from_barcode(&barcode[..55]).err(),
        Some(Error(TC_FFI_INVALID))
    );
    assert_eq!(PrivacyKey::encrypted_len(16), Ok(32));
    assert_eq!(
        PrivacyKey::encrypted_len(usize::MAX),
        Err(Error(TC_FFI_LIMIT))
    );
    assert_eq!(
        key.encrypt_in_place(&mut buffer, 33),
        Err(Error(TC_FFI_ARGUMENT))
    );
    assert_eq!(
        key.decrypt_in_place(&mut buffer[..15]),
        Err(Error(TC_FFI_ARGUMENT))
    );
    assert_eq!(buffer, before);
    let expected = decode_hex("78d74a5163676a2af47049e0cda21db5");
    assert_eq!(
        key.encrypt_in_place(&mut buffer, plain.len()).unwrap(),
        expected
    );
    assert_eq!(&buffer[16..], &[0xee; 16]);
    let mut modified = buffer;
    // The fixture's encrypted all-zero block has invalid zero-length padding.
    modified[..16].copy_from_slice(&decode_hex("c6a13b37878f5b826f4f8162a1c8d879"));
    assert_eq!(
        key.decrypt_in_place(&mut modified[..16]),
        Err(Error(TC_FFI_ERROR))
    );
    assert_eq!(&modified[..16], &[0; 16]);
    assert_eq!(&modified[16..], &[0xee; 16]);
    assert_eq!(key.decrypt_in_place(&mut buffer[..16]).unwrap(), plain);
    assert_eq!(&buffer[plain.len()..16], &[0; 2]);
    assert_eq!(&buffer[16..], &[0xee; 16]);
}

fn check_twic_uuid(enabled: bool) {
    use identity::{Error, Fascn, NexgenUuid};

    // TWIC Part 2 v5 Appendix D, agency 7099, system 1055, credential 048796.
    let uuid = [
        0x91, 0xbe, 0x20, 0x94, 0xf6, 0xdc, 0x53, 0x49, 0x80, 0, 0x40, 0x90, 0xe4, 0x9e, 0x50, 0x5c,
    ];
    let number = 70_991_055_048_796;
    if !enabled {
        assert_eq!(NexgenUuid::decode(&uuid), Err(Error(TC_FFI_UNSUPPORTED)));
        assert_eq!(NexgenUuid::encode(number), Err(Error(TC_FFI_UNSUPPORTED)));
        assert_eq!(
            NexgenUuid::matches_fascn(&uuid, &[0; TC_FFI_FASCN_BYTES as usize]),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        return;
    }
    assert_eq!(NexgenUuid::decode(&uuid).unwrap().number(), number);
    assert_eq!(NexgenUuid::encode(number), Ok(uuid));
    assert_eq!(
        NexgenUuid::encode(100_000_000_000_000),
        Err(Error(TC_FFI_ARGUMENT))
    );

    let mut fields = Fascn {
        agency: 7099,
        system: 1055,
        credential: 48796,
        series: 0,
        issue: 0,
        person: 0,
        category: 0,
        organization: 0,
        association: 0,
    };
    let mut encoded = fields.encode().unwrap();
    assert_eq!(NexgenUuid::matches_fascn(&uuid, &encoded), Ok(true));
    fields.credential += 1;
    assert_eq!(
        NexgenUuid::matches_fascn(&uuid, &fields.encode().unwrap()),
        Ok(false)
    );
    let mut corrupt = uuid;
    corrupt[7] ^= 1;
    assert_eq!(NexgenUuid::decode(&corrupt), Err(Error(TC_FFI_INVALID)));
    assert_eq!(
        NexgenUuid::matches_fascn(&corrupt, &encoded),
        Err(Error(TC_FFI_INVALID))
    );
    encoded[0] ^= 1;
    assert_eq!(
        NexgenUuid::matches_fascn(&uuid, &encoded),
        Err(Error(TC_FFI_INVALID))
    );
}

fn check_identity(full: bool) {
    use identity::{ChuidProfile::*, Encoding::*, Error, Fascn};
    let fields = Fascn {
        agency: 1,
        system: 2,
        credential: 3,
        series: 4,
        issue: 5,
        person: 9_999_999_999,
        category: 6,
        organization: 7,
        association: 8,
    };
    if !full {
        assert!(matches!(fields.encode(), Err(Error(TC_FFI_UNSUPPORTED))));
        assert!(matches!(
            Fascn::read(&[0; 25]),
            Err(Error(TC_FFI_UNSUPPORTED))
        ));
        assert!(matches!(
            Piv.read(&[], Container),
            Err(Error(TC_FFI_UNSUPPORTED))
        ));
        return;
    }
    let encoded = fields.encode().unwrap();
    assert!(Fascn::read(&encoded).unwrap() == fields);
    assert_eq!(
        Fascn {
            person: 10_000_000_000,
            ..fields
        }
        .encode(),
        Err(Error(TC_FFI_ARGUMENT))
    );
    let prefix = [
        &[0x30u8, 25][..],
        &encoded,
        &[0x34, 16],
        &[0; 16],
        b"\x35\x0820360229",
    ]
    .concat();
    let end = b"\xfe\x00";
    let unsigned = [prefix.as_slice(), end].concat();
    let parsed = TwicUnsigned.read(&unsigned, Contents).unwrap();
    assert_eq!(parsed.fascn, encoded);
    assert!(parsed.signed_content.is_none() && parsed.signature.is_none());
    assert!(matches!(
        TwicSigned.read(&unsigned, Contents),
        Err(Error(TC_FFI_INVALID))
    ));
    let signed = [prefix.as_slice(), b"\x3e\x01x", end].concat();
    let twic = TwicSigned.read(&signed, Contents).unwrap();
    assert_eq!(twic.signed_content, Some([prefix.as_slice(), end]));
    assert_eq!(twic.signature, Some(b"x".as_slice()));
    assert_eq!(twic.expiration, b"20360229");
    assert_eq!(twic.card_uuid, [0; 16]);
    assert!(twic.cardholder_uuid.is_none() && twic.authentication_key_map.is_none());
    let legacy = [prefix.as_slice(), b"\x3d\0\x3e\x01x", end].concat();
    assert_eq!(
        PivSp800_73_4
            .read(&legacy, Contents)
            .unwrap()
            .authentication_key_map,
        Some(b"".as_slice())
    );
    let mut scratch = [u64::MAX; 9];
    let mut wire = [0xa5; 25];
    let mut layout = [usize::MAX; 16];
    unsafe {
        let ptr = scratch.as_mut_ptr();
        assert_eq!(
            TC_FFI_fascn_read(encoded.as_ptr(), 25, ptr, 8),
            TC_FFI_LIMIT
        );
        assert_eq!(TC_FFI_fascn_read(ptr.cast(), 25, ptr, 9), TC_FFI_ARGUMENT);
        assert_eq!(scratch, [u64::MAX; 9]);
        scratch = [0; 9];
        scratch[0] = 1 << 16;
        assert_eq!(
            TC_FFI_fascn_write(scratch.as_ptr(), 9, wire.as_mut_ptr(), 25),
            TC_FFI_ARGUMENT
        );
        scratch[0] = 0;
        assert_eq!(
            TC_FFI_fascn_write(scratch.as_ptr(), 9, wire.as_mut_ptr(), 24),
            TC_FFI_LIMIT
        );
        assert_eq!(wire, [0xa5; 25]);
        let ptr = layout.as_mut_ptr();
        let read = TC_FFI_piv_chuid_read;
        assert_eq!(
            read(signed.as_ptr(), signed.len(), 0, 1, ptr, 15),
            TC_FFI_LIMIT
        );
        assert_eq!(
            read(signed.as_ptr(), signed.len(), 0, u32::MAX, ptr, 16),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            read(ptr.cast(), signed.len(), 0, 1, ptr, 16),
            TC_FFI_ARGUMENT
        );
        assert_eq!(layout, [usize::MAX; 16]);
    }
}

fn check_lds(full: bool) {
    use parse::ParseLimits;
    let limits = ParseLimits {
        max_input: 512,
        max_value: 512,
        max_elements: 100,
        max_depth: 12,
        work: 10000,
    };
    let der = decode_hex("3060020100300b0609608648016503040201304e30250201010420ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad30250201100420e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    if !full {
        assert_eq!(
            lds::read(&der, limits).unwrap_err(),
            lds::Error(TC_FFI_UNSUPPORTED)
        );
        return;
    }
    let parsed = lds::read(&der, limits).unwrap();
    assert_eq!(parsed.version, 0);
    assert_eq!(parsed.lds_version, None);
    assert_eq!(parsed.unicode_version, None);
    let mut version_one = vec![0x30, 0x70, 2, 1, 1];
    version_one.extend_from_slice(&der[5..]);
    version_one.extend_from_slice(b"0\x0e\x13\x040108\x13\x06040000");
    let metadata = lds::read(&version_one, limits).unwrap();
    assert_eq!(metadata.version, 1);
    assert_eq!(metadata.lds_version, Some(&b"0108"[..]));
    assert_eq!(metadata.unicode_version, Some(&b"040000"[..]));
    assert_eq!(parsed.algorithm, TC_FFI_SHA256);
    assert_eq!(parsed.groups, 0x8001);
    assert_eq!(parsed.hashes, &der[18..]);
    assert_eq!(lds::hash(&der, 1, limits), Ok(Some(&der[27..59])));
    assert_eq!(lds::check(&der, 1, &[b"abc"], limits), Ok(Some(true)));
    assert_eq!(parsed.hash(1, limits), Ok(Some(&der[27..59])));
    assert_eq!(parsed.hash(2, limits), Ok(None));
    assert_eq!(parsed.check(1, &[b"a", b"bc"], limits), Ok(Some(true)));
    assert_eq!(parsed.check(1, &[b"bc", b"a"], limits), Ok(Some(false)));
    assert_eq!(parsed.check(16, &[], limits), Ok(Some(true)));
    assert_eq!(parsed.check(2, &[], limits), Ok(None));
    assert_eq!(parsed.hash(17, limits), Err(lds::Error(TC_FFI_ARGUMENT)));
    // Check raw ABI failure atomicity beyond the safe wrappers.
    let mut remaining = 10000usize;
    let mut range = [usize::MAX; 2];
    let mut matched = 99u32;
    unsafe {
        assert_eq!(
            TC_FFI_lds_hash_find(
                der.as_ptr(),
                der.len(),
                2,
                limits.native(),
                &mut remaining,
                range.as_mut_ptr(),
                2
            ),
            TC_FFI_END
        );
        assert_eq!(range, [usize::MAX; 2]);
        assert_eq!(
            TC_FFI_lds_hash_check(
                der.as_ptr(),
                der.len(),
                1,
                core::ptr::null(),
                1,
                limits.native(),
                &mut remaining,
                &mut matched
            ),
            TC_FFI_ARGUMENT
        );
        let ptr = &mut remaining as *mut usize;
        let part = TC_FFI_bytes {
            data: ptr.cast(),
            length: 1,
        };
        let saved = remaining;
        assert_eq!(
            TC_FFI_lds_hash_check(
                der.as_ptr(),
                der.len(),
                1,
                &part,
                1,
                limits.native(),
                ptr,
                &mut matched
            ),
            TC_FFI_ARGUMENT
        );
        assert_eq!(matched, 99);
        assert_eq!(remaining, saved);
    }
    let octets = [
        &[36, 128, 4, 3][..],
        &der[..3],
        &[4, 95],
        &der[3..],
        &[0, 0],
    ]
    .concat();
    let mut buf = [0; 98];
    assert_eq!(
        lds::read_content(&octets, &mut buf[..97], limits).unwrap_err(),
        lds::Error(TC_FFI_LIMIT)
    );
    assert_eq!(
        lds::read_content(&octets, &mut buf, limits)
            .unwrap()
            .encoded,
        der
    );
}

fn check_x509_signature(certificate: &[u8], issuer: &[u8], enabled: bool) {
    use parse::{Error, ParseLimits};
    use validation::verify_signature;
    let limits = ParseLimits {
        max_input: 4096,
        max_value: 4096,
        max_elements: 512,
        max_depth: 32,
        work: 10_000_000,
    };
    let mut budget = limits;
    let verified = verify_signature(certificate, issuer, &mut budget);
    if !enabled {
        assert_eq!(verified, Err(Error(TC_FFI_UNSUPPORTED)));
        assert_eq!(budget.work, limits.work);
        return;
    }
    verified.unwrap();
    // SAFETY: Both DER slices are live. A missing work counter is an
    // argument error that the native interface handles before parsing.
    let status = unsafe {
        TC_FFI_x509_verify_signature(
            parse::span(certificate),
            parse::span(issuer),
            limits.native(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, TC_FFI_ARGUMENT);
    let cost = limits.work - budget.work;
    assert!(cost > certificate.len() + issuer.len());
    for work in [0, certificate.len() + issuer.len(), cost - 1] {
        budget.work = work;
        assert_eq!(
            verify_signature(certificate, issuer, &mut budget),
            Err(Error(TC_FFI_LIMIT))
        );
    }
    budget.work = cost;
    verify_signature(certificate, issuer, &mut budget).unwrap();
    assert_eq!(budget.work, 0);
    budget = limits;
    budget.max_depth = 33;
    assert_eq!(
        verify_signature(certificate, issuer, &mut budget),
        Err(Error(TC_FFI_LIMIT))
    );
    assert_eq!(budget.work, limits.work);
    let mut altered = certificate.to_vec();
    *altered.last_mut().unwrap() ^= 1;
    let short_leaf = &certificate[..certificate.len() - 1];
    let short_issuer = &issuer[..issuer.len() - 1];
    for (leaf, signer, charged) in [
        (altered.as_slice(), issuer, cost),
        (short_leaf, issuer, short_leaf.len()),
        (
            certificate,
            short_issuer,
            certificate.len() + short_issuer.len(),
        ),
    ] {
        budget = limits;
        assert_eq!(
            verify_signature(leaf, signer, &mut budget),
            Err(Error(TC_FFI_INVALID))
        );
        assert_eq!(limits.work - budget.work, charged);
    }
}

fn check_store(mode: &str, trust: &validation::Trust<'_>, good: &[u8]) {
    use parse::Error;
    use x509_store::{Records, Store};
    let records = trust.records();
    let capacity = records
        .anchors
        .iter()
        .chain(records.candidates)
        .chain(records.crls)
        .map(|der| der.len())
        .sum::<usize>();
    if !matches!(mode, "full" | "card") {
        assert!(matches!(
            Store::new(2, capacity),
            Err(Error(TC_FFI_UNSUPPORTED))
        ));
        return;
    }
    assert!(matches!(
        Store::new(0, capacity),
        Err(Error(TC_FFI_ARGUMENT))
    ));
    assert!(matches!(Store::new(2, 0), Err(Error(TC_FFI_ARGUMENT))));
    let small = Store::new(2, capacity - 1).unwrap();
    assert!(matches!(small.prepare(records), Err(Error(TC_FFI_LIMIT))));
    let store = Store::new(2, capacity).unwrap();
    assert!(store.acquire().unwrap().is_none());
    let mut staged = {
        let copy = records.anchors[0].to_vec();
        store
            .prepare(Records {
                anchors: &[&copy],
                ..records
            })
            .unwrap()
    };
    staged.publish(0).unwrap();
    assert_eq!(staged.publish(0), Err(Error(TC_FFI_ARGUMENT)));
    drop(staged);
    let first = store.acquire().unwrap().unwrap();
    let second = store.acquire().unwrap().unwrap();
    assert_eq!(first.revision(), 1);
    assert_eq!(first.records(), records);
    let mut empty = store.prepare(Records::default()).unwrap();
    assert_eq!(empty.publish(0), Err(Error(TC_FFI_STALE)));
    assert_eq!(store.acquire().unwrap().unwrap().revision(), 1);
    assert!(matches!(store.prepare(records), Err(Error(TC_FFI_LIMIT))));
    empty.publish(1).unwrap();
    let removed = store.acquire().unwrap().unwrap();
    assert_eq!(removed.revision(), 2);
    assert_eq!(removed.records(), Records::default());
    assert_eq!(
        removed.trust(trust.at).validate_certificate(good),
        Err(Error(TC_FFI_ARGUMENT))
    );
    assert_eq!(first.records(), records);
    if mode == "full" {
        let report = first.trust(trust.at).validate_certificate(good).unwrap();
        assert_eq!(report.anchor_index, Some(0));
        assert!(report.revocation_checked);
    }
    drop(first);
    assert!(matches!(store.prepare(records), Err(Error(TC_FFI_LIMIT))));
    drop(second);
    drop(store.prepare(records).unwrap());
    store.prepare(records).unwrap().publish(2).unwrap();
    assert_eq!(removed.records(), Records::default());
    let restored = store.acquire().unwrap().unwrap();
    assert_eq!(restored.revision(), 3);
    assert_eq!(restored.records(), records);
    drop(removed);

    store
        .prepare(restored.records())
        .unwrap()
        .publish(3)
        .unwrap();
    let copied = store.acquire().unwrap().unwrap();
    assert_eq!(copied.revision(), 4);
    assert_eq!(copied.records(), records);
    assert_ne!(
        copied.records().anchors[0].as_ptr(),
        restored.records().anchors[0].as_ptr()
    );
    drop(restored);

    // Reuse the source slot. Even the root in candidates grants no trust.
    let candidates_only = Records {
        candidates: copied.records().candidates,
        ..Records::default()
    };
    store.prepare(candidates_only).unwrap().publish(4).unwrap();
    let untrusted = store.acquire().unwrap().unwrap();
    assert_eq!(untrusted.revision(), 5);
    assert_eq!(untrusted.records(), candidates_only);
    assert_eq!(
        untrusted.trust(trust.at).validate_certificate(good),
        Err(Error(TC_FFI_ARGUMENT))
    );
    assert_eq!(copied.records(), records);
}

fn check_validation(mode: &str) {
    use validation::{Revocation, Trust, UtcTime, ValidationCompatibility};
    let base = std::path::PathBuf::from(std::env::var_os("TC_VALIDATION_VECTORS").unwrap());
    crl_prepare_clients::check(&base, mode);
    path_clients::check(&base, mode);
    piv_proof_clients::check(&base, mode == "full");
    let pkits = |name: &str| std::fs::read(base.join("x509/nist/pkits").join(name)).unwrap();
    let root = pkits("certs/TrustAnchorRootCertificate.crt");
    let issuer = pkits("certs/GoodCACert.crt");
    let good = pkits("certs/ValidCertificatePathTest1EE.crt");
    let revoked = pkits("certs/InvalidRevokedEETest3EE.crt");
    let crl = pkits("crls/TrustAnchorRootCRL.crl");
    let ca = pkits("crls/GoodCACRL.crl");
    let roots: &[&[u8]] = &[&root];
    let mut trust = Trust::new(
        roots,
        UtcTime {
            year: 2026,
            month: 9,
            day: 29,
            hour: 18,
            minute: 0,
            second: 0,
        },
    );
    assert_eq!(
        Trust::new(&[], trust.at).validate_certificate(&good),
        Err(parse::Error(TC_FFI_ARGUMENT))
    );
    let candidates: &[&[u8]] = &[&issuer, &root];
    trust.candidates = candidates;
    let crls: &[&[u8]] = &[&crl, &ca];
    trust.crls = crls;
    check_store(mode, &trust, &good);
    trust.crls = &[];
    if mode == "card" {
        return check_nexgen_validation(&base, false);
    }
    if mode != "full" {
        check_x509_signature(&good, &issuer, false);
        assert_eq!(
            trust.validate_certificate(&good),
            Err(parse::Error(TC_FFI_UNSUPPORTED))
        );
        return;
    }
    assert_eq!(
        trust.validate_certificate(&good),
        Err(parse::Error(TC_FFI_UNAVAILABLE))
    );
    trust.compatibility = ValidationCompatibility::CMS_BER_ENVELOPE;
    assert_eq!(
        trust.validate_certificate(&good),
        Err(parse::Error(TC_FFI_ARGUMENT))
    );
    trust.compatibility = ValidationCompatibility::CRL_THIS_UPDATE;
    assert_eq!(
        trust.validate_certificate(&good),
        Err(parse::Error(TC_FFI_UNAVAILABLE))
    );
    trust.compatibility = ValidationCompatibility::STRICT;
    trust.revocation = Revocation::WhenAvailable;
    assert!(
        !trust
            .validate_certificate(&good)
            .unwrap()
            .revocation_checked
    );
    trust.revocation = Revocation::Required;
    trust.crls = crls;
    let policy = validation::RevocationOptions::default();
    let clear = trust
        .check_path_revocation(&[&issuer, &good], 0, &policy)
        .unwrap();
    assert!(clear.revoked.is_none());
    let rejected = trust
        .check_path_revocation(&[&issuer, &revoked], 0, &policy)
        .unwrap();
    assert_eq!(rejected.revoked.unwrap().certificate_index, 1);
    let report = trust.validate_certificate(&good).unwrap();
    assert_eq!(report.anchor_index, Some(0));
    assert!(report.revocation_checked && report.remaining < trust.work);
    assert_eq!(
        trust.validate_certificate(&revoked),
        Err(parse::Error(TC_FFI_REVOKED))
    );
    trust.work = 0;
    assert_eq!(
        trust.validate_certificate(&good),
        Err(parse::Error(TC_FFI_LIMIT))
    );

    check_nexgen_validation(&base, true);
}

fn check_piv_inventory(base: &Path, trust: &validation::Trust<'_>) {
    use piv_link::{Link, Options};
    use piv_objects::{
        inventory::{ObjectState, Plan, ProofKeys, ProofPlan},
        report::{CheckKind, CheckOutcome, Requirement},
        PivApplication,
    };
    use piv_proof::{KeyPolicy, RsaPadding};
    let capture =
        std::fs::read_to_string(base.join("twic/synthetic/nexgen/apdu-contact.txt")).unwrap();
    let lines: Vec<_> = capture.lines().collect();
    let mut pairs = lines[3..77]
        .iter()
        .chain(&lines[3..77])
        .chain(&lines[106..109]);
    let mut transport = |command: &[u8], output: &mut [u8]| {
        let (request, response) = pairs.next()?.split_once(' ')?;
        assert_eq!(command, decode_hex(request));
        let bytes = decode_hex(response);
        output[..bytes.len()].copy_from_slice(&bytes);
        Some(bytes.len())
    };
    let mut scratch = [0; 4096];
    {
        let mut link = Link::new(&mut transport, Options::new(100)).unwrap();
        link.select(PivApplication::Twic, false, &mut scratch)
            .unwrap();
        let inventory = link.inventory(Plan::default()).unwrap();
        assert_eq!(inventory.entries().len(), 12);
        let item = inventory.find(0x3000).unwrap().unwrap();
        assert_eq!(item.state, ObjectState::Present);
        assert_eq!(item.value.unwrap(), &item.encoded.unwrap()[4..]);
    }
    {
        let mut link = Link::new(&mut transport, Options::new(100)).unwrap();
        link.select(PivApplication::Twic, false, &mut scratch)
            .unwrap();
        let plan = ProofPlan {
            keys: ProofKeys::CARD_AUTHENTICATION,
            policy: KeyPolicy {
                at: trust.at,
                profile: validation::CardProfile::TwicNexgen,
                rsa_padding: RsaPadding::Pkcs1V15,
                allow_rsa1024: false,
            },
            requirements: &[Requirement {
                kind: CheckKind::KeyProof,
                key_reference: 0x9e,
                container: 0,
            }],
            proof_work: u32::MAX,
            piv_legacy: false,
            pool_bytes: Plan::default().pool_bytes,
        };
        let report = link
            .prove_keys(plan, trust, &mut |out| {
                for (i, byte) in out.iter_mut().enumerate() {
                    *byte = 0x5a ^ i as u8;
                }
                true
            })
            .unwrap();
        assert!(report.accepted);
        assert_eq!(
            report.first_matches[0].unwrap().outcome,
            CheckOutcome::Passed
        );
    }
    assert!(pairs.next().is_none());
}

fn check_nexgen_validation(base: &Path, full: bool) {
    use validation::{
        CardKey, CardProfile, CmsRequest, OcspEvidence, Trust, UtcTime, ValidationCompatibility,
    };
    let read = |name: &str| std::fs::read(base.join("twic/synthetic/nexgen").join(name)).unwrap();
    let root = read("root.der");
    let issuer = read("issuer.der");
    let signer = read("signer.der");
    let crl = read("root-crl.der");
    let ca = read("issuer-crl.der");
    let anchors: &[&[u8]] = &[&root];
    let mut trust = Trust::new(
        anchors,
        UtcTime {
            year: 2026,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        },
    );
    let candidates: &[&[u8]] = &[&signer, &issuer, &root];
    trust.candidates = candidates;
    let crls: &[&[u8]] = &[&crl, &ca];
    trust.crls = crls;
    let encoded = read("signed-chuid.bin");
    let chuid = identity::ChuidProfile::TwicSigned
        .read(&encoded, identity::Encoding::Container)
        .unwrap();
    let card = read("card.der");
    piv_object_clients::check_identifiers(
        &card,
        chuid.fascn.try_into().unwrap(),
        chuid.card_uuid.try_into().unwrap(),
    );
    check_x509_signature(&card, &issuer, true);
    let mut budget = parse::ParseLimits {
        max_input: 4096,
        max_value: 4096,
        max_elements: 1024,
        max_depth: 16,
        work: 2_000_000,
    };
    validation::check_issuer(&card, &issuer[97..133], &issuer[133..427], &mut budget).unwrap();
    assert_eq!(
        validation::check_issuer(&card, &issuer[31..65], &issuer[133..427], &mut budget),
        Err(parse::Error(TC_FFI_INVALID))
    );
    let key = &issuer[133..427];
    let algorithm = &card[744..759];
    let signature = &card[764..];
    let mut work = 2_000_000;
    let spki = x509_trust_anchor::PublicKey::read(key).unwrap();
    assert_eq!(spki.bits.unwrap().get(), 2048);
    let mut parts = [&card[4..80], &[][..], &card[80..744]];
    validation::verify_message(&parts, algorithm, signature, key, &mut work).unwrap();
    parts.reverse();
    assert_eq!(
        validation::verify_message(&parts, algorithm, signature, key, &mut work),
        Err(parse::Error(TC_FFI_INVALID))
    );
    let mut digest = [0; 32];
    if full {
        hashing::Algorithm::Sha256
            .digest(&card[4..744], &mut digest)
            .unwrap();
        let mut budget = 2_000_000;
        let proof = key_challenge::Challenge::prepare(
            key,
            key_challenge::Scheme::RsaV15,
            hashing::Algorithm::Sha256,
            &mut budget,
            &mut |output| {
                output.copy_from_slice(&digest);
                true
            },
        )
        .unwrap();
        assert!(proof.challenge().ends_with(&digest));
        proof.verify(signature, &mut budget).unwrap();
        validation::verify_digest(&digest, algorithm, signature, key, &mut work).unwrap();
        digest[0] ^= 1;
    }
    assert_eq!(
        validation::verify_digest(&digest, algorithm, signature, key, &mut work),
        Err(parse::Error(if full {
            TC_FFI_INVALID
        } else {
            TC_FFI_UNSUPPORTED
        }))
    );
    let profile = CardProfile::TwicNexgen;
    let key = CardKey::CardAuthentication;
    for other in [CardProfile::PivI, CardProfile::Civ] {
        assert!(trust
            .validate_card_certificate(&card, other, key, None)
            .is_err());
    }
    trust
        .validate_card_certificate(&card, CardProfile::TwicLegacy, key, None)
        .unwrap();
    let result = trust
        .validate_card_certificate(&card, profile, key, None)
        .unwrap();
    assert_eq!(result.validation.anchor_index, Some(0));
    assert!(result.validation.revocation_checked);
    let fascn = result.fascn.unwrap();
    assert_eq!(fascn, chuid.fascn);
    assert!(card.as_ptr_range().contains(&fascn.as_ptr()));
    assert_eq!(
        result.fascn_oid,
        Some(&b"\x2b\x06\x01\x04\x01\x81\xe3\x52\x06\x06"[..])
    );
    assert_eq!(
        identity::NexgenUuid::matches_fascn(
            chuid.card_uuid.try_into().unwrap(),
            fascn.try_into().unwrap(),
        ),
        Ok(true)
    );
    let evidence = |response| {
        Some(OcspEvidence {
            response,
            max_responses: 1,
            max_certificates: 0,
        })
    };
    let revoked = read("card-ocsp-revoked.der");
    assert_eq!(
        trust.validate_card_certificate(&card, profile, key, evidence(&revoked)),
        Err(parse::Error(if full {
            TC_FFI_REVOKED
        } else {
            TC_FFI_UNSUPPORTED
        }))
    );
    trust.crls = &crls[..1];
    assert_eq!(
        trust.validate_card_certificate(&card, profile, key, None),
        Err(parse::Error(TC_FFI_UNAVAILABLE))
    );
    if full {
        let good = read("card-ocsp-good.der");
        assert!(
            trust
                .validate_card_certificate(&card, profile, key, evidence(&good))
                .unwrap()
                .validation
                .revocation_checked
        );
    }
    trust.crls = crls;
    let auth = CardKey::PivAuthentication {
        card_guid: chuid.card_uuid.try_into().unwrap(),
        twic_reader_policy: true,
    };
    let piv_auth = read("piv-auth.der");
    trust
        .validate_card_certificate(&piv_auth, CardProfile::Piv, auth, None)
        .unwrap();
    let budget = trust.work;
    trust.work = 0;
    for invalid in [CardProfile::TwicNexgen, CardProfile::PivI] {
        assert_eq!(
            trust.validate_card_certificate(&piv_auth, invalid, auth, None),
            Err(parse::Error(TC_FFI_ARGUMENT))
        );
    }
    if !full {
        return;
    }
    trust.work = budget;
    let encoded = read("piv-security.bin");
    let security = piv_security::Encoding::Container.read(&encoded).unwrap();
    let mut request = CmsRequest::new(b"\x2b\x1b\x01\x01\x01");
    request.attribute_oids = cms::AttributeOids::PivTwic;
    request.signer = Some(&signer);
    trust.compatibility = ValidationCompatibility::CMS_BER_ENVELOPE
        | ValidationCompatibility::CMS_BER_ATTRIBUTES
        | ValidationCompatibility::CMS_ABSENT_RSA_PARAMETERS;
    assert!(
        trust
            .validate_cms(security.cms, &request)
            .unwrap()
            .revocation_checked
    );
    trust.compatibility = ValidationCompatibility::STRICT;
    let verified = trust.validate_cms(security.cms, &request).unwrap();
    assert!(verified.revocation_checked && verified.anchor_index.is_none());
    let parts = chuid.signed_content.unwrap();
    let mut detached = CmsRequest::new(b"\x60\x86\x48\x01\x65\x03\x06\x01");
    detached.attribute_oids = cms::AttributeOids::PivTwic;
    detached.detached = &parts;
    {
        use validation::{Biometric, Credential, SecurityCheck};
        let profile = CardProfile::TwicNexgen;
        let schema = piv_objects::PivApplication::Twic
            .chuid_profile(profile, false)
            .unwrap();
        assert!(matches!(schema, identity::ChuidProfile::TwicSigned));
        let template = read("piv-fingerprint.bin");
        let signed_chuid = read("signed-chuid.bin");
        use piv_objects::report::{CheckKind, Inventory, Requirement, Response};
        let cert = read("card-auth-cert.bin");
        let responses = [
            Response {
                container: 0x500,
                status: 0x9000,
                data: &cert,
            },
            Response {
                container: 0x3000,
                status: 0x9000,
                data: &signed_chuid,
            },
        ];
        let inventory = Inventory {
            application: piv_objects::PivApplication::Twic,
            profile,
            responses: &responses,
        };
        let mut out = [0; 1024];
        let limits = parse::ParseLimits {
            max_input: 65536,
            max_value: 65536,
            max_depth: 32,
            max_elements: 1024,
            work: 1_000_000,
        };
        let targets = inventory.crl_targets(limits, false, &mut out).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].serial, &[1]);
        let required = [Requirement {
            kind: CheckKind::Chuid,
            key_reference: 0,
            container: 0,
        }];
        let report = inventory.check(&trust, &required, false, false).unwrap();
        assert!(report.accepted);
        assert_eq!(report.first_matches[0].unwrap().container, 0x3000);
        assert!(!inventory.check(&trust, &[], false, false).unwrap().accepted);
        let mut request = Credential {
            profile,
            schema,
            signed_chuid: &signed_chuid,
            twic_reader_policy: false,
            biometric: Some(Biometric {
                value: &template[8..template.len() - 2],
                format: piv_objects::biometric::Format::FingerprintTemplate,
                signature_kind: cms::PivCmsKind::Biometric,
                require_current: true,
            }),
            security: None,
        };
        assert!(
            trust
                .validate_credential(&card, &request)
                .unwrap()
                .revocation_checked
        );
        let security_bytes = read("piv-security.bin");
        request.security = Some((
            &security_bytes,
            SecurityCheck::Digest(0x6010, &template[4..]),
        ));
        assert!(
            trust
                .validate_credential(&card, &request)
                .unwrap()
                .revocation_checked
        );
        request.security = Some((&security_bytes, SecurityCheck::Digest(0x6010, b"changed")));
        assert!(trust.validate_credential(&card, &request).is_err());
    }
    check_piv_inventory(base, &trust);
    let signed = chuid.signature.unwrap();
    let cms_limits = parse::ParseLimits {
        max_input: 65536,
        max_value: 65536,
        max_elements: 1024,
        max_depth: 32,
        work: 1_000_000,
    };
    let policy = cms::AttributePolicy {
        encoding: cms::AttributeEncoding::Der,
        oids: cms::AttributeOids::PivTwic,
        other_attributes: cms::OtherAttributes::SkipListed,
    };
    let object = cms::Encoding::Der
        .read_piv(
            signed,
            cms::PivCmsKind::Chuid,
            policy,
            Some((
                chuid.fascn.try_into().unwrap(),
                chuid.card_uuid.try_into().unwrap(),
            )),
            cms_limits,
        )
        .unwrap();
    let selected = cms::Encoding::Der
        .read_piv(
            security.cms,
            cms::PivCmsKind::Security,
            policy,
            None,
            cms_limits,
        )
        .unwrap();
    let verification = cms::Verification {
        content_type: request.expected_type,
        oids: policy.oids,
        other: policy.other_attributes,
        compatibility: ValidationCompatibility::STRICT,
    };
    let spki = &signer[143..437];
    let digest = selected.attributes.message_digest;
    let limits = parse::ParseLimits {
        work: 200_000_000,
        ..cms_limits
    };
    selected
        .signer
        .verify(
            spki,
            cms::Input::Octets(selected.envelope.content.unwrap()),
            &verification,
            limits,
        )
        .unwrap();
    selected
        .signer
        .verify(spki, cms::Input::Digest(digest), &verification, limits)
        .unwrap();
    assert_eq!(
        selected
            .signer
            .verify(spki, cms::Input::Raw(b"bad"), &verification, limits),
        Err(parse::Error(TC_FFI_INVALID))
    );
    let envelope = trust
        .build_cms_path(
            validation::CmsPathInput::ContentInfo(security.cms),
            &request,
        )
        .unwrap();
    let leaf = trust
        .build_cms_path(
            validation::CmsPathInput::Signer {
                encoded: selected.signer.encoded,
                digest,
                certificates: &[],
            },
            &request,
        )
        .unwrap();
    assert_eq!(envelope.anchor_index, 0);
    assert_eq!(envelope.certificates.last(), Some(&signer));
    assert_eq!(leaf.certificates, envelope.certificates);
    assert_eq!(object.certificate, Some(signer.as_slice()));
    assert_eq!(object.identifiers_match, Some(true));
    assert_eq!(
        object.attributes.signature_input[1],
        &object.signer.signed_attributes.unwrap()[1..]
    );
    assert!(cms::Encoding::Der
        .read_piv(signed, cms::PivCmsKind::Security, policy, None, cms_limits)
        .is_err());
    assert!(
        trust
            .validate_cms(signed, &detached)
            .unwrap()
            .revocation_checked
    );
    detached.detached = &[b"changed"];
    assert_eq!(
        trust.validate_cms(signed, &detached),
        Err(parse::Error(TC_FFI_INVALID))
    );
}

fn check_piv_security(full: bool) {
    use piv_security::{Encoding::*, Error};
    let data = [
        0x53, 13, 0xba, 6, 1, 0x30, 0, 16, 0x20, 3, 0xbb, 1, 0, 0xfe, 0,
    ];
    if !full {
        assert_eq!(
            Container.read(&data).unwrap_err(),
            Error(TC_FFI_UNSUPPORTED)
        );
        assert_eq!(
            Container.find_group(&data, 1),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        return;
    }
    let parsed = Container.read(&data).unwrap();
    assert_eq!(parsed.mapping, &data[4..10]);
    assert_eq!(parsed.cms, &data[12..13]);
    assert_eq!(parsed.groups, 0x8001);
    assert_eq!(Container.find_group(&data, 0x3000), Ok(Some(1)));
    assert_eq!(Contents.find_group(&data[2..], 0x2003), Ok(Some(16)));
    assert_eq!(Container.find_group(&data, 0x3002), Ok(None));
    assert!(Container.read(&data[..14]).is_err());
    let mut group = 99;
    let mut layout = [0usize; 5];
    unsafe {
        assert_eq!(
            TC_FFI_piv_security_group_find(data.as_ptr(), data.len(), 1, 0x3002, &mut group),
            TC_FFI_END
        );
        assert_eq!(
            TC_FFI_piv_security_group_find(data.as_ptr(), data.len(), 1, 0x13000, &mut group),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_piv_security_group_find(
                data.as_ptr(),
                data.len(),
                1,
                0x3000,
                core::ptr::null_mut()
            ),
            TC_FFI_ARGUMENT
        );
        assert_eq!(group, 99);
        assert_eq!(
            TC_FFI_piv_security_read(data.as_ptr(), data.len(), 2, layout.as_mut_ptr(), 5),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_piv_security_read(data.as_ptr(), data.len(), 1, layout.as_mut_ptr(), 4),
            TC_FFI_LIMIT
        );
        let ptr = layout.as_mut_ptr();
        assert_eq!(
            TC_FFI_piv_security_read(ptr.cast(), data.len(), 1, ptr, 5),
            TC_FFI_ARGUMENT
        );
        assert_eq!(layout, [0; 5]);
    }
}

fn check_der(full: bool) {
    if full {
        check_der_values();
    }
    let mut row = [77usize; TC_FFI_DER_LAYOUT_ENTRIES as usize];
    let integer = [2u8, 1, 3];
    let input = || TC_FFI_bytes {
        data: integer.as_ptr(),
        length: integer.len(),
    };
    let width = row.len();
    let output = row.as_mut_ptr();
    unsafe {
        if !full {
            assert_eq!(
                TC_FFI_der_read(TC_FFI_DER_INTEGER, input(), output, width),
                TC_FFI_UNSUPPORTED
            );
            assert_eq!(row, [77; 17]);
            return;
        }
        assert_eq!(
            TC_FFI_der_read(TC_FFI_DER_INTEGER, input(), output, width - 1),
            TC_FFI_LIMIT
        );
        assert_eq!(
            TC_FFI_der_read(TC_FFI_DER_INTEGER, input(), output, usize::MAX),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_der_read(u32::MAX, input(), output, width),
            TC_FFI_UNSUPPORTED
        );
        let overlap = TC_FFI_bytes {
            data: output.cast(),
            length: 3,
        };
        assert_eq!(
            TC_FFI_der_read(TC_FFI_DER_INTEGER, overlap, output, width),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            TC_FFI_der_read(TC_FFI_DER_OID, input(), output, width),
            TC_FFI_INVALID
        );
        assert_eq!(row, [77; 17]);
        assert_eq!(
            TC_FFI_der_read(TC_FFI_DER_INTEGER, input(), output, width),
            TC_FFI_OK
        );
        assert_eq!(&row[..5], &[0, 2, 1, usize::MAX, 0]);
        let negative = [2u8, 1, 0xff];
        let encoded = TC_FFI_bytes {
            data: negative.as_ptr(),
            length: negative.len(),
        };
        assert_eq!(
            TC_FFI_der_read(TC_FFI_DER_INTEGER, encoded, output, width),
            TC_FFI_OK
        );
        assert_eq!(&row[..5], &[1, 2, 1, usize::MAX, 0]);
    }
}

fn check_der_values() {
    use der::*;
    let negative = [2, 1, 0xff];
    assert_eq!(integer(&negative).unwrap(), (&negative[2..], true));
    assert_eq!(positive_integer(&negative), Err(Error(TC_FFI_INVALID)));
    assert_eq!(positive_integer(&[2, 2, 0, 128]).unwrap(), &[128]);
    integer_contents(&[0x80]).unwrap();
    assert_eq!(integer_contents(&[0, 1]), Err(Error(TC_FFI_INVALID)));
    assert_eq!(uint32(&[2, 5, 0, 255, 255, 255, 255]).unwrap(), u32::MAX);
    assert_eq!(uint32_contents(&[1, 0, 0, 0, 0]), Err(Error(TC_FFI_LIMIT)));
    assert_eq!(bit_string(&[3, 2, 3, 0xf8]).unwrap(), (&[0xf8][..], 3));
    assert_eq!(oid(&[6, 1, 42]).unwrap(), &[42]);
    assert_eq!(oid_contents(&[128]), Err(Error(TC_FFI_INVALID)));
    assert!(boolean(&[1, 1, 255]).unwrap());
    null(&[5, 0]).unwrap();
    assert_eq!(sequence(&[48, 0]).unwrap(), &[]);
    assert_eq!(set(&[49, 0]).unwrap(), &[]);
    let algorithm = algorithm_identifier(&[48, 3, 6, 1, 42]).unwrap();
    assert_eq!(algorithm.parameters, None);
    let spki = subject_public_key(&[48, 9, 48, 3, 6, 1, 42, 3, 2, 0, 9]).unwrap();
    assert_eq!(spki.algorithm, algorithm);
    assert_eq!(spki.key, &[9]);
    let key = private_key_info(&[48, 11, 2, 1, 0, 48, 3, 6, 1, 42, 4, 1, 7]).unwrap();
    assert_eq!(key.algorithm.oid, &[42]);
    assert_eq!(key.key, &[7]);
    assert_eq!(
        (key.attributes, key.public_key, key.public_key_unused),
        (None, None, 0)
    );
    let pair = [48, 6, 2, 1, 3, 2, 1, 5];
    let public = rsa_public(&pair).unwrap();
    assert_eq!(
        (public.modulus, public.exponent),
        ecdsa_signature(&pair).unwrap()
    );
    let bytes = decode_hex("301b020100020101020102020103020104020105020106020107020108");
    let mut wrapped = decode_hex("302f020100300b06092a864886f70d01010a041d");
    wrapped.extend_from_slice(&bytes);
    assert_eq!(rsa_pkcs8(&wrapped).unwrap().coefficient, &[8]);
    use asymmetric::RsaScheme;
    use hashing::Algorithm::Sha256;
    assert!(RsaScheme::Pkcs1v15.check_pkcs8(&wrapped, Sha256).is_err());
    RsaScheme::Pss {
        mgf_hash: Sha256,
        salt_length: 32,
    }
    .check_pkcs8(&wrapped, Sha256)
    .unwrap();
    let value = rsa_private(&bytes).unwrap();
    for (i, part) in [
        value.modulus,
        value.public_exponent,
        value.private_exponent,
        value.prime1,
        value.prime2,
        value.exponent1,
        value.exponent2,
        value.coefficient,
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(*part, &[i as u8 + 1]);
        assert_eq!(part.as_ptr(), bytes[7 + i * 3..].as_ptr());
    }
}

fn check_cms(full: bool) {
    use cms::{
        Encoding::{Ber, Der},
        Error, SignerSlot,
    };
    let limits = parse::ParseLimits {
        max_input: 256,
        max_value: 256,
        max_elements: 64,
        max_depth: 16,
        work: 100_000,
    };
    check_cms_attributes(full, limits);
    let data = decode_hex(concat!(
        "305e06092a864886f70d010702a051304f0201033106300406022a03301206092a864886f70d010701",
        "a0050403616263312e3015020103800101300406022a03300406022a03040101",
        "3015020103800102300406022a03300406022a03040102"
    ));
    let mut slots = [SignerSlot::EMPTY; 2];
    if !full {
        assert_eq!(
            Der.read_signed_data(&data, limits).err(),
            Some(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(
            Der.read_signer_info(&data, limits).err(),
            Some(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(
            Der.read_signers(&data, limits, &mut slots).err(),
            Some(Error(TC_FFI_UNSUPPORTED))
        );
        return;
    }
    let envelope = Der.read_signed_data(&data, limits).unwrap();
    assert_eq!(envelope.version, 3);
    assert!(std::ptr::eq(envelope.content.unwrap(), &data[43..48]));
    assert_eq!(envelope.content.unwrap(), b"\x04\x03abc");
    assert_eq!(envelope.content_type, &data[32..41]);
    assert_eq!(envelope.digest_algorithms, &data[20..28]);
    assert!(envelope.certificates.is_none() && envelope.revocations.is_none());
    let mut all = Ber
        .read_signers(envelope.signers, limits, &mut slots)
        .unwrap();
    assert_eq!(all.len(), 2);
    let first = all.next().unwrap().unwrap();
    assert_eq!(first.subject_key_id, Some(&[128, 1, 1][..]));
    assert_eq!(first.digest_algorithm.oid, &[42, 3]);
    assert_eq!(first.signature_algorithm.parameters, None);
    assert_eq!(first, Der.read_signer_info(first.encoded, limits).unwrap());
    assert_eq!(all.next().unwrap().unwrap().signature, &[4, 1, 2]);
    assert!(all.next().is_none());
    drop(all);
    assert_eq!(
        Der.read_signers(envelope.signers, limits, &mut slots[..1])
            .err(),
        Some(Error(TC_FFI_LIMIT))
    );
    let mut work = limits.work;
    let mut output = [55usize; 24];
    unsafe {
        let parse = TC_FFI_cms_signed_data_read;
        assert_eq!(
            parse(
                data.as_ptr(),
                data.len(),
                0,
                limits.native(),
                &mut work,
                output.as_mut_ptr(),
                13
            ),
            TC_FFI_LIMIT
        );
        assert_eq!(
            parse(
                data.as_ptr(),
                data.len(),
                1,
                limits.native(),
                &mut work,
                output.as_mut_ptr(),
                14
            ),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            parse(
                data.as_ptr(),
                data.len(),
                0,
                limits.native(),
                output.as_mut_ptr(),
                output.as_mut_ptr(),
                14
            ),
            TC_FFI_ARGUMENT
        );
        assert_eq!(
            parse(
                output.as_ptr().cast(),
                8,
                0,
                limits.native(),
                &mut work,
                output.as_mut_ptr(),
                14
            ),
            TC_FFI_ARGUMENT
        );
        assert_eq!(work, limits.work);
        assert_eq!(output, [55; 24]);
        let mut count = 17;
        let input = envelope.signers;
        assert_eq!(
            TC_FFI_cms_signers_read(
                input.as_ptr(),
                input.len(),
                0,
                limits.native(),
                &mut work,
                output.as_mut_ptr(),
                output.len(),
                &mut count
            ),
            TC_FFI_LIMIT
        );
        assert_eq!(count, 17);
        assert!(work < limits.work);
    }
}

fn check_cms_attributes(full: bool, limits: parse::ParseLimits) {
    use cms::{
        content_digest, read_signed_attributes, AttributeEncoding, AttributeOids, AttributePolicy,
        DigestAlgorithm::Sha256, Error, OtherAttributes, SigningTime,
    };

    let policy = AttributePolicy {
        encoding: AttributeEncoding::Der,
        oids: AttributeOids::Cms,
        other_attributes: OtherAttributes::Reject,
    };
    // A structural fixture for abc, with a signer-asserted UTC time. The
    // placeholder signature is deliberately outside this digest check.
    let data = decode_hex(&format!(
        concat!(
            "3081c806092a864886f70d010702a081ba3081b7020103",
            "310f300d06096086480165030402010500",
            "301206092a864886f70d010701a0050403616263",
            "31818c308189020103800101300d06096086480165030402010500",
            "a069301806092a864886f70d010903310b06092a864886f70d010701",
            "301c06092a864886f70d010905310f170d3234303130323033303430355a",
            "302f06092a864886f70d01090431220420{}",
            "300406022a03040101"
        ),
        SHA256_ABC
    ));
    let mut output = [0xa5; TC_FFI_CMS_MAX_DIGEST as usize];
    let encoded = b"\x04\x03abc";
    check_cms_raw(full, limits);
    if !full {
        assert_eq!(
            read_signed_attributes(&data, policy, limits),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(
            content_digest(encoded, Sha256, limits, &mut output),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(output, [0xa5; TC_FFI_CMS_MAX_DIGEST as usize]);
        return;
    }

    let envelope = cms::Encoding::Der.read_signed_data(&data, limits).unwrap();
    let mut slots = [cms::SignerSlot::EMPTY];
    let signer = cms::Encoding::Der
        .read_signers(envelope.signers, limits, &mut slots)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let algorithm = envelope
        .check_digest_algorithm(&signer.digest_algorithm, limits)
        .unwrap();
    assert_eq!(algorithm, Sha256);
    let absent = cms::Algorithm {
        oid: &decode_hex("608648016503040203"),
        parameters: None,
    };
    assert_eq!(
        envelope.check_digest_algorithm(&absent, limits),
        Err(Error(TC_FFI_INVALID))
    );
    let original = signer.signed_attributes.unwrap();
    let attrs = read_signed_attributes(original, policy, limits).unwrap();
    assert_eq!(
        attrs.signing_time,
        Some(SigningTime {
            year: 2024,
            month: 1,
            day: 2,
            hour: 3,
            minute: 4,
            second: 5,
        })
    );
    assert_eq!(attrs.content_type, envelope.content_type);
    assert_eq!(attrs.signature_input[0], b"\x31");
    assert!(std::ptr::eq(attrs.signature_input[1], &original[1..]));
    assert!(std::ptr::eq(attrs.message_digest, &original[75..]));
    assert!(attrs.smime_capabilities.is_none() && attrs.signer_name.is_none());
    assert!(attrs.entry_uuid_octets.is_none() && attrs.fascn.is_none());

    let short = parse::ParseLimits { work: 0, ..limits };
    let limit = Error(TC_FFI_LIMIT);
    assert_eq!(
        envelope.check_digest_algorithm(&signer.digest_algorithm, short),
        Err(limit)
    );
    assert_eq!(read_signed_attributes(original, policy, short), Err(limit));
    assert_eq!(
        content_digest(encoded, algorithm, short, &mut output),
        Err(limit)
    );
    assert_eq!(
        content_digest(encoded, algorithm, limits, &mut output[..31]),
        Err(limit)
    );
    assert_eq!(
        content_digest(b"\x02\x01\x01", algorithm, limits, &mut output),
        Err(Error(TC_FFI_INVALID))
    );
    assert_eq!(output, [0xa5; TC_FFI_CMS_MAX_DIGEST as usize]);
    for octets in [
        envelope.content.unwrap(),
        &decode_hex("2480040161040262630000"),
    ] {
        let digest = content_digest(octets, algorithm, limits, &mut output).unwrap();
        assert_eq!(digest, decode_hex(SHA256_ABC));
        assert_eq!(
            attrs.check_content_digest(envelope.content_type, algorithm, digest, limits.work),
            Ok(true)
        );
        assert_eq!(
            attrs.check_content_digest(&[42, 3], algorithm, digest, limits.work),
            Ok(false)
        );
        assert_eq!(
            attrs.check_content_digest(envelope.content_type, algorithm, digest, 0),
            Err(limit)
        );
        assert_eq!(
            attrs.check_content_digest(
                envelope.content_type,
                algorithm,
                &digest[..31],
                limits.work
            ),
            Err(Error(TC_FFI_ARGUMENT))
        );
        assert_eq!(
            attrs.check_content_digest(envelope.content_type, algorithm, &[0; 32], limits.work),
            Ok(false)
        );
        assert!(output[32..].iter().all(|&byte| byte == 0xa5));
    }

    // An unsorted definite-length set preserves its long-form length and
    // member order only under the explicitly chosen compatibility policy.
    let unsorted = [&b"\xa0\x81\x4b"[..], &original[58..], &original[2..28]].concat();
    assert_eq!(
        read_signed_attributes(&unsorted, policy, limits),
        Err(Error(TC_FFI_INVALID))
    );
    let ber = AttributePolicy {
        encoding: AttributeEncoding::BerDefiniteOrder,
        ..policy
    };
    let attrs = read_signed_attributes(&unsorted, ber, limits).unwrap();
    assert!(attrs.signing_time.is_none());
    assert!(std::ptr::eq(attrs.signature_input[1], &unsorted[1..]));

    // Distinct ranges exercise all optional layout pairs.
    let capabilities = decode_hex("300f06092a864886f70d01090f31023000");
    let name = decode_hex("301a06086086480165030605310e300c310a300806035504030c0141");
    let uuid = decode_hex("301c06062b060101100431120410000102030405060708090a0b0c0d0e0f");
    let twic = decode_hex("3029060a2b0601040181e3520606311b0419");
    let tagged = [
        &b"\xa0\x81\xc1"[..],
        &capabilities,
        &original[2..28],
        &name,
        &uuid,
        &twic,
        &[0x11; 25],
        &original[58..],
    ]
    .concat();
    let piv = AttributePolicy {
        oids: AttributeOids::Piv,
        other_attributes: OtherAttributes::SkipAll,
        ..policy
    };
    assert_eq!(
        read_signed_attributes(&tagged, piv, limits),
        Err(Error(TC_FFI_UNSUPPORTED))
    );
    let both = AttributePolicy {
        oids: AttributeOids::PivTwic,
        other_attributes: OtherAttributes::SkipListed,
        ..policy
    };
    let parsed = read_signed_attributes(&tagged, both, limits).unwrap();
    assert!(std::ptr::eq(
        parsed.smime_capabilities.unwrap(),
        &tagged[18..20]
    ));
    assert!(std::ptr::eq(parsed.signer_name.unwrap(), &tagged[60..74]));
    assert!(std::ptr::eq(
        parsed.entry_uuid_octets.unwrap(),
        &tagged[86..104]
    ));
    let fascn = parsed.fascn.unwrap();
    assert!(std::ptr::eq(fascn.oid, &tagged[108..118]));
    assert!(std::ptr::eq(fascn.octets, &tagged[120..147]));
}

fn bytes(data: &[u8]) -> TC_FFI_bytes {
    TC_FFI_bytes {
        data: data.as_ptr(),
        length: data.len(),
    }
}

fn check_osdp_status(full: bool) {
    // SAFETY: Query functions use no caller-provided storage.
    let (size, alignment) = unsafe {
        (
            TC_FFI_osdp_sc_session_size(),
            TC_FFI_osdp_sc_session_alignment(),
        )
    };
    if !full {
        assert_eq!((size, alignment), (0, 0));
        return;
    }
    assert!(size > 0 && alignment.is_power_of_two());
    let mut memory = vec![0u8; size + alignment - 1];
    let offset = memory.as_ptr().align_offset(alignment);
    let storage = &mut memory[offset..offset + size];
    let session = TC_FFI_workspace {
        data: storage.as_mut_ptr().cast(),
        capacity: size,
    };
    let mut proof = [0u8; 16];
    let mut tag = [0u8; 16];
    // SAFETY: Each call borrows live, disjoint spans and the aligned session.
    unsafe {
        let start = |output: &mut [u8]| {
            TC_FFI_osdp_sc_pd_start(
                &session,
                TC_FFI_OSDP_SC_INSTALLATION,
                bytes(&[]),
                bytes(&[1; 8]),
                bytes(&[2; 8]),
                TC_FFI_workspace {
                    data: output.as_mut_ptr().cast(),
                    capacity: output.len(),
                },
            )
        };
        assert_eq!(start(&mut proof[..15]), TC_FFI_LIMIT);
        assert_eq!(start(&mut proof), TC_FFI_OK);
        let mut complete = || {
            TC_FFI_osdp_sc_pd_complete(
                &session,
                bytes(&[0; 16]),
                TC_FFI_workspace {
                    data: tag.as_mut_ptr().cast(),
                    capacity: tag.len(),
                },
            )
        };
        assert_eq!(complete(), TC_FFI_AUTH);
        assert_eq!(complete(), TC_FFI_STATE);
    }
    assert!(storage.iter().all(|&b| b == 0));
}

// Verify disjoint output and work contracts directly at the raw boundary.
fn check_cms_raw(full: bool, limits: parse::ParseLimits) {
    let algorithms = decode_hex("310d300b0609608648016503040201");
    let oid = &algorithms[6..];
    let null = || TC_FFI_bytes {
        data: std::ptr::null(),
        length: 0,
    };
    let digest = decode_hex(SHA256_ABC);
    let mut work = limits.work;
    let mut algorithm = u32::MAX;
    let mut matched = u32::MAX;
    let mut layout = [99usize; TC_FFI_CMS_ATTRIBUTE_ENTRIES as usize];
    let mut written = usize::MAX;
    let mut result = [0xa5u8; TC_FFI_CMS_MAX_DIGEST as usize];
    // All deliberate overlaps use raw pointers into the same allocation.
    unsafe {
        let select = |budget, output| {
            TC_FFI_cms_digest_algorithms_check(
                bytes(&algorithms),
                bytes(oid),
                null(),
                limits.native(),
                budget,
                output,
            )
        };
        let compare = |budget, output| {
            TC_FFI_cms_content_digest_check(
                bytes(oid),
                bytes(&digest),
                bytes(oid),
                TC_FFI_SHA256,
                bytes(&digest),
                budget,
                output,
            )
        };
        let hash = |budget, output, count| {
            TC_FFI_cms_content_digest(
                bytes(b"\x04\x03abc"),
                TC_FFI_SHA256,
                limits.native(),
                budget,
                output,
                TC_FFI_CMS_MAX_DIGEST as usize,
                count,
            )
        };
        let attributes = |input, budget, output, capacity| {
            TC_FFI_cms_signed_attributes_read(
                input,
                TC_FFI_CMS_ATTRIBUTES_DER,
                TC_FFI_CMS_OIDS_CMS,
                TC_FFI_CMS_OTHER_REJECT,
                limits.native(),
                budget,
                output,
                capacity,
            )
        };
        let empty = || bytes(b"\xa0\x00");
        let budget = std::ptr::addr_of_mut!(work);
        if full {
            assert_eq!(select(budget, budget.cast()), TC_FFI_ARGUMENT);
            assert_eq!(compare(budget, budget.cast()), TC_FFI_ARGUMENT);
            let fields = layout.as_mut_ptr();
            let alias = TC_FFI_bytes {
                data: fields.cast(),
                length: 2,
            };
            assert_eq!(
                attributes(alias, budget, fields, layout.len()),
                TC_FFI_ARGUMENT
            );
            assert_eq!(
                attributes(empty(), fields, fields, layout.len()),
                TC_FFI_ARGUMENT
            );
            assert_eq!(
                attributes(empty(), budget, fields, layout.len() - 1),
                TC_FFI_LIMIT
            );
            assert_eq!(hash(budget, fields.cast(), fields), TC_FFI_ARGUMENT);
            assert_eq!(work, limits.work);
            assert_eq!(
                attributes(empty(), budget, fields, layout.len()),
                TC_FFI_INVALID
            );
            assert!(work < limits.work);
            assert_eq!(select(budget, &mut algorithm), TC_FFI_OK);
            assert_eq!(algorithm, TC_FFI_SHA256);
            algorithm = u32::MAX;
            work = 0;
        }
        let expected = if full {
            TC_FFI_LIMIT
        } else {
            TC_FFI_UNSUPPORTED
        };
        assert_eq!(select(&mut work, &mut algorithm), expected);
        assert_eq!(compare(&mut work, &mut matched), expected);
        assert_eq!(
            attributes(empty(), &mut work, layout.as_mut_ptr(), layout.len()),
            expected
        );
        assert_eq!(hash(&mut work, result.as_mut_ptr(), &mut written), expected);
    }
    assert_eq!(work, if full { 0 } else { limits.work });
    assert_eq!(
        (algorithm, matched, written),
        (u32::MAX, u32::MAX, usize::MAX)
    );
    assert_eq!(layout, [99; TC_FFI_CMS_ATTRIBUTE_ENTRIES as usize]);
    assert_eq!(result, [0xa5; TC_FFI_CMS_MAX_DIGEST as usize]);
}

fn check_ccl_import(full: bool) {
    use twic_ccl::{read_record, Error, Index, Metadata, SinkError, SourceError, Store, Stream};
    let csv = concat!(
        "11111111111111111111111111111111111111111111111111,29Feb2024\n",
        "22222222222222222222222222222222222222222222222222,01Mar2024\n",
    )
    .as_bytes();
    let first = [0x11; 25];
    let second = [0x22; 25];
    let mut image = [first, second].concat();
    let row = &csv[..60];
    if !full {
        assert_eq!(read_record(row), Err(Error(TC_FFI_UNSUPPORTED)));
        assert!(matches!(
            Stream::new(|_| Ok(()), 128, 2),
            Err(Error(TC_FFI_UNSUPPORTED))
        ));
        assert!(matches!(
            Index::from_memory(&image, 2),
            Err(Error(TC_FFI_UNSUPPORTED))
        ));
        assert!(matches!(
            Index::from_source(2, 2, |_| Ok(first)),
            Err(Error(TC_FFI_UNSUPPORTED))
        ));
        assert!(matches!(Store::new(2, 2), Err(Error(TC_FFI_UNSUPPORTED))));
        return;
    }
    let record = read_record(row).unwrap();
    assert_eq!(record.fascn, first);
    assert_eq!((record.year, record.month, record.day), (2024, 2, 29));
    assert_eq!(read_record(b"bad"), Err(Error(TC_FFI_INVALID)));
    let mut staged = Vec::new();
    let mut stream = Stream::new(
        |r| {
            staged.push(r);
            Ok(())
        },
        csv.len(),
        2,
    )
    .unwrap();
    for chunk in csv.chunks(17) {
        stream.update(chunk).unwrap();
    }
    assert_eq!(stream.finish(), Ok(2));
    assert_eq!(staged[0], record);
    assert_eq!(staged[1].fascn, second);
    let mut rejected = Stream::new(|_| Err(SinkError), csv.len(), 2).unwrap();
    assert_eq!(rejected.update(csv), Err(Error(TC_FFI_SINK_ERROR)));
    assert_eq!(rejected.update(&[]), Err(Error(TC_FFI_SINK_ERROR)));
    assert_eq!(rejected.finish(), Err(Error(TC_FFI_SINK_ERROR)));
    #[cfg(panic = "unwind")]
    {
        // Exercise the unwind guard without invoking the process panic hook.
        let mut interrupted =
            Stream::new(|_| std::panic::resume_unwind(Box::new(())), csv.len(), 2).unwrap();
        assert_eq!(interrupted.update(csv), Err(Error(TC_FFI_SINK_ERROR)));
        assert_eq!(interrupted.finish(), Err(Error(TC_FFI_SINK_ERROR)));
        assert!(matches!(
            Index::from_source(2, 2, |_| std::panic::resume_unwind(Box::new(()))),
            Err(Error(TC_FFI_SOURCE_ERROR))
        ));
    }
    let mut truncated = Stream::new(|_| Ok(()), csv.len(), 2).unwrap();
    truncated.update(row).unwrap();
    assert_eq!(truncated.finish(), Err(Error(TC_FFI_INVALID)));
    assert_eq!(Index::size(0), None);
    assert_eq!(Index::size(usize::MAX), None);
    assert!(matches!(
        Index::from_memory(&image[..49], 2),
        Err(Error(TC_FFI_INVALID))
    ));
    assert!(matches!(
        Index::from_memory(&[second, first].concat(), 2),
        Err(Error(TC_FFI_INVALID))
    ));
    assert!(matches!(
        Index::from_source(usize::MAX, 2, |_| panic!("over budget")),
        Err(Error(TC_FFI_LIMIT))
    ));
    assert!(matches!(
        Index::from_source(2, 2, |_| Err(SourceError)),
        Err(Error(TC_FFI_SOURCE_ERROR))
    ));
    let memory = Index::from_memory(&image, 2).unwrap();
    let mut calls = 0;
    let source = Index::from_source(2, 2, |i| {
        calls += 1;
        [first, second].get(i).copied().ok_or(SourceError)
    })
    .unwrap();
    assert_eq!(calls, 2);
    image.fill(0);
    for index in [memory, source] {
        assert_eq!(index.contains(&first, 1), Err(Error(TC_FFI_LIMIT)));
        assert_eq!(index.contains(&first, 2), Ok(true));
        assert_eq!(index.contains(&[0; 25], 2), Ok(false));
    }

    assert_eq!(Store::size(0, 2), None);
    assert_eq!(Store::size(2, 0), None);
    assert_eq!(Store::size(2, usize::MAX), None);
    let store = Store::new(2, 2).unwrap();
    let initial = Metadata {
        published_at: 100,
        received_at: 101,
    };
    let update = Metadata {
        published_at: 110,
        received_at: 111,
    };
    assert!(matches!(store.acquire(), Err(Error(TC_FFI_UNAVAILABLE))));
    image.copy_from_slice(&[first, second].concat());
    store
        .prepare(0, &image, initial)
        .unwrap()
        .publish(0)
        .unwrap();
    image.fill(0);
    let old = store.acquire().unwrap();
    let other = store.acquire().unwrap();
    assert_eq!(old.slot(), 0);
    assert_eq!(other.slot(), old.slot());
    assert_eq!(old.revision(), 1);
    assert_eq!(old.metadata(), initial);
    assert_eq!(old.contains(&first, 2), Ok(true));
    drop(store.prepare(1, &second, update).unwrap());
    assert_eq!(
        store.prepare(1, &second, update).unwrap().publish(0),
        Err(Error(TC_FFI_INVALID))
    );
    store
        .prepare(1, &second, update)
        .unwrap()
        .publish(old.revision())
        .unwrap();
    assert_eq!(old.contains(&first, 2), Err(Error(TC_FFI_STALE)));
    assert!(matches!(
        store.prepare(0, &first, initial),
        Err(Error(TC_FFI_LIMIT))
    ));
    drop(old);
    assert_eq!(other.contains(&second, 2), Err(Error(TC_FFI_STALE)));
    assert!(matches!(
        store.prepare(other.slot(), &first, initial),
        Err(Error(TC_FFI_LIMIT))
    ));
    drop(other);
    assert_eq!(
        store.prepare(0, &first, initial).unwrap().publish(2),
        Err(Error(TC_FFI_STALE))
    );
    let current = store.acquire().unwrap();
    assert_eq!(current.slot(), 1);
    assert_eq!(current.revision(), 2);
    assert_eq!(current.metadata(), update);
    assert_eq!(current.contains(&first, 1), Ok(false));
    assert_eq!(current.contains(&second, 1), Ok(true));
}

fn check_twic_ccl(full: bool) {
    check_ccl_import(full);
    use twic_ccl::{contains, Error, FreshnessPolicy, Metadata};
    let row = b"00000000000000000000000000000000000000000000000000,01Jan2025\n";
    let key = [0u8; 25];
    let metadata = Metadata {
        published_at: 10,
        received_at: 11,
    };
    let mut policy = FreshnessPolicy {
        now: 12,
        max_age: 2,
        minimum_publication: 10,
    };
    if !full {
        assert_eq!(contains(row, &key, 1), Err(Error(TC_FFI_UNSUPPORTED)));
        assert_eq!(policy.is_fresh(metadata), Err(Error(TC_FFI_UNSUPPORTED)));
        return;
    }
    assert_eq!(contains(row, &key, 1), Ok(true));
    assert_eq!(contains(row, &[1; 25], usize::MAX), Ok(false));
    assert_eq!(contains(row, &key, 0), Err(Error(TC_FFI_LIMIT)));
    assert_eq!(contains(&[], &key, 1), Err(Error(TC_FFI_INVALID)));
    let bad = [row.as_slice(), b"partial"].concat();
    assert_eq!(contains(&bad, &key, 2), Err(Error(TC_FFI_INVALID)));
    assert_eq!(policy.is_fresh(metadata), Ok(true));
    policy.minimum_publication += 1;
    assert_eq!(policy.is_fresh(metadata), Ok(false));
    policy.minimum_publication = 0;
    policy.now += 1 << 32;
    assert_eq!(policy.is_fresh(metadata), Ok(false));
    policy.now = 10;
    assert_eq!(policy.is_fresh(metadata), Err(Error(TC_FFI_INVALID)));

    // The raw output must survive a failure even if an earlier row matched.
    let mut listed = u32::MAX;
    unsafe {
        assert_eq!(
            TC_FFI_twic_ccl_contains(
                bad.as_ptr(),
                bad.len(),
                key.as_ptr(),
                key.len(),
                2,
                &mut listed
            ),
            TC_FFI_INVALID
        );
        assert_eq!(listed, u32::MAX);
        let mut shared = [0u32; 7];
        let output = shared.as_mut_ptr();
        assert_eq!(
            TC_FFI_twic_ccl_contains(row.as_ptr(), row.len(), output.cast(), 25, 1, output),
            TC_FFI_ARGUMENT
        );
        assert_eq!(shared[0], 0);
        assert_eq!(
            TC_FFI_twic_ccl_contains(
                row.as_ptr(),
                row.len(),
                key.as_ptr(),
                key.len(),
                1,
                core::ptr::null_mut()
            ),
            TC_FFI_ARGUMENT
        );
    }
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    assert_eq!(
        args.len(),
        15,
        "expected library, mode and ECDSA, RSA and EC point fixtures"
    );
    let library = Path::new(&args[0]);
    assert!(library.is_absolute() && library.is_file());
    let mode = args[1].to_str().expect("profile name");
    check_profile(&args, mode);
    check_drbg(mode == "full");
    hash_clients::check(mode);
    crypto_clients::check(mode, &args);
    cvc_clients::check(mode);
    mac_clients::check(mode);
    osdp_clients::check(mode);
    scp_aes_clients::check(mode);
    tdea_clients::check(mode);
    println!("Rust FFI smoke passed ({mode}).");
}

fn check_profile(args: &[std::ffi::OsString], mode: &str) {
    let full = mode == "full";
    let enabled = match mode {
        "enabled" | "full" => true,
        "disabled" | "card" => false,
        _ => panic!("expected enabled, disabled, card or full"),
    };

    assert_eq!(unsafe { TC_FFI_abi_version() }, TC_FFI_ABI_VERSION);
    check_exports();
    assert!(layouts_match());
    check_an10922(full);
    check_aamva(full);
    check_twic_uuid(full || mode == "card");
    check_twic_ccl(full);
    check_apdu(full);
    check_twic_privacy(full);
    check_gzip(full);
    check_piv_security(full);
    piv_object_clients::check(mode);
    check_validation(mode);
    x509_extension_clients::check(mode);
    x509_check_clients::check(mode);
    if mode == "card" {
        return;
    }
    let key = decode_hex(args[2].to_str().unwrap());
    let digest = decode_hex(args[3].to_str().unwrap());
    let signature = decode_hex(args[4].to_str().unwrap());
    if full {
        assert_eq!(unsafe { TC_FFI_digest_size(TC_FFI_MD5) }, 16);
        for curve in [
            TC_FFI_P192,
            TC_FFI_P256,
            TC_FFI_P384,
            TC_FFI_P521,
            TC_FFI_BRAINPOOL_P256,
            TC_FFI_BRAINPOOL_P384,
            TC_FFI_BRAINPOOL_P512,
        ] {
            assert!(unsafe { TC_FFI_ecdsa_workspace_size(curve) } > 0);
            assert!(unsafe { TC_FFI_ecdsa_workspace_alignment(curve) }.is_power_of_two());
        }
    }
    check_gcm_stream(mode == "full");
    check_stream_ciphers(mode == "full");
    check_cipher(mode);
    for algorithm in [TC_FFI_AES_GCM, TC_FFI_AES_CCM, TC_FFI_AES_EAX] {
        check_aead::<16>(mode, algorithm, TC_FFI_AEAD_DEFAULT);
        check_aead::<4>(mode, algorithm, TC_FFI_AEAD_SHORT);
    }
    check_aead::<4>(mode, TC_FFI_AES_EAX_PRIME, TC_FFI_AEAD_SHORT);
    check_key_wrap(mode);
    check_rsa(full, &args[5..10]);
    check_signing(enabled, full, &key, &digest, &signature);
    check_ec_points(full, &args[10..14]);
    let mut a = 0x6363;
    let mut b = u32::MAX;
    let message = b"123456789";
    let expected = if full { TC_FFI_OK } else { TC_FFI_UNSUPPORTED };
    unsafe {
        assert_eq!(
            TC_FFI_crc16_update(&mut a, message.as_ptr(), message.len()),
            expected
        );
        assert_eq!(
            TC_FFI_crc32_update(&mut b, message.as_ptr(), message.len()),
            expected
        );
        if full {
            assert_eq!(
                TC_FFI_crc32_update(&mut b, std::ptr::null(), 1),
                TC_FFI_ERROR
            );
        }
    }
    assert_eq!(
        (a, b),
        if full {
            (0xbf05, 0x340bc6d9)
        } else {
            (0x6363, u32::MAX)
        }
    );
    let mut output = [0; 8];
    unsafe {
        assert_eq!(TC_FFI_sskdf_size(TC_FFI_SHA256), if full { 32 } else { 0 });
        assert_eq!(
            TC_FFI_sskdf_derive(
                TC_FFI_SHA256,
                b"z".as_ptr(),
                1,
                std::ptr::null(),
                0,
                output.as_mut_ptr(),
                output.len()
            ),
            expected
        );
        if full {
            assert_eq!(
                TC_FFI_sskdf_derive(
                    TC_FFI_SHA256,
                    output.as_ptr(),
                    1,
                    std::ptr::null(),
                    0,
                    output.as_mut_ptr(),
                    output.len()
                ),
                TC_FFI_ARGUMENT
            );
        }
    }
    assert_eq!(
        output,
        if full {
            [0xf5, 0x28, 0x36, 0xd5, 0x7a, 0x56, 0xf3, 0xc0]
        } else {
            [0; 8]
        }
    );
    let mut kdf = [0u8; 8];
    unsafe {
        assert_eq!(
            TC_FFI_kbkdf_available(TC_FFI_HMAC_SHA256, TC_FFI_KBKDF_COUNTER),
            u32::from(full)
        );
        let derive = |bits, key: &[u8], output: &mut [u8]| {
            TC_FFI_kbkdf_derive(
                TC_FFI_HMAC_SHA256,
                TC_FFI_KBKDF_COUNTER,
                bits,
                TC_FFI_KBKDF_NONE,
                key.as_ptr(),
                key.len(),
                std::ptr::null(),
                0,
                b"abc".as_ptr(),
                3,
                output.as_mut_ptr(),
                output.len(),
            )
        };
        let invalid = if full {
            TC_FFI_ARGUMENT
        } else {
            TC_FFI_UNSUPPORTED
        };
        assert_eq!(derive(8, &[], &mut kdf), invalid);
        assert_eq!(derive(8, b"key", &mut []), invalid);
        assert_eq!(derive(264, b"key", &mut kdf), invalid);
        // A null pointer may represent only an empty optional input.
        assert_eq!(
            TC_FFI_kbkdf_derive(
                TC_FFI_HMAC_SHA256,
                TC_FFI_KBKDF_COUNTER,
                8,
                TC_FFI_KBKDF_NONE,
                b"key".as_ptr(),
                3,
                std::ptr::null(),
                1,
                std::ptr::null(),
                0,
                kdf.as_mut_ptr(),
                kdf.len(),
            ),
            invalid
        );
        assert_eq!(kdf, [0; 8]);
        assert_eq!(derive(8, b"key", &mut kdf), expected);
        if full {
            assert_eq!(kdf, [0x22, 0xcf, 0x22, 0xac, 0x85, 0xb4, 0x0a, 0x62]);
            let mut oversized = [0xa5; 255 * 32 + 1];
            assert_eq!(derive(8, b"key", &mut oversized), TC_FFI_ERROR);
            assert_eq!(oversized, [0xa5; 255 * 32 + 1]);
        }
        assert_eq!(
            TC_FFI_kbkdf_fixed_input(
                b"a".as_ptr(),
                1,
                std::ptr::null(),
                0,
                16,
                kdf.as_mut_ptr(),
                8
            ),
            expected
        );
        if full {
            assert_eq!(
                TC_FFI_kbkdf_fixed_input(
                    b"a".as_ptr(),
                    1,
                    std::ptr::null(),
                    0,
                    16,
                    kdf.as_mut_ptr(),
                    5
                ),
                TC_FFI_ARGUMENT
            );
            assert_eq!(&kdf[..6], &[97, 0, 0, 0, 0, 128]);
        }
    }
    check_osdp_status(full);
    check_pbkdf2(full);
    check_hkdf(mode);
    check_sskdf_parts(mode);
    check_mac(mode);
    check_mac_streams(mode);
    check_kmac256(full);
    check_iso9797(full);
    check_scp11_transcript(enabled);
    check_siv(full);
    check_piv_sm(full);
    if full {
        check_piv_secure();
    }
    check_tlv_readers(mode);
    tlv_clients::check(mode);
    check_tlv(enabled, full);
    check_identity(full);
    check_lds(full);
    check_der(full);
    check_cms(full);
    check_digest(enabled);
    check_hashes(mode);
    check_blake2(mode == "full");
    check_ecdsa(enabled, &key, &digest, signature);
}

fn check_drbg(full: bool) {
    let mut calls = 0;
    let entropy = |bytes: &mut [u8]| {
        calls += 1;
        bytes.fill(calls);
        calls < 3
    };
    let config = drbg::Config {
        prediction_resistance: true,
        ..Default::default()
    };
    let result = drbg::Generator::new(config, entropy, &[], b"ffi test");
    if !full {
        assert!(matches!(result, Err(parse::Error(TC_FFI_UNSUPPORTED))));
        return;
    }
    let mut rng = result.unwrap();
    let mut out = [0; 32];
    rng.fill(&mut out).unwrap();
    assert_ne!(out, [0; 32]);
    rng.reseed(b"new").unwrap();
    assert_eq!(
        rng.generate(&mut out, true, &[]),
        Err(parse::Error(TC_FFI_ENTROPY))
    );
    assert_eq!(out, [0; 32]);
}
