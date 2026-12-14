// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    decode_hex, ffi,
    hashing::{crc16_update, crc32_update, Algorithm, Blake2},
    kdf::{self, An10922, Counter, CounterBits, HkdfStep, Kbkdf},
    mac,
    parse::Error,
    SHA256_ABC,
};

const UNSUPPORTED: Error = Error(ffi::TC_FFI_UNSUPPORTED);
const LIMIT: Error = Error(ffi::TC_FFI_LIMIT);
const ARGUMENT: Error = Error(ffi::TC_FFI_ARGUMENT);

pub fn check(mode: &str) {
    let full = mode == "full";
    let sha = Algorithm::Sha256;
    for algorithm in [
        Algorithm::Md5,
        Algorithm::Sha1,
        Algorithm::Sha224,
        sha,
        Algorithm::Sha384,
        Algorithm::Sha512,
    ] {
        let enabled = full || (matches!(mode, "enabled" | "card") && algorithm == sha);
        assert_eq!(algorithm.digest_size().is_some(), enabled);
        assert_eq!(algorithm.stream_size().is_some(), enabled);
        assert_eq!(algorithm.workspace_size().is_some(), enabled);
        let mut output = [0xa5; 65];
        if !enabled {
            assert_eq!(algorithm.digest(b"abc", &mut output), Err(UNSUPPORTED));
            assert!(matches!(algorithm.start(), Err(UNSUPPORTED)));
            assert_eq!(output, [0xa5; 65]);
            continue;
        }
        let mut state = algorithm.start().unwrap();
        state.update(b"a").unwrap();
        state.update(b"").unwrap();
        state.update(b"bc").unwrap();
        let size = algorithm.stream_size().unwrap();
        assert_eq!(
            algorithm.digest(b"abc", &mut output[..size - 1]),
            Err(LIMIT)
        );
        assert_eq!(state.finish(&mut output[..size - 1]), Err(LIMIT));
        assert_eq!(output, [0xa5; 65]);
        let expected = algorithm.digest(b"abc", &mut output).unwrap();
        if algorithm == sha {
            assert_eq!(expected, decode_hex(SHA256_ABC));
        }
        assert_eq!(state.finish(&mut [0u8; 64]).unwrap(), expected);
        assert_eq!(output[size], 0xa5);
        assert_eq!(state.update(b""), Err(ARGUMENT));
        state.clear().unwrap();
        let mut abandoned = algorithm.start().unwrap();
        abandoned.clear().unwrap();
        assert_eq!(abandoned.finish(&mut output), Err(ARGUMENT));
    }

    for (variant, expected) in [
        (Blake2::B, "2cf02ae16ac225ee731f9d359d8a1c38"),
        (Blake2::S, "94fdf6f35b9999920dcdcaee361ad435"),
    ] {
        assert_eq!(variant.workspace_size().is_some(), full);
        if !full {
            assert!(matches!(variant.start(16, b"key"), Err(UNSUPPORTED)));
            continue;
        }
        assert!(matches!(variant.start(0, b"key"), Err(ARGUMENT)));
        let mut state = variant.start(16, b"key").unwrap();
        state.update(b"abc").unwrap();
        let mut output = [0xa5; 17];
        assert_eq!(state.finish(&mut output[..15]), Err(LIMIT));
        assert_eq!(state.finish(&mut output).unwrap(), decode_hex(expected));
        assert_eq!(output[16], 0xa5);
    }

    let crc16 = crc16_update(0x6363, b"1234").and_then(|r| crc16_update(r, b"56789"));
    let crc32 = crc32_update(u32::MAX, b"1234").and_then(|r| crc32_update(r, b"56789"));
    assert_eq!(crc16, if full { Ok(0xbf05) } else { Err(UNSUPPORTED) });
    assert_eq!(
        crc32,
        if full {
            Ok(0x340bc6d9)
        } else {
            Err(UNSUPPORTED)
        }
    );
    check_derivation(full);
    check_key_based(full);
}

fn check_derivation(full: bool) {
    let sha = Algorithm::Sha256;
    let size = full.then_some(32);
    for step in [HkdfStep::Extract, HkdfStep::Expand, HkdfStep::Derive] {
        assert_eq!(kdf::hkdf_size(sha, step), size);
    }
    assert_eq!(kdf::pbkdf2_size(sha), size);
    assert_eq!(kdf::sskdf_size(sha), size);
    let mut out = [0xa5; 42];
    let mut prk = [0xa5; 33];
    let salt = decode_hex("000102030405060708090a0b0c");
    let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
    let ikm = [0x0b; 22];
    if !full {
        assert_eq!(
            kdf::hkdf_extract(sha, &salt, &ikm, &mut prk),
            Err(UNSUPPORTED)
        );
        assert_eq!(
            kdf::hkdf_expand(sha, &prk, &info, &mut out),
            Err(UNSUPPORTED)
        );
        assert_eq!(
            kdf::hkdf_derive(sha, &salt, &ikm, &info, &mut out),
            Err(UNSUPPORTED)
        );
        assert_eq!(
            kdf::pbkdf2(sha, b"p", &salt, 1, 1, &mut out),
            Err(UNSUPPORTED)
        );
        assert_eq!(kdf::sskdf(sha, b"z", &info, &mut out), Err(UNSUPPORTED));
        assert_eq!(out, [0xa5; 42]);
        assert_eq!(prk, [0xa5; 33]);
        return;
    }
    assert_eq!(kdf::pbkdf2(sha, b"p", &salt, 2, 3, &mut out), Err(LIMIT));
    assert_eq!(kdf::sskdf(sha, b"", &info, &mut out), Err(ARGUMENT));
    assert_eq!(out, [0xa5; 42]);
    kdf::pbkdf2(sha, b"p\0w", b"s\0t", 3, 3, &mut out[..8]).unwrap();
    assert_eq!(&out[..8], decode_hex("8918e69cefa4e5da"));
    kdf::sskdf(sha, b"z", b"", &mut out[..8]).unwrap();
    assert_eq!(&out[..8], decode_hex("f52836d57a56f3c0"));
    assert_eq!(
        kdf::hkdf_extract(sha, &salt, &ikm, &mut prk[..31]),
        Err(LIMIT)
    );
    let extracted = kdf::hkdf_extract(sha, &salt, &ikm, &mut prk).unwrap();
    assert_eq!(extracted.len(), 32);
    kdf::hkdf_expand(sha, extracted, &info, &mut out).unwrap();
    assert_eq!(prk[32], 0xa5);
    let mut direct = [0; 42];
    kdf::hkdf_derive(sha, &salt, &ikm, &info, &mut direct).unwrap();
    assert_eq!(direct, out);
    assert_eq!(
        direct.as_slice(),
        decode_hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
}

fn check_key_based(full: bool) {
    let mut out = [0xa5; 25];
    let key = decode_hex("00112233445566778899aabbccddeeff0102030405060708");
    let input = decode_hex("04782e21801d803042f54e585020416275");
    for (variant, bytes, hex) in [
        (An10922::Aes128, 17, "a8dd63a3b89d54b37ca802473fda9175"),
        (An10922::Tdea2Key, 15, "16f9587d9e8910c96b9648d006107dd7"),
        (
            An10922::Tdea3Key,
            13,
            "2e0dd03774d3fa9b5705ab0bda91ca0b55b8e07fcdbf10ec",
        ),
    ] {
        let size = hex.len() / 2;
        assert_eq!(variant.key_size(), full.then_some(size));
        let master = &key[..size];
        let data = &input[..bytes];
        assert_eq!(
            variant.diversify(master, data, &mut out[..size - 1]),
            Err(if full { LIMIT } else { UNSUPPORTED })
        );
        if full {
            assert_eq!(
                variant.diversify(master, data, &mut out).unwrap(),
                decode_hex(hex)
            );
            assert_eq!(out[size], 0xa5);
        }
    }
    let fixed = kdf::kbkdf_fixed_input(b"a", b"b", 33, &mut out);
    if full {
        assert_eq!(fixed.unwrap(), b"a\0b\0\0\x01\x08");
        assert_eq!(
            kdf::kbkdf_fixed_input(b"a\0", b"", 16, &mut out),
            Err(ARGUMENT)
        );
    } else {
        assert_eq!(fixed, Err(UNSUPPORTED));
    }

    let bits = CounterBits::Bits8;
    let mac = mac::Algorithm::HmacSha256;
    for (mode, hex) in [
        (Kbkdf::Counter { bits, prefix: b"" }, "22cf22ac85b40a62"),
        (
            Kbkdf::Feedback {
                iv: b"iv",
                counter: None,
            },
            "ff06df9ae6e31c62",
        ),
        (
            Kbkdf::Feedback {
                iv: b"iv",
                counter: Some(Counter::BeforeIteration(bits)),
            },
            "14d6532d8bb48752",
        ),
        (
            Kbkdf::Pipeline {
                counter: Some(Counter::AfterIteration(bits)),
            },
            "1095db5b84c39865",
        ),
        (
            Kbkdf::Pipeline {
                counter: Some(Counter::AfterFixed(bits)),
            },
            "68da76599aea0155",
        ),
    ] {
        assert_eq!(mode.is_available(mac), full);
        let result = mode.derive(mac, b"key", b"abc", &mut out[..8]);
        if full {
            result.unwrap();
            assert_eq!(&out[..8], decode_hex(hex));
        } else {
            assert_eq!(result, Err(UNSUPPORTED));
        }
    }
}
