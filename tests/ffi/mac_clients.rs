// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::mac::{Algorithm, Error, Iso9797, IsoAlgorithm, Kmac256, Operation, Padding, TagPolicy};
use super::{decode_hex, ffi};

pub fn check(mode: &str) {
    let full = mode == "full";
    let hmac = Algorithm::HmacSha256;
    let kmac = Kmac256 {
        customization: b"My Tagged Application",
    };
    let retail = Iso9797 {
        algorithm: IsoAlgorithm::Algorithm3,
        padding: Padding::None,
    };
    for operation in [Operation::Generate, Operation::Verify, Operation::Stream] {
        assert_eq!(kmac.available(operation), full);
        assert_eq!(retail.available(operation, 16), full);
        assert!(!retail.available(operation, 24));
        assert_eq!(hmac.tag_len(operation), full.then_some(32));
    }
    assert_eq!(hmac.minimum_tag_len(TagPolicy::Default), full.then_some(16));
    assert_eq!(hmac.minimum_tag_len(TagPolicy::Short), full.then_some(4));
    assert_eq!(kmac.minimum_tag_len(TagPolicy::Default), full.then_some(8));
    assert_eq!(kmac.minimum_tag_len(TagPolicy::Short), full.then_some(4));
    assert_eq!(
        Algorithm::AesDynamicCmac.minimum_tag_len(TagPolicy::Short),
        None
    );
    assert_eq!(hmac.workspace_size() != 0, full);
    assert_eq!(kmac.workspace_size() != 0, full);
    assert_eq!(retail.workspace_size() != 0, full);
    if !full {
        let mut tag = [0xa5; 32];
        let unavailable = Some(Error(ffi::TC_FFI_UNSUPPORTED));
        assert_eq!(hmac.stream(b"key").err(), unavailable);
        assert_eq!(kmac.stream(b"key").err(), unavailable);
        assert_eq!(retail.stream(&[0; 16]).err(), unavailable);
        assert_eq!(
            hmac.generate(b"key", b"data", TagPolicy::Default, &mut tag)
                .err(),
            unavailable
        );
        assert_eq!(tag, [0xa5; 32]);
        return;
    }

    // RFC 4231, section 4.2.
    let key = [0x0b; 20];
    let mut tag = [0xa5; 32];
    hmac.generate(&key, b"Hi There", TagPolicy::Default, &mut tag)
        .unwrap();
    assert_eq!(
        tag.as_slice(),
        decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    hmac.verify(&key, b"Hi There", TagPolicy::Default, &tag)
        .unwrap();
    assert_eq!(
        hmac.verify(&key, b"Hi There!", TagPolicy::Default, &tag),
        Err(Error(ffi::TC_FFI_INVALID))
    );
    let mut stream = hmac.stream(&key).unwrap();
    assert_eq!(stream.set_iv(&[0; 16]), Err(Error(ffi::TC_FFI_UNSUPPORTED)));
    stream.update(b"Hi ").unwrap();
    stream.update(b"There").unwrap();
    let mut out = [0xa5; 33];
    assert_eq!(stream.finish(&mut out[..31]), Err(Error(ffi::TC_FFI_LIMIT)));
    assert_eq!(out, [0xa5; 33]);
    assert_eq!(stream.finish(&mut out), Ok(32));
    assert_eq!(&out[..32], tag);
    assert_eq!(out[32], 0xa5);
    assert!(stream.update(b"again").is_err());

    // RFC 4493, example 2. XORing the first block into the IV yields the same input.
    let key = decode_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let iv = decode_hex("6bc1bee22e409f96e93d7e117393172a");
    let mut stream = Algorithm::AesCmac.stream(&key).unwrap();
    stream.update(&[]).unwrap();
    stream.set_iv(&iv).unwrap();
    stream.update(&[0; 16]).unwrap();
    assert_eq!(stream.set_iv(&iv), Err(Error(ffi::TC_FFI_ERROR)));
    assert_eq!(stream.finish(&mut out), Ok(16));
    assert_eq!(&out[..16], decode_hex("070a16b46b4d4144f79bdd9dd04a287c"));

    // KMAC sample 4. Short answers use the length-bound reference in check_kmac256.
    let key: Vec<u8> = (0x40..0x60).collect();
    let input = [0, 1, 2, 3];
    let mut short = [0; 4];
    kmac.generate(&key, &input, TagPolicy::Short, &mut short)
        .unwrap();
    assert_eq!(short, [0xd1, 0xe2, 0xb3, 0xfc]);
    kmac.verify(&key, &input, TagPolicy::Short, &short).unwrap();
    assert_eq!(
        Kmac256 { customization: b"" }.verify(&key, &input, TagPolicy::Short, &short),
        Err(Error(ffi::TC_FFI_INVALID))
    );
    let mut stream = kmac.stream(&key).unwrap();
    stream.update(&input).unwrap();
    assert_eq!(
        stream.finish(&mut out[..4]),
        Err(Error(ffi::TC_FFI_ARGUMENT))
    );
    assert_eq!(stream.finish_short(&mut out[..4]), Ok(4));
    assert_eq!(&out[..4], short);
    let mut stream = kmac.stream(&key).unwrap();
    stream.update(&input).unwrap();
    assert_eq!(stream.finish(&mut tag), Ok(32));
    kmac.verify(&key, &input, TagPolicy::Default, &tag).unwrap();

    // ISO/IEC 9797-1:2011 Annex B.4.
    let key = decode_hex("0123456789abcdeffedcba9876543210");
    let message = b"Now is the time for all ";
    retail
        .generate(&key, message, TagPolicy::Default, &mut tag[..8])
        .unwrap();
    assert_eq!(&tag[..8], decode_hex("a1c72e74ea3fa9b6"));
    retail
        .verify(&key, message, TagPolicy::Short, &tag[..4])
        .unwrap();
    let mut stream = retail.stream(&key).unwrap();
    stream.update(message).unwrap();
    assert_eq!(stream.finish(&mut out), Ok(8));
    assert_eq!(&out[..8], &tag[..8]);
    let mut stream = retail.stream(&key).unwrap();
    stream.update(&message[..1]).unwrap();
    let mut untouched = [0xa5; 8];
    assert_eq!(stream.finish(&mut untouched), Err(Error(ffi::TC_FFI_ERROR)));
    assert_eq!(untouched, [0xa5; 8]);
    assert!(stream.update(b"again").is_err());
}
