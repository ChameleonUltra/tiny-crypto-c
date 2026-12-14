// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Rust API tests against each installed host profile.

use super::{
    aead::{Aead, Mode as AeadMode},
    asymmetric::{
        rsa_exponent_in_fips_range, rsa_modulus_supported, rsa_raw_public,
        rsa_raw_public_workspace, Curve, PointOperation, PreparedRsaKey, RsaScheme,
    },
    cipher::{Cipher, Direction, Mode as CipherMode},
    decode_hex, ffi,
    hashing::Algorithm,
    parse::Error,
    wrap::Mode as KeyWrap,
};
use std::ffi::OsString;

const INVALID: Error = Error(ffi::TC_FFI_INVALID);
const LIMIT: Error = Error(ffi::TC_FFI_LIMIT);
const UNSUPPORTED: Error = Error(ffi::TC_FFI_UNSUPPORTED);

pub fn check(mode: &str, args: &[OsString]) {
    let full = mode == "full";
    let enabled = full || mode == "enabled";
    authenticated_encryption(full);
    key_wrap(full);
    cipher(enabled, full);
    let fixtures: Vec<_> = args[2..]
        .iter()
        .map(|s| decode_hex(s.to_str().unwrap()))
        .collect();
    ecdsa(enabled, full, &fixtures[..3]);
    key_agreement(enabled, full);
    rsa(mode, &fixtures[3..8], &fixtures[12]);
    points(full, &fixtures[8..12]);
}

fn authenticated_encryption(full: bool) {
    let key = [0; 16];
    let nonce = [0; 12];
    for mode in [
        AeadMode::Gcm,
        AeadMode::Ccm,
        AeadMode::Eax,
        AeadMode::EaxPrime,
    ] {
        let cipher = Aead::new(mode, &key);
        let mut data = [0; 16];
        let mut tag = [0u8; 16];
        assert_eq!(mode.can_open(key.len()), full);
        assert_eq!(mode.can_seal(key.len()), full);
        let mut out = [0xa5; 17];
        if !full {
            assert_eq!(
                cipher.seal(&nonce, &[], &data, &mut out, &mut tag),
                Err(UNSUPPORTED)
            );
            assert_eq!(out, [0xa5; 17]);
            continue;
        }
        if mode == AeadMode::EaxPrime {
            assert_eq!(
                cipher.seal_in_place(&nonce, &[], &mut data, &mut tag[..4]),
                Err(Error(ffi::TC_FFI_ARGUMENT))
            );
        } else {
            assert_eq!(
                cipher.seal(&nonce, &[], &data, &mut out[..15], &mut tag),
                Err(LIMIT)
            );
            assert_eq!(out, [0xa5; 17]);
            let encrypted = cipher.seal(&nonce, &[], &data, &mut out, &mut tag).unwrap();
            if mode == AeadMode::Gcm {
                assert_eq!(encrypted, decode_hex("0388dace60b6a392f328c2b971b2fe78"));
                assert_eq!(&tag[..], decode_hex("ab6e47d42cec13bdf53a67b21257bddf"));
            }
            assert_eq!(
                cipher
                    .open(&nonce, &[], encrypted, &tag, &mut data)
                    .unwrap(),
                &[0; 16]
            );
            assert_eq!(out[16], 0xa5);
        }
        let short = cipher.with_short_tag();
        let aad: &[u8] = if mode == AeadMode::EaxPrime {
            &[]
        } else {
            b"header"
        };
        let mut proof = [0; 4];
        let mut message = *b"hello";
        short
            .seal_in_place(&[1; 12], aad, &mut message, &mut proof)
            .unwrap();
        let mut altered = message;
        short
            .open_in_place(&[1; 12], aad, &mut message, &proof)
            .unwrap();
        assert_eq!(&message, b"hello");
        proof[0] ^= 1;
        assert_eq!(
            short.open_in_place(&[1; 12], aad, &mut altered, &proof),
            Err(INVALID)
        );
        assert_eq!(altered, [0; 5]);
    }
}

fn key_wrap(full: bool) {
    let kek = decode_hex("000102030405060708090a0b0c0d0e0f");
    let key = decode_hex("00112233445566778899aabbccddeeff");
    for (mode, len) in [(KeyWrap::Kw, 16), (KeyWrap::Kwp, 13)] {
        let mut out = [0xa5; 25];
        let raw = &key[..len];
        assert_eq!(mode.can_wrap(kek.len()), full);
        assert_eq!(mode.can_unwrap(kek.len()), full);
        assert_eq!(mode.wrapped_size(usize::MAX), None);
        assert_eq!(mode.unwrapped_capacity(7), None);
        if !full {
            assert_eq!(mode.wrap(&kek, raw, &mut out), Err(UNSUPPORTED));
            continue;
        }
        assert_eq!(mode.wrapped_size(len), Some(24));
        assert_eq!(mode.unwrapped_capacity(24), Some(16));
        assert_eq!(mode.wrap(&kek, raw, &mut out[..23]), Err(LIMIT));
        assert_eq!(out, [0xa5; 25]);
        let record = mode.wrap(&kek, raw, &mut out).unwrap();
        if mode == KeyWrap::Kw {
            assert_eq!(
                record,
                decode_hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5")
            );
        }
        let mut recovered = [0; 16];
        assert_eq!(mode.unwrap(&kek, record, &mut recovered[..15]), Err(LIMIT));
        assert_eq!(mode.unwrap(&kek, record, &mut recovered).unwrap(), raw);
        assert_eq!(out[24], 0xa5);
        let mut scratch = [0; 24];
        scratch[..len].copy_from_slice(raw);
        assert_eq!(
            mode.wrap_in_place(&kek, &mut scratch, len).unwrap(),
            &out[..24]
        );
        assert_eq!(mode.unwrap_in_place(&kek, &mut scratch).unwrap(), raw);
        out[0] ^= 1;
        assert_eq!(mode.unwrap(&kek, &out[..24], &mut recovered), Err(INVALID));
        assert_eq!(recovered, [0; 16]);
        assert_eq!(mode.wrap_in_place(&kek, &mut scratch, 25), Err(LIMIT));
    }
}

fn cipher(enabled: bool, full: bool) {
    use CipherMode::*;
    use Direction::*;
    let key = decode_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let iv = decode_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let msg = decode_hex("6bc1bee22e409f96e93d7e117393172a");
    let mut data = msg.clone();
    assert_eq!(AesCtr.workspace_size(Encrypt, key.len()).is_some(), enabled);
    if !enabled {
        assert!(matches!(
            Cipher::new(AesCtr, Encrypt, &key),
            Err(UNSUPPORTED)
        ));
        return;
    }
    let mut ctr = Cipher::new(AesCtr, Encrypt, &key).unwrap();
    assert!(ctr.update(&mut data).is_err());
    assert_eq!(data, msg);
    ctr.set_iv(&iv).unwrap();
    ctr.update(&mut data[..3]).unwrap();
    ctr.update(&mut data[3..]).unwrap();
    assert_eq!(data, decode_hex("874d6191b620e3261bef6864990db6ce"));
    let mut reverse = Cipher::new(AesCtr, Decrypt, &key).unwrap();
    reverse.set_iv(&iv).unwrap();
    reverse.update(&mut data).unwrap();
    assert_eq!(data, msg);
    if full {
        for mode in [
            AesEcb,
            AesCbc,
            AesOfb,
            AesDynamicBlock,
            AesDynamicCbc,
            DesEcb,
            DesCbc,
            DesCbcInverse,
            DesCtr,
            DesOfb,
            DesCfb1,
            DesCfb8,
            DesCfb64,
        ] {
            assert!(
                mode.workspace_size(Encrypt, key.len()).is_some(),
                "{mode:?}"
            );
        }
        let mut bit_cipher =
            Cipher::new(DesCfb1, Encrypt, &decode_hex("0123456789abcdef")).unwrap();
        bit_cipher.set_iv(&[0; 8]).unwrap();
        let mut bits = [0xa5, 0xc3];
        assert!(bit_cipher.update_bits(&mut bits, 17).is_err());
        assert_eq!(bits, [0xa5, 0xc3]);
        bit_cipher.update_bits(&mut bits, 1).unwrap();
        assert_eq!(bits, [0x25, 0xc3]);
    }
}

fn ecdsa(enabled: bool, full: bool, fixture: &[Vec<u8>]) {
    let [key, digest, sig] = fixture else {
        unreachable!()
    };
    let result = Curve::P256.verify_ecdsa(key, digest, sig);
    if !enabled {
        assert_eq!(result, Err(UNSUPPORTED));
        return;
    }
    assert_eq!(result, Ok(()));
    let mut changed = sig.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        Curve::P256.verify_ecdsa(key, digest, &changed),
        Err(INVALID)
    );
    if full {
        for curve in [
            Curve::P192,
            Curve::P256,
            Curve::P384,
            Curve::P521,
            Curve::BrainpoolP256,
            Curve::BrainpoolP384,
            Curve::BrainpoolP512,
        ] {
            let (size, align) = curve.ecdsa_workspace().unwrap();
            assert!(size > 0 && align.is_power_of_two());
        }
    }
}

fn rsa(mode: &str, fixture: &[Vec<u8>], pss256: &[u8]) {
    let [n, e, digest, v15, pss] = fixture else {
        unreachable!()
    };
    rsa_representatives(mode, n, e, digest, v15, pss, pss256);
    use super::rsa_operations::{Operation, Options};
    let oaep = Options {
        hash: Some(Algorithm::Sha256),
        mgf: Some(Algorithm::Sha256),
        ..Options::new(Operation::Encrypt)
    };
    if matches!(mode, "full" | "card") {
        let mut job = super::rsa_operations::Generation::new(2048, 10, 10).unwrap();
        assert!(job.step_work() > 0);
        let mut pending = [0; 771];
        assert_eq!(job.step(&mut pending, &mut |_| false, &mut 0), Ok(false));
        let mut work = oaep.cost(&[n, e]).unwrap();
        let mut output = vec![0; n.len()];
        let mut fill = |buf: &mut [u8]| {
            buf.fill(42);
            true
        };
        assert_eq!(
            oaep.execute(&[n, e], b"test", &mut output, &mut fill, &mut work),
            Ok(n.len())
        );
    } else {
        assert_eq!(oaep.cost(&[n, e]), Err(UNSUPPORTED));
    }
    let enabled = matches!(mode, "card" | "full");
    assert!(PreparedRsaKey::storage_requirements(usize::MAX).is_none());
    let mut prepared = if enabled {
        let (size, alignment) = PreparedRsaKey::storage_requirements(n.len()).unwrap();
        assert!(size > 0 && alignment.is_power_of_two());
        assert!(matches!(PreparedRsaKey::prepare(n, &[2]), Err(INVALID)));
        let mut modulus = n.clone();
        let mut exponent = e.clone();
        let mut key = PreparedRsaKey::prepare(&modulus, &exponent).unwrap();
        modulus.fill(0);
        exponent.fill(0);
        assert_eq!(key.public_work(), Ok(52));
        Some(key)
    } else {
        assert!(PreparedRsaKey::storage_requirements(n.len()).is_none());
        assert!(matches!(PreparedRsaKey::prepare(n, e), Err(UNSUPPORTED)));
        None
    };

    let hash = Algorithm::Sha256;
    let mut bad = digest.clone();
    bad[0] ^= 1;
    for (scheme, signature, available) in [
        (RsaScheme::Pkcs1v15, v15.as_slice(), enabled),
        (
            RsaScheme::Pss {
                mgf_hash: Algorithm::Sha1,
                salt_length: 20,
            },
            pss,
            mode == "full",
        ),
        (
            RsaScheme::Pss {
                mgf_hash: hash,
                salt_length: 32,
            },
            pss256,
            enabled,
        ),
    ] {
        assert!(scheme.workspace(usize::MAX).is_none());
        let verify = |bytes: &[u8]| scheme.verify_digest(hash, n, e, bytes, signature);
        if available {
            assert_eq!(verify(digest), Ok(()));
            assert_eq!(verify(&bad), Err(INVALID));
        } else {
            assert_eq!(verify(digest), Err(UNSUPPORTED));
        }
        if let Some(key) = &mut prepared {
            let mut cached = |bytes: &[u8]| key.verify_digest(scheme, hash, bytes, signature);
            if available {
                assert_eq!(cached(digest), Ok(()));
                assert_eq!(cached(&bad), Err(INVALID));
                assert_eq!(cached(digest), Ok(()));
            } else {
                assert_eq!(cached(digest), Err(UNSUPPORTED));
            }
        }
    }
    if let Some(mut key) = prepared {
        assert_eq!(key.public_work(), Ok(52));
        key.close().unwrap();
        let closed = Error(ffi::TC_FFI_STATE);
        assert_eq!(key.public_work(), Err(closed));
        assert_eq!(
            key.verify_digest(RsaScheme::Pkcs1v15, hash, digest, v15),
            Err(closed)
        );
        key.close().unwrap();
    }
}

fn rsa_representatives(
    mode: &str,
    n: &[u8],
    e: &[u8],
    digest: &[u8],
    v15: &[u8],
    pss: &[u8],
    pss_signature: &[u8],
) {
    let hash = Algorithm::Sha256;
    let salt = decode_hex("9b0ed64f308ed97fc9f1456a17aacb2eedba98a6ff721b4e8d504b0d0ad49a52");
    let pss256 = RsaScheme::Pss {
        mgf_hash: hash,
        salt_length: salt.len(),
    };
    let mut encoded = [0xa5; 256];
    let mut recovered = [0xa5; 257];
    assert!(rsa_raw_public_workspace(usize::MAX).is_none());
    if !matches!(mode, "full" | "card") {
        assert_eq!(rsa_modulus_supported(2048), Err(UNSUPPORTED));
        assert_eq!(rsa_exponent_in_fips_range(e), Err(UNSUPPORTED));
        assert!(rsa_raw_public_workspace(n.len()).is_none());
        assert_eq!(rsa_raw_public(n, e, v15, &mut recovered), Err(UNSUPPORTED));
        assert_eq!(
            RsaScheme::Pkcs1v15.encode_digest(hash, digest, &[], &mut encoded),
            Err(UNSUPPORTED)
        );
        assert_eq!(
            pss256.encode_digest(hash, digest, &salt, &mut encoded),
            Err(UNSUPPORTED)
        );
        assert_eq!(encoded, [0xa5; 256]);
        assert_eq!(recovered, [0xa5; 257]);
        return;
    }

    assert_eq!(rsa_modulus_supported(2048), Ok(true));
    assert_eq!(rsa_modulus_supported(2049), Ok(false));
    assert_eq!(rsa_exponent_in_fips_range(e), Ok(true));
    assert_eq!(rsa_exponent_in_fips_range(&[0, 1, 0, 1]), Ok(true));
    assert_eq!(rsa_exponent_in_fips_range(&[1, 0, 0]), Ok(false));
    assert_eq!(rsa_exponent_in_fips_range(&[3]), Ok(false));
    let (size, align) = rsa_raw_public_workspace(n.len()).unwrap();
    assert!(size > 0 && align.is_power_of_two());
    assert_eq!(rsa_raw_public(n, e, v15, &mut recovered[..255]), Err(LIMIT));
    assert_eq!(rsa_raw_public(n, e, n, &mut recovered), Err(INVALID));
    assert_eq!(
        rsa_raw_public(n, e, &v15[1..], &mut recovered),
        Err(INVALID)
    );
    assert_eq!(recovered, [0xa5; 257]);
    let argument = Error(ffi::TC_FFI_ARGUMENT);
    assert_eq!(
        pss256.encode_digest(hash, digest, &salt[1..], &mut encoded),
        Err(argument)
    );
    assert_eq!(
        RsaScheme::Pkcs1v15.encode_digest(hash, digest, &salt, &mut encoded),
        Err(argument)
    );
    assert_eq!(
        RsaScheme::Pkcs1v15.encode_digest(hash, &digest[1..], &[], &mut encoded),
        Err(argument)
    );
    assert_eq!(
        RsaScheme::Pkcs1v15.encode_digest(hash, digest, &[], &mut encoded[..255]),
        Err(UNSUPPORTED)
    );
    assert_eq!(encoded, [0xa5; 256]);
    RsaScheme::Pkcs1v15
        .encode_digest(hash, digest, &[], &mut encoded)
        .unwrap();
    assert_eq!(rsa_raw_public(n, e, v15, &mut recovered).unwrap(), encoded);
    assert_eq!(recovered[256], 0xa5);

    pss256
        .encode_digest(hash, digest, &salt, &mut encoded)
        .unwrap();
    assert_eq!(
        rsa_raw_public(n, e, pss_signature, &mut recovered).unwrap(),
        encoded
    );
    let pss1 = RsaScheme::Pss {
        mgf_hash: Algorithm::Sha1,
        salt_length: 20,
    };
    let result = pss1.encode_digest(hash, digest, &salt[..20], &mut encoded);
    if mode == "full" {
        result.unwrap();
        assert_eq!(rsa_raw_public(n, e, pss, &mut recovered).unwrap(), encoded);
    } else {
        assert_eq!(result, Err(UNSUPPORTED));
    }
}

fn key_agreement(enabled: bool, full: bool) {
    use PointOperation::{Agree, DerivePublicKey, ValidatePublicKey};
    let curve = Curve::P256;
    let costs = [DerivePublicKey, ValidatePublicKey, Agree].map(|op| curve.point_work(op));
    if !enabled {
        assert_eq!(costs, [None; 3]);
        assert!(matches!(curve.points(), Err(UNSUPPORTED)));
        return;
    }
    assert_eq!(costs, [Some(512), Some(1), Some(513)]);
    assert_eq!(curve.point_size(), Some(65));
    assert_eq!(curve.point_work(PointOperation::Multiply).is_some(), full);
    let mut points = curve.points().unwrap();
    let mut one = [0; 32];
    one[31] = 1;
    let mut two = [0; 32];
    two[31] = 2;
    let doubled = decode_hex(concat!(
        "04",
        "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
    ));
    let mut remaining = 512 * 2 + 1 + 513 * 2;
    let mut output = [0xa5; 66];
    assert_eq!(
        points.derive_public_key(&two, &mut output[..64], &mut remaining),
        Err(LIMIT)
    );
    assert_eq!(output, [0xa5; 66]);
    let peer = points
        .derive_public_key(&two, &mut output, &mut remaining)
        .unwrap();
    assert_eq!(peer, doubled);
    points.validate_public_key(peer, &mut remaining).unwrap();
    let mut generator = [0; 65];
    points
        .derive_public_key(&one, &mut generator, &mut remaining)
        .unwrap();
    let left = points.agree(&one, peer, &mut remaining).unwrap();
    let right = points.agree(&two, &generator, &mut remaining).unwrap();
    assert_eq!(left.as_bytes(), &doubled[1..33]);
    assert_eq!(left.as_bytes(), right.as_bytes());
    assert_eq!(output[65], 0xa5);
    assert_eq!(remaining, 0);
    assert!(matches!(
        points.agree(&one, &generator, &mut remaining),
        Err(LIMIT)
    ));

    remaining = 1 + 513;
    let mut off_curve = [0; 65];
    off_curve[0] = 4;
    assert_eq!(
        points.validate_public_key(&off_curve, &mut remaining),
        Err(INVALID)
    );
    assert_eq!(remaining, 513);
    assert!(matches!(
        points.agree(&one, &off_curve, &mut remaining),
        Err(INVALID)
    ));
    assert_eq!(remaining, 0);

    if full {
        // P-521's generator X coordinate starts with zero. Keep all 66 bytes.
        let curve = Curve::P521;
        let mut points = curve.points().unwrap();
        let mut remaining =
            curve.point_work(DerivePublicKey).unwrap() + curve.point_work(Agree).unwrap();
        let mut scalar = [0; 66];
        scalar[65] = 1;
        let mut public = [0; 133];
        let peer = points
            .derive_public_key(&scalar, &mut public, &mut remaining)
            .unwrap();
        let shared = points.agree(&scalar, peer, &mut remaining).unwrap();
        assert_eq!(shared.as_bytes(), &peer[1..67]);
        assert_eq!(shared.as_bytes()[0], 0);
        assert_eq!(remaining, 0);
    }
}

fn points(full: bool, fixture: &[Vec<u8>]) {
    let [scalar, generator, shared, mapped] = fixture else {
        unreachable!()
    };
    let curve = Curve::BrainpoolP256;
    let mut out = [0xa5; 66];
    if !full {
        assert_eq!(curve.point_work(PointOperation::Add), None);
        assert_eq!(curve.point_work(PointOperation::Multiply), None);
        assert_eq!(curve.points().is_ok(), curve.point_size().is_some());
        return;
    }
    let mut points = curve.points().unwrap();
    let mul = curve.point_work(PointOperation::Multiply).unwrap();
    let add = curve.point_work(PointOperation::Add).unwrap();
    assert_eq!(curve.point_size(), Some(65));
    assert_eq!((mul, add), (513, 258));
    let mut remaining = mul - 1;
    assert_eq!(
        points.multiply(scalar, generator, &mut out, &mut remaining),
        Err(LIMIT)
    );
    assert_eq!(out, [0xa5; 66]);
    remaining = mul + add;
    assert_eq!(
        points.multiply(scalar, generator, &mut out[..64], &mut remaining),
        Err(LIMIT)
    );
    assert_eq!(remaining, mul + add);
    let mut scaled = [0; 65];
    points
        .multiply(scalar, generator, &mut scaled, &mut remaining)
        .unwrap();
    assert_eq!(remaining, add);
    assert_eq!(
        points
            .add(&scaled, shared, &mut out, &mut remaining)
            .unwrap(),
        mapped
    );
    assert_eq!(remaining, 0);
    assert_eq!(out[65], 0xa5);
}
