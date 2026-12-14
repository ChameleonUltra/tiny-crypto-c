// SPDX-License-Identifier: GPL-2.0-or-later

#[test]
fn constant_time_byte_equality() {
    use tiny_crypto_rust::constant_time_eq;

    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"tag", b"tag"));
    assert!(!constant_time_eq(b"tag", b"Tag"));
    assert!(!constant_time_eq(b"tag", b"taG"));
    assert!(!constant_time_eq(b"tag", b"tag\0"));
    assert!(!constant_time_eq(b"tag\0", b"tag"));
}

#[allow(dead_code)]
fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

#[cfg(all(
    tc_capability = "p256-ecdsa-verify-prehashed",
    tc_capability = "p384-keygen",
    not(tc_capability = "p384-ecdsa-verify-prehashed"),
    not(tc_capability = "p256-keygen")
))]
#[test]
fn disabled_ec_variants() {
    use tiny_crypto_c_sys as sys;
    use tiny_crypto_rust::ec::{p256, p384, Operation};

    assert_eq!(p256::work_units(Operation::Generate), None);
    assert_eq!(p384::work_units(Operation::VerifyPrehashed), None);
    // Well-sized, disjoint buffers reach the native capability checks before
    // verification, random sampling, or workspace mutation can occur.
    let key = [4; 97];
    let digest = [0; 48];
    let signature = [0; 96];
    let mut verify_step = core::mem::MaybeUninit::<sys::TC_ECDSA_workspace>::uninit();
    let mut work = sys::TC_work_budget { remaining: 10_000 };
    let input = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let result = unsafe {
        sys::TC_ECDSA_verify_digest(
            sys::TC_EC_curve_TC_EC_P384,
            input(&key),
            input(&digest),
            input(&signature),
            verify_step.as_mut_ptr(),
            &mut work,
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(work.remaining, 10_000);
    unsafe extern "C" fn record_call(
        context: *mut core::ffi::c_void,
        _: *mut u8,
        _: usize,
    ) -> sys::TC_status {
        unsafe { *context.cast::<bool>() = true };
        sys::TC_result_TC_RESULT_ENTROPY
    }
    let mut requested_entropy = false;
    let mut execution = sys::TC_EC_execution {
        random: sys::TC_random_source {
            fill: Some(record_call),
            context: (&mut requested_entropy as *mut bool).cast(),
        },
        random_attempts: 1,
        work,
    };
    let mut generate_step = core::mem::MaybeUninit::<sys::TC_EC_workspace>::uninit();
    let mut private = [0xa5; 32];
    let mut public = [0xa5; 65];
    let output = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let result = unsafe {
        sys::TC_EC_generate_key_pair(
            sys::TC_EC_curve_TC_EC_P256,
            output(&mut private),
            output(&mut public),
            generate_step.as_mut_ptr(),
            &mut execution,
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(execution.work.remaining, 10_000);
    assert!(!requested_entropy);
    assert_eq!(private, [0xa5; 32]);
    assert_eq!(public, [0xa5; 65]);
}

#[cfg(all(
    tc_capability = "p256-ecdsa-rfc6979-sha256",
    tc_capability = "p384-ecdsa-rfc6979-sha384",
    not(tc_capability = "p256-ecdsa-rfc6979-sha384"),
    not(tc_capability = "p384-ecdsa-rfc6979-sha256")
))]
#[test]
fn disabled_rfc6979_pairs() {
    use tiny_crypto_c_sys as sys;

    for (curve, hash, scalar, digest) in [
        (
            sys::TC_EC_curve_TC_EC_P256,
            sys::TC_hash_algorithm_TC_HASH_SHA384,
            32,
            48,
        ),
        (
            sys::TC_EC_curve_TC_EC_P384,
            sys::TC_hash_algorithm_TC_HASH_SHA256,
            48,
            32,
        ),
    ] {
        let input = |bytes: &[u8]| sys::TC_bytes {
            data: bytes.as_ptr(),
            length: bytes.len(),
        };
        let mut signature = [0xa5; 96];
        let mut workspace = core::mem::MaybeUninit::<sys::TC_ECDSA_workspace>::uninit();
        let mut work = sys::TC_work_budget { remaining: 10_000 };
        let options = sys::TC_ECDSA_sign_options {
            hash,
            candidate_attempts: 1,
        };
        // The hash must be rejected before key parsing or nonce generation.
        let result = unsafe {
            sys::TC_ECDSA_sign_digest(
                curve,
                &options,
                input(&[1; 48][..scalar]),
                input(&[4; 97][..1 + 2 * scalar]),
                input(&[0; 48][..digest]),
                sys::TC_buffer {
                    data: signature.as_mut_ptr(),
                    capacity: signature.len(),
                },
                workspace.as_mut_ptr(),
                &mut work,
            )
        };
        assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
        assert_eq!(work.remaining, 10_000);
        assert_eq!(signature, [0xa5; 96]);
    }
}

#[cfg(tc_capability = "crc16")]
#[test]
fn crc16() {
    use tiny_crypto_rust::checksum::{CrcA, CrcB};
    let mut a = CrcA::new();
    let mut b = CrcB::new();
    for part in [b"1234".as_slice(), b"56789".as_slice()] {
        a.update(part).unwrap();
        b.update(part).unwrap();
    }
    assert_eq!(a.finalize(), 0xbf05);
    assert_eq!(b.finalize(), 0x906e);
}

#[cfg(tc_capability = "crc32")]
#[test]
fn crc32() {
    use tiny_crypto_rust::checksum::{Crc32, DesfireCrc32};
    let mut crc = Crc32::new();
    let mut desfire = DesfireCrc32::new();
    for part in [b"1234".as_slice(), b"56789".as_slice()] {
        crc.update(part).unwrap();
        desfire.update(part).unwrap();
    }
    assert_eq!(crc.finalize(), 0xcbf4_3926);
    assert_eq!(desfire.finalize(), 0x340b_c6d9);
}

macro_rules! aes_vector {
    ($encrypt:literal, $decrypt:literal, $case:ident, $ty:ident, $key:literal, $ciphertext:literal, $storage:literal) => {
        #[cfg(any(tc_capability = $encrypt, tc_capability = $decrypt))]
        #[test]
        fn $case() {
            let plaintext = hex::<16>("00112233445566778899aabbccddeeff");
            let ciphertext = hex::<16>($ciphertext);
            let key = tiny_crypto_rust::block::$ty::new(&hex($key)).unwrap();
            assert_eq!(core::mem::size_of_val(&key), $storage);
            #[cfg(tc_capability = $encrypt)]
            {
                let mut block = plaintext;
                key.encrypt_block(&mut block).unwrap();
                assert_eq!(block, ciphertext);
            }
            #[cfg(tc_capability = $decrypt)]
            {
                let mut block = ciphertext;
                key.decrypt_block(&mut block).unwrap();
                assert_eq!(block, plaintext);
            }
        }
    };
}

aes_vector!(
    "aes128-block-encrypt",
    "aes128-block-decrypt",
    aes128,
    Aes128,
    "000102030405060708090a0b0c0d0e0f",
    "69c4e0d86a7b0430d8cdb78070b4c55a",
    176
);
aes_vector!(
    "aes192-block-encrypt",
    "aes192-block-decrypt",
    aes192,
    Aes192,
    "000102030405060708090a0b0c0d0e0f1011121314151617",
    "dda97ca4864cdfe06eaf70a0ec0d7191",
    208
);
aes_vector!(
    "aes256-block-encrypt",
    "aes256-block-decrypt",
    aes256,
    Aes256,
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "8ea2b7ca516745bfeafc49904b496089",
    240
);

macro_rules! hash_vector {
    ($oneshot:literal, $stream:literal, $case:ident, $ty:ident, $digest:literal) => {
        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream))]
        #[test]
        fn $case() {
            use tiny_crypto_rust::hash::$ty;
            let expected = hex($digest);
            #[cfg(tc_capability = $oneshot)]
            assert_eq!($ty::digest(b"abc").unwrap(), expected);
            #[cfg(tc_capability = $stream)]
            {
                let mut hash = $ty::new().unwrap();
                hash.update(b"a").unwrap();
                hash.update(b"").unwrap();
                hash.update(b"bc").unwrap();
                assert_eq!(hash.finalize().unwrap(), expected);
            }
        }
    };
}

hash_vector!(
    "md5-oneshot",
    "md5-stream",
    md5,
    Md5,
    "900150983cd24fb0d6963f7d28e17f72"
);
hash_vector!(
    "sha1-oneshot",
    "sha1-stream",
    sha1,
    Sha1,
    "a9993e364706816aba3e25717850c26c9cd0d89d"
);
hash_vector!(
    "sha224-oneshot",
    "sha224-stream",
    sha224,
    Sha224,
    "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
);
hash_vector!(
    "sha256-oneshot",
    "sha256-stream",
    sha256,
    Sha256,
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
);
hash_vector!("sha384-oneshot", "sha384-stream", sha384, Sha384, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
hash_vector!("sha512-oneshot", "sha512-stream", sha512, Sha512, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

macro_rules! ec_cases {
    ($curve:ident, $bytes:literal, $gx:literal, $gy:literal, $x:literal, $y:literal,
     $r:literal, $s:literal, $derive:literal, $validate:literal, $dh:literal, $verify:literal,
     $generate:literal) => {
        #[cfg(any(tc_capability = $derive, tc_capability = $validate, tc_capability = $dh,
                                          tc_capability = $verify, tc_capability = $generate))]
        mod $curve {
            use super::hex;
            use tiny_crypto_rust::ec::{self, $curve, Operation, WorkBudget};

            #[cfg(any(tc_capability = $derive, tc_capability = $dh, tc_capability = $generate))]
            fn scalar() -> [u8; $bytes] {
                let mut scalar = [0; $bytes];
                scalar[$bytes - 1] = 1;
                scalar
            }

            #[cfg(any(tc_capability = $derive, tc_capability = $validate, tc_capability = $dh,
                                              tc_capability = $generate))]
            fn generator() -> $curve::PublicKey {
                $curve::PublicKey::from_sec1(hex(concat!("04", $gx, $gy))).unwrap()
            }

            #[cfg(tc_capability = $derive)]
            #[test]
            fn derive() {
                let mut work =
                    WorkBudget::new($curve::work_units(Operation::DerivePublicKey).unwrap());
                let point = $curve::derive_public_key(
                    &$curve::PrivateKey::from_bytes(scalar()),
                    &mut ec::KeyWorkspace::new(),
                    &mut work,
                )
                .unwrap();
                assert_eq!(point.as_sec1(), generator().as_sec1());
                assert_eq!(work.remaining(), 0);
            }

            #[cfg(tc_capability = $validate)]
            #[test]
            fn validate() {
                let mut work =
                    WorkBudget::new($curve::work_units(Operation::ValidatePublicKey).unwrap());
                $curve::validate_public_key(&generator(), &mut ec::KeyWorkspace::new(), &mut work)
                    .unwrap();
                assert_eq!(work.remaining(), 0);
            }

            #[cfg(tc_capability = $dh)]
            #[test]
            fn agree() {
                let mut work = WorkBudget::new($curve::work_units(Operation::Agree).unwrap());
                let secret = $curve::agree(
                    &$curve::PrivateKey::from_bytes(scalar()),
                    &generator(),
                    &mut ec::KeyWorkspace::new(),
                    &mut work,
                )
                .unwrap();
                assert_eq!(secret.as_bytes(), &hex($gx));
                assert_eq!(work.remaining(), 0);
            }

            #[cfg(tc_capability = $verify)]
            #[test]
            fn verify() {
                let mut work =
                    WorkBudget::new($curve::work_units(Operation::VerifyPrehashed).unwrap());
                let mut workspace = ec::VerificationWorkspace::new();
                let point = $curve::PublicKey::from_sec1(hex(concat!("04", $x, $y))).unwrap();
                let digest =
                    hex::<32>("af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf");
                let mut signature = hex(concat!($r, $s));
                $curve::verify_prehashed(&point, &digest, &signature, &mut workspace, &mut work)
                    .unwrap();
                assert_eq!(work.remaining(), 0);
                assert_eq!(
                    $curve::verify_prehashed(
                        &point,
                        &digest,
                        &signature,
                        &mut workspace,
                        &mut work
                    ),
                    Err(tiny_crypto_rust::Error::Limit)
                );
                signature[0] ^= 1;
                let mut work =
                    WorkBudget::new($curve::work_units(Operation::VerifyPrehashed).unwrap());
                assert_eq!(
                    $curve::verify_prehashed(
                        &point,
                        &digest,
                        &signature,
                        &mut workspace,
                        &mut work
                    ),
                    Err(tiny_crypto_rust::Error::Invalid)
                );
            }

            #[cfg(tc_capability = $generate)]
            #[test]
            fn generate() {
                struct FixedEntropy(bool);
                impl ec::Entropy for FixedEntropy {
                    fn fill(&mut self, out: &mut [u8]) -> Result<(), ec::EntropyError> {
                        if self.0 {
                            return Err(ec::EntropyError);
                        }
                        out.copy_from_slice(&scalar());
                        Ok(())
                    }
                }
                let units = $curve::work_units(Operation::Generate).unwrap();
                let mut work = WorkBudget::new(units);
                let mut workspace = ec::KeyWorkspace::new();
                let (secret, public) =
                    $curve::generate(&mut FixedEntropy(false), 1, &mut workspace, &mut work)
                        .unwrap();
                assert_eq!(secret.as_bytes(), &scalar());
                assert_eq!(public.as_sec1(), generator().as_sec1());
                assert_eq!(work.remaining(), 0);
                let mut work = WorkBudget::new(units);
                assert!(matches!(
                    $curve::generate(&mut FixedEntropy(true), 1, &mut workspace, &mut work),
                    Err(tiny_crypto_rust::Error::Entropy)
                ));
                assert_eq!(work.remaining(), 0);
            }
        }
    };
}

ec_cases!(
    p192,
    24,
    "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012",
    "07192b95ffc8da78631011ed6b24cdd573f977a11e794811",
    "ac2c77f529f91689fea0ea5efec7f210d8eea0b9e047ed56",
    "3bc723e57670bd4887ebc732c523063d0a7c957bc97c1c43",
    "4b0b8ce98a92866a2820e20aa6b75b56382e0f9bfd5ecb55",
    "ccdb006926ea9565cbadc840829d8c384e06de1f1e381b85",
    "p192-derive-public-key",
    "p192-validate-public-key",
    "p192-ecdh",
    "p192-ecdsa-verify-prehashed",
    "p192-keygen"
);

ec_cases!(
    p256,
    32,
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    "p256-derive-public-key",
    "p256-validate-public-key",
    "p256-ecdh",
    "p256-ecdsa-verify-prehashed",
    "p256-keygen"
);

ec_cases!(p384, 48,
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13",
    "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cd",
    "f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0",
"p384-derive-public-key", "p384-validate-public-key", "p384-ecdh", "p384-ecdsa-verify-prehashed", "p384-keygen");

// RFC 6979 Appendix A, the "sample" message under each SHA variant.
macro_rules! deterministic_vector {
    ($feature:literal, $case:ident, $curve:ident, $sign:ident, $secret:literal,
     $key:expr, $digest:expr, $expected:literal $(, rejected = $rejected:literal)? $(,)?) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $case() {
            use tiny_crypto_rust::ec::{$curve, Operation, SigningWorkspace, WorkBudget};
            let key = $curve::PrivateKey::from_bytes(hex($secret));
            let public = $curve::PublicKey::from_sec1(hex($key)).unwrap();
            let mut workspace = SigningWorkspace::new();
            let attempts = 1 $(+ $rejected)?;
            let work = $curve::work_units(Operation::SignDeterministic).unwrap();
            let mut budget = WorkBudget::new(work * attempts);
            let signature =
                $curve::$sign(&key, &public, &hex($digest), attempts as usize, &mut workspace, &mut budget)
                    .unwrap();
            assert_eq!(signature, hex($expected));
            assert_eq!(budget.remaining(), 0);
        }
    };
}
deterministic_vector!("p192-ecdsa-rfc6979-sha1", rfc192_sha1, p192, sign_rfc6979_sha1,
    "6fab034934e4c0fc9ae67f5b5659a9d7d1fefd187ee09fd4",
    "04ac2c77f529f91689fea0ea5efec7f210d8eea0b9e047ed563bc723e57670bd4887ebc732c523063d0a7c957bc97c1c43",
    "8151325dcdbae9e0ff95f9f9658432dbedfdb209",
    "98c6bd12b23eaf5e2a2045132086be3eb8ebd62abf6698ff57a22b07dea9530f8de9471b1dc6624472e8e2844bc25b64",
 );
deterministic_vector!("p192-ecdsa-rfc6979-sha224", rfc192_sha224, p192, sign_rfc6979_sha224,
    "6fab034934e4c0fc9ae67f5b5659a9d7d1fefd187ee09fd4",
    "04ac2c77f529f91689fea0ea5efec7f210d8eea0b9e047ed563bc723e57670bd4887ebc732c523063d0a7c957bc97c1c43",
    "9003e374bc726550c2c289447fd0533160f875709386dfa377bfd41c",
    "a1f00dad97aeec91c95585f36200c65f3c01812aa60378f5e07ec1304c7c6c9debbe980b9692668f81d4de7922a0f97a",
 );
deterministic_vector!("p192-ecdsa-rfc6979-sha256", rfc192_sha256, p192, sign_rfc6979_sha256,
    "6fab034934e4c0fc9ae67f5b5659a9d7d1fefd187ee09fd4",
    "04ac2c77f529f91689fea0ea5efec7f210d8eea0b9e047ed563bc723e57670bd4887ebc732c523063d0a7c957bc97c1c43",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "4b0b8ce98a92866a2820e20aa6b75b56382e0f9bfd5ecb55ccdb006926ea9565cbadc840829d8c384e06de1f1e381b85",
 );
deterministic_vector!("p192-ecdsa-rfc6979-sha384", rfc192_sha384, p192, sign_rfc6979_sha384,
    "6fab034934e4c0fc9ae67f5b5659a9d7d1fefd187ee09fd4",
    "04ac2c77f529f91689fea0ea5efec7f210d8eea0b9e047ed563bc723e57670bd4887ebc732c523063d0a7c957bc97c1c43",
    "9a9083505bc92276aec4be312696ef7bf3bf603f4bbd381196a029f340585312313bca4a9b5b890efee42c77b1ee25fe",
    "da63bf0b9abcf948fbb1e9167f136145f7a20426dcc287d5c3aa2c960972bd7a2003a57e1c4c77f0578f8ae95e31ec5e",
 );
deterministic_vector!("p192-ecdsa-rfc6979-sha512", rfc192_sha512, p192, sign_rfc6979_sha512,
    "6fab034934e4c0fc9ae67f5b5659a9d7d1fefd187ee09fd4",
    "04ac2c77f529f91689fea0ea5efec7f210d8eea0b9e047ed563bc723e57670bd4887ebc732c523063d0a7c957bc97c1c43",
    "39a5e04aaff7455d9850c605364f514c11324ce64016960d23d5dc57d3ffd8f49a739468ab8049bf18eef820cdb1ad6c9015f838556bc7fad4138b23fdf986c7",
    "4d60c5ab1996bd848343b31c00850205e2ea6922dac2e4b83f6e837448f027a1bf4b34e796e32a811cbb4050908d8f67",
 );
deterministic_vector!("p256-ecdsa-rfc6979-sha1", rfc256_sha1, p256, sign_rfc6979_sha1,
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    "8151325dcdbae9e0ff95f9f9658432dbedfdb209",
    "61340c88c3aaebeb4f6d667f672ca9759a6ccaa9fa8811313039ee4a35471d326d7f147dac089441bb2e2fe8f7a3fa264b9c475098fdcf6e00d7c996e1b8b7eb",
 );
deterministic_vector!("p256-ecdsa-rfc6979-sha224", rfc256_sha224, p256, sign_rfc6979_sha224,
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    "9003e374bc726550c2c289447fd0533160f875709386dfa377bfd41c",
    "53b2fff5d1752b2c689df257c04c40a587fababb3f6fc2702f1343af7ca9aa3fb9afb64fdc03dc1a131c7d2386d11e349f070aa432a4acc918bea988bf75c74c",
 );
deterministic_vector!("p256-ecdsa-rfc6979-sha256", rfc256_sha256, p256, sign_rfc6979_sha256,
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
 );
deterministic_vector!("p256-ecdsa-rfc6979-sha384", rfc256_sha384, p256, sign_rfc6979_sha384,
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    "9a9083505bc92276aec4be312696ef7bf3bf603f4bbd381196a029f340585312313bca4a9b5b890efee42c77b1ee25fe",
    "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef77194861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954",
 );
deterministic_vector!("p256-ecdsa-rfc6979-sha512", rfc256_sha512, p256, sign_rfc6979_sha512,
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    "39a5e04aaff7455d9850c605364f514c11324ce64016960d23d5dc57d3ffd8f49a739468ab8049bf18eef820cdb1ad6c9015f838556bc7fad4138b23fdf986c7",
    "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f002362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe",
 );
deterministic_vector!("p384-ecdsa-rfc6979-sha1", rfc384_sha1, p384, sign_rfc6979_sha1,
    "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
    "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    "8151325dcdbae9e0ff95f9f9658432dbedfdb209",
    "ec748d839243d6fbef4fc5c4859a7dffd7f3abddf72014540c16d73309834fa37b9ba002899f6fda3a4a9386790d4eb2a3bcfa947beef4732bf247ac17f71676cb31a847b9ff0cbc9c9ed4c1a5b3facf26f49ca031d4857570ccb5ca4424a443",
 );
deterministic_vector!("p384-ecdsa-rfc6979-sha224", rfc384_sha224, p384, sign_rfc6979_sha224,
    "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
    "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    "9003e374bc726550c2c289447fd0533160f875709386dfa377bfd41c",
    "42356e76b55a6d9b4631c865445dbe54e056d3b3431766d0509244793c3f9366450f76ee3de43f5a125333a6be0601229da0c81787064021e78df658f2fbb0b042bf304665db721f077a4298b095e4834c082c03d83028efbf93a3c23940ca8d",
 );
deterministic_vector!("p384-ecdsa-rfc6979-sha256", rfc384_sha256, p384, sign_rfc6979_sha256,
    "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
    "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cdf3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0",
 );
deterministic_vector!("p384-ecdsa-rfc6979-sha384", rfc384_sha384, p384, sign_rfc6979_sha384,
    "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
    "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    "9a9083505bc92276aec4be312696ef7bf3bf603f4bbd381196a029f340585312313bca4a9b5b890efee42c77b1ee25fe",
    "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe4699ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
 );
deterministic_vector!("p384-ecdsa-rfc6979-sha512", rfc384_sha512, p384, sign_rfc6979_sha512,
    "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
    "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    "39a5e04aaff7455d9850c605364f514c11324ce64016960d23d5dc57d3ffd8f49a739468ab8049bf18eef820cdb1ad6c9015f838556bc7fad4138b23fdf986c7",
    "ed0959d5880ab2d869ae7f6c2915c6d60f96507f9cb3e047c0046861da4a799cfe30f35cc900056d7c99cd7882433709512c8cceee3890a84058ce1e22dbc2198f42323ce8aca9135329f03c068e5112dc7cc3ef3446defceb01a45c2667fdd5",
 );

deterministic_vector!("p521-ecdsa-rfc6979-sha512", p521_sha512, p521, sign_rfc6979_sha512,
    "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
    "0401894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f5023a400493101c962cd4d2fddf782285e64584139c2f91b47f87ff82354d6630f746a28a0db25741b5b34a828008b22acc23f924faafbd4d33f81ea66956dfeaa2bfdfcf5",
    "39a5e04aaff7455d9850c605364f514c11324ce64016960d23d5dc57d3ffd8f49a739468ab8049bf18eef820cdb1ad6c9015f838556bc7fad4138b23fdf986c7",
    "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377fa00617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b68af282623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a67a",
);

// RFC 6979 SHA-256 cases cross-checked with OpenSSL EC operations.
deterministic_vector!("brainpool-p256-ecdsa-rfc6979-sha256", brainpool_p256_sha256, brainpool_p256, sign_rfc6979_sha256,
    "876a42914929ada1251680d13487cfe4d9c4589446b65191290ff21e9aa2bd2c",
    "049ebdac9960237ffa6f5d8ee56bfa381d4566ef31b741e2c41b5c67cb54c2008f0ce1e029be6bd2bfbd8097eb1c8e8b4322ae99493c36c0e6738ad2fe7b718ea0",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "1fe7eff399e0024b9c5c1e67273df569744277775817872e33758111f16214bf9163eaadb3894ed087c663da94c4da9306a465d73e7436c5bfac94e251347abb",
);
deterministic_vector!("brainpool-p384-ecdsa-rfc6979-sha256", brainpool_p384_sha256, brainpool_p384, sign_rfc6979_sha256,
    "377f896322ee0e70b32a3f2953842f85db38b7d4bfe53e02b1998fb4c18ca6464dfc78e717827010b4aff200d0bfbd63",
    "042696ef118739e968228de3c1279f0d42465cd1b5640936547c9a287a4456904178a07c25ab69fb759d06dc193cb32b803ea35e91e61278560f6986feba4caf32c873f1f1140196d9846a10c2e43f5a6326fee453c5d12ac85f6a72f04d64aa81",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "7f002d9177507dbf3ce1ee795f11b83fe8e96e86e06f6fbf05254a60326f6934f9690b937696d598009bb7ba3d467e6e3b67b6c78ac56f64f1c62a1f0f61efbc70425d4efb5322cedd6162409cb0e6fc7ae561efc58181cf9756398dd1111b94",
);
deterministic_vector!("brainpool-p512-ecdsa-rfc6979-sha256", brainpool_p512_sha256, brainpool_p512, sign_rfc6979_sha256,
    "3d79cf9ed7575e104884b258039ae46469eb7239b6710470f60c725ffeb86aa16db4ca1458519ffc433bce5dffccdb2e60d99d45c05d5a9f1d62daa6cc39d244",
    "040f75336933cceeb3225d46494cd2b08e124bfaa7775919506746adc7a67da43849fda3e5556261ebf9eb3f45102d42d1cbe6167a89ba494f24f8ab92a177c41510f4aafbe4d14d709d68fb74b31d4fc3c96993725ae12b1819ab2d8193bdc47dabf38f6a17167702b8fc68b0fd089ccf6e58ff29f5cf279058c84bc2f52536d3",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "8bfc655de5ca030f4747c1d0bc42c78d8914028ee39a961ec3f12b013db831356731b70476865bb75f542d834415ae6597c17e837f55e66bf1e270a932a5ef7b4ee33a571b066a6f11673b5acfbcc7ad689e6c0b78023a688022e5ec1e7d3cbd6444422f97c4c2ca3b9497bd6894f61c47d3b91f96cf70124a302fb1b25c1cc7",
    rejected = 2,
);

// RFC 10073 §§2.2, 3.2 and Appendix E, ECDSA components only.
// https://github.com/lamps-wg/draft-composite-sigs/blob/f0627ab/src/testvectors.json
// Base64-decode the named cases. Take the ECPrivateKey after the 32-byte seed
// in sk, the trailing SEC1 point in pk, and the DER ECDSA signatures after
// 3309 or 4627 bytes in s and sWithContext. Encode each as fixed-width r || s.
// Hash M' = "CompositeAlgorithmSignatures2025" || label || uint8(len(ctx))
// || ctx || SHA512(m) using SHA256 for BP256 and SHA384 for BP384.
// Each row gives the digest, randomized RFC signature, and a separate RFC 6979
// answer from OpenSSL 3.6.3 (cryptography 48, ECDSA deterministic_signing=True).
macro_rules! rfc10073 {
    ($curve:ident, $width:literal, $sign:ident, $sign_feature:literal, $verify_feature:literal,
     $secret:literal, $public:literal,
     empty: ($empty:literal, $s:literal, $det:literal $(,)?),
     context: ($context:literal, $sc:literal, $detc:literal $(,)?) $(,)?) => {
        #[cfg(any(tc_capability = $sign_feature, tc_capability = $verify_feature))]
        mod $curve {
            use crate::hex;

            // In both empty-context cases the first RFC 6979 candidate exceeds the order.
            deterministic_vector!(
                $sign_feature,
                sign_empty,
                $curve,
                $sign,
                $secret,
                $public,
                $empty,
                $det,
                rejected = 1
            );
            deterministic_vector!(
                $sign_feature,
                sign_context,
                $curve,
                $sign,
                $secret,
                $public,
                $context,
                $detc
            );

            #[cfg(tc_capability = $verify_feature)]
            #[test]
            fn verify_published_signatures() {
                use tiny_crypto_rust::ec::{$curve, Operation, VerificationWorkspace, WorkBudget};
                let public = $curve::PublicKey::from_sec1(hex($public)).unwrap();
                let digests = [hex::<$width>($empty), hex::<$width>($context)];
                let mut workspace = VerificationWorkspace::new();
                let units = $curve::work_units(Operation::VerifyPrehashed).unwrap();
                for (i, signature) in [hex($s), hex($sc)].iter().enumerate() {
                    for (j, digest) in digests.iter().enumerate() {
                        let mut budget = WorkBudget::new(units);
                        let result = $curve::verify_prehashed(
                            &public,
                            digest,
                            signature,
                            &mut workspace,
                            &mut budget,
                        );
                        let expected = if i == j {
                            Ok(())
                        } else {
                            Err(tiny_crypto_rust::Error::Invalid)
                        };
                        assert_eq!(result, expected);
                    }
                }
            }
        }
    };
}

mod rfc10073 {

    // id-MLDSA65-ECDSA-brainpoolP256r1-SHA512
    // Label COMPSIG-MLDSA65-ECDSA-BP256-SHA512
    rfc10073!(
        brainpool_p256, 32, sign_rfc6979_sha256,
        "brainpool-p256-ecdsa-rfc6979-sha256", "brainpool-p256-ecdsa-verify-prehashed",
        "8e70bafd537b48c708554789a5656a387eef1cc59210a40b4d4cda87ec3d9a7a",
        "0473be1ba065a8fdc2baafec2ad0e82ab9407617bcaca14e43282b5b20cb9492262b95ff044d91002bbccdbf0002cf88428ba93fe7f2e7fd06557e10dfb7adc19d",
        empty: (
            "2e9aa5a7fdcba68bc4f9ce857d2f66b7700a254b5c5b5de7d2dbf20fe0e3ab92",
            "0cc0d119c5f9ae1140b9abe8920fde77b5b86501fb690fd838354fad9b9ebc88978a5badc3b13576e2da9043ed6dee9600016ea7e60649244cf826a1007492fb",
            "008c312a84d8a218d0c78213f1353f0a923bd73f63af1c4bb3e134b07ebffe14a94080cb915ee1d811229830425491bb40515bb24813f788263cccee443147c2",
        ),
        context: (
            "b95fd76cb39d9b7aaae5c64fdf8753e33b3903d49fd3f2ada99e715f2777e689",
            "160600564bfc23e086919f5b7875b2eeeccbe38c1906fef1188edabb49670908167dc0e3cdb2efc7a99e30b2025286ee3ff76777374c62b1407eab0e6a50d080",
            "54ef9a2dfb25c11cc0bc7d0f4fdd9f6718d1a1b0c63b54129695c55200edcc92445aa3448ec4a78907deeb592fa0250dde4e6cf702be15817ac66cff94821fde",
        ),
    );

    // id-MLDSA87-ECDSA-brainpoolP384r1-SHA512
    // Label COMPSIG-MLDSA87-ECDSA-BP384-SHA512
    rfc10073!(
        brainpool_p384, 48, sign_rfc6979_sha384,
        "brainpool-p384-ecdsa-rfc6979-sha384", "brainpool-p384-ecdsa-verify-prehashed",
        "04c70204a18ab087af2cfbde62f9bed5ffd8e1911e8c74dc111126d2a69746a1ff33862675423a63bebf6a906e99122d",
        "0463142d527e1321232b8db7c4480ebed6ec78ea3e4a5ba310ff49e75b7cfc170e53095ad3bf85fbb8826aae2e60acba1b6872f36ca2cc8bdc0c260de03b97faaea1ae9b3a37ebacd942abdf99fd80fd9434aa8dc6b4af75d261a5b51a560ed1ca",
        empty: (
            "671e69e500d93f99c069e6f9c68ed607ba229dc5b70ac21b203cbd6b618c8fcb48c0fe6b3c7e8ff937718d3b49008453",
            "36fff06d26588d8593297243b4652395f4e75e4c8c4911edc1d44dc344d35896f925b371ece9495da8b7cdb161d516a22931d09625483b360fad0fb0c3a9c7d30e4ab60428862cf32bc736c84e53183bdd02a5aa7c114ea69dccfc6d62c518b5",
            "23cfb91fcdd02c07c10d0245cc4fbb39c3a4f8935cc0592b3fcd4cdb5f434f130eb041917da95c3073a63080a72825f76f952970a9bcbbb9ed503d0e433ee253b76bef4240502fe922ee3270c08f13e0faf3e2455ac8bb32a0afb782079d46ac",
        ),
        context: (
            "1b1ba1cabe9e9e3272393f92bb9fb81594f1fc676e0195bba398c94be8f395928a5f33b583770fe07378a98ca7ebbc27",
            "5d73b83226a385415c31092a7f914401862119c99efa174b2df10ef74fb3f7294b371795f24f71dc940de5cbf950f9e689ebfe1c10117016fd83bf12a2306cf51550948cd86dd1765f3f5368fc8a39eda3a02c176e80452da96f797bf18abfdf",
            "82602091b07e3e583d8f4fe6afa06af467adf2e2c3d75bb9c6bb0b327bbbaec7ea987ff37fa2242fd6ab1de8cecbad9549cae7f677026a79c5652066a70c669df6611ab178d5ed804e76b7b4407621535e8582546c18408143bc3a492aec1218",
        ),
    );
}

// draft-ietf-cose-c509-test-vectors-05 §§3.10.1–2, synthetic Brainpool P512r1
// key and X.509 certificate. See docs/verification.md for source fingerprints.
// Both digests cover the same 623 DER TBSCertificate bytes. The draft supplies
// the SHAKE256 signature only. Store both signatures as 64-byte r || 64-byte s.
#[cfg(any(
    tc_capability = "brainpool-p512-ecdsa-rfc6979-sha512",
    tc_capability = "brainpool-p512-ecdsa-verify-prehashed"
))]
mod c509_brainpool_p512 {
    use crate::hex;

    const PUBLIC: &str = "046d327067d334ce53fa29317aa207b85ca237623f19a10c594bf024fc3ffeb64fab5884d0d448a271552e02e7cf44d8bf104da182cec1de895c8418b8529d9b8b2c4b80a736ddc56471d6a52c6ce414e69d57356b15fc08a46b61fa5b721fabc76932f3836dade4f70f6f0cacb8d3351a7eb54eff077c402368c49bb715b53458";
    const SHA512: &str = "00f3b6b29ea3ffec4aa01d4bf2eae7bf637f7027c550ca0162d59655a4629f435fd52e6e42049f79aba9482c5b2fd275b39ae7e58a943146220da8fcad7c0c86";

    // Independent answer from cryptography 48 / OpenSSL 3.6.3 using
    // key.sign(tbs_certificate_bytes, ECDSA(SHA512(), deterministic_signing=True)).
    deterministic_vector!(
        "brainpool-p512-ecdsa-rfc6979-sha512",
        sign_sha512,
        brainpool_p512,
        sign_rfc6979_sha512,
        "4f3952a9d68e5792571b7cedb5bf5cb714442e2a44c38907d1ba2a6b28773c0d36516e25790eb21aeab1ee2c9640a3b36584f9b675e552a1a1ee387ffa5dcaf2",
        PUBLIC,
        SHA512,
        "0dab182a497a0d7dd402a23e319f5f77e5f99290b4b89218a670210caee459745e98143f324d17d59385c6bcdcd0db9014bdc4fd9f1fa878f8b3055b945c39020644a21e746be4968185302a2761289b2bc4af5c45492709fbc8f5514ca82aa28b3d3c882cb8f8b589ec4cb67713213afbad7233569bb460dc7c0f9999b31d20",
    );

    #[cfg(tc_capability = "brainpool-p512-ecdsa-verify-prehashed")]
    #[test]
    fn verify_published_shake256_signature() {
        use tiny_crypto_rust::ec::{
            brainpool_p512 as curve, Operation, VerificationWorkspace, WorkBudget,
        };
        // RFC 8692 §4.1.2 specifies 512 output bits for ECDSA with SHAKE256.
        let shake = hex::<64>("da7f30d0581c9172b3d347968e8659a51d9ffc74b8b47fef1966e1487de080c72c59cd17f0a76c14f8334b79ef0bad15c7c764f95f95aba943d195c26d050118");
        let signature = hex("a15f88586099555f6a4701c41cdf62538ad8b96c8444044d9211cbdbf1184deb9cdca2119c88ef2282e2620e1326a278984eaf127f1dca00077433ff20dfab58353e4393e0dcffcc079618fa91c845df9e29f638c4adfeeba6abe84edee299189bf660d451bca2d97d225e71bce70c63f715a9914d1f95d37d35f4d49f653cab");
        let public = curve::PublicKey::from_sec1(hex(PUBLIC)).unwrap();
        let mut workspace = VerificationWorkspace::new();
        let units = curve::work_units(Operation::VerifyPrehashed).unwrap();
        for (digest, expected) in [
            (shake, Ok(())),
            (hex(SHA512), Err(tiny_crypto_rust::Error::Invalid)),
        ] {
            let mut budget = WorkBudget::new(units);
            assert_eq!(
                curve::verify_prehashed(&public, &digest, &signature, &mut workspace, &mut budget),
                expected
            );
        }
    }
}

macro_rules! random_sign_vector {
    ($feature:literal, $case:ident, $curve:ident, $secret:literal, $key:literal,
     $digest:literal, $nonce:literal, $expected:literal $(,)?) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $case() {
            use tiny_crypto_rust::ec::{
                $curve, Entropy, EntropyError, Operation, SigningWorkspace, WorkBudget,
            };
            struct FixedNonce(&'static str);
            impl Entropy for FixedNonce {
                fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
                    for (i, byte) in out.iter_mut().enumerate() {
                        *byte = u8::from_str_radix(&self.0[2 * i..2 * i + 2], 16).unwrap();
                    }
                    Ok(())
                }
            }
            let key = $curve::PrivateKey::from_bytes(hex($secret));
            let public = $curve::PublicKey::from_sec1(hex($key)).unwrap();
            let mut workspace = SigningWorkspace::new();
            let mut entropy = FixedNonce($nonce);
            let mut budget =
                WorkBudget::new($curve::work_units(Operation::SignWithEntropy).unwrap());
            let signature = $curve::sign_prehashed(
                &key,
                &public,
                &hex::<32>($digest),
                &mut entropy,
                1,
                &mut workspace,
                &mut budget,
            )
            .unwrap();
            assert_eq!(signature, hex($expected));
            assert_eq!(budget.remaining(), 0);
        }
    };
}
random_sign_vector!("p192-ecdsa-sign-random", p192_sign_random, p192,
    "6fab034934e4c0fc9ae67f5b5659a9d7d1fefd187ee09fd4",
    "04ac2c77f529f91689fea0ea5efec7f210d8eea0b9e047ed563bc723e57670bd4887ebc732c523063d0a7c957bc97c1c43",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "32b1b6d7d42a05cb449065727a84804fb1a3e34d8f261496",
    "4b0b8ce98a92866a2820e20aa6b75b56382e0f9bfd5ecb55ccdb006926ea9565cbadc840829d8c384e06de1f1e381b85",
);
random_sign_vector!("p256-ecdsa-sign-random", p256_sign_random, p256,
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60",
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
);
random_sign_vector!("p384-ecdsa-sign-random", p384_sign_random, p384,
    "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
    "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "180ae9f9aec5438a44bc159a1fcb277c7be54fa20e7cf404b490650a8acc414e375572342863c899f9f2edf9747a9b60",
    "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cdf3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0",
);

random_sign_vector!("brainpool-p256-ecdsa-sign-random", brainpool_p256_sign_random, brainpool_p256,
    "876a42914929ada1251680d13487cfe4d9c4589446b65191290ff21e9aa2bd2c",
    "049ebdac9960237ffa6f5d8ee56bfa381d4566ef31b741e2c41b5c67cb54c2008f0ce1e029be6bd2bfbd8097eb1c8e8b4322ae99493c36c0e6738ad2fe7b718ea0",
    "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    "3058cbbd41061f47c9b28bc15ab7348638c55c459c3616fe0389a5a4200611b7",
    "1fe7eff399e0024b9c5c1e67273df569744277775817872e33758111f16214bf9163eaadb3894ed087c663da94c4da9306a465d73e7436c5bfac94e251347abb",
);

macro_rules! gcm_vector {
    ($name:ident, $key:ident, $size:literal, $oneshot:meta, $stream:meta, $open:meta, $cipher:literal, $tag:literal) => {
        #[cfg(any($oneshot, $stream, $open))]
        #[test]
        fn $name() {
            use tiny_crypto_rust::aead::gcm::{$key, Nonce};

            let key = $key::new([0; $size]);
            let nonce = Nonce::new(&[0; 12]).unwrap();
            let ciphertext = hex::<16>($cipher);
            let tag = hex::<16>($tag);

            #[cfg($oneshot)]
            {
                use tiny_crypto_rust::aead::gcm::TagLength;

                let mut payload = [0; 16];
                let digest = key
                    .seal_in_place(nonce, &[], &mut payload, TagLength::FULL)
                    .unwrap();
                assert_eq!(payload, ciphertext);
                assert_eq!(digest.as_bytes(), tag);

                let short = key
                    .seal_into(
                        nonce,
                        &[],
                        &[0; 16],
                        &mut payload,
                        TagLength::try_from(4).unwrap(),
                    )
                    .unwrap();
                assert_eq!(short.as_bytes(), &tag[..4]);
                assert_eq!(payload, ciphertext);
            }

            #[cfg($stream)]
            {
                use tiny_crypto_rust::aead::gcm::TagLength;

                let mut stream = key.sealer(nonce, TagLength::FULL).unwrap();
                let mut payload = [0; 16];
                let (first, last) = payload.split_at_mut(7);
                stream.update(first).unwrap();
                stream.update(last).unwrap();
                assert_eq!(stream.finalize().unwrap().as_bytes(), tag);
                assert_eq!(payload, ciphertext);

                let mut stream = key.sealer(nonce, TagLength::try_from(4).unwrap()).unwrap();
                let mut payload = [0; 16];
                stream.update(&mut payload).unwrap();
                assert_eq!(stream.finalize().unwrap().as_bytes(), &tag[..4]);
                assert_eq!(payload, ciphertext);
            }

            #[cfg($open)]
            {
                use tiny_crypto_rust::{aead::gcm::Tag, Error};

                let mut payload = ciphertext;
                key.open_in_place(nonce, &[], &mut payload, &Tag::from_bytes(&tag).unwrap())
                    .unwrap();
                assert_eq!(payload, [0; 16]);

                let short = Tag::from_bytes(&tag[..4]).unwrap();
                key.open_into(nonce, &[], &ciphertext, &mut payload, &short)
                    .unwrap();
                assert_eq!(payload, [0; 16]);

                let mut short_output = [0xa5; 15];
                assert_eq!(
                    key.open_into(nonce, &[], &ciphertext, &mut short_output, &short),
                    Err(Error::Limit)
                );
                assert_eq!(short_output, [0xa5; 15]);

                let mut bad = tag;
                bad[0] ^= 1;
                let mut payload = ciphertext;
                assert_eq!(
                    key.open_in_place(nonce, &[], &mut payload, &Tag::from_bytes(&bad).unwrap()),
                    Err(Error::Invalid)
                );
                assert_eq!(payload, [0; 16]);
            }
        }
    };
}

gcm_vector!(
    aes128_gcm,
    Aes128,
    16,
    tc_capability = "aes128-gcm-seal-oneshot",
    tc_capability = "aes128-gcm-seal-stream",
    tc_capability = "aes128-gcm-open",
    "0388dace60b6a392f328c2b971b2fe78",
    "ab6e47d42cec13bdf53a67b21257bddf"
);
gcm_vector!(
    aes192_gcm,
    Aes192,
    24,
    tc_capability = "aes192-gcm-seal-oneshot",
    tc_capability = "aes192-gcm-seal-stream",
    tc_capability = "aes192-gcm-open",
    "98e7247c07f0fe411c267e4384b0f600",
    "2ff58d80033927ab8ef4d4587514f0fb"
);
gcm_vector!(
    aes256_gcm,
    Aes256,
    32,
    tc_capability = "aes256-gcm-seal-oneshot",
    tc_capability = "aes256-gcm-seal-stream",
    tc_capability = "aes256-gcm-open",
    "cea7403d4d606b6e074ec5d3baf39d18",
    "d0d1c8a799996bf0265b98b5d48ab919"
);

#[cfg(all(
    tc_capability = "aes128-gcm-seal-oneshot",
    tc_capability = "aes192-gcm-seal-stream",
    not(any(
        tc_capability = "aes128-gcm-seal-stream",
        tc_capability = "aes192-gcm-seal-oneshot"
    ))
))]
#[test]
fn gcm_seal_key_widths_do_not_cross() {
    use tiny_crypto_c_sys as sys;

    let input = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let output = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let nonce = [0; 12];
    let mut payload = [0xa5; 16];
    let mut tag = [0xa5; 16];
    let mut stream = core::mem::MaybeUninit::<sys::TC_AES_GCM_ctx>::uninit();

    // These valid keys were built for the other seal operation.
    assert_eq!(
        unsafe { sys::TC_AES_GCM_init(stream.as_mut_ptr(), input(&[0; 16]), input(&nonce), 16) },
        sys::TC_result_TC_RESULT_ERROR
    );
    assert_eq!(
        unsafe {
            sys::TC_AES_GCM_encrypt(
                input(&[0; 24]),
                input(&nonce),
                input(&[]),
                input(&[0; 16]),
                output(&mut payload),
                output(&mut tag),
            )
        },
        sys::TC_result_TC_RESULT_ERROR
    );
    assert_eq!(payload, [0xa5; 16]);
    assert_eq!(tag, [0xa5; 16]);
}

#[cfg(all(
    tc_capability = "aes128-gcm-seal-oneshot",
    tc_capability = "aes256-gcm-open",
    not(tc_capability = "aes256-gcm-seal-oneshot"),
    not(tc_capability = "aes128-gcm-open")
))]
#[test]
fn disabled_gcm_widths() {
    use tiny_crypto_c_sys as sys;

    let input = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let output = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let nonce = [0; 12];
    let message = [0; 16];
    let mut payload = [0xa5; 16];
    let mut tag = [0xa5; 16];
    // Buffers are disjoint and correctly sized. Only the key width is disabled.
    let result = unsafe {
        sys::TC_AES_GCM_encrypt(
            input(&[0; 32]),
            input(&nonce),
            input(&[]),
            input(&message),
            output(&mut payload),
            output(&mut tag),
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_ERROR);
    let result = unsafe {
        sys::TC_AES_GCM_decrypt(
            input(&[0; 16]),
            input(&nonce),
            input(&[]),
            input(&message),
            input(&tag),
            output(&mut payload),
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_ERROR);
    assert_eq!(payload, [0xa5; 16]);
    assert_eq!(tag, [0xa5; 16]);
}

// RFC 3394 section 4 and the first NIST KWP-AE vector for each key width.
macro_rules! keywrap_vectors {
    ($name:ident, $key:ident, $len:literal, $wrap:literal, $unwrap:literal, $wrap_padded:literal, $unwrap_padded:literal, $expected:literal, $padded_key:literal, $padded_plain:literal, $padded_expected:literal) => {
        #[cfg(any(tc_capability = $wrap, tc_capability = $unwrap, tc_capability = $wrap_padded, tc_capability = $unwrap_padded))]
        mod $name {
            use super::hex;
            use tiny_crypto_rust::{keywrap::$key, Error};

            #[cfg(tc_capability = $wrap)]
            #[test]
            fn wrap() {
                let key = $key::new(core::array::from_fn::<_, $len, _>(|i| i as u8));
                let plain = hex::<16>("00112233445566778899aabbccddeeff");
                let expected = hex::<24>($expected);
                let mut output = [0xa5; 32];
                assert_eq!(key.wrap_into(&plain, &mut output).unwrap(), expected);
                assert_eq!(output[24..], [0xa5; 8]);
                output[..plain.len()].copy_from_slice(&plain);
                assert_eq!(key.wrap_in_place(&mut output, plain.len()).unwrap(), expected);
                let before = output;
                assert_eq!(key.wrap_into(&plain, &mut output[..23]), Err(Error::Limit));
                assert_eq!(key.wrap_into(&plain[..15], &mut output), Err(Error::Argument));
                assert_eq!(output, before);
            }

            #[cfg(tc_capability = $unwrap)]
            #[test]
            fn unwrap() {
                let key = $key::new(core::array::from_fn::<_, $len, _>(|i| i as u8));
                let plain = hex::<16>("00112233445566778899aabbccddeeff");
                let mut wrapped = hex::<24>($expected);
                let mut output = [0xa5; 24];
                assert_eq!(key.unwrap_into(&wrapped, &mut output).unwrap(), plain);
                assert_eq!(output[16..], [0xa5; 8]);
                assert_eq!(key.unwrap_in_place(&mut wrapped).unwrap(), plain);
                wrapped = hex::<24>($expected);
                wrapped[0] ^= 1;
                assert_eq!(key.unwrap_into(&wrapped, &mut output), Err(Error::Invalid));
                assert_eq!(output[..16], [0; 16]);
                assert_eq!(output[16..], [0xa5; 8]);
            }

            #[cfg(tc_capability = $wrap_padded)]
            #[test]
            fn wrap_padded() {
                let key = $key::new(hex($padded_key));
                let mut output = [0xa5; 24];
                let expected = hex::<16>($padded_expected);
                assert_eq!(key.wrap_padded_into(&[$padded_plain], &mut output).unwrap(), expected);
                assert_eq!(output[16..], [0xa5; 8]);
                output[0] = $padded_plain;
                assert_eq!(key.wrap_padded_in_place(&mut output, 1).unwrap(), expected);
                assert_eq!(key.wrap_padded_in_place(&mut output, 25), Err(Error::Argument));
            }

            #[cfg(tc_capability = $unwrap_padded)]
            #[test]
            fn unwrap_padded() {
                let key = $key::new(hex($padded_key));
                let mut wrapped = hex::<16>($padded_expected);
                let mut output = [0xa5; 16];
                assert_eq!(key.unwrap_padded_into(&wrapped, &mut output).unwrap(), [$padded_plain]);
                assert_eq!(output[1..8], [0; 7]);
                assert_eq!(output[8..], [0xa5; 8]);
                assert_eq!(key.unwrap_padded_in_place(&mut wrapped).unwrap(), [$padded_plain]);
                wrapped = hex::<16>($padded_expected);
                wrapped[0] ^= 1;
                assert_eq!(key.unwrap_padded_in_place(&mut wrapped), Err(Error::Invalid));
                assert_eq!(wrapped[..8], [0; 8]);
            }
        }
    };
}

keywrap_vectors!(
    keywrap128,
    Aes128,
    16,
    "aes128-kw-wrap",
    "aes128-kw-unwrap",
    "aes128-kwp-wrap",
    "aes128-kwp-unwrap",
    "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
    "6decf10a1caf8e3b80c7a4be8c9c84e8",
    0x49,
    "01a7d657fc4a5b216f261cca4d052c2b"
);
keywrap_vectors!(
    keywrap192,
    Aes192,
    24,
    "aes192-kw-wrap",
    "aes192-kw-unwrap",
    "aes192-kwp-wrap",
    "aes192-kwp-unwrap",
    "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d",
    "9ca11078baebc1597a68ce2fe3fc79a201626575252b8860",
    0x76,
    "866bc0ae30e290bb20a0dab31a6e7165"
);
keywrap_vectors!(
    keywrap256,
    Aes256,
    32,
    "aes256-kw-wrap",
    "aes256-kw-unwrap",
    "aes256-kwp-wrap",
    "aes256-kwp-unwrap",
    "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7",
    "95da2700ca6fd9a52554ee2a8df1386f5b94a1a60ed8a4aef60a8d61ab5f225a",
    0xd1,
    "06ba7ae6f3248cfdcf267507fa001bc4"
);

#[cfg(all(
    tc_capability = "aes128-kw-wrap",
    tc_capability = "aes256-kwp-unwrap",
    not(tc_capability = "aes256-kw-wrap"),
    not(tc_capability = "aes128-kwp-unwrap")
))]
#[test]
fn disabled_keywrap_widths() {
    use tiny_crypto_c_sys as sys;

    let input = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let output = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let mut buffer = [0xa5; 24];
    let mut recovered_length = usize::MAX;
    // Input and output are independent, correctly sized ranges. The disabled
    // key widths must be rejected before either output is touched.
    let wrap =
        unsafe { sys::TC_AES_KW_wrap(input(&[0; 32]), input(&[0; 16]), output(&mut buffer)) };
    let unwrap = unsafe {
        sys::TC_AES_KWP_unwrap(
            input(&[0; 16]),
            input(&[0; 16]),
            output(&mut buffer),
            &mut recovered_length,
        )
    };
    assert_eq!(wrap, sys::TC_result_TC_RESULT_ERROR);
    assert_eq!(unwrap, sys::TC_result_TC_RESULT_ERROR);
    assert_eq!(buffer, [0xa5; 24]);
    assert_eq!(recovered_length, usize::MAX);
}

// SP 800-38B AES-CMAC known answers for an empty and a 40-byte message.
macro_rules! cmac_vector {
    ($name:ident, $key:ident, $oneshot:literal, $stream:literal, $verify:literal, $key_hex:literal, $empty_tag:literal, $tag:literal) => {
        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream, tc_capability = $verify))]
        #[test]
        fn $name() {
            use tiny_crypto_rust::mac::cmac::$key;
            #[cfg(any(tc_capability = $oneshot, tc_capability = $verify))]
            use tiny_crypto_rust::Error;

            let key = $key::new(hex($key_hex));
            let message = hex::<40>(
                "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
            );
            let tag = hex::<16>($tag);
            let empty_tag = hex::<16>($empty_tag);

            #[cfg(tc_capability = $oneshot)]
            {
                assert_eq!(key.authenticate(&[]).unwrap(), empty_tag);
                assert_eq!(key.authenticate(&message).unwrap(), tag);
                let mut short_tag = [0xa5; 4];
                assert_eq!(
                    key.authenticate_into(&message, &mut short_tag),
                    Err(Error::Argument)
                );
                assert_eq!(short_tag, [0xa5; 4]);
                key.authenticate_short_into(&message, &mut short_tag)
                    .unwrap();
                assert_eq!(short_tag, tag[..4]);
            }
            #[cfg(tc_capability = $stream)]
            {
                assert_eq!(key.authenticator().unwrap().finalize().unwrap(), empty_tag);
                let mut stream = key.authenticator().unwrap();
                stream.set_chaining_value(&[0; 16]).unwrap();
                stream.update(&message[..7]).unwrap();
                assert!(stream.set_chaining_value(&[0; 16]).is_err());
                stream.update(&message[7..]).unwrap();
                assert_eq!(stream.finalize().unwrap(), tag);
            }

            #[cfg(tc_capability = $verify)]
            {
                assert_eq!(key.verify(&[], &empty_tag), Ok(()));
                assert_eq!(key.verify(&message, &tag), Ok(()));
                assert_eq!(key.verify_short(&message, &tag[..4]), Ok(()));
                assert_eq!(key.verify(&message, &tag[..4]), Err(Error::Argument));
                let mut altered = tag;
                altered[0] ^= 1;
                assert_eq!(key.verify(&message, &altered), Err(Error::Invalid));
                assert_eq!(
                    key.verify_short(&message, &altered[..4]),
                    Err(Error::Invalid)
                );
            }
        }
    };
}

cmac_vector!(
    aes128_cmac,
    Aes128,
    "aes128-cmac-generate-oneshot",
    "aes128-cmac-generate-stream",
    "aes128-cmac-verify",
    "2b7e151628aed2a6abf7158809cf4f3c",
    "bb1d6929e95937287fa37d129b756746",
    "dfa66747de9ae63030ca32611497c827"
);
cmac_vector!(
    aes192_cmac,
    Aes192,
    "aes192-cmac-generate-oneshot",
    "aes192-cmac-generate-stream",
    "aes192-cmac-verify",
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
    "d17ddf46adaacde531cac483de7a9367",
    "8a1de5be2eb31aad089a82e6ee908b0e"
);
cmac_vector!(
    aes256_cmac,
    Aes256,
    "aes256-cmac-generate-oneshot",
    "aes256-cmac-generate-stream",
    "aes256-cmac-verify",
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
    "028962f61b7bf89efc6b551f4667d983",
    "aaf3d8f1de5640c232f5b169b9c911e6"
);

#[cfg(all(
    tc_capability = "aes128-cmac-generate-oneshot",
    tc_capability = "aes256-cmac-verify",
    not(tc_capability = "aes256-cmac-generate-oneshot"),
    not(tc_capability = "aes128-cmac-verify")
))]
#[test]
fn disabled_cmac_widths() {
    use tiny_crypto_c_sys as sys;

    let span = |slice: &[u8]| sys::TC_bytes {
        data: slice.as_ptr(),
        length: slice.len(),
    };
    let mut tag = [0xa5; 16];
    let result = unsafe {
        sys::TC_AES_CMAC(
            span(&[0; 32]),
            span(&[]),
            sys::TC_buffer {
                data: tag.as_mut_ptr(),
                capacity: tag.len(),
            },
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_ERROR);
    assert_eq!(tag, [0xa5; 16]);
    let result = unsafe { sys::TC_AES_CMAC_verify(span(&[0; 16]), span(&[]), span(&tag)) };
    assert_eq!(result, sys::TC_result_TC_RESULT_ERROR);

    #[cfg(all(
        tc_capability = "aes128-cmac-generate-oneshot",
        tc_capability = "aes192-cmac-generate-stream",
        not(tc_capability = "aes128-cmac-generate-stream"),
        not(tc_capability = "aes192-cmac-generate-oneshot")
    ))]
    {
        let mut stream = core::mem::MaybeUninit::zeroed();
        let result = unsafe { sys::TC_AES_CMAC_init(stream.as_mut_ptr(), span(&[0; 16])) };
        assert_eq!(result, sys::TC_result_TC_RESULT_ERROR);
        let result = unsafe {
            sys::TC_AES_CMAC(
                span(&[0; 24]),
                span(&[]),
                sys::TC_buffer {
                    data: tag.as_mut_ptr(),
                    capacity: tag.len(),
                },
            )
        };
        assert_eq!(result, sys::TC_result_TC_RESULT_ERROR);
        assert_eq!(tag, [0xa5; 16]);
    }
}

// The first two blocks from SP 800-38A Appendix F.2, F.4 and F.5.
macro_rules! iv_mode_vectors {
    ($test:ident, $key_type:ident, $storage:literal,
     $encrypt:literal, $decrypt:literal, $ctr:literal, $ofb:literal,
     $key:literal, $cbc_result:literal, $ctr_result:literal, $ofb_result:literal) => {
        #[cfg(any(tc_capability = $encrypt, tc_capability = $decrypt, tc_capability = $ctr, tc_capability = $ofb))]
        #[test]
        fn $test() {
            use tiny_crypto_rust::modes::$key_type;

            let key = $key_type::new(&hex($key)).unwrap();
            assert_eq!(core::mem::size_of_val(&key), $storage);
            let plaintext = hex::<32>("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
            #[cfg(any(tc_capability = $encrypt, tc_capability = $decrypt, tc_capability = $ofb))]
            let iv = hex("000102030405060708090a0b0c0d0e0f");

            #[cfg(tc_capability = $encrypt)]
            {
                let mut blocks = plaintext;
                assert!(core::mem::needs_drop::<tiny_crypto_rust::modes::CbcEncryptor<'_>>());
                let mut message = key.cbc_encryptor(iv);
                assert_eq!(
                    message.encrypt_in_place(&mut blocks[..7]),
                    Err(tiny_crypto_rust::Error::Argument)
                );
                assert_eq!(blocks, plaintext);
                message.encrypt_in_place(&mut blocks[..16]).unwrap();
                message.encrypt_in_place(&mut blocks[16..]).unwrap();
                assert_eq!(blocks, hex::<32>($cbc_result));
            }

            #[cfg(tc_capability = $decrypt)]
            {
                let mut blocks = hex::<32>($cbc_result);
                assert!(core::mem::needs_drop::<tiny_crypto_rust::modes::CbcDecryptor<'_>>());
                let mut message = key.cbc_decryptor(iv);
                message.decrypt_in_place(&mut blocks[..16]).unwrap();
                message.decrypt_in_place(&mut blocks[16..]).unwrap();
                assert_eq!(blocks, plaintext);
            }

            #[cfg(tc_capability = $ctr)]
            {
                use tiny_crypto_rust::Error;

                let first = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
                let mut payload = plaintext;
                let mut stream = key.ctr(first);
                stream.apply_keystream(&mut payload[..9]).unwrap();
                stream.apply_keystream(&mut payload[9..]).unwrap();
                assert_eq!(payload, hex::<32>($ctr_result));

                let mut last = key.ctr([u8::MAX; 16]);
                let mut output = [0xa5; 17];
                assert_eq!(last.apply_keystream(&mut output), Err(Error::Limit));
                assert_eq!(output, [0xa5; 17]);
                last.apply_keystream(&mut output[..9]).unwrap();
                last.apply_keystream(&mut output[9..16]).unwrap();
                assert_eq!(last.apply_keystream(&mut output[16..]), Err(Error::Limit));
                assert_eq!(output[16], 0xa5);
            }

            #[cfg(tc_capability = $ofb)]
            {
                let mut payload = plaintext;
                let mut stream = key.ofb(iv);
                stream.apply_keystream(&mut payload[..9]).unwrap();
                stream.apply_keystream(&mut payload[9..19]).unwrap();
                stream.apply_keystream(&mut payload[19..]).unwrap();
                assert_eq!(payload, hex::<32>($ofb_result));
            }
        }
    };
}

iv_mode_vectors!(
    aes128_iv_modes,
    Aes128,
    176,
    "aes128-cbc-encrypt",
    "aes128-cbc-decrypt",
    "aes128-ctr",
    "aes128-ofb",
    "2b7e151628aed2a6abf7158809cf4f3c",
    "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
    "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff",
    "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825"
);
iv_mode_vectors!(
    aes192_iv_modes,
    Aes192,
    208,
    "aes192-cbc-encrypt",
    "aes192-cbc-decrypt",
    "aes192-ctr",
    "aes192-ofb",
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
    "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a",
    "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e94",
    "cdc80d6fddf18cab34c25909c99a4174fcc28b8d4c63837c09e81700c1100401"
);
iv_mode_vectors!(
    aes256_iv_modes,
    Aes256,
    240,
    "aes256-cbc-encrypt",
    "aes256-cbc-decrypt",
    "aes256-ctr",
    "aes256-ofb",
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
    "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
    "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5",
    "dc7e84bfda79164b7ecd8486985d38604febdc6740d20b3ac88f6ad82a4fb08d"
);

#[cfg(all(
    tc_capability = "aes128-cbc-encrypt",
    tc_capability = "aes192-ctr",
    tc_capability = "aes256-cbc-decrypt",
    tc_capability = "aes256-ofb",
    not(tc_capability = "aes256-cbc-encrypt"),
    not(tc_capability = "aes128-cbc-decrypt"),
    not(tc_capability = "aes128-ctr"),
    not(tc_capability = "aes192-ofb")
))]
#[test]
fn disabled_iv_mode_widths() {
    use tiny_crypto_c_sys as sys;
    let span = |data: &[u8]| sys::TC_bytes {
        data: data.as_ptr(),
        length: data.len(),
    };
    let buf = |data: &mut [u8]| sys::TC_buffer {
        data: data.as_mut_ptr(),
        capacity: data.len(),
    };

    let mut aes128 = [0; 176];
    let mut aes192 = [0; 208];
    let mut aes256 = [0; 240];
    // Each schedule is expanded from a valid selected key width.
    unsafe {
        for (schedule, key) in [
            (&mut aes128[..], &[0; 16][..]),
            (&mut aes192[..], &[0; 24][..]),
            (&mut aes256[..], &[0; 32][..]),
        ] {
            assert_eq!(
                sys::tc_aes_binding_key_init(buf(schedule), span(key)),
                sys::TC_result_TC_RESULT_OK
            );
        }
    }

    let mut cbc = sys::tc_aes_cbc_stream {
        iv: [1; 16],
        active: 1,
    };
    let mut ctr = sys::tc_aes_ctr_stream {
        counter: [2; 16],
        keystream: [0; 16],
        used: 16,
        exhausted: 0,
    };
    let mut ofb = sys::tc_aes_ofb_stream {
        feedback: [3; 16],
        used: 16,
    };
    let mut payload = [0xa5; 16];
    // All spans and states are valid and disjoint. Only the pairings are disabled.
    for result in unsafe {
        [
            sys::tc_aes_iv_cbc_encrypt(span(&aes256), &mut cbc, buf(&mut payload)),
            sys::tc_aes_iv_cbc_decrypt(span(&aes128), &mut cbc, buf(&mut payload)),
            sys::tc_aes_iv_ctr_apply(span(&aes128), &mut ctr, buf(&mut payload)),
            sys::tc_aes_iv_ofb_apply(span(&aes192), &mut ofb, buf(&mut payload)),
        ]
    } {
        assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    }
    assert_eq!(payload, [0xa5; 16]);
    assert_eq!(cbc.iv, [1; 16]);
    assert_eq!(ctr.counter, [2; 16]);
    assert_eq!(ctr.keystream, [0; 16]);
    assert_eq!(ctr.used, 16);
    assert_eq!(ofb.feedback, [3; 16]);
    assert_eq!(ofb.used, 16);
}

#[cfg(all(
    tc_capability = "aes128-block-encrypt",
    tc_capability = "aes256-block-decrypt",
    not(tc_capability = "aes256-block-encrypt"),
    not(tc_capability = "aes128-block-decrypt")
))]
#[test]
fn disabled_block_widths() {
    use tiny_crypto_c_sys as sys;
    let span = |data: &[u8]| sys::TC_bytes {
        data: data.as_ptr(),
        length: data.len(),
    };
    let buf = |data: &mut [u8]| sys::TC_buffer {
        data: data.as_mut_ptr(),
        capacity: data.len(),
    };
    let mut aes128 = [0; 176];
    let mut aes256 = [0; 240];
    let mut block = [0xa5; 16];
    // Both widths can be scheduled, but each block direction accepts only
    // the width selected for that direction.
    unsafe {
        assert_eq!(
            sys::tc_aes_binding_key_init(buf(&mut aes128), span(&[0; 16])),
            sys::TC_result_TC_RESULT_OK
        );
        assert_eq!(
            sys::tc_aes_binding_key_init(buf(&mut aes256), span(&[0; 32])),
            sys::TC_result_TC_RESULT_OK
        );
        assert_eq!(
            sys::tc_aes_binding_encrypt_block(span(&aes256), buf(&mut block)),
            sys::TC_result_TC_RESULT_UNSUPPORTED
        );
        assert_eq!(
            sys::tc_aes_binding_decrypt_block(span(&aes128), buf(&mut block)),
            sys::TC_result_TC_RESULT_UNSUPPORTED
        );
    }
    assert_eq!(block, [0xa5; 16]);
}

#[cfg(all(tc_capability = "aes128-ctr", tc_capability = "tdea3-ctr"))]
#[test]
fn native_ctr_bindings_agree_on_invalid_state_and_exhaustion() {
    use tiny_crypto_c_sys as sys;

    #[repr(C)]
    struct TdeaSchedule {
        rows: [sys::TC_DES_round_key; 48],
        tag: u8,
    }

    let span = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let buffer = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let mut aes = [0; 176];
    let mut tdea: TdeaSchedule = unsafe { core::mem::zeroed() };
    let schedule = (&mut tdea as *mut TdeaSchedule).cast::<u8>();
    let size = core::mem::size_of_val(&tdea.rows) + 1;
    let key = hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123");
    unsafe {
        assert_eq!(
            sys::tc_aes_binding_key_init(buffer(&mut aes), span(&[0; 16])),
            sys::TC_result_TC_RESULT_OK
        );
        assert_eq!(
            sys::tc_des_binding_key_init(
                sys::TC_buffer {
                    data: schedule,
                    capacity: size
                },
                span(&key)
            ),
            sys::TC_result_TC_RESULT_OK
        );
    }
    for (extra, exhausted, expected) in [
        (1, 0, sys::TC_result_TC_RESULT_ARGUMENT),
        (0, 2, sys::TC_result_TC_RESULT_ARGUMENT),
        (0, 1, sys::TC_result_TC_RESULT_LIMIT),
    ] {
        let mut aes_stream = sys::tc_aes_ctr_stream {
            counter: [0; 16],
            keystream: [0; 16],
            used: 16 + extra,
            exhausted,
        };
        let mut tdea_stream = sys::tc_des_ctr_stream {
            counter: [0; 8],
            keystream: [0; 8],
            used: 8 + extra,
            exhausted,
        };
        let mut payload = [0x5a];
        assert_eq!(
            unsafe { sys::tc_aes_iv_ctr_apply(span(&aes), &mut aes_stream, buffer(&mut payload)) },
            expected
        );
        assert_eq!(
            unsafe {
                sys::tc_des_binding_ctr_apply(
                    sys::TC_bytes {
                        data: schedule,
                        length: size,
                    },
                    &mut tdea_stream,
                    buffer(&mut payload),
                )
            },
            expected
        );
        assert_eq!(payload, [0x5a]);
        assert_eq!(
            (aes_stream.used, aes_stream.exhausted),
            (16 + extra, exhausted)
        );
        assert_eq!(
            (tdea_stream.used, tdea_stream.exhausted),
            (8 + extra, exhausted)
        );
    }
}

#[cfg(all(tc_capability = "aes128-block-encrypt", tc_capability = "aes128-ctr"))]
#[test]
fn aes128_shared_schedule() {
    let key = tiny_crypto_rust::block::Aes128::new(&[0; 16]).unwrap();
    let mode_key: &tiny_crypto_rust::modes::Aes128 = &key;
    let mut block = [0; 16];
    let mut stream = [0; 16];
    key.encrypt_block(&mut block).unwrap();
    mode_key.ctr([0; 16]).apply_keystream(&mut stream).unwrap();
    assert_eq!(block, stream);
    assert_eq!(core::mem::size_of_val(&key), 176);
}

macro_rules! ccm_vector {
    ($test:ident, $key_type:ident, $seal:literal, $open:literal,
     $key:literal, $nonce:literal, $aad:literal, $plain:literal, $cipher:literal, $tag:literal) => {
        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        #[test]
        fn $test() {
            use tiny_crypto_rust::{
                aead::ccm::{$key_type, Nonce, TagLength},
                Error,
            };

            let key = $key_type::new(hex($key));
            let nonce_bytes = hex::<{ $nonce.len() / 2 }>($nonce);
            let nonce = Nonce::new(&nonce_bytes).unwrap();
            let aad = hex::<{ $aad.len() / 2 }>($aad);
            let plain = hex::<17>($plain);
            let ciphertext = hex::<17>($cipher);
            let tag = hex::<{ $tag.len() / 2 }>($tag);
            assert_eq!(TagLength::try_from(5), Err(Error::Argument));

            #[cfg(tc_capability = $seal)]
            {
                let length = TagLength::try_from(tag.len()).unwrap();
                let mut payload = plain;
                assert_eq!(
                    key.seal_in_place(nonce, &aad, &mut payload, length)
                        .unwrap()
                        .as_bytes(),
                    tag
                );
                assert_eq!(payload, ciphertext);
                let mut oversized = [0xa5; 18];
                assert_eq!(
                    key.seal_into(nonce, &aad, &plain, &mut oversized, length)
                        .unwrap()
                        .as_bytes(),
                    tag
                );
                assert_eq!(oversized[..17], ciphertext);
                assert_eq!(oversized[17], 0xa5);
            }

            #[cfg(tc_capability = $open)]
            {
                use tiny_crypto_rust::aead::ccm::Tag;

                let mut payload = ciphertext;
                let valid_tag = Tag::from_bytes(&tag).unwrap();
                key.open_in_place(nonce, &aad, &mut payload, &valid_tag)
                    .unwrap();
                assert_eq!(payload, plain);

                let mut short = [0xa5; 16];
                assert_eq!(
                    key.open_into(nonce, &aad, &ciphertext, &mut short, &valid_tag),
                    Err(Error::Limit)
                );
                assert_eq!(short, [0xa5; 16]);

                let mut altered = tag;
                altered[0] ^= 1;
                let bad_tag = Tag::from_bytes(&altered).unwrap();
                let mut oversized = [0xa5; 18];
                assert_eq!(
                    key.open_into(nonce, &aad, &ciphertext, &mut oversized, &bad_tag),
                    Err(Error::Invalid)
                );
                assert_eq!(oversized[..17], [0; 17]);
                assert_eq!(oversized[17], 0xa5);
            }
        }
    };
}

// Wycheproof AES-CCM case 270.
ccm_vector!(
    aes128_ccm_full_tag,
    Aes128,
    "aes128-ccm-seal",
    "aes128-ccm-open",
    "30829416d80d4b6dd91a16c4694c5acd",
    "8bc7ecd5bde196b72319de6b77",
    "970fe65b7789a555",
    "4a3122f801d6638228fa0e30af3f36627a",
    "5125ed68afbd34bc00c73171ada31ee84a",
    "1da320c8bab525e375f37a3bba3e0eb9"
);
// Wycheproof AES-CCM case 348.
ccm_vector!(
    aes128_ccm_short_tag,
    Aes128,
    "aes128-ccm-seal",
    "aes128-ccm-open",
    "c01b915d2d2112288ed04d2cdd389bd7",
    "98aced4674faebe3fd4881cc",
    "2090bd5934b20e26c704af9f85c9c410",
    "63dab2e2a22a63a7e5504667634555934d",
    "13efaba63913e7a9d8a4fd89e349c4a0a0",
    "6553c647"
);
// Wycheproof AES-CCM case 306.
ccm_vector!(
    aes192_ccm_full_tag,
    Aes192,
    "aes192-ccm-seal",
    "aes192-ccm-open",
    "b1bbeae5fba30441e12b1ad2f74e272bc205221fe34a3495",
    "996cf4b0eded6af66ceffbe8b7",
    "b3c337b658596f4c",
    "39113900d287d90c5401d219aa5282b91e",
    "d1928ce85877f1d1fd5696e56bb50591e7",
    "7b8527e98192d7111dafff551782f701"
);
// Wycheproof AES-CCM case 396.
ccm_vector!(
    aes192_ccm_short_tag,
    Aes192,
    "aes192-ccm-seal",
    "aes192-ccm-open",
    "1240f2455c1ef9a7e76fe93f6179d9bd6a249b66ba26bb0a",
    "c4f3a072f20fc22a9feb74c8",
    "41da67ad5737cd4d601b378d312f8740",
    "b4f3a029076a1bce99e8365b1b12705f17",
    "aad2fac798f0f43c7030aaa3aee1fa508f",
    "09733697"
);
// Wycheproof AES-CCM case 342.
ccm_vector!(
    aes256_ccm_full_tag,
    Aes256,
    "aes256-ccm-seal",
    "aes256-ccm-open",
    "004c6ca04078bdfd557f915025a8ec93b5368b86caf3d657432a5e1d1cef9917",
    "999d95edb925e7744e32874009",
    "082c1433bb64e110",
    "0552fcb52c498d91b89897ae6f640e1f5a",
    "5b4708b72b68466639e4b5f3d3da1d1e84",
    "f7f0c0e0c01bf772cbd90cb98093dfb8"
);
// Wycheproof AES-CCM case 444.
ccm_vector!(
    aes256_ccm_short_tag,
    Aes256,
    "aes256-ccm-seal",
    "aes256-ccm-open",
    "e261314c540aef81145ac223ffc7bde01165679357e786cd2f8815e23f1d69df",
    "fd69f4b939e3bb09006f2d2b",
    "ae205a7acc945716f752f09542b78c5a",
    "90648b56d35bf1ca990ea25950354ff1a3",
    "666de414b3389081d07028d5a6a3f85d5b",
    "495a498b"
);

#[cfg(tc_capability = "aes128-ccm-seal")]
#[test]
fn ccm_nonce_payload_limit() {
    use tiny_crypto_rust::{
        aead::ccm::{Aes128, Nonce, TagLength},
        Error,
    };

    assert!(Nonce::new(&[0; 6]).is_err());
    assert!(Nonce::new(&[0; 14]).is_err());
    assert_eq!(
        Nonce::new(&[0; 7]).unwrap().maximum_payload_bytes(),
        u64::MAX
    );
    let nonce = Nonce::new(&[0; 13]).unwrap();
    assert_eq!(nonce.maximum_payload_bytes(), 65535);
    let mut payload = [0xa5; 65536];
    assert_eq!(
        Aes128::new([0; 16]).seal_in_place(nonce, &[], &mut payload, TagLength::FULL),
        Err(Error::Limit)
    );
    assert!(payload.iter().all(|&byte| byte == 0xa5));
}

#[cfg(all(
    tc_capability = "aes128-ccm-seal",
    tc_capability = "aes256-ccm-open",
    not(tc_capability = "aes256-ccm-seal"),
    not(tc_capability = "aes128-ccm-open")
))]
#[test]
fn disabled_ccm_widths() {
    use tiny_crypto_c_sys as sys;

    let input = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let output = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let nonce = [0; 13];
    let message = [0; 16];
    let mut payload = [0xa5; 16];
    let mut tag = [0xa5; 16];
    // All buffers and lengths are valid. These width and direction pairs
    // must be rejected before changing the payload or tag.
    unsafe {
        assert_eq!(
            sys::TC_AES_CCM_encrypt(
                input(&[0; 32]),
                input(&nonce),
                input(&[]),
                input(&message),
                output(&mut payload),
                output(&mut tag),
            ),
            sys::TC_result_TC_RESULT_ERROR
        );
        assert_eq!(
            sys::TC_AES_CCM_decrypt(
                input(&[0; 16]),
                input(&nonce),
                input(&[]),
                input(&message),
                input(&tag),
                output(&mut payload),
            ),
            sys::TC_result_TC_RESULT_ERROR
        );
    }
    assert_eq!(payload, [0xa5; 16]);
    assert_eq!(tag, [0xa5; 16]);
}

macro_rules! eax_vector {
    ($test:ident, $key_type:ident, $seal:literal, $open:literal,
     $key:literal, $nonce:literal, $aad:literal, $plain:literal, $cipher:literal, $tag:literal $(,)?) => {
        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        #[test]
        fn $test() {
            use tiny_crypto_rust::{
                aead::eax::{$key_type, TagLength},
                Error,
            };

            const LEN: usize = $plain.len() / 2;
            let key = $key_type::new(hex($key));
            let nonce = hex::<{ $nonce.len() / 2 }>($nonce);
            let aad = hex::<{ $aad.len() / 2 }>($aad);
            let plaintext = hex::<LEN>($plain);
            let ciphertext = hex::<LEN>($cipher);
            let tag = hex::<16>($tag);

            assert_eq!(TagLength::try_from(0), Err(Error::Argument));
            assert_eq!(TagLength::try_from(17), Err(Error::Argument));

            #[cfg(tc_capability = $seal)]
            {
                let mut output = [0xa5; LEN + 1];
                let full = key
                    .seal_into(&nonce, &aad, &plaintext, &mut output, TagLength::FULL)
                    .unwrap();
                assert_eq!(full.as_bytes(), tag);
                assert_eq!(&output[..LEN], ciphertext);
                assert_eq!(output[LEN], 0xa5);
                let mut in_place = plaintext;
                let short = key
                    .seal_in_place(&nonce, &aad, &mut in_place, TagLength::try_from(4).unwrap())
                    .unwrap();
                assert_eq!(in_place, ciphertext);
                assert_eq!(short.as_bytes(), &tag[..4]);
            }

            #[cfg(tc_capability = $open)]
            {
                use tiny_crypto_rust::aead::eax::Tag;

                let mut output = [0xa5; LEN + 1];
                let full = Tag::from_bytes(&tag).unwrap();
                key.open_into(&nonce, &aad, &ciphertext, &mut output, &full)
                    .unwrap();
                assert_eq!(&output[..LEN], plaintext);
                assert_eq!(output[LEN], 0xa5);

                let mut in_place = ciphertext;
                let short = Tag::from_bytes(&tag[..4]).unwrap();
                key.open_in_place(&nonce, &aad, &mut in_place, &short)
                    .unwrap();
                assert_eq!(in_place, plaintext);

                let mut bad = tag;
                bad[0] ^= 1;
                let bad = Tag::from_bytes(&bad[..4]).unwrap();
                assert_eq!(
                    key.open_into(&nonce, &aad, &ciphertext, &mut output, &bad),
                    Err(Error::Invalid)
                );
                assert_eq!(output[..LEN], [0; LEN]);
                assert_eq!(output[LEN], 0xa5);

                let mut small = [0xa5; LEN - 1];
                assert_eq!(
                    key.open_into(&nonce, &aad, &ciphertext, &mut small, &full),
                    Err(Error::Limit)
                );
                assert_eq!(small, [0xa5; LEN - 1]);
            }
        }
    };
}

// Wycheproof AES-EAX tcId 7.
eax_vector!(
    aes128_eax,
    Aes128,
    "aes128-eax-seal",
    "aes128-eax-open",
    "7c77d6e813bed5ac98baa417477a2e7d",
    "1a8c98dcd73d38393b2bf1569deefc19",
    "65d2017990d62528",
    "8b0a79306c9ce7ed99dae4f87f8dd61636",
    "02083e3979da014812f59f11d52630da30",
    "137327d10649b0aa6e1c181db617d7f2",
);

// Wycheproof AES-EAX tcId 88.
eax_vector!(
    aes192_eax,
    Aes192,
    "aes192-eax-seal",
    "aes192-eax-open",
    "7f672d85e151aa490bc0eec8f66b5e5bee74af11642be3ff",
    "b022067048505b20946216ef",
    "",
    "ef6412c72b03c643fa02565a0ae2378a9311c11a84065f80",
    "e271d068193af63e3c604659ad0268525f78dcb8a67b0c22",
    "e345fba42d860b1c1886d0cc4c5db134",
);

// Wycheproof AES-EAX tcId 97.
eax_vector!(
    aes256_eax,
    Aes256,
    "aes256-eax-seal",
    "aes256-eax-open",
    "0212a8de5007ed87b33f1a7090b6114f9e08cefd9607f2c276bdcfdbc5ce9cd7",
    "e6b1adf2fd58a8762c65f31b",
    "",
    "10f1ecf9c60584665d9ae5efe279e7f7377eea6916d2b111",
    "f64ffe52cd838cea89dd500662a2ee4b4b450eee68218e84",
    "ae1e2eda96bed82182240aae08f9fe9c",
);

macro_rules! eax_prime_vector {
    ($test:ident, $key_type:ident, $seal:literal, $open:literal,
     $key:literal, $header:literal, $plain:literal, $cipher:literal, $tag:literal $(,)?) => {
        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        #[test]
        fn $test() {
            use tiny_crypto_rust::{aead::eax_prime::$key_type, Error};

            const LEN: usize = $plain.len() / 2;
            let key = $key_type::new(hex($key));
            let header = hex::<{ $header.len() / 2 }>($header);
            let plaintext = hex::<LEN>($plain);
            let ciphertext = hex::<LEN>($cipher);
            let tag = hex::<4>($tag);

            #[cfg(tc_capability = $seal)]
            {
                let mut output = [0xa5; LEN + 1];
                assert_eq!(
                    key.seal_into(&header, &plaintext, &mut output).unwrap(),
                    tag
                );
                assert_eq!(&output[..LEN], ciphertext);
                assert_eq!(output[LEN], 0xa5);
                let mut in_place = plaintext;
                assert_eq!(key.seal_in_place(&header, &mut in_place).unwrap(), tag);
                assert_eq!(in_place, ciphertext);

                let mut small = [0xa5; LEN - 1];
                assert_eq!(
                    key.seal_into(&header, &plaintext, &mut small),
                    Err(Error::Limit)
                );
                assert_eq!(small, [0xa5; LEN - 1]);
            }

            #[cfg(tc_capability = $open)]
            {
                let mut output = [0xa5; LEN + 1];
                key.open_into(&header, &ciphertext, &mut output, &tag)
                    .unwrap();
                assert_eq!(&output[..LEN], plaintext);
                assert_eq!(output[LEN], 0xa5);
                let mut in_place = ciphertext;
                key.open_in_place(&header, &mut in_place, &tag).unwrap();
                assert_eq!(in_place, plaintext);

                let mut wrong_header = header;
                wrong_header[0] ^= 1;
                assert_eq!(
                    key.open_into(&wrong_header, &ciphertext, &mut output, &tag),
                    Err(Error::Invalid)
                );
                assert_eq!(output[..LEN], [0; LEN]);
                assert_eq!(output[LEN], 0xa5);
            }
        }
    };
}

// Worked vector tcId 5 in eax_prime_worked.json.
eax_prime_vector!(
    aes128_eax_prime,
    Aes128,
    "aes128-eax-prime-seal",
    "aes128-eax-prime-open",
    "404142434445464748494a4b4c4d4e4f",
    "40658aafd4f91e43688db2d7fc21466b90",
    "bfac9986f3e0cd3a2714016e5b48b5a28f",
    "2e34247e1232420997a2a2390fd9808870",
    "b6e79570",
);

// The same worked vector with a wider key, evaluated with OpenSSL AES.
eax_prime_vector!(
    aes192_eax_prime,
    Aes192,
    "aes192-eax-prime-seal",
    "aes192-eax-prime-open",
    "404142434445464748494a4b4c4d4e4f0001020304050607",
    "40658aafd4f91e43688db2d7fc21466b90",
    "bfac9986f3e0cd3a2714016e5b48b5a28f",
    "4969297cf94b986b78d686962c00533298",
    "5efeac62",
);

// The same worked vector with a wider key, evaluated with OpenSSL AES.
eax_prime_vector!(
    aes256_eax_prime,
    Aes256,
    "aes256-eax-prime-seal",
    "aes256-eax-prime-open",
    "404142434445464748494a4b4c4d4e4f000102030405060708090a0b0c0d0e0f",
    "40658aafd4f91e43688db2d7fc21466b90",
    "bfac9986f3e0cd3a2714016e5b48b5a28f",
    "10387596c14e30c238197d218b7ae6eefe",
    "95b41599",
);

#[cfg(all(
    tc_capability = "aes128-eax-seal",
    tc_capability = "aes256-eax-open",
    tc_capability = "aes192-eax-prime-seal",
    tc_capability = "aes128-eax-prime-open",
    not(tc_capability = "aes256-eax-seal"),
    not(tc_capability = "aes128-eax-open"),
    not(tc_capability = "aes128-eax-prime-seal"),
    not(tc_capability = "aes192-eax-prime-open")
))]
#[test]
fn disabled_eax_widths() {
    use tiny_crypto_c_sys as sys;

    let input = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let output = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let header = [0; 16];
    let message = [0; 16];
    let mut payload = [0xa5; 16];
    let mut tag = [0xa5; 16];
    let error = sys::TC_result_TC_RESULT_ERROR;

    // The buffers are valid and disjoint. Each key width is enabled only
    // for the opposite operation in the same mode.
    unsafe {
        assert_eq!(
            sys::TC_AES_EAX_encrypt(
                input(&[0; 32]),
                input(&header),
                input(&[]),
                input(&message),
                output(&mut payload),
                output(&mut tag)
            ),
            error
        );
        assert_eq!(
            sys::TC_AES_EAX_decrypt(
                input(&[0; 16]),
                input(&header),
                input(&[]),
                input(&message),
                input(&tag),
                output(&mut payload)
            ),
            error
        );
        assert_eq!(
            sys::TC_AES_EAX_PRIME_encrypt(
                input(&[0; 16]),
                input(&header),
                input(&message),
                output(&mut payload),
                output(&mut tag[..4])
            ),
            error
        );
        assert_eq!(
            sys::TC_AES_EAX_PRIME_decrypt(
                input(&[0; 24]),
                input(&header),
                input(&message),
                input(&tag[..4]),
                output(&mut payload)
            ),
            error
        );
    }
    assert_eq!(payload, [0xa5; 16]);
    assert_eq!(tag, [0xa5; 16]);
}

macro_rules! siv_vector {
    ($test:ident, $key_type:ident, $seal:literal, $open:literal,
     $key:literal, $aad:literal, $nonce:literal, $plain:literal, $cipher:literal, $tag:literal $(,)?) => {
        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        #[test]
        fn $test() {
            use tiny_crypto_rust::{
                aead::siv::{$key_type, AssociatedData, MAX_ASSOCIATED_DATA},
                Error,
            };

            const LEN: usize = $plain.len() / 2;
            let key = $key_type::new(hex($key));
            let aad = hex::<{ $aad.len() / 2 }>($aad);
            let nonce = hex::<{ $nonce.len() / 2 }>($nonce);
            let components = [AssociatedData::new(&aad), AssociatedData::new(&nonce)];
            let data = if nonce.is_empty() {
                &components[..1]
            } else {
                &components[..]
            };
            let plaintext = hex::<LEN>($plain);
            let ciphertext = hex::<LEN>($cipher);
            let tag = hex::<16>($tag);

            #[cfg(tc_capability = $seal)]
            {
                let mut output = [0xa5; LEN + 1];
                assert_eq!(key.seal_into(data, &plaintext, &mut output).unwrap(), tag);
                assert_eq!(&output[..LEN], ciphertext);
                assert_eq!(output[LEN], 0xa5);
                let mut in_place = plaintext;
                assert_eq!(key.seal_in_place(data, &mut in_place).unwrap(), tag);
                assert_eq!(in_place, ciphertext);

                let mut small = [0xa5; LEN - 1];
                assert_eq!(
                    key.seal_into(data, &plaintext, &mut small),
                    Err(Error::Limit)
                );
                assert_eq!(small, [0xa5; LEN - 1]);

                let excess = [const { AssociatedData::new(b"") }; MAX_ASSOCIATED_DATA + 1];
                assert_eq!(key.seal_in_place(&excess, &mut in_place), Err(Error::Limit));
                assert_eq!(in_place, ciphertext);
            }

            #[cfg(tc_capability = $open)]
            {
                let mut output = [0xa5; LEN + 1];
                key.open_into(data, &ciphertext, &mut output, &tag).unwrap();
                assert_eq!(&output[..LEN], plaintext);
                assert_eq!(output[LEN], 0xa5);
                let mut in_place = ciphertext;
                key.open_in_place(data, &mut in_place, &tag).unwrap();
                assert_eq!(in_place, plaintext);

                // Changing or adding a component invalidates the tag.
                let wrong = [AssociatedData::new(b"other"), AssociatedData::new(&aad)];
                assert_eq!(
                    key.open_into(&wrong, &ciphertext, &mut output, &tag),
                    Err(Error::Invalid)
                );
                assert_eq!(&output[..LEN], &[0; LEN]);
                assert_eq!(output[LEN], 0xa5);

                let excess = [const { AssociatedData::new(b"") }; MAX_ASSOCIATED_DATA + 1];
                let mut in_place = ciphertext;
                assert_eq!(
                    key.open_in_place(&excess, &mut in_place, &tag),
                    Err(Error::Limit)
                );
                assert_eq!(in_place, ciphertext);

                let mut bad = tag;
                bad[0] ^= 1;
                assert_eq!(
                    key.open_in_place(data, &mut in_place, &bad),
                    Err(Error::Invalid)
                );
                assert_eq!(in_place, [0; LEN]);
            }
        }
    };
}

// aes_siv_cmac_test.json, tcId 9.
siv_vector!(
    aes128_siv_deterministic,
    Aes128,
    "aes128-siv-seal",
    "aes128-siv-open",
    "96e1e4896fb2cd05f133a6a100bc5609a7ac3ca6d81721e922dadd69ad07a892",
    "8ee21f1a5e2b3f8b8f2064e5cecac81d",
    "",
    "91a17e4dfcc3166a1add26ff0e7c12056e8a654f28a6de24f4ba739ceb5b5b18",
    "1c03598bfba441312776a4e8ac959bee44c521801287a2fd95e2329b1c694441",
    "849195031e8927a1af4f64cbdd804846",
);

// aes_siv_cmac_test.json, tcId 156.
siv_vector!(
    aes192_siv_deterministic,
    Aes192,
    "aes192-siv-seal",
    "aes192-siv-open",
    "c4bb58d73a61eeef0ec23490dc3c3a3e140244c9be88209658cc5654a996db2372c2212ffdc260bbdb92a520c86f96d8",
    "2e4b50221284bc07d7e30b1a6621676d",
    "",
    "d0535403fed2c1dec9f858eebd688afe4d0010b2823275d1bacfd564c074415f",
    "234bc11db1f0941be0788c1c14bbf95ef1dbfbdf5af786a5a5a3a7d4f35fd169",
    "0131705a9a6c645f13fe4679bd03daac",
);

// aes_siv_cmac_test.json, tcId 303.
siv_vector!(
    aes256_siv_deterministic,
    Aes256,
    "aes256-siv-seal",
    "aes256-siv-open",
    "27faf97fb303aa4f2f364edd23997f4c77b8e51ebb8293c59dfb1d24f0fb629f6c820fc2d91bf48f0035eeec347e37ec4fb0cb36102bcdc5a248c47a2f97eab9",
    "cc94f64e14df90265f7f12a8a0386d0a",
    "",
    "6b1db0f5a43376885002dc98bd556f1dac9b66b66213a9fa6069df995a123384",
    "b7703a028a0cfc312cf61cbe22b91e3cf20b7d4c9308ee15f18b4eba00889284",
    "d0016d675b49f11ea873707412d45709",
);

// aead_aes_siv_cmac_test.json, tcId 3.
siv_vector!(
    aes128_siv_nonce,
    Aes128,
    "aes128-siv-seal",
    "aes128-siv-open",
    "422add37849d6e4c3dfd8020dc6a07e8a249788f3d6a83b9cb4d802362c97542",
    "",
    "1e7e67be948de7352ffdb727",
    "d7f5e611dd3a2750fb843fc1b6b93087310dc87d",
    "5dd65bbf40e9c27b2cff4eb9bfd237177b582f74",
    "066aa1cd1bf0d6610c77449c3a0831f6",
);

// aead_aes_siv_cmac_test.json, tcId 289.
siv_vector!(
    aes192_siv_nonce,
    Aes192,
    "aes192-siv-seal",
    "aes192-siv-open",
    "456fc768835599e8cdbaf902308784e20a1f753cc9a4e71e8cead56026777b01c0243e838fa8c02f4378dcaae409c685",
    "",
    "3db18bab4b7b85ba16a0cde0",
    "67e3aa4e8a5eadc93fba27bb3354f0ac463ee2cd",
    "63aa3b5b037bd23ea5d085cddf40c974963cd4fb",
    "e9e8c27c75b4c63ab78957d0b2eeff22",
);

// aead_aes_siv_cmac_test.json, tcId 575.
siv_vector!(
    aes256_siv_nonce,
    Aes256,
    "aes256-siv-seal",
    "aes256-siv-open",
    "e9d7399e6c0c034163d9c8a331e320f9fcf3543ece7fe66e76c3d76672a4a61a9a3b5f3091b3c45d487032dd246d80f92699e8cf0666ad2e223ae03493c7b02e",
    "",
    "c45c2f6941b5b14f5d7751b7",
    "776e3781667ff34709b3aa69275e0b50846e952b",
    "006e92cfb5830a0205bfb700a2c54cca364aad24",
    "08e30bb936efae5ba4905b814372da6a",
);

#[cfg(all(
    tc_capability = "aes128-siv-seal",
    tc_capability = "aes256-siv-open",
    not(tc_capability = "aes256-siv-seal"),
    not(tc_capability = "aes128-siv-open")
))]
#[test]
fn disabled_siv_widths() {
    use tiny_crypto_c_sys as sys;

    let input = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let output = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let mut text = [0xa5; 16];
    let mut tag = [0xa5; 16];
    let message = [0; 16];
    let error = sys::TC_result_TC_RESULT_ERROR;

    // Buffers are valid and disjoint. The requested widths belong to the
    // other operation, or have one extra byte beyond a selected width.
    unsafe {
        assert_eq!(
            sys::TC_AES_SIV_encrypt(
                input(&[0; 64]),
                core::ptr::null(),
                0,
                input(&message),
                output(&mut tag),
                output(&mut text)
            ),
            error
        );
        assert_eq!(
            sys::TC_AES_SIV_encrypt(
                input(&[0; 33]),
                core::ptr::null(),
                0,
                input(&message),
                output(&mut tag),
                output(&mut text)
            ),
            error
        );
        assert_eq!(
            sys::TC_AES_SIV_decrypt(
                input(&[0; 32]),
                core::ptr::null(),
                0,
                input(&tag),
                input(&message),
                output(&mut text)
            ),
            error
        );
    }
    assert_eq!(text, [0xa5; 16]);
    assert_eq!(tag, [0xa5; 16]);
}

macro_rules! hmac_vector {
    ($test:ident, $hash:ident, $oneshot:literal, $stream:literal, $verify:literal,
     $key:literal, $message:literal, $tag:literal $(,)?) => {
        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream, tc_capability = $verify))]
        #[test]
        fn $test() {
            use tiny_crypto_rust::mac::hmac::$hash;

            #[cfg(any(tc_capability = $oneshot, tc_capability = $verify))]
            use tiny_crypto_rust::Error;

            let key = hex::<{ $key.len() / 2 }>($key);
            let message = hex::<{ $message.len() / 2 }>($message);
            let tag = hex::<{ $tag.len() / 2 }>($tag);

            #[cfg(tc_capability = $stream)]
            {
                let mut stream = $hash::authenticator(&key).unwrap();
                let split = message.len() / 3;
                for part in [&message[..split], &[], &message[split..]] {
                    stream.update(part).unwrap();
                }
                assert_eq!(stream.finalize().unwrap(), tag);
            }

            #[cfg(tc_capability = $oneshot)]
            {
                assert_eq!($hash::authenticate(&key, &message).unwrap(), tag);
                let mut out = [0xa5; $hash::MIN_TAG_BYTES + 1];
                $hash::authenticate_into(&key, &message, &mut out[..$hash::MIN_TAG_BYTES]).unwrap();
                assert_eq!(&out[..$hash::MIN_TAG_BYTES], &tag[..$hash::MIN_TAG_BYTES]);
                assert_eq!(out[$hash::MIN_TAG_BYTES], 0xa5);
                let mut short = [0xa5; 5];
                $hash::authenticate_short_tag(&key, &message, &mut short[..4]).unwrap();
                assert_eq!(&short[..4], &tag[..4]);
                assert_eq!(short[4], 0xa5);
                short = [0xa5; 5];
                assert_eq!(
                    $hash::authenticate_into(&key, &message, &mut short),
                    Err(Error::Argument)
                );
                assert_eq!(short, [0xa5; 5]);
            }

            #[cfg(tc_capability = $verify)]
            {
                $hash::verify(&key, &message, &tag).unwrap();
                $hash::verify(&key, &message, &tag[..$hash::MIN_TAG_BYTES]).unwrap();
                $hash::verify_short_tag(&key, &message, &tag[..4]).unwrap();
                assert_eq!(
                    $hash::verify(&key, &message, &tag[..4]),
                    Err(Error::Argument)
                );
                assert_eq!(
                    $hash::verify_short_tag(&key, &message, &tag[..3]),
                    Err(Error::Argument)
                );
                let mut modified = tag;
                modified[0] ^= 1;
                assert_eq!(
                    $hash::verify_short_tag(&key, &message, &modified[..4]),
                    Err(Error::Invalid)
                );
                let mut modified = tag;
                modified[$hash::TAG_BYTES - 1] ^= 1;
                assert_eq!(
                    $hash::verify(&key, &message, &modified),
                    Err(Error::Invalid)
                );
            }
        }
    };
}

// hmac_sha1_test.json, tcId 9.
hmac_vector!(
    hmac_sha1,
    Sha1,
    "hmac-sha1-generate-oneshot",
    "hmac-sha1-generate-stream",
    "hmac-sha1-verify",
    "e3220700ce24a010cf623f60891e4f298ff26b11",
    "c97afb5063a9dd0d",
    "383b103ce9054cb74a0431d16da99d8233e94fc2",
);

// hmac_sha1_test.json, tcId 165.
hmac_vector!(
    hmac_sha1_long_key,
    Sha1,
    "hmac-sha1-generate-oneshot",
    "hmac-sha1-generate-stream",
    "hmac-sha1-verify",
    "ab92e2cd40e00b40c4442dd7671c067c7792af28e60f2585e87f163bf3bdfca7f553cec71b0065025500c48e2070984ad9e24e733107ebfde27164a4828981ac20",
    "",
    "7a29b47ff6ae90c99573d8c922a23e83a62b66bc",
);

// hmac_sha224_test.json, tcId 9.
hmac_vector!(
    hmac_sha224,
    Sha224,
    "hmac-sha224-generate-oneshot",
    "hmac-sha224-generate-stream",
    "hmac-sha224-verify",
    "31d9cae2c3df064018209b121f9e883976ea757942ecda9d92fdadfd",
    "b844289529206f5a",
    "1f1ddb8680b0d99893c498a772a7bea63c2e08c0257a7f31e3db2b88",
);

// hmac_sha224_test.json, tcId 167.
hmac_vector!(
    hmac_sha224_long_key,
    Sha224,
    "hmac-sha224-generate-oneshot",
    "hmac-sha224-generate-stream",
    "hmac-sha224-verify",
    "cfa639656cd49f8d70f0b1a5a056ab4fc0aeeebc91338d067f36c47b6012dc8d856b8abcc4e1abffc910aeaee21b4d366e907488ffd0ca55b36a621aee0b2e9f0c",
    "",
    "0ef4fedaeaab4ad52c843657047b19788a9fa91061b7a14adda8c490",
);

// hmac_sha256_test.json, tcId 9.
hmac_vector!(
    hmac_sha256,
    Sha256,
    "hmac-sha256-generate-oneshot",
    "hmac-sha256-generate-stream",
    "hmac-sha256-verify",
    "233e4fdee70bcc20235b6977ddfc05b0df66f5635d827c66e5a63cdb16a24938",
    "fdb2ee4b6d1a0ac2",
    "120b26ee1355c134c262513c7922deb6c4fd90303de4cd61b9f9cd08f22d6e18",
);

// hmac_sha256_test.json, tcId 169.
hmac_vector!(
    hmac_sha256_long_key,
    Sha256,
    "hmac-sha256-generate-oneshot",
    "hmac-sha256-generate-stream",
    "hmac-sha256-verify",
    "8a0c46eb8a2959e39865330079763341e7439dab149694ee57e0d61ec73d947e1d5301cd974e18a5e0d1cf0d2c37e8aadd9fd589d57ef32e47024a99bc3f70c077",
    "",
    "f5bfb940561fb4db73ebba49bf2e4893bb0cca618a71b7ecf6aca38231e167ea",
);

// hmac_sha384_test.json, tcId 9.
hmac_vector!(
    hmac_sha384,
    Sha384,
    "hmac-sha384-generate-oneshot",
    "hmac-sha384-generate-stream",
    "hmac-sha384-verify",
    "44b79852cabcf3fe93d2fff55d2afe6a46c35b7ad1954ce0888de7b459b982722faf8b490e6b00e7bcabbd36f18443f5",
    "9398cd251deafe8b",
    "56128fb438a93f6f48f47c0f4c7549f8008a8e69bbdbf0886ec40f86e7870034ef9090d2b04057391f1def5b25e8f0ad",
);

// hmac_sha512_test.json, tcId 9.
hmac_vector!(
    hmac_sha512,
    Sha512,
    "hmac-sha512-generate-oneshot",
    "hmac-sha512-generate-stream",
    "hmac-sha512-verify",
    "dd4e05933d09711ee88cb4c1ceb3600b2b33808bc08d499387b331d9c7af49bc65b55172cf8083385a940e4b864b7b4b73ddf3bd513a6cbcac73878a879b4d06",
    "66948029351432c3",
    "9968a16eff2b4eeecb2f9d11fcb105e8d8ca59ed4e69131c9de599cd8155fa4f33def1195a6b452263aad9265e16d4951841d7cd33c74c475da04497c02922ea",
);

// Python standard library hmac over key bytes 00 through 8f.
hmac_vector!(
    hmac_sha384_long_key,
    Sha384,
    "hmac-sha384-generate-oneshot",
    "hmac-sha384-generate-stream",
    "hmac-sha384-verify",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
    "6c6f6e67206b6579206163726f737320746865205348412d35313220626c6f636b20626f756e64617279",
    "d4618fecadb808dd9ed0f6182459cab25203dc2722e183b56acc73d33bee8cc6f776bf0a92987691f12c832c1b661615",
);

// Python standard library hmac over key bytes 00 through 8f.
hmac_vector!(
    hmac_sha512_long_key,
    Sha512,
    "hmac-sha512-generate-oneshot",
    "hmac-sha512-generate-stream",
    "hmac-sha512-verify",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
    "6c6f6e67206b6579206163726f737320746865205348412d35313220626c6f636b20626f756e64617279",
    "45ae2b809de59d651ce2a9cd5e22477041044b5934b2e506ec3677b5b74bd2dfa290052fe5419996ac97b4ff3600a327add04ed84f4b536756b0379f4f9d6fab",
);

#[cfg(any(
    tc_capability = "kmac256-generate-oneshot",
    tc_capability = "kmac256-generate-stream",
    tc_capability = "kmac256-verify"
))]
#[test]
fn kmac256_fixed_output() {
    use tiny_crypto_rust::mac::kmac256;

    #[cfg(any(
        tc_capability = "kmac256-generate-oneshot",
        tc_capability = "kmac256-verify"
    ))]
    use tiny_crypto_rust::Error;

    // The 65-byte answer is openssl-65-custom from kmac256.tsv.
    // The 4-byte and 145-byte answers use the same inputs with OpenSSL
    // KMAC256's size parameter set to the requested output length.
    let key = hex::<32>("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
    let message = hex::<137>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788");
    let customization = hex::<15>("6f64642d627974652d6f7574707574");
    let short = hex::<4>("d11bf645");
    let tag = hex::<65>("dd5274e443d76b2a72e7d293ee731abc2587f1c36ef6c33a3064d4b5d92aa0e401e8689b5e8676aca056268a116ed6c13497fff254215eb13881cb3613753675c7");
    let multi_block_tag = hex::<145>("5983740f907ac4c14f9402f0cf8515bcfbe3783fc25423cd8431fcf58c3a2dac855cb833304d75f1f7363ec3615a815b65bdcbaf22083782c07b114cee05bce0a020997e5aa02835103fb9fd08626ed125b15747a8cc714be1fa71ad5f81cc1814fcf7a34e690b6584fa2519b2b618cc2165657bb3e95c35364277abe4164d9bfa70f7309676fb4f250e3fb12330faf35c");

    #[cfg(tc_capability = "kmac256-generate-oneshot")]
    {
        let mut out = [0xa5; 66];
        kmac256::authenticate_into(&key, &message, &customization, &mut out[..65]).unwrap();
        assert_eq!(&out[..65], &tag);
        assert_eq!(out[65], 0xa5);

        let mut generated_short = [0; 4];
        kmac256::authenticate_short_tag(&key, &message, &customization, &mut generated_short)
            .unwrap();
        assert_eq!(generated_short, short);
        assert_eq!(
            kmac256::authenticate_into(&key, &message, &customization, &mut generated_short),
            Err(Error::Argument)
        );
        assert_eq!(generated_short, short);

        let mut generated_long = [0; 145];
        kmac256::authenticate_into(&key, &message, &customization, &mut generated_long).unwrap();
        assert_eq!(generated_long, multi_block_tag);
    }

    #[cfg(tc_capability = "kmac256-generate-stream")]
    {
        let mut stream = kmac256::Authenticator::new(&key, &customization).unwrap();
        stream.update(&message[..136]).unwrap();
        stream.update(&[]).unwrap();
        stream.update(&message[136..]).unwrap();
        let mut out = [0xa5; 66];
        stream.finalize_into(&mut out[..65]).unwrap();
        assert_eq!(&out[..65], &tag);
        assert_eq!(out[65], 0xa5);

        let mut stream = kmac256::Authenticator::new(&key, &customization).unwrap();
        stream.update(&message).unwrap();
        let mut out = [0; 145];
        stream.finalize_into(&mut out).unwrap();
        assert_eq!(out, multi_block_tag);

        let mut stream = kmac256::Authenticator::new(&key, &customization).unwrap();
        stream.update(&message).unwrap();
        let mut out = [0; 4];
        stream.finalize_short_tag(&mut out).unwrap();
        assert_eq!(out, short);
    }

    #[cfg(tc_capability = "kmac256-verify")]
    {
        kmac256::verify(&key, &message, &customization, &tag).unwrap();
        kmac256::verify_short_tag(&key, &message, &customization, &short).unwrap();
        kmac256::verify(&key, &message, &customization, &multi_block_tag).unwrap();
        assert_eq!(
            kmac256::verify(&key, &message, &[], &tag),
            Err(Error::Invalid)
        );
        assert_eq!(
            kmac256::verify(&key, &message, &customization, &multi_block_tag[..65]),
            Err(Error::Invalid)
        );

        // Verify failures in the first and last squeeze chunks.
        for index in [0, multi_block_tag.len() - 1] {
            let mut changed = multi_block_tag;
            changed[index] ^= 1;
            assert_eq!(
                kmac256::verify(&key, &message, &customization, &changed),
                Err(Error::Invalid)
            );
        }
        assert_eq!(
            kmac256::verify(&key, &message, &customization, &short),
            Err(Error::Argument)
        );
        assert_eq!(
            kmac256::verify_short_tag(&key, &message, &customization, &short[..3]),
            Err(Error::Argument)
        );
    }
}

macro_rules! hkdf_vector {
    ($test:ident, $hash:ident, $extract:literal, $expand:literal, $derive:literal,
     $secret:literal, $salt:literal, $info:literal, $prk:literal, $expected:literal $(,)?) => {
        #[cfg(any(tc_capability = $extract, tc_capability = $expand, tc_capability = $derive))]
        #[test]
        fn $test() {
            use tiny_crypto_rust::kdf::hkdf::$hash;
            #[cfg(any(tc_capability = $extract, tc_capability = $derive))]
            use tiny_crypto_rust::kdf::hkdf::InputPart;
            #[cfg(any(tc_capability = $expand, tc_capability = $derive))]
            use tiny_crypto_rust::Error;

            #[cfg(any(tc_capability = $extract, tc_capability = $derive))]
            let secret = hex::<{ $secret.len() / 2 }>($secret);
            #[cfg(any(tc_capability = $extract, tc_capability = $derive))]
            let salt = hex::<{ $salt.len() / 2 }>($salt);
            #[cfg(any(tc_capability = $extract, tc_capability = $derive))]
            let parts = [
                InputPart::new(&secret[..7]),
                InputPart::new(b""),
                InputPart::new(&secret[7..]),
            ];
            #[cfg(any(tc_capability = $expand, tc_capability = $derive))]
            let info = hex::<{ $info.len() / 2 }>($info);
            #[cfg(any(tc_capability = $extract, tc_capability = $expand))]
            let prk_bytes = hex::<{ $prk.len() / 2 }>($prk);
            #[cfg(any(tc_capability = $expand, tc_capability = $derive))]
            let expected = hex::<{ $expected.len() / 2 }>($expected);

            #[cfg(tc_capability = $extract)]
            {
                let prk = $hash::extract(&salt, &secret).unwrap();
                assert_eq!(prk.as_bytes(), &prk_bytes);
                let multipart = $hash::extract_parts(&salt, &parts).unwrap();
                assert_eq!(multipart.as_bytes(), prk.as_bytes());
            }

            #[cfg(tc_capability = $expand)]
            {
                let mut out = [0xa5; $expected.len() / 2 + 1];
                let (derived, canary) = out.split_at_mut(expected.len());
                $hash::expand_into(&prk_bytes, &info, derived).unwrap();
                assert_eq!(derived, &expected);
                assert_eq!(canary, &[0xa5]);
                assert_eq!(
                    $hash::expand_into(&prk_bytes[..prk_bytes.len() - 1], &info, derived),
                    Err(Error::Argument)
                );
                assert_eq!(derived, &expected);
            }

            #[cfg(tc_capability = $derive)]
            {
                let mut out = [0xa5; $expected.len() / 2 + 1];
                let (derived, canary) = out.split_at_mut(expected.len());
                $hash::derive_into(&salt, &secret, &info, derived).unwrap();
                assert_eq!(derived, &expected);
                derived.fill(0);
                $hash::derive_parts_into(&salt, &parts, &info, derived).unwrap();
                assert_eq!(derived, &expected);
                assert_eq!(canary, &[0xa5]);
                assert_eq!(
                    $hash::derive_into(&salt, &secret, &info, &mut []),
                    Err(Error::Limit)
                );
            }
        }
    };
}

// tests/kdf/hkdf_vectors.h, RFC 5869 A.6.
hkdf_vector!(
    hkdf_sha1,
    Sha1,
    "hkdf-sha1-extract",
    "hkdf-sha1-expand",
    "hkdf-sha1-derive",
    "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    "",
    "",
    "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
    "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918",
);

// tests/kdf/hkdf_vectors.h, Independent SHA224.
hkdf_vector!(
    hkdf_sha224,
    Sha224,
    "hkdf-sha224-extract",
    "hkdf-sha224-expand",
    "hkdf-sha224-derive",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "101112131415161718191a1b1c1d1e1f",
    "74696e792d63727970746f2d6320484b444620696e646570656e64656e7420766563746f72",
    "2daaccceba3f5ee0ddcaba0c9a7c28fbc1db4742edc28f6671c341cc",
    "cf1db3175a15f9e46dd8616cf6ddb6c9a47d9bb9084b5c9ce020d120577a3ae8588538a13276dcc50a6a205e72a5d47e6cb6f18bbe60b75f99d488dd3d0f06f910d7c287f3bb011d1ba028b072",
);

// tests/kdf/hkdf_vectors.h, RFC 5869 A.1.
hkdf_vector!(
    hkdf_sha256,
    Sha256,
    "hkdf-sha256-extract",
    "hkdf-sha256-expand",
    "hkdf-sha256-derive",
    "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    "000102030405060708090a0b0c",
    "f0f1f2f3f4f5f6f7f8f9",
    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
);

// tests/kdf/hkdf_vectors.h, Independent SHA384.
hkdf_vector!(
    hkdf_sha384,
    Sha384,
    "hkdf-sha384-extract",
    "hkdf-sha384-expand",
    "hkdf-sha384-derive",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "101112131415161718191a1b1c1d1e1f",
    "74696e792d63727970746f2d6320484b444620696e646570656e64656e7420766563746f72",
    "93032e97ef1bd55bced5901a70a63b4c7cb16501f20e801b008b501411c2eb44beda1a0df0a07167c3dd33441619d36c",
    "4a96e9a33d56165a50f4fe296dda20ef6b848f6e3d8fccb7c99d5bcc37bd16040d3df3ecf6623b7c88438843bf03fd088088bbbce54f99b2a7ae6588deb133158cbfa2859ea396baff4292eae0",
);

// tests/kdf/hkdf_vectors.h, Independent SHA512.
hkdf_vector!(
    hkdf_sha512,
    Sha512,
    "hkdf-sha512-extract",
    "hkdf-sha512-expand",
    "hkdf-sha512-derive",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "101112131415161718191a1b1c1d1e1f",
    "74696e792d63727970746f2d6320484b444620696e646570656e64656e7420766563746f72",
    "d351e7b7ef244c30f9b3a886b804f9b470d49fd6ca0886d1b476213b20af7de3f8278002bf0dec5bc7144bcac823f703a3c2878f3f36ff99e9a73f77280a5c71",
    "1f6841315d7dd63261dcb9cc9d60960d4cd21f8f32fdf089716e72d63b003c3ecbdfb012f588b807d7238012b7b4ce2ae8388ab4f77f7434c9c40ec4a396fe7ff24d37cd2a46816940c8fadcf1",
);

#[cfg(tc_capability = "hkdf-sha256-expand")]
#[test]
fn hkdf_block_limit() {
    use tiny_crypto_rust::{kdf::hkdf::Sha256, Error};

    let prk = hex::<32>("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let info = hex::<10>("f0f1f2f3f4f5f6f7f8f9");
    // HMAC-SHA-256 recurrence from RFC 5869 section 2.3, using Python hmac.
    let last_block = hex::<32>("76a3f78bcffe95fecf91923c22ad6ee64d48a6d1b981d7e523d5c0f22154ee88");
    let mut out = [0xa5; Sha256::MAX_OUTPUT_BYTES + 1];
    assert_eq!(
        Sha256::expand_into(&prk, &info, &mut out),
        Err(Error::Limit)
    );
    assert!(out.iter().all(|byte| *byte == 0xa5));
    let (within_limit, canary) = out.split_at_mut(Sha256::MAX_OUTPUT_BYTES);
    Sha256::expand_into(&prk, &info, within_limit).unwrap();
    assert_eq!(
        &within_limit[..42],
        &hex::<42>(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
    assert_eq!(&within_limit[Sha256::MAX_OUTPUT_BYTES - 32..], &last_block);
    assert_eq!(canary, &[0xa5]);
}

macro_rules! sskdf_vector {
    ($test:ident, $hash:ident, $selector:literal, $secret:literal, $info:literal, $derived:literal $(,)?) => {
        #[cfg(tc_capability = $selector)]
        #[test]
        fn $test() {
            use tiny_crypto_rust::{
                kdf::sskdf::{$hash, FixedInfo},
                Error,
            };

            const LENGTH: usize = $derived.len() / 2;
            let secret = hex::<{ $secret.len() / 2 }>($secret);
            let info = hex::<{ $info.len() / 2 }>($info);
            let expected = hex::<LENGTH>($derived);
            let mut output = [0xa5; LENGTH + 1];
            let (key, canary) = output.split_at_mut(LENGTH);

            $hash::derive_into(&secret, &info, key).unwrap();
            assert_eq!(key, &expected);
            assert_eq!(canary, &[0xa5]);

            let split = info.len() / 3;
            let parts = [
                FixedInfo::new(&info[..split]),
                FixedInfo::new(&[]),
                FixedInfo::new(&info[split..]),
            ];
            key.fill(0);
            $hash::derive_parts_into(&secret, &parts, key).unwrap();
            assert_eq!(key, &expected);
            assert_eq!(canary, &[0xa5]);

            assert_eq!(
                $hash::derive_into(&secret, &info, &mut []),
                Err(Error::Limit)
            );
            assert_eq!($hash::derive_into(&[], &info, key), Err(Error::Argument));
            assert_eq!(key, &expected);
        }
    };
}

// Independent hashlib vector from tests/kdf/sskdf_test.c.
sskdf_vector!(
    sskdf_sha1,
    Sha1,
    "sskdf-sha1",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "707572706f7365636f6e74657874",
    "76cc671c567e898d1da4d8236146fbc80e1a0d3bcf3f84aff69efd93d1f7e8cbb94aedcecbd8604c5e502936fa67931a7c6e99e1b29ebcdbcf9b020a88b6aa55bb2971996267f795028e53ac1768caef3dda5f5438f14f5437ac383bf772310e95",
);

// NIST ACVP Sp800-56Cr1 AFT tcId 61, from acvp_onestep.inc.
sskdf_vector!(
    sskdf_sha224,
    Sha224,
    "sskdf-sha224",
    "1bd02414bc7c100f2f659ffdbb22704841aba7fb7108768dc628323b",
    "f281f27f426890364a90aa3f5ff2a2a2a668b16cb62b29bba2fd84cfd1933d8b658184bcf51dd24a3ce788e98a8f1caf22376c85d8e09e014cb559cf00000400",
    "3556eb5e96aefdbc898e99e9263b1a928050a5536c8af8f4c5a52a22c5811f460d94ae3d64db92fc7f96aa762da4853d758338eff4959745f149b3913adf7304373dcc0b083ec37af4a796b3befaf8e0f8451a8f155ab55f0c185fa06e22ad86d0ec796e63b8a009580f24c8fea70477eaf774dc9d880658fbb45bd385da0d5f",
);

// Independent hashlib vector from tests/kdf/sskdf_test.c.
sskdf_vector!(
    sskdf_sha256,
    Sha256,
    "sskdf-sha256",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "707572706f7365636f6e74657874",
    "786849806eb22bb04e0c03c193d744aaea14dccff32647cb22b21a593e3f6aceb9332326e7ca39d53dbcacfefd8c89263fa07e9dcedace6a1544d16c49123f4837ade3f772a83679254f05223f6214477e5df17a33f47180cce7256a6b29f521eb",
);

// Independent hashlib vector from tests/kdf/sskdf_test.c.
sskdf_vector!(
    sskdf_sha384,
    Sha384,
    "sskdf-sha384",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "707572706f7365636f6e74657874",
    "c247af748d630562879f66d69cdd322871af9ea338241f7d463515821c4f897a342f37f5810c9a6a04e476773310509d3774172c88438d74b3f634f648724ec0dc28455ae34fe52118e41f0c6b66776db6106e276525d69b11827d244aeba3879c",
);

// NIST ACVP Sp800-56Cr1 AFT tcId 136, from acvp_onestep.inc.
sskdf_vector!(
    sskdf_sha512,
    Sha512,
    "sskdf-sha512",
    "62ac61232f550f6f6cd48589d5540e4dccad0c7b4be82d4e4cbe2863",
    "b9b469edaffd4807dbff8f1e585baa8080ed288fd3540fc5afe6d4878cbcbda200000400",
    "82a075b4944df73d4a14d851aa664c0f3fd43b543748a230d2ddebfb3f86c5e1fe0bbd15d8139d7600d27134eb131fe1ede3a446c2b8a065bfd9733f043d0402fd2cb8610856844ad0496fb6fae607e57ff642db519d379ee13b2e0d640c5f540cc3d4941f97a3af6b07ff1aab8bfe2208acc51bb86aebe7511018d01d5edcc4",
);

macro_rules! an10922_vector {
    ($test:ident, $name:ident, $feature:literal, $master:literal, $input:literal, $expected:literal $(,)?) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $test() {
            use tiny_crypto_rust::{kdf::an10922::$name, Error};

            let master = hex::<{ $name::KEY_BYTES }>($master);
            let input = hex::<{ $input.len() / 2 }>($input);
            let expected = hex::<{ $name::KEY_BYTES }>($expected);
            let mut output = [0x5a; $name::KEY_BYTES];
            $name::diversify_into(&master, &input, &mut output).unwrap();
            assert_eq!(output, expected);
            assert_eq!(
                $name::diversify_into(&master, &[], &mut output),
                Err(Error::Argument)
            );
            let too_long = [0; $name::MAX_INPUT_BYTES + 1];
            assert_eq!(
                $name::diversify_into(&master, &too_long, &mut output),
                Err(Error::Argument)
            );
            assert_eq!(output, expected);
        }
    };
}

// AN10922 worked example, also checked by the C suite.
an10922_vector!(
    an10922_aes128,
    Aes128,
    "an10922-aes128",
    "00112233445566778899aabbccddeeff",
    "04782e21801d803042f54e585020416275",
    "a8dd63a3b89d54b37ca802473fda9175",
);

// AN10922 worked example, also checked by the C suite.
an10922_vector!(
    an10922_tdea2,
    Tdea2Key,
    "an10922-tdea2",
    "00112233445566778899aabbccddeeff",
    "04782e21801d803042f54e58502041",
    "16f9587d9e8910c96b9648d006107dd7",
);

// AN10922 worked example, also checked by the C suite.
an10922_vector!(
    an10922_tdea3,
    Tdea3Key,
    "an10922-tdea3",
    "00112233445566778899aabbccddeeff0102030405060708",
    "04782e21801d803042f54e5850",
    "2e0dd03774d3fa9b5705ab0bda91ca0b55b8e07fcdbf10ec",
);

#[cfg(all(
    tc_an10922,
    not(all(
        tc_capability = "an10922-aes128",
        tc_capability = "an10922-tdea2",
        tc_capability = "an10922-tdea3"
    ))
))]
#[test]
fn an10922_rejects_disabled_algorithms() {
    use tiny_crypto_c_sys as sys;

    let input = |value: &[u8]| sys::TC_bytes {
        data: value.as_ptr(),
        length: value.len(),
    };
    let mut key = [0xa5; 24];
    for (enabled, algorithm, key_length) in [
        (
            cfg!(tc_capability = "an10922-aes128"),
            sys::TC_AN10922_algorithm_TC_AN10922_AES128,
            16,
        ),
        (
            cfg!(tc_capability = "an10922-tdea2"),
            sys::TC_AN10922_algorithm_TC_AN10922_TDEA_2KEY,
            16,
        ),
        (
            cfg!(tc_capability = "an10922-tdea3"),
            sys::TC_AN10922_algorithm_TC_AN10922_TDEA_3KEY,
            24,
        ),
    ] {
        if !enabled {
            let master = [0x42; 24];
            let out = sys::TC_buffer {
                data: key.as_mut_ptr(),
                capacity: key.len(),
            };
            // Master, input and destination are valid for the excluded algorithm.
            let status = unsafe {
                sys::TC_AN10922_diversify(
                    algorithm,
                    input(&master[..key_length]),
                    input(b"bytes"),
                    out,
                )
            };
            assert_eq!(status, sys::TC_result_TC_RESULT_ERROR);
            assert_eq!(key, [0xa5; 24]);
        }
    }
}

#[cfg(any(
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
const DES_CMAC_KEY: [u8; 24] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
    0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
];
#[cfg(any(
    tc_des_cmac_generate_oneshot,
    tc_des_cmac_generate_stream,
    tc_des_cmac_verify
))]
const DES_CMAC_MESSAGE: &[u8] = b"tiny-DES-c CMAC Test!";

macro_rules! des_cmac_vector {
    ($oneshot_case:ident, $stream_case:ident, $verify_case:ident, $key:ident, $width:literal,
     $oneshot:literal, $stream:literal, $verify:literal, $tag:expr) => {
        #[cfg(tc_capability = $oneshot)]
        #[test]
        fn $oneshot_case() {
            use tiny_crypto_rust::{mac::des_cmac::$key, Error};

            let key = $key::new(DES_CMAC_KEY[..$width].try_into().unwrap());
            let tag: [u8; 8] = $tag;
            assert_eq!(key.authenticate(DES_CMAC_MESSAGE), Ok(tag));
            let mut short = [0; 4];
            key.authenticate_short_into(DES_CMAC_MESSAGE, &mut short)
                .unwrap();
            assert_eq!(short, tag[..4]);
            assert_eq!(
                key.authenticate_into(DES_CMAC_MESSAGE, &mut short),
                Err(Error::Argument)
            );
        }

        #[cfg(tc_capability = $stream)]
        #[test]
        fn $stream_case() {
            use tiny_crypto_rust::mac::des_cmac::$key;

            let key = $key::new(DES_CMAC_KEY[..$width].try_into().unwrap());
            let tag: [u8; 8] = $tag;
            let mut stream = key.authenticator().unwrap();
            stream.update(&[]).unwrap();
            stream.set_chaining_value(&[0; 8]).unwrap();
            stream.update(&DES_CMAC_MESSAGE[..8]).unwrap();
            assert!(stream.set_chaining_value(&[0; 8]).is_err());
            stream.update(&DES_CMAC_MESSAGE[8..]).unwrap();
            assert_eq!(stream.finalize(), Ok(tag));
        }

        #[cfg(tc_capability = $verify)]
        #[test]
        fn $verify_case() {
            use tiny_crypto_rust::{mac::des_cmac::$key, Error};

            let key = $key::new(DES_CMAC_KEY[..$width].try_into().unwrap());
            let tag: [u8; 8] = $tag;
            assert_eq!(key.verify(DES_CMAC_MESSAGE, &tag), Ok(()));
            assert_eq!(key.verify_short(DES_CMAC_MESSAGE, &tag[..4]), Ok(()));
            assert_eq!(
                key.verify(DES_CMAC_MESSAGE, &tag[..4]),
                Err(Error::Argument)
            );
            let mut wrong = tag;
            wrong[0] ^= 1;
            assert_eq!(key.verify(DES_CMAC_MESSAGE, &wrong), Err(Error::Invalid));
        }
    };
}

des_cmac_vector!(
    des_cmac_generate_oneshot,
    des_cmac_generate_stream,
    des_cmac_verify,
    Des,
    8,
    "des-cmac-generate-oneshot",
    "des-cmac-generate-stream",
    "des-cmac-verify",
    [0x0a, 0xa5, 0xf5, 0xff, 0x35, 0xe8, 0x9f, 0x6a]
);
des_cmac_vector!(
    tdea2_cmac_generate_oneshot,
    tdea2_cmac_generate_stream,
    tdea2_cmac_verify,
    Tdea2Key,
    16,
    "tdea2-cmac-generate-oneshot",
    "tdea2-cmac-generate-stream",
    "tdea2-cmac-verify",
    [0x3c, 0xc1, 0x01, 0x09, 0xae, 0x58, 0xa5, 0xa6]
);
des_cmac_vector!(
    tdea3_cmac_generate_oneshot,
    tdea3_cmac_generate_stream,
    tdea3_cmac_verify,
    Tdea3Key,
    24,
    "tdea3-cmac-generate-oneshot",
    "tdea3-cmac-generate-stream",
    "tdea3-cmac-verify",
    [0xea, 0x5e, 0x07, 0x9a, 0xac, 0x25, 0x18, 0xe9]
);

#[cfg(all(
    tc_capability = "des-cmac-generate-oneshot",
    tc_capability = "des-cmac-generate-stream",
    tc_capability = "tdea2-cmac-verify",
    not(any(
        tc_capability = "des-cmac-verify",
        tc_capability = "tdea2-cmac-generate-oneshot",
        tc_capability = "tdea2-cmac-generate-stream",
        tc_capability = "tdea3-cmac-generate-oneshot",
        tc_capability = "tdea3-cmac-generate-stream",
        tc_capability = "tdea3-cmac-verify"
    ))
))]
#[test]
fn des_cmac_native_selects_key_width_by_operation() {
    use tiny_crypto_c_sys as sys;
    use tiny_crypto_rust::mac::des_cmac::Authenticator;

    let span = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let mut tag = [0x5a; 8];
    // All slices are live and the output is disjoint.
    unsafe {
        assert_ne!(
            sys::TC_DES_CMAC(
                span(&DES_CMAC_KEY[..16]),
                span(DES_CMAC_MESSAGE),
                sys::TC_buffer {
                    data: tag.as_mut_ptr(),
                    capacity: tag.len()
                },
            ),
            sys::TC_result_TC_RESULT_OK,
        );
        assert_ne!(
            sys::TC_DES_CMAC_verify(
                span(&DES_CMAC_KEY[..8]),
                span(DES_CMAC_MESSAGE),
                span(&[0x0a, 0xa5, 0xf5, 0xff, 0x35, 0xe8, 0x9f, 0x6a]),
            ),
            sys::TC_result_TC_RESULT_OK,
        );
    }
    assert_eq!(tag, [0x5a; 8]);
    assert!(Authenticator::BYTES < 160);
}

macro_rules! kbkdf_vectors {
    (
        $prf:ident, $counter_test:ident, $feedback_test:ident, $pipeline_test:ident, $key:expr,
        $counter:literal => $counter_tag:expr,
        $feedback:literal => $feedback_tag:expr,
        $pipeline:literal => $pipeline_tag:expr
    ) => {
        #[cfg(tc_capability = $counter)]
        #[test]
        fn $counter_test() {
            use tiny_crypto_rust::kdf::kbkdf::{$prf, CounterWidth};

            let mut key = [0; 70];
            $prf::counter_into($key, CounterWidth::Bits24, b"prefix", b"session", &mut key)
                .unwrap();
            assert_eq!(key, hex($counter_tag));
        }

        #[cfg(tc_capability = $feedback)]
        #[test]
        fn $feedback_test() {
            use tiny_crypto_rust::kdf::kbkdf::{$prf, Counter, CounterPosition, CounterWidth};

            let counter = Counter {
                width: CounterWidth::Bits16,
                position: CounterPosition::AfterFixedInput,
            };
            let mut key = [0; 70];
            $prf::feedback_into($key, b"starting value", b"session", Some(counter), &mut key)
                .unwrap();
            assert_eq!(key, hex($feedback_tag));
        }

        #[cfg(tc_capability = $pipeline)]
        #[test]
        fn $pipeline_test() {
            use tiny_crypto_rust::kdf::kbkdf::$prf;

            let mut key = [0; 70];
            $prf::pipeline_into($key, b"session", None, &mut key).unwrap();
            assert_eq!(key, hex($pipeline_tag));
        }
    };
}

// Expected bytes from Python hmac.digest with the SP 800-108r1 mode constructions.
kbkdf_vectors!(
    HmacSha1, kbkdf_sha1_counter, kbkdf_sha1_feedback, kbkdf_sha1_pipeline, b"root key",
    "kbkdf-hmac-sha1-counter" => concat!(
        "aa8531981ef32a94e31471af664e1f0f66d037f581cffb29fcecf3636537cce4ac44bf",
        "2bb0ae9eb78e8d84c8dd83896faa3ebadb6d41766e1addb780ac6fc0ae904417112119",
    ),
    "kbkdf-hmac-sha1-feedback" => concat!(
        "4edd0270c515dd8214957e423644f39cc42d20d95fb95f3d49ca50fb04c630fda60ce2",
        "df9faf0d404a895ca3f883deef0767df5687145d23a8db9124db66cd83a491aafa5d2f",
    ),
    "kbkdf-hmac-sha1-pipeline" => concat!(
        "72dcf0ec78019a371a3c4d0fd0c7db3fd65d2dedca98e8f8de5c0ac050c503149d6f85",
        "d1b92416df8e34c15ce82eb4cae9af1b1e2eff3ec05a20cb99815a5cac7f3a18f69f85",
    )
);
kbkdf_vectors!(
    HmacSha224, kbkdf_sha224_counter, kbkdf_sha224_feedback, kbkdf_sha224_pipeline, b"root key",
    "kbkdf-hmac-sha224-counter" => concat!(
        "9534129e6b9fbe621c80490c9770fb154f395b00fbadd9f44ddcd1f83e352a01222573",
        "dadc1aa360981e68bacb4bb89e78dbe2d6c81203eb4102c8fb4908468a4243e28a6140",
    ),
    "kbkdf-hmac-sha224-feedback" => concat!(
        "9c87bfeb55047e2bdc0c25ac1f2500b15212efed32df3d007a4ce27cd15e2e89f6faf0",
        "5a6e2811f15e0b54299455bb475d74d62594ec9c173900667398db99f567c044023903",
    ),
    "kbkdf-hmac-sha224-pipeline" => concat!(
        "83082925805cce981ee70668e5382b4edee276019d193e5ac29c08069cbed9ee72843a",
        "cef9e8aec756846db7c80a291b0e71f141cc7368d52f22f9491d23a0406ef1edcf56ca",
    )
);
kbkdf_vectors!(
    HmacSha256, kbkdf_sha256_counter, kbkdf_sha256_feedback, kbkdf_sha256_pipeline, b"root key",
    "kbkdf-hmac-sha256-counter" => concat!(
        "5f81c73cf10a52e4a89b7d39ad370289600248cf25ecdd37c750a94d4762fda84e7668",
        "0526d1f4473d3b7906dba79818cd0d20402e945be253e1eb39a5a0d92dac0a74d4539b",
    ),
    "kbkdf-hmac-sha256-feedback" => concat!(
        "a28a46d68b813b789094f7e06d9c167a2977510388ee3780e4513de0e057121014aeae",
        "5a289387ce0b0470033eeb17ea4c5125a84a396f22eb771b23ebf6a6a0e814dbb0d496",
    ),
    "kbkdf-hmac-sha256-pipeline" => concat!(
        "5d00f97773f48dfd8243e79c35b7ebc3de11ac85f1ed36921e29dcb1595db1e7a84ddb",
        "93a8f3be69ab1f399813e13197cbe8ef0853603199abf099c0482b663a8ef087c1be63",
    )
);
kbkdf_vectors!(
    HmacSha384, kbkdf_sha384_counter, kbkdf_sha384_feedback, kbkdf_sha384_pipeline, b"root key",
    "kbkdf-hmac-sha384-counter" => concat!(
        "93d8f5042a6ead412a137eb8fbd448c0cd0d06914d4c4b835df3974242df112b12774d",
        "4416f42306b51e9b8e940e22f6e8c71f43f8e370b0bf887c46a70c91baf89b5d1b27c9",
    ),
    "kbkdf-hmac-sha384-feedback" => concat!(
        "bfbd8d0bc08d3a35cf648ff8f69eebd1585ede4a1bb4dae2bcb4de2aa66979723e5dcc",
        "de25dbbbb429f3696ec6c9a5ca51cd4455313fc497b7b6d94719f651ce6748a4f8cee0",
    ),
    "kbkdf-hmac-sha384-pipeline" => concat!(
        "3931053cc57d5634b0534c23a30dbb9e5de116c213216fb8c2e808bf5fbd55b35763ef",
        "9a9429955e3b0baf3e3a4fd4ead56802c072527c154127980fdd1a0b6f1298844d1325",
    )
);
kbkdf_vectors!(
    HmacSha512, kbkdf_sha512_counter, kbkdf_sha512_feedback, kbkdf_sha512_pipeline, b"root key",
    "kbkdf-hmac-sha512-counter" => concat!(
        "7d1fb92f49b8913635565ea8852a0b0ed06f01028338b3196a48ffb683e49162d71a70",
        "ca644acf2886409535ae8e19a9921f676f267433e666856764afb4ed2a12ab09a38a0b",
    ),
    "kbkdf-hmac-sha512-feedback" => concat!(
        "6ae9e486f44cf20f87969b849c35ee31c2442a5e845e5e8817546fb386633d20d08773",
        "875f962f36487a4717a7257ccd5ffec5c756fb8b87f0b461ee0f40abfc8c7a23ec0fac",
    ),
    "kbkdf-hmac-sha512-pipeline" => concat!(
        "0dd2b3c37ec8b448263b61ad59bed53104c583a058375981451c865ae573af866a5eab",
        "4821fe40cf319b6edfaaa08063545e72ff5b93baaa1ec74d9a5c8adcda345ef122afd1",
    )
);

#[cfg(tc_capability = "kbkdf-fixed-input")]
#[test]
fn kbkdf_fixed_input_validates_lengths_and_encoding() {
    use tiny_crypto_rust::{kdf::kbkdf::fixed_input_into, Error};

    let mut fixed = [0xa5; 20];
    let input = fixed_input_into(b"label", b"peer", 32, &mut fixed).unwrap();
    assert_eq!(input, b"label\0peer\0\0\x01\0");
    assert_eq!(&fixed[14..], &[0xa5; 6]);
    let saved = fixed;
    assert_eq!(
        fixed_input_into(b"bad\0label", b"", 32, &mut fixed),
        Err(Error::Argument)
    );
    assert_eq!(
        fixed_input_into(b"label", b"", 0x2000_0000, &mut fixed),
        Err(Error::Limit)
    );
    assert_eq!(fixed, saved);
}

#[cfg(tc_capability = "kbkdf-hmac-sha256-counter")]
#[test]
fn kbkdf_counter_enforces_output_limit() {
    use tiny_crypto_rust::{
        kdf::kbkdf::{CounterWidth, HmacSha256},
        Error,
    };
    let mut output = [0xa5; 32 * 255 + 1];
    assert_eq!(
        HmacSha256::counter_into(b"key", CounterWidth::Bits8, &[], b"input", &mut output),
        Err(Error::Limit)
    );
    assert_eq!(output, [0xa5; 32 * 255 + 1]);
    assert_eq!(
        HmacSha256::counter_into(b"", CounterWidth::Bits32, &[], &[], &mut output[..1]),
        Err(Error::Argument)
    );
    HmacSha256::counter_into(
        b"key",
        CounterWidth::Bits8,
        &[],
        b"input",
        &mut output[..32 * 255],
    )
    .unwrap();
    assert_eq!(output[32 * 255], 0xa5);
}

// OpenSSL CMAC with the same SP 800-108r1 input ordering as the HMAC vectors.
kbkdf_vectors!(
    Aes128Cmac, kbkdf_aes128_counter, kbkdf_aes128_feedback, kbkdf_aes128_pipeline, &[0x42; 16],
    "kbkdf-cmac-aes128-counter" => concat!(
        "ba25523336cc284cbaa60754329a3164bc0212322128521fdde91166b98c56cc7c2b60",
        "d797aa4322df8c263c55a567b509a51d655a5938645c91524e8b042d0416e5c9591396",
    ),
    "kbkdf-cmac-aes128-feedback" => concat!(
        "6a2c0e85edd7bf74517ab5c50159636039efc660f675ef76c818a2b54a757a359e1c88",
        "a57d6d67faaed4430daff7b9c93faf39bd10b2ca3c71b5d859d6af9b10a7407d4bcd03",
    ),
    "kbkdf-cmac-aes128-pipeline" => concat!(
        "b62ca8abec64ef2fd91f3fd72fd891263be8419cb67bcb587806f8f287ae9ed1d4aec2",
        "7e93984b9ac720b6976bda82fe8a7ec2ed6d3d71ab06d18cbb54881b569ac5cfe8d572",
    )
);
kbkdf_vectors!(
    Aes192Cmac, kbkdf_aes192_counter, kbkdf_aes192_feedback, kbkdf_aes192_pipeline, &[0x42; 24],
    "kbkdf-cmac-aes192-counter" => concat!(
        "8262ad2a4021a434d569c451bb74eb0062a2e038fe3b4dc25901cfc5ce1a18a29a6ac9",
        "0270c279f435135ae176944e94a1bb115ecca71e647319d82272f37cb9e99a17c88c40",
    ),
    "kbkdf-cmac-aes192-feedback" => concat!(
        "7439000c8e87667ab59b15904f1c67c4c18149adf429c5672fbb23f2e62f7e15aed6d8",
        "f597ba341f766be821f2a56833b69b9721312857152a33ac3e1af0226784dc94bc8cb0",
    ),
    "kbkdf-cmac-aes192-pipeline" => concat!(
        "44a21cd2f6be22b0aed6510a01834ea69a8fb9233663aa4244fa05fd309ab1c4be841a",
        "8e80fbd84b7d4b813202015d759262325e48a7e99dfcd0292802ec984b2a53f6afae43",
    )
);
kbkdf_vectors!(
    Aes256Cmac, kbkdf_aes256_counter, kbkdf_aes256_feedback, kbkdf_aes256_pipeline, &[0x42; 32],
    "kbkdf-cmac-aes256-counter" => concat!(
        "3f4f405b8aa8bf7d58b706ae532757589ae9e04d520231d2d5f728383bca2e6cc7f20a",
        "d79b4a8776b2a8474febcf310c8a34c0215bfb79491317158d5232e1e0cdff28255ec0",
    ),
    "kbkdf-cmac-aes256-feedback" => concat!(
        "9d671597df6cc0b7aff6be4b31ecea5d724f8009ff500abad7bf240cb0f5ee7635b97a",
        "6963477a935e0e10fc11783cf9587f45d8636df3ae31478a78113abb73760ed82c07ed",
    ),
    "kbkdf-cmac-aes256-pipeline" => concat!(
        "19cce0bdb07afc09f4349884dc1805a41e20f17880f51b4abac46c596f605405d845db",
        "50c8362ad2076bcc9abd51e6e68439a05ba60c7e224e3d4a48c1be9cc340ce61f3e47a",
    )
);
kbkdf_vectors!(
    DesCmac, kbkdf_des_counter, kbkdf_des_feedback, kbkdf_des_pipeline, &hex::<8>("0123456789abcdef"),
    "kbkdf-cmac-des-counter" => concat!(
        "1db22f88da2a66dd276d7d22ff07036e7890e82ba008a0758bf0a6ac9cc45d4ca80e9a",
        "790ab8142e13d55e2ed131a1997cd4fd13660a1e77fc06227711d246b79727ddedd008",
    ),
    "kbkdf-cmac-des-feedback" => concat!(
        "d3270ca0643af9d1dc4b07f79abd51531e32409f1e1966413ea25becb26b93e251e176",
        "a545474215207ed9f4277bdc1592858fe580b2bbf58d6d12794e57c1f01bdb7405f8ac",
    ),
    "kbkdf-cmac-des-pipeline" => concat!(
        "c3c66bb3eb50f9f4756754c5f44f34343a48a820969a380da714ddf597e894d1eea98e",
        "0ab8005a2d046163d8a933e0ab296a48b55a70462dc6ccb7a2bf69960ad769b24f2124",
    )
);
kbkdf_vectors!(
    Tdea2Cmac, kbkdf_tdea2_counter, kbkdf_tdea2_feedback, kbkdf_tdea2_pipeline, &hex::<16>("0123456789abcdef23456789abcdef01"),
    "kbkdf-cmac-tdea2-counter" => concat!(
        "6130c5daf560fe0412e776cb06629aa4df0264c99d706afc6dea7837c56e57b1a46ec0",
        "5e1aff1cecb0bf0eb555503bcf36f3301f9eb4a5c0c31af610013140c2ddc58b48d9b4",
    ),
    "kbkdf-cmac-tdea2-feedback" => concat!(
        "5d6eb130386af45b0018f011fdb40866290fbf085dac0bfc61ed7809164422731ed451",
        "d61bd818f15fc00467f984c84838bb864d12f8f094b1f7e33f093a9224af575595daab",
    ),
    "kbkdf-cmac-tdea2-pipeline" => concat!(
        "91320a41eca981424ac8cd8902ca346cb027fa53e5dba92dfe6224cda6f2a8fea1fe41",
        "c031be9e66521385ccda7a95fcdbe79ee8e6e0ffa588b362042ad9854115a09b264db4",
    )
);
kbkdf_vectors!(
    Tdea3Cmac, kbkdf_tdea3_counter, kbkdf_tdea3_feedback, kbkdf_tdea3_pipeline, &hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"),
    "kbkdf-cmac-tdea3-counter" => concat!(
        "dda7b74f104e96490d591da9eee7b6909447f143a2cfcfb2da3e80a07cee365c8dfaf8",
        "356b5b2b98cb839504defe32f3394ca7fd6a16b4d5620fdf07c4b52822b46868d0edc3",
    ),
    "kbkdf-cmac-tdea3-feedback" => concat!(
        "7658032e5984383311ebfa1028153dd94db97391ca139ab98a68fd736ab62f7d0440a3",
        "2c9ba0ad8b4c9cc86c4cffa55feb0adfd199f1911c6072e46a4144a4afd011c3e3cfaf",
    ),
    "kbkdf-cmac-tdea3-pipeline" => concat!(
        "b68246e38170057126752058eee2bc56a2b639d9ab674add69edae36d448365fbd10b0",
        "c543673a78e60f8218faaca644def9571ccdd349ec473db3e2dc2356394a7960abbd83",
    )
);

#[cfg(all(
    tc_capability = "kbkdf-cmac-aes128-counter",
    tc_capability = "kbkdf-cmac-aes256-pipeline",
    tc_capability = "kbkdf-cmac-des-counter",
    tc_capability = "kbkdf-cmac-tdea2-feedback",
    not(any(
        tc_capability = "kbkdf-cmac-aes256-counter",
        tc_capability = "kbkdf-cmac-aes128-pipeline",
        tc_capability = "kbkdf-cmac-des-feedback",
        tc_capability = "kbkdf-cmac-tdea2-counter"
    ))
))]
#[test]
fn cmac_kbkdf_native_rejects_unselected_widths() {
    use tiny_crypto_c_sys as sys;

    let span = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let params = sys::TC_KBKDF_params {
        counter_bits: 16,
        counter_location: 1,
        use_counter: 1,
    };
    let mut output = [0xa5; 32];
    let buffer = |bytes: &mut [u8]| sys::TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    };
    let key = hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123");
    // Every buffer spans a live object and output is disjoint from the inputs.
    let results = unsafe {
        [
            sys::TC_KBKDF_AES_CMAC_counter(
                span(&[0x42; 32]),
                &params,
                span(&[]),
                span(b"context"),
                buffer(&mut output),
            ),
            sys::TC_KBKDF_AES_CMAC_pipeline(
                span(&[0x42; 16]),
                &params,
                span(b"context"),
                buffer(&mut output),
            ),
            sys::TC_KBKDF_DES_CMAC_counter(
                span(&key[..16]),
                &params,
                span(&[]),
                span(b"context"),
                buffer(&mut output),
            ),
            sys::TC_KBKDF_DES_CMAC_feedback(
                span(&key[..8]),
                &params,
                span(&[]),
                span(b"context"),
                buffer(&mut output),
            ),
        ]
    };
    assert!(results
        .into_iter()
        .all(|status| status != sys::TC_result_TC_RESULT_OK));
    assert_eq!(output, [0xa5; 32]);
}

macro_rules! des_cipher_vectors {
    (
        $type:ident, $key:expr, $block:literal, $cbc:literal, $inverse:literal,
        $encrypt:literal => $encrypt_case:ident,
        $decrypt:literal => $decrypt_case:ident,
        $cbc_encrypt:literal => $cbc_encrypt_case:ident,
        $cbc_decrypt:literal => $cbc_decrypt_case:ident,
        $inverse_encrypt:literal => $inverse_encrypt_case:ident,
        $inverse_decrypt:literal => $inverse_decrypt_case:ident
    ) => {
        #[cfg(tc_capability = $encrypt)]
        #[test]
        fn $encrypt_case() {
            let key = tiny_crypto_rust::des::$type::new(&$key).unwrap();
            let mut block = *b"DES test";
            key.encrypt_block(&mut block).unwrap();
            assert_eq!(block, hex($block));
        }

        #[cfg(tc_capability = $decrypt)]
        #[test]
        fn $decrypt_case() {
            let key = tiny_crypto_rust::des::$type::new(&$key).unwrap();
            let mut block = hex($block);
            key.decrypt_block(&mut block).unwrap();
            assert_eq!(&block, b"DES test");
        }

        des_cbc_vector!(
            $type,
            $key,
            $cbc_encrypt,
            $cbc_encrypt_case,
            cbc_encryptor,
            *b"DES testCBC test",
            hex($cbc)
        );
        des_cbc_vector!(
            $type,
            $key,
            $cbc_decrypt,
            $cbc_decrypt_case,
            cbc_decryptor,
            hex::<16>($cbc),
            *b"DES testCBC test"
        );
        des_cbc_vector!(
            $type,
            $key,
            $inverse_encrypt,
            $inverse_encrypt_case,
            cbc_inverse_encryptor,
            *b"DES testCBC test",
            hex($inverse)
        );
        des_cbc_vector!(
            $type,
            $key,
            $inverse_decrypt,
            $inverse_decrypt_case,
            cbc_inverse_decryptor,
            hex::<16>($inverse),
            *b"DES testCBC test"
        );
    };
}

macro_rules! des_cbc_vector {
    ($type:ident, $key:expr, $feature:literal, $case:ident, $session:ident, $input:expr, $expected:expr) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $case() {
            let key = tiny_crypto_rust::des::$type::new(&$key).unwrap();
            let mut session = key.$session(*b"test IV!");
            let mut data = $input;
            let original = data;
            assert_eq!(
                session.process_in_place(&mut data[..7]),
                Err(tiny_crypto_rust::Error::Argument)
            );
            assert_eq!(data, original);
            session.process_in_place(&mut []).unwrap();
            session.process_in_place(&mut data[..8]).unwrap();
            session.process_in_place(&mut data[8..]).unwrap();
            assert_eq!(data, $expected);
        }
    };
}

// OpenSSL ECB/CBC known answers. Inverse CBC uses ECB decryption on each
// plaintext block XOR the previous ciphertext, starting with the IV.
des_cipher_vectors!(
    Des, hex::<8>("0123456789abcdef"), "b0c0454b0a5025ce", "9a1612d0d15774323ce964aa7661618e", "6f91981f36e41e4cd22e4f691443f220",
    "des-block-encrypt" => des_block_encrypt,
    "des-block-decrypt" => des_block_decrypt,
    "des-cbc-encrypt" => des_cbc_encrypt,
    "des-cbc-decrypt" => des_cbc_decrypt,
    "des-cbc-encrypt-inverse" => des_cbc_encrypt_inverse,
    "des-cbc-decrypt-inverse" => des_cbc_decrypt_inverse
);
des_cipher_vectors!(
    Tdea2Key, hex::<16>("0123456789abcdef23456789abcdef01"), "46f8c3cb9fbc0a68", "13445afffacf0489c7d701fc0bfb362b", "36d99128961f29d73b8c4522b423991b",
    "tdea2-block-encrypt" => tdea2_block_encrypt,
    "tdea2-block-decrypt" => tdea2_block_decrypt,
    "tdea2-cbc-encrypt" => tdea2_cbc_encrypt,
    "tdea2-cbc-decrypt" => tdea2_cbc_decrypt,
    "tdea2-cbc-encrypt-inverse" => tdea2_cbc_encrypt_inverse,
    "tdea2-cbc-decrypt-inverse" => tdea2_cbc_decrypt_inverse
);
des_cipher_vectors!(
    Tdea3Key, hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"), "07e1e2f40e2d03fe", "b45249385fb115c10ac4d5a1764a2908", "0efc00c6e551565e059388c83d7cb3f3",
    "tdea3-block-encrypt" => tdea3_block_encrypt,
    "tdea3-block-decrypt" => tdea3_block_decrypt,
    "tdea3-cbc-encrypt" => tdea3_cbc_encrypt,
    "tdea3-cbc-decrypt" => tdea3_cbc_decrypt,
    "tdea3-cbc-encrypt-inverse" => tdea3_cbc_encrypt_inverse,
    "tdea3-cbc-decrypt-inverse" => tdea3_cbc_decrypt_inverse
);

#[cfg(all(
    tc_capability = "des-block-encrypt",
    tc_capability = "tdea3-block-decrypt",
    tc_capability = "tdea2-cbc-encrypt-inverse",
    tc_capability = "tdea3-cbc-decrypt",
    not(any(
        tc_capability = "tdea3-block-encrypt",
        tc_capability = "tdea3-cbc-encrypt-inverse"
    ))
))]
#[test]
fn des_native_rejects_unselected_width_and_mode_pairs() {
    use tiny_crypto_c_sys as sys;

    // The array aligns the round keys on both native DES implementations.
    #[repr(C)]
    struct Prepared {
        rows: [sys::TC_DES_round_key; 48],
        tag: u8,
    }
    let mut key: Prepared = unsafe { core::mem::zeroed() };
    let capacity = core::mem::size_of_val(&key.rows) + 1;
    let mut block = [0x5a; 8];
    let mut stream = sys::tc_des_cbc_stream {
        iv: [0x42; 8],
        active: 1,
    };
    let bytes = hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123");
    let storage = (&mut key as *mut Prepared).cast::<u8>();
    let result = unsafe {
        sys::tc_des_binding_key_init(
            sys::TC_buffer {
                data: storage,
                capacity,
            },
            sys::TC_bytes {
                data: bytes.as_ptr(),
                length: bytes.len(),
            },
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_OK);
    let schedule = || sys::TC_bytes {
        data: storage,
        length: capacity,
    };
    let blocks = |block: &mut [u8]| sys::TC_buffer {
        data: block.as_mut_ptr(),
        capacity: block.len(),
    };
    let statuses = unsafe {
        [
            sys::tc_des_binding_encrypt_block(schedule(), blocks(&mut block)),
            sys::tc_des_binding_cbc_encrypt_inverse(schedule(), &mut stream, blocks(&mut block)),
        ]
    };
    assert_eq!(statuses, [sys::TC_result_TC_RESULT_UNSUPPORTED; 2]);
    assert_eq!(block, [0x5a; 8]);
    assert_eq!(stream.iv, [0x42; 8]);
    assert_eq!(stream.active, 1);

    // A single-DES tag cannot turn triple-sized storage into a DES schedule.
    let malformed = unsafe {
        *storage.add(capacity - 1) = 8;
        sys::tc_des_binding_decrypt_block(schedule(), blocks(&mut block))
    };
    assert_eq!(malformed, sys::TC_result_TC_RESULT_ARGUMENT);
    assert_eq!(block, [0x5a; 8]);
}

macro_rules! des_feedback_vector {
    (bits, $type:ident, $key:expr, $feature:literal, $case:ident, $session:ident, $input:expr, $expected:expr) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $case() {
            let key = tiny_crypto_rust::des::$type::new(&$key).unwrap();
            let mut state = key.$session(*b"test IV!");
            let mut data = $input;
            assert_eq!(
                state.process_bits_in_place(&mut data[..1], usize::MAX),
                Err(tiny_crypto_rust::Error::Argument)
            );
            assert_eq!(data, $input);
            state.process_bits_in_place(&mut data[..2], 16).unwrap();
            state.process_bits_in_place(&mut data[2..], 5).unwrap();
            assert_eq!(data, $expected);
        }
    };
    (bytes, $type:ident, $key:expr, $feature:literal, $case:ident, $session:ident, $input:expr, $expected:expr) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $case() {
            let key = tiny_crypto_rust::des::$type::new(&$key).unwrap();
            let mut state = key.$session(*b"test IV!");
            let mut data = $input;
            state.process_in_place(&mut data[..3]).unwrap();
            state.process_in_place(&mut []).unwrap();
            state.process_in_place(&mut data[3..]).unwrap();
            assert_eq!(data, $expected);
        }
    };
    (blocks, $type:ident, $key:expr, $feature:literal, $case:ident, $session:ident, $input:expr, $expected:expr) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $case() {
            let key = tiny_crypto_rust::des::$type::new(&$key).unwrap();
            let mut state = key.$session(*b"test IV!");
            let mut data = $input;
            assert_eq!(
                state.process_in_place(&mut data[..7]),
                Err(tiny_crypto_rust::Error::Argument)
            );
            assert_eq!(data, $input);
            state.process_in_place(&mut data[..8]).unwrap();
            state.finish(&mut data[8..]).unwrap();
            assert_eq!(data, $expected);
        }
    };
}

macro_rules! des_stream_vectors {
    (
        $type:ident, $key:expr,
        $ctr:literal => $ctr_case:ident, $ctr_answer:literal,
        $ofb:literal => $ofb_case:ident, $ofb_answer:literal,
        $cfb1_encrypt:literal => $cfb1_encrypt_case:ident,
        $cfb1_decrypt:literal => $cfb1_decrypt_case:ident, $cfb1_answer:literal,
        $cfb8_encrypt:literal => $cfb8_encrypt_case:ident,
        $cfb8_decrypt:literal => $cfb8_decrypt_case:ident, $cfb8_answer:literal,
        $cfb64_encrypt:literal => $cfb64_encrypt_case:ident,
        $cfb64_decrypt:literal => $cfb64_decrypt_case:ident, $cfb64_answer:literal
    ) => {
        #[cfg(tc_capability = $ctr)]
        #[test]
        fn $ctr_case() {
            let key = tiny_crypto_rust::des::$type::new(&$key).unwrap();
            let mut message = key.ctr(*b"test IV!");
            let mut data = *b"message in three parts!";
            message.apply_in_place(&mut data[..3]).unwrap();
            message.apply_in_place(&mut []).unwrap();
            message.apply_in_place(&mut data[3..]).unwrap();
            assert_eq!(data, hex($ctr_answer));

            let mut last_counter = key.ctr([0xff; 8]);
            let mut last = [0xa5; 9];
            assert_eq!(
                last_counter.apply_in_place(&mut last),
                Err(tiny_crypto_rust::Error::Limit)
            );
            assert_eq!(last, [0xa5; 9]);
            last_counter.apply_in_place(&mut last[..3]).unwrap();
            assert_eq!(
                last_counter.apply_in_place(&mut last[3..]),
                Err(tiny_crypto_rust::Error::Limit)
            );
            assert_eq!(&last[3..], &[0xa5; 6]);
            last_counter.apply_in_place(&mut last[3..8]).unwrap();
            last_counter.apply_in_place(&mut []).unwrap();
            assert_eq!(
                last_counter.apply_in_place(&mut last[8..]),
                Err(tiny_crypto_rust::Error::Limit)
            );
            assert_eq!(last[8], 0xa5);
        }

        #[cfg(tc_capability = $ofb)]
        #[test]
        fn $ofb_case() {
            let key = tiny_crypto_rust::des::$type::new(&$key).unwrap();
            let mut message = key.ofb(*b"test IV!");
            let original = *b"message in three parts!";
            let mut data = original;
            message.apply_in_place(&mut data[..5]).unwrap();
            message.apply_in_place(&mut data[5..]).unwrap();
            assert_eq!(data, hex($ofb_answer));
            key.ofb(*b"test IV!").apply_in_place(&mut data).unwrap();
            assert_eq!(data, original);
        }

        des_feedback_vector!(
            bits,
            $type,
            $key,
            $cfb1_encrypt,
            $cfb1_encrypt_case,
            cfb1_encryptor,
            [0xa5, 0x3c, 0xe5],
            hex($cfb1_answer)
        );
        des_feedback_vector!(
            bits,
            $type,
            $key,
            $cfb1_decrypt,
            $cfb1_decrypt_case,
            cfb1_decryptor,
            hex::<3>($cfb1_answer),
            [0xa5, 0x3c, 0xe5]
        );
        des_feedback_vector!(
            bytes,
            $type,
            $key,
            $cfb8_encrypt,
            $cfb8_encrypt_case,
            cfb8_encryptor,
            *b"message in three parts!",
            hex($cfb8_answer)
        );
        des_feedback_vector!(
            bytes,
            $type,
            $key,
            $cfb8_decrypt,
            $cfb8_decrypt_case,
            cfb8_decryptor,
            hex::<23>($cfb8_answer),
            *b"message in three parts!"
        );
        des_feedback_vector!(
            blocks,
            $type,
            $key,
            $cfb64_encrypt,
            $cfb64_encrypt_case,
            cfb64_encryptor,
            *b"message in three parts!",
            hex($cfb64_answer)
        );
        des_feedback_vector!(
            blocks,
            $type,
            $key,
            $cfb64_decrypt,
            $cfb64_decrypt_case,
            cfb64_decryptor,
            hex::<23>($cfb64_answer),
            *b"message in three parts!"
        );
    };
}

// Stream-mode vectors use OpenSSL ECB for the forward cipher and SP 800-38A
// feedback and counter rules. The CFB1 vector processes 21 packed bits.
des_stream_vectors!(
    Des, hex::<8>("0123456789abcdef"),
    "des-ctr" => des_ctr, "c946247584c0932e7e5bc157ee85c267c3c8005777617b",
    "des-ofb" => des_ofb, "c946247584c0932e7313de34161f791a3227f42ad70c1d",
    "des-cfb1-encrypt" => des_cfb1_encrypt,
    "des-cfb1-decrypt" => des_cfb1_decrypt, "406845",
    "des-cfb8-encrypt" => des_cfb8_encrypt,
    "des-cfb8-decrypt" => des_cfb8_decrypt, "c9e91f0b3c88e68ecd3e4407fd7181c8121b07233a643d",
    "des-cfb64-encrypt" => des_cfb64_encrypt,
    "des-cfb64-decrypt" => des_cfb64_decrypt, "c946247584c0932e428ad0e03ec51ec86f5a66073148b5"
);
des_stream_vectors!(
    Tdea2Key, hex::<16>("0123456789abcdef23456789abcdef01"),
    "tdea2-ctr" => tdea2_ctr, "97c794abde3d67e42590e392ea6a51deafd1026cc9e96a",
    "tdea2-ofb" => tdea2_ofb, "97c794abde3d67e436bf4d9754896442c5fd9156f0773d",
    "tdea2-cfb1-encrypt" => tdea2_cfb1_encrypt,
    "tdea2-cfb1-decrypt" => tdea2_cfb1_decrypt, "01e10d",
    "tdea2-cfb8-encrypt" => tdea2_cfb8_encrypt,
    "tdea2-cfb8-decrypt" => tdea2_cfb8_decrypt, "97955a1b4275d82ac854f3ad9338a00375dabf973be6e0",
    "tdea2-cfb64-encrypt" => tdea2_cfb64_encrypt,
    "tdea2-cfb64-decrypt" => tdea2_cfb64_decrypt, "97c794abde3d67e4766921b1151ed552df2df4a2318306"
);
des_stream_vectors!(
    Tdea3Key, hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"),
    "tdea3-ctr" => tdea3_ctr, "8a119f6ada10d8eb666dc4d295c91dbcf2c5ac60694db4",
    "tdea3-ofb" => tdea3_ofb, "8a119f6ada10d8eba7dded7f61de36669f9e72c2f92821",
    "tdea3-cfb1-encrypt" => tdea3_cfb1_encrypt,
    "tdea3-cfb1-decrypt" => tdea3_cfb1_decrypt, "2e599d",
    "tdea3-cfb8-encrypt" => tdea3_cfb8_encrypt,
    "tdea3-cfb8-decrypt" => tdea3_cfb8_decrypt, "8a948fe7b35fff16df97016d0b1d57d7ef0761144225d3",
    "tdea3-cfb64-encrypt" => tdea3_cfb64_encrypt,
    "tdea3-cfb64-decrypt" => tdea3_cfb64_decrypt, "8a119f6ada10d8ebc619031e797757d21276c1ef7fb401"
);

#[cfg(all(
    tc_capability = "des-ctr",
    tc_capability = "tdea2-ofb",
    tc_capability = "tdea3-cfb1-decrypt",
    tc_capability = "des-cfb8-encrypt",
    tc_capability = "tdea2-cfb64-decrypt",
    not(any(
        tc_capability = "tdea3-ctr",
        tc_capability = "tdea3-ofb",
        tc_capability = "tdea3-cfb8-encrypt",
        tc_capability = "tdea3-cfb64-decrypt"
    ))
))]
#[test]
fn des_stream_native_rejects_unselected_widths() {
    use tiny_crypto_c_sys as sys;

    #[repr(C)]
    struct Prepared {
        rows: [sys::TC_DES_round_key; 48],
        tag: u8,
    }
    // Both fields contain integer arrays or an integer.
    let mut key: Prepared = unsafe { core::mem::zeroed() };
    let storage = (&mut key as *mut Prepared).cast::<u8>();
    let capacity = core::mem::size_of_val(&key.rows) + 1;
    let bytes = hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123");
    let iv = [0x42; 8];
    let mut ctr = sys::tc_des_ctr_stream {
        counter: iv,
        keystream: [0; 8],
        used: 8,
        exhausted: 0,
    };
    let mut ofb = sys::tc_des_ofb_stream {
        feedback: iv,
        used: 8,
    };
    let mut cfb = sys::tc_des_cfb_stream { iv };
    let mut cfb64 = sys::tc_des_cfb64_stream { iv, finished: 0 };
    let mut data = [0x5a; 8];
    let schedule = || sys::TC_bytes {
        data: storage,
        length: capacity,
    };
    let output = |data: &mut [u8]| sys::TC_buffer {
        data: data.as_mut_ptr(),
        capacity: data.len(),
    };
    // The schedule and each state and output refer to distinct live objects.
    let results = unsafe {
        assert_eq!(
            sys::tc_des_binding_key_init(
                sys::TC_buffer {
                    data: storage,
                    capacity
                },
                sys::TC_bytes {
                    data: bytes.as_ptr(),
                    length: bytes.len()
                },
            ),
            sys::TC_result_TC_RESULT_OK
        );
        [
            sys::tc_des_binding_ctr_apply(schedule(), &mut ctr, output(&mut data)),
            sys::tc_des_binding_ofb_apply(schedule(), &mut ofb, output(&mut data)),
            sys::tc_des_binding_cfb8_encrypt(schedule(), &mut cfb, output(&mut data)),
            sys::tc_des_binding_cfb64_decrypt(schedule(), &mut cfb64, output(&mut data)),
        ]
    };
    assert_eq!(results, [sys::TC_result_TC_RESULT_UNSUPPORTED; 4]);
    assert_eq!(
        (ctr.counter, ctr.keystream, ctr.used, ctr.exhausted),
        (iv, [0; 8], 8, 0)
    );
    assert_eq!((ofb.feedback, ofb.used), (iv, 8));
    assert_eq!(cfb.iv, iv);
    assert_eq!((cfb64.iv, cfb64.finished), (iv, 0));
    assert_eq!(data, [0x5a; 8]);
}

macro_rules! iso9797_vector {
    ($variant:ident, $padding:ident, $key:expr, $message:expr, $answer:literal,
     $oneshot:literal => $oneshot_case:ident, $stream:literal => $stream_case:ident, $verify:literal => $verify_case:ident) => {
        #[cfg(tc_capability = $oneshot)]
        #[test]
        fn $oneshot_case() {
            use tiny_crypto_rust::{mac::iso9797::$variant::$padding as Mac, Error};

            let key = $key;
            let message = $message;
            let expected = hex::<8>($answer);
            assert_eq!(Mac::authenticate(&key, message), Ok(expected));
            let mut short = [0xa5; 8];
            Mac::authenticate_short_into(&key, message, &mut short[..4]).unwrap();
            assert_eq!(&short[..4], &expected[..4]);
            assert_eq!(&short[4..], &[0xa5; 4]);
            assert_eq!(
                Mac::authenticate_short_into(&key, message, &mut short),
                Err(Error::Argument)
            );
            assert_eq!(&short[4..], &[0xa5; 4]);
        }

        #[cfg(tc_capability = $stream)]
        #[test]
        fn $stream_case() {
            use tiny_crypto_rust::mac::iso9797::$variant::$padding as Mac;

            let key = $key;
            let message = $message;
            let expected = hex::<8>($answer);
            let mut mac = Mac::authenticator(&key).unwrap();
            mac.update(&message[..5]).unwrap();
            mac.update(&[]).unwrap();
            mac.update(&message[5..]).unwrap();
            assert_eq!(mac.finalize(), Ok(expected));
        }

        #[cfg(tc_capability = $verify)]
        #[test]
        fn $verify_case() {
            use tiny_crypto_rust::{mac::iso9797::$variant::$padding as Mac, Error};

            let key = $key;
            let message = $message;
            let mut expected = hex::<8>($answer);
            assert_eq!(Mac::verify(&key, message, &expected), Ok(()));
            assert_eq!(Mac::verify_short(&key, message, &expected[..7]), Ok(()));
            assert_eq!(
                Mac::verify_short(&key, message, &expected[..3]),
                Err(Error::Argument)
            );
            expected[0] ^= 1;
            assert_eq!(Mac::verify(&key, message, &expected), Err(Error::Invalid));
            assert_eq!(
                Mac::verify_short(&key, message, &expected[..7]),
                Err(Error::Invalid)
            );
        }
    };
}

// OpenSSL CBC and ECB with the ISO 9797 padding and output transforms.
iso9797_vector!(
    alg1_tdea2, NoPadding, hex::<16>("0123456789abcdef23456789abcdef01"), b"ISO9797 vectors!", "f5938f6c77cd1b92",
    "iso9797-alg1-tdea2-aligned-generate-oneshot" => iso9797_alg1_tdea2_aligned_generate_oneshot,
    "iso9797-alg1-tdea2-aligned-generate-stream" => iso9797_alg1_tdea2_aligned_generate_stream,
    "iso9797-alg1-tdea2-aligned-verify" => iso9797_alg1_tdea2_aligned_verify
);
iso9797_vector!(
    alg1_tdea2, Method1, hex::<16>("0123456789abcdef23456789abcdef01"), &b"ISO9797 vectors!"[..13], "7786177cb4830457",
    "iso9797-alg1-tdea2-method1-generate-oneshot" => iso9797_alg1_tdea2_method1_generate_oneshot,
    "iso9797-alg1-tdea2-method1-generate-stream" => iso9797_alg1_tdea2_method1_generate_stream,
    "iso9797-alg1-tdea2-method1-verify" => iso9797_alg1_tdea2_method1_verify
);
iso9797_vector!(
    alg1_tdea2, Method2, hex::<16>("0123456789abcdef23456789abcdef01"), &b"ISO9797 vectors!"[..13], "f738d770a7a88a58",
    "iso9797-alg1-tdea2-method2-generate-oneshot" => iso9797_alg1_tdea2_method2_generate_oneshot,
    "iso9797-alg1-tdea2-method2-generate-stream" => iso9797_alg1_tdea2_method2_generate_stream,
    "iso9797-alg1-tdea2-method2-verify" => iso9797_alg1_tdea2_method2_verify
);
iso9797_vector!(
    alg1_tdea3, NoPadding, hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"), b"ISO9797 vectors!", "7567bad03445bb4a",
    "iso9797-alg1-tdea3-aligned-generate-oneshot" => iso9797_alg1_tdea3_aligned_generate_oneshot,
    "iso9797-alg1-tdea3-aligned-generate-stream" => iso9797_alg1_tdea3_aligned_generate_stream,
    "iso9797-alg1-tdea3-aligned-verify" => iso9797_alg1_tdea3_aligned_verify
);
iso9797_vector!(
    alg1_tdea3, Method1, hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"), &b"ISO9797 vectors!"[..13], "32d6209048cc6087",
    "iso9797-alg1-tdea3-method1-generate-oneshot" => iso9797_alg1_tdea3_method1_generate_oneshot,
    "iso9797-alg1-tdea3-method1-generate-stream" => iso9797_alg1_tdea3_method1_generate_stream,
    "iso9797-alg1-tdea3-method1-verify" => iso9797_alg1_tdea3_method1_verify
);
iso9797_vector!(
    alg1_tdea3, Method2, hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"), &b"ISO9797 vectors!"[..13], "d609499e8b0b8579",
    "iso9797-alg1-tdea3-method2-generate-oneshot" => iso9797_alg1_tdea3_method2_generate_oneshot,
    "iso9797-alg1-tdea3-method2-generate-stream" => iso9797_alg1_tdea3_method2_generate_stream,
    "iso9797-alg1-tdea3-method2-verify" => iso9797_alg1_tdea3_method2_verify
);
iso9797_vector!(
    alg3_tdea2, NoPadding, hex::<16>("0123456789abcdef23456789abcdef01"), b"ISO9797 vectors!", "3b28616a3ebec93e",
    "iso9797-alg3-tdea2-aligned-generate-oneshot" => iso9797_alg3_tdea2_aligned_generate_oneshot,
    "iso9797-alg3-tdea2-aligned-generate-stream" => iso9797_alg3_tdea2_aligned_generate_stream,
    "iso9797-alg3-tdea2-aligned-verify" => iso9797_alg3_tdea2_aligned_verify
);
iso9797_vector!(
    alg3_tdea2, Method1, hex::<16>("0123456789abcdef23456789abcdef01"), &b"ISO9797 vectors!"[..13], "d147b1c89bacce35",
    "iso9797-alg3-tdea2-method1-generate-oneshot" => iso9797_alg3_tdea2_method1_generate_oneshot,
    "iso9797-alg3-tdea2-method1-generate-stream" => iso9797_alg3_tdea2_method1_generate_stream,
    "iso9797-alg3-tdea2-method1-verify" => iso9797_alg3_tdea2_method1_verify
);
iso9797_vector!(
    alg3_tdea2, Method2, hex::<16>("0123456789abcdef23456789abcdef01"), &b"ISO9797 vectors!"[..13], "36b29671853e252d",
    "iso9797-alg3-tdea2-method2-generate-oneshot" => iso9797_alg3_tdea2_method2_generate_oneshot,
    "iso9797-alg3-tdea2-method2-generate-stream" => iso9797_alg3_tdea2_method2_generate_stream,
    "iso9797-alg3-tdea2-method2-verify" => iso9797_alg3_tdea2_method2_verify
);
iso9797_vector!(
    alg3_tdea3, NoPadding, hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"), b"ISO9797 vectors!", "cac700c538ae2ff4",
    "iso9797-alg3-tdea3-aligned-generate-oneshot" => iso9797_alg3_tdea3_aligned_generate_oneshot,
    "iso9797-alg3-tdea3-aligned-generate-stream" => iso9797_alg3_tdea3_aligned_generate_stream,
    "iso9797-alg3-tdea3-aligned-verify" => iso9797_alg3_tdea3_aligned_verify
);
iso9797_vector!(
    alg3_tdea3, Method1, hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"), &b"ISO9797 vectors!"[..13], "be23ad2772c8905b",
    "iso9797-alg3-tdea3-method1-generate-oneshot" => iso9797_alg3_tdea3_method1_generate_oneshot,
    "iso9797-alg3-tdea3-method1-generate-stream" => iso9797_alg3_tdea3_method1_generate_stream,
    "iso9797-alg3-tdea3-method1-verify" => iso9797_alg3_tdea3_method1_verify
);
iso9797_vector!(
    alg3_tdea3, Method2, hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123"), &b"ISO9797 vectors!"[..13], "c49de2c43881b014",
    "iso9797-alg3-tdea3-method2-generate-oneshot" => iso9797_alg3_tdea3_method2_generate_oneshot,
    "iso9797-alg3-tdea3-method2-generate-stream" => iso9797_alg3_tdea3_method2_generate_stream,
    "iso9797-alg3-tdea3-method2-verify" => iso9797_alg3_tdea3_method2_verify
);

#[cfg(all(
    tc_capability = "iso9797-alg3-tdea2-method2-generate-oneshot",
    tc_capability = "iso9797-alg3-tdea2-method1-verify",
    tc_capability = "iso9797-alg1-tdea3-aligned-verify",
    not(any(
        tc_capability = "iso9797-alg3-tdea2-method1-generate-oneshot",
        tc_capability = "iso9797-alg3-tdea2-method2-verify",
        tc_capability = "iso9797-alg1-tdea2-aligned-verify",
        tc_capability = "iso9797-alg3-tdea3-method2-generate-oneshot"
    ))
))]
#[test]
fn iso9797_native_rejects_unselected_combinations() {
    use tiny_crypto_c_sys as sys;

    let span = |bytes: &[u8]| sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    };
    let buffer = |tag: &mut [u8]| sys::TC_buffer {
        data: tag.as_mut_ptr(),
        capacity: tag.len(),
    };
    let key = hex::<24>("0123456789abcdef23456789abcdef01456789abcdef0123");
    let message = span(b"ISO9797 vectors!");
    let mut out = [0x5a; 8];
    // The spans borrow live bytes and output is disjoint.
    let results = unsafe {
        [
            sys::TC_DES_ISO9797_MAC(
                sys::TC_DES_ISO9797_algorithm_TC_DES_ISO9797_ALG3,
                sys::TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD1,
                span(&key[..16]),
                span(b"message"),
                buffer(&mut out),
            ),
            sys::TC_DES_ISO9797_MAC(
                sys::TC_DES_ISO9797_algorithm_TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
                sys::TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD2,
                span(&key),
                span(b"message"),
                buffer(&mut out),
            ),
            sys::TC_DES_ISO9797_verify(
                sys::TC_DES_ISO9797_algorithm_TC_DES_ISO9797_ALG3,
                sys::TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD2,
                span(&key[..16]),
                span(b"message"),
                span(&out),
            ),
            sys::TC_DES_ISO9797_verify(
                sys::TC_DES_ISO9797_algorithm_TC_DES_ISO9797_ALG1,
                sys::TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD_NONE,
                span(&key[..16]),
                message,
                span(&out),
            ),
        ]
    };
    assert!(results
        .into_iter()
        .all(|status| status != sys::TC_result_TC_RESULT_OK
            && status != sys::TC_result_TC_RESULT_INVALID));
    assert_eq!(out, [0x5a; 8]);
}
