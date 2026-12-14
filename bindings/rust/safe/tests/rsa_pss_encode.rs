// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_rsa_encode_pss)]

use tiny_crypto_c_sys as sys;
use tiny_crypto_rust::{rsa::pss::*, rsa::WorkBudget, Error};

#[path = "support/rsa_padding.rs"]
mod fixture;

const VECTORS: &str = include_str!("rsa_pss_encode.vectors");

macro_rules! pss_encoder {
    ($test:ident, $bytes:ident, $hash:ident, $digest_bytes:ident, $mgf:ident) => {
        #[test]
        fn $test() {
            const WIDTH: usize = sys::$bytes as usize;
            type Encoder = Pss<WIDTH, $hash, $mgf>;
            let digest: [u8; sys::$digest_bytes as usize] = core::array::from_fn(|i| i as u8);
            let salt: [u8; 32] = core::array::from_fn(|i| i as u8 + 41);
            let mut output = [0x5a; WIDTH];
            let required = Encoder::encode_work(salt.len()).unwrap();
            let mut work = WorkBudget::new(required - 1);
            assert_eq!(
                Encoder::encode(&digest, &salt, &mut output, &mut work),
                Err(Error::Limit)
            );
            assert_eq!(work.remaining(), required - 1);
            assert_eq!(output, [0x5a; WIDTH]);

            let mut work = WorkBudget::new(required);
            Encoder::encode(&digest, &salt, &mut output, &mut work).unwrap();
            assert_eq!(work.remaining(), 0);
            assert_eq!(
                output,
                fixture::vector::<WIDTH>(VECTORS, stringify!($hash), stringify!($mgf),)
            );

            let excessive_salt = [1; Encoder::MAX_SALT_BYTES + 1];
            let mut work = WorkBudget::new(u32::MAX);
            let mut output = [0x5a; WIDTH];
            assert_eq!(
                Encoder::encode_work(excessive_salt.len()),
                Err(Error::Invalid)
            );
            assert_eq!(
                Encoder::encode(&digest, &excessive_salt, &mut output, &mut work),
                Err(Error::Invalid)
            );
            assert_eq!(work.remaining(), u32::MAX);
            assert_eq!(output, [0x5a; WIDTH]);

            for salt in [&[][..], &excessive_salt[..Encoder::MAX_SALT_BYTES]] {
                let mut work = WorkBudget::new(Encoder::encode_work(salt.len()).unwrap());
                Encoder::encode(&digest, salt, &mut output, &mut work).unwrap();
                assert_eq!(work.remaining(), 0);
                assert_eq!(output[0] & 0x80, 0);
                assert_eq!(output[WIDTH - 1], 0xbc);
            }
        }
    };
}

macro_rules! encode_case {
    (encode, $test:ident, $bytes:ident, $hash:ident, $digest_bytes:ident, $mgf:ident) => {
        pss_encoder!($test, $bytes, $hash, $digest_bytes, $mgf);
    };
    ($operation:ident, $test:ident, $bytes:ident, $hash:ident, $digest_bytes:ident, $mgf:ident) => {};
}

macro_rules! pss_profiles {
    ($(($test:ident, $module:ident, $bytes:ident, $hash:ident, $digest_bytes:ident, $mgf:ident,
       $words:ident, [$($operation:ident),+], [$($sign_words:ident)?])),+ $(,)?) => {
        $($(encode_case!($operation, $test, $bytes, $hash, $digest_bytes, $mgf);)+)+
        const SELECTED: &[(usize, &str, &str, &[&str])] =
            &[$((sys::$bytes as usize, stringify!($hash), stringify!($mgf), &[$(stringify!($operation)),+])),+];
    };
}

include!(concat!(env!("OUT_DIR"), "/pss_profiles.rs"));

#[test]
fn rejects_every_omitted_width_and_hash_pair() {
    fn span(bytes: &[u8]) -> sys::TC_bytes {
        sys::TC_bytes {
            data: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    for width in [128, 256, 384, 512] {
        for (message_name, hash, digest_bytes) in fixture::HASHES {
            for (mgf_name, mgf_hash, _) in fixture::HASHES {
                let operations = SELECTED
                    .iter()
                    .find_map(|&(size, message, mgf, operations)| {
                        (size == width && message == message_name && mgf == mgf_name)
                            .then_some(operations)
                    });
                if operations.is_some_and(|operations| operations.contains(&"encode")) {
                    continue;
                }
                let options = sys::TC_RSA_pss_options {
                    hash,
                    mgf_hash,
                    salt_length: 0,
                };
                let mut output = [0x5a; 512];
                let mut work = sys::TC_work_budget {
                    remaining: u32::MAX,
                };
                if operations.is_none() {
                    assert_eq!(unsafe { sys::TC_RSA_encode_pss_work(&options, width) }, 0);
                }
                let result = unsafe {
                    sys::TC_RSA_encode_pss_digest(
                        &options,
                        span(&[0; 64][..digest_bytes]),
                        span(&[]),
                        sys::TC_buffer {
                            data: output.as_mut_ptr(),
                            capacity: width,
                        },
                        &mut work,
                    )
                };
                assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
                assert_eq!(work.remaining, u32::MAX);
                assert_eq!(output, [0x5a; 512]);
            }
        }
    }
}
