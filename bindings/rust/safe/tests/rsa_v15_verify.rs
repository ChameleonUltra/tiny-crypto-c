// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_rsa_verify_v15)]

use tiny_crypto_rust::{rsa::WorkBudget, Error};

#[path = "support/rsa_v15.rs"]
mod fixture;
use fixture::vector;

macro_rules! verify_cases {
    ($bits:literal, $module:ident, $n:literal; $(($name:ident, $digest:ident, $h:literal,
      $hash:literal, $ordinary:literal, $prepared:literal)),+ $(,)?) => {$(
        #[cfg(any(tc_capability = $ordinary, tc_capability = $prepared))]
        mod $name {
            use super::{vector, Error, WorkBudget};
            use tiny_crypto_rust::rsa::$module::{pkcs1v15::$digest, PublicKey};

            #[cfg(tc_capability = $ordinary)]
            #[test]
            fn one_shot() {
                let (modulus, exponent, mut digest, signature) = vector::<$n, $h>($bits, $hash);
                let key = PublicKey::from_components(&modulus, &exponent).unwrap();
                let mut scratch = [0; $digest::verify_workspace_words()];
                let required = $digest::verify_work(&key);
                let mut budget = WorkBudget::new(required - 1);
                assert_eq!($digest::verify(&key, &digest, &signature, &mut scratch, &mut budget), Err(Error::Limit));
                assert_eq!(budget.remaining(), required - 1);
                let mut budget = WorkBudget::new(required);
                $digest::verify(&key, &digest, &signature, &mut scratch, &mut budget).unwrap();
                assert_eq!(budget.remaining(), 0);
                assert!(scratch.iter().all(|&word| word == 0));
                digest[0] ^= 1;
                let mut budget = WorkBudget::new(required);
                assert_eq!($digest::verify(&key, &digest, &signature, &mut scratch, &mut budget), Err(Error::Invalid));
            }

            #[cfg(tc_capability = $prepared)]
            #[test]
            fn prepared() {
                use tiny_crypto_rust::rsa::$module::PreparedPublicKey;

                let (modulus, exponent, mut digest, signature) = vector::<$n, $h>($bits, $hash);
                let key = PublicKey::from_components(&modulus, &exponent).unwrap();
                let mut scratch = [0; $digest::verify_workspace_words()];
                let mut cache = [0; PreparedPublicKey::cache_words()];
                let mut budget = WorkBudget::new(PreparedPublicKey::prepare_work() - 1);
                assert!(matches!(
                    PreparedPublicKey::prepare(&key, &mut cache, &mut scratch, &mut budget),
                    Err(Error::Limit)
                ));

                let mut budget = WorkBudget::new(PreparedPublicKey::prepare_work());
                let mut prepare_scratch = [0; PreparedPublicKey::prepare_workspace_words()];
                let short_cache = cache.len() - 1;
                let short_scratch = prepare_scratch.len() - 1;
                assert!(matches!(
                    PreparedPublicKey::prepare(&key, &mut cache[..short_cache], &mut prepare_scratch, &mut budget),
                    Err(Error::Limit)
                ));
                assert!(matches!(
                    PreparedPublicKey::prepare(&key, &mut cache, &mut prepare_scratch[..short_scratch], &mut budget),
                    Err(Error::Limit)
                ));
                assert_eq!(budget.remaining(), PreparedPublicKey::prepare_work());
                let prepared = PreparedPublicKey::prepare(&key, &mut cache, &mut prepare_scratch, &mut budget).unwrap();
                assert_eq!(budget.remaining(), 0);
                let required = $digest::verify_prepared_work(&prepared);
                assert_eq!(required, prepared.public_work() + $n);
                #[cfg(tc_capability = $ordinary)]
                assert!(required < $digest::verify_work(&key));
                let mut budget = WorkBudget::new(required);
                $digest::verify_prepared(&prepared, &digest, &signature, &mut scratch, &mut budget).unwrap();
                assert_eq!(budget.remaining(), 0);
                assert!(scratch.iter().all(|&word| word == 0));
                digest[0] ^= 1;
                let mut budget = WorkBudget::new(required);
                assert_eq!($digest::verify_prepared(&prepared, &digest, &signature, &mut scratch, &mut budget), Err(Error::Invalid));
                drop(prepared);
                assert!(cache.iter().any(|&word| word != 0));
            }
        }
    )+};
}

verify_cases!("1024", rsa1024, 128;
    (rsa1024_sha1, Sha1, 20, "sha1", "rsa1024-pkcs1v15-verify-sha1", "rsa1024-pkcs1v15-verify-prepared-sha1"),
    (rsa1024_sha224, Sha224, 28, "sha224", "rsa1024-pkcs1v15-verify-sha224", "rsa1024-pkcs1v15-verify-prepared-sha224"),
    (rsa1024_sha256, Sha256, 32, "sha256", "rsa1024-pkcs1v15-verify-sha256", "rsa1024-pkcs1v15-verify-prepared-sha256"),
    (rsa1024_sha384, Sha384, 48, "sha384", "rsa1024-pkcs1v15-verify-sha384", "rsa1024-pkcs1v15-verify-prepared-sha384"),
    (rsa1024_sha512, Sha512, 64, "sha512", "rsa1024-pkcs1v15-verify-sha512", "rsa1024-pkcs1v15-verify-prepared-sha512"),
);

verify_cases!("2048", rsa2048, 256;
    (rsa2048_sha1, Sha1, 20, "sha1", "rsa2048-pkcs1v15-verify-sha1", "rsa2048-pkcs1v15-verify-prepared-sha1"),
    (rsa2048_sha224, Sha224, 28, "sha224", "rsa2048-pkcs1v15-verify-sha224", "rsa2048-pkcs1v15-verify-prepared-sha224"),
    (rsa2048_sha256, Sha256, 32, "sha256", "rsa2048-pkcs1v15-verify-sha256", "rsa2048-pkcs1v15-verify-prepared-sha256"),
    (rsa2048_sha384, Sha384, 48, "sha384", "rsa2048-pkcs1v15-verify-sha384", "rsa2048-pkcs1v15-verify-prepared-sha384"),
    (rsa2048_sha512, Sha512, 64, "sha512", "rsa2048-pkcs1v15-verify-sha512", "rsa2048-pkcs1v15-verify-prepared-sha512"),
);

verify_cases!("3072", rsa3072, 384;
    (rsa3072_sha1, Sha1, 20, "sha1", "rsa3072-pkcs1v15-verify-sha1", "rsa3072-pkcs1v15-verify-prepared-sha1"),
    (rsa3072_sha224, Sha224, 28, "sha224", "rsa3072-pkcs1v15-verify-sha224", "rsa3072-pkcs1v15-verify-prepared-sha224"),
    (rsa3072_sha256, Sha256, 32, "sha256", "rsa3072-pkcs1v15-verify-sha256", "rsa3072-pkcs1v15-verify-prepared-sha256"),
    (rsa3072_sha384, Sha384, 48, "sha384", "rsa3072-pkcs1v15-verify-sha384", "rsa3072-pkcs1v15-verify-prepared-sha384"),
    (rsa3072_sha512, Sha512, 64, "sha512", "rsa3072-pkcs1v15-verify-sha512", "rsa3072-pkcs1v15-verify-prepared-sha512"),
);

verify_cases!("4096", rsa4096, 512;
    (rsa4096_sha1, Sha1, 20, "sha1", "rsa4096-pkcs1v15-verify-sha1", "rsa4096-pkcs1v15-verify-prepared-sha1"),
    (rsa4096_sha224, Sha224, 28, "sha224", "rsa4096-pkcs1v15-verify-sha224", "rsa4096-pkcs1v15-verify-prepared-sha224"),
    (rsa4096_sha256, Sha256, 32, "sha256", "rsa4096-pkcs1v15-verify-sha256", "rsa4096-pkcs1v15-verify-prepared-sha256"),
    (rsa4096_sha384, Sha384, 48, "sha384", "rsa4096-pkcs1v15-verify-sha384", "rsa4096-pkcs1v15-verify-prepared-sha384"),
    (rsa4096_sha512, Sha512, 64, "sha512", "rsa4096-pkcs1v15-verify-sha512", "rsa4096-pkcs1v15-verify-prepared-sha512"),
);

#[cfg(all(
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "rsa3072-pkcs1v15-verify-prepared-sha384",
    not(tc_capability = "rsa3072-pkcs1v15-verify-sha384"),
    not(tc_capability = "rsa3072-pkcs1v15-verify-prepared-sha256"),
))]
#[test]
fn unselected_width_digest_and_cache_combinations_fail_before_work() {
    use tiny_crypto_c_sys as sys;

    fn span(bytes: &[u8]) -> sys::TC_bytes {
        sys::TC_bytes {
            data: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    let (modulus, exponent, digest, signature) = vector::<384, 48>("3072", "sha384");
    let key = sys::TC_RSA_public_key {
        modulus: span(&modulus),
        exponent: span(&exponent),
    };
    let mut budget = sys::TC_work_budget {
        remaining: u32::MAX,
    };
    let mut scratch = [0; 2048];
    let workspace = sys::TC_RSA_workspace {
        words: scratch.as_mut_ptr(),
        capacity: scratch.len(),
    };
    let options = sys::TC_RSA_v15_options {
        hash: sys::TC_hash_algorithm_TC_HASH_SHA384,
    };
    let result = unsafe {
        sys::TC_RSA_verify_v15_digest(
            &key,
            &options,
            span(&digest),
            span(&signature),
            &workspace,
            &mut budget,
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(budget.remaining, u32::MAX);

    let mut prepared = core::mem::MaybeUninit::zeroed();
    let mut cache = [0; 384 / core::mem::size_of::<sys::TC_RSA_word>()];
    let storage = sys::TC_RSA_workspace {
        words: cache.as_mut_ptr(),
        capacity: cache.len(),
    };
    let result = unsafe {
        sys::TC_RSA_prepare_public_key(
            prepared.as_mut_ptr(),
            &key,
            &storage,
            &workspace,
            &mut budget,
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_OK);
    let mut budget = sys::TC_work_budget {
        remaining: u32::MAX,
    };
    let options = sys::TC_RSA_v15_options {
        hash: sys::TC_hash_algorithm_TC_HASH_SHA256,
    };
    let result = unsafe {
        sys::TC_RSA_verify_v15_prepared(
            prepared.as_ptr(),
            &options,
            span(&digest[..32]),
            span(&signature),
            &workspace,
            &mut budget,
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(budget.remaining, u32::MAX);
    unsafe { sys::TC_RSA_prepared_public_key_clear(prepared.as_mut_ptr()) };
}
