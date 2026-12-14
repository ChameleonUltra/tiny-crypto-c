// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_rsa_verify_pss, tc_rsa_prepare_pss))]

use tiny_crypto_rust::{
    rsa::{pss::*, WorkBudget, WorkspaceWord},
    Error,
};

#[path = "support/rsa_padding.rs"]
mod fixture;

const VECTORS: &str = include_str!("rsa_pss_verify.vectors");

#[path = "support/rsa_components.rs"]
mod key_fixture;

fn public_components<const N: usize>() -> ([u8; N], Vec<u8>) {
    let width = (8 * N).to_string();
    let mut fields = key_fixture::components(&width);
    let modulus = fields.next().unwrap().try_into().unwrap();
    let exponent = fields.next().unwrap();
    (modulus, exponent)
}

// The fixture uses digest bytes 0..H and a 32-byte salt.
fn exercise<const N: usize, const H: usize>(
    signature: &[u8; N],
    words: usize,
    required: u32,
    mut verify: impl FnMut(
        &[u8; H],
        &[u8; N],
        usize,
        &mut [WorkspaceWord],
        &mut WorkBudget,
    ) -> Result<(), Error>,
) {
    let mut digest = core::array::from_fn(|i| i as u8);
    let mut scratch = vec![0x5a; words];

    let mut budget = WorkBudget::new(required - 1);
    assert_eq!(
        verify(&digest, signature, 32, &mut scratch, &mut budget),
        Err(Error::Limit)
    );
    assert_eq!(budget.remaining(), required - 1);
    assert!(scratch.iter().all(|&word| word == 0x5a));

    let mut budget = WorkBudget::new(required);
    assert_eq!(
        verify(
            &digest,
            signature,
            32,
            &mut scratch[..words - 1],
            &mut budget
        ),
        Err(Error::Limit)
    );
    assert_eq!(budget.remaining(), required);
    assert!(scratch.iter().all(|&word| word == 0x5a));

    verify(&digest, signature, 32, &mut scratch, &mut budget).unwrap();
    assert_eq!(budget.remaining(), 0);
    assert!(scratch.iter().all(|&word| word == 0));

    let mut budget = WorkBudget::new(u32::MAX);
    assert_eq!(
        verify(&digest, signature, 31, &mut scratch, &mut budget),
        Err(Error::Invalid)
    );
    digest[0] ^= 1;
    let mut budget = WorkBudget::new(required);
    assert_eq!(
        verify(&digest, signature, 32, &mut scratch, &mut budget),
        Err(Error::Invalid)
    );
    assert!(scratch.iter().all(|&word| word == 0));
}

macro_rules! verification_case {
    (verify, $module:ident, $width:ident, $hash:ident, $bytes:ident, $mgf:ident) => {
        #[test]
        fn one_shot() {
            use super::*;

            const WIDTH: usize = sys::$width as usize;
            type Verifier = Pss<WIDTH, $hash, $mgf>;
            use tiny_crypto_rust::rsa::$module::PublicKey;
            let (n, e) = public_components::<WIDTH>();
            let key = PublicKey::from_components(&n, &e).unwrap();
            let signature = fixture::vector::<WIDTH>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise::<WIDTH, { sys::$bytes as usize }>(
                &signature,
                Verifier::verify_workspace_words(),
                Verifier::verify_work(&key, 32).unwrap(),
                |digest, signature, salt, scratch, work| {
                    Verifier::verify(&key, digest, signature, salt, scratch, work)
                },
            );
        }
    };
    (verify_prepared, $module:ident, $width:ident, $hash:ident, $bytes:ident, $mgf:ident) => {
        #[test]
        fn prepared() {
            use super::*;

            const WIDTH: usize = sys::$width as usize;
            type Verifier = Pss<WIDTH, $hash, $mgf>;
            use tiny_crypto_rust::rsa::$module::{PreparedPublicKey, PublicKey};
            let (n, e) = public_components::<WIDTH>();
            let key = PublicKey::from_components(&n, &e).unwrap();
            let mut cache = [0; PreparedPublicKey::cache_words()];
            let mut scratch = [0; PreparedPublicKey::prepare_workspace_words()];
            let mut work = WorkBudget::new(PreparedPublicKey::prepare_work());
            let prepared =
                PreparedPublicKey::prepare(&key, &mut cache, &mut scratch, &mut work).unwrap();
            assert_eq!(work.remaining(), 0);
            assert_eq!(prepared.public_work(), 16 * e.len() as u32 + 4);
            let signature = fixture::vector::<WIDTH>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise::<WIDTH, { sys::$bytes as usize }>(
                &signature,
                Verifier::verify_prepared_workspace_words(),
                Verifier::verify_prepared_work(&prepared, 32).unwrap(),
                |digest, signature, salt, scratch, work| {
                    Verifier::verify_prepared(&prepared, digest, signature, salt, scratch, work)
                },
            );
        }
    };
    ($operation:ident, $module:ident, $width:ident, $hash:ident, $bytes:ident, $mgf:ident) => {};
}

macro_rules! pss_profiles {
    ($(($test:ident, $module:ident, $width:ident, $hash:ident, $bytes:ident, $mgf:ident,
      $words:ident, [$($operation:ident),+], [$($sign_words:ident)?])),+ $(,)?) => {
        $(
            mod $test {
                $(verification_case!($operation, $module, $width, $hash, $bytes, $mgf);)+
            }
        )+
        const SELECTED: &[(usize, &str, &str, &[&str])] =
            &[$((sys::$width as usize, stringify!($hash), stringify!($mgf), &[$(stringify!($operation)),+])),+];
    };
}

include!(concat!(env!("OUT_DIR"), "/pss_profiles.rs"));

use tiny_crypto_c_sys as sys;

fn span(bytes: &[u8]) -> sys::TC_bytes {
    sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}

fn verify_omitted_pairs(
    width: usize,
    operation: &str,
    mut verify: impl FnMut(
        &sys::TC_RSA_pss_options,
        sys::TC_bytes,
        sys::TC_bytes,
        &mut sys::TC_work_budget,
    ) -> sys::TC_RSA_result,
) {
    let signature = [0; 512];
    for (hash_name, hash, digest_bytes) in fixture::HASHES {
        for (mgf_name, mgf_hash, _) in fixture::HASHES {
            if SELECTED.iter().any(|&(size, message, mgf, operations)| {
                (size, message, mgf) == (width, hash_name, mgf_name)
                    && operations.contains(&operation)
            }) {
                continue;
            }
            let mut work = sys::TC_work_budget {
                remaining: u32::MAX,
            };
            let options = sys::TC_RSA_pss_options {
                hash,
                mgf_hash,
                salt_length: 32,
            };
            let result = verify(
                &options,
                span(&[0; 64][..digest_bytes]),
                span(&signature[..width]),
                &mut work,
            );
            assert_eq!(
                result,
                sys::TC_result_TC_RESULT_UNSUPPORTED,
                "{operation}: RSA-{} {hash_name} MGF1 {mgf_name}",
                8 * width
            );
            assert_eq!(work.remaining, u32::MAX);
        }
    }
}

#[cfg(tc_rsa_verify_pss)]
fn rejects_unselected_one_shot<const N: usize>() {
    let (n, e) = public_components::<N>();
    let key = sys::TC_RSA_public_key {
        modulus: span(&n),
        exponent: span(&e),
    };
    let mut scratch = [0x5a; 4096];
    let workspace = sys::TC_RSA_workspace {
        words: scratch.as_mut_ptr(),
        capacity: scratch.len(),
    };
    verify_omitted_pairs(N, "verify", |options, digest, signature, work| unsafe {
        sys::TC_RSA_verify_pss_digest(&key, options, digest, signature, &workspace, work)
    });
    assert!(scratch.iter().all(|&word| word == 0x5a));
}

#[cfg(tc_rsa_prepare_pss)]
fn rejects_unselected_prepared<const N: usize>() {
    let (n, e) = public_components::<N>();
    let key = sys::TC_RSA_public_key {
        modulus: span(&n),
        exponent: span(&e),
    };
    let mut cache = [0; 512];
    let cache_view = sys::TC_RSA_workspace {
        words: cache.as_mut_ptr(),
        capacity: cache.len(),
    };
    let mut scratch = [0; 4096];
    let workspace = sys::TC_RSA_workspace {
        words: scratch.as_mut_ptr(),
        capacity: scratch.len(),
    };
    let mut setup = core::mem::MaybeUninit::zeroed();
    let mut work = sys::TC_work_budget {
        remaining: u32::MAX,
    };
    assert_eq!(
        unsafe {
            sys::TC_RSA_prepare_public_key(
                setup.as_mut_ptr(),
                &key,
                &cache_view,
                &workspace,
                &mut work,
            )
        },
        sys::TC_result_TC_RESULT_OK,
    );
    let mut setup = unsafe { setup.assume_init() };
    scratch.fill(0x5a);
    let workspace = sys::TC_RSA_workspace {
        words: scratch.as_mut_ptr(),
        capacity: scratch.len(),
    };
    verify_omitted_pairs(
        N,
        "verify_prepared",
        |options, digest, signature, work| unsafe {
            sys::TC_RSA_verify_pss_prepared(&setup, options, digest, signature, &workspace, work)
        },
    );
    unsafe { sys::TC_RSA_prepared_public_key_clear(&mut setup) };
    assert!(scratch.iter().all(|&word| word == 0x5a));
}

#[test]
fn rejects_omitted_verification_pairs() {
    #[cfg(tc_rsa_verify_pss)]
    {
        rejects_unselected_one_shot::<128>();
        rejects_unselected_one_shot::<256>();
        rejects_unselected_one_shot::<384>();
        rejects_unselected_one_shot::<512>();
    }

    #[cfg(tc_rsa_pss_prepared = "1024")]
    rejects_unselected_prepared::<128>();
    #[cfg(tc_rsa_pss_prepared = "2048")]
    rejects_unselected_prepared::<256>();
    #[cfg(tc_rsa_pss_prepared = "3072")]
    rejects_unselected_prepared::<384>();
    #[cfg(tc_rsa_pss_prepared = "4096")]
    rejects_unselected_prepared::<512>();
}
