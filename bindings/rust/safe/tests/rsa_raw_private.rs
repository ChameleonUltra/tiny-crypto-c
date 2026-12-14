// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_rsa_raw_private)]

use core::num::NonZeroUsize;
use tiny_crypto_rust::{rsa::WorkBudget, Entropy, EntropyError, Error};

fn vector<const N: usize>(bits: &str) -> ([u8; N], Vec<u8>, Vec<u8>, [u8; N]) {
    let mut fields = include_str!("rsa_raw_private.vectors")
        .lines()
        .filter_map(|line| line.strip_prefix(bits)?.strip_prefix(' '))
        .next()
        .unwrap()
        .split_whitespace();

    let mut read = || -> Vec<u8> {
        fields
            .next()
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    (
        read().try_into().unwrap(),
        read(),
        read(),
        read().try_into().unwrap(),
    )
}

#[derive(Default)]
struct BlindingFixture {
    calls: usize,
    reject_first: bool,
    fail: bool,
}

impl Entropy for BlindingFixture {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        self.calls += 1;
        if self.fail {
            return Err(EntropyError);
        }
        bytes.fill(0);
        if !self.reject_first || self.calls > 1 {
            *bytes.last_mut().unwrap() = 2;
        }
        Ok(())
    }
}

macro_rules! raw_private_case {
    ($feature:literal, $module:ident, $bits:literal, $n:literal) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $module() {
            use tiny_crypto_rust::rsa::$module::RawPrivateKey;

            let (modulus, exponent, private, input) = vector::<$n>($bits);
            let key = RawPrivateKey::from_components(&modulus, &exponent, &private).unwrap();
            let mut scratch = [0; RawPrivateKey::raw_workspace_words()];
            let attempts = NonZeroUsize::new(2).unwrap();
            let total = key.raw_work(attempts).unwrap();
            let mut budget = WorkBudget::new(total - 1);
            let mut output = [0x55; $n];
            let mut entropy = BlindingFixture {
                reject_first: true,
                ..Default::default()
            };

            assert_eq!(
                key.apply_raw(
                    &input,
                    &mut output,
                    &mut scratch,
                    &mut budget,
                    attempts,
                    &mut entropy
                ),
                Err(Error::Limit)
            );
            assert_eq!(output, [0x55; $n]);
            assert_eq!(entropy.calls, 0);
            assert_eq!(budget.remaining(), total - 1);

            let mut budget = WorkBudget::new(total);
            let short = RawPrivateKey::raw_workspace_words() - 1;
            assert_eq!(
                key.apply_raw(
                    &input,
                    &mut output,
                    &mut scratch[..short],
                    &mut budget,
                    attempts,
                    &mut entropy
                ),
                Err(Error::Limit)
            );
            assert_eq!(output, [0x55; $n]);
            assert_eq!(entropy.calls, 0);
            assert_eq!(budget.remaining(), total);

            let mut budget = WorkBudget::new(total);
            key.apply_raw(
                &input,
                &mut output,
                &mut scratch,
                &mut budget,
                attempts,
                &mut entropy,
            )
            .unwrap();
            assert_eq!(entropy.calls, 2);
            assert_eq!(budget.remaining(), 0);
            assert_eq!(output[$n - 1], 42);
            assert!(output[..$n - 1].iter().all(|&byte| byte == 0));
            assert!(scratch.iter().all(|&word| word == 0));

            let mut budget = WorkBudget::new(total);
            let mut failed = BlindingFixture {
                fail: true,
                ..Default::default()
            };
            output.fill(0x55);
            assert_eq!(
                key.apply_raw(
                    &input,
                    &mut output,
                    &mut scratch,
                    &mut budget,
                    attempts,
                    &mut failed
                ),
                Err(Error::Entropy)
            );
            assert_eq!(failed.calls, 1);
            assert_eq!(output, [0x55; $n]);
            assert!(budget.remaining() < total);

            let bad_key = RawPrivateKey::from_components(&modulus, &exponent, &[1]).unwrap();
            let mut budget = WorkBudget::new(total);
            assert_eq!(
                bad_key.apply_raw(
                    &input,
                    &mut output,
                    &mut scratch,
                    &mut budget,
                    attempts,
                    &mut entropy
                ),
                Err(Error::NativeFailure)
            );
            assert_eq!(output, [0x55; $n]);
            assert!(scratch.iter().all(|&word| word == 0));
        }
    };
}

raw_private_case!("rsa1024-raw-private", rsa1024, "1024", 128);
raw_private_case!("rsa2048-raw-private", rsa2048, "2048", 256);
raw_private_case!("rsa3072-raw-private", rsa3072, "3072", 384);
raw_private_case!("rsa4096-raw-private", rsa4096, "4096", 512);

#[cfg(all(
    tc_capability = "rsa2048-raw-private",
    tc_capability = "rsa3072-raw-public",
    not(tc_capability = "rsa3072-raw-private")
))]
#[test]
fn public_width_does_not_enable_private_exponentiation() {
    use core::ffi::c_void;
    use tiny_crypto_c_sys as sys;

    unsafe extern "C" fn reject(_: *mut c_void, _: *mut u8, _: usize) -> sys::TC_status {
        sys::TC_result_TC_RESULT_ENTROPY
    }

    fn span(bytes: &[u8]) -> sys::TC_bytes {
        sys::TC_bytes {
            data: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    let (modulus, exponent, private, input) = vector::<384>("3072");
    let key = sys::TC_RSA_public_key {
        modulus: span(&modulus),
        exponent: span(&exponent),
    };
    let mut output = [0x55; 384];
    let mut scratch = [0; 4096];
    let mut execution = sys::TC_RSA_execution {
        random: sys::TC_random_source {
            fill: Some(reject),
            context: core::ptr::null_mut(),
        },
        random_attempts: 1,
        work: sys::TC_work_budget {
            remaining: u32::MAX,
        },
    };
    assert_eq!(
        unsafe {
            sys::TC_RSA_workspace_words(sys::TC_RSA_operation_TC_RSA_OPERATION_RAW_PRIVATE, 3072)
        },
        0,
    );
    let result = unsafe {
        sys::TC_RSA_raw_private(
            &key,
            span(&private),
            span(&input),
            sys::TC_buffer {
                data: output.as_mut_ptr(),
                capacity: output.len(),
            },
            &sys::TC_RSA_workspace {
                words: scratch.as_mut_ptr(),
                capacity: scratch.len(),
            },
            &mut execution,
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(execution.work.remaining, u32::MAX);
    assert_eq!(output, [0x55; 384]);
}
