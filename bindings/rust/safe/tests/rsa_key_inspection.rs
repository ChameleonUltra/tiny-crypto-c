// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_rsa_validate_key, tc_rsa_validate_crt, tc_rsa_derive_crt))]

use tiny_crypto_rust::{rsa::WorkBudget, Error};

#[cfg(tc_rsa_validate_key)]
#[test]
fn public_exponent_policy_checks_odd_magnitudes() {
    use tiny_crypto_rust::rsa::exponent_in_fips_range;

    assert!(!exponent_in_fips_range(&[]));
    assert!(!exponent_in_fips_range(&[0xff, 0xff]));
    assert!(!exponent_in_fips_range(&[1, 0, 0]));
    assert!(exponent_in_fips_range(&[1, 0, 1]));
    assert!(!exponent_in_fips_range(&[1, 0, 2]));

    let mut exponent = [0xff; 33];
    exponent[0] = 0;
    assert!(exponent_in_fips_range(&exponent));
    exponent[0] = 1;
    assert!(!exponent_in_fips_range(&exponent));
}

struct Fixture<const N: usize> {
    n: [u8; N],
    e: Vec<u8>,
    d: Vec<u8>,
    p: Vec<u8>,
    q: Vec<u8>,
    #[cfg(any(tc_rsa_validate_crt, tc_rsa_derive_crt))]
    dp: Vec<u8>,
    #[cfg(any(tc_rsa_validate_crt, tc_rsa_derive_crt))]
    dq: Vec<u8>,
    #[cfg(any(tc_rsa_validate_crt, tc_rsa_derive_crt))]
    q_inverse: Vec<u8>,
}

fn fixture<const N: usize>(bits: &str) -> Fixture<N> {
    let mut fields = include_str!("rsa_key_inspection.vectors")
        .lines()
        .find_map(|line| line.strip_prefix(bits)?.strip_prefix(' '))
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
    Fixture {
        n: read().try_into().unwrap(),
        e: read(),
        d: read(),
        p: read(),
        q: read(),
        #[cfg(any(tc_rsa_validate_crt, tc_rsa_derive_crt))]
        dp: read(),
        #[cfg(any(tc_rsa_validate_crt, tc_rsa_derive_crt))]
        dq: read(),
        #[cfg(any(tc_rsa_validate_crt, tc_rsa_derive_crt))]
        q_inverse: read(),
    }
}

#[cfg(tc_rsa_validate_key)]
#[derive(Default)]
struct Witnesses {
    calls: usize,
    fail: bool,
}

#[cfg(tc_rsa_validate_key)]
impl tiny_crypto_rust::Entropy for Witnesses {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), tiny_crypto_rust::EntropyError> {
        self.calls += 1;
        if self.fail {
            return Err(tiny_crypto_rust::EntropyError);
        }
        output.fill(0);
        *output.last_mut().unwrap() = (self.calls + 1) as u8;
        Ok(())
    }
}

macro_rules! inspection_cases {
    ($module:ident, $bits:literal, $n:literal, $derive:literal, $check:literal, $validate:literal) => {
        #[cfg(any(tc_capability = $derive, tc_capability = $check, tc_capability = $validate))]
        mod $module {
            use super::*;
            use tiny_crypto_rust::rsa::$module::PrivateKeyComponents;

            #[cfg(tc_capability = $derive)]
            #[test]
            fn derive_crt() {
                use tiny_crypto_rust::rsa::$module::CrtComponents;

                let f = fixture::<$n>($bits);
                let key = PrivateKeyComponents::from_components(&f.n, &f.e, &f.d, &f.p, &f.q);
                let mut output = CrtComponents::new();
                let mut scratch = [0x55; PrivateKeyComponents::crt_workspace_words()];
                let total = PrivateKeyComponents::derive_crt_work();
                let mut work = WorkBudget::new(total - 1);
                assert_eq!(
                    key.derive_crt(&mut output, &mut scratch, &mut work),
                    Err(Error::Limit)
                );
                assert_eq!(work.remaining(), total - 1);
                assert!(scratch.iter().all(|&word| word == 0x55));
                assert!(output.as_values().dp.iter().all(|&byte| byte == 0));

                let mut work = WorkBudget::new(total);
                key.derive_crt(&mut output, &mut scratch, &mut work)
                    .unwrap();
                let result = output.as_values();
                assert_eq!(result.dp, f.dp);
                assert_eq!(result.dq, f.dq);
                assert_eq!(result.q_inverse, f.q_inverse);
                assert_eq!(work.remaining(), 0);
                assert!(scratch.iter().all(|&word| word == 0));
            }

            #[cfg(tc_capability = $check)]
            #[test]
            fn validate_crt() {
                use tiny_crypto_rust::rsa::CrtValues;

                let f = fixture::<$n>($bits);
                let key = PrivateKeyComponents::from_components(&f.n, &f.e, &f.d, &f.p, &f.q);
                let mut scratch = [0x55; PrivateKeyComponents::crt_workspace_words()];
                let total = PrivateKeyComponents::validate_crt_work();
                let mut work = WorkBudget::new(total);
                let values = CrtValues {
                    dp: &f.dp,
                    dq: &f.dq,
                    q_inverse: &f.q_inverse,
                };
                key.validate_crt(values, &mut scratch, &mut work).unwrap();
                assert_eq!(work.remaining(), 0);
                assert!(scratch.iter().all(|&word| word == 0));
                let mut wrong = f.q_inverse.clone();
                wrong[0] ^= 1;
                let mut work = WorkBudget::new(total);
                let wrong = CrtValues {
                    q_inverse: &wrong,
                    ..values
                };
                assert_eq!(
                    key.validate_crt(wrong, &mut scratch, &mut work),
                    Err(Error::Invalid)
                );
            }

            #[cfg(tc_capability = $validate)]
            #[test]
            fn validate_key() {
                use core::num::NonZeroUsize;
                use tiny_crypto_rust::rsa::{ExponentPolicy, VALIDATION_ROUNDS};

                let f = fixture::<$n>($bits);
                let key = PrivateKeyComponents::from_components(&f.n, &f.e, &f.d, &f.p, &f.q);
                let mut scratch = [0x55; PrivateKeyComponents::validate_workspace_words()];
                let attempts = NonZeroUsize::new(VALIDATION_ROUNDS).unwrap();
                let total = PrivateKeyComponents::validation_work(attempts).unwrap();
                let mut entropy = Witnesses::default();
                let mut work = WorkBudget::new(total - 1);
                assert_eq!(
                    key.validate(
                        ExponentPolicy::Fips,
                        &mut scratch,
                        &mut work,
                        attempts,
                        &mut entropy
                    ),
                    Err(Error::Limit)
                );
                assert_eq!(entropy.calls, 0);
                assert_eq!(work.remaining(), total - 1);
                assert!(scratch.iter().all(|&word| word == 0x55));

                let mut work = WorkBudget::new(total);
                key.validate(
                    ExponentPolicy::Fips,
                    &mut scratch,
                    &mut work,
                    attempts,
                    &mut entropy,
                )
                .unwrap();
                assert_eq!(work.remaining(), 0);
                assert_eq!(entropy.calls, 2 * VALIDATION_ROUNDS);
                assert!(scratch.iter().all(|&word| word == 0));

                let mut work = WorkBudget::new(total);
                let mut failed = Witnesses {
                    fail: true,
                    ..Default::default()
                };
                assert_eq!(
                    key.validate(
                        ExponentPolicy::AnyOdd,
                        &mut scratch,
                        &mut work,
                        attempts,
                        &mut failed
                    ),
                    Err(Error::Entropy)
                );
                assert_eq!(failed.calls, 1);
                assert!(scratch.iter().all(|&word| word == 0));
            }
        }
    };
}

inspection_cases!(
    rsa1024,
    "1024",
    128,
    "rsa1024-derive-crt",
    "rsa1024-validate-crt",
    "rsa1024-validate-key"
);
inspection_cases!(
    rsa2048,
    "2048",
    256,
    "rsa2048-derive-crt",
    "rsa2048-validate-crt",
    "rsa2048-validate-key"
);
inspection_cases!(
    rsa3072,
    "3072",
    384,
    "rsa3072-derive-crt",
    "rsa3072-validate-crt",
    "rsa3072-validate-key"
);
inspection_cases!(
    rsa4096,
    "4096",
    512,
    "rsa4096-derive-crt",
    "rsa4096-validate-crt",
    "rsa4096-validate-key"
);

#[cfg(all(
    tc_capability = "rsa2048-derive-crt",
    tc_capability = "rsa3072-validate-crt",
    tc_capability = "rsa4096-validate-key",
    not(tc_capability = "rsa3072-derive-crt"),
    not(tc_capability = "rsa2048-validate-crt"),
    not(tc_capability = "rsa2048-validate-key")
))]
#[test]
fn inspection_widths_do_not_cross() {
    use core::ffi::c_void;
    use tiny_crypto_c_sys as sys;

    fn span(bytes: &[u8]) -> sys::TC_bytes {
        sys::TC_bytes {
            data: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    fn key<const N: usize>(f: &Fixture<N>) -> sys::TC_RSA_private_key {
        sys::TC_RSA_private_key {
            public_key: sys::TC_RSA_public_key {
                modulus: span(&f.n),
                exponent: span(&f.e),
            },
            d: span(&f.d),
            p: span(&f.p),
            q: span(&f.q),
            crt: core::ptr::null(),
        }
    }

    fn buffer(bytes: &mut [u8]) -> sys::TC_buffer {
        sys::TC_buffer {
            data: bytes.as_mut_ptr(),
            capacity: bytes.len(),
        }
    }

    unsafe extern "C" fn fail(_: *mut c_void, _: *mut u8, _: usize) -> sys::TC_status {
        sys::TC_result_TC_RESULT_ENTROPY
    }

    let mut words = [0; 2048];
    let workspace = sys::TC_RSA_workspace {
        words: words.as_mut_ptr(),
        capacity: words.len(),
    };
    let mut work = sys::TC_work_budget {
        remaining: u32::MAX,
    };

    let f3072 = fixture::<384>("3072");
    let mut dp = [0x55; 192];
    let mut dq = [0x55; 192];
    let mut q_inverse = [0x55; 192];
    let output = sys::TC_RSA_crt_output {
        dp: buffer(&mut dp),
        dq: buffer(&mut dq),
        q_inverse: buffer(&mut q_inverse),
    };
    let status = unsafe { sys::TC_RSA_derive_crt(&key(&f3072), &output, &workspace, &mut work) };
    assert_eq!(status, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(work.remaining, u32::MAX);
    assert_eq!(dp, [0x55; 192]);
    assert_eq!(dq, [0x55; 192]);
    assert_eq!(q_inverse, [0x55; 192]);

    let f2048 = fixture::<256>("2048");
    let values = sys::TC_RSA_crt {
        dp: span(&f2048.dp),
        dq: span(&f2048.dq),
        q_inverse: span(&f2048.q_inverse),
    };
    let status = unsafe { sys::TC_RSA_validate_crt(&key(&f2048), &values, &workspace, &mut work) };
    assert_eq!(status, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(work.remaining, u32::MAX);

    assert_eq!(unsafe { sys::TC_RSA_validation_work(2048, 65) }, 0);
    let mut execution = sys::TC_RSA_execution {
        random: sys::TC_random_source {
            fill: Some(fail),
            context: core::ptr::null_mut(),
        },
        random_attempts: 65,
        work,
    };
    let status = unsafe {
        sys::TC_RSA_validate_private_key(
            &key(&f2048),
            sys::TC_RSA_exponent_policy_TC_RSA_EXPONENT_FIPS,
            &workspace,
            &mut execution,
        )
    };
    assert_eq!(status, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(execution.work.remaining, u32::MAX);
}
