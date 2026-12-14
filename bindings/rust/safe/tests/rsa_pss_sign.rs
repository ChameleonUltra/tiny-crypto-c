// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_rsa_sign_pss)]

use core::num::NonZeroUsize;
use tiny_crypto_c_sys as sys;
use tiny_crypto_rust::{
    rsa::{pss::*, Blinding, WorkBudget, WorkspaceWord},
    Entropy, EntropyError, Error,
};

#[path = "support/rsa_padding.rs"]
mod fixture;
#[path = "support/rsa_components.rs"]
mod key_fixture;

const VECTORS: &str = include_str!("rsa_pss_verify.vectors");
const ATTEMPTS: NonZeroUsize = NonZeroUsize::MIN;
const SALT_BYTES: usize = 32;

#[derive(Default)]
struct FixtureEntropy {
    requests: Vec<usize>,
    fail_request: Option<usize>,
}

impl Entropy for FixtureEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        self.requests.push(bytes.len());
        if self.fail_request == Some(self.requests.len()) {
            return Err(EntropyError);
        }
        if bytes.len() == SALT_BYTES {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = index as u8 + 41;
            }
        } else {
            bytes.fill(0);
            *bytes.last_mut().unwrap() = 2;
        }
        Ok(())
    }
}

fn exercise<const N: usize>(
    signature: &[u8; N],
    words: usize,
    mut required: impl FnMut(usize) -> Result<u32, Error>,
    mut sign: impl FnMut(
        &mut [u8; N],
        &mut [WorkspaceWord],
        &mut WorkBudget,
        SigningOptions<'_, FixtureEntropy>,
    ) -> Result<(), Error>,
) {
    let cost = required(SALT_BYTES).unwrap();
    let mut scratch = vec![0x55; words];
    let mut output = [0x55; N];
    let mut entropy = FixtureEntropy::default();

    let mut budget = WorkBudget::new(cost - 1);
    let options = SigningOptions::new(SALT_BYTES, Blinding::new(&mut entropy, ATTEMPTS));
    assert_eq!(
        sign(&mut output, &mut scratch, &mut budget, options),
        Err(Error::Limit)
    );
    assert_eq!(budget.remaining(), cost - 1);
    assert!(entropy.requests.is_empty());
    assert_eq!(output, [0x55; N]);
    assert!(scratch.iter().all(|&word| word == 0x55));

    let mut budget = WorkBudget::new(cost);
    let options = SigningOptions::new(SALT_BYTES, Blinding::new(&mut entropy, ATTEMPTS));
    assert_eq!(
        sign(&mut output, &mut scratch[..words - 1], &mut budget, options),
        Err(Error::Limit)
    );
    assert_eq!(budget.remaining(), cost);
    assert!(entropy.requests.is_empty());
    assert_eq!(output, [0x55; N]);

    assert_eq!(required(N), Err(Error::Invalid));
    let options = SigningOptions::new(N, Blinding::new(&mut entropy, ATTEMPTS));
    assert_eq!(
        sign(&mut output, &mut scratch, &mut budget, options),
        Err(Error::Invalid)
    );
    assert_eq!(budget.remaining(), cost);
    assert!(entropy.requests.is_empty());
    assert_eq!(output, [0x55; N]);

    for fail_request in [1, 2] {
        let mut entropy = FixtureEntropy {
            fail_request: Some(fail_request),
            ..FixtureEntropy::default()
        };
        let mut budget = WorkBudget::new(cost);
        let options = SigningOptions::new(SALT_BYTES, Blinding::new(&mut entropy, ATTEMPTS));
        assert_eq!(
            sign(&mut output, &mut scratch, &mut budget, options),
            Err(Error::Entropy)
        );
        assert_eq!(entropy.requests, &[SALT_BYTES, N][..fail_request]);
        assert_eq!(output, [0x55; N]);
        assert!(scratch.iter().all(|&word| word == 0));
    }

    let mut budget = WorkBudget::new(cost);
    let options = SigningOptions::new(SALT_BYTES, Blinding::new(&mut entropy, ATTEMPTS));
    sign(&mut output, &mut scratch, &mut budget, options).unwrap();
    assert_eq!(&output, signature);
    assert_eq!(budget.remaining(), 0);
    assert_eq!(entropy.requests, &[SALT_BYTES, N]);
    assert!(scratch.iter().all(|&word| word == 0));

    let mut entropy = FixtureEntropy::default();
    let mut budget = WorkBudget::new(required(0).unwrap());
    let options = SigningOptions::new(0, Blinding::new(&mut entropy, ATTEMPTS));
    sign(&mut output, &mut scratch, &mut budget, options).unwrap();
    assert_eq!(entropy.requests, &[N]);
    assert_eq!(budget.remaining(), 0);
    assert!(scratch.iter().all(|&word| word == 0));
}

macro_rules! sign_case {
    (sign, $module:ident, $width:ident, $hash:ident, $bytes:ident, $mgf:ident) => {
        #[test]
        fn full_width() {
            use super::*;
            use tiny_crypto_rust::rsa::$module::PrivateKeyComponents;
            const WIDTH: usize = sys::$width as usize;
            type Signer = Pss<WIDTH, $hash, $mgf>;

            let width = (8 * WIDTH).to_string();
            let mut fields = key_fixture::components(&width);
            let [n, e, d, p, q] = core::array::from_fn(|_| fields.next().unwrap());
            let key = PrivateKeyComponents::from_components(
                n.as_slice().try_into().unwrap(),
                &e,
                &d,
                &p,
                &q,
            );
            let digest: [u8; sys::$bytes as usize] = core::array::from_fn(|index| index as u8);
            let signature = fixture::vector::<WIDTH>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise(
                &signature,
                Signer::signing_workspace_words(),
                |salt| Signer::signing_work(&key, salt, ATTEMPTS),
                |output, scratch, work, options| {
                    Signer::sign(&key, &digest, output, scratch, work, options)
                },
            );
        }
    };
    (sign_crt, $module:ident, $width:ident, $hash:ident, $bytes:ident, $mgf:ident) => {
        #[test]
        fn crt() {
            use super::*;
            use tiny_crypto_rust::rsa::{$module::PrivateKeyComponents, CrtValues};
            const WIDTH: usize = sys::$width as usize;
            type Signer = Pss<WIDTH, $hash, $mgf>;

            let width = (8 * WIDTH).to_string();
            let mut fields = key_fixture::components(&width);
            let [n, e, d, p, q, dp, dq, q_inverse] =
                core::array::from_fn(|_| fields.next().unwrap());
            let key = PrivateKeyComponents::from_components(
                n.as_slice().try_into().unwrap(),
                &e,
                &d,
                &p,
                &q,
            );
            let crt = CrtValues {
                dp: &dp,
                dq: &dq,
                q_inverse: &q_inverse,
            };
            let digest: [u8; sys::$bytes as usize] = core::array::from_fn(|index| index as u8);
            let signature = fixture::vector::<WIDTH>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise(
                &signature,
                Signer::signing_workspace_words(),
                |salt| Signer::signing_crt_work(&key, crt, salt, ATTEMPTS),
                |output, scratch, work, options| {
                    Signer::sign_with_crt(&key, crt, &digest, output, scratch, work, options)
                },
            );
        }
    };
    ($mode:ident, $module:ident, $width:ident, $hash:ident, $bytes:ident, $mgf:ident) => {};
}

macro_rules! pss_profiles {
    ($(($test:ident, $module:ident, $width:ident, $hash:ident, $bytes:ident, $mgf:ident,
      $words:ident, [$($operation:ident),+], [$($sign_words:ident)?])),+ $(,)?) => {
        $(
            mod $test {
                $(sign_case!($operation, $module, $width, $hash, $bytes, $mgf);)+
            }
        )+
        const SELECTED: &[(usize, &str, &str, &[&str])] =
            &[$((sys::$width as usize, stringify!($hash), stringify!($mgf), &[$(stringify!($operation)),+])),+];
    };
}

include!(concat!(env!("OUT_DIR"), "/pss_profiles.rs"));

#[test]
fn rejects_omitted_signing_pairs() {
    use core::{ffi::c_void, ptr};

    unsafe extern "C" fn reject(_: *mut c_void, _: *mut u8, _: usize) -> sys::TC_status {
        sys::TC_result_TC_RESULT_ENTROPY
    }

    fn span(bytes: &[u8]) -> sys::TC_bytes {
        sys::TC_bytes {
            data: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    for width in [128, 256, 384, 512] {
        let bits = (8 * width).to_string();
        let mut fields = key_fixture::components(&bits);
        let [n, e, d, p, q, dp, dq, q_inverse] = core::array::from_fn(|_| fields.next().unwrap());
        let crt = sys::TC_RSA_crt {
            dp: span(&dp),
            dq: span(&dq),
            q_inverse: span(&q_inverse),
        };
        for (operation, crt) in [("sign", ptr::null()), ("sign_crt", &crt)] {
            let key = sys::TC_RSA_private_key {
                public_key: sys::TC_RSA_public_key {
                    modulus: span(&n),
                    exponent: span(&e),
                },
                d: span(&d),
                p: span(&p),
                q: span(&q),
                crt,
            };
            for (hash_name, hash, digest_bytes) in fixture::HASHES {
                for (mgf_name, mgf_hash, _) in fixture::HASHES {
                    if SELECTED.iter().any(|&(size, message, mgf, operations)| {
                        (size, message, mgf) == (width, hash_name, mgf_name)
                            && operations.contains(&operation)
                    }) {
                        continue;
                    }
                    let mut scratch = [0x55; 4096];
                    let mut output = [0x55; 512];
                    let mut execution = sys::TC_RSA_execution {
                        random: sys::TC_random_source {
                            fill: Some(reject),
                            context: ptr::null_mut(),
                        },
                        random_attempts: 1,
                        work: sys::TC_work_budget {
                            remaining: u32::MAX,
                        },
                    };
                    let result = unsafe {
                        sys::TC_RSA_sign_pss_digest(
                            &key,
                            &sys::TC_RSA_pss_options {
                                hash,
                                mgf_hash,
                                salt_length: SALT_BYTES,
                            },
                            span(&[0; 64][..digest_bytes]),
                            sys::TC_buffer {
                                data: output.as_mut_ptr(),
                                capacity: width,
                            },
                            &sys::TC_RSA_workspace {
                                words: scratch.as_mut_ptr(),
                                capacity: scratch.len(),
                            },
                            &mut execution,
                        )
                    };
                    assert_eq!(
                        result,
                        sys::TC_result_TC_RESULT_UNSUPPORTED,
                        "{operation}: RSA-{bits} {hash_name} MGF1 {mgf_name}"
                    );
                    assert_eq!(execution.work.remaining, u32::MAX);
                    assert!(scratch.iter().all(|&word| word == 0x55));
                    assert_eq!(output, [0x55; 512]);
                }
            }
        }
    }
}
