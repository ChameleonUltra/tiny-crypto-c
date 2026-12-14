// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_rsa_raw_public)]

use tiny_crypto_rust::{rsa::WorkBudget, Error};

#[test]
fn modulus_width_is_measured_in_bits() {
    use tiny_crypto_rust::rsa::modulus_supported;

    for bits in [0, 256, 2047, 2049, 8192, usize::MAX] {
        assert!(!modulus_supported(bits));
    }
}

macro_rules! raw_public {
    ($feature:literal, $module:ident, $bytes:literal) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $module() {
            use tiny_crypto_rust::rsa::$module::PublicKey;

            assert!(tiny_crypto_rust::rsa::modulus_supported($bytes * 8));

            // For exponent 3 and representative n-2, the result is n-8.
            let modulus = [0xff; $bytes];
            let key = PublicKey::from_components(&modulus, &[3]).unwrap();
            let mut representative = modulus;
            representative[$bytes - 1] -= 2;
            let mut expected = modulus;
            expected[$bytes - 1] -= 8;
            let mut output = [0x55; $bytes];
            let mut scratch = [0; PublicKey::raw_workspace_words()];
            let mut work = WorkBudget::new(key.raw_work() - 1);

            assert_eq!(
                key.apply_raw(&representative, &mut output, &mut scratch, &mut work),
                Err(Error::Limit)
            );
            assert_eq!(output, [0x55; $bytes]);
            assert_eq!(work.remaining(), key.raw_work() - 1);

            let mut work = WorkBudget::new(key.raw_work());
            assert_eq!(
                key.apply_raw(&representative, &mut output, &mut scratch[1..], &mut work),
                Err(Error::Limit)
            );
            assert_eq!(output, [0x55; $bytes]);
            assert_eq!(work.remaining(), key.raw_work());

            assert_eq!(
                key.apply_raw(&modulus, &mut output, &mut scratch, &mut work),
                Err(Error::Invalid)
            );
            assert_eq!(output, [0x55; $bytes]);
            assert_eq!(work.remaining(), key.raw_work());

            key.apply_raw(&representative, &mut output, &mut scratch, &mut work)
                .unwrap();
            assert_eq!(output, expected);
            assert_eq!(work.remaining(), 0);
            assert!(scratch.iter().all(|&word| word == 0));
            assert!(matches!(
                PublicKey::from_components(&modulus, &[0, 3]),
                Err(Error::Invalid)
            ));
        }
    };
}

raw_public!("rsa1024-raw-public", rsa1024, 128);
raw_public!("rsa2048-raw-public", rsa2048, 256);
raw_public!("rsa3072-raw-public", rsa3072, 384);
raw_public!("rsa4096-raw-public", rsa4096, 512);

#[cfg(all(
    tc_capability = "rsa2048-raw-public",
    tc_capability = "rsa3072-keygen",
    not(tc_capability = "rsa3072-raw-public")
))]
#[test]
fn generation_width_does_not_enable_raw_public() {
    use tiny_crypto_c_sys as sys;

    fn span(bytes: &[u8]) -> sys::TC_bytes {
        sys::TC_bytes {
            data: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    let operation = sys::TC_RSA_operation_TC_RSA_OPERATION_RAW_PUBLIC;
    assert!(tiny_crypto_rust::rsa::modulus_supported(3072));
    assert_eq!(unsafe { sys::TC_RSA_workspace_words(operation, 3072) }, 0);
    let modulus = [0xff; 384];
    let key = sys::TC_RSA_public_key {
        modulus: span(&modulus),
        exponent: span(&[3]),
    };
    assert_eq!(unsafe { sys::TC_RSA_public_work(&key) }, 0);
    let mut scratch = [0; 128];
    let mut output = [0x55; 384];
    let mut work = sys::TC_work_budget {
        remaining: u32::MAX,
    };
    let result = unsafe {
        sys::TC_RSA_raw_public(
            &key,
            span(&[0; 384]),
            sys::TC_buffer {
                data: output.as_mut_ptr(),
                capacity: output.len(),
            },
            &sys::TC_RSA_workspace {
                words: scratch.as_mut_ptr(),
                capacity: scratch.len(),
            },
            &mut work,
        )
    };
    assert_eq!(result, sys::TC_result_TC_RESULT_UNSUPPORTED);
    assert_eq!(output, [0x55; 384]);
    assert_eq!(work.remaining, u32::MAX);
}
