// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_rsa_encrypt_oaep, tc_rsa_decrypt_oaep))]

use tiny_crypto_c_sys as sys;
use tiny_crypto_rust::{
    rsa::{oaep::*, WorkBudget, WorkspaceWord},
    Entropy, EntropyError, Error,
};
#[cfg(tc_rsa_decrypt_oaep)]
use {core::num::NonZeroUsize, tiny_crypto_rust::rsa::Blinding};

#[cfg(feature = "full")]
#[path = "support/cavp.rs"]
mod cavp;
#[path = "support/rsa_padding.rs"]
mod fixture;
#[path = "support/rsa_components.rs"]
mod key_fixture;

const VECTORS: &str = include_str!("rsa_oaep.vectors");
const LABEL: &[u8] = b"tiny crypto oaep";
#[cfg(tc_rsa_decrypt_oaep)]
const WRONG_LABEL: &[u8] = b"tiny crypto oaEO";
const MESSAGE: &[u8] = b"firmware key";
#[cfg(tc_rsa_decrypt_oaep)]
const ATTEMPTS: NonZeroUsize = NonZeroUsize::MIN;

#[derive(Default)]
struct FixtureEntropy {
    calls: usize,
    fail: bool,
    blinding: bool,
}

impl Entropy for FixtureEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        self.calls += 1;
        if self.fail {
            return Err(EntropyError);
        }
        if self.blinding {
            bytes.fill(0);
            *bytes.last_mut().unwrap() = 2;
        } else {
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = i as u8 + 1;
            }
        }
        Ok(())
    }
}

#[cfg(tc_rsa_encrypt_oaep)]
fn exercise_encrypt<const N: usize>(
    expected: &[u8; N],
    max_message: usize,
    words: usize,
    cost: u32,
    mut encrypt: impl FnMut(
        &[u8],
        &mut [u8; N],
        &mut [WorkspaceWord],
        &mut WorkBudget,
        &mut FixtureEntropy,
    ) -> Result<(), Error>,
) {
    let mut entropy = FixtureEntropy::default();
    let mut scratch = vec![0x5a; words];
    let mut output = [0x5a; N];
    let mut work = WorkBudget::new(cost - 1);
    assert_eq!(
        encrypt(MESSAGE, &mut output, &mut scratch, &mut work, &mut entropy),
        Err(Error::Limit),
    );
    assert_eq!(work.remaining(), cost - 1);
    let mut work = WorkBudget::new(cost);
    assert_eq!(
        encrypt(
            MESSAGE,
            &mut output,
            &mut scratch[..words - 1],
            &mut work,
            &mut entropy
        ),
        Err(Error::Limit),
    );
    assert_eq!(
        encrypt(
            &vec![0; max_message + 1],
            &mut output,
            &mut scratch,
            &mut work,
            &mut entropy
        ),
        Err(Error::Invalid),
    );
    assert_eq!(work.remaining(), cost);
    assert_eq!(entropy.calls, 0);
    assert_eq!(output, [0x5a; N]);
    assert!(scratch.iter().all(|&word| word == 0x5a));

    entropy.fail = true;
    assert_eq!(
        encrypt(MESSAGE, &mut output, &mut scratch, &mut work, &mut entropy),
        Err(Error::Entropy),
    );
    assert_eq!(entropy.calls, 1);
    assert_eq!(output, [0x5a; N]);
    assert!(scratch.iter().all(|&word| word == 0));

    let mut entropy = FixtureEntropy::default();
    let mut work = WorkBudget::new(cost);
    encrypt(MESSAGE, &mut output, &mut scratch, &mut work, &mut entropy).unwrap();
    assert_eq!(&output, expected);
    assert_eq!(work.remaining(), 0);
    assert_eq!(entropy.calls, 1);
    assert!(scratch.iter().all(|&word| word == 0));
}

#[cfg(tc_rsa_decrypt_oaep)]
fn exercise_decrypt(
    capacity: usize,
    words: usize,
    cost: u32,
    mut decrypt: impl for<'out> FnMut(
        &[u8],
        &'out mut [u8],
        &mut [WorkspaceWord],
        &mut WorkBudget,
        &mut FixtureEntropy,
    ) -> Result<&'out mut [u8], Error>,
) {
    let mut entropy = FixtureEntropy {
        blinding: true,
        ..FixtureEntropy::default()
    };
    let mut plaintext = vec![0x5a; capacity];
    let mut scratch = vec![0x5a; words];

    let mut work = WorkBudget::new(cost - 1);
    assert_eq!(
        decrypt(LABEL, &mut plaintext, &mut scratch, &mut work, &mut entropy),
        Err(Error::Limit)
    );
    assert_eq!(work.remaining(), cost - 1);
    let mut work = WorkBudget::new(cost);
    assert_eq!(
        decrypt(
            LABEL,
            &mut plaintext[..capacity - 1],
            &mut scratch,
            &mut work,
            &mut entropy
        ),
        Err(Error::Limit)
    );
    assert_eq!(
        decrypt(
            LABEL,
            &mut plaintext,
            &mut scratch[..words - 1],
            &mut work,
            &mut entropy
        ),
        Err(Error::Limit)
    );
    assert_eq!(work.remaining(), cost);
    assert_eq!(entropy.calls, 0);
    assert!(plaintext.iter().all(|&byte| byte == 0x5a));
    assert!(scratch.iter().all(|&word| word == 0x5a));

    entropy.fail = true;
    assert_eq!(
        decrypt(LABEL, &mut plaintext, &mut scratch, &mut work, &mut entropy),
        Err(Error::Entropy)
    );
    assert_eq!(entropy.calls, 1);
    assert!(plaintext.iter().all(|&byte| byte == 0x5a));
    assert!(scratch.iter().all(|&word| word == 0));

    let mut work = WorkBudget::new(cost);
    entropy.fail = false;
    assert_eq!(
        decrypt(
            WRONG_LABEL,
            &mut plaintext,
            &mut scratch,
            &mut work,
            &mut entropy
        ),
        Err(Error::Invalid)
    );
    assert_eq!(entropy.calls, 2);
    assert!(plaintext.iter().all(|&byte| byte == 0x5a));
    assert!(scratch.iter().all(|&word| word == 0));

    let mut work = WorkBudget::new(cost);
    assert_eq!(
        decrypt(LABEL, &mut plaintext, &mut scratch, &mut work, &mut entropy).unwrap(),
        MESSAGE,
    );
    assert_eq!(work.remaining(), 0);
    assert_eq!(entropy.calls, 3);
    assert!(plaintext[MESSAGE.len()..].iter().all(|&byte| byte == 0x5a));
    assert!(scratch.iter().all(|&word| word == 0));
}

macro_rules! oaep_case {
    (encrypt, $module:ident, $width:ident, $hash:ident, $mgf:ident) => {
        #[test]
        fn encrypt() {
            use super::*;
            use tiny_crypto_rust::rsa::$module::PublicKey;
            const WIDTH: usize = sys::$width as usize;
            type Cipher = Oaep<WIDTH, $hash, $mgf>;

            let bits = (8 * WIDTH).to_string();
            let mut fields = key_fixture::components(&bits);
            let [n, e] = core::array::from_fn(|_| fields.next().unwrap());
            let key = PublicKey::from_components(n.as_slice().try_into().unwrap(), &e).unwrap();
            let expected = fixture::vector::<WIDTH>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise_encrypt(
                &expected,
                Cipher::MAX_MESSAGE_BYTES,
                Cipher::encrypt_workspace_words(),
                Cipher::encrypt_work(&key, LABEL).unwrap(),
                |message, ciphertext, scratch, work, entropy| {
                    Cipher::encrypt(&key, message, LABEL, ciphertext, scratch, work, entropy)
                },
            );
        }
    };
    (decrypt, $module:ident, $width:ident, $hash:ident, $mgf:ident) => {
        #[test]
        fn decrypt() {
            use super::*;
            use tiny_crypto_rust::rsa::$module::PrivateKeyComponents;
            const WIDTH: usize = sys::$width as usize;
            type Cipher = Oaep<WIDTH, $hash, $mgf>;

            let bits = (8 * WIDTH).to_string();
            let mut fields = key_fixture::components(&bits);
            let [n, e, d, p, q] = core::array::from_fn(|_| fields.next().unwrap());
            let key = PrivateKeyComponents::from_components(
                n.as_slice().try_into().unwrap(),
                &e,
                &d,
                &p,
                &q,
            );
            let ciphertext = fixture::vector::<WIDTH>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise_decrypt(
                Cipher::MAX_MESSAGE_BYTES,
                Cipher::decrypt_workspace_words(),
                Cipher::decrypt_work(&key, LABEL, ATTEMPTS).unwrap(),
                |label, plaintext, scratch, work, entropy| {
                    let options = DecryptionOptions::new(label, Blinding::new(entropy, ATTEMPTS));
                    Cipher::decrypt(&key, &ciphertext, plaintext, scratch, work, options)
                },
            );
        }
    };
    (decrypt_crt, $module:ident, $width:ident, $hash:ident, $mgf:ident) => {
        #[test]
        fn decrypt_crt() {
            use super::*;
            use tiny_crypto_rust::rsa::{$module::PrivateKeyComponents, CrtValues};
            const WIDTH: usize = sys::$width as usize;
            type Cipher = Oaep<WIDTH, $hash, $mgf>;

            let bits = (8 * WIDTH).to_string();
            let mut fields = key_fixture::components(&bits);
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
            let ciphertext = fixture::vector::<WIDTH>(VECTORS, stringify!($hash), stringify!($mgf));
            exercise_decrypt(
                Cipher::MAX_MESSAGE_BYTES,
                Cipher::decrypt_workspace_words(),
                Cipher::decrypt_crt_work(&key, crt, LABEL, ATTEMPTS).unwrap(),
                |label, plaintext, scratch, work, entropy| {
                    let options = DecryptionOptions::new(label, Blinding::new(entropy, ATTEMPTS));
                    Cipher::decrypt_with_crt(
                        &key,
                        crt,
                        &ciphertext,
                        plaintext,
                        scratch,
                        work,
                        options,
                    )
                },
            );
        }
    };
}

fn check_padding_work(width: usize, hash: &str, mgf: &str, work: fn(&[u8]) -> Result<u32, Error>) {
    let bytes = |name: &str| fixture::HASHES.iter().find(|h| h.0 == name).unwrap().2;
    let hash = bytes(hash);
    let mgf = bytes(mgf);
    let db = width - hash - 1;
    // The two MGF1 masks use different seed and output lengths.
    let db_mask = db + db.div_ceil(mgf) * (hash + 5);
    let seed_mask = hash + hash.div_ceil(mgf) * (db + 5);
    let cost = width + 1 + db_mask + seed_mask;
    assert_eq!(work(&[]), Ok(cost as u32));
    assert_eq!(work(LABEL), Ok((cost + LABEL.len()) as u32));
}

macro_rules! oaep_profiles {
    ($(($test:ident, $module:ident, $width:ident, $hash:ident, $overhead:ident, $mgf:ident,
      $words:ident, [$($operation:ident),+], [$($private:ident)?])),+ $(,)?) => {
        $(
            mod $test {
                $(oaep_case!($operation, $module, $width, $hash, $mgf);)+
            }
        )+
        const SELECTED: &[(usize, &str, &str, &[&str])] =
            &[$((sys::$width as usize, stringify!($hash), stringify!($mgf), &[$(stringify!($operation)),+])),+];

        #[test]
        fn padding_work_includes_both_masks_and_the_label() {
            $(check_padding_work(
                sys::$width as usize, stringify!($hash), stringify!($mgf),
                Oaep::<{ sys::$width as usize }, $hash, $mgf>::padding_work,
            );)+
        }

        #[cfg(feature = "full")]
        fn replay_group(group: &OaepGroup<'_>) -> bool {
            $($(replay_oaep_operation!($operation, group, $module, $width, $hash, $mgf);)+)+
            false
        }
    };
}

#[cfg(feature = "full")]
macro_rules! replay_oaep_operation {
    (decrypt, $group:ident, $module:ident, $width:ident, $hash:ident, $mgf:ident) => {{
        use tiny_crypto_rust::rsa::$module::PrivateKeyComponents;
        if ($group.width, $group.hash, $group.mgf)
            == (sys::$width as usize, stringify!($hash), stringify!($mgf))
        {
            const WIDTH: usize = sys::$width as usize;
            type Cipher = Oaep<WIDTH, $hash, $mgf>;
            let [n, e, d, p, q] = [
                "modulus",
                "publicExponent",
                "privateExponent",
                "prime1",
                "prime2",
            ]
            .map(|name| $group.key_component(name));
            let key = PrivateKeyComponents::from_components(
                n.as_slice().try_into().unwrap(),
                &e,
                &d,
                &p,
                &q,
            );
            $group.replay::<WIDTH>(
                Cipher::decrypt_workspace_words(),
                |label, ciphertext, output, scratch| {
                    let mut work =
                        WorkBudget::new(Cipher::decrypt_work(&key, label, ATTEMPTS).unwrap());
                    let mut entropy = FixtureEntropy {
                        blinding: true,
                        ..FixtureEntropy::default()
                    };
                    let options =
                        DecryptionOptions::new(label, Blinding::new(&mut entropy, ATTEMPTS));
                    Cipher::decrypt(&key, ciphertext, output, scratch, &mut work, options)
                        .map(|message| message.len())
                },
            );
            return true;
        }
    }};
    ($other:ident, $group:ident, $module:ident, $width:ident, $hash:ident, $mgf:ident) => {};
}

include!(concat!(env!("OUT_DIR"), "/oaep_profiles.rs"));

#[cfg(feature = "full")]
struct OaepGroup<'a> {
    file: &'a str,
    width: usize,
    hash: &'a str,
    mgf: &'a str,
    json: &'a serde_json::Value,
}

#[cfg(feature = "full")]
impl OaepGroup<'_> {
    fn key_component(&self, name: &str) -> Vec<u8> {
        let mut bytes =
            cavp::decode_hex(self.json["privateKey"][name].as_str().unwrap(), self.file);
        // Wycheproof key integers can carry a leading DER sign byte.
        if bytes.first() == Some(&0) {
            bytes.remove(0);
        }
        bytes
    }

    fn replay<const N: usize>(
        &self,
        words: usize,
        mut decrypt: impl FnMut(
            &[u8],
            &[u8; N],
            &mut [u8],
            &mut [WorkspaceWord],
        ) -> Result<usize, Error>,
    ) {
        const SENTINEL: u8 = 0xa5;
        let mut scratch = vec![0; words];
        for case in self.json["tests"].as_array().unwrap() {
            let context = format!("{} tcId {}", self.file, case["tcId"]);
            let field = |name| cavp::decode_hex(case[name].as_str().unwrap(), &context);
            let ciphertext = field("ct");
            let Ok(ciphertext) = ciphertext.as_slice().try_into() else {
                // Safe decryption takes an exact-size ciphertext array.
                // Preserve the fixture length and reject it at that boundary.
                assert_eq!(case["result"], "invalid", "{context}");
                continue;
            };
            let mut output = [SENTINEL; N];
            scratch.fill(WorkspaceWord::from(SENTINEL));
            let result = decrypt(&field("label"), ciphertext, &mut output, &mut scratch);
            let written = match case["result"].as_str().unwrap() {
                "valid" => {
                    let message = field("msg");
                    assert_eq!(result, Ok(message.len()), "{context}");
                    assert_eq!(&output[..message.len()], message, "{context}");
                    message.len()
                }
                "invalid" => {
                    assert_eq!(result, Err(Error::Invalid), "{context}");
                    0
                }
                other => panic!("{context}: unexpected verdict {other}"),
            };
            assert!(
                output[written..].iter().all(|&byte| byte == SENTINEL),
                "{context}"
            );
            assert!(scratch.iter().all(|&word| word == 0), "{context}");
        }
    }
}

#[cfg(feature = "full")]
#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn wycheproof_oaep_decryption() {
    use std::{env, fs, path::PathBuf};

    fn hash_marker(name: &str) -> &str {
        match name {
            "SHA-1" => "Sha1",
            "SHA-224" => "Sha224",
            "SHA-256" => "Sha256",
            "SHA-384" => "Sha384",
            "SHA-512" => "Sha512",
            _ => name,
        }
    }

    let root = PathBuf::from(env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"))
        .join("wycheproof/testvectors_v1");
    let mut counts = [0; 4];
    for file in fs::read_dir(root).unwrap() {
        let file = file.unwrap();
        let name = file.file_name();
        let name = name.to_str().unwrap();
        if !name.starts_with("rsa_oaep_") || !name.ends_with("_test.json") {
            continue;
        }
        let document: serde_json::Value =
            serde_json::from_reader(fs::File::open(file.path()).unwrap()).unwrap();
        assert_eq!(document["algorithm"], "RSAES-OAEP", "{name}");
        let mut document_count = 0;
        for json in document["testGroups"].as_array().unwrap() {
            assert_eq!(json["mgf"], "MGF1", "{name}");
            let width = json["keySize"].as_u64().unwrap() as usize / 8;
            let group = OaepGroup {
                file: name,
                width,
                hash: hash_marker(json["sha"].as_str().unwrap()),
                mgf: hash_marker(json["mgfSha"].as_str().unwrap()),
                json,
            };
            let selected = replay_group(&group);
            for case in json["tests"].as_array().unwrap() {
                document_count += 1;
                let index = match (selected, case["result"].as_str().unwrap()) {
                    (true, "valid") => 0,
                    (true, "invalid") if case["ct"].as_str().unwrap().len() == width * 2 => 1,
                    (true, "invalid") => 2,
                    (false, "valid" | "invalid" | "acceptable") => 3,
                    (_, verdict) => panic!("{name}: unexpected verdict {verdict}"),
                };
                counts[index] += 1;
            }
        }
        assert_eq!(
            document["numberOfTests"].as_u64().unwrap(),
            document_count,
            "{name}"
        );
    }
    // The last two counts cover invalid lengths and unsupported parameter tuples.
    assert_eq!(counts, [524, 229, 85, 260]);
}

fn native_span(bytes: &[u8]) -> sys::TC_bytes {
    sys::TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}

fn reject_omitted(
    width: usize,
    method: &str,
    mut invoke: impl FnMut(
        &sys::TC_RSA_oaep_options,
        sys::TC_buffer,
        &sys::TC_RSA_workspace,
        &mut sys::TC_RSA_execution,
    ) -> sys::TC_RSA_result,
) {
    unsafe extern "C" fn reject(_: *mut core::ffi::c_void, _: *mut u8, _: usize) -> sys::TC_status {
        sys::TC_result_TC_RESULT_ENTROPY
    }

    for (hash_name, hash, _) in fixture::HASHES {
        for (mgf_name, mgf_hash, _) in fixture::HASHES {
            let profile = SELECTED.iter().find(|&&(size, message, mgf, _)| {
                (size, message, mgf) == (width, hash_name, mgf_name)
            });
            if profile.is_some_and(|profile| profile.3.contains(&method)) {
                continue;
            }
            let options = sys::TC_RSA_oaep_options {
                hash,
                mgf_hash,
                label: native_span(LABEL),
            };
            // Padding work is shared by all enabled directions for this pair.
            if profile.is_none() {
                assert_eq!(unsafe { sys::TC_RSA_oaep_work(&options, width) }, 0);
            }
            let mut output = [0x5a; 512];
            let mut scratch = [0x5a; 4096];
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
            let result = invoke(
                &options,
                sys::TC_buffer {
                    data: output.as_mut_ptr(),
                    capacity: width,
                },
                &sys::TC_RSA_workspace {
                    words: scratch.as_mut_ptr(),
                    capacity: scratch.len(),
                },
                &mut execution,
            );
            assert_eq!(
                result,
                sys::TC_result_TC_RESULT_UNSUPPORTED,
                "{method}: RSA-{} {hash_name} MGF1 {mgf_name}",
                width * 8,
            );
            assert_eq!(execution.work.remaining, u32::MAX);
            assert_eq!(output, [0x5a; 512]);
            assert!(scratch.iter().all(|&word| word == 0x5a));
        }
    }
}

#[test]
fn rejects_omitted_oaep_directions_and_hash_pairs() {
    for width in [128, 256, 384, 512] {
        let bits = (8 * width).to_string();
        let mut components = key_fixture::components(&bits);
        let n = components.next().unwrap();
        let e = components.next().unwrap();
        #[cfg(tc_rsa_encrypt_oaep)]
        let public = sys::TC_RSA_public_key {
            modulus: native_span(&n),
            exponent: native_span(&e),
        };

        #[cfg(tc_rsa_encrypt_oaep)]
        reject_omitted(
            width,
            "encrypt",
            |options, output, workspace, execution| unsafe {
                sys::TC_RSA_encrypt_oaep(
                    &public,
                    options,
                    native_span(MESSAGE),
                    output,
                    workspace,
                    execution,
                )
            },
        );

        #[cfg(tc_rsa_decrypt_oaep)]
        {
            let [d, p, q, dp, dq, q_inverse] = core::array::from_fn(|_| components.next().unwrap());
            let crt = sys::TC_RSA_crt {
                dp: native_span(&dp),
                dq: native_span(&dq),
                q_inverse: native_span(&q_inverse),
            };
            let ciphertext = [0; 512];
            for (method, crt) in [("decrypt", core::ptr::null()), ("decrypt_crt", &crt)] {
                let key = sys::TC_RSA_private_key {
                    public_key: sys::TC_RSA_public_key {
                        modulus: native_span(&n),
                        exponent: native_span(&e),
                    },
                    d: native_span(&d),
                    p: native_span(&p),
                    q: native_span(&q),
                    crt,
                };
                reject_omitted(width, method, |options, output, workspace, execution| {
                    let mut written = usize::MAX;
                    let status = unsafe {
                        sys::TC_RSA_decrypt_oaep(
                            &key,
                            options,
                            native_span(&ciphertext[..width]),
                            output,
                            &mut written,
                            workspace,
                            execution,
                        )
                    };
                    assert_eq!(written, usize::MAX);
                    status
                });
            }
        }
    }
}
