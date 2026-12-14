// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

#[path = "rsa_cavp/wycheproof.rs"]
mod wycheproof;

use cavp::{corpus, decode_hex, records};
use std::num::NonZeroUsize;
use tiny_crypto_rust::{hash, rsa, Error};

fn magnitude(value: &str, context: &str) -> Vec<u8> {
    let magnitude = value.trim_start_matches('0');
    let padded = format!(
        "{magnitude:0>width$}",
        width = magnitude.len().next_multiple_of(2)
    );
    decode_hex(&padded, context)
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_rsa_signature_verification() {
    let suites = [("SigVer15_186-3.rsp", false), ("SigVerPSS_186-3.rsp", true)];
    for (name, pss) in suites {
        let file = format!("nist_dss/186-3rsa/{name}");
        let data = corpus(&file);
        let mut modulus = Vec::new();
        let (mut checked, mut rejected) = (0, 0);
        for case in records(&data) {
            if case.optional_field("n").is_some() {
                modulus = case.bytes("n");
            }
            let Some(outcome) = case.optional_field("Result") else {
                continue;
            };
            let location = format!("{file}:{}", case.line);
            let expected_valid = match outcome.split_whitespace().next() {
                Some("P") => true,
                Some("F") => false,
                _ => panic!("{location}: unexpected verdict {outcome}"),
            };
            let width: usize = case.parameter("mod").parse().unwrap();
            let exponent = magnitude(case.field("e"), &location);
            // CAVS 11.0 SigVer15 elides leading zero digits in both fields.
            // Restore this corpus's 128-byte messages and modulus-width signatures.
            let (signature, message) = if pss {
                (case.bytes("S"), case.bytes("Msg"))
            } else {
                let signature = format!("{:0>digits$}", case.field("S"), digits = width / 4);
                let message = format!("{:0>256}", case.field("Msg"));
                (
                    decode_hex(&signature, &location),
                    decode_hex(&message, &location),
                )
            };
            assert_eq!(message.len(), 128, "{location}");
            assert_eq!(signature.len(), width / 8, "{location}");
            macro_rules! verify {
                ($module:ident, $width:literal) => {{
                    use rsa::$module::{pkcs1v15, PublicKey};
                    let modulus = modulus.as_slice().try_into().unwrap_or_else(|_| {
                        panic!("{location}: unexpected modulus size {}", modulus.len())
                    });
                    let signature = signature.as_slice().try_into().map_err(|_| Error::Invalid);
                    let key_and_signature = PublicKey::from_components(modulus, &exponent)
                        .and_then(|key| signature.map(|signature| (key, signature)));
                    let mut budget = rsa::WorkBudget::new(u32::MAX);
                    macro_rules! with_hash {
                        ($hash:ident) => {{
                            let digest = hash::$hash::digest(&message).unwrap();
                            key_and_signature.and_then(|(key, signature)| {
                                if pss {
                                    use rsa::pss::{$hash, Pss};
                                    type Verify = Pss<$width, $hash, $hash>;
                                    let salt = case.field("SaltVal");
                                    // CAVP encodes the empty salt as 00 for its 3072-bit groups.
                                    let salt_len = if width == 3072 && salt == "00" {
                                        0
                                    } else {
                                        salt.len() / 2
                                    };
                                    let mut scratch = [0; Verify::verify_workspace_words()];
                                    Verify::verify(
                                        &key,
                                        &digest,
                                        signature,
                                        salt_len,
                                        &mut scratch,
                                        &mut budget,
                                    )
                                } else {
                                    let mut scratch =
                                        [0; pkcs1v15::$hash::verify_workspace_words()];
                                    pkcs1v15::$hash::verify(
                                        &key,
                                        &digest,
                                        signature,
                                        &mut scratch,
                                        &mut budget,
                                    )
                                }
                            })
                        }};
                    }
                    match case.field("SHAAlg") {
                        "SHA1" => with_hash!(Sha1),
                        "SHA224" => with_hash!(Sha224),
                        "SHA256" => with_hash!(Sha256),
                        "SHA384" => with_hash!(Sha384),
                        "SHA512" => with_hash!(Sha512),
                        hash => panic!("{location}: unsupported digest {hash}"),
                    }
                }};
            }
            let result = match width {
                1024 => verify!(rsa1024, 128),
                2048 => verify!(rsa2048, 256),
                3072 => verify!(rsa3072, 384),
                _ => panic!("{location}: unsupported modulus width {width}"),
            };
            if expected_valid {
                assert_eq!(result, Ok(()), "{location}");
            } else {
                assert!(
                    matches!(result, Err(Error::Invalid | Error::Argument)),
                    "{location}: {result:?}"
                );
                rejected += 1;
            }
            checked += 1;
        }
        assert_eq!((checked, rejected), (270, 225), "{file}");
    }
}

struct TestBlinding(Option<usize>);

impl rsa::Entropy for TestBlinding {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), rsa::EntropyError> {
        if self.0.take() != Some(output.len()) || output.is_empty() {
            return Err(rsa::EntropyError);
        }
        // Match the native KAT runner's fixed blinding input.
        output.fill(0);
        *output.last_mut().unwrap() = 2;
        Ok(())
    }
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_rsa_signature_generation() {
    for (name, pss) in [("SigGen15_186-3", false), ("SigGenPSS_186-3", true)] {
        let request = format!("nist_dss/186-3rsa/{name}.txt");
        let response = format!("nist_dss/186-3rsa/{name}.rsp");
        let prompts = corpus(&request);
        let answers = corpus(&response);
        // Some response files contain a stray hex line before the first group.
        let answers = &answers[answers.find("[mod = ").unwrap()..];
        let mut answers = records(answers)
            .into_iter()
            .filter(|case| case.optional_field("S").is_some());
        let (mut modulus, mut public, mut private) = (Vec::new(), Vec::new(), Vec::new());
        let mut checked = 0;
        for case in records(&prompts) {
            let location = format!("{request}:{}", case.line);
            if case.optional_field("n").is_some() {
                modulus = case.bytes("n");
            }
            if let Some(value) = case.optional_field("e") {
                public = magnitude(value, &location);
            }
            if case.optional_field("d").is_some() {
                private = case.bytes("d");
            }
            if case.optional_field("Msg").is_none() {
                continue;
            }
            let answer = answers.next().unwrap();
            assert_eq!(case.group, answer.group, "{location}");
            for field in ["SHAAlg", "Msg", "S"] {
                assert_eq!(
                    case.field(field),
                    answer.field(field),
                    "{location}, {field}"
                );
            }
            let expected = answer.bytes("S");
            let message = case.bytes("Msg");
            let salt = if pss {
                case.bytes("SaltVal")
            } else {
                Vec::new()
            };
            let width: usize = case.parameter("mod").parse().unwrap();
            macro_rules! sign {
                ($module:ident, $bytes:literal) => {{
                    use rsa::$module::{pkcs1v15, RawPrivateKey};
                    // The CAVP signing keys provide n, e and d. Exercise the
                    // same split encoding and exponentiation as the C runner.
                    let key = RawPrivateKey::from_components(
                        modulus.as_slice().try_into().unwrap(),
                        &public,
                        &private,
                    )
                    .unwrap();
                    let mut encoded = [0; $bytes];
                    let mut work = rsa::WorkBudget::new(u32::MAX);
                    macro_rules! with_hash {
                        ($hash:ident) => {{
                            let digest = hash::$hash::digest(&message).unwrap();
                            if pss {
                                use rsa::pss::{$hash, Pss};
                                Pss::<$bytes, $hash, $hash>::encode(
                                    &digest,
                                    &salt,
                                    &mut encoded,
                                    &mut work,
                                )
                            } else {
                                pkcs1v15::$hash::encode(&digest, &mut encoded, &mut work)
                            }
                        }};
                    }
                    let result = match case.field("SHAAlg") {
                        "SHA224" => with_hash!(Sha224),
                        "SHA256" => with_hash!(Sha256),
                        "SHA384" => with_hash!(Sha384),
                        "SHA512" => with_hash!(Sha512),
                        hash => panic!("{location}: unsupported digest {hash}"),
                    };
                    assert_eq!(result, Ok(()), "{location}");
                    let mut entropy = TestBlinding(Some($bytes));
                    let mut output = [0; $bytes];
                    let mut scratch = [0; RawPrivateKey::raw_workspace_words()];
                    assert_eq!(
                        key.apply_raw(
                            &encoded,
                            &mut output,
                            &mut scratch,
                            &mut work,
                            NonZeroUsize::MIN,
                            &mut entropy
                        ),
                        Ok(()),
                        "{location}"
                    );
                    assert_eq!(output.as_slice(), expected, "{location}");
                    assert!(entropy.0.is_none(), "{location}");
                }};
            }
            match width {
                2048 => sign!(rsa2048, 256),
                3072 => sign!(rsa3072, 384),
                _ => panic!("{location}: unsupported modulus width {width}"),
            }
            checked += 1;
        }
        assert!(
            answers.next().is_none(),
            "unmatched signatures in {response}"
        );
        assert_eq!(checked, 80, "{request}");
    }
}
