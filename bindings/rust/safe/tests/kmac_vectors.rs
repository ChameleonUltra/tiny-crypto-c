// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex};
use serde_json::Value;
use tiny_crypto_rust::{mac::kmac256, Error};

fn check_verdict(
    key: &[u8],
    message: &[u8],
    customization: &[u8],
    expected: &[u8],
    verdict: &str,
    context: &str,
) -> bool {
    let verification = kmac256::verify(key, message, customization, expected);
    match verdict {
        "invalid" => {
            assert_eq!(verification, Err(Error::Invalid), "{context}");
            return false;
        }
        "valid" => assert_eq!(verification, Ok(()), "{context}"),
        value => panic!("{context}: unexpected verdict {value}"),
    }
    let mut tag = vec![0; expected.len()];
    assert_eq!(
        kmac256::authenticate_into(key, message, customization, &mut tag),
        Ok(()),
        "{context}"
    );
    assert_eq!(tag, expected, "{context}");
    true
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn kmac256_acvp_and_openssl_vectors() {
    let file = "kmac/kmac256.tsv";
    let vectors = corpus(file);
    let (mut valid, mut invalid) = (0, 0);
    let mut derivations = Vec::new();
    for line in vectors.lines() {
        let [key, message, customization, tag, label, verdict]: [&str; 6] = line
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .expect("six KMAC vector columns");
        let context = format!("{file} {label}");
        let field = |value| {
            if value == "-" {
                Vec::new()
            } else {
                decode_hex(value, &context)
            }
        };
        let (key, message, customization, tag) =
            (field(key), field(message), field(customization), field(tag));
        if !check_verdict(&key, &message, &customization, &tag, verdict, &context) {
            invalid += 1;
            continue;
        }
        if let Some(id) = label.strip_prefix("kdf-256-") {
            derivations.push(id.parse::<u32>().expect("KMAC derivation case ID"));
        }

        let mut output = vec![0; tag.len()];
        for split in 0..=message.len() {
            let mut stream = kmac256::Authenticator::new(&key, &customization)
                .unwrap_or_else(|error| panic!("{context}: {error}"));
            let (first, rest) = message.split_at(split);
            stream.update(first).unwrap();
            stream.update(rest).unwrap();
            stream.finalize_into(&mut output).unwrap();
            assert_eq!(output, tag, "{context} split={split}");
        }
        valid += 1;
    }
    assert_eq!((valid, invalid), (57, 1));
    assert_eq!(derivations, (51..=100).collect::<Vec<_>>());
}

#[test]
#[ignore = "set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory"]
fn wycheproof_kmac256_vectors() {
    let file = "wycheproof/testvectors_v1/kmac256_no_customization_test.json";
    let vectors: Value = serde_json::from_str(&corpus(file)).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for group in vectors["testGroups"].as_array().unwrap() {
        for trial in group["tests"].as_array().unwrap() {
            let context = format!("{file} tcId={}", trial["tcId"]);
            let field = |name| decode_hex(trial[name].as_str().unwrap(), &context);
            let key = field("key");
            let message = field("msg");
            let tag = field("tag");
            assert_eq!(
                (8 * key.len()) as u64,
                group["keySize"].as_u64().unwrap(),
                "{context}"
            );
            assert_eq!(
                (8 * tag.len()) as u64,
                group["tagSize"].as_u64().unwrap(),
                "{context}"
            );
            let verdict = trial["result"].as_str().unwrap();
            if check_verdict(&key, &message, &[], &tag, verdict, &context) {
                valid += 1;
            } else {
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid), (99, 162));
    assert_eq!(valid + invalid, vectors["numberOfTests"].as_u64().unwrap());
}
