// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, records};
use tiny_crypto_rust::{
    aead::{ccm, gcm},
    block, hash,
    mac::hmac,
    modes, Error,
};

#[test]
#[ignore = "requires the checked-out BLAKE2 known answers"]
fn blake2_keyed_known_answers() {
    macro_rules! check {
        ($file:literal, $hash:ty) => {{
            let data = corpus($file);
            let cases = records(&data);
            assert_eq!(cases.len(), 256, "{}", $file);
            for (length, case) in cases.iter().enumerate() {
                let input = case.bytes("in");
                let key = case.bytes("key");
                let expected = case.bytes("hash");
                assert_eq!(input.len(), length);
                assert_eq!(key.len(), <$hash>::MAX_KEY_BYTES);
                assert_eq!(expected.len(), <$hash>::MAX_DIGEST_BYTES);
                let mut state = <$hash>::new_keyed(expected.len(), &key).unwrap();
                for chunk in input.chunks(17) {
                    state.update(chunk).unwrap();
                }
                let mut actual = [0; <$hash>::MAX_DIGEST_BYTES];
                state.finalize_into(&mut actual).unwrap();
                assert_eq!(actual.as_slice(), expected, "{}:{}", $file, case.line);
            }
        }};
    }
    check!("blake2/blake2b-kat.txt", tiny_crypto_rust::blake2::Blake2b);
    check!("blake2/blake2s-kat.txt", tiny_crypto_rust::blake2::Blake2s);
}

fn run_sha<const N: usize>(
    name: &str,
    block: usize,
    digest: impl Fn(&[u8]) -> [u8; N],
    streamed: impl Fn(&[u8], usize) -> [u8; N],
) {
    let length_field = if block == 64 { 8 } else { 16 };
    let padding_boundary = block - length_field;
    for (category, count) in [("ShortMsg", block + 1), ("LongMsg", block)] {
        let file = format!("hash/cavp/sha/{name}{category}.rsp");
        let data = corpus(&file);
        let cases = records(&data);
        assert_eq!(cases.len(), count, "{file}");
        for (index, case) in cases.into_iter().enumerate() {
            let mut message = case.bytes("Msg");
            let bits = case.number("Len");
            assert_eq!(bits % 8, 0, "{file}:{}", case.line);
            if bits == 0 {
                message.clear();
            }
            assert_eq!(message.len(), bits / 8, "{file}:{}", case.line);
            let expected = case.bytes("MD");
            assert_eq!(
                digest(&message).as_slice(),
                expected,
                "{file}:{}",
                case.line
            );
            // Check every split around the padding boundary and one block crossing.
            let boundary = [0, padding_boundary - 1, padding_boundary, block - 1, block];
            if boundary.contains(&message.len()) || (category == "LongMsg" && index == 0) {
                for split in 0..=message.len() {
                    assert_eq!(
                        streamed(&message, split).as_slice(),
                        expected,
                        "{file}:{} split={split}",
                        case.line
                    );
                }
            }
        }
    }

    let file = format!("hash/cavp/sha/{name}Monte.rsp");
    let data = corpus(&file);
    let mut cases = records(&data).into_iter();
    let seed: [u8; N] = cases.next().unwrap().bytes("Seed").try_into().unwrap();
    let mut previous = seed;
    let mut message = [0; 192];
    let mut checked = 0;
    for (expected_count, case) in cases.enumerate() {
        assert_eq!(case.number("COUNT"), expected_count, "{file}:{}", case.line);
        let mut history = [previous; 3];
        for _ in 0..1000 {
            for (destination, source) in message[..3 * N].chunks_exact_mut(N).zip(&history) {
                destination.copy_from_slice(source);
            }
            history.rotate_left(1);
            history[2] = digest(&message[..3 * N]);
        }
        previous = history[2];
        assert_eq!(
            previous.as_slice(),
            case.bytes("MD"),
            "{file}:{}",
            case.line
        );
        checked += 1;
    }
    assert_eq!(checked, 100, "{file}");
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn sha_cavp_short_long_and_monte() {
    macro_rules! check {
        ($name:literal, $hash:ident, $block:literal) => {
            run_sha(
                $name,
                $block,
                |message| hash::$hash::digest(message).unwrap(),
                |message, split| {
                    let mut hasher = hash::$hash::new().unwrap();
                    hasher.update(&message[..split]).unwrap();
                    hasher.update(&message[split..]).unwrap();
                    hasher.finalize().unwrap()
                },
            );
        };
    }
    check!("SHA1", Sha1, 64);
    check!("SHA224", Sha224, 64);
    check!("SHA256", Sha256, 64);
    check!("SHA384", Sha384, 128);
    check!("SHA512", Sha512, 128);
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn hmac_cavp_generates_and_verifies_every_tag() {
    let file = "hash/cavp/hmac/HMAC.rsp";
    let data = corpus(file);
    let mut checked = 0;
    for case in records(&data) {
        let key = case.bytes("Key");
        let message = case.bytes("Msg");
        let mut tag = case.bytes("Mac");
        assert_eq!(key.len(), case.number("Klen"), "{file}:{}", case.line);
        assert_eq!(tag.len(), case.number("Tlen"), "{file}:{}", case.line);
        macro_rules! check {
            ($hmac:ty) => {{
                let actual = <$hmac>::authenticate(&key, &message).unwrap();
                assert_eq!(&actual[..tag.len()], tag, "{file}:{}", case.line);
                let verify = if tag.len() < <$hmac>::MIN_TAG_BYTES {
                    <$hmac>::verify_short_tag
                } else {
                    <$hmac>::verify
                };
                assert_eq!(verify(&key, &message, &tag), Ok(()), "{file}:{}", case.line);
                tag[0] ^= 1;
                assert_eq!(
                    verify(&key, &message, &tag),
                    Err(Error::Invalid),
                    "{file}:{}",
                    case.line
                );
            }};
        }
        match case.group {
            "L=20" => check!(hmac::Sha1),
            "L=28" => check!(hmac::Sha224),
            "L=32" => check!(hmac::Sha256),
            "L=48" => check!(hmac::Sha384),
            "L=64" => check!(hmac::Sha512),
            other => panic!("{file}:{} unexpected group {other}", case.line),
        }
        checked += 1;
    }
    assert_eq!(checked, 1575, "{file}");
}

fn gcm_tag_length(bytes: usize) -> gcm::TagLength {
    gcm::TagLength::try_from(bytes).expect("valid GCM vector tag length")
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn gcm_cavp_checks_every_seal_and_open() {
    for (width, expected_failures) in [(128, 4011), (192, 3978), (256, 3919)] {
        for (prefix, open) in [("gcmEncryptExtIV", false), ("gcmDecrypt", true)] {
            let file = format!("aes/cavp/gcm/{prefix}{width}.rsp");
            let data = corpus(&file);
            let cases = records(&data);
            assert_eq!(cases.len(), 7875, "{file}");
            let mut failures = 0;
            for case in cases {
                let key = case.bytes("Key");
                let iv = case.bytes("IV");
                let nonce = gcm::Nonce::new(&iv).unwrap();
                let aad = case.bytes("AAD");
                let mut ciphertext = case.bytes("CT");
                let tag = gcm::Tag::from_bytes(&case.bytes("Tag")).unwrap();
                macro_rules! check {
                    ($aes:ty) => {{
                        let cipher = <$aes>::new(key.try_into().unwrap());
                        if open {
                            let result = cipher.open_in_place(nonce, &aad, &mut ciphertext, &tag);
                            if case.failed {
                                failures += 1;
                                assert!(
                                    case.optional_field("PT").is_none(),
                                    "{file}:{}",
                                    case.line
                                );
                                assert_eq!(result, Err(Error::Invalid), "{file}:{}", case.line);
                            } else {
                                assert_eq!(result, Ok(()), "{file}:{}", case.line);
                                assert_eq!(ciphertext, case.bytes("PT"), "{file}:{}", case.line);
                            }
                        } else {
                            assert!(!case.failed, "{file}:{}", case.line);
                            let plaintext = case.bytes("PT");
                            let mut payload = plaintext.clone();
                            let length = gcm_tag_length(tag.as_bytes().len());
                            let actual = cipher.seal_in_place(nonce, &aad, &mut payload, length);
                            assert_eq!(actual, Ok(tag.clone()), "{file}:{}", case.line);
                            assert_eq!(payload, ciphertext, "{file}:{}", case.line);

                            payload.copy_from_slice(&plaintext);
                            let mut stream = cipher.sealer(nonce, length).unwrap();
                            for chunk in aad.chunks(13) {
                                stream.update_aad(chunk).unwrap();
                            }
                            for chunk in payload.chunks_mut(7) {
                                stream.update(chunk).unwrap();
                            }
                            assert_eq!(stream.finalize(), Ok(tag), "{file}:{}", case.line);
                            assert_eq!(payload, ciphertext, "{file}:{}", case.line);
                        }
                    }};
                }
                match width {
                    128 => check!(gcm::Aes128),
                    192 => check!(gcm::Aes192),
                    256 => check!(gcm::Aes256),
                    _ => unreachable!(),
                }
            }
            assert_eq!(failures, if open { expected_failures } else { 0 }, "{file}");
        }
    }
}

#[derive(Clone, Copy)]
enum AesMode {
    Ecb,
    Cbc,
    Ofb,
}

fn run_aes_message(
    input: &mut [u8],
    expected: &[u8],
    iv: [u8; 16],
    mode: AesMode,
    intermediates: Option<&[&str]>,
    location: &str,
    mut apply: impl FnMut(&mut [u8]) -> Result<(), Error>,
) {
    if let Some(intermediates) = intermediates {
        let mut previous = [0; 16];
        assert_eq!(intermediates.len(), 5, "{location}");
        for step in 0..1000 {
            apply(input).unwrap_or_else(|error| panic!("{location}, step {step}: {error:?}"));
            if let Some(value) = intermediates.get(step) {
                let actual: String = input.iter().map(|byte| format!("{byte:02x}")).collect();
                assert_eq!(&actual, value, "{location}, step {step}");
            }
            if step < 999 && !matches!(mode, AesMode::Ecb) {
                let next = if step == 0 { iv } else { previous };
                previous.copy_from_slice(input);
                input.copy_from_slice(&next);
            }
        }
    } else {
        apply(input).unwrap_or_else(|error| panic!("{location}: {error:?}"));
    }
    assert_eq!(input, expected, "{location}");
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn aes_cavp_block_cbc_and_ofb() {
    let mut checked = 0;
    for (name, mode) in [
        ("ECB", AesMode::Ecb),
        ("CBC", AesMode::Cbc),
        ("OFB", AesMode::Ofb),
    ] {
        for width in [128, 192, 256] {
            for category in ["GFSbox", "KeySbox", "VarKey", "VarTxt", "MMT", "MCT"] {
                let file = format!(
                    "aes/cavp/{}/{name}{category}{width}.rsp",
                    name.to_lowercase()
                );
                let data = corpus(&file);
                let cases = records(&data);
                let monte = category == "MCT";
                let trace = if monte {
                    corpus(&format!("aes/cavp/{name}MCT{width}.txt"))
                } else {
                    String::new()
                };
                let mut traces = trace.lines().filter_map(|line| {
                    let (name, value) = line.trim().split_once('=')?;
                    name.starts_with("Intermediate Vaue ")
                        .then_some(value.trim())
                });
                for case in cases {
                    let location = format!("{file}:{}", case.line);
                    let encrypt = match case.group {
                        "ENCRYPT" => true,
                        "DECRYPT" => false,
                        other => panic!("{location}: unknown direction {other}"),
                    };
                    let next_trace: Vec<_> =
                        traces.by_ref().take(if monte { 5 } else { 0 }).collect();
                    let trace = monte.then_some(next_trace.as_slice());
                    let plaintext = case.bytes("PLAINTEXT");
                    let ciphertext = case.bytes("CIPHERTEXT");
                    let (mut input, expected) = if encrypt {
                        (plaintext, ciphertext)
                    } else {
                        (ciphertext, plaintext)
                    };
                    let key = case.bytes("KEY");
                    let iv = if matches!(mode, AesMode::Ecb) {
                        [0; 16]
                    } else {
                        case.bytes("IV").try_into().unwrap()
                    };
                    macro_rules! check {
                        ($block:ty, $modes:ty) => {{
                            let key = &key.try_into().unwrap();
                            match mode {
                                AesMode::Ecb => {
                                    let cipher = <$block>::new(key).unwrap();
                                    run_aes_message(
                                        &mut input,
                                        &expected,
                                        iv,
                                        mode,
                                        trace,
                                        &location,
                                        |input| {
                                            let blocks = input.chunks_exact_mut(16);
                                            assert_eq!(
                                                blocks.len() * 16,
                                                expected.len(),
                                                "{location}"
                                            );
                                            for block in blocks {
                                                let block = block.try_into().unwrap();
                                                if encrypt {
                                                    cipher.encrypt_block(block)?;
                                                } else {
                                                    cipher.decrypt_block(block)?;
                                                }
                                            }
                                            Ok(())
                                        },
                                    );
                                }
                                AesMode::Cbc => {
                                    let cipher = <$modes>::new(key).unwrap();
                                    if encrypt {
                                        let mut stream = cipher.cbc_encryptor(iv);
                                        run_aes_message(
                                            &mut input,
                                            &expected,
                                            iv,
                                            mode,
                                            trace,
                                            &location,
                                            |input| stream.encrypt_in_place(input),
                                        );
                                    } else {
                                        let mut stream = cipher.cbc_decryptor(iv);
                                        run_aes_message(
                                            &mut input,
                                            &expected,
                                            iv,
                                            mode,
                                            trace,
                                            &location,
                                            |input| stream.decrypt_in_place(input),
                                        );
                                    }
                                }
                                AesMode::Ofb => {
                                    let cipher = <$modes>::new(key).unwrap();
                                    let mut stream = cipher.ofb(iv);
                                    run_aes_message(
                                        &mut input,
                                        &expected,
                                        iv,
                                        mode,
                                        trace,
                                        &location,
                                        |input| stream.apply_keystream(input),
                                    );
                                }
                            }
                        }};
                    }
                    match width {
                        128 => check!(block::Aes128, modes::Aes128),
                        192 => check!(block::Aes192, modes::Aes192),
                        256 => check!(block::Aes256, modes::Aes256),
                        _ => unreachable!(),
                    }
                    checked += 1;
                }
                assert!(
                    traces.next().is_none(),
                    "unused intermediate steps for {file}"
                );
            }
        }
    }
    assert_eq!(checked, 8214);
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn ccm_cavp_checks_every_seal_and_open() {
    let mut checked = 0;
    let mut failures = 0;
    for width in [128, 192, 256] {
        for category in ["DVPT", "VADT", "VNT", "VPT", "VTT"] {
            let file = format!("aes/cavp/ccm/{category}{width}.rsp");
            let data = corpus(&file);
            let (mut key, mut iv) = (Vec::new(), Vec::new());
            let (mut aad_len, mut payload_len, mut iv_len, mut tag_len) = (0, 0, 0, 0);
            for case in records(&data) {
                for (field, length) in [
                    ("Alen", &mut aad_len),
                    ("Plen", &mut payload_len),
                    ("Nlen", &mut iv_len),
                    ("Tlen", &mut tag_len),
                ] {
                    let header = case
                        .group
                        .split(',')
                        .filter_map(|entry| entry.split_once('='))
                        .find(|(name, _)| name.trim() == field)
                        .map(|(_, number)| number.trim());
                    if let Some(number) = case.optional_field(field).or(header) {
                        *length = number.parse().unwrap();
                    }
                }
                if case.optional_field("Key").is_some() {
                    key = case.bytes("Key");
                }
                if case.optional_field("Nonce").is_some() {
                    iv = case.bytes("Nonce");
                }
                if case.optional_field("Count").is_none() {
                    continue;
                }
                let location = format!("{file}:{}", case.line);
                let mut aad = case.bytes("Adata");
                if aad_len == 0 {
                    aad.clear();
                }
                assert_eq!(aad.len(), aad_len, "{location}");
                assert_eq!(iv.len(), iv_len, "{location}");
                let nonce = ccm::Nonce::new(&iv).unwrap();
                let combined = case.bytes("CT");
                assert_eq!(combined.len(), payload_len + tag_len, "{location}");
                let (expected_ciphertext, tag_bytes) = combined.split_at(payload_len);
                let tag = ccm::Tag::from_bytes(tag_bytes).unwrap();
                let payload = || {
                    let mut payload = case.bytes("Payload");
                    if payload_len == 0 {
                        payload.clear();
                    }
                    assert_eq!(payload.len(), payload_len, "{location}");
                    payload
                };
                macro_rules! check {
                    ($aes:ty) => {{
                        let cipher = <$aes>::new(key.as_slice().try_into().unwrap());
                        if category == "DVPT" {
                            let mut ciphertext = expected_ciphertext.to_vec();
                            let result = cipher.open_in_place(nonce, &aad, &mut ciphertext, &tag);
                            match case.field("Result") {
                                "Pass" => {
                                    assert_eq!(result, Ok(()), "{location}");
                                    assert_eq!(ciphertext, payload(), "{location}");
                                }
                                "Fail" => {
                                    failures += 1;
                                    assert_eq!(result, Err(Error::Invalid), "{location}");
                                    assert!(ciphertext.iter().all(|byte| *byte == 0), "{location}");
                                }
                                other => panic!("{location}: unexpected result {other}"),
                            }
                        } else {
                            let mut plaintext = payload();
                            let length = ccm::TagLength::try_from(tag_len).unwrap();
                            let actual_tag =
                                cipher.seal_in_place(nonce, &aad, &mut plaintext, length);
                            assert_eq!(actual_tag, Ok(tag), "{location}");
                            assert_eq!(plaintext, expected_ciphertext, "{location}");
                        }
                    }};
                }
                match width {
                    128 => check!(ccm::Aes128),
                    192 => check!(ccm::Aes192),
                    256 => check!(ccm::Aes256),
                    _ => unreachable!(),
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 2880);
    assert_eq!(failures, 480);
}
