// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use cavp::{corpus, decode_hex, records, Record};
use serde_json::Value;
use tiny_crypto_rust::{ec, hash, x509, Error};

// The NIST prime-field files also contain P-224 and binary curves.
macro_rules! nist_curve {
    ($name:expr, $run:ident, $other:block) => {
        match $name {
            "P-192" => $run!(p192),
            "P-256" => $run!(p256),
            "P-384" => $run!(p384),
            "P-521" => $run!(p521),
            _ => $other,
        }
    };
}

fn scalar<const N: usize>(case: &Record<'_>, field: &str) -> Result<[u8; N], Error> {
    // P-521 ECC CDH encodes coordinates as 68 bytes and DSS uses variable
    // hex widths. Discard only leading zeroes before checking the magnitude.
    let value = case.field(field).trim_start_matches('0');
    if value.len() > 2 * N {
        return Err(Error::Invalid);
    }
    let padded = format!("{value:0>width$}", width = 2 * N);
    Ok(
        decode_hex(&padded, format_args!("line {} {field}", case.line))
            .try_into()
            .unwrap(),
    )
}

#[test]
fn scalar_width_accepts_only_zero_padding() {
    let cases = records("short = abc\npadded = 00000abc\nwide = 10000\n");
    assert_eq!(scalar(&cases[0], "short"), Ok([0x0a, 0xbc]));
    assert_eq!(scalar(&cases[0], "padded"), Ok([0x0a, 0xbc]));
    assert_eq!(scalar::<2>(&cases[0], "wide"), Err(Error::Invalid));
}

fn point<const N: usize, const P: usize>(
    case: &Record<'_>,
    x: &str,
    y: &str,
) -> Result<ec::PublicKey<P>, Error> {
    assert_eq!(P, 2 * N + 1);
    let mut bytes = [0; P];
    bytes[0] = 4;
    bytes[1..1 + N].copy_from_slice(&scalar::<N>(case, x)?);
    bytes[1 + N..].copy_from_slice(&scalar::<N>(case, y)?);
    ec::PublicKey::from_sec1(bytes)
}

fn signature<const N: usize, const S: usize>(case: &Record<'_>) -> Result<[u8; S], Error> {
    assert_eq!(S, 2 * N);
    let mut signature = [0; S];
    signature[..N].copy_from_slice(&scalar::<N>(case, "R")?);
    signature[N..].copy_from_slice(&scalar::<N>(case, "S")?);
    Ok(signature)
}

fn verdict(case: &Record<'_>) -> bool {
    match case.field("Result").split_whitespace().next() {
        Some("P") => true,
        Some("F") => false,
        other => panic!("line {} has unknown verdict {other:?}", case.line),
    }
}

fn digest(algorithm: &str, input: &[u8]) -> Vec<u8> {
    match algorithm.trim() {
        "SHA-1" => hash::Sha1::digest(input).unwrap().to_vec(),
        "SHA-224" => hash::Sha224::digest(input).unwrap().to_vec(),
        "SHA-256" => hash::Sha256::digest(input).unwrap().to_vec(),
        "SHA-384" => hash::Sha384::digest(input).unwrap().to_vec(),
        "SHA-512" => hash::Sha512::digest(input).unwrap().to_vec(),
        _ => panic!("unsupported digest {algorithm}"),
    }
}

struct FixedNonce<const N: usize>(Option<[u8; N]>);

impl<const N: usize> ec::Entropy for FixedNonce<N> {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), ec::EntropyError> {
        let bytes = self.0.take().ok_or(ec::EntropyError)?;
        if output.len() != N {
            return Err(ec::EntropyError);
        }
        output.copy_from_slice(&bytes);
        Ok(())
    }
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_ecdh_agrees_and_derives_the_public_point() {
    let file = "nist_ecccdh/KAS_ECC_CDH_PrimitiveTest.txt";
    let data = corpus(file);
    let mut tested = 0;
    let mut skipped = 0;
    let mut workspace = ec::KeyWorkspace::new();
    for case in records(&data) {
        let location = format!("{file}:{}", case.line);
        macro_rules! run {
            ($curve:ident) => {{
                use ec::$curve::{self as curve, COORDINATE_BYTES, PUBLIC_KEY_BYTES};
                let private = curve::PrivateKey::from_bytes(
                    scalar::<COORDINATE_BYTES>(&case, "dIUT").unwrap(),
                );
                let peer =
                    point::<COORDINATE_BYTES, PUBLIC_KEY_BYTES>(&case, "QCAVSx", "QCAVSy").unwrap();
                let known =
                    point::<COORDINATE_BYTES, PUBLIC_KEY_BYTES>(&case, "QIUTx", "QIUTy").unwrap();
                let mut budget = ec::WorkBudget::new(u32::MAX);
                let public = curve::derive_public_key(&private, &mut workspace, &mut budget)
                    .unwrap_or_else(|error| panic!("{location}: {error:?}"));
                assert_eq!(public.as_sec1(), known.as_sec1(), "{location}");
                let secret = curve::agree(&private, &peer, &mut workspace, &mut budget)
                    .unwrap_or_else(|error| panic!("{location}: {error:?}"));
                assert_eq!(
                    *secret.as_bytes(),
                    scalar::<COORDINATE_BYTES>(&case, "ZIUT").unwrap(),
                    "{location}"
                );
            }};
        }
        nist_curve!(case.group, run, {
            skipped += 1;
            continue;
        });
        tested += 1;
    }
    assert_eq!((tested, skipped), (100, 275));
}

fn wycheproof_ecdh_peer<const P: usize>(
    encoded: &[u8],
    sec1: bool,
    curve: x509::NamedCurve,
) -> Result<ec::PublicKey<P>, Error> {
    let point = if sec1 {
        encoded
    } else {
        let key = x509::read_public_key(encoded)?;
        match key.kind {
            x509::PublicKeyKind::Ec {
                curve: Some(actual),
                ..
            } if actual == curve => key.encoded_key,
            _ => return Err(Error::Argument),
        }
    };
    ec::PublicKey::from_sec1(point.try_into().map_err(|_| Error::Argument)?)
}

#[test]
#[ignore = "requires the checked-out Wycheproof corpus"]
fn wycheproof_ecdh_sec1_and_der_peers() {
    let mut workspace = ec::KeyWorkspace::new();
    // Both adapters use the same pinned counts for valid, invalid and optional encodings.
    let groups: Vec<(&str, usize, &str, [u64; 3])> =
        serde_json::from_str(include_str!("../../../../tests/ec/wycheproof_ecdh.json")).unwrap();
    assert_eq!(groups.len(), 9);
    for (curve, width, encoding, expected_counts) in groups {
        let sec1 = match encoding {
            "ecpoint" => true,
            "asn" => false,
            _ => panic!("unexpected ECDH encoding {encoding}"),
        };
        let suffix = if sec1 { "_ecpoint" } else { "" };
        let file = format!("wycheproof/testvectors_v1/ecdh_{curve}{suffix}_test.json");
        let document: Value =
            serde_json::from_str(&corpus(&file)).unwrap_or_else(|error| panic!("{file}: {error}"));
        assert_eq!(document["algorithm"], "ECDH", "{file}");
        let mut counts = [0u64; 3];
        for group in document["testGroups"].as_array().unwrap() {
            assert_eq!(group["curve"], curve, "{file}");
            assert_eq!(group["encoding"], encoding, "{file}");
            for case in group["tests"].as_array().unwrap() {
                let context = format!("{file} tcId {}", case["tcId"]);
                assert_eq!(case["tcId"], counts.iter().sum::<u64>() + 1, "{context}");
                let verdict = match case["result"].as_str().unwrap() {
                    "valid" => 0,
                    "invalid" => 1,
                    "acceptable" => 2,
                    verdict => panic!("{context}: unexpected verdict {verdict}"),
                };
                let encoded = decode_hex(case["public"].as_str().unwrap(), &context);
                // Wycheproof stores private scalars as integer magnitudes. Restore
                // the curve width after dropping any leading sign padding.
                let scalar = case["private"].as_str().unwrap().trim_start_matches('0');
                macro_rules! agree {
                    ($module:ident, $named_curve:ident) => {{
                        assert_eq!(width, ec::$module::COORDINATE_BYTES);
                        if scalar.len() > 2 * width {
                            Err(Error::Argument)
                        } else {
                            let padded = format!("{scalar:0>len$}", len = 2 * width);
                            let private = ec::$module::PrivateKey::from_bytes(
                                decode_hex(&padded, &context).try_into().unwrap(),
                            );
                            let peer = wycheproof_ecdh_peer(
                                &encoded,
                                sec1,
                                x509::NamedCurve::$named_curve,
                            );
                            peer.and_then(|peer| {
                                let mut budget = ec::WorkBudget::new(u32::MAX);
                                ec::$module::agree(&private, &peer, &mut workspace, &mut budget)
                                    .map(|secret| secret.as_bytes().to_vec())
                            })
                        }
                    }};
                }
                let result = match curve {
                    "secp256r1" => agree!(p256, P256),
                    "secp384r1" => agree!(p384, P384),
                    "secp521r1" => agree!(p521, P521),
                    "brainpoolP256r1" => agree!(brainpool_p256, BrainpoolP256),
                    "brainpoolP384r1" => agree!(brainpool_p384, BrainpoolP384),
                    "brainpoolP512r1" => agree!(brainpool_p512, BrainpoolP512),
                    _ => panic!("unknown ECDH curve {curve}"),
                };
                if verdict == 0 {
                    let expected = decode_hex(case["shared"].as_str().unwrap(), &context);
                    assert_eq!(result, Ok(expected), "{context}");
                } else {
                    // The native policy also rejects optional encodings marked acceptable.
                    assert!(
                        matches!(result, Err(Error::Invalid | Error::Argument)),
                        "{context}: {result:?}"
                    );
                }
                counts[verdict] += 1;
            }
        }
        assert_eq!(counts, expected_counts, "{file}");
        assert_eq!(
            document["numberOfTests"],
            counts.into_iter().sum::<u64>(),
            "{file}"
        );
    }
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_ecdsa_keys() {
    let mut workspace = ec::KeyWorkspace::new();
    for (name, expected_counts) in [("PKV", (48, 132)), ("KeyPair", (40, 110))] {
        let file = format!("nist_dss/186-4ecdsa/{name}.rsp");
        let data = corpus(&file);
        // Keep curve headers when a key-pair generation method follows them.
        let data = data
            .lines()
            .map(|line| if line.starts_with("[B.") { "" } else { line })
            .collect::<Vec<_>>()
            .join("\n");
        let mut tested = 0;
        let mut skipped = 0;
        for case in records(&data) {
            if case.optional_field("Qx").is_none() {
                continue;
            }
            let location = format!("{file}:{}", case.line);
            macro_rules! run {
                ($curve:ident) => {{
                    use ec::$curve::{self as curve, COORDINATE_BYTES, PUBLIC_KEY_BYTES};
                    let mut budget = ec::WorkBudget::new(u32::MAX);
                    let public = point::<COORDINATE_BYTES, PUBLIC_KEY_BYTES>(&case, "Qx", "Qy");
                    if name == "PKV" {
                        let result = public.and_then(|key| {
                            curve::validate_public_key(&key, &mut workspace, &mut budget)
                        });
                        let expected = if verdict(&case) {
                            Ok(())
                        } else {
                            Err(Error::Invalid)
                        };
                        assert_eq!(result, expected, "{location}");
                    } else {
                        let private = curve::PrivateKey::from_bytes(
                            scalar::<COORDINATE_BYTES>(&case, "d").unwrap(),
                        );
                        let derived =
                            curve::derive_public_key(&private, &mut workspace, &mut budget)
                                .unwrap_or_else(|error| panic!("{location}: {error:?}"));
                        assert_eq!(derived.as_sec1(), public.unwrap().as_sec1(), "{location}");
                    }
                }};
            }
            nist_curve!(case.group, run, {
                skipped += 1;
                continue;
            });
            tested += 1;
        }
        assert_eq!((tested, skipped), expected_counts, "{file}");
    }
}

#[test]
#[ignore = "requires the checked-out CAVP corpora"]
fn nist_cavp_ecdsa_signs_and_verifies() {
    let mut signing = ec::SigningWorkspace::new();
    let mut verification = ec::VerificationWorkspace::new();
    for (name, expected_counts) in [
        ("SigGen.txt", (180, 540, 0)),
        ("SigVer.rsp", (300, 825, 240)),
    ] {
        let file = format!("nist_dss/186-4ecdsa/{name}");
        let data = corpus(&file);
        let (mut tested, mut skipped, mut rejected) = (0, 0, 0);
        for case in records(&data) {
            let (curve, algorithm) = case.group.split_once(',').unwrap();
            let location = format!("{file}:{}", case.line);
            let generate = name == "SigGen.txt";
            let expected_valid = generate || verdict(&case);
            macro_rules! run {
                ($curve:ident) => {{
                    use ec::$curve::{
                        self as curve, COORDINATE_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
                    };
                    let hashed = digest(algorithm, &case.bytes("Msg"));
                    let mut budget = ec::WorkBudget::new(u32::MAX);
                    let public = point::<COORDINATE_BYTES, PUBLIC_KEY_BYTES>(&case, "Qx", "Qy");
                    let signature = signature::<COORDINATE_BYTES, SIGNATURE_BYTES>(&case);
                    if generate {
                        let private = curve::PrivateKey::from_bytes(
                            scalar::<COORDINATE_BYTES>(&case, "d").unwrap(),
                        );
                        let mut entropy =
                            FixedNonce(Some(scalar::<COORDINATE_BYTES>(&case, "k").unwrap()));
                        let actual = curve::sign_prehashed(
                            &private,
                            public.as_ref().unwrap(),
                            &hashed,
                            &mut entropy,
                            1,
                            &mut signing,
                            &mut budget,
                        )
                        .unwrap_or_else(|error| panic!("{location}: {error:?}"));
                        assert!(entropy.0.is_none(), "{location}");
                        assert_eq!(actual, *signature.as_ref().unwrap(), "{location}");
                    }
                    let result = public.and_then(|key| {
                        signature.and_then(|signature| {
                            curve::verify_prehashed(
                                &key,
                                &hashed,
                                &signature,
                                &mut verification,
                                &mut budget,
                            )
                        })
                    });
                    let expected = if expected_valid {
                        Ok(())
                    } else {
                        Err(Error::Invalid)
                    };
                    assert_eq!(result, expected, "{location}");
                }};
            }
            nist_curve!(curve, run, {
                skipped += 1;
                continue;
            });
            tested += 1;
            rejected += usize::from(!expected_valid);
        }
        assert_eq!((tested, skipped, rejected), expected_counts, "{file}");
    }
}
