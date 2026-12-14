// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_native_provider)]

use tiny_crypto_rust::{
    x509::{
        AlgorithmIdentifier, NamedCurve, NativeVerifier, PublicKey, PublicKeyKind, SignatureBudget,
    },
    Error,
};

fn hex(input: &str) -> Vec<u8> {
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn ec_key(point: &[u8]) -> PublicKey<'_> {
    PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: b"\x2a\x86\x48\xce\x3d\x02\x01",
            parameters: Some(b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"),
        },
        kind: PublicKeyKind::Ec {
            curve: Some(NamedCurve::P256),
            curve_oid: b"\x2a\x86\x48\xce\x3d\x03\x01\x07",
        },
        encoded_key: point,
        bits: core::num::NonZeroU32::new(256),
    }
}

const P256_POINT: &str = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
const P256_SIGNATURE: &str = "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";

#[cfg(all(
    tc_capability = "key-challenge-ecdsa",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "p256-ecdsa-verify-prehashed"
))]
#[test]
fn ecdsa_key_challenge_checks_the_original_digest() {
    use tiny_crypto_rust::{
        x509::challenge::{WorkBudget, Workspace},
        DigestAlgorithm, Entropy, EntropyError,
    };

    struct VectorDigest(Vec<u8>);

    impl Entropy for VectorDigest {
        fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
            output.copy_from_slice(&self.0);
            Ok(())
        }
    }

    // Use the RFC 6979 digest and DER signature already exercised by the verifier.
    let mut entropy = VectorDigest(hex(
        "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
    ));
    let point = hex(P256_POINT);
    let key = ec_key(&point);
    let signature = hex(P256_SIGNATURE);
    let mut workspace = Workspace::new();
    let mut verifier = NativeVerifier::default();
    for expected in [Ok(()), Err(Error::Invalid)] {
        let mut budget = WorkBudget::new(100_000);
        let pending = workspace
            .prepare(key, DigestAlgorithm::Sha256, &mut entropy, &mut budget)
            .unwrap();
        assert_eq!(
            pending.verify(&signature, &mut budget, |message, issuer, work| {
                verifier.verify_digest(message, issuer, work)
            }),
            expected,
        );
        entropy.0[0] ^= 1;
    }
}

#[cfg(tc_capability = "x509-signature-native-message")]
#[test]
fn built_in_message_verifier_uses_the_selected_hash_and_curve() {
    use tiny_crypto_rust::x509::{MessagePart, SignedMessage};
    // RFC 6979 P-256 SHA-256 "sample" vector, encoded as DER ECDSA-Sig-Value.
    let point = hex(P256_POINT);
    let key = ec_key(&point);
    let signature = hex(P256_SIGNATURE);
    let mut parts = [MessagePart::new(b"sam"), MessagePart::new(b"ple")];
    let mut provider = NativeVerifier::default();
    let mut budget = SignatureBudget::new(100_000);
    let algorithm = AlgorithmIdentifier {
        oid: b"\x2a\x86\x48\xce\x3d\x04\x03\x02",
        parameters: None,
    };
    let message = SignedMessage {
        parts: &parts,
        algorithm,
        signature: &signature,
    };
    let outcome = provider.verify_message(&message, &key, &mut budget);
    if cfg!(all(
        tc_capability = "p256-ecdsa-verify-prehashed",
        tc_capability = "sha256"
    )) {
        assert_eq!(outcome, Ok(()));
        parts[0] = MessagePart::new(b"bad");
        let message = SignedMessage {
            parts: &parts,
            algorithm,
            signature: &signature,
        };
        assert_eq!(
            provider.verify_message(&message, &key, &mut budget),
            Err(Error::Invalid)
        );
    } else {
        assert_eq!(outcome, Err(Error::Unsupported));
    }
}

#[cfg(tc_capability = "x509-signature-native-digest")]
#[test]
fn built_in_digest_verifier_uses_the_selected_curve() {
    use tiny_crypto_rust::{
        x509::{DigestSignature, SignedDigest},
        DigestAlgorithm,
    };
    let point = hex(P256_POINT);
    let key = ec_key(&point);
    let signature = hex(P256_SIGNATURE);
    let mut digest = hex("af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf");
    let algorithm = DigestSignature::Ecdsa {
        hash: DigestAlgorithm::Sha256,
    };
    let signed = SignedDigest {
        digest: &digest,
        algorithm,
        signature: &signature,
    };
    let mut provider = NativeVerifier::default();
    let mut budget = SignatureBudget::new(100_000);
    let outcome = provider.verify_digest(&signed, &key, &mut budget);
    if cfg!(tc_capability = "p256-ecdsa-verify-prehashed") {
        assert_eq!(outcome, Ok(()));
        // RFC 5480 2.2 compressed form of the same RFC 6979 public key.
        let mut compressed = point[..33].to_vec();
        compressed[0] = 0x02 | (point[64] & 1);
        assert_eq!(
            provider.verify_digest(&signed, &ec_key(&compressed), &mut budget),
            Err(Error::Unsupported)
        );
        digest[0] ^= 1;
        let signed = SignedDigest {
            digest: &digest,
            algorithm,
            signature: &signature,
        };
        assert_eq!(
            provider.verify_digest(&signed, &key, &mut budget),
            Err(Error::Invalid)
        );
    } else {
        assert_eq!(outcome, Err(Error::Unsupported));
    }
}

#[cfg(all(
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256"
))]
#[path = "support/rsa_v15.rs"]
mod rsa_fixture;

#[cfg(all(
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256"
))]
#[test]
fn built_in_provider_verifies_an_exact_rsa_profile() {
    use tiny_crypto_rust::{
        x509::{DigestSignature, SignedDigest},
        DigestAlgorithm,
    };
    let (modulus, exponent, digest, signature) = rsa_fixture::vector::<256, 32>("2048", "sha256");
    let key = PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",
            parameters: Some(b"\x05\x00"),
        },
        kind: PublicKeyKind::Rsa {
            modulus: &modulus,
            exponent: &exponent,
            pss_only: false,
        },
        encoded_key: &modulus,
        bits: core::num::NonZeroU32::new(2048),
    };
    let algorithm = DigestSignature::RsaPkcs1v15 {
        hash: DigestAlgorithm::Sha256,
    };
    let signed = SignedDigest {
        digest: &digest,
        algorithm,
        signature: &signature,
    };
    let mut provider = NativeVerifier::default();
    assert_eq!(
        provider.verify_digest(&signed, &key, &mut SignatureBudget::new(100_000)),
        Ok(())
    );
}
