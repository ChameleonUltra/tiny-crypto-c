// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_twic_nexgen_key_proof)]

use tiny_crypto_rust::{
    piv::{
        key_proof::{NexgenAlgorithm, NexgenRequest, NexgenRoute, WorkBudget, Workspace},
        CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport,
        TransportError, SHORT_COMMAND_SCRATCH_BYTES,
    },
    tlv::Limits,
    x509::{read_certificate, Certificate, CertificateWorkspace},
    Entropy, EntropyError, Error,
};

#[path = "support/x509_fixture.rs"]
mod x509_fixture;

#[cfg(all(
    tc_capability = "twic-select",
    tc_capability = "x509-signature-native-digest",
    any(
        all(
            tc_capability = "piv-select",
            tc_capability = "rsa2048-pkcs1v15-verify-sha256",
            tc_rsa_verify_pss,
            tc_twic_nexgen_key_proof_v15,
            tc_twic_nexgen_key_proof_pss
        ),
        all(
            tc_capability = "twic-object-certificate-read",
            tc_capability = "p384-ecdsa-verify-prehashed",
            tc_twic_nexgen_key_proof_ecdsa_p384
        )
    )
))]
#[path = "support/nexgen_replay.rs"]
mod nexgen_replay;

fn parse_certificate(bytes: &[u8]) -> Certificate<'_> {
    let limits = Limits {
        max_input: bytes.len(),
        max_value: bytes.len(),
        max_elements: 512,
        max_depth: 16,
    };
    read_certificate(bytes, limits, &mut CertificateWorkspace::<16, 32>::new()).unwrap()
}

fn link_options() -> LinkOptions {
    LinkOptions::new(
        Interface::Contactless,
        LengthFormat::Short,
        20.try_into().unwrap(),
    )
}

struct NoEntropy;
impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
        panic!("proof drew entropy before completing its checks");
    }
}

#[test]
fn unselected_link_refuses_before_work_or_entropy() {
    struct NoExchange;
    impl Transport for NoExchange {
        fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TransportError> {
            panic!("unselected proof exchanged an APDU");
        }
    }
    #[cfg(tc_twic_nexgen_key_proof_v15)]
    let algorithm = NexgenAlgorithm::Pkcs1v15;
    #[cfg(all(not(tc_twic_nexgen_key_proof_v15), tc_twic_nexgen_key_proof_pss))]
    let algorithm = NexgenAlgorithm::Pss;
    #[cfg(all(not(tc_twic_nexgen_key_proof_v15), not(tc_twic_nexgen_key_proof_pss)))]
    let algorithm = NexgenAlgorithm::EcdsaP384;
    let encoded = x509_fixture::certificate(1);
    let mut link_workspace = LinkWorkspace::new();
    let mut transport = NoExchange;
    let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut link = Link::new(
        &mut link_workspace,
        &mut transport,
        &mut command,
        link_options(),
    )
    .unwrap();
    let mut work = WorkBudget::new(4096);
    let result = link.prove_twic_nexgen_key(
        NexgenRequest {
            certificate: &parse_certificate(&encoded),
            route: NexgenRoute::TwicApplication,
            algorithm,
        },
        &mut NoEntropy,
        &mut Workspace::new(),
        &mut work,
        |_, _, _| Err(Error::Invalid),
    );
    assert_eq!(result, Err(CardError::Refused));
    assert_eq!(work.remaining(), 4096);
}

#[cfg(all(
    tc_capability = "twic-select",
    tc_capability = "twic-object-certificate-read",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "p384-ecdsa-verify-prehashed",
    tc_twic_nexgen_key_proof_ecdsa_p384
))]
#[test]
#[ignore = "replays checked-in SC QTL TWIC P-384 card proofs"]
fn captured_p384_proofs_distinguish_the_matching_and_mismatched_card_keys() {
    use nexgen_replay::{hex, FixtureEntropy, Replay};
    use std::{fs, path::PathBuf};
    use tiny_crypto_rust::piv::{
        objects::certificate::{read, EncodedCertificate, ReadProfile, RECOMMENDED_ENCODED_BYTES},
        TwicCompatibility,
    };
    use tiny_crypto_rust::x509::NativeVerifier;

    let root = PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"))
        .join("twic/scqtl/captures");
    for (card, expected) in [
        ("TC-01", Ok(())),
        ("TC-09", Err(CardError::Library(Error::Invalid))),
    ] {
        let directory = root.join(format!("{card}-all-9e-le-00"));
        let fixture = |name| fs::read(directory.join(name)).unwrap();
        let encoded = fixture("card-auth-cert.bin");
        let container = read(&encoded, ReadProfile::Twic, RECOMMENDED_ENCODED_BYTES).unwrap();
        let EncodedCertificate::Plain(der) = container.certificate else {
            panic!("{card}: expected uncompressed card certificate");
        };
        let certificate = parse_certificate(der);
        let seed = [fixture("twic-9e-random.bin")];
        let digest = fixture("twic-9e-challenge.bin");
        let signature = fixture("twic-9e-signature.bin");
        assert_eq!(seed[0].len(), 127);
        assert_eq!(digest.len(), 48);

        // Each recording also contains a PIV proof. Stop at the second SELECT
        // so the TWIC proof is checked against its own command and answer.
        let transcript = fs::read_to_string(directory.join("apdu.txt")).unwrap();
        let mut pairs = transcript.lines().filter(|line| !line.starts_with('#'));
        let select = pairs.next().unwrap();
        assert!(select.starts_with("00a4"));
        let mut proofs = pairs
            .take_while(|line| !line.starts_with("00a4"))
            .filter(|line| line.starts_with("0087149e"));
        let proof = proofs.next().unwrap();
        assert!(proofs.next().is_none());
        let steps = [select, proof].map(|line| {
            let (command, answer) = line.split_once(' ').unwrap();
            (hex(command), hex(answer))
        });
        let mut transport = Replay(Vec::from(steps).into_iter());
        let mut entropy = FixtureEntropy(seed.iter());
        let mut scratch = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let options = LinkOptions::new(
            Interface::Contact,
            LengthFormat::Short,
            20.try_into().unwrap(),
        );
        let mut link = Link::new(&mut scratch, &mut transport, &mut command, options).unwrap();
        link.select_twic(TwicCompatibility::Strict, &mut [0; 512])
            .unwrap();
        let mut crypto = NativeVerifier::default();
        let mut attempts = 0;
        let result = link.prove_twic_nexgen_key(
            NexgenRequest {
                certificate: &certificate,
                route: NexgenRoute::TwicApplication,
                algorithm: NexgenAlgorithm::EcdsaP384,
            },
            &mut entropy,
            &mut Workspace::new(),
            &mut WorkBudget::new(1_000_000),
            |signed, key, budget| {
                attempts += 1;
                assert_eq!(signed.digest, digest);
                assert_eq!(signed.signature, signature);
                assert_eq!(*key, certificate.public_key());
                crypto.verify_digest(signed, key, budget)
            },
        );
        drop(link);
        assert_eq!(attempts, 1, "{card}");
        assert_eq!(result, expected, "{card}");
        assert_eq!(entropy.0.len(), 0, "{card}");
        assert_eq!(transport.0.len(), 0, "{card}");
    }
}

#[cfg(all(
    tc_capability = "piv-select",
    tc_capability = "twic-select",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_rsa_verify_pss,
    tc_twic_nexgen_key_proof_v15,
    tc_twic_nexgen_key_proof_pss
))]
mod replay {
    use super::*;
    use std::path::PathBuf;
    use tiny_crypto_rust::{piv::TwicCompatibility, x509::NativeVerifier};

    use crate::nexgen_replay::{hex, FixtureEntropy, Replay};

    struct FailingEntropy;
    impl Entropy for FailingEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            assert_eq!(bytes.len(), 127);
            bytes.fill(0xff);
            Err(EntropyError)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Scenario {
        Valid,
        ChangedSignature,
        Interrupted,
    }

    struct ProofTransport {
        replay: Replay,
        interrupt: bool,
    }

    impl Transport for ProofTransport {
        fn exchange(
            &mut self,
            command: &[u8],
            response: &mut [u8],
        ) -> Result<usize, TransportError> {
            if self.interrupt && command.starts_with(&[0x00, 0x87]) {
                panic!("transport interrupted the final challenge fragment");
            }
            self.replay.exchange(command, response)
        }
    }

    fn prove(algorithm: NexgenAlgorithm, route: NexgenRoute, scenario: Scenario) {
        let root =
            PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"))
                .join("twic/synthetic/nexgen");
        let encoded = std::fs::read(root.join("card.der")).unwrap();
        let certificate = parse_certificate(&encoded);
        let filename = match algorithm {
            NexgenAlgorithm::Pkcs1v15 => "key-proof-pkcs1v15.txt",
            NexgenAlgorithm::Pss => "key-proof-pss.txt",
            #[cfg(tc_twic_nexgen_key_proof_ecdsa_p384)]
            NexgenAlgorithm::EcdsaP384 => unreachable!(),
        };
        let transcript = std::fs::read_to_string(root.join(filename)).unwrap();
        let [seed, salt, digest, first, last, head, mut tail] =
            <[Vec<u8>; 7]>::try_from(transcript.lines().map(hex).collect::<Vec<_>>()).unwrap();
        assert_eq!(seed.len(), 127);
        assert_eq!(
            salt.len(),
            if algorithm == NexgenAlgorithm::Pss {
                32
            } else {
                0
            }
        );
        let entropy_data = if salt.is_empty() {
            vec![seed]
        } else {
            vec![seed, salt]
        };
        if scenario == Scenario::ChangedSignature {
            tail[0] ^= 1;
        }
        let select = match route {
            NexgenRoute::TwicApplication => (
                hex("00a4040009a0000003672000000100"),
                hex("61144f0ba00000036720000001010379054f03a000007f660802020400020208009000"),
            ),
            NexgenRoute::PivAlternate => (
                hex("00a404000ba00000030800001000010000"),
                hex("61144f0ba00000030800001000010079054f03a000009000"),
            ),
        };
        let exchanges = vec![
            select,
            (first, hex("9000")),
            (last, head),
            (hex("00c0000008"), tail),
        ];
        let mut transport = ProofTransport {
            replay: Replay(exchanges.into_iter()),
            interrupt: scenario == Scenario::Interrupted,
        };
        let mut entropy = FixtureEntropy(entropy_data.iter());
        let mut crypto = NativeVerifier::default();
        let mut work = WorkBudget::new(1_000_000);
        let mut workspace = Workspace::new();
        {
            let mut link_workspace = LinkWorkspace::new();
            let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
            let mut link = Link::new(
                &mut link_workspace,
                &mut transport,
                &mut command,
                link_options(),
            )
            .unwrap();
            let mut response = [0; 512];
            let other_route = match route {
                NexgenRoute::TwicApplication => {
                    link.select_twic(TwicCompatibility::Strict, &mut response)
                        .unwrap();
                    NexgenRoute::PivAlternate
                }
                NexgenRoute::PivAlternate => {
                    link.select_piv(&mut response).unwrap();
                    NexgenRoute::TwicApplication
                }
            };
            let request = |route| NexgenRequest {
                certificate: &certificate,
                route,
                algorithm,
            };
            assert_eq!(
                link.prove_twic_nexgen_key(
                    request(other_route),
                    &mut entropy,
                    &mut workspace,
                    &mut work,
                    |_, _, _| panic!("wrong application invoked the verifier")
                ),
                Err(CardError::Refused),
            );
            assert_eq!(work.remaining(), 1_000_000);
            assert_eq!(entropy.0.len(), entropy_data.len());
            let mut limited = WorkBudget::new(253);
            assert_eq!(
                link.prove_twic_nexgen_key(
                    request(route),
                    &mut entropy,
                    &mut workspace,
                    &mut limited,
                    |_, _, _| panic!("exhausted proof invoked the verifier")
                ),
                Err(CardError::Library(Error::Limit)),
            );
            assert_eq!(entropy.0.len(), entropy_data.len());
            let mut failed = WorkBudget::new(1_000_000);
            assert_eq!(
                link.prove_twic_nexgen_key(
                    request(route),
                    &mut FailingEntropy,
                    &mut workspace,
                    &mut failed,
                    |_, _, _| panic!("failed entropy invoked the verifier"),
                ),
                Err(CardError::Library(Error::Entropy)),
            );
            assert_eq!(failed.remaining(), 1_000_000 - 127);
            if scenario == Scenario::Interrupted {
                let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    link.prove_twic_nexgen_key(
                        request(route),
                        &mut entropy,
                        &mut workspace,
                        &mut work,
                        |_, _, _| panic!("signature verification ran after interrupted transport"),
                    )
                }));
                assert!(interrupted.is_err());
                assert!(link.select_piv(&mut response).is_err());
                drop(link);
                assert_eq!(transport.replay.0.len(), 2);
                return;
            }
            let mut attempts = 0;
            let result = link.prove_twic_nexgen_key(
                request(route),
                &mut entropy,
                &mut workspace,
                &mut work,
                |signed, key, budget| {
                    attempts += 1;
                    assert_eq!(signed.digest, digest);
                    assert_eq!(*key, certificate.public_key());
                    crypto.verify_digest(signed, key, budget)
                },
            );
            assert_eq!(
                result,
                if scenario == Scenario::ChangedSignature {
                    Err(CardError::Library(Error::Invalid))
                } else {
                    Ok(())
                }
            );
            assert_eq!(attempts, 1);
        }
        assert_eq!(entropy.0.len(), 0);
        assert_eq!(transport.replay.0.len(), 0);
    }

    #[test]
    fn legacy_application_refuses_before_work_or_entropy() {
        let select = (
            hex("00a4040009a0000003672000000100"),
            hex("61164f0ba00000036720000001010179074f05a0000003677f660802020400020208009000"),
        );
        let mut replay = Replay(vec![select].into_iter());
        let mut link_workspace = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut link = Link::new(
            &mut link_workspace,
            &mut replay,
            &mut command,
            link_options(),
        )
        .unwrap();
        link.select_twic(TwicCompatibility::Strict, &mut [0; 64])
            .unwrap();
        let encoded = x509_fixture::certificate(1);
        let mut work = WorkBudget::new(4096);
        assert_eq!(
            link.prove_twic_nexgen_key(
                NexgenRequest {
                    certificate: &parse_certificate(&encoded),
                    route: NexgenRoute::TwicApplication,
                    algorithm: NexgenAlgorithm::Pkcs1v15,
                },
                &mut NoEntropy,
                &mut Workspace::new(),
                &mut work,
                |_, _, _| panic!("Legacy proof invoked the verifier"),
            ),
            Err(CardError::Library(Error::Unsupported)),
        );
        assert_eq!(work.remaining(), 4096);
    }

    #[test]
    #[ignore = "replays a checked-in synthetic TWIC NEXGEN vector"]
    fn interrupted_challenge_stops_the_link() {
        prove(
            NexgenAlgorithm::Pss,
            NexgenRoute::TwicApplication,
            Scenario::Interrupted,
        );
    }

    #[test]
    #[ignore = "replays checked-in synthetic TWIC NEXGEN vectors"]
    fn hashes_a_full_challenge_with_each_padding_and_route() {
        prove(
            NexgenAlgorithm::Pkcs1v15,
            NexgenRoute::TwicApplication,
            Scenario::Valid,
        );
        prove(
            NexgenAlgorithm::Pss,
            NexgenRoute::PivAlternate,
            Scenario::Valid,
        );
        prove(
            NexgenAlgorithm::Pss,
            NexgenRoute::TwicApplication,
            Scenario::ChangedSignature,
        );
    }
}
