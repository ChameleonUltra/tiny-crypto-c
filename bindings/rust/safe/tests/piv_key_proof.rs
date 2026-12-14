// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_ordinary_key_proof)]

use tiny_crypto_rust::{
    piv::{
        key_proof::{Policy, Request, Slot, WorkBudget, Workspace},
        CardError, CardProfile, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace,
        Transport, TransportError, SHORT_COMMAND_SCRATCH_BYTES,
    },
    tlv::Limits,
    x509::{read_certificate, Certificate, CertificateWorkspace, UtcTime},
    Entropy, EntropyError, Error,
};

#[path = "support/x509_fixture.rs"]
mod x509_fixture;

fn policy() -> Policy {
    Policy::new(CardProfile::Piv, UtcTime::new(2026, 3, 1, 0, 0, 0).unwrap())
}

fn parse_certificate(bytes: &[u8]) -> Certificate<'_> {
    let limits = Limits {
        max_input: bytes.len(),
        max_value: bytes.len(),
        max_elements: 512,
        max_depth: 16,
    };
    read_certificate(bytes, limits, &mut CertificateWorkspace::<16, 32>::new()).unwrap()
}

fn link_options(interface: Interface) -> LinkOptions {
    LinkOptions::new(interface, LengthFormat::Short, 20.try_into().unwrap())
}

struct CountEntropy<'a> {
    digest: &'a [u8],
    calls: usize,
}

impl Entropy for CountEntropy<'_> {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        if bytes.len() != self.digest.len() {
            return Err(EntropyError);
        }
        self.calls += 1;
        bytes.copy_from_slice(self.digest);
        Ok(())
    }
}

#[test]
fn parameters_require_digital_signature_key_usage() {
    let encoded = x509_fixture::certificate(1);
    let certificate = parse_certificate(&encoded);
    assert_eq!(policy().parameters(&certificate), Err(Error::Invalid));
}

#[test]
fn an_unselected_link_refuses_before_work_or_entropy() {
    #[derive(Default)]
    struct NoExchange(usize);
    impl Transport for NoExchange {
        fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TransportError> {
            self.0 += 1;
            Err(TransportError)
        }
    }

    let encoded = x509_fixture::certificate(1);
    let certificate = parse_certificate(&encoded);
    let mut link_workspace = LinkWorkspace::new();
    let mut transport = NoExchange::default();
    let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut link = Link::new(
        &mut link_workspace,
        &mut transport,
        &mut command,
        link_options(Interface::Contactless),
    )
    .unwrap();
    let mut entropy = CountEntropy {
        digest: &[0; 32],
        calls: 0,
    };
    let mut work = WorkBudget::new(4096);
    let result = link.prove_key(
        Request {
            certificate: &certificate,
            slot: Slot::CardAuthentication,
            policy: policy(),
        },
        &mut entropy,
        &mut Workspace::new(),
        &mut work,
        |_, _, _| Err(Error::Invalid),
    );
    assert_eq!(result, Err(CardError::Refused));
    assert_eq!(work.remaining(), 4096);
    assert_eq!(entropy.calls, 0);
    drop(link);
    assert_eq!(transport.0, 0);
}

#[cfg(all(
    tc_capability = "piv-select",
    tc_capability = "piv-object-certificate-slot-decode",
    tc_capability = "x509-signature-native-digest",
    any(
        tc_capability = "piv-key-proof-ecdsa-p256",
        tc_capability = "piv-key-proof-ecdsa-p384",
        tc_capability = "piv-key-proof-rsa2048-pkcs1v15",
        tc_capability = "piv-key-proof-rsa2048-pss"
    )
))]
mod captured {
    use super::*;
    use std::path::PathBuf;
    use tiny_crypto_rust::{
        gzip,
        piv::objects::certificate::{decode, DecodeProfile, RECOMMENDED_ENCODED_BYTES},
        x509::{DigestSignature, NativeVerifier},
        DigestAlgorithm,
    };

    fn vector_root() -> PathBuf {
        PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"))
    }

    fn hex(encoded: &str) -> Vec<u8> {
        encoded
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn encode_element(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match value.len() {
            0..=127 => out.push(value.len() as u8),
            128..=255 => out.extend([0x81, value.len() as u8]),
            _ => {
                out.push(0x82);
                out.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
            }
        }
        out.extend(value);
        out
    }

    type Exchange = (Vec<u8>, Vec<u8>);

    struct Replay {
        steps: Vec<Exchange>,
        sent: usize,
    }

    impl Transport for Replay {
        fn exchange(
            &mut self,
            command: &[u8],
            response: &mut [u8],
        ) -> Result<usize, TransportError> {
            let (expected, answer) = self.steps.get(self.sent).ok_or(TransportError)?;
            if command != expected || response.len() < answer.len() {
                return Err(TransportError);
            }
            response[..answer.len()].copy_from_slice(answer);
            self.sent += 1;
            Ok(answer.len())
        }
    }

    struct Fixture {
        select: Exchange,
        certificate: Vec<u8>,
        digest: Vec<u8>,
        challenge: Vec<u8>,
        response: Vec<u8>,
    }

    impl Fixture {
        fn read(card: u8, algorithm: &str, slot: &str, certificate: &str) -> Self {
            let vectors = vector_root();
            let path = vectors.join(format!("piv/sm_captures/fixtures/sd33_card{card}.txt"));
            let fixture = std::fs::read_to_string(path).unwrap();
            let mut select_response = fixture
                .lines()
                .find_map(|line| line.strip_prefix("select "))
                .map(hex)
                .unwrap();
            select_response.extend([0x90, 0]);
            let prefix = format!("authenticate {algorithm} {slot} 81 ");
            let mut record = fixture
                .lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .unwrap()
                .split_ascii_whitespace();
            let challenge = hex(record.next().unwrap());
            let response = hex(record.next().unwrap());
            let object = format!("object {certificate} ");
            let container = fixture
                .lines()
                .find_map(|line| line.strip_prefix(&object))
                .map(hex)
                .unwrap();
            let mut der = [0; 4096];
            let certificate = decode(
                &container,
                DecodeProfile::PivSlot,
                RECOMMENDED_ENCODED_BYTES,
                &mut gzip::Workspace::new(),
                &mut gzip::WorkBudget::new(1_000_000),
                &mut der,
            )
            .unwrap()
            .certificate
            .as_ref()
            .to_vec();
            Self {
                select: (hex("00a404000ba00000030800001000010000"), select_response),
                certificate,
                digest: challenge[challenge.len() - 32..].to_vec(),
                challenge,
                response,
            }
        }

        fn replay(&self, algorithm: u8, slot: u8, damage: bool) -> Replay {
            let mut inner = vec![0x82, 0];
            inner.extend(encode_element(0x81, &self.challenge));
            let data = encode_element(0x7c, &inner);
            let mut reply = self.response.clone();
            if damage {
                *reply.last_mut().unwrap() ^= 1;
            }
            let mut steps = vec![self.select.clone()];
            let remaining = if data.len() > 255 {
                let mut first = vec![0x10, 0x87, algorithm, slot, 255];
                first.extend(&data[..255]);
                steps.push((first, vec![0x90, 0]));
                &data[255..]
            } else {
                data.as_slice()
            };
            let mut command = vec![0, 0x87, algorithm, slot, remaining.len() as u8];
            command.extend(remaining);
            command.push(0);
            let get_response = if reply.len() > 256 {
                let tail = reply.split_off(256);
                reply.extend([0x61, tail.len() as u8]);
                Some(tail)
            } else {
                reply.extend([0x90, 0]);
                None
            };
            steps.push((command, reply));
            if let Some(mut tail) = get_response {
                let length = tail.len() as u8;
                tail.extend([0x90, 0]);
                steps.push((vec![0, 0xc0, 0, 0, length], tail));
            }
            Replay { sent: 0, steps }
        }
    }

    fn prove(fixture: &Fixture, algorithm: u8, signature: DigestSignature, damage: bool) {
        let certificate = parse_certificate(&fixture.certificate);
        let mut replay = fixture.replay(algorithm, 0x9e, damage);
        let mut link_workspace = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let digest = fixture.digest.as_slice();
        let mut entropy = CountEntropy { digest, calls: 0 };
        let mut crypto = NativeVerifier::default();
        let mut callbacks = 0;
        let pss = matches!(signature, DigestSignature::RsaPss { .. });
        let request_policy = policy();
        #[cfg(tc_piv_key_proof_rsa_pss)]
        let request_policy = if pss {
            request_policy.with_rsa_padding(tiny_crypto_rust::piv::key_proof::RsaPadding::Pss)
        } else {
            request_policy
        };
        let parameters = request_policy.parameters(&certificate).unwrap();
        assert_eq!(parameters.algorithm, algorithm);
        assert_eq!(parameters.signature, signature);
        {
            let mut link = Link::new(
                &mut link_workspace,
                &mut replay,
                &mut command,
                link_options(Interface::Contactless),
            )
            .unwrap();
            link.select_piv(&mut [0; 128]).unwrap();
            let mut workspace = Workspace::new();
            let mut work = WorkBudget::new(1_000_000);
            let request = |slot| Request {
                certificate: &certificate,
                slot,
                policy: request_policy,
            };
            assert_eq!(
                link.prove_key(
                    request(Slot::PivAuthentication),
                    &mut entropy,
                    &mut workspace,
                    &mut work,
                    |_, _, _| Err(Error::Invalid),
                ),
                Err(CardError::Refused)
            );
            assert_eq!(work.remaining(), 1_000_000);
            assert_eq!(entropy.calls, 0);
            let result = link.prove_key(
                request(Slot::CardAuthentication),
                &mut entropy,
                &mut workspace,
                &mut work,
                |signed, key, budget| {
                    callbacks += 1;
                    assert_eq!(signed.algorithm, signature);
                    assert_eq!(signed.digest, digest);
                    assert_eq!(*key, certificate.public_key());
                    crypto.verify_digest(signed, key, budget)
                },
            );
            assert_eq!(
                result,
                if damage {
                    Err(Error::Invalid.into())
                } else {
                    Ok(())
                }
            );
            assert!(work.remaining() < 1_000_000);
        }
        assert_eq!(replay.sent, replay.steps.len());
        assert_eq!(entropy.calls, if pss { 2 } else { 1 });
        assert_eq!(callbacks, 1);
    }

    #[cfg(tc_capability = "piv-key-proof-ecdsa-p256")]
    #[test]
    #[ignore = "requires the SD33 PIV transcript and certificate"]
    fn transport_unwind_stops_key_proof_before_signature_verification() {
        struct FailsOnce(Replay);
        impl Transport for FailsOnce {
            fn exchange(
                &mut self,
                command: &[u8],
                response: &mut [u8],
            ) -> Result<usize, TransportError> {
                if command[1] == 0x87 {
                    panic!("transport interrupted key proof");
                }
                self.0.exchange(command, response)
            }
        }

        let fixture = Fixture::read(4, "11", "9e", "5fc101");
        let certificate = parse_certificate(&fixture.certificate);
        let mut transport = FailsOnce(fixture.replay(0x11, 0x9e, false));
        let mut link_workspace = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut link = Link::new(
            &mut link_workspace,
            &mut transport,
            &mut command,
            link_options(Interface::Contactless),
        )
        .unwrap();
        link.select_piv(&mut [0; 128]).unwrap();
        let mut entropy = CountEntropy {
            digest: &fixture.digest,
            calls: 0,
        };
        let mut proof = Workspace::new();
        let mut work = WorkBudget::new(1_000_000);
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            link.prove_key(
                Request {
                    certificate: &certificate,
                    slot: Slot::CardAuthentication,
                    policy: policy(),
                },
                &mut entropy,
                &mut proof,
                &mut work,
                |_, _, _| panic!("signature verifier called after transport failure"),
            )
        }));
        assert!(interrupted.is_err());
        assert!(link.select_piv(&mut [0; 128]).is_err());
        assert_eq!(entropy.calls, 1);
        drop(link);
        assert_eq!(transport.0.sent, 1);
    }

    fn p384_fixture() -> Fixture {
        let mut fixture = Fixture::read(4, "11", "9e", "5fc101");
        let vector =
            std::fs::read_to_string(vector_root().join("piv/synthetic/key-proof-p384.txt"))
                .unwrap();
        let mut fields = vector.lines().map(hex);
        fixture.certificate = fields.next().unwrap();
        fixture.digest = fields.next().unwrap();
        fixture.challenge = fixture.digest.clone();
        fixture.response = fields.next().unwrap();
        fixture
    }

    #[cfg(tc_capability = "piv-key-proof-ecdsa-p384")]
    #[test]
    #[ignore = "requires the synthetic P-384 proof vector"]
    fn proves_p384_with_a_sha384_digest() {
        let fixture = p384_fixture();
        let signature = DigestSignature::Ecdsa {
            hash: DigestAlgorithm::Sha384,
        };
        prove(&fixture, 0x14, signature, false);
        prove(&fixture, 0x14, signature, true);
    }

    #[cfg(not(tc_capability = "piv-key-proof-ecdsa-p384"))]
    #[test]
    #[ignore = "requires the synthetic P-384 proof certificate"]
    fn refuses_a_curve_omitted_from_the_piv_profile() {
        let fixture = p384_fixture();
        let certificate = parse_certificate(&fixture.certificate);
        assert_eq!(policy().parameters(&certificate), Err(Error::Unsupported));
        let mut replay = Replay {
            steps: vec![fixture.select],
            sent: 0,
        };
        let mut link_workspace = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut entropy = CountEntropy {
            digest: &fixture.digest,
            calls: 0,
        };
        let mut work = WorkBudget::new(1_000_000);
        {
            let mut link = Link::new(
                &mut link_workspace,
                &mut replay,
                &mut command,
                link_options(Interface::Contact),
            )
            .unwrap();
            link.select_piv(&mut [0; 128]).unwrap();
            assert_eq!(
                link.prove_key(
                    Request {
                        certificate: &certificate,
                        slot: Slot::CardAuthentication,
                        policy: policy()
                    },
                    &mut entropy,
                    &mut Workspace::new(),
                    &mut work,
                    |_, _, _| Err(Error::Invalid),
                ),
                Err(Error::Unsupported.into())
            );
        }
        assert_eq!(entropy.calls, 0);
        assert_eq!(work.remaining(), 1_000_000);
        assert_eq!(replay.sent, 1);
    }

    #[cfg(any(
        tc_capability = "piv-key-proof-ecdsa-p256",
        tc_capability = "piv-key-proof-rsa2048-pkcs1v15"
    ))]
    #[test]
    #[ignore = "requires the SD33 PIV transcripts and certificates"]
    fn verifies_card_authentication_and_rejects_changed_signatures() {
        #[cfg(tc_capability = "piv-key-proof-ecdsa-p256")]
        {
            let fixture = Fixture::read(4, "11", "9e", "5fc101");
            let signature = DigestSignature::Ecdsa {
                hash: DigestAlgorithm::Sha256,
            };
            prove(&fixture, 0x11, signature, false);
            prove(&fixture, 0x11, signature, true);
        }
        #[cfg(tc_capability = "piv-key-proof-rsa2048-pkcs1v15")]
        {
            let fixture = Fixture::read(2, "07", "9e", "5fc101");
            let signature = DigestSignature::RsaPkcs1v15 {
                hash: DigestAlgorithm::Sha256,
            };
            prove(&fixture, 0x07, signature, false);
            prove(&fixture, 0x07, signature, true);
        }
    }

    #[cfg(tc_capability = "piv-key-proof-rsa2048-pss")]
    #[test]
    #[ignore = "requires the synthetic RSA-PSS proof vector"]
    fn proves_rsa_pss_with_the_selected_hash_and_salt_length() {
        let root = vector_root();
        let mut fixture = Fixture::read(2, "07", "9e", "5fc101");
        fixture.certificate = std::fs::read(root.join("twic/synthetic/nexgen/card.der")).unwrap();
        let vector =
            std::fs::read_to_string(root.join("piv/synthetic/key-proof-rsa2048-pss.txt")).unwrap();
        let mut fields = vector.lines().map(hex);
        fixture.digest = fields.next().unwrap();
        fixture.challenge = fields.next().unwrap();
        fixture.response = fields.next().unwrap();
        let signature = DigestSignature::RsaPss {
            hash: DigestAlgorithm::Sha256,
            mgf_hash: DigestAlgorithm::Sha256,
            salt_bytes: 32,
        };
        prove(&fixture, 0x07, signature, false);
        prove(&fixture, 0x07, signature, true);
    }

    #[cfg(all(
        tc_capability = "piv-key-proof-ecdsa-p256",
        tc_piv_vci,
        tc_capability = "piv-sm-cs2"
    ))]
    #[test]
    #[ignore = "requires the synthetic secure messaging and SD33 proof vectors"]
    fn protected_9e_then_9a_after_vci() {
        use tiny_crypto_rust::piv::secure::{
            SecureScratch, SessionStorage, Suite, VciMode, Workspace as CryptoWorkspace,
            COMMAND_SCRATCH_BYTES, DISCOVERY_RESPONSE_BYTES, KEY_RESPONSE_BYTES,
        };

        let card_auth = Fixture::read(4, "11", "9e", "5fc101");
        let piv_auth = Fixture::read(4, "11", "9a", "5fc105");
        let card_certificate = parse_certificate(&card_auth.certificate);
        let piv_certificate = parse_certificate(&piv_auth.certificate);
        let directory = vector_root().join("piv/synthetic/sm");
        let data = std::fs::read_to_string(directory.join("key-proof-p256.txt")).unwrap();
        let steps = data.lines().map(|row| {
            let mut columns = row.split_ascii_whitespace();
            columns.next().unwrap();
            (hex(columns.next().unwrap()), hex(columns.next().unwrap()))
        });
        let session = std::fs::read_to_string(directory.join("p256.txt")).unwrap();
        let mut session = session.lines().map(hex);
        let peer_key = session.next().unwrap();
        let peer_certificate = session.next().unwrap();
        let mut replay = Replay {
            steps: std::iter::once(card_auth.select.clone())
                .chain(steps)
                .collect(),
            sent: 0,
        };
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut link_workspace = LinkWorkspace::new();
        let mut session = SessionStorage::new();
        let mut crypto = CryptoWorkspace::new();
        let mut key_response = [0; KEY_RESPONSE_BYTES];
        let mut secure_command = [0; COMMAND_SCRATCH_BYTES];
        let mut proof_workspace = Workspace::new();
        let mut verifier = NativeVerifier::default();
        let mut work = WorkBudget::new(1_000_000);
        {
            let mut link = Link::new(
                &mut link_workspace,
                &mut replay,
                &mut command,
                link_options(Interface::Contactless),
            )
            .unwrap();
            link.select_piv(&mut [0; 128]).unwrap();
            let mut scalar_one = [0; 32];
            scalar_one[31] = 1;
            link.with_secure_messaging(
                Suite::Cs2,
                &[0; 8],
                &mut CountEntropy {
                    digest: &scalar_one,
                    calls: 0,
                },
                SecureScratch {
                    session: &mut session,
                    crypto: &mut crypto,
                    key_response: &mut key_response,
                    command: &mut secure_command,
                },
                |cvc| {
                    if cvc != peer_certificate {
                        return Err(Error::Invalid);
                    }
                    let offset = cvc
                        .windows(peer_key.len())
                        .position(|part| part == peer_key)
                        .ok_or(Error::Invalid)?;
                    Ok(&cvc[offset..offset + peer_key.len()])
                },
                |protected| {
                    let mut entropy = CountEntropy {
                        digest: &piv_auth.digest,
                        calls: 0,
                    };
                    let request = || Request {
                        certificate: &piv_certificate,
                        slot: Slot::PivAuthentication,
                        policy: policy(),
                    };
                    assert_eq!(
                        protected.prove_key(
                            request(),
                            &mut entropy,
                            &mut proof_workspace,
                            &mut work,
                            |_, _, _| Err(Error::Invalid)
                        ),
                        Err(CardError::Refused)
                    );
                    assert_eq!(entropy.calls, 0);

                    protected.prove_key(
                        Request {
                            certificate: &card_certificate,
                            slot: Slot::CardAuthentication,
                            policy: policy(),
                        },
                        &mut CountEntropy {
                            digest: &card_auth.digest,
                            calls: 0,
                        },
                        &mut proof_workspace,
                        &mut work,
                        |signed, key, budget| verifier.verify_digest(signed, key, budget),
                    )?;
                    let mut discovery = [0; DISCOVERY_RESPONSE_BYTES];
                    let mode = protected
                        .read_vci_discovery(&mut discovery)?
                        .establish(None)?;
                    assert_eq!(mode, VciMode::WithoutPairing);
                    protected.prove_key(
                        request(),
                        &mut entropy,
                        &mut proof_workspace,
                        &mut work,
                        |signed, key, budget| verifier.verify_digest(signed, key, budget),
                    )?;
                    assert_eq!(entropy.calls, 1);
                    Ok(())
                },
            )
            .unwrap();
        }
        assert_eq!(replay.sent, replay.steps.len());
    }
}
