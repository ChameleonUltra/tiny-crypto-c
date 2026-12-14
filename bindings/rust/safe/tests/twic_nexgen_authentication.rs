// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "twic-nexgen-authenticate",
    any(tc_twic_nexgen_key_proof_v15, tc_twic_nexgen_key_proof_pss),
    tc_capability = "twic-select",
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-signature-native-message",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]

#[cfg(tc_capability = "twic-nexgen-authenticate-live")]
#[path = "support/gzip.rs"]
mod gzip;
#[path = "support/nexgen_replay.rs"]
mod nexgen_replay;

use nexgen_replay::{hex, FixtureEntropy, Replay};
use tiny_crypto_rust::{
    cms::path::{trust::Scratch as CmsScratch, SignerWorkspace},
    piv::{
        certificate_profile::{read, Profile, Usage},
        key_proof::{NexgenAlgorithm, WorkBudget, Workspace},
        nexgen_authentication::{
            AuthenticationError, Cancellation, Check, Credential, Execution, Policy, Scratch,
        },
        objects::ContainerEncoding,
        CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport,
        TransportError, TwicCompatibility, SHORT_COMMAND_SCRATCH_BYTES,
    },
    tlv::Limits,
    twic_ccl::{CclError, Publication, SnapshotSlot, SnapshotStore},
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, SearchWorkspace,
        },
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{self, Context, Evidence, EvidencePolicy},
        trust_anchor::TrustAnchors,
        CertificateWorkspace, NativeVerifier, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};

const MAX_WORK: usize = 10_000_000;
const LIMITS: Limits = Limits {
    max_input: 16384,
    max_value: 16384,
    max_elements: 256,
    max_depth: 24,
};
const CAPACITY: PathCapacity = PathCapacity {
    frames: 24,
    extension_oids: 32,
    name_scalars: 128,
    name_attributes: 16,
    policy_nodes: 64,
    policy_edges: 128,
    policy_expected: 128,
    policy_mappings: 16,
    policies: 32,
    certificates: 3,
};

struct TransportWithUpdate<Update> {
    replay: Replay,
    update: Update,
}

impl<Update: FnMut()> Transport for TransportWithUpdate<Update> {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let length = self.replay.exchange(command, response)?;
        if self.replay.0.len() == 0 {
            (self.update)();
        }
        Ok(length)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Case {
    Accept,
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    OcspGood,
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    OcspRevoked,
    WrongChuid,
    BadProof,
    MissingEvidence,
    Cancelled,
    Stale,
    Replaced,
    ExpiredChuid,
}

#[cfg(tc_capability = "x509-revocation-ocsp")]
fn card_ocsp<'der, 'scratch>(
    response: &'der [u8],
    slots: &'scratch mut [revocation::OcspResponse<'der>],
) -> revocation::LeafOcspEvidence<'der, 'scratch> {
    revocation::LeafOcspEvidence {
        response,
        slots,
        max_responses: std::num::NonZeroUsize::MIN,
        max_certificates: 0,
    }
}

#[test]
#[ignore = "requires checked-in signed TWIC fixtures and APDU transcripts"]
fn authenticates_one_nexgen_card_with_current_cancellation_and_live_proof() {
    let root = std::path::PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").unwrap())
        .join("twic/synthetic/nexgen");
    let read_file = |name| std::fs::read(root.join(name)).unwrap();
    let card_der = read_file("card.der");
    let signed_chuid = read_file("signed-chuid.bin");
    let wrong_chuid = read_file("../legacy/signed-chuid.bin");
    let issuer_der = read_file("issuer.der");
    let root_der = read_file("root.der");
    let expected_signer = read_file("signer.der");
    let issuer_crl = read_file("issuer-crl.der");
    let root_crl = read_file("root-crl.der");
    let anchors_der = read_file("trust-anchors.der");

    let mut parser = CertificateWorkspace::<24, 32>::new();
    let mut anchor = TrustAnchors::new(&anchors_der, LIMITS, &mut parser)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    anchor.allows_crl_signing = true;
    let anchors = [AnchorRecord::new(anchor)];
    let candidates = [
        CertificateDer::new(&issuer_der),
        CertificateDer::new(&root_der),
    ];
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut crls = Index::new(&mut slots);
    let mut parse_work = MAX_WORK;
    for crl in [&root_crl, &issuer_crl] {
        crls.push_der(crl, LIMITS, &mut parser, &mut parse_work)
            .unwrap();
    }
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap();
    let ends_on_expired_chuid = UtcTime::new(2028, 1, 1, 0, 0, 0).unwrap();
    let path = PathOptions::new(at, LIMITS, 3, LIMITS.max_input, MAX_WORK);
    let trust_policy = trust::Policy {
        certificate: path,
        revocation: revocation::Options {
            signer_policy: path,
            max_candidate_bytes: LIMITS.max_input,
            delta_policy: DeltaPolicy::CompleteOnly,
            order_policy: OrderPolicy::Number,
            clock_skew_seconds: 0,
            max_age_seconds: 0,
        },
        evidence: EvidencePolicy::Required,
        max_candidates: 8,
    };
    let context = Context::new(source, &crls, trust_policy).unwrap();
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let mut root_only_slots = [RecordSlot::new()];
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let mut root_only = Index::new(&mut root_only_slots);
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    root_only
        .push_der(&root_crl, LIMITS, &mut parser, &mut parse_work)
        .unwrap();
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let ocsp_context = Context::new(source, &root_only, trust_policy).unwrap();
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let good_response = read_file("card-ocsp-good.der");
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let revoked_response = read_file("card-ocsp-revoked.der");
    let empty = Index::new(&mut []);
    let missing = Context::new(source, &empty, trust_policy).unwrap();
    let identity = read(
        &card_der,
        Profile::TwicNexgen,
        Usage::CardAuthentication,
        LIMITS,
        &mut parser,
        &mut parse_work,
    )
    .unwrap();

    #[cfg(tc_twic_nexgen_key_proof_v15)]
    let (algorithm, transcript) = (NexgenAlgorithm::Pkcs1v15, "key-proof-pkcs1v15.txt");
    #[cfg(all(not(tc_twic_nexgen_key_proof_v15), tc_twic_nexgen_key_proof_pss))]
    let (algorithm, transcript) = (NexgenAlgorithm::Pss, "key-proof-pss.txt");
    let transcript = std::fs::read_to_string(root.join(transcript)).unwrap();
    let [seed, salt, expected_digest, first, last, head, tail] =
        <[Vec<u8>; 7]>::try_from(transcript.lines().map(hex).collect::<Vec<_>>()).unwrap();
    let entropy_data = if salt.is_empty() {
        vec![seed]
    } else {
        vec![seed, salt]
    };
    let select = (
        hex("00a4040009a0000003672000000100"),
        hex("61144f0ba00000036720000001010379054f03a000007f660802020400020208009000"),
    );

    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut revocation = revocation::Workspace::<2, 4, 3, 32>::new();
    let mut held_path = [const { CertificateDer::new(&[]) }; 3];
    let mut signer = SignerWorkspace::<8>::new();
    let mut native = NativeVerifier::default();
    let fresh = u64::try_from(at.to_unix_seconds()).unwrap();
    let good_key = [0x11; 25];
    let cancelled = identity.identifiers().fascn.unwrap().try_into().unwrap();

    for case in [
        Case::Accept,
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        Case::OcspGood,
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        Case::OcspRevoked,
        Case::WrongChuid,
        Case::BadProof,
        Case::MissingEvidence,
        Case::Cancelled,
        Case::Stale,
        Case::Replaced,
        Case::ExpiredChuid,
    ] {
        let mut ccl_slots = [SnapshotSlot::new(), SnapshotSlot::new()];
        let store = SnapshotStore::new(&mut ccl_slots);
        let published = if case == Case::Stale {
            fresh - 60
        } else {
            fresh - 1
        };
        let publication = Publication {
            published_at: published,
            received_at: published,
        };
        let key = if case == Case::Cancelled {
            cancelled
        } else {
            &good_key
        };
        store
            .prepare(key, 1, publication)
            .unwrap()
            .publish(0)
            .unwrap();
        let held = store.acquire().unwrap();
        let mut tail = tail.clone();
        if case == Case::BadProof {
            tail[0] ^= 1;
        }
        let mut transcript = vec![select.clone()];
        let accepts = case == Case::Accept;
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let accepts = accepts || case == Case::OcspGood;
        let proof_runs =
            accepts || matches!(case, Case::BadProof | Case::Replaced | Case::ExpiredChuid);
        if proof_runs {
            transcript.extend([
                (first.clone(), hex("9000")),
                (last.clone(), head.clone()),
                (hex("00c0000008"), tail),
            ]);
        }
        let mut transport = TransportWithUpdate {
            replay: Replay(transcript.into_iter()),
            update: || {
                if case == Case::Replaced {
                    store
                        .prepare(&good_key, 1, publication)
                        .unwrap()
                        .publish(1)
                        .unwrap();
                }
            },
        };
        let mut link_workspace = LinkWorkspace::new();
        let mut proof_workspace = Workspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut link = Link::new(
            &mut link_workspace,
            &mut transport,
            &mut command,
            LinkOptions::new(
                Interface::Contactless,
                LengthFormat::Short,
                16.try_into().unwrap(),
            ),
        )
        .unwrap();
        link.select_twic(TwicCompatibility::Strict, &mut [0; 64])
            .unwrap();

        let mut entropy = FixtureEntropy(entropy_data.iter());
        let ended = if case == Case::ExpiredChuid {
            ends_on_expired_chuid
        } else {
            at
        };
        let mut clock = [at, ended].into_iter();
        let mut proof_digest_seen = false;
        let card_trust = if case == Case::MissingEvidence {
            &missing
        } else {
            &context
        };
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let (card_trust, response) = match case {
            Case::OcspGood | Case::Cancelled => (&ocsp_context, Some(good_response.as_slice())),
            Case::OcspRevoked => (&context, Some(revoked_response.as_slice())),
            _ => (card_trust, None),
        };
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let mut responses = [const { revocation::OcspResponse::new(&[]) }; 3];
        let result = link.authenticate_retained_twic_nexgen(
            Credential {
                certificate_der: &card_der,
                signed_chuid: if case == Case::WrongChuid {
                    &wrong_chuid
                } else {
                    &signed_chuid
                },
                chuid_encoding: ContainerEncoding::Container,
            },
            Policy {
                card: card_trust,
                content: &context,
                cms: tiny_crypto_rust::cms::path::trust::Options {
                    verification: Default::default(),
                    max_candidate_bytes: LIMITS.max_input,
                },
                algorithm,
            },
            Cancellation {
                snapshot: &held,
                max_age: 32,
                minimum_publication: 0,
                max_reads: 8,
            },
            Scratch {
                certificate: &mut parser,
                cms: CmsScratch {
                    trust: trust::Scratch {
                        validation: &mut validation,
                        search: &mut search,
                        held_path: &mut held_path,
                        revocation: &mut revocation,
                    },
                    signer: &mut signer,
                    signature: &mut [],
                },
                proof: &mut proof_workspace,
                #[cfg(tc_capability = "x509-revocation-ocsp")]
                card_ocsp: response.map(|response| card_ocsp(response, &mut responses)),
            },
            Execution {
                signature_work: &mut SignatureBudget::new(MAX_WORK),
                proof_work: &mut WorkBudget::new(1_000_000),
                entropy: &mut entropy,
                now: || clock.next().ok_or(Error::NativeFailure),
            },
            |signed, key, work| match signed {
                SignatureInput::Message(message) => native.verify_message(message, key, work),
                SignatureInput::Digest(digest) => {
                    proof_digest_seen |= digest.digest == expected_digest;
                    native.verify_digest(digest, key, work)
                }
            },
        );
        match case {
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            Case::OcspRevoked => {
                assert!(matches!(
                    result,
                    Err(AuthenticationError::Trust {
                        check: Check::CardCertificate,
                        rejection: tiny_crypto_rust::x509::trust::Rejection::Revoked {
                            certificate_index: 1,
                            ..
                        }
                    })
                ));
            }
            _ if accepts => {
                let accepted = result.unwrap();
                assert_eq!(accepted.card().certificate().der(), card_der);
                assert_eq!(accepted.card().certificate().evidence(), Evidence::Covered);
                assert_eq!(accepted.chuid().signer().der(), expected_signer);
                assert_eq!(accepted.chuid().signer().evidence(), Evidence::Covered);
                assert_eq!(accepted.publication(), publication);
            }
            Case::WrongChuid | Case::ExpiredChuid => {
                assert!(matches!(
                    result,
                    Err(AuthenticationError::Chuid(Error::Invalid))
                ));
            }
            Case::BadProof => {
                assert!(matches!(
                    result,
                    Err(AuthenticationError::Proof(CardError::Library(
                        Error::Invalid
                    )))
                ));
            }
            Case::MissingEvidence => {
                assert!(matches!(
                    result,
                    Err(AuthenticationError::Trust {
                        check: Check::CardCertificate,
                        rejection: tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                            certificate_index: 0
                        }
                    })
                ));
            }
            Case::Cancelled => assert!(matches!(result, Err(AuthenticationError::Cancelled))),
            Case::Stale | Case::Replaced => {
                assert!(matches!(
                    result,
                    Err(AuthenticationError::Cancellation(CclError::Stale))
                ));
            }
            _ => panic!("expected an accepted credential"),
        }
        assert_eq!(proof_digest_seen, proof_runs);
        assert_eq!(
            entropy.0.len(),
            if proof_runs { 0 } else { entropy_data.len() }
        );
        drop(link);
        assert_eq!(transport.replay.0.len(), 0);
    }

    #[cfg(tc_capability = "twic-nexgen-authenticate-live")]
    {
        use tiny_crypto_rust::piv::nexgen_authentication::LiveReads;
        #[cfg(tc_nexgen_live_biometric)]
        use tiny_crypto_rust::{
            credentials::twic::PrivacyKey,
            piv::nexgen_authentication::{BiometricBuffers, BiometricReads},
        };

        #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
        use tiny_crypto_rust::{gzip, piv::nexgen_authentication::CertificateGzip};
        use LiveCase::*;

        #[cfg(all(
            tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
            tc_capability = "piv-biometric-authenticate-fingerprint"
        ))]
        let embedded_trust = {
            let other_at = UtcTime::new(2026, 1, 2, 0, 0, 0).unwrap();
            let other_path = PathOptions {
                at: other_at,
                ..path
            };
            let other = Context::new(
                source,
                &crls,
                trust::Policy {
                    certificate: other_path,
                    revocation: revocation::Options {
                        signer_policy: other_path,
                        ..trust_policy.revocation
                    },
                    ..trust_policy
                },
            )
            .unwrap();
            let accepted = Context::new(source, &crls, trust_policy).unwrap();
            (accepted, other)
        };
        let captured = std::fs::read_to_string(root.join("apdu-contactless.txt")).unwrap();
        let captures: Vec<_> = captured
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let (command, response) = line.split_once(' ').unwrap();
                (hex(command), hex(response))
            })
            .collect();
        let read_object = |tag: &str| {
            let get = hex(&format!("00cb3fff055c03{tag}00"));
            let start = captures
                .iter()
                .position(|(command, _)| *command == get)
                .unwrap();
            let count = captures[start..]
                .iter()
                .skip(1)
                .take_while(|(command, _)| command.get(1) == Some(&0xc0))
                .count();
            captures[start..=start + count].to_vec()
        };
        let card_capture = read_object("5fc101");
        let chuid_capture = read_object("5fc102");
        let security_capture = read_object("dfc10f");
        #[cfg(all(
            tc_nexgen_live_biometric,
            tc_capability = "piv-biometric-authenticate-fingerprint"
        ))]
        let fingerprint_capture = read_object("dfc103");
        #[cfg(all(
            tc_nexgen_live_biometric,
            tc_capability = "piv-biometric-authenticate-face-twic"
        ))]
        let face_capture = read_object("dfc108");

        for case in [
            Plain,
            CorruptDigest,
            #[cfg(all(
                tc_nexgen_live_biometric,
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            EmbeddedNoTrust,
            #[cfg(all(
                tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            Embedded,
            #[cfg(all(
                tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            EmbeddedSameKey,
            #[cfg(all(
                tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            EmbeddedMissingEvidence,
            #[cfg(all(
                tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            EmbeddedWrongTime,
            GzipDisabled,
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            PlainWithGzip,
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            Gzip,
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            GzipShort,
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            GzipBudget,
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            GzipBadCrc,
        ] {
            let corrupt_digest = case == CorruptDigest;
            let mut expected_failure = case.certificate_error();
            let embedded_suffix = case.embedded_suffix();
            let mut read_security = if let Some(suffix) = embedded_suffix {
                object_frames(
                    "dfc10f",
                    &read_file(if suffix == "-same-key" {
                        "security-fingerprint-embedded-same-key.bin"
                    } else {
                        "security-fingerprint-embedded.bin"
                    }),
                )
            } else {
                security_capture.clone()
            };
            let last_frame = read_security.last_mut().unwrap();
            if corrupt_digest && !cfg!(tc_nexgen_live_biometric) {
                last_frame.1[0] ^= 1;
                expected_failure = Some(AuthenticationError::Security(Error::Invalid));
            }
            let mut frames = vec![captures[0].clone()];
            if case.is_gzip() {
                frames.extend(gzip_certificate_frames(&card_der, case.damaged_crc()));
            } else {
                frames.extend(card_capture.clone());
            }
            if expected_failure.is_none() || corrupt_digest {
                frames.extend(chuid_capture.clone());
                frames.extend(read_security);
            }

            #[cfg(all(
                tc_nexgen_live_biometric,
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            if expected_failure.is_none() {
                let mut fingerprint = if let Some(suffix) = embedded_suffix {
                    object_frames(
                        "dfc103",
                        &read_file(if suffix == "-same-key" {
                            "twic-fingerprint-embedded-same-key.bin"
                        } else {
                            "twic-fingerprint-embedded.bin"
                        }),
                    )
                } else {
                    fingerprint_capture.clone()
                };
                if corrupt_digest {
                    // Alter stored bytes while preserving 53/BC framing.
                    fingerprint[1].1[24] ^= 1;
                    expected_failure = Some(AuthenticationError::Digest {
                        container: 0x2003,
                        error: Error::Invalid,
                    });
                }
                frames.extend(fingerprint);
                if embedded_suffix.is_some() {
                    expected_failure = case.embedded_error();
                }
            }
            #[cfg(all(
                tc_nexgen_live_biometric,
                tc_capability = "piv-biometric-authenticate-face-twic"
            ))]
            if expected_failure.is_none() && embedded_suffix.is_none() {
                let mut face = face_capture.clone();
                if corrupt_digest {
                    face[1].1[24] ^= 1;
                    expected_failure = Some(AuthenticationError::Digest {
                        container: 0x6030,
                        error: Error::Invalid,
                    });
                }
                frames.extend(face);
            }
            if expected_failure.is_none() {
                frames.extend([
                    (first.clone(), hex("9000")),
                    (last.clone(), head.clone()),
                    (hex("00c0000008"), tail.clone()),
                ]);
            }
            let mut transport = Replay(frames.into_iter());
            let mut link_workspace = LinkWorkspace::new();
            let mut proof_workspace = Workspace::new();
            let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
            let mut link = Link::new(
                &mut link_workspace,
                &mut transport,
                &mut command,
                LinkOptions::new(
                    Interface::Contactless,
                    LengthFormat::Short,
                    160.try_into().unwrap(),
                ),
            )
            .unwrap();
            link.select_twic(TwicCompatibility::Strict, &mut [0; 64])
                .unwrap();

            let mut cert = vec![0; LIMITS.max_input];
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            let mut decoded = vec![0xa5; card_der.len()];
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            let decoded_ptr = decoded.as_ptr();
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            let decoded_capacity = decoded.len() - usize::from(case == GzipShort);
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            let mut gzip_workspace = gzip::Workspace::new();
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            let mut gzip_work =
                gzip::WorkBudget::new(if case == GzipBudget { 0 } else { MAX_WORK });
            let mut chuid = vec![0; LIMITS.max_input];
            let mut security = vec![0; LIMITS.max_input];
            #[cfg(tc_nexgen_live_biometric)]
            let key = PrivacyKey::new(core::array::from_fn(|i| 0x30 + i as u8));
            #[cfg(all(
                tc_nexgen_live_biometric,
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            let (mut fingerprint_buf, mut fingerprint_plaintext) = (vec![0; 4096], vec![0; 4096]);
            #[cfg(all(
                tc_nexgen_live_biometric,
                tc_capability = "piv-biometric-authenticate-face-twic"
            ))]
            let (mut face_buf, mut face_plaintext) =
                (vec![0; LIMITS.max_input], vec![0; LIMITS.max_input]);
            let mut held_path = [const { CertificateDer::new(&[]) }; 3];
            let mut ccl_slots = [SnapshotSlot::new()];
            let store = SnapshotStore::new(&mut ccl_slots);
            let publication = Publication {
                published_at: fresh - 1,
                received_at: fresh - 1,
            };
            store
                .prepare(&good_key, 1, publication)
                .unwrap()
                .publish(0)
                .unwrap();
            let held = store.acquire().unwrap();
            let mut entropy = FixtureEntropy(entropy_data.iter());
            let card_trust = &context;
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            let card_trust = if case == Plain {
                &ocsp_context
            } else {
                card_trust
            };
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            let mut responses = [const { revocation::OcspResponse::new(&[]) }; 3];

            let result = link.authenticate_twic_nexgen(
                LiveReads {
                    certificate: &mut cert,
                    #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
                    certificate_gzip: ((case.is_gzip() && case != GzipDisabled)
                        || case == PlainWithGzip)
                        .then_some(CertificateGzip {
                            der: &mut decoded[..decoded_capacity],
                            workspace: &mut gzip_workspace,
                            work: &mut gzip_work,
                        }),
                    signed_chuid: &mut chuid,
                    security: &mut security,
                    joined_lds: &mut [],
                    #[cfg(tc_nexgen_live_biometric)]
                    biometrics: Some(BiometricReads {
                        privacy_key: &key,
                        #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
                        fingerprint: Some(BiometricBuffers {
                            response: &mut fingerprint_buf,
                            plaintext: &mut fingerprint_plaintext,
                            #[cfg(tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer")]
                            embedded_signer_trust: match case {
                                Embedded | EmbeddedSameKey => Some(&embedded_trust.0),
                                EmbeddedWrongTime => Some(&embedded_trust.1),
                                EmbeddedMissingEvidence => Some(&missing),
                                _ => None,
                            },
                        }),
                        #[cfg(tc_capability = "piv-biometric-authenticate-face-twic")]
                        face: embedded_suffix.is_none().then_some(BiometricBuffers {
                            response: &mut face_buf,
                            plaintext: &mut face_plaintext,
                            #[cfg(tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer")]
                            embedded_signer_trust: None,
                        }),
                    }),
                },
                Policy {
                    card: card_trust,
                    content: &context,
                    cms: tiny_crypto_rust::cms::path::trust::Options {
                        verification: Default::default(),
                        max_candidate_bytes: LIMITS.max_input,
                    },
                    algorithm,
                },
                Cancellation {
                    snapshot: &held,
                    max_age: 32,
                    minimum_publication: 0,
                    max_reads: 8,
                },
                Scratch {
                    certificate: &mut parser,
                    cms: CmsScratch {
                        trust: trust::Scratch {
                            validation: &mut validation,
                            search: &mut search,
                            held_path: &mut held_path,
                            revocation: &mut revocation,
                        },
                        signer: &mut signer,
                        signature: &mut [],
                    },
                    proof: &mut proof_workspace,
                    #[cfg(tc_capability = "x509-revocation-ocsp")]
                    card_ocsp: (case == Plain).then(|| card_ocsp(&good_response, &mut responses)),
                },
                Execution {
                    signature_work: &mut SignatureBudget::new(MAX_WORK),
                    proof_work: &mut WorkBudget::new(1_000_000),
                    entropy: &mut entropy,
                    now: || Ok(at),
                },
                |signed, key, work| match signed {
                    SignatureInput::Message(message) => native.verify_message(message, key, work),
                    SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
                },
            );
            if let Some(expected) = expected_failure {
                assert_eq!(result.err(), Some(expected));
            } else {
                let accepted = result.unwrap();
                assert_eq!(accepted.credential().card().certificate().der(), card_der);
                #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
                if case == Gzip {
                    assert_eq!(
                        accepted.credential().card().certificate().der().as_ptr(),
                        decoded_ptr
                    );
                }

                assert_eq!(
                    accepted.credential().chuid().signer().der(),
                    expected_signer
                );
                #[cfg(tc_nexgen_live_biometric)]
                {
                    assert_eq!(
                        accepted.checked_fingerprint(),
                        cfg!(tc_capability = "piv-biometric-authenticate-fingerprint")
                    );
                    assert_eq!(
                        accepted.checked_face(),
                        embedded_suffix.is_none()
                            && cfg!(tc_capability = "piv-biometric-authenticate-face-twic")
                    );
                }
            }
            assert_eq!(
                entropy.0.len(),
                if expected_failure.is_some() {
                    entropy_data.len()
                } else {
                    0
                }
            );
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            {
                if matches!(case, GzipShort | GzipBudget | GzipBadCrc) {
                    assert!(decoded[..decoded_capacity].iter().all(|&byte| byte == 0));
                }
                if case == PlainWithGzip {
                    assert!(decoded.iter().all(|&byte| byte == 0xa5));
                    assert_eq!(gzip_work.remaining(), MAX_WORK);
                }
            }
            drop(link);
            assert_eq!(transport.0.len(), 0);
        }
    }
}

#[cfg(tc_capability = "twic-nexgen-authenticate-live")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum LiveCase {
    Plain,
    CorruptDigest,
    #[cfg(all(
        tc_nexgen_live_biometric,
        tc_capability = "piv-biometric-authenticate-fingerprint"
    ))]
    EmbeddedNoTrust,
    #[cfg(all(
        tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
        tc_capability = "piv-biometric-authenticate-fingerprint"
    ))]
    Embedded,
    #[cfg(all(
        tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
        tc_capability = "piv-biometric-authenticate-fingerprint"
    ))]
    EmbeddedSameKey,
    #[cfg(all(
        tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
        tc_capability = "piv-biometric-authenticate-fingerprint"
    ))]
    EmbeddedMissingEvidence,
    #[cfg(all(
        tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
        tc_capability = "piv-biometric-authenticate-fingerprint"
    ))]
    EmbeddedWrongTime,
    GzipDisabled,
    #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
    PlainWithGzip,
    #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
    Gzip,
    #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
    GzipShort,
    #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
    GzipBudget,
    #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
    GzipBadCrc,
}

#[cfg(tc_capability = "twic-nexgen-authenticate-live")]
impl LiveCase {
    fn is_gzip(self) -> bool {
        self == Self::GzipDisabled || self.configures_gzip()
    }

    fn configures_gzip(self) -> bool {
        #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
        {
            matches!(
                self,
                Self::Gzip | Self::GzipShort | Self::GzipBudget | Self::GzipBadCrc
            )
        }
        #[cfg(not(tc_capability = "twic-nexgen-authenticate-live-gzip"))]
        {
            false
        }
    }

    fn embedded_suffix(self) -> Option<&'static str> {
        match self {
            #[cfg(all(
                tc_nexgen_live_biometric,
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            Self::EmbeddedNoTrust => Some(""),
            #[cfg(all(
                tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            Self::Embedded | Self::EmbeddedMissingEvidence | Self::EmbeddedWrongTime => Some(""),
            #[cfg(all(
                tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer",
                tc_capability = "piv-biometric-authenticate-fingerprint"
            ))]
            Self::EmbeddedSameKey => Some("-same-key"),
            _ => None,
        }
    }

    #[cfg(all(
        tc_nexgen_live_biometric,
        tc_capability = "piv-biometric-authenticate-fingerprint"
    ))]
    fn embedded_error(self) -> Option<AuthenticationError> {
        match self {
            Self::EmbeddedNoTrust => Some(AuthenticationError::Biometric {
                container: 0x2003,
                error: Error::Unsupported,
            }),
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer")]
            Self::EmbeddedSameKey => Some(AuthenticationError::Biometric {
                container: 0x2003,
                error: Error::Invalid,
            }),
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer")]
            Self::EmbeddedWrongTime => Some(AuthenticationError::Biometric {
                container: 0x2003,
                error: Error::Argument,
            }),
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-embedded-biometric-signer")]
            Self::EmbeddedMissingEvidence => Some(AuthenticationError::Trust {
                check: Check::Biometric(0x2003),
                rejection: tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                    certificate_index: 0,
                },
            }),
            _ => None,
        }
    }

    fn damaged_crc(self) -> bool {
        #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
        {
            self == Self::GzipBadCrc
        }
        #[cfg(not(tc_capability = "twic-nexgen-authenticate-live-gzip"))]
        {
            false
        }
    }

    fn certificate_error(self) -> Option<AuthenticationError> {
        match self {
            Self::GzipDisabled => Some(AuthenticationError::Certificate(Error::Unsupported)),
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            Self::GzipShort | Self::GzipBudget => {
                Some(AuthenticationError::Certificate(Error::Limit))
            }
            #[cfg(tc_capability = "twic-nexgen-authenticate-live-gzip")]
            Self::GzipBadCrc => Some(AuthenticationError::Certificate(Error::Invalid)),
            _ => None,
        }
    }
}

#[cfg(tc_capability = "twic-nexgen-authenticate-live")]
fn gzip_certificate_frames(der: &[u8], damaged_crc: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
    let gzip = gzip::stored(der, 0x4c6d_f1ef ^ u32::from(damaged_crc));

    let gzip_len = u16::try_from(gzip.len()).unwrap();
    let mut response = vec![0x53, 0x82];
    response.extend_from_slice(&(gzip_len + 9).to_be_bytes());
    response.extend_from_slice(&[0x70, 0x82]);
    response.extend_from_slice(&gzip_len.to_be_bytes());
    response.extend_from_slice(&gzip);
    response.extend_from_slice(&[0x71, 1, 1, 0xfe, 0]);
    object_frames("5fc101", &response)
}

#[cfg(tc_capability = "twic-nexgen-authenticate-live")]
fn object_frames(tag: &str, response: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut exchanges = vec![(hex(&format!("00cb3fff055c03{tag}00")), hex("6100"))];
    let chunks = response.chunks(256);
    let count = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        let mut answer = chunk.to_vec();
        answer.extend_from_slice(if index + 1 == count {
            &[0x90, 0]
        } else {
            &[0x61, 0]
        });
        exchanges.push((hex("00c0000000"), answer));
    }
    exchanges
}
