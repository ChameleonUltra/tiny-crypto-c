// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "x509-trust-validate",
    tc_capability = "x509-path-discover",
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-signature-native-message",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]

use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, SearchWorkspace,
        },
        read_certificate,
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{Context, Evidence, EvidencePolicy, Outcome, Policy, Scratch},
        trust_anchor::TrustAnchor,
        CertificateWorkspace, NativeVerifier, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 8192,
    max_value: 8192,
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

#[test]
#[ignore = "requires the checked-out PKITS corpus"]
fn optional_evidence_accepts_a_gap_and_rejects_bad_evidence() {
    let fixture = std::path::PathBuf::from(
        std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT"),
    )
    .join("x509/nist/pkits");
    let read = |name| std::fs::read(fixture.join(name)).unwrap();
    let root = read("certs/TrustAnchorRootCertificate.crt");
    let issuer = read("certs/GoodCACert.crt");
    let good = read("certs/ValidCertificatePathTest1EE.crt");
    let revoked = read("certs/InvalidRevokedEETest3EE.crt");
    let root_crl = read("crls/TrustAnchorRootCRL.crl");
    let issuer_crl = read("crls/GoodCACRL.crl");
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let root_cert = read_certificate(&root, LIMITS, &mut parser).unwrap();
    let mut anchor = TrustAnchor::new(root_cert.subject(), root_cert.public_key());
    anchor.allows_crl_signing = true;
    let anchors = [AnchorRecord::new(anchor)];
    let candidates = [CertificateDer::new(&root), CertificateDer::new(&issuer)];
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap();
    let policy = |evidence| Policy {
        certificate: PathOptions::new(at, LIMITS, 3, 8192, 10_000_000),
        revocation: revocation::Options {
            signer_policy: PathOptions::new(at, LIMITS, 3, 8192, 10_000_000),
            max_candidate_bytes: 8192,
            delta_policy: DeltaPolicy::CompleteOnly,
            order_policy: OrderPolicy::Number,
            clock_skew_seconds: 0,
            max_age_seconds: 0,
        },
        evidence,
        max_candidates: 2,
    };
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut scratch = revocation::Workspace::<2, 4, 3, 32>::new();
    let mut verify = NativeVerifier::default();
    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut index = Index::new(&mut slots);

    macro_rules! authenticate {
        ($index:expr, $input:expr, $evidence:expr, $work:expr) => {{
            let context = Context::new(source, $index, policy($evidence)).unwrap();
            let mut held_path = [const { CertificateDer::new(&[]) }; 3];
            let mut budget = SignatureBudget::new($work);
            let result = context.authenticate(
                $input,
                Scratch {
                    validation: &mut validation,
                    search: &mut search,
                    held_path: &mut held_path,
                    revocation: &mut scratch,
                },
                &mut budget,
                |signed, key, budget| match signed {
                    SignatureInput::Message(message) => verify.verify_message(message, key, budget),
                    SignatureInput::Digest(_) => panic!("both CRLs are DER"),
                },
            );
            (result, budget.remaining())
        }};
    }

    let (missing, missing_work) =
        authenticate!(&index, &good, EvidencePolicy::Required, 10_000_000);
    assert!(matches!(
        missing,
        Ok(Outcome::Rejected(
            tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                certificate_index: 0
            }
        ))
    ));
    let (optional, optional_work) =
        authenticate!(&index, &good, EvidencePolicy::WhenAvailable, 10_000_000);
    assert_eq!(missing_work, optional_work);
    let Ok(Outcome::Accepted(accepted)) = optional else {
        panic!("unexpected absent-evidence outcome: {optional:?}");
    };
    assert_eq!(accepted.der().as_ptr(), good.as_ptr());
    assert_eq!(
        accepted.evidence(),
        Evidence::Missing {
            certificate_index: 0
        }
    );
    assert_eq!(accepted.anchor_index(), 0);
    assert_eq!(accepted.evaluation_time(), at);
    let (limited, limited_work) = authenticate!(&index, &good, EvidencePolicy::WhenAvailable, 1);
    assert!(matches!(limited, Err(Error::Limit)));
    assert!(limited_work <= 1);

    index
        .push_der(&issuer_crl, LIMITS, &mut parser, &mut 10_000_000)
        .unwrap();
    #[cfg(tc_capability = "cms-validation")]
    {
        use tiny_crypto_rust::validation::{Capacity, Context, Profile, Storage, Workspace};
        let capacity = Capacity::preset(Profile::Desktop).unwrap();
        let mut arena: Vec<_> = (0..capacity.storage_len().unwrap())
            .map(|_| Storage::new())
            .collect();
        let mut workspace = Workspace::new(&capacity, &mut arena).unwrap();
        let context = Context::new(
            source,
            &index,
            policy(EvidencePolicy::WhenAvailable),
            Default::default(),
        )
        .unwrap();
        let mut verifier = |signed: SignatureInput<'_>,
                            key: &tiny_crypto_rust::x509::PublicKey<'_>,
                            budget: &mut SignatureBudget| match signed {
            SignatureInput::Message(message) => verify.verify_message(message, key, budget),
            SignatureInput::Digest(_) => panic!("both CRLs are DER"),
        };
        #[cfg(tc_capability = "piv-card-certificate-validation")]
        {
            use tiny_crypto_rust::piv::{
                card_certificate_validation::Request,
                certificate_profile::{Profile as CardProfile, Usage},
            };
            context
                .validate_certificate(
                    &good,
                    &mut workspace,
                    &mut SignatureBudget::new(10_000_000),
                    &mut verifier,
                )
                .unwrap();
            let piv = Usage::PivAuthentication {
                card_guid: &[0; 16],
            };
            // The PKITS path is trusted. The leaf lacks the card EKU and identifiers.
            for (der, usage, expected) in [
                (&good, Usage::CardAuthentication, Error::Invalid),
                (&good, piv, Error::Invalid),
                (&revoked, piv, Error::Revoked),
            ] {
                let result = context.validate_card_certificate(
                    Request::new(der, CardProfile::Piv, usage),
                    &mut workspace,
                    &mut SignatureBudget::new(10_000_000),
                    &mut verifier,
                );
                assert_eq!(result.unwrap_err(), expected);
            }
        }
        let result = context.validate_certificate(
            &revoked,
            &mut workspace,
            &mut SignatureBudget::new(10_000_000),
            &mut verifier,
        );
        assert!(matches!(result, Err(Error::Revoked)), "{result:?}");
    }
    let (listed, _) = authenticate!(&index, &revoked, EvidencePolicy::WhenAvailable, 10_000_000);
    assert!(
        matches!(
            listed,
            Ok(Outcome::Rejected(
                tiny_crypto_rust::x509::trust::Rejection::Revoked {
                    certificate_index: 1,
                    reason: 1,
                    ..
                }
            ))
        ),
        "{listed:?}",
    );
    index
        .push_der(&root_crl, LIMITS, &mut parser, &mut 10_000_000)
        .unwrap();
    let (covered, covered_work) =
        authenticate!(&index, &good, EvidencePolicy::Required, 10_000_000);
    let Ok(Outcome::Accepted(covered)) = covered else {
        panic!("unexpected full-evidence outcome: {covered:?}");
    };
    assert_eq!(covered.evidence(), Evidence::Covered);
    assert!(covered_work < missing_work);

    let mut invalid_crl = root_crl.clone();
    *invalid_crl.last_mut().unwrap() ^= 1;
    let mut invalid_slots = [RecordSlot::new(), RecordSlot::new()];
    let mut invalid = Index::new(&mut invalid_slots);
    invalid
        .push_der(&invalid_crl, LIMITS, &mut parser, &mut 10_000_000)
        .unwrap();
    invalid
        .push_der(&issuer_crl, LIMITS, &mut parser, &mut 10_000_000)
        .unwrap();
    let (bad, _) = authenticate!(&invalid, &good, EvidencePolicy::WhenAvailable, 10_000_000);
    assert!(matches!(bad, Err(Error::Invalid)), "{bad:?}");
}
