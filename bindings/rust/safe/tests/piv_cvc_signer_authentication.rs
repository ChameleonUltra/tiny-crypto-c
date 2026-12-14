// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "piv-cvc-signer-authenticate")]

use tiny_crypto_rust::{
    piv::cvc::{authenticate_signer, AuthenticatedSigner, SignerProfile},
    tlv::Limits,
    x509::{
        crl_index::Index,
        path::{
            CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage, PathWorkspace,
            SearchWorkspace,
        },
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{Context, EvidencePolicy, OutcomeFor, Policy, Scratch},
        PublicKey, SignatureBudget, SignatureInput, UtcTime,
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
const WORK: usize = 20_000_000;

fn policy(at: UtcTime) -> Policy<'static> {
    Policy {
        certificate: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, WORK),
        revocation: revocation::Options {
            signer_policy: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, WORK),
            max_candidate_bytes: LIMITS.max_input,
            delta_policy: DeltaPolicy::CompleteOnly,
            order_policy: OrderPolicy::Number,
            clock_skew_seconds: 0,
            max_age_seconds: 0,
        },
        evidence: EvidencePolicy::Required,
        max_candidates: 8,
    }
}

fn authenticate<'a>(
    signer: &'a [u8],
    profile: SignerProfile,
    trust: &Context<'a>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<AuthenticatedSigner<'a>>, Error> {
    let mut arena = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect::<Vec<_>>();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut revocation = revocation::Workspace::<2, 4, 3, 32>::new();
    let mut held = [const { CertificateDer::new(&[]) }; 3];
    authenticate_signer(
        signer,
        profile,
        trust,
        Scratch {
            validation: &mut validation,
            search: &mut search,
            revocation: &mut revocation,
            held_path: &mut held,
        },
        budget,
        verify,
    )
}

#[test]
fn rejects_bad_signer_before_signature_verification() {
    let crls = Index::new(&mut []);
    let source = CandidateSource {
        candidates: &[],
        anchors: &[],
    };
    let context = Context::new(
        source,
        &crls,
        policy(UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap()),
    )
    .unwrap();
    let mut budget = SignatureBudget::new(WORK);
    assert!(matches!(
        authenticate(
            b"\x30\x00",
            SignerProfile::Piv,
            &context,
            &mut budget,
            |_, _, _| {
                panic!("invalid DER must precede signature verification");
            }
        ),
        Err(Error::Invalid)
    ));
    assert!(budget.remaining() < WORK);
}

#[cfg(all(
    tc_capability = "piv-cvc-verify-p256",
    tc_capability = "piv-object-certificate-sm-signer-read",
    tc_capability = "x509-trust-anchor-from-certificate",
    tc_capability = "x509-signature-native-message",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "p256-ecdsa-verify-prehashed",
    tc_capability = "sha256"
))]
#[test]
#[ignore = "requires captured PIV CVC and SD 33 trust fixtures"]
fn authenticates_the_sm_signer_and_verifies_the_exact_card_cvc() {
    use tiny_crypto_rust::{
        ec::KeyWorkspace,
        piv::{
            cvc::{Chain, VerificationCurve},
            objects::certificate::{self, EncodedCertificate, ReadProfile},
        },
        x509::{
            crl_index::RecordSlot,
            path::{AnchorRecord, PolicyOid},
            trust::Evidence,
            trust_anchor::from_certificate_der,
            CertificateWorkspace, NativeVerifier,
        },
    };
    let root = std::path::PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").unwrap());
    let read = |name: &str| std::fs::read(root.join(name)).unwrap();
    let object = read("piv/vci_trust_anchors/card-4-direct/smcs-5fc122.bin");
    let object = certificate::read(
        &object,
        ReadProfile::PivSmSigner,
        certificate::RECOMMENDED_ENCODED_BYTES,
    )
    .unwrap();
    let EncodedCertificate::Plain(signer) = object.certificate else {
        panic!("expected an uncompressed signer");
    };
    assert_eq!(
        signer,
        read("piv/vci_trust_anchors/card-4-direct/content-signing-certificate.der")
    );
    let card = read("piv/vci_trust_anchors/card-4-direct/secure-messaging-cvc-7f21.bin");
    let issuer = read("x509/ocsp/sd33/card03_issuer.der");
    let crl = read("x509/crl/sd33/ECCP256IssuingCA.crl");

    let mut parser = CertificateWorkspace::<24, 32>::new();
    let anchor = from_certificate_der(&issuer, LIMITS, &mut parser).unwrap();
    let anchors = [AnchorRecord::new(anchor)];
    let candidates = [CertificateDer::new(&issuer)];
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    let mut slots = [RecordSlot::new()];
    let mut index = Index::new(&mut slots);
    index
        .push_der(&crl, LIMITS, &mut parser, &mut { WORK })
        .unwrap();
    let empty = Index::new(&mut []);
    let at = UtcTime::new(2026, 9, 29, 18, 0, 0).unwrap();
    let context = Context::new(source, &index, policy(at)).unwrap();
    let mut native = NativeVerifier::default();
    let mut budget = SignatureBudget::new(WORK);
    let accepted = authenticate(
        signer,
        SignerProfile::Piv,
        &context,
        &mut budget,
        |input, key, work| match input {
            SignatureInput::Message(message) => native.verify_message(message, key, work),
            SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
        },
    )
    .unwrap();
    let OutcomeFor::Accepted(accepted) = accepted else {
        panic!("expected covered signer")
    };
    assert_eq!(accepted.trust().evidence(), Evidence::Covered);
    assert_eq!(accepted.trust().evaluation_time(), at);
    assert_eq!(accepted.certificate().encoded().as_ptr(), signer.as_ptr());
    let mut points = KeyWorkspace::new();
    let verified = Chain::direct(&card)
        .verify_authenticated(
            &accepted,
            VerificationCurve::P256,
            LIMITS,
            &mut points,
            &mut budget,
            |message, key, work| native.verify_message(message, key, work),
        )
        .unwrap();
    assert!(card
        .windows(verified.certificate().public_key.len())
        .any(|p| { p.as_ptr() == verified.certificate().public_key.as_ptr() }));

    let mut altered = card.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(matches!(
        Chain::direct(&altered).verify_authenticated(
            &accepted,
            VerificationCurve::P256,
            LIMITS,
            &mut points,
            &mut budget,
            |message, key, work| native.verify_message(message, key, work),
        ),
        Err(Error::Invalid)
    ));

    #[cfg(all(
        tc_capability = "piv-credential-validation",
        tc_capability = "piv-cvc-read"
    ))]
    {
        use tiny_crypto_rust::{
            piv::{certificate_profile::Profile, cvc::ValidationRequest},
            validation,
        };
        let context =
            validation::Context::new(source, &index, policy(at), Default::default()).unwrap();
        let capacity = validation::Capacity::preset(validation::Profile::Desktop).unwrap();
        let mut slots: Vec<_> = (0..capacity.storage_len().unwrap())
            .map(|_| validation::Storage::new())
            .collect();
        let mut workspace = validation::Workspace::new(&capacity, &mut slots).unwrap();
        let mut validate = |chain, work: &mut SignatureBudget| {
            ValidationRequest {
                chain,
                signer,
                profile: Profile::Piv,
                curve: VerificationCurve::P256,
            }
            .validate(
                &context,
                &mut workspace,
                &mut points,
                work,
                |input, key, remaining| match input {
                    SignatureInput::Message(message) => {
                        native.verify_message(message, key, remaining)
                    }
                    SignatureInput::Digest(digest) => native.verify_digest(digest, key, remaining),
                },
            )
        };
        let good = validate(Chain::direct(&card), &mut budget).unwrap();
        assert_eq!(good.certificate(), verified.certificate());
        assert!(core::ptr::eq(
            good.certificate().public_key,
            verified.certificate().public_key
        ));
        assert_eq!(
            validate(Chain::direct(&altered), &mut budget).err(),
            Some(Error::Invalid)
        );
        assert_eq!(
            validate(
                Chain::direct(&card).with_expected_uuid(&[0; 16]),
                &mut budget
            )
            .err(),
            Some(Error::Invalid)
        );
        assert_eq!(
            validate(Chain::direct(&card), &mut SignatureBudget::new(0)).err(),
            Some(Error::Limit)
        );
    }

    let missing = Context::new(source, &empty, policy(at)).unwrap();
    let optional = Context::new(
        source,
        &empty,
        Policy {
            evidence: EvidencePolicy::WhenAvailable,
            ..policy(at)
        },
    )
    .unwrap();
    let mut expired = policy(UtcTime::new(2041, 1, 1, 0, 0, 0).unwrap());
    expired.evidence = EvidencePolicy::WhenAvailable;
    let expired = Context::new(source, &empty, expired).unwrap();
    let mut verify =
        |input: SignatureInput<'_>, key: &PublicKey<'_>, work: &mut SignatureBudget| match input {
            SignatureInput::Message(message) => native.verify_message(message, key, work),
            SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
        };
    assert!(matches!(
        authenticate(
            signer,
            SignerProfile::Piv,
            &missing,
            &mut SignatureBudget::new(WORK),
            &mut verify,
        ),
        Ok(OutcomeFor::Rejected(
            tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                certificate_index: 0
            }
        ))
    ));
    assert!(matches!(authenticate(
        signer, SignerProfile::Piv, &optional, &mut SignatureBudget::new(WORK), &mut verify,
    ), Ok(OutcomeFor::Accepted(value)) if matches!(value.trust().evidence(), Evidence::Missing { certificate_index: 0 })));
    assert!(matches!(
        authenticate(
            signer,
            SignerProfile::Piv,
            &expired,
            &mut SignatureBudget::new(WORK),
            &mut verify,
        ),
        Err(Error::Invalid)
    ));

    let policies = [PolicyOid::new(b"\x2a\x03")];
    let mut conflicting = policy(at);
    conflicting.certificate.initial_policies = &policies;
    let conflict = Context::new(source, &index, conflicting).unwrap();
    assert!(matches!(
        authenticate(
            signer,
            SignerProfile::Piv,
            &conflict,
            &mut SignatureBudget::new(WORK),
            |_, _, _| panic!("conflicting policy"),
        ),
        Err(Error::Invalid)
    ));
    let mut usage = policy(at);
    usage.certificate.required_eku = Some(b"\x60\x86\x48\x01\x65\x03\x06\x08");
    let usage = Context::new(source, &index, usage).unwrap();
    assert!(matches!(
        authenticate(
            signer,
            SignerProfile::Piv,
            &usage,
            &mut SignatureBudget::new(WORK),
            |_, _, _| panic!("conflicting purpose"),
        ),
        Err(Error::Argument)
    ));

    #[cfg(tc_capability = "twic-cvc-signer-authenticate")]
    {
        let mut twic_eku = policy(at);
        twic_eku.certificate.required_eku = Some(b"\x2b\x06\x01\x04\x01\x81\xe3\x52\x06\x07");
        let twic_eku = Context::new(source, &index, twic_eku).unwrap();
        // This signer contains only the PIV alias. An explicit TWIC alias
        // remains separate from the profile's default compatible matching.
        assert!(matches!(
            authenticate(
                signer,
                SignerProfile::Twic,
                &twic_eku,
                &mut SignatureBudget::new(WORK),
                &mut verify,
            ),
            Err(Error::Invalid)
        ));
        let mut piv_eku = policy(at);
        piv_eku.certificate.required_eku = Some(b"\x60\x86\x48\x01\x65\x03\x06\x07");
        let piv_eku = Context::new(source, &index, piv_eku).unwrap();
        assert!(matches!(authenticate(
            signer, SignerProfile::Twic, &piv_eku, &mut SignatureBudget::new(WORK), &mut verify,
        ), Ok(OutcomeFor::Accepted(value)) if value.profile() == SignerProfile::Twic));
    }
}
