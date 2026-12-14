// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "cms-signed-data-path-sha256",
    tc_capability = "x509-trust-validate",
    tc_capability = "twic-object-chuid-signed",
    tc_capability = "piv-object-security",
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "x509-signature-native-message",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "sha256",
    any(
        tc_capability = "x509-path-discover",
        all(
            tc_capability = "x509-path-discover-source",
            tc_capability = "x509-certificate-read"
        )
    )
))]

use std::{fs, path::PathBuf};
#[cfg(tc_capability = "x509-path-discover")]
use tiny_crypto_rust::cms::path::{AnchorRecord, CandidateSource};
use tiny_crypto_rust::{
    cms::{
        path::{
            trust::{authenticate_signed_data, Options, Outcome, Scratch},
            CertificateDer, MessagePart, SearchWorkspace, SignedDataRequest, SignerWorkspace,
        },
        AttributeOids, VerificationPolicy,
    },
    piv::objects::{security::SecurityObject, Chuid, ChuidProfile, ContainerEncoding},
    tlv::Limits,
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            PathCapacity, PathOptions, PathStorage, PathWorkspace, PolicyOid, PolicyRequirement,
        },
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{self, Context, Evidence, EvidencePolicy, Policy},
        trust_anchor::TrustAnchors,
        CertificateWorkspace, NativeVerifier, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};

#[cfg(all(
    tc_capability = "x509-path-discover-source",
    tc_capability = "x509-certificate-read"
))]
struct BorrowedSource<'a> {
    candidates: &'a [CertificateDer<'a>],
    anchors: [tiny_crypto_rust::x509::trust_anchor::TrustAnchor<'a>; 2],
    replace_selected: core::cell::Cell<bool>,
    replacement_reads: core::cell::Cell<usize>,
    candidate_count: core::cell::Cell<usize>,
    candidate_work: core::cell::Cell<usize>,
    fail_read: core::cell::Cell<bool>,
}

#[cfg(all(
    tc_capability = "x509-path-discover-source",
    tc_capability = "x509-certificate-read"
))]
impl tiny_crypto_rust::x509::path::CertificateSource for BorrowedSource<'_> {
    fn candidate_count(&self) -> usize {
        self.candidate_count.get()
    }

    fn anchor_count(&self) -> usize {
        self.anchors.len()
    }

    fn candidate(
        &self,
        index: usize,
        work: &mut tiny_crypto_rust::x509::path::SourceBudget<'_>,
    ) -> Result<&[u8], tiny_crypto_rust::x509::path::SourceError> {
        use tiny_crypto_rust::x509::path::SourceError;
        if self.fail_read.get() {
            return Err(SourceError::Read);
        }
        work.charge(self.candidate_work.get())?;
        self.candidates
            .get(index)
            .map(CertificateDer::as_bytes)
            .ok_or(SourceError::Read)
    }

    fn anchor(
        &self,
        index: usize,
        work: &mut tiny_crypto_rust::x509::path::SourceBudget<'_>,
    ) -> Result<
        tiny_crypto_rust::x509::trust_anchor::TrustAnchor<'_>,
        tiny_crypto_rust::x509::path::SourceError,
    > {
        use tiny_crypto_rust::x509::path::SourceError;
        work.charge(1)?;
        if index == 1 && self.replace_selected.get() {
            self.replacement_reads.set(self.replacement_reads.get() + 1);
            Ok(self.anchors[0])
        } else {
            self.anchors.get(index).copied().ok_or(SourceError::Read)
        }
    }
}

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

const CONTENT_TYPE: &[u8] = b"\x60\x86\x48\x01\x65\x03\x06\x01";
const SECURITY_TYPE: &[u8] = b"\x2b\x1b\x01\x01\x01";
const CONTENT_SIGNING_POLICY: &[u8] = b"\x60\x86\x48\x01\x65\x03\x06\x07";
const MAX_WORK: usize = 10_000_000;

#[test]
#[ignore = "requires the checked-out synthetic TWIC chain"]
fn checks_cms_signer_and_crls_in_the_same_context() {
    let vectors = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
    let directory = PathBuf::from(vectors).join("twic/synthetic/nexgen");
    let read = |file| fs::read(directory.join(file)).unwrap();
    let chuid_bytes = read("signed-chuid.bin");
    let security_bytes = read("piv-security.bin");
    let issuer = read("issuer.der");
    let signer = read("signer.der");
    let root = read("root.der");
    let root_crl = read("root-crl.der");
    let issuer_crl = read("issuer-crl.der");
    let anchors_der = read("trust-anchors.der");
    let wrong_anchor_der = fs::read(directory.join("../legacy/trust-anchors.der")).unwrap();

    let signature = Chuid::read(
        &chuid_bytes,
        ContainerEncoding::Container,
        ChuidProfile::TwicSigned,
    )
    .unwrap()
    .signature
    .unwrap();
    let mut wrong_content = signature.signed_content[0].to_vec();
    wrong_content[0] ^= 1;
    let security = SecurityObject::read(&security_bytes, ContainerEncoding::Container).unwrap();

    let mut parser = CertificateWorkspace::<24, 32>::new();
    let mut anchor = TrustAnchors::new(&anchors_der, LIMITS, &mut parser)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    anchor.allows_crl_signing = true;
    let mut wrong_anchor = TrustAnchors::new(&wrong_anchor_der, LIMITS, &mut parser)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    wrong_anchor.allows_crl_signing = true;
    let candidates = [
        CertificateDer::new(&signer),
        CertificateDer::new(&issuer),
        CertificateDer::new(&root),
    ];
    #[cfg(tc_capability = "x509-path-discover")]
    let anchors = [AnchorRecord::new(wrong_anchor), AnchorRecord::new(anchor)];
    #[cfg(tc_capability = "x509-path-discover")]
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    #[cfg(not(tc_capability = "x509-path-discover"))]
    let source = BorrowedSource {
        candidates: &candidates,
        anchors: [wrong_anchor, anchor],
        replace_selected: core::cell::Cell::new(false),
        replacement_reads: core::cell::Cell::new(0),
        candidate_count: core::cell::Cell::new(candidates.len()),
        candidate_work: core::cell::Cell::new(0),
        fail_read: core::cell::Cell::new(false),
    };
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap();
    let initial_policies = [PolicyOid::new(CONTENT_SIGNING_POLICY)];
    let policy = |evidence, policy_requirement| Policy {
        certificate: PathOptions {
            initial_policies: &initial_policies,
            policy_requirement,
            ..PathOptions::new(at, LIMITS, 3, 8192, MAX_WORK)
        },
        revocation: revocation::Options {
            signer_policy: PathOptions::new(at, LIMITS, 3, 8192, MAX_WORK),
            max_candidate_bytes: 8192,
            delta_policy: DeltaPolicy::CompleteOnly,
            order_policy: OrderPolicy::Number,
            clock_skew_seconds: 0,
            max_age_seconds: 0,
        },
        evidence,
        max_candidates: 4,
    };
    let mut options = Options {
        verification: VerificationPolicy::default(),
        max_candidate_bytes: 8192,
    };
    options.verification.attributes.oids = AttributeOids::PivTwic;
    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut index = Index::new(&mut slots);
    let mut bad_crl = issuer_crl.clone();
    *bad_crl.last_mut().unwrap() ^= 1;
    let mut bad_slots = [RecordSlot::new(), RecordSlot::new()];
    let mut bad_index = Index::new(&mut bad_slots);
    bad_index
        .push_der(&root_crl, LIMITS, &mut parser, &mut { MAX_WORK })
        .unwrap();
    bad_index
        .push_der(&bad_crl, LIMITS, &mut parser, &mut { MAX_WORK })
        .unwrap();

    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut revocation = revocation::Workspace::<2, 4, 3, 32>::new();
    let mut signer_workspace = SignerWorkspace::<4>::new();
    let mut native = NativeVerifier::default();
    macro_rules! authenticate {
        ($index:expr, $request:expr, $evidence:expr, $work:expr) => {
            authenticate!(
                $index,
                $request,
                $evidence,
                $work,
                PolicyRequirement::AllowEmpty
            )
        };
        ($index:expr, $request:expr, $evidence:expr, $work:expr, $requirement:expr) => {{
            #[cfg(tc_capability = "x509-path-discover")]
            let context = Context::new(source, $index, policy($evidence, $requirement)).unwrap();
            #[cfg(not(tc_capability = "x509-path-discover"))]
            let context =
                Context::from_source(&source, $index, policy($evidence, $requirement)).unwrap();
            let mut held_path = [const { CertificateDer::new(&[]) }; 3];
            let mut budget = SignatureBudget::new($work);
            let mut digests = 0;
            let result = authenticate_signed_data(
                &context,
                $request,
                &options,
                Scratch {
                    trust: trust::Scratch {
                        validation: &mut validation,
                        search: &mut search,
                        held_path: &mut held_path,
                        revocation: &mut revocation,
                    },
                    signer: &mut signer_workspace,
                    signature: &mut [],
                },
                &mut budget,
                |input, key, work| match input {
                    SignatureInput::Message(message) => native.verify_message(message, key, work),
                    SignatureInput::Digest(digest) => {
                        digests += 1;
                        native.verify_digest(digest, key, work)
                    }
                },
            );
            (result, budget.remaining(), digests)
        }};
    }
    let parts = signature.signed_content.map(MessagePart::new);
    let request = SignedDataRequest {
        encoded: signature.cms,
        signer_index: 0,
        expected_content_type_oid: CONTENT_TYPE,
        detached_content: &parts,
        signer_certificate: None,
    };
    let (missing, missing_work, _) =
        authenticate!(&index, request, EvidencePolicy::Required, MAX_WORK);
    assert!(matches!(
        missing,
        Ok(Outcome::Rejected(
            tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                certificate_index: 0
            }
        ))
    ));
    let (optional, optional_work, digests) =
        authenticate!(&index, request, EvidencePolicy::WhenAvailable, MAX_WORK);
    let Ok(Outcome::Accepted(optional)) = optional else {
        panic!("expected the caller's optional-evidence policy to accept the gap");
    };
    assert_eq!(missing_work, optional_work);
    assert_eq!(digests, 1);
    assert_eq!(optional.signer().der(), signer);
    assert_eq!(optional.signer().anchor_index(), 1);
    assert_eq!(optional.signer().evaluation_time(), at);
    assert_eq!(
        optional.signer().evidence(),
        Evidence::Missing {
            certificate_index: 0
        }
    );
    assert!(core::ptr::eq(optional.request().encoded, signature.cms));
    assert!(core::ptr::eq(
        optional.request().detached_content,
        parts.as_slice()
    ));
    let (limited, _, _) = authenticate!(&index, request, EvidencePolicy::WhenAvailable, 1);
    assert!(matches!(limited, Err(Error::Limit)));

    index
        .push_der(&root_crl, LIMITS, &mut parser, &mut { MAX_WORK })
        .unwrap();
    index
        .push_der(&issuer_crl, LIMITS, &mut parser, &mut { MAX_WORK })
        .unwrap();
    #[cfg(tc_capability = "cms-validation")]
    {
        use tiny_crypto_rust::validation::{
            Capacity, Context, Profile, Storage, ValidationCompatibility, Workspace,
        };
        let capacity = Capacity::preset(Profile::Desktop).unwrap();
        let mut arena: Vec<_> = (0..capacity.storage_len().unwrap())
            .map(|_| Storage::new())
            .collect();
        let mut workspace = Workspace::new(&capacity, &mut arena).unwrap();
        let mut budget = SignatureBudget::new(MAX_WORK);
        let mut verifier = |input: SignatureInput<'_>,
                            key: &tiny_crypto_rust::x509::PublicKey<'_>,
                            work: &mut SignatureBudget| match input {
            SignatureInput::Message(message) => native.verify_message(message, key, work),
            SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
        };
        let required = policy(EvidencePolicy::Required, PolicyRequirement::AllowEmpty);
        macro_rules! context {
            ($index:expr, $policy:expr) => {{
                #[cfg(tc_capability = "x509-path-discover")]
                let result = Context::new(source, $index, $policy, options.verification);
                #[cfg(not(tc_capability = "x509-path-discover"))]
                let result = Context::from_source(&source, $index, $policy, options.verification);
                result
            }};
        }
        let mut incompatible = required;
        incompatible.revocation.clock_skew_seconds = 1;
        assert!(matches!(
            context!(&index, incompatible),
            Err(Error::Argument)
        ));
        let empty = Index::new(&mut []);
        let strict = context!(&empty, required).unwrap();
        assert_eq!(
            strict.validate_cms(request, &mut workspace, &mut budget, &mut verifier),
            Err(Error::Unavailable)
        );
        assert!(matches!(
            strict.validate_certificate(&signer, &mut workspace, &mut budget, &mut verifier),
            Err(Error::Unavailable)
        ));
        let optional = context!(
            &empty,
            Policy {
                evidence: EvidencePolicy::WhenAvailable,
                ..required
            }
        )
        .unwrap();
        assert!(
            !optional
                .validate_cms(request, &mut workspace, &mut budget, &mut verifier)
                .unwrap()
                .revocation_checked
        );
        assert!(
            !optional
                .validate_certificate(&signer, &mut workspace, &mut budget, &mut verifier)
                .unwrap()
                .revocation_checked
        );
        let context = context!(&index, required).unwrap();
        assert_eq!(context.compatibility(), ValidationCompatibility::default());
        let selected = ValidationCompatibility {
            crl_order: OrderPolicy::ThisUpdate,
            allow_absent_rsa_parameters: true,
            ..Default::default()
        };
        let alternate = context!(&index, required)
            .unwrap()
            .with_compatibility(selected)
            .unwrap();
        assert_eq!(alternate.compatibility(), selected);
        assert!(
            alternate
                .validate_cms(
                    request,
                    &mut workspace,
                    &mut SignatureBudget::new(MAX_WORK),
                    &mut verifier
                )
                .unwrap()
                .revocation_checked
        );
        let strict_again = alternate.with_compatibility(Default::default()).unwrap();
        assert_eq!(
            strict_again.compatibility(),
            ValidationCompatibility::default()
        );

        #[cfg(tc_capability = "cms-verify-ber")]
        {
            use tiny_crypto_rust::cms::{AttributeEncoding, SignerEncoding};
            // Change only the outer ContentInfo framing. The signed bytes stay intact.
            assert_eq!(&request.encoded[..2], &[0x30, 0x82]);
            let mut envelope = vec![0x30, 0x80];
            envelope.extend_from_slice(&request.encoded[4..]);
            envelope.extend_from_slice(&[0, 0]);
            let ber = SignedDataRequest {
                encoded: &envelope,
                ..request
            };
            assert_eq!(
                strict_again.validate_cms(
                    ber,
                    &mut workspace,
                    &mut SignatureBudget::new(MAX_WORK),
                    &mut verifier
                ),
                Err(Error::Invalid)
            );
            let combined = ValidationCompatibility {
                cms_envelope: SignerEncoding::Ber,
                cms_attributes: AttributeEncoding::BerDefiniteOrder,
                ..selected
            };
            let compatible = strict_again.with_compatibility(combined).unwrap();
            assert_eq!(compatible.compatibility(), combined);
            assert!(
                compatible
                    .validate_cms(
                        ber,
                        &mut workspace,
                        &mut SignatureBudget::new(MAX_WORK),
                        &mut verifier
                    )
                    .unwrap()
                    .revocation_checked
            );
        }
        let report = context
            .validate_certificate(&signer, &mut workspace, &mut budget, &mut verifier)
            .unwrap();
        assert!(report.revocation_checked);
        assert_eq!(report.anchor_index, 1);
        assert_eq!(report.at, at);
        assert!(
            context
                .validate_cms(request, &mut workspace, &mut budget, &mut verifier)
                .unwrap()
                .revocation_checked
        );
        assert!(core::ptr::eq(
            report.certificate.encoded(),
            signer.as_slice()
        ));
        assert!(budget.remaining() < MAX_WORK);
        assert!(matches!(
            context.validate_certificate(&[0x30, 0], &mut workspace, &mut budget, &mut verifier),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            context.validate_certificate(
                &signer,
                &mut workspace,
                &mut SignatureBudget::new(0),
                &mut verifier
            ),
            Err(Error::Limit)
        ));
        assert_eq!(
            context.validate_cms(
                request,
                &mut workspace,
                &mut SignatureBudget::new(0),
                &mut verifier
            ),
            Err(Error::Limit)
        );
        let mut bounded = required;
        bounded.revocation.signer_policy.max_work = 1;
        let before = budget.remaining();
        assert!(matches!(
            context!(&index, bounded).unwrap().validate_certificate(
                &signer,
                &mut workspace,
                &mut budget,
                &mut verifier
            ),
            Err(Error::Limit)
        ));
        assert!(before - budget.remaining() <= 1);
        let bad = context!(&bad_index, required).unwrap();
        assert_eq!(
            bad.validate_cms(request, &mut workspace, &mut budget, &mut verifier),
            Err(Error::Invalid)
        );
    }
    let (ran_out_during_coverage, _, _) = authenticate!(
        &index,
        request,
        EvidencePolicy::WhenAvailable,
        MAX_WORK - missing_work
    );
    assert!(matches!(ran_out_during_coverage, Err(Error::Limit)));
    let (covered, covered_work, _) =
        authenticate!(&index, request, EvidencePolicy::Required, MAX_WORK);
    let covered = match covered {
        Ok(Outcome::Accepted(covered)) => covered,
        Ok(Outcome::Rejected(tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
            certificate_index,
        })) => {
            panic!("missing CRL evidence for certificate {certificate_index}");
        }
        Ok(Outcome::Rejected(tiny_crypto_rust::x509::trust::Rejection::Revoked { .. })) => {
            panic!("unexpected revocation")
        }
        Err(error) => panic!("CRL resolution failed: {error}"),
    };
    assert_eq!(covered.signer().evidence(), Evidence::Covered);
    assert_eq!(covered.signer().anchor_index(), 1);
    assert!(covered_work < missing_work);
    let (explicit_policy, _, _) = authenticate!(
        &index,
        request,
        EvidencePolicy::Required,
        MAX_WORK,
        PolicyRequirement::Explicit
    );
    assert!(matches!(explicit_policy, Err(Error::Invalid)));
    let attached = SignedDataRequest {
        encoded: security.cms,
        expected_content_type_oid: SECURITY_TYPE,
        detached_content: &[],
        signer_certificate: Some(&signer),
        ..request
    };
    let (attached, _, _) = authenticate!(&index, attached, EvidencePolicy::Required, MAX_WORK);
    assert!(matches!(attached, Ok(Outcome::Accepted(_))));
    // Accepted views stay live while validation and revocation scratch are reused.
    assert_eq!(covered.signer().der(), signer);

    let wrong_parts = [
        MessagePart::new(&wrong_content),
        MessagePart::new(signature.signed_content[1]),
    ];
    let (wrong, _, _) = authenticate!(
        &index,
        SignedDataRequest {
            detached_content: &wrong_parts,
            ..request
        },
        EvidencePolicy::Required,
        MAX_WORK
    );
    assert!(matches!(wrong, Err(Error::Invalid)));
    let (wrong_signer, _, _) = authenticate!(
        &index,
        SignedDataRequest {
            signer_certificate: Some(&issuer),
            ..request
        },
        EvidencePolicy::Required,
        MAX_WORK
    );
    assert!(matches!(wrong_signer, Err(Error::Invalid)));
    let (bad, _, _) = authenticate!(&bad_index, request, EvidencePolicy::WhenAvailable, MAX_WORK);
    assert!(matches!(bad, Err(Error::Invalid)));

    #[cfg(all(
        tc_capability = "x509-path-discover-source",
        tc_capability = "x509-certificate-read"
    ))]
    {
        use core::cell::Cell;
        use tiny_crypto_rust::x509::read_certificate;
        let callback_source = BorrowedSource {
            candidates: &candidates,
            anchors: [wrong_anchor, anchor],
            replace_selected: Cell::new(false),
            replacement_reads: Cell::new(0),
            candidate_count: Cell::new(candidates.len()),
            candidate_work: Cell::new(1),
            fail_read: Cell::new(false),
        };
        let context = Context::from_source(
            &callback_source,
            &index,
            policy(EvidencePolicy::WhenAvailable, PolicyRequirement::AllowEmpty),
        )
        .unwrap();
        let signer_tbs = read_certificate(&signer, LIMITS, &mut parser)
            .unwrap()
            .signed_bytes();
        let request = SignedDataRequest {
            signer_certificate: Some(&signer),
            ..request
        };
        let mut held = [const { CertificateDer::new(&[]) }; 3];
        let mut callback = |replace| {
            authenticate_signed_data(
                &context,
                request,
                &options,
                Scratch {
                    trust: trust::Scratch {
                        validation: &mut validation,
                        search: &mut search,
                        held_path: &mut held,
                        revocation: &mut revocation,
                    },
                    signer: &mut signer_workspace,
                    signature: &mut [],
                },
                &mut SignatureBudget::new(MAX_WORK),
                |input, key, work| match input {
                    SignatureInput::Message(message) => {
                        let result = native.verify_message(message, key, work);
                        if replace
                            && result.is_ok()
                            && matches!(
                                message.parts,
                                [part] if part.as_bytes() == signer_tbs
                            )
                        {
                            callback_source.replace_selected.set(true);
                        }
                        result
                    }
                    SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
                },
            )
        };
        let Ok(Outcome::Accepted(accepted)) = callback(false) else {
            panic!("expected callback-backed CMS trust");
        };
        assert_eq!(accepted.signer().anchor_index(), 1);
        assert_eq!(accepted.signer().evidence(), Evidence::Covered);
        assert!(core::ptr::eq(accepted.signer().der(), signer.as_slice()));
        assert!(matches!(callback(true), Err(Error::Invalid)));
        assert!(callback_source.replacement_reads.get() > 0);
        callback_source.replace_selected.set(false);
        callback_source.candidate_count.set(candidates.len() + 1);
        assert!(matches!(callback(false), Err(Error::Invalid)));
        callback_source.candidate_count.set(candidates.len());
        callback_source.candidate_work.set(MAX_WORK);
        assert!(matches!(callback(false), Err(Error::Limit)));
        callback_source.candidate_work.set(1);
        callback_source.fail_read.set(true);
        assert!(matches!(callback(false), Err(Error::Io)));
        callback_source.fail_read.set(false);
        assert!(matches!(callback(false), Ok(Outcome::Accepted(_))));
        // Scratch and the native callback descriptors have all been reused.
        assert!(core::ptr::eq(accepted.signer().der(), signer.as_slice()));

        let Ok(trust::OutcomeFor::Accepted(direct)) = context.authenticate(
            &signer,
            trust::Scratch {
                validation: &mut validation,
                search: &mut search,
                held_path: &mut held,
                revocation: &mut revocation,
            },
            &mut SignatureBudget::new(MAX_WORK),
            |input, key, work| match input {
                SignatureInput::Message(message) => native.verify_message(message, key, work),
                SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
            },
        ) else {
            panic!("expected callback-backed X.509 trust");
        };
        assert_eq!(direct.anchor_index(), 1);
        assert_eq!(direct.evidence(), Evidence::Covered);
        assert!(core::ptr::eq(direct.der(), signer.as_slice()));
    }
}
