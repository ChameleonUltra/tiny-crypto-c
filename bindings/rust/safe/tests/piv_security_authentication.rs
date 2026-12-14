// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "piv-security-authenticate",
    tc_capability = "twic-certificate-profile",
    tc_capability = "twic-object-chuid-signed",
    tc_capability = "piv-cms-twic-oids",
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-path-discover",
    tc_capability = "x509-signature-native-message",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]

#[cfg(all(
    tc_capability = "piv-card-check",
    tc_capability = "twic-select",
    tc_capability = "twic-inventory-nexgen",
    tc_capability = "piv-key-proof-rsa2048-pkcs1v15",
    tc_capability = "sha1"
))]
#[path = "support/aggregate.rs"]
mod aggregate;
#[path = "support/security_cms.rs"]
mod security_cms;
use security_cms::der_value;

use tiny_crypto_rust::{
    cms::path::{
        trust::{Options, Scratch as CmsScratch},
        SignerWorkspace,
    },
    piv::{
        certificate_profile::{read, Profile, Usage},
        chuid_authentication::{
            authenticate, authenticate_card_certificate, CardCertificate, Request,
        },
        objects::{ChuidProfile, ContainerEncoding},
        security_authentication as security,
    },
    tlv::Limits,
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, SearchWorkspace,
        },
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{Context, Evidence, EvidencePolicy, OutcomeFor, Policy, Scratch},
        trust_anchor::TrustAnchors,
        CertificateWorkspace, NativeVerifier, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};

const LIMITS: Limits = Limits {
    // The NEXGEN face object is larger than 10 KiB.
    max_input: 16_384,
    max_value: 16_384,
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
const MAX_WORK: usize = 10_000_000;

#[test]
#[ignore = "requires the checked-out TWIC workflow vectors"]
fn replays_signed_security_objects() {
    replay("legacy", Profile::TwicLegacy);
    replay("nexgen", Profile::TwicNexgen);
}

fn replay(profile_name: &str, profile: Profile) {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root");
    let directory = std::path::PathBuf::from(root)
        .join("twic/synthetic")
        .join(profile_name);
    let read_file = |name| std::fs::read(directory.join(name)).unwrap();
    let card_der = read_file("card.der");
    let signed_chuid = read_file("signed-chuid.bin");
    let signer_der = read_file("signer.der");
    let security_object = read_file("security.bin");
    let other_security_object = match profile {
        Profile::TwicLegacy => read_file("../nexgen/security.bin"),
        Profile::TwicNexgen => read_file("../legacy/security.bin"),
        _ => unreachable!(),
    };
    #[cfg(tc_piv_security_digest)]
    let fingerprint = read_file("fingerprint.bin");
    let issuer_der = read_file("issuer.der");
    let root_der = read_file("root.der");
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
    let mut parse_work = MAX_WORK;
    let mut slots = [RecordSlot::new(), RecordSlot::new()];
    let mut crls = Index::new(&mut slots);
    for crl in [&root_crl, &issuer_crl] {
        crls.push_der(crl, LIMITS, &mut parser, &mut parse_work)
            .unwrap();
    }
    let policy = |at| Policy {
        certificate: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, MAX_WORK),
        revocation: revocation::Options {
            signer_policy: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, MAX_WORK),
            max_candidate_bytes: LIMITS.max_input,
            delta_policy: DeltaPolicy::CompleteOnly,
            order_policy: OrderPolicy::Number,
            clock_skew_seconds: 0,
            max_age_seconds: 0,
        },
        evidence: EvidencePolicy::Required,
        max_candidates: 8,
    };
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap();
    let content_trust = Context::new(source, &crls, policy(at)).unwrap();
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<3>::new();
    let mut revocation = revocation::Workspace::<2, 4, 3, 32>::new();
    let mut held_path = [const { CertificateDer::new(&[]) }; 3];
    let mut native = NativeVerifier::default();
    let mut verifier = |signed: SignatureInput<'_>,
                        key: &PublicKey<'_>,
                        work: &mut SignatureBudget| {
        match signed {
            SignatureInput::Message(message) => native.verify_message(message, key, work),
            SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
        }
    };
    let mut validate_card = |time| -> CardCertificate<'_> {
        let card_trust = Context::new(source, &crls, policy(time)).unwrap();
        let identity = read(
            &card_der,
            profile,
            Usage::CardAuthentication,
            LIMITS,
            &mut parser,
            &mut parse_work,
        )
        .unwrap();
        let accepted = authenticate_card_certificate(
            identity,
            &card_trust,
            Scratch {
                validation: &mut validation,
                search: &mut search,
                held_path: &mut held_path,
                revocation: &mut revocation,
            },
            &mut SignatureBudget::new(MAX_WORK),
            &mut verifier,
        )
        .unwrap();
        let OutcomeFor::Accepted(card) = accepted else {
            panic!("9E requires accepted CRL evidence");
        };
        card
    };
    let card = validate_card(at);
    #[cfg(all(tc_piv_security_digest, tc_capability = "twic-object-chuid-unsigned"))]
    let later_card = validate_card(UtcTime::new(2026, 1, 1, 0, 0, 1).unwrap());
    assert_eq!(card.certificate().evidence(), Evidence::Covered);
    assert_eq!(card.identity().not_after().date(), (2028, 1, 1));

    let options = Options {
        verification: Default::default(),
        max_candidate_bytes: LIMITS.max_input,
    };
    #[cfg(all(tc_capability = "piv-credential-validation", tc_capability = "sha1"))]
    {
        use tiny_crypto_rust::{piv::credential_validation as credential, validation as native};
        let context =
            native::Context::new(source, &crls, policy(at), options.verification).unwrap();
        let capacity = native::Capacity::preset(native::Profile::Desktop).unwrap();
        let mut storage: Vec<_> = (0..capacity.storage_len().unwrap())
            .map(|_| native::Storage::new())
            .collect();
        let mut workspace = native::Workspace::new(&capacity, &mut storage).unwrap();
        #[cfg(all(
            tc_capability = "piv-card-check",
            tc_capability = "twic-select",
            tc_capability = "twic-inventory-nexgen",
            tc_capability = "piv-key-proof-rsa2048-pkcs1v15",
            tc_capability = "sha1"
        ))]
        if profile == Profile::TwicNexgen {
            aggregate::check_nexgen(&directory, &context, &mut workspace);
        }
        #[cfg(tc_capability = "piv-card-certificate-validation")]
        {
            use tiny_crypto_rust::piv::card_certificate_validation::Request;
            let request = Request::new(&card_der, profile, Usage::CardAuthentication);
            let accepted = context
                .validate_card_certificate(
                    request,
                    &mut workspace,
                    &mut SignatureBudget::new(MAX_WORK),
                    &mut verifier,
                )
                .unwrap();
            assert!(accepted.path.revocation_checked);
            assert_eq!(
                accepted.path.certificate.encoded().as_ptr(),
                card_der.as_ptr()
            );
            assert_eq!(accepted.identifiers, card.identity().identifiers());
            assert!(matches!(
                context.validate_card_certificate(
                    request,
                    &mut workspace,
                    &mut SignatureBudget::new(1),
                    &mut verifier,
                ),
                Err(Error::Limit)
            ));
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            if profile == Profile::TwicNexgen {
                use tiny_crypto_rust::piv::card_certificate_validation::Ocsp;
                let mut root_slot = [RecordSlot::new()];
                let mut root_only = Index::new(&mut root_slot);
                root_only
                    .push_der(&root_crl, LIMITS, &mut parser, &mut parse_work)
                    .unwrap();
                let missing =
                    native::Context::new(source, &root_only, policy(at), options.verification)
                        .unwrap();
                assert!(matches!(
                    missing.validate_card_certificate(
                        request,
                        &mut workspace,
                        &mut SignatureBudget::new(MAX_WORK),
                        &mut verifier,
                    ),
                    Err(Error::Unavailable)
                ));
                let good = read_file("card-ocsp-good.der");
                let revoked = read_file("card-ocsp-revoked.der");
                let evidence = Ocsp {
                    response: &good,
                    max_responses: 1.try_into().unwrap(),
                    max_certificates: 0,
                };
                let checked = missing
                    .validate_card_certificate_with_ocsp(
                        request,
                        evidence,
                        &mut workspace,
                        &mut SignatureBudget::new(MAX_WORK),
                        &mut verifier,
                    )
                    .unwrap();
                assert!(checked.path.revocation_checked);
                assert_eq!(checked.identifiers, accepted.identifiers);
                assert!(matches!(
                    context.validate_card_certificate_with_ocsp(
                        request,
                        Ocsp {
                            response: &revoked,
                            ..evidence
                        },
                        &mut workspace,
                        &mut SignatureBudget::new(MAX_WORK),
                        &mut verifier,
                    ),
                    Err(Error::Revoked)
                ));
            }
        }
        let mut budget = SignatureBudget::new(MAX_WORK);
        let request = || Request {
            encoded: &signed_chuid,
            encoding: ContainerEncoding::Container,
            profile: ChuidProfile::TwicSigned,
        };
        let later = UtcTime::new(2026, 1, 1, 0, 0, 1).unwrap();
        let later_context =
            native::Context::new(source, &crls, policy(later), options.verification).unwrap();
        assert_eq!(
            credential::validate_chuid(
                request(),
                &card,
                credential::ReaderPolicy::CardProfile,
                &later_context,
                &mut workspace,
                &mut budget,
                &mut verifier
            )
            .err(),
            Some(Error::Argument)
        );
        assert_eq!(budget.remaining(), MAX_WORK);
        let mut validate = |work: &mut SignatureBudget| {
            credential::validate_chuid(
                request(),
                &card,
                credential::ReaderPolicy::CardProfile,
                &context,
                &mut workspace,
                work,
                &mut verifier,
            )
        };
        assert_eq!(
            validate(&mut SignatureBudget::new(0)).err(),
            Some(Error::Limit)
        );
        let accepted = validate(&mut budget).unwrap();
        assert_eq!(accepted.profile(), profile);
        assert_eq!(accepted.evaluation_time(), at);
        let fields = accepted.chuid().unwrap();
        assert_eq!(fields.expiration.len(), 8);
        assert!(fields.signature.is_some());
        assert!(core::ptr::eq(accepted.encoded(), signed_chuid.as_slice()));
        assert_eq!(accepted.signer(), signer_der);
        assert!(accepted.revocation_checked());
        #[cfg(tc_capability = "piv-card-certificate-validation")]
        if profile == Profile::TwicNexgen {
            use tiny_crypto_rust::piv::card_certificate_validation::Request as CardRequest;
            let auth = read_file("piv-auth.der");
            let mut check = |trust: &native::Context<'_>, guid, work: &mut SignatureBudget| {
                trust.validate_card_certificate(
                    CardRequest::twic_piv_authentication(&auth, guid),
                    &mut workspace,
                    work,
                    &mut verifier,
                )
            };
            let report = check(
                &context,
                fields.card_uuid,
                &mut SignatureBudget::new(MAX_WORK),
            )
            .unwrap();
            assert!(report.path.revocation_checked);
            assert_eq!(report.identifiers.fascn, Some(fields.fascn.as_slice()));
            let mut wrong_guid = *fields.card_uuid;
            wrong_guid[15] ^= 1;
            assert_eq!(
                check(&context, &wrong_guid, &mut SignatureBudget::new(MAX_WORK)).err(),
                Some(Error::Invalid)
            );
            // A 9E purpose must never be silently discarded when reusing a context for 9A.
            const CARD_AUTH_EKU: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 6, 8];
            for purpose in [CARD_AUTH_EKU, &[]] {
                let mut restricted = policy(at);
                restricted.certificate.required_eku = Some(purpose);
                let restricted =
                    native::Context::new(source, &crls, restricted, options.verification).unwrap();
                let mut work = SignatureBudget::new(MAX_WORK);
                assert_eq!(
                    check(&restricted, fields.card_uuid, &mut work).err(),
                    Some(Error::Argument)
                );
                assert_eq!(work.remaining(), MAX_WORK);
            }
            assert!(core::ptr::eq(
                report.path.certificate.encoded(),
                auth.as_slice()
            ));
        }
        let signer = credential::validate_content_signer(
            &signer_der,
            profile,
            &context,
            &mut workspace,
            &mut budget,
            &mut verifier,
        )
        .unwrap();
        assert!(signer.revocation_checked);
        assert_eq!(signer.at, at);
        assert!(core::ptr::eq(
            signer.certificate.encoded(),
            signer_der.as_slice()
        ));
        assert_eq!(
            credential::validate_content_signer(
                &card_der,
                profile,
                &context,
                &mut workspace,
                &mut budget,
                &mut verifier
            )
            .err(),
            Some(Error::Invalid)
        );

        #[cfg(all(
            tc_capability = "piv-cms-biometric",
            tc_capability = "piv-object-cbeff-metadata",
            tc_capability = "piv-object-cbeff-format"
        ))]
        check_native_biometrics(
            &accepted,
            &directory,
            &mut workspace,
            &mut budget,
            &mut verifier,
        );
        let request = || security::Request {
            encoded: &security_object,
            encoding: ContainerEncoding::Container,
        };
        let mut content = [0; 4096];
        let other = security::Request {
            encoded: &other_security_object,
            encoding: ContainerEncoding::Container,
        };
        assert_eq!(
            accepted
                .authenticate_security(
                    other,
                    &mut content,
                    &mut workspace,
                    &mut budget,
                    &mut verifier
                )
                .err(),
            Some(Error::Invalid)
        );
        let map = accepted
            .authenticate_security(
                request(),
                &mut content,
                &mut workspace,
                &mut budget,
                &mut verifier,
            )
            .unwrap();
        assert_eq!(map.signer(), signer_der);
        assert!(!map.lds_der().is_empty());
        assert!(map.revocation_checked());
        assert!(map.object().mapping.group_for(0x3000).is_some());
        assert_eq!(map.object().mapping.group_for(0xffff), None);
        let (value, _) = der_value(&signed_chuid, 0x53);
        let parts = [
            credential::DataPart::new(&value[..5]),
            credential::DataPart::new(&value[5..]),
        ];
        let signed = || credential::Data::new(0x3000, &parts);
        assert_eq!(
            map.check_digest(&signed(), &mut budget),
            Ok(credential::DigestCheck::Match)
        );
        let mismatch = credential::Data::new(0x3000, &parts[..1]);
        assert_eq!(
            map.check_digest(&mismatch, &mut budget),
            Ok(credential::DigestCheck::Mismatch)
        );
        let absent = credential::Data::new(0xffff, &parts);
        assert_eq!(
            map.check_digest(&absent, &mut budget),
            Ok(credential::DigestCheck::Unmapped)
        );
        assert_eq!(
            map.check_digest(&signed(), &mut SignatureBudget::new(0)),
            Err(Error::Limit)
        );
        let empty = credential::Data::new(0x3000, &[]);
        assert!(map.check_digest(&empty, &mut budget).is_err());
        let unsigned = inventory_value(&directory, "unsigned-chuid.bin");
        let mut inventory = |objects: &[credential::Data<'_>]| {
            accepted
                .validate_security(
                    request(),
                    objects,
                    &mut content,
                    &mut workspace,
                    &mut budget,
                    &mut verifier,
                )
                .map(|report| {
                    assert!(report.revocation_checked());
                    assert_eq!(report.objects()[0].container(), 0x3000);
                    assert_eq!(report.objects()[0].parts().len(), 2);
                    assert_eq!(report.objects().len(), objects.len());
                    #[cfg(tc_capability = "twic-object-chuid-unsigned")]
                    {
                        let contents = &unsigned[..];
                        let mut check =
                            |encoded: &[u8],
                             ctx: &native::Context<'_>,
                             budget: &mut SignatureBudget| {
                                report.validate_unsigned_chuid(
                                    encoded,
                                    ContainerEncoding::Contents,
                                    &card,
                                    ctx,
                                    &mut workspace,
                                    budget,
                                )
                            };
                        check(contents, &context, &mut budget).unwrap();
                        assert_eq!(
                            check(contents, &context, &mut SignatureBudget::new(0)),
                            Err(Error::Limit)
                        );
                        assert_eq!(
                            check(&contents[..contents.len() - 1], &context, &mut budget),
                            Err(Error::Invalid)
                        );
                        assert_eq!(
                            check(contents, &later_context, &mut budget),
                            Err(Error::Argument)
                        );
                    }
                    assert_eq!(report.signer(), signer_der);
                })
        };
        assert_eq!(inventory(&[signed()]), Err(Error::Invalid));
        assert_eq!(inventory(&[signed(), signed()]), Err(Error::Invalid));
        assert_eq!(
            inventory(&core::array::from_fn::<_, 17, _>(|_| signed())),
            Err(Error::Limit)
        );
        let unsigned_parts = [
            credential::DataPart::new(&unsigned[..5]),
            credential::DataPart::new(&unsigned[5..]),
        ];
        let fingerprint = inventory_value(&directory, "fingerprint.bin");
        let print_parts = [credential::DataPart::new(&fingerprint)];
        let objects = [
            signed(),
            credential::Data::new(0x3002, &unsigned_parts),
            credential::Data::new(0x2003, &print_parts),
        ];
        if profile == Profile::TwicLegacy {
            inventory(&objects).unwrap();
        } else {
            // The NEXGEN Security Object also covers face and printed information.
            assert_eq!(inventory(&objects), Err(Error::Invalid));
            #[cfg(all(
                tc_capability = "twic-object-decrypt",
                tc_capability = "twic-tpk-contents"
            ))]
            {
                let (face, printed) = nexgen_extra_values(&directory);
                let face = [credential::DataPart::new(&face)];
                let printed = [credential::DataPart::new(&printed)];
                let [signed, unsigned, fingerprint] = objects;
                inventory(&[
                    signed,
                    unsigned,
                    fingerprint,
                    credential::Data::new(0x6030, &face),
                    credential::Data::new(0x3001, &printed),
                ])
                .unwrap();
            }
        }
    }

    let mut signer = SignerWorkspace::<8>::new();
    macro_rules! scratch {
        () => {
            CmsScratch {
                trust: Scratch {
                    validation: &mut validation,
                    search: &mut search,
                    held_path: &mut held_path,
                    revocation: &mut revocation,
                },
                signer: &mut signer,
                signature: &mut [],
            }
        };
    }
    let OutcomeFor::Accepted(chuid) = authenticate(
        Request {
            encoded: &signed_chuid,
            encoding: ContainerEncoding::Container,
            profile: ChuidProfile::TwicSigned,
        },
        &card,
        &content_trust,
        &options,
        scratch!(),
        &mut SignatureBudget::new(MAX_WORK),
        &mut verifier,
    )
    .unwrap() else {
        panic!("fixture CHUID requires accepted CRL evidence");
    };

    let mut budget = SignatureBudget::new(MAX_WORK);
    let OutcomeFor::Accepted(verified) = security::authenticate(
        &chuid,
        security::Request {
            encoded: &security_object,
            encoding: ContainerEncoding::Container,
        },
        &options,
        &mut [],
        scratch!(),
        &mut budget,
        &mut verifier,
    )
    .unwrap() else {
        panic!("fixture Security Object requires accepted CRL evidence");
    };
    assert_eq!(verified.signer().der(), signer_der);
    assert_eq!(verified.signer().evidence(), Evidence::Covered);
    assert_eq!(verified.encoded(), security_object);
    let (lds, trailing) = der_value(verified.content_octets(), 0x04);
    assert!(trailing.is_empty());
    assert!(core::ptr::eq(verified.lds_der(), lds));

    #[cfg(tc_piv_security_digest)]
    {
        use security::{DataPart, DigestCheck};
        use tiny_crypto_rust::tlv::Frames;

        let (value, _) = der_value(&fingerprint, 0x53);
        let (first, second) = value.split_at(value.len() / 2);
        let expected = match profile {
            #[cfg(tc_capability = "piv-security-digest-sha1")]
            Profile::TwicLegacy => Ok(DigestCheck::Match),
            #[cfg(tc_capability = "piv-security-digest-sha256")]
            Profile::TwicNexgen => Ok(DigestCheck::Match),
            _ => Err(Error::Unsupported),
        };
        check_inventory(
            &directory,
            &verified,
            &card,
            #[cfg(tc_capability = "twic-object-chuid-unsigned")]
            &later_card,
            expected,
        );
        let mut frames = Frames::<24>::new();
        assert_eq!(
            verified.check_digest(
                0x2003,
                &[DataPart::new(first), DataPart::new(second)],
                &mut frames,
                &mut budget,
            ),
            expected
        );
        if expected == Ok(DigestCheck::Match) {
            assert_eq!(
                verified.check_digest(
                    0x2003,
                    &[DataPart::new(first), DataPart::new(b"changed")],
                    &mut frames,
                    &mut budget,
                ),
                Ok(DigestCheck::Mismatch)
            );
        }
        assert_eq!(
            verified.check_digest(0xffff, &[DataPart::new(value)], &mut frames, &mut budget),
            Ok(DigestCheck::Unmapped)
        );
        assert_eq!(
            verified.check_digest(
                0x2003,
                &[DataPart::new(value)],
                &mut frames,
                &mut SignatureBudget::new(0),
            ),
            Err(Error::Limit)
        );
    }

    let value_offset = |bytes: &[u8]| bytes.as_ptr() as usize - security_object.as_ptr() as usize;
    let (body, _) = der_value(&security_object, 0x53);
    let (mapping, signed) = der_value(body, 0xba);
    let (cms, _) = der_value(signed, 0xbb);
    let mut wrong_map = security_object.clone();
    // Change a valid group number without changing the attached, signed LDS.
    wrong_map[value_offset(mapping)] = 1;
    let mut wrong_content = security_object.clone();
    // Modify a digest octet inside the signed LDS while preserving CMS framing.
    wrong_content[value_offset(lds) + lds.len() - 1] ^= 1;
    let mut wrong_signature = security_object.clone();
    wrong_signature[value_offset(cms) + cms.len() - 1] ^= 1;
    // Remove attached content while keeping the LDS content type and SignerInfo.
    let detached = security_container(mapping, &without_attached_content(cms));
    for input in [&wrong_map, &wrong_content, &wrong_signature, &detached] {
        let result = security::authenticate(
            &chuid,
            security::Request {
                encoded: input,
                encoding: ContainerEncoding::Container,
            },
            &options,
            &mut [],
            scratch!(),
            &mut SignatureBudget::new(MAX_WORK),
            &mut verifier,
        );
        assert!(matches!(result, Err(Error::Invalid)), "{:?}", result.err());
    }

    let other = security::authenticate(
        &chuid,
        security::Request {
            encoded: &other_security_object,
            encoding: ContainerEncoding::Container,
        },
        &options,
        &mut [],
        scratch!(),
        &mut SignatureBudget::new(MAX_WORK),
        &mut verifier,
    );
    assert!(matches!(other, Err(Error::Invalid)), "{:?}", other.err());

    #[cfg(tc_capability = "cms-verify-ber")]
    {
        use tiny_crypto_rust::cms::SignerEncoding;

        let ber = security_container(mapping, &security_cms::chunk_attached_content(cms));
        let request = || security::Request {
            encoded: &ber,
            encoding: ContainerEncoding::Container,
        };
        assert!(matches!(
            security::authenticate(
                &chuid,
                request(),
                &options,
                &mut [],
                scratch!(),
                &mut SignatureBudget::new(MAX_WORK),
                &mut verifier,
            ),
            Err(Error::Invalid)
        ));

        let mut ber_options = options;
        ber_options.verification.signer = SignerEncoding::Ber;
        let short = security::authenticate(
            &chuid,
            request(),
            &ber_options,
            &mut [],
            scratch!(),
            &mut SignatureBudget::new(MAX_WORK),
            &mut verifier,
        );
        assert!(matches!(short, Err(Error::Limit)), "{:?}", short.err());
        let mut buffer = [0; 512];
        let buffer_start = buffer.as_ptr();
        let OutcomeFor::Accepted(joined) = security::authenticate(
            &chuid,
            request(),
            &ber_options,
            &mut buffer,
            scratch!(),
            &mut SignatureBudget::new(MAX_WORK),
            &mut verifier,
        )
        .unwrap() else {
            panic!("expected authenticated BER content");
        };
        assert_eq!(joined.lds_der(), lds);
        assert_eq!(joined.lds_der().as_ptr(), buffer_start);
    }
}

#[cfg(all(
    tc_capability = "piv-credential-validation",
    tc_capability = "sha1",
    tc_capability = "piv-cms-biometric",
    tc_capability = "piv-object-cbeff-metadata",
    tc_capability = "piv-object-cbeff-format"
))]
fn check_native_biometrics(
    accepted: &tiny_crypto_rust::piv::credential_validation::ValidatedChuid<'_, '_>,
    directory: &std::path::Path,
    workspace: &mut tiny_crypto_rust::validation::Workspace<'_>,
    budget: &mut SignatureBudget,
    mut verify: impl FnMut(
        SignatureInput<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) {
    use tiny_crypto_rust::piv::{
        credential_validation::BiometricRequest, objects::cbeff::Format,
        signed_objects::BiometricSignature,
    };
    for (name, format) in [
        ("piv-fingerprint.bin", Format::FingerprintTemplate),
        ("piv-face.bin", Format::FaceImage),
    ] {
        let data = std::fs::read(directory.join(name)).unwrap();
        let cbeff = der_value(der_value(&data, 0x53).0, 0xbc).0;
        let request = |format| BiometricRequest {
            cbeff,
            format,
            signature: BiometricSignature::Standard,
            require_current: true,
        };
        let report = accepted
            .validate_biometric(request(format), workspace, budget, &mut verify)
            .unwrap();
        assert_eq!(report.format, format);
        assert_eq!(report.signer, accepted.signer());
        assert_eq!(report.metadata.format.classify(), format);
        assert!(report.revocation_checked);
        assert!(!report.record.is_empty());
        assert!(cbeff
            .windows(report.record.len())
            .any(|w| core::ptr::eq(w, report.record)));
        assert_eq!(
            accepted
                .validate_biometric(request(Format::IrisImage), workspace, budget, &mut verify)
                .err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            accepted
                .validate_biometric(
                    request(format),
                    workspace,
                    &mut SignatureBudget::new(0),
                    &mut verify
                )
                .err(),
            Some(Error::Limit)
        );
    }
    if accepted.profile() == Profile::TwicNexgen {
        for (file, same_key) in [
            ("fingerprint-embedded.bin", false),
            ("fingerprint-embedded-same-key.bin", true),
        ] {
            let cbeff = std::fs::read(directory.join(file)).unwrap();
            let request = BiometricRequest {
                cbeff: &cbeff,
                format: Format::FingerprintTemplate,
                signature: BiometricSignature::Standard,
                require_current: true,
            };
            let result = accepted.validate_biometric(request, workspace, budget, &mut verify);
            if same_key {
                assert_eq!(result.err(), Some(Error::Invalid));
            } else {
                let signer = result.unwrap().signer;
                assert_ne!(signer, accepted.signer());
                assert!(cbeff
                    .windows(signer.len())
                    .any(|w| core::ptr::eq(w, signer)));
            }
        }
    }
}

fn field(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length = parts.iter().map(|part| part.len()).sum::<usize>();
    let mut output = vec![tag];
    if length < 128 {
        output.push(u8::try_from(length).unwrap());
    } else if length < 256 {
        output.extend_from_slice(&[0x81, u8::try_from(length).unwrap()]);
    } else {
        output.push(0x82);
        output.extend_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
    }
    for part in parts {
        output.extend_from_slice(part);
    }
    output
}

fn security_container(mapping: &[u8], cms: &[u8]) -> Vec<u8> {
    field(
        0x53,
        &[&field(0xba, &[mapping]), &field(0xbb, &[cms]), &[0xfe, 0]],
    )
}

fn without_attached_content(encoded: &[u8]) -> Vec<u8> {
    let (content_info, _) = der_value(encoded, 0x30);
    let (_, wrapper) = der_value(content_info, 0x06);
    let (inner, _) = der_value(wrapper, 0xa0);
    let (signed_data, _) = der_value(inner, 0x30);
    let (_, digest_set) = der_value(signed_data, 0x02);
    let (_, encapsulated) = der_value(digest_set, 0x31);
    let (content, signers) = der_value(encapsulated, 0x30);
    let (_, attached) = der_value(content, 0x06);
    let no_content = field(0x30, &[&content[..content.len() - attached.len()]]);
    let signed_data = field(
        0x30,
        &[
            &signed_data[..signed_data.len() - encapsulated.len()],
            &no_content,
            signers,
        ],
    );
    field(
        0x30,
        &[
            &content_info[..content_info.len() - wrapper.len()],
            &field(0xa0, &[&signed_data]),
        ],
    )
}

#[cfg(any(
    tc_piv_security_digest,
    all(tc_capability = "piv-credential-validation", tc_capability = "sha1")
))]
fn inventory_value(directory: &std::path::Path, name: &str) -> Vec<u8> {
    let data = std::fs::read(directory.join(name)).unwrap();
    der_value(&data, 0x53).0.to_vec()
}

#[cfg(all(
    any(
        tc_piv_security_digest,
        all(tc_capability = "piv-credential-validation", tc_capability = "sha1")
    ),
    tc_capability = "twic-object-decrypt",
    tc_capability = "twic-tpk-contents"
))]
fn nexgen_extra_values(directory: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
    use tiny_crypto_rust::credentials::twic::PrivacyKey;
    let key = PrivacyKey::from_contents(&inventory_value(directory, "tpk.bin")).unwrap();
    let mut ciphertext = der_value(&inventory_value(directory, "printed.bin"), 0xbc)
        .0
        .to_vec();
    let printed = key.decrypt_in_place(&mut ciphertext).unwrap().to_vec();
    (inventory_value(directory, "face.bin"), printed)
}

#[cfg(tc_piv_security_digest)]
fn check_inventory(
    directory: &std::path::Path,
    verified: &security::AuthenticatedSecurity<'_, '_>,
    card: &CardCertificate<'_>,
    #[cfg(tc_capability = "twic-object-chuid-unsigned")] later_card: &CardCertificate<'_>,
    expected: Result<security::DigestCheck, Error>,
) {
    use security::{DataPart, InventoryObject};
    use tiny_crypto_rust::tlv::Frames;

    let unsigned = inventory_value(directory, "unsigned-chuid.bin");
    let signed = inventory_value(directory, "signed-chuid.bin");
    let fingerprint = inventory_value(directory, "fingerprint.bin");
    let unsigned_parts = [DataPart::new(&unsigned[..5]), DataPart::new(&unsigned[5..])];
    let signed_parts = [DataPart::new(&signed)];
    let fingerprint_parts = [DataPart::new(&fingerprint)];
    let mut objects = vec![
        InventoryObject {
            container_id: 0x2003,
            parts: &fingerprint_parts,
        },
        InventoryObject {
            container_id: 0x3002,
            parts: &unsigned_parts,
        },
        InventoryObject {
            container_id: 0x3000,
            parts: &signed_parts,
        },
    ];
    #[cfg(all(
        tc_capability = "twic-object-decrypt",
        tc_capability = "twic-tpk-contents"
    ))]
    let (face, printed, face_parts, printed_parts);
    if card.identity().profile() == Profile::TwicNexgen {
        #[cfg(not(all(
            tc_capability = "twic-object-decrypt",
            tc_capability = "twic-tpk-contents"
        )))]
        return;
        #[cfg(all(
            tc_capability = "twic-object-decrypt",
            tc_capability = "twic-tpk-contents"
        ))]
        {
            (face, printed) = nexgen_extra_values(directory);
            face_parts = [DataPart::new(&face)];
            printed_parts = [DataPart::new(&printed)];
            objects.push(InventoryObject {
                container_id: 0x6030,
                parts: &face_parts,
            });
            objects.push(InventoryObject {
                container_id: 0x3001,
                parts: &printed_parts,
            });
        }
    }
    let mut frames = Frames::<24>::new();
    let mut budget = SignatureBudget::new(MAX_WORK);
    let mut failure = |input: &[InventoryObject<'_>]| {
        verified
            .check_inventory(input, &mut frames, &mut budget)
            .err()
    };
    assert_eq!(failure(&[]), Some(Error::Argument));
    assert_eq!(failure(&[objects[0]; 17]), Some(Error::Limit));
    assert_eq!(failure(&objects[..1]), Some(Error::Invalid));
    assert_eq!(failure(&objects[1..]), Some(Error::Invalid));
    objects.push(objects[0]);
    assert_eq!(failure(&objects), Some(Error::Invalid));
    objects.pop();
    let mut wrong = objects.clone();
    wrong[0] = objects[1];
    assert_eq!(failure(&wrong), Some(Error::Invalid));
    wrong[0].parts = &[];
    assert_eq!(failure(&wrong), Some(Error::Argument));
    if expected == Err(Error::Unsupported) {
        assert_eq!(failure(&objects), Some(Error::Unsupported));
        return;
    }
    wrong[0] = InventoryObject {
        container_id: 0xffff,
        parts: &fingerprint_parts,
    };
    assert_eq!(failure(&wrong), Some(Error::Invalid));
    wrong[0].container_id = 0x3000;
    wrong[2].container_id = 0x2003;
    assert_eq!(failure(&wrong), Some(Error::Invalid));
    assert_eq!(
        verified
            .check_inventory(&objects, &mut frames, &mut SignatureBudget::new(0))
            .err(),
        Some(Error::Limit)
    );
    let inventory = verified
        .check_inventory(&objects, &mut frames, &mut budget)
        .unwrap();
    assert!(core::ptr::eq(inventory.objects(), objects.as_slice()));
    assert_eq!(inventory.profile(), card.identity().profile());
    assert_eq!(inventory.signer().der(), verified.signer().der());
    #[cfg(tc_capability = "twic-object-chuid-unsigned")]
    {
        let validate = |bytes: &[u8], budget: &mut SignatureBudget| {
            inventory
                .validate_unsigned_chuid(bytes, ContainerEncoding::Contents, card, budget)
                .err()
        };
        assert_eq!(validate(&[], &mut budget), Some(Error::Argument));
        assert_eq!(
            validate(&[0; LIMITS.max_input + 1], &mut budget),
            Some(Error::Limit)
        );
        assert_eq!(
            validate(&unsigned, &mut SignatureBudget::new(unsigned.len() - 1)),
            Some(Error::Limit)
        );
        assert_eq!(
            validate(&unsigned[..unsigned.len() - 1], &mut budget),
            Some(Error::Invalid)
        );
        let mut changed = unsigned.clone();
        changed.push(0);
        assert_eq!(validate(&changed, &mut budget), Some(Error::Invalid));
        changed.pop();
        changed[5] ^= 1;
        assert_eq!(validate(&changed, &mut budget), Some(Error::Invalid));
        assert_eq!(
            inventory
                .validate_unsigned_chuid(
                    &unsigned,
                    ContainerEncoding::Contents,
                    later_card,
                    &mut budget
                )
                .err(),
            Some(Error::Argument)
        );
        assert_eq!(
            inventory
                .validate_unsigned_chuid(&unsigned, ContainerEncoding::Container, card, &mut budget)
                .err(),
            Some(Error::Invalid)
        );
        let parsed = inventory
            .validate_unsigned_chuid(&unsigned, ContainerEncoding::Contents, card, &mut budget)
            .unwrap();
        assert!(unsigned.as_ptr_range().contains(&parsed.fascn.as_ptr()));
    }
}
