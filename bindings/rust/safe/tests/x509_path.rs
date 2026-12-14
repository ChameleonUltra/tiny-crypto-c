// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(
    tc_capability = "x509-path-validate",
    tc_capability = "x509-path-discover",
    tc_capability = "x509-path-discover-source"
))]
#[cfg(tc_capability = "x509-path-validate")]
use tiny_crypto_rust::x509::path::validate;
#[cfg(any(
    tc_capability = "x509-path-validate",
    tc_capability = "x509-path-discover"
))]
use tiny_crypto_rust::x509::path::CertificateDer;
#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-path-discover-source"
))]
use tiny_crypto_rust::x509::path::SearchWorkspace;
#[cfg(tc_capability = "x509-path-discover")]
use tiny_crypto_rust::x509::path::{discover, AnchorRecord, CandidateSource};
#[cfg(tc_capability = "x509-path-discover-source")]
use tiny_crypto_rust::x509::path::{
    discover_from_source, CertificateSource, SourceBudget, SourceError, SourcePathError,
};
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        path::{PathCapacity, PathOptions, PathStorage, PathWorkspace},
        trust_anchor::TrustAnchor,
        AlgorithmIdentifier, PublicKey, PublicKeyKind, UtcTime,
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
    certificates: 2,
};

#[test]
fn aligned_storage_meets_the_native_requirement() {
    let required = PathStorage::alignment();
    assert_eq!(required, unsafe {
        tiny_crypto_c_sys::TC_X509_path_workspace_alignment()
    });
    assert_eq!(core::mem::align_of::<PathStorage>() % required, 0);
    let count = CAPACITY.storage_len().unwrap();
    let mut arena: Vec<_> = (0..count).map(|_| PathStorage::new()).collect();
    assert!(matches!(
        PathWorkspace::new(CAPACITY, &mut arena[..count - 1]),
        Err(Error::Limit)
    ));
    PathWorkspace::new(CAPACITY, &mut arena).unwrap();
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let size = u8::try_from(value.len()).unwrap();
    let mut output = vec![tag];
    if size >= 128 {
        output.push(0x81);
    }
    output.push(size);
    output.extend(value);
    output
}

const SIGNATURE_OID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";

fn anchor_fixture() -> (Vec<u8>, Vec<u8>, TrustAnchor<'static>) {
    // Same placeholder RSA key and certificate shape as the native anchor fixture.
    let name = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01A";
    let rsa = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    let signature_algorithm = der(
        0x30,
        &[der(6, SIGNATURE_OID).as_slice(), b"\x05\x00"].concat(),
    );
    let key = b"\x30\x07\x02\x02\x0c\xa1\x02\x01\x11";
    let spki_algorithm = der(0x30, &[der(6, rsa).as_slice(), b"\x05\x00"].concat());
    let spki = der(
        0x30,
        &[
            spki_algorithm.as_slice(),
            &der(3, &[b"\x00", key.as_slice()].concat()),
        ]
        .concat(),
    );
    let validity = b"\x30\x1e\x17\x0d240101000000Z\x17\x0d300101000000Z";
    let tbs = der(
        0x30,
        &[
            b"\xa0\x03\x02\x01\x02\x02\x01\x01".as_slice(),
            &signature_algorithm,
            name,
            validity,
            name,
            &spki,
        ]
        .concat(),
    );
    let target = der(
        0x30,
        &[tbs.as_slice(), &signature_algorithm, b"\x03\x02\x00\x01"].concat(),
    );
    let issuer = PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: rsa,
            parameters: Some(b"\x05\x00"),
        },
        kind: PublicKeyKind::Rsa {
            modulus: b"\x0c\xa1",
            exponent: b"\x11",
            pss_only: false,
        },
        encoded_key: key,
        bits: core::num::NonZeroU32::new(12),
    };
    (target, tbs, TrustAnchor::new(name, issuer))
}

#[cfg(tc_capability = "x509-path-validate")]
#[test]
fn explicit_path_checks_the_requested_chain_and_verifier() {
    let (target, tbs, anchor) = anchor_fixture();
    let issuer = anchor.public_key;
    let chain = [CertificateDer::new(&target)];
    let mut options = PathOptions::new(
        UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
        LIMITS,
        2,
        8192,
        100_000,
    );
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut workspace = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let report = validate(
        &chain,
        anchor,
        &options,
        &mut workspace,
        |signed, supplied, budget| {
            assert_eq!(signed.parts[0].as_bytes(), tbs);
            assert_eq!(signed.algorithm.oid, SIGNATURE_OID);
            assert_eq!(signed.signature, [1]);
            assert_eq!(*supplied, issuer);
            budget.charge(5)
        },
    )
    .unwrap();
    assert_eq!(report.public_key, issuer);
    assert!(report.work_used > 5);
    assert_eq!(report.policies().count(), 0);
    // The caller's normalized limit must honor the certificate's pathLen of 0.
    let mut relaxed = anchor;
    relaxed.certificate_extensions =
        Some(b"\x30\x0f\x06\x03\x55\x1d\x13\x04\x08\x30\x06\x01\x01\xff\x02\x01\x00");
    relaxed.path_length = Some(1);
    assert!(matches!(
        validate(&chain, relaxed, &options, &mut workspace, |_, _, _| {
            panic!("anchor constraints must be checked before calling the verifier")
        }),
        Err(Error::Unsupported)
    ));
    assert!(matches!(
        validate(&chain, anchor, &options, &mut workspace, |_, _, _| Err(
            Error::Invalid
        )),
        Err(Error::Invalid)
    ));
    options.required_key_usage = Some(1);
    assert!(matches!(
        validate(&chain, anchor, &options, &mut workspace, |_, _, _| Ok(())),
        Err(Error::Invalid)
    ));
    options.required_key_usage = None;
    options.max_work = 1;
    assert!(matches!(
        validate(&chain, anchor, &options, &mut workspace, |_, _, _| Ok(())),
        Err(Error::Limit)
    ));
}

#[cfg(all(
    tc_capability = "x509-trust-anchor-info",
    tc_capability = "x509-signature-native-message",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_capability = "sha256"
))]
#[test]
#[ignore = "requires the checked-out TWIC validation chain"]
fn twic_fixture_uses_the_native_signature_provider() {
    use tiny_crypto_rust::x509::{
        trust_anchor::TrustAnchors, CertificateWorkspace, NativeVerifier,
    };

    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let fixture = std::path::PathBuf::from(root).join("twic/synthetic/nexgen");
    let read = |file| {
        let path = fixture.join(file);
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    };
    let anchors = read("trust-anchors.der");
    let issuer = read("issuer.der");
    let card = read("card.der");
    let mut parser = CertificateWorkspace::<24, 32>::new();
    let anchor = TrustAnchors::new(&anchors, LIMITS, &mut parser)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let options = PathOptions::new(
        UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
        LIMITS,
        2,
        8192,
        10_000_000,
    );
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut workspace = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut provider = NativeVerifier::default();
    #[cfg(any(
        tc_capability = "x509-path-validate",
        tc_capability = "x509-path-discover"
    ))]
    let chain = [CertificateDer::new(&issuer), CertificateDer::new(&card)];
    #[cfg(tc_capability = "x509-path-validate")]
    let report = validate(
        &chain,
        anchor,
        &options,
        &mut workspace,
        |message, key, work| provider.verify_message(message, key, work),
    )
    .unwrap();
    #[cfg(tc_capability = "x509-path-validate")]
    {
        assert!(matches!(report.public_key.kind, PublicKeyKind::Rsa { .. }));
        let reversed = [CertificateDer::new(&card), CertificateDer::new(&issuer)];
        assert!(matches!(
            validate(
                &reversed,
                anchor,
                &options,
                &mut workspace,
                |message, key, work| provider.verify_message(message, key, work)
            ),
            Err(Error::Invalid)
        ));
    }
    #[cfg(tc_capability = "x509-path-discover")]
    {
        let anchors = [AnchorRecord::new(anchor)];
        let mut search = SearchWorkspace::<2>::new();
        let source = CandidateSource {
            candidates: &chain[..1],
            anchors: &anchors,
        };
        #[cfg(tc_capability = "x509-store-snapshot")]
        let mut slots = [const { tiny_crypto_rust::x509::store::Slot::new() }; 2];
        #[cfg(tc_capability = "x509-store-snapshot")]
        let store = tiny_crypto_rust::x509::store::Store::new(&mut slots);
        #[cfg(tc_capability = "x509-store-snapshot")]
        let reader = {
            store.publish(0, source).unwrap();
            let previous = store.acquire().unwrap().unwrap();
            store
                .publish(
                    1,
                    CandidateSource {
                        candidates: &[],
                        anchors: &[],
                    },
                )
                .unwrap();
            previous
        };
        #[cfg(tc_capability = "x509-store-snapshot")]
        let source = reader.records();
        let report = discover(
            &card,
            source,
            &options,
            &mut workspace,
            &mut search,
            |message, key, work| provider.verify_message(message, key, work),
        )
        .unwrap();
        assert_eq!(report.anchor_index, 0);
        assert_eq!(
            report.certificates().collect::<Vec<_>>(),
            [&issuer[..], &card[..]]
        );
        assert!(matches!(
            report.validation.public_key.kind,
            PublicKeyKind::Rsa { .. }
        ));
    }
    #[cfg(tc_capability = "x509-path-discover-source")]
    {
        struct MappedRecords<'a> {
            issuer: &'a [u8],
            anchor: TrustAnchor<'a>,
        }
        impl CertificateSource for MappedRecords<'_> {
            fn candidate_count(&self) -> usize {
                1
            }
            fn anchor_count(&self) -> usize {
                1
            }
            fn candidate(
                &self,
                index: usize,
                _: &mut SourceBudget<'_>,
            ) -> Result<&[u8], SourceError> {
                assert_eq!(index, 0);
                Ok(self.issuer)
            }
            fn anchor(
                &self,
                index: usize,
                _: &mut SourceBudget<'_>,
            ) -> Result<TrustAnchor<'_>, SourceError> {
                assert_eq!(index, 0);
                Ok(self.anchor)
            }
        }

        let source = MappedRecords {
            issuer: &issuer,
            anchor,
        };
        let mut search = SearchWorkspace::<2>::new();
        let report = discover_from_source(
            &card,
            &source,
            &options,
            &mut workspace,
            &mut search,
            |message, key, work| provider.verify_message(message, key, work),
        )
        .unwrap();
        assert_eq!(report.anchor_index, 0);
        let path = report.certificates().collect::<Vec<_>>();
        assert_eq!(path, [&issuer[..], &card[..]]);
        assert_eq!(path[0].as_ptr(), issuer.as_ptr());
        assert!(matches!(
            report.validation.public_key.kind,
            PublicKeyKind::Rsa { .. }
        ));
    }
}

#[cfg(tc_capability = "x509-path-discover")]
#[test]
fn discovers_an_anchor_after_a_failed_branch() {
    let (target, tbs, anchor) = anchor_fixture();
    let mut wrong = anchor;
    wrong.public_key.bits = core::num::NonZeroU32::new(13);
    let anchors = [AnchorRecord::new(wrong), AnchorRecord::new(anchor)];
    let candidates = [CertificateDer::new(&target)];
    let source = || CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    let mut options = PathOptions::new(
        UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
        LIMITS,
        2,
        8192,
        100_000,
    );
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<4>::new();
    let mut attempts = 0;
    let path = discover(
        &target,
        source(),
        &options,
        &mut validation,
        &mut search,
        |signed, key, work| {
            attempts += 1;
            assert_eq!(signed.parts[0].as_bytes(), tbs);
            assert_eq!(signed.algorithm.oid, SIGNATURE_OID);
            assert_eq!(signed.signature, [1]);
            work.charge(5)?;
            if *key == anchor.public_key {
                Ok(())
            } else {
                Err(Error::Invalid)
            }
        },
    )
    .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(path.anchor_index, 1);
    assert_eq!(path.certificates().collect::<Vec<_>>(), [&target[..]]);
    assert_eq!(path.validation.public_key, anchor.public_key);
    assert!(path.validation.work_used > 10);
    assert!(matches!(
        discover(
            &target,
            source(),
            &options,
            &mut validation,
            &mut search,
            |_, _, _| Err(Error::NativeFailure)
        ),
        Err(Error::NativeFailure)
    ));
    options.max_work = 1;
    assert!(matches!(
        discover(
            &target,
            source(),
            &options,
            &mut validation,
            &mut search,
            |_, _, _| Ok(())
        ),
        Err(Error::Limit)
    ));
}

#[cfg(tc_capability = "x509-path-discover-source")]
#[test]
fn discovers_from_bounded_source_callbacks() {
    use core::cell::Cell;

    struct Source<'a> {
        anchor: TrustAnchor<'a>,
        candidate: &'a [u8],
        reads: Cell<usize>,
        cost: Cell<usize>,
        failure: Cell<Option<SourceError>>,
    }

    impl CertificateSource for Source<'_> {
        fn candidate_count(&self) -> usize {
            1
        }

        fn anchor_count(&self) -> usize {
            2
        }

        fn candidate(&self, _: usize, work: &mut SourceBudget<'_>) -> Result<&[u8], SourceError> {
            work.charge(self.cost.get())?;
            Ok(self.candidate)
        }

        fn anchor(
            &self,
            index: usize,
            work: &mut SourceBudget<'_>,
        ) -> Result<TrustAnchor<'_>, SourceError> {
            self.reads.set(self.reads.get() + 1);
            work.charge(self.cost.get())?;
            if let Some(error) = self.failure.get() {
                return Err(error);
            }
            let mut anchor = self.anchor;
            if index == 0 {
                anchor.public_key.bits = core::num::NonZeroU32::new(13);
            }
            Ok(anchor)
        }
    }

    let (target, tbs, anchor) = anchor_fixture();
    let source = Source {
        anchor,
        candidate: &target,
        reads: Cell::new(0),
        cost: Cell::new(20),
        failure: Cell::new(None),
    };
    let options = PathOptions::new(
        UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
        LIMITS,
        2,
        8192,
        100_000,
    );
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    let mut search = SearchWorkspace::<4>::new();
    let result = discover_from_source(
        &target,
        &source,
        &options,
        &mut validation,
        &mut search,
        |signed, key, _| {
            assert_eq!(signed.parts[0].as_bytes(), tbs);
            if *key == anchor.public_key {
                Ok(())
            } else {
                Err(Error::Invalid)
            }
        },
    )
    .unwrap();
    assert_eq!(source.reads.get(), 2);
    assert_eq!(result.anchor_index, 1);
    assert_eq!(result.certificates().next(), Some(target.as_slice()));
    assert!(result.validation.work_used > 40);

    for error in [
        SourceError::Read,
        SourceError::Unsupported,
        SourceError::Limit,
    ] {
        source.failure.set(Some(error));
        if error == SourceError::Limit {
            source.failure.set(None);
            source.cost.set(options.max_work);
        }
        assert!(matches!(
            discover_from_source(&target, &source, &options, &mut validation, &mut search, |_, _, _| unreachable!()),
            Err(SourcePathError::Source(observed)) if observed == error
        ));
    }
}
