// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_crl_prepare)]

#[path = "support/crl.rs"]
mod fixtures;

use fixtures::{crl, LIMITS, NAME};
use tiny_crypto_rust::{
    x509::{
        crl_preparation::{MatchSlot, PrepareLimits, Scratch, State, Storage, Target},
        name::NameWorkspace,
        CertificateWorkspace,
    },
    Error,
};

#[cfg(tc_x509_crl_prepare_memory)]
use tiny_crypto_rust::{x509::crl_preparation::prepare, DigestAlgorithm};

#[test]
fn aligned_storage_meets_the_native_requirement() {
    let required = State::alignment();
    assert_eq!(required, unsafe {
        tiny_crypto_c_sys::TC_X509_crl_prepare_alignment()
    });
    assert_eq!(core::mem::align_of::<State>() % required, 0);
    let bytes = unsafe { tiny_crypto_c_sys::TC_X509_crl_prepare_size() };
    assert_eq!(
        State::units(),
        bytes.div_ceil(core::mem::size_of::<State>())
    );
}

fn limits() -> PrepareLimits {
    PrepareLimits {
        parsing: LIMITS,
        max_input: 256,
        max_read_bytes: 4096,
        max_reads: 4096,
        max_entries: 4,
    }
}

#[cfg(tc_x509_crl_prepare_memory)]
const CASES: &[(bool, u8, DigestAlgorithm, usize)] = &[
    (
        cfg!(tc_capability = "x509-crl-prepare-sha1"),
        5,
        DigestAlgorithm::Sha1,
        20,
    ),
    (
        cfg!(tc_capability = "x509-crl-prepare-sha224"),
        14,
        DigestAlgorithm::Sha224,
        28,
    ),
    (
        cfg!(tc_capability = "x509-crl-prepare-sha256"),
        11,
        DigestAlgorithm::Sha256,
        32,
    ),
    (
        cfg!(tc_capability = "x509-crl-prepare-sha384"),
        12,
        DigestAlgorithm::Sha384,
        48,
    ),
    (
        cfg!(tc_capability = "x509-crl-prepare-sha512"),
        13,
        DigestAlgorithm::Sha512,
        64,
    ),
];

macro_rules! scratch {
    () => {
        scratch!(&mut [0; 32], &mut [0; 32], &mut [0; 8])
    };
    ($left:expr, $right:expr, $attributes:expr) => {
        Scratch {
            window: &mut [0; 16],
            entry: &mut [0; 128],
            issuer: &mut [0; 64],
            parsing: &mut CertificateWorkspace::<16, 8>::new(),
            names: NameWorkspace::new($left, $right, $attributes).unwrap(),
        }
    };
}

#[cfg(tc_x509_crl_prepare_memory)]
#[test]
fn retained_evidence_outlives_input_and_scratch() {
    let targets = [Target::new(&[7], NAME), Target::new(&[9], NAME)];
    let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
    let mut metadata = [0; 256];
    let mut matches = [MatchSlot::new(), MatchSlot::new()];
    for &(enabled, hash, algorithm, digest_size) in CASES {
        let mut work = 60_000;
        let result = {
            let mut input = crl(hash, false);
            let result = prepare(
                &input,
                &targets,
                limits(),
                Storage {
                    state: &mut state,
                    metadata: &mut metadata,
                    matches: &mut matches,
                },
                &mut scratch!(),
                &mut work,
            );
            // The result cannot borrow the input or the scratch descriptor.
            input.fill(0);
            result
        };
        if !enabled {
            assert!(matches!(result, Err(Error::Unsupported)));
            continue;
        }
        let result = result.unwrap();
        let (digest_algorithm, digest) = result.signed_digest();
        assert_eq!(digest_algorithm, algorithm);
        assert_eq!(digest.len(), digest_size);
        if algorithm == DigestAlgorithm::Sha256 {
            assert_eq!(digest, b"\x43\xa3\x3c\x3b\xe7\xba\xeb\x47\xfb\x5b\x9b\x48\xaf\x5a\xb9\x2a\xc5\x2b\x91\x5f\x2f\xce\x25\x09\xb7\xbd\x3c\x75\x32\xb5\x18\x83");
        }
        assert_eq!(result.issuer(), Ok(NAME));
        let (signature, declared) = result.signature().unwrap();
        assert_eq!(signature, [1]);
        assert_eq!(declared.oid.last(), Some(&hash));
        assert_eq!(result.this_update().unwrap().date(), (2026, 1, 1));
        assert_eq!(result.next_update(), Ok(None));
        let revoked = result.match_target(0).unwrap().unwrap();
        assert_eq!(revoked.revoked_at.date(), (2026, 1, 1));
        assert_eq!(revoked.invalidity_date, None);
        assert_eq!(result.match_target(1), Ok(None));
        assert_eq!(result.match_target(2), Err(Error::Unsupported));
        assert!(work < 60_000);
    }
}

#[cfg(tc_x509_crl_prepare_memory)]
#[test]
fn limits_and_unusable_extension_policy_are_distinct() {
    let targets = [Target::new(&[7], NAME)];
    let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
    let mut metadata = [0; 256];
    let mut matches = [MatchSlot::new()];
    let mut work = 1;
    let data = crl(11, false);
    assert!(matches!(
        prepare(
            &data,
            &targets,
            limits(),
            Storage {
                state: &mut state,
                metadata: &mut metadata,
                matches: &mut matches,
            },
            &mut scratch!(),
            &mut work
        ),
        Err(Error::Limit)
    ));
    assert_eq!(work, 1);
    work = 60_000;
    assert!(matches!(
        prepare(
            &data,
            &targets,
            limits(),
            Storage {
                state: &mut state[..0],
                metadata: &mut metadata,
                matches: &mut matches,
            },
            &mut scratch!(),
            &mut work
        ),
        Err(Error::Limit)
    ));
    assert_eq!(work, 60_000);
    if let Some(&(_, hash, _, _)) = CASES.iter().find(|case| case.0) {
        let result = prepare(
            &crl(hash, true),
            &targets,
            limits(),
            Storage {
                state: &mut state,
                metadata: &mut metadata,
                matches: &mut matches,
            },
            &mut scratch!(),
            &mut work,
        )
        .unwrap();
        assert_eq!(result.extension_policy(), Err(Error::Unsupported));
        assert_eq!(result.match_target(0), Err(Error::Unsupported));
        assert!(!result.signed_digest().1.is_empty());
    }
}

#[cfg(all(
    tc_capability = "x509-crl-verify-prepared",
    tc_capability = "x509-crl-prepare-sha256"
))]
#[test]
fn signature_callback_uses_retained_evidence_without_applying_policy() {
    use tiny_crypto_rust::x509::{
        AlgorithmIdentifier, DigestSignature, PublicKey, PublicKeyKind, SignatureBudget,
    };

    let key = PublicKey {
        algorithm: AlgorithmIdentifier {
            oid: b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",
            parameters: Some(b"\x05\x00"),
        },
        kind: PublicKeyKind::Rsa {
            modulus: b"\x0c\xa1",
            exponent: b"\x11",
            pss_only: false,
        },
        encoded_key: b"\x30\x07\x02\x02\x0c\xa1\x02\x01\x11",
        bits: core::num::NonZeroU32::new(12),
    };
    let targets = [Target::new(&[7], NAME)];
    let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
    let mut metadata = [0; 256];
    let mut matches = [MatchSlot::new()];
    // Both original input and scan scratch expire before signature verification.
    let result = prepare(
        &crl(11, true),
        &targets,
        limits(),
        Storage {
            state: &mut state,
            metadata: &mut metadata,
            matches: &mut matches,
        },
        &mut scratch!(),
        &mut 60_000,
    )
    .unwrap();

    let mut budget = SignatureBudget::new(4096);
    let mut calls = 0;
    result
        .verify_signature(&key, &mut budget, |signed, issuer, budget| {
            calls += 1;
            assert_eq!(*issuer, key);
            assert_eq!(
                signed.algorithm,
                DigestSignature::RsaPkcs1v15 {
                    hash: DigestAlgorithm::Sha256,
                }
            );
            assert_eq!(signed.digest.as_ptr(), result.signed_digest().1.as_ptr());
            assert_eq!(
                signed.signature.as_ptr(),
                result.signature().unwrap().0.as_ptr()
            );
            budget.charge(5)
        })
        .unwrap();
    assert_eq!(calls, 1);
    assert!(budget.remaining() < 4091);
    assert_eq!(result.extension_policy(), Err(Error::Unsupported));
    assert_eq!(result.match_target(0), Err(Error::Unsupported));
    assert_eq!(
        result.verify_signature(&key, &mut budget, |_, _, _| Err(Error::Invalid)),
        Err(Error::Invalid)
    );
    assert_eq!(
        result.verify_signature(&key, &mut SignatureBudget::new(0), |_, _, _| panic!()),
        Err(Error::Limit)
    );
}

#[cfg(tc_x509_crl_prepare_source)]
mod source {
    use super::*;
    use core::cell::Cell;
    use tiny_crypto_rust::x509::crl_preparation::source::{
        Preparation, Progress, ReadError, Source,
    };

    #[derive(Clone, Copy)]
    enum Mode {
        Normal,
        Short,
        Fail,
    }

    struct File<'a> {
        encoded: &'a [u8],
        mode: &'a Cell<Mode>,
        reads: usize,
    }

    impl Source for File<'_> {
        fn length(&self) -> u64 {
            self.encoded.len() as u64
        }

        fn read_at(&mut self, offset: u64, dest: &mut [u8]) -> Result<usize, ReadError> {
            self.reads += 1;
            let offset = usize::try_from(offset).unwrap();
            let count = match self.mode.get() {
                Mode::Normal => dest.len(),
                Mode::Short => dest.len() - 1,
                Mode::Fail => return Err(ReadError),
            };
            dest[..count].copy_from_slice(&self.encoded[offset..offset + count]);
            Ok(count)
        }
    }

    const HASHES: &[(bool, u8)] = &[
        (cfg!(tc_capability = "x509-crl-prepare-source-sha1"), 5),
        (cfg!(tc_capability = "x509-crl-prepare-source-sha224"), 14),
        (cfg!(tc_capability = "x509-crl-prepare-source-sha256"), 11),
        (cfg!(tc_capability = "x509-crl-prepare-source-sha384"), 12),
        (cfg!(tc_capability = "x509-crl-prepare-source-sha512"), 13),
    ];

    #[test]
    fn resumes_with_small_steps_and_releases_source_and_scratch() {
        let targets = [Target::new(&[7], NAME), Target::new(&[9], NAME)];
        let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
        let mut metadata = [0; 256];
        let mut matches = [MatchSlot::new(), MatchSlot::new()];
        let mode = Cell::new(Mode::Normal);
        for &(enabled, hash) in HASHES {
            let mut input = crl(hash, false);
            let expected_len = input.len();
            let mut file = File {
                encoded: &input,
                mode: &mode,
                reads: 0,
            };
            let (mut left, mut right, mut attrs) = ([0; 32], [0; 32], [0; 8]);
            let mut scratch = scratch!(&mut left, &mut right, &mut attrs);
            let mut work = 60_000;
            let begun = Preparation::begin(
                &mut file,
                &targets,
                limits(),
                Storage {
                    state: &mut state,
                    metadata: &mut metadata,
                    matches: &mut matches,
                },
                &mut scratch,
                &mut work,
            );
            if !enabled {
                assert!(matches!(begun, Err(Error::Unsupported)));
                continue;
            }
            let mut job = begun.unwrap();
            let mut tiny = 1;
            assert_eq!(job.step(1, 4, &mut tiny), Ok(Progress::NeedsWork));
            assert_eq!(tiny, 1);
            assert_eq!(job.step(0, 4, &mut work), Err(Error::Argument));
            let mut steps = 0;
            loop {
                steps += 1;
                assert!(steps <= expected_len);
                if job.step(1, 4, &mut work).unwrap() == Progress::Complete {
                    break;
                }
            }
            assert!(steps > 1);
            let scanned = job.finish().unwrap();
            scratch.window.fill(0);
            assert!(file.reads > 1);
            input.fill(0);

            assert_eq!(scanned.issuer(), Ok(NAME));
            assert_eq!(scanned.signature().unwrap().1.oid.last(), Some(&hash));
            assert_eq!(scanned.this_update().unwrap().date(), (2026, 1, 1));
            assert_eq!(
                scanned.match_target(0).unwrap().unwrap().revoked_at.date(),
                (2026, 1, 1)
            );
            assert_eq!(scanned.match_target(1), Ok(None));
            #[cfg(tc_capability = "x509-crl-prepare-sha256")]
            if hash == 11 {
                let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
                let mut metadata = [0; 256];
                let mut matches = [MatchSlot::new(), MatchSlot::new()];
                let expected = prepare(
                    &crl(hash, false),
                    &targets,
                    limits(),
                    Storage {
                        state: &mut state,
                        metadata: &mut metadata,
                        matches: &mut matches,
                    },
                    &mut scratch,
                    &mut work,
                )
                .unwrap();
                assert_eq!(scanned.signed_digest(), expected.signed_digest());
                assert_eq!(scanned.signature(), expected.signature());
                assert_eq!(scanned.match_target(0), expected.match_target(0));
                assert_eq!(scanned.match_target(1), expected.match_target(1));
                assert_eq!(scanned.extension_policy(), expected.extension_policy());
            }
        }
    }

    #[test]
    fn short_reads_and_source_failures_are_terminal() {
        let hash = HASHES.iter().find(|(enabled, _)| *enabled).unwrap().1;
        let encoded = crl(hash, false);
        let mut state: Vec<_> = (0..State::units()).map(|_| State::new()).collect();
        let mut metadata = [0; 256];
        let mut matches = [MatchSlot::new()];
        let targets = [Target::new(&[7], NAME)];
        let mode = Cell::new(Mode::Short);
        let mut file = File {
            encoded: &encoded,
            mode: &mode,
            reads: 0,
        };
        let (mut left, mut right, mut attrs) = ([0; 32], [0; 32], [0; 8]);
        let mut scratch = scratch!(&mut left, &mut right, &mut attrs);
        let mut work = 60_000;
        assert!(matches!(
            Preparation::begin(
                &mut file,
                &targets,
                limits(),
                Storage {
                    state: &mut state,
                    metadata: &mut metadata,
                    matches: &mut matches
                },
                &mut scratch,
                &mut work,
            ),
            Err(Error::Io)
        ));
        mode.set(Mode::Normal);
        let mut job = Preparation::begin(
            &mut file,
            &targets,
            limits(),
            Storage {
                state: &mut state,
                metadata: &mut metadata,
                matches: &mut matches,
            },
            &mut scratch,
            &mut work,
        )
        .unwrap();
        mode.set(Mode::Fail);
        assert_eq!(job.step(1, 4, &mut work), Err(Error::Io));
        mode.set(Mode::Normal);
        assert_eq!(job.step(1, 4, &mut work), Err(Error::Argument));
        assert!(matches!(job.finish(), Err(Error::Argument)));
    }
}
