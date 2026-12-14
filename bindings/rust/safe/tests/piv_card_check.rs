// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "piv-card-check",
    tc_capability = "piv-select",
    tc_capability = "piv-inventory",
    tc_capability = "x509-path-discover"
))]
use core::num::NonZeroUsize;
use tiny_crypto_rust::{
    piv::{
        card_check::{Request, Scratch, Workspace},
        card_report::{Kind, Requirement},
        certificate_profile::Profile,
        inventory::{Options, Slot},
        Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport, TransportError,
        SHORT_COMMAND_SCRATCH_BYTES,
    },
    tlv::Limits,
    validation,
    x509::{
        crl_index::Index,
        path::{CandidateSource, PathOptions},
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{EvidencePolicy, Policy},
        SignatureBudget, UtcTime,
    },
    Error,
};

struct EmptyCard;
impl Transport for EmptyCard {
    fn exchange(&mut self, command: &[u8], output: &mut [u8]) -> Result<usize, TransportError> {
        let answer:&[u8]=match command.get(1) {
            Some(0xa4)=>b"\x61\x16\x4f\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x79\x07\x4f\x05\xa0\x00\x00\x03\x08\x90\x00",
            Some(0xcb)=>b"\x6a\x82",
            _=>return Err(TransportError)
        };
        output[..answer.len()].copy_from_slice(answer);
        Ok(answer.len())
    }
}

#[test]
fn missing_card_objects_never_satisfy_a_requirement() {
    let limits = Limits {
        max_input: 16384,
        max_value: 16384,
        max_elements: 256,
        max_depth: 24,
    };
    let at = UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap();
    let source = CandidateSource {
        candidates: &[],
        anchors: &[],
    };
    let crls = Index::new(&mut []);
    let context = |at| {
        let path = PathOptions::new(at, limits, 3, 16384, 100_000);
        validation::Context::new(
            source,
            &crls,
            Policy {
                certificate: path,
                revocation: revocation::Options {
                    signer_policy: path,
                    max_candidate_bytes: 16384,
                    delta_policy: DeltaPolicy::CompleteOnly,
                    order_policy: OrderPolicy::Number,
                    clock_skew_seconds: 0,
                    max_age_seconds: 0,
                },
                evidence: EvidencePolicy::Required,
                max_candidates: 8,
            },
            Default::default(),
        )
        .unwrap()
    };
    let trust = context(at);
    let later = context(UtcTime::new(2026, 1, 1, 0, 0, 1).unwrap());
    let capacity = validation::Capacity::preset(validation::Profile::Desktop).unwrap();
    let mut arena: Vec<_> = (0..capacity.storage_len().unwrap())
        .map(|_| validation::Storage::new())
        .collect();
    let mut validation = validation::Workspace::new(&capacity, &mut arena).unwrap();
    let mut storage = Workspace::new();
    let mut workspace = LinkWorkspace::new();
    let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut card = EmptyCard;
    let mut link = Link::new(
        &mut workspace,
        &mut card,
        &mut command,
        LinkOptions::new(
            Interface::Contact,
            LengthFormat::Short,
            NonZeroUsize::new(128).unwrap(),
        ),
    )
    .unwrap();
    link.select_piv(&mut [0; 256]).unwrap();
    let mut slots = [const { Slot::new() }; 36];
    let mut pool = [0; 512];
    let mut work = 5000;
    let inventory = link
        .read_inventory(Options::default(), &mut slots, &mut pool, &mut work)
        .unwrap();
    let mut budget = SignatureBudget::new(100_000);
    let mut scratch = Scratch {
        workspace: &mut storage,
        validation: &mut validation,
        certificates: &mut [],
        lds_content: &mut [],
    };
    assert!(matches!(
        inventory.check(
            Request::new(Profile::Piv, &trust, &later),
            &mut scratch,
            &mut budget,
            |_, _, _| Err(Error::Invalid)
        ),
        Err(Error::Argument)
    ));
    let mut reused = Request::new(Profile::Piv, &trust, &trust);
    reused.plain_copies = Some(&inventory);
    assert!(matches!(
        inventory.check(reused, &mut scratch, &mut budget, |_, _, _| Err(
            Error::Invalid
        )),
        Err(Error::Argument)
    ));
    assert_eq!(budget.remaining(), 100_000);
    let report = inventory
        .check(
            Request::new(Profile::Piv, &trust, &trust),
            &mut scratch,
            &mut budget,
            |_, _, _| Err(Error::Invalid),
        )
        .unwrap();
    assert!(!report.accepts(&[Requirement::new(Kind::MandatoryObject)]));
    assert!(report.find(&Requirement::new(Kind::KeyProof)).is_none());
    drop(inventory);

    link.with_checked_card(
        tiny_crypto_rust::piv::card_check::Read {
            options: Options::default(),
            slots: &mut slots,
            pool: &mut pool,
            work: &mut work,
        },
        Request::new(Profile::Piv, &trust, &trust),
        &mut scratch,
        &mut budget,
        |_, _, _| Err(Error::Invalid),
        |checked| {
            assert!(!checked
                .report()
                .accepts(&[Requirement::new(Kind::MandatoryObject)]));
            #[cfg(tc_piv_ordinary_key_proof)]
            {
                use tiny_crypto_rust::{
                    piv::{
                        card_report::{Outcome, Reason},
                        key_proof::{self, Slot},
                    },
                    Entropy, EntropyError,
                };
                struct NoRandom;
                impl Entropy for NoRandom {
                    fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
                        Err(EntropyError)
                    }
                }
                let mut proof = key_proof::Workspace::new();
                let mut work = key_proof::WorkBudget::new(100);
                let report = checked.prove_keys(
                    &[
                        Slot::CardAuthentication,
                        Slot::DigitalSignature,
                        Slot::PivAuthentication,
                    ],
                    &mut NoRandom,
                    &mut proof,
                    &mut work,
                    |_, _, _| Err(Error::Invalid),
                )?;
                let keys: Vec<_> = report
                    .iter()
                    .filter(|e| e.kind == Kind::KeyProof)
                    .map(|e| {
                        assert_eq!(e.reason, Reason::Dependency);
                        assert_eq!(e.outcome, Outcome::NotCheckable);
                        e.key_reference.unwrap().get()
                    })
                    .collect();
                assert_eq!(keys, [0x9c, 0x9a, 0x9e]);
                assert!(!report.accepts(&[Requirement::new(Kind::KeyProof)]));
                assert_eq!(work.remaining(), 100);
            }
            Ok(())
        },
    )
    .unwrap();
}
