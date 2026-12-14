// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;
use std::{
    collections::BTreeMap,
    num::{NonZeroU16, NonZeroUsize},
};
use tiny_crypto_rust::{
    piv::{
        card_check::{Request, Scratch, Workspace},
        card_report::{Kind, Outcome, Reason, Report, Requirement, Status},
        catalog::Catalog,
        certificate_profile::Profile,
        inventory::{Options, Slot},
        objects::ChuidProfile,
        Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport, TransportError,
        SHORT_COMMAND_SCRATCH_BYTES,
    },
    validation,
    x509::trust::{EvidencePolicy, Policy},
};

// The same framed public card objects and trust inputs as tests/piv/icam_reader.c.
struct Frame<'a>(&'a [u8]);

impl<'a> Frame<'a> {
    fn number(&mut self) -> u16 {
        let (value, rest) = self.0.split_at(2);
        self.0 = rest;
        u16::from_be_bytes(value.try_into().unwrap())
    }

    fn span(&mut self) -> &'a [u8] {
        let n = usize::from(self.number());
        let (value, rest) = self.0.split_at(n);
        self.0 = rest;
        value
    }
}

struct Card<'a> {
    objects: BTreeMap<u16, &'a [u8]>,
    pending: &'a [u8],
}

impl Transport for Card<'_> {
    fn exchange(&mut self, command: &[u8], output: &mut [u8]) -> Result<usize, TransportError> {
        let status = match command.get(1) {
            Some(0xa4) => {
                self.pending = b"\x61\x16\x4f\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x79\x07\x4f\x05\xa0\x00\x00\x03\x08";
                [0x90, 0]
            }
            Some(0xcb) => {
                let tag = command.get(7..command.len() - 1).ok_or(TransportError)?;
                let entry = Catalog::Piv.find(tag).ok_or(TransportError)?;
                match self.objects.get(&entry.container_id) {
                    Some(&value) => {
                        self.pending = value;
                        [0x90, 0]
                    }
                    None => {
                        self.pending = &[];
                        [0x6a, 0x82]
                    }
                }
            }
            Some(0xc0) if !self.pending.is_empty() => [0x90, 0],
            _ => return Err(TransportError),
        };
        let n = self.pending.len().min(256);
        let response = output.get_mut(..n + 2).ok_or(TransportError)?;
        response[..n].copy_from_slice(&self.pending[..n]);
        self.pending = &self.pending[n..];
        let sw = if self.pending.is_empty() {
            status
        } else {
            [0x61, u8::try_from(self.pending.len()).unwrap_or(0)]
        };
        response[n..].copy_from_slice(&sw);
        Ok(response.len())
    }
}

fn outcome(report: &Report<'_>, kind: Kind, id: NonZeroU16) -> &'static str {
    let requirement = Requirement::new(kind).for_container(id);
    let row = report.find(&requirement).unwrap();
    assert_eq!(
        report.accepts(&[requirement]),
        row.outcome == Outcome::Passed
    );
    match (row.outcome, row.status, row.reason) {
        (Outcome::Passed, Status::Valid, Reason::None) => "pass",
        (Outcome::Failed, Status::Invalid, Reason::None) => "invalid",
        (Outcome::Failed, Status::Revoked, Reason::None) => "revoked",
        (Outcome::NotCheckable, Status::Unsupported, Reason::Unsupported) => "unsupported",
        (Outcome::NotCheckable, Status::Unavailable, Reason::Dependency) => "dependency",
        _ => panic!("unexpected card check: {row:?}"),
    }
}

const EMPTY_DISCOVERY: &str = "25_Disco_Object_Not_Present";

fn replay(row: &Value, validation: &mut validation::Workspace<'_>, discovery_absent: bool) {
    let name = row[0].as_str().unwrap();
    let encoded = bytes(&row[1]);
    let mut frame = Frame(&encoded);
    let profile = match frame.number() {
        0 => Profile::Piv,
        1 => Profile::PivI,
        other => panic!("{name}: profile {other}"),
    };
    let issuer = frame.span();
    let crl = frame.span();
    assert_eq!(frame.number(), 0, "{name}: unexpected additional root");
    let _signer = frame.span();
    let mut card = Card {
        objects: BTreeMap::new(),
        pending: &[],
    };
    loop {
        let id = frame.number();
        if id == 0 {
            break;
        }
        let header = usize::from(frame.number());
        let value = frame.span();
        assert!(header <= value.len());
        assert!(card.objects.insert(id, value).is_none());
    }
    assert!(frame.0.is_empty());
    // The offline inventory treats the retained 7E 00 as empty. GET DATA
    // requires a nonempty Discovery template. Assert that rejection first,
    // then model a missing object (6A82) for the independent slot checks.
    let empty_discovery = name == EMPTY_DISCOVERY;
    if discovery_absent {
        assert!(empty_discovery);
        assert_eq!(card.objects.remove(&0x6050), Some(&[0x7e, 0][..]));
    }
    let mut parser = CertificateWorkspace::<32, 64>::new();
    let anchors = [AnchorRecord::new(
        from_certificate_der(issuer, LIMITS, &mut parser).unwrap(),
    )];
    let candidates = [CertificateDer::new(issuer)];
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    let mut records = [RecordSlot::new()];
    let mut index = Index::new(&mut records);
    let mut work = WORK;
    index.push_der(crl, LIMITS, &mut parser, &mut work).unwrap();
    let path = PathOptions::new(instant("20200501000000"), LIMITS, 8, 131072, 400_000_000);
    let trust = validation::Context::new(
        source,
        &index,
        Policy {
            certificate: path,
            revocation: revocation::Options {
                signer_policy: path,
                max_candidate_bytes: 65536,
                delta_policy: DeltaPolicy::CompleteOnly,
                order_policy: OrderPolicy::Number,
                clock_skew_seconds: 0,
                max_age_seconds: 0,
            },
            evidence: EvidencePolicy::Required,
            max_candidates: 4,
        },
        Default::default(),
    )
    .unwrap();
    let mut link_workspace = LinkWorkspace::new();
    let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut link = Link::new(
        &mut link_workspace,
        &mut card,
        &mut command,
        LinkOptions::new(
            Interface::Contact,
            LengthFormat::Short,
            NonZeroUsize::new(256).unwrap(),
        ),
    )
    .unwrap();
    link.select_piv(&mut [0; 256]).unwrap();
    let mut slots = [const { Slot::new() }; 36];
    let mut pool = vec![0; 131072];
    if empty_discovery && !discovery_absent {
        assert!(matches!(
            link.read_inventory(Options::default(), &mut slots, &mut pool, &mut work),
            Err(tiny_crypto_rust::piv::CardError::Library(Error::Invalid))
        ));
        return;
    }
    let inventory = link
        .read_inventory(Options::default(), &mut slots, &mut pool, &mut work)
        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let mut request = Request::new(profile, &trust, &trust);
    request.piv_chuid = Some(ChuidProfile::PivSp80073_4);
    let mut storage = Workspace::new();
    let mut scratch = Scratch {
        workspace: &mut storage,
        validation,
        certificates: &mut [0; 16384],
        lds_content: &mut [0; 4096],
    };
    let mut verifier = NativeVerifier::default();
    let report = inventory
        .check(
            request,
            &mut scratch,
            &mut SignatureBudget::new(400_000_000),
            |input, key, budget| match input {
                SignatureInput::Message(message) => verifier.verify_message(message, key, budget),
                SignatureInput::Digest(digest) => verifier.verify_digest(digest, key, budget),
            },
        )
        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let mut actual = Vec::new();
    for slot in [0x0100, 0x0101, 0x0102, 0x0500] {
        let id = NonZeroU16::new(slot).unwrap();
        let path = outcome(&report, Kind::CertificatePath, id);
        let status = outcome(&report, Kind::Revocation, id);
        actual.push(format!("slot {slot:04x} {path} {status}"));
    }
    assert_eq!(serde_json::json!(actual), row[2], "{name}");
}

#[test]
#[ignore = "requires the checked-out ICAM cards and Python"]
fn card_paths_and_revocation() {
    let capacity = validation::Capacity::preset(validation::Profile::Desktop).unwrap();
    let mut arena: Vec<_> = (0..capacity.storage_len().unwrap())
        .map(|_| validation::Storage::new())
        .collect();
    let mut workspace = validation::Workspace::new(&capacity, &mut arena).unwrap();
    cases("icam", 55, |row| {
        replay(row, &mut workspace, false);
        if row[0] == EMPTY_DISCOVERY {
            replay(row, &mut workspace, true);
        }
    });
}
