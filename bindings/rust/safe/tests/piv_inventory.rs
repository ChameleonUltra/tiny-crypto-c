// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_inventory)]

use core::num::NonZeroUsize;
#[cfg(all(
    tc_capability = "piv-card-crl-targets",
    tc_capability = "piv-select",
    tc_capability = "piv-inventory"
))]
#[path = "support/gzip.rs"]
mod gzip;
#[cfg(all(
    tc_capability = "piv-card-crl-targets",
    any(
        all(tc_capability = "piv-select", tc_capability = "piv-inventory"),
        all(tc_capability = "twic-select", tc_capability = "twic-inventory-nexgen")
    )
))]
#[path = "support/x509_fixture.rs"]
mod x509_fixture;
use tiny_crypto_rust::piv::{
    inventory::{Options, Slot},
    CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport,
    TransportError, SHORT_COMMAND_SCRATCH_BYTES,
};

fn options(interface: Interface) -> LinkOptions {
    LinkOptions::new(
        interface,
        LengthFormat::Short,
        NonZeroUsize::new(64).unwrap(),
    )
}

struct NoExchange;

impl Transport for NoExchange {
    fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError)
    }
}

#[test]
fn requires_a_selected_application_before_reading() {
    let mut transport = NoExchange;
    let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut workspace = LinkWorkspace::new();
    let mut link = Link::new(
        &mut workspace,
        &mut transport,
        &mut scratch,
        options(Interface::Contact),
    )
    .unwrap();
    let mut slots = [const { Slot::new() }; 36];
    let mut pool = [0xee; 512];
    let mut work = 100;
    assert!(matches!(
        link.read_inventory(Options::default(), &mut slots, &mut pool, &mut work),
        Err(CardError::Refused)
    ));
    assert_eq!(work, 100);
    assert_eq!(pool, [0xee; 512]);
}

#[cfg(any(
    all(tc_capability = "piv-select", tc_capability = "piv-inventory"),
    tc_capability = "twic-select"
))]
mod replay {
    use super::*;
    #[cfg(any(
        all(tc_capability = "piv-select", tc_capability = "piv-inventory"),
        all(tc_capability = "twic-select", tc_capability = "twic-inventory-nexgen")
    ))]
    use tiny_crypto_rust::piv::{
        catalog::{Access, Catalog, ObjectKind},
        inventory::State,
    };

    struct Transcript<'a> {
        selected: &'a [u8],
        select: &'a [u8],
        steps: Vec<(Vec<u8>, &'a [u8])>,
        sent: usize,
    }

    #[cfg(all(tc_capability = "piv-select", tc_capability = "piv-inventory"))]
    fn piv_transcript(steps: Vec<(Vec<u8>, &[u8])>) -> Transcript<'_> {
        Transcript {
            select: b"\x00\xa4\x04\x00\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x00",
            selected: b"\x61\x16\x4f\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x79\x07\x4f\x05\xa0\x00\x00\x03\x08\x90\x00",
            steps,
            sent: 0,
        }
    }

    impl Transport for Transcript<'_> {
        fn exchange(&mut self, apdu: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
            let (expected, data) = if self.sent == 0 {
                (self.select, self.selected)
            } else {
                let (expected, data) = self.steps.get(self.sent - 1).ok_or(TransportError)?;
                (expected.as_slice(), *data)
            };
            if apdu != expected || response.len() < data.len() {
                return Err(TransportError);
            }
            self.sent += 1;
            response[..data.len()].copy_from_slice(data);
            Ok(data.len())
        }
    }

    #[cfg(any(
        all(tc_capability = "piv-select", tc_capability = "piv-inventory"),
        all(tc_capability = "twic-select", tc_capability = "twic-inventory-nexgen")
    ))]
    fn get_data(tag: &[u8]) -> Vec<u8> {
        let length = tag.len() as u8;
        let mut apdu = vec![0x00, 0xcb, 0x3f, 0xff, length + 2, 0x5c, length];
        apdu.extend_from_slice(tag);
        apdu.push(0);
        apdu
    }

    #[cfg(all(
        tc_capability = "piv-card-crl-targets",
        any(
            all(tc_capability = "piv-select", tc_capability = "piv-inventory"),
            all(tc_capability = "twic-select", tc_capability = "twic-inventory-nexgen")
        )
    ))]
    fn certificate_response(certificate: &[u8], compressed: bool, include_end: bool) -> Vec<u8> {
        let n = u8::try_from(certificate.len()).unwrap();
        let mut bytes = vec![
            0x53,
            0x81,
            n + if include_end { 8 } else { 6 },
            0x70,
            0x81,
            n,
        ];
        bytes.extend_from_slice(certificate);
        bytes.extend_from_slice(&[0x71, 1, compressed.into()]);
        if include_end {
            bytes.extend_from_slice(&[0xfe, 0]);
        }
        bytes.extend_from_slice(&[0x90, 0]);
        bytes
    }

    #[cfg(all(
        tc_capability = "piv-card-crl-targets",
        tc_capability = "piv-select",
        tc_capability = "piv-inventory"
    ))]
    #[test]
    fn crl_targets_borrow_card_and_decoded_certificates() {
        use tiny_crypto_rust::{
            piv::inventory::{CrlTargetSlot, CrlTargetWorkspace},
            tlv::Limits,
            Error,
        };

        let mut der = x509_fixture::certificate(1);
        let active = certificate_response(&der, false, true);
        let serial = der.windows(4).position(|w| w == [2, 2, 0, 0x80]).unwrap();
        der[serial + 3] = 0x81;
        let retired = certificate_response(&gzip::stored(&der, 0x4214_a547), true, true);
        let steps = Catalog::Piv
            .entries()
            .filter(|e| e.contact == Access::Always)
            .map(|entry| {
                let reply: &[u8] = match entry.key_reference.map(|r| r.get()) {
                    Some(0x9a | 0x9e) => &active,
                    Some(0x82) => &retired,
                    Some(0x9c) => b"\x53\x02\x70\x00\x90\x00",
                    _ => b"\x6a\x82",
                };
                (get_data(entry.tag), reply)
            })
            .collect();
        let mut transcript = piv_transcript(steps);
        let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut workspace = LinkWorkspace::new();
        let mut link = Link::new(
            &mut workspace,
            &mut transcript,
            &mut scratch,
            options(Interface::Contact),
        )
        .unwrap();
        link.select_piv(&mut [0; 256]).unwrap();
        let mut slots = [const { Slot::new() }; 36];
        let mut pool = [0; 2048];
        let inventory = link
            .read_inventory(Options::default(), &mut slots, &mut pool, &mut 4096)
            .unwrap();
        let limits = Limits {
            max_input: 1024,
            max_value: 1024,
            max_elements: 100,
            max_depth: 12,
        };
        let mut parser = CrlTargetWorkspace::<12, 4>::new();
        let mut storage = [const { CrlTargetSlot::new() }; 2];
        let mut certificates = [0; 256];
        let decoded = certificates.as_ptr_range();
        let mut work = 4096;
        let targets = inventory
            .crl_targets(limits, &mut parser, &mut [], &mut storage, &mut work)
            .unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].serial(), &[0, 0x80]);
        assert_eq!(
            targets[0].issuer(),
            b"\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07Example"
        );
        assert_eq!(work, 4096 - 2 * der.len());
        parser.include_retired = true;
        for (space, count, mut budget) in [(256, 2, 0), (256, 1, 4096), (der.len() - 1, 2, 4096)] {
            assert!(matches!(
                inventory.crl_targets(
                    limits,
                    &mut parser,
                    &mut certificates[..space],
                    &mut storage[..count],
                    &mut budget
                ),
                Err(Error::Limit)
            ));
        }
        let targets = inventory
            .crl_targets(
                limits,
                &mut parser,
                &mut certificates,
                &mut storage,
                &mut 4096,
            )
            .unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[1].serial(), &[0, 0x81]);
        assert_eq!(targets[1].issuer(), targets[0].issuer());
        assert!(decoded.contains(&targets[1].serial().as_ptr()));
    }

    #[cfg(all(tc_capability = "piv-select", tc_capability = "piv-inventory"))]
    #[test]
    fn piv_inventory_reports_access_and_releases_sensitive_pool() {
        let steps = Catalog::Piv
            .entries()
            .filter(|entry| entry.contact == Access::Always)
            .map(|entry| {
                let response: &[u8] = match entry.kind {
                    ObjectKind::CardCapabilityContainer => b"\x53\x02\xf0\x00\x90\x00",
                    ObjectKind::Chuid => b"\x53\x00\x90\x00",
                    ObjectKind::Security => b"\x69\x82",
                    _ => b"\x6a\x82",
                };
                (get_data(entry.tag), response)
            })
            .collect();
        let mut transcript = piv_transcript(steps);
        let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut workspace = LinkWorkspace::new();
        let mut link = Link::new(
            &mut workspace,
            &mut transcript,
            &mut scratch,
            options(Interface::Contact),
        )
        .unwrap();
        link.select_piv(&mut [0; 256]).unwrap();
        let mut slots = [const { Slot::new() }; 36];
        let mut pool = [0xee; 512];
        let mut work = 200;
        assert!(matches!(
            link.read_inventory(Options::default(), &mut slots[..35], &mut pool, &mut work),
            Err(CardError::Library(tiny_crypto_rust::Error::Limit))
        ));
        assert_eq!(work, 200);
        assert_eq!(pool, [0xee; 512]);
        let inventory = link
            .read_inventory(Options::default(), &mut slots, &mut pool, &mut work)
            .unwrap();
        assert_eq!(inventory.len(), Catalog::Piv.len());
        assert_eq!(inventory.retained_bytes(), 6);
        assert_eq!(work, 200 - 36 - 6);
        assert_eq!(inventory.get(0).unwrap().unwrap().value, [0xf0, 0]);
        assert_eq!(inventory.find(0x3000).unwrap().unwrap().state, State::Empty);
        assert_eq!(
            inventory.find(0x0101).unwrap().unwrap().state,
            State::Absent
        );
        assert_eq!(
            inventory.find(0x1018).unwrap().unwrap().state,
            State::Skipped
        );
        let states = inventory
            .iter()
            .map(|object| object.unwrap().state)
            .collect::<Vec<_>>();
        assert!(states.contains(&State::Denied));
        assert!(states.contains(&State::Restricted));
        drop(inventory);
        assert_eq!(&pool[..6], &[0; 6]);
        drop(link);
        assert_eq!(transcript.sent, 1 + transcript.steps.len());
    }

    #[cfg(all(tc_capability = "piv-select", tc_capability = "piv-inventory"))]
    #[test]
    fn interrupted_inventory_discards_partial_objects_and_stops_the_link() {
        struct Interrupted(Transcript<'static>);
        impl Transport for Interrupted {
            fn exchange(
                &mut self,
                apdu: &[u8],
                response: &mut [u8],
            ) -> Result<usize, TransportError> {
                if self.0.sent == 2 {
                    assert_eq!(apdu[1], 0xcb);
                    response.fill(0xa5);
                    panic!("inventory transport interrupted");
                }
                self.0.exchange(apdu, response)
            }
        }

        let first = Catalog::Piv
            .entries()
            .find(|entry| entry.contact == Access::Always)
            .unwrap();
        let mut transport = Interrupted(piv_transcript(vec![(
            get_data(first.tag),
            b"\x53\x02\xf0\x00\x90\x00",
        )]));
        let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut workspace = LinkWorkspace::new();
        let mut link = Link::new(
            &mut workspace,
            &mut transport,
            &mut scratch,
            options(Interface::Contact),
        )
        .unwrap();
        link.select_piv(&mut [0; 256]).unwrap();
        let mut slots = [const { Slot::new() }; 36];
        let mut pool = [0xee; 512];
        let mut work = 200;
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = link.read_inventory(Options::default(), &mut slots, &mut pool, &mut work);
        }))
        .unwrap_err();
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"inventory transport interrupted")
        );
        assert_eq!(pool, [0; 512]);
        assert!(link.select_piv(&mut [0; 256]).is_err());
    }

    #[cfg(tc_capability = "twic-select")]
    #[test]
    fn nexgen_read_requires_its_own_selector() {
        use tiny_crypto_rust::piv::TwicCompatibility;
        #[cfg(all(
            tc_capability = "piv-card-crl-targets",
            tc_capability = "twic-inventory-nexgen"
        ))]
        // TWIC Part 2 v5 section 4.7.1 permits the container to end after 71.
        let card = certificate_response(&x509_fixture::certificate(1), false, false);
        let mut transcript = Transcript {
            select: b"\x00\xa4\x04\x00\x09\xa0\x00\x00\x03\x67\x20\x00\x00\x01\x00",
            selected: b"\x61\x14\x4f\x0b\xa0\x00\x00\x03\x67\x20\x00\x00\x01\x01\x03\x79\x05\x4f\x03\xa0\x00\x00\x90\x00",
            steps: vec![],
            sent: 0,
        };
        #[cfg(tc_capability = "twic-inventory-nexgen")]
        {
            transcript.steps = Catalog::TwicNexgen
                .entries()
                .filter(|entry| entry.contactless == Access::Always)
                .map(|entry| {
                    let response: &[u8] = match entry.container_id {
                        #[cfg(tc_capability = "piv-card-crl-targets")]
                        0x0500 => &card,
                        0x6011 => b"\x90\x00",
                        0x6012 => b"\x6a\x88",
                        _ => b"\x53\x02\x30\x00\x90\x00",
                    };
                    (get_data(entry.tag), response)
                })
                .collect();
        }
        let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut workspace = LinkWorkspace::new();
        let mut link = Link::new(
            &mut workspace,
            &mut transcript,
            &mut scratch,
            options(Interface::Contactless),
        )
        .unwrap();
        link.select_twic(TwicCompatibility::Strict, &mut [0; 256])
            .unwrap();
        let mut slots = [const { Slot::new() }; 12];
        let mut pool = [0xee; 640];
        let result = link.read_inventory(Options::default(), &mut slots, &mut pool, &mut 1024);
        #[cfg(tc_capability = "twic-inventory-nexgen")]
        {
            let inventory = result.unwrap();
            assert_eq!(inventory.len(), 12);
            #[cfg(tc_capability = "piv-card-crl-targets")]
            {
                use tiny_crypto_rust::{
                    piv::inventory::{CrlTargetSlot, CrlTargetWorkspace},
                    tlv::Limits,
                };
                let limits = Limits {
                    max_input: 1024,
                    max_value: 1024,
                    max_elements: 100,
                    max_depth: 12,
                };
                let mut storage = [CrlTargetSlot::new()];
                let targets = inventory
                    .crl_targets(
                        limits,
                        &mut CrlTargetWorkspace::<12, 4>::new(),
                        &mut [],
                        &mut storage,
                        &mut 4096,
                    )
                    .unwrap();
                assert_eq!(targets.len(), 1);
                assert_eq!(targets[0].serial(), &[0, 0x80]);
            }
            let personal = inventory.find(0x6011).unwrap().unwrap();
            assert_eq!(personal.state, State::Empty);
            assert!(personal.encoded.is_empty());
            assert_eq!(
                inventory.find(0x6012).unwrap().unwrap().status,
                Some(0x6a88)
            );
            let secret = inventory
                .iter()
                .map(Result::unwrap)
                .find(|object| object.entry.kind == ObjectKind::TwicPrivacyKey)
                .unwrap();
            assert_eq!(secret.state, State::Restricted);
        }
        #[cfg(not(tc_capability = "twic-inventory-nexgen"))]
        assert!(matches!(
            result,
            Err(CardError::Library(tiny_crypto_rust::Error::Unsupported))
        ));
        drop(link);
        assert_eq!(transcript.sent, 1 + transcript.steps.len());
    }
}
