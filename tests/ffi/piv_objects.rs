// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    decode_hex,
    ffi::{TC_FFI_INVALID, TC_FFI_LIMIT, TC_FFI_MORE, TC_FFI_UNSUPPORTED},
    piv_objects::{
        BitGroup, CardCapabilityContainer, CardProfile, Catalog, ContainerEncoding, Discovery,
        Error, ExpirationDate, KeyHistory, ObjectProfile, PinReference, PivAccess, PivApplication,
        PivObjectKind, PivRequirement, PrintedInformation,
    },
    validation::UtcTime,
};

pub fn check(mode: &str) {
    let full = mode == "full";
    check_oids(full || mode == "card");
    check_certificate(full);
    check_biometric(full);
    check_discovery(full);
    check_application(full);
    check_printed(full);
    let piv = Catalog::new(PivApplication::Piv, CardProfile::Piv);
    let legacy = Catalog::new(PivApplication::Twic, CardProfile::TwicLegacy);
    let nexgen = Catalog::new(PivApplication::Twic, CardProfile::TwicNexgen);
    let tag = &[0x5f, 0xc1, 2];
    let caps = decode_hex("f000f100f200f300f400f50110f600f700fa00fb00fc00fd00fe00");
    let history = decode_hex("5308c10102c20100fe00");
    let empty = decode_hex("7f6103020100");
    if !full {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        for catalog in [piv, legacy, nexgen] {
            assert!(catalog.is_empty());
            assert_eq!(catalog.entries().count(), 0);
            assert_eq!(catalog.get(0), Err(unsupported));
            assert_eq!(catalog.find(tag), Err(unsupported));
        }
        assert_eq!(
            CardCapabilityContainer::read(&caps, false),
            Err(unsupported)
        );
        assert_eq!(KeyHistory::read(&history, true), Err(unsupported));
        assert_eq!(BitGroup::read(&empty).err(), Some(unsupported));
        return;
    }
    for (catalog, expected) in [
        (piv, 36),
        (Catalog::new(PivApplication::Piv, CardProfile::PivI), 36),
        (Catalog::new(PivApplication::Piv, CardProfile::Civ), 36),
        (legacy, 5),
        (nexgen, 12),
    ] {
        assert_eq!(catalog.len(), expected);
        assert_eq!(catalog.entries().count(), expected);
        for (index, result) in catalog.entries().enumerate() {
            let entry = result.unwrap();
            assert_eq!(catalog.get(index), Ok(Some(entry)));
            assert_eq!(catalog.find(entry.tag()), Ok(Some(entry)));
        }
        assert_eq!(catalog.get(expected), Ok(None));
        assert_eq!(catalog.get(usize::MAX), Ok(None));
        let chuid = catalog.find(tag).unwrap().unwrap();
        assert_eq!(chuid.container_id, 0x3000);
        assert_eq!(chuid.kind, PivObjectKind::Chuid);
    }
    for absent in [
        Catalog::new(PivApplication::None, CardProfile::Piv),
        Catalog::new(PivApplication::Piv, CardProfile::TwicNexgen),
        Catalog::new(PivApplication::Twic, CardProfile::Civ),
    ] {
        assert!(absent.is_empty());
        assert_eq!(absent.get(0), Ok(None));
        assert_eq!(absent.find(tag), Ok(None));
    }
    assert_eq!(piv.find(tag).unwrap().unwrap().minimum_capacity, 2881);
    assert_eq!(legacy.find(tag).unwrap().unwrap().minimum_capacity, 2469);
    let personal = &[0xdf, 0xc0, 1];
    assert_eq!(legacy.find(personal), Ok(None));
    let entry = nexgen.find(personal).unwrap().unwrap();
    assert_eq!(entry.kind, PivObjectKind::TwicPersonal);
    assert_eq!(entry.requirement, PivRequirement::Optional);
    assert_eq!(entry.key_reference, None);
    let pairing = piv.find(&[0x5f, 0xc1, 0x23]).unwrap().unwrap();
    assert!(pairing.secret);
    assert_eq!(pairing.contact, PivAccess::PinOrOcc);
    assert_eq!(pairing.contactless, PivAccess::VciPinOrOcc);
    let auth = piv.find(&[0x5f, 0xc1, 1]).unwrap().unwrap();
    assert_eq!(auth.key_reference.unwrap().get(), 0x9e);
    assert!(!auth.secret);

    let ccc = CardCapabilityContainer::read(&caps, false).unwrap();
    assert_eq!(ccc.data_model, 0x10);
    assert_eq!(ccc.card_identifier, &[]);
    assert_eq!(ccc.card_url, &[]);
    assert_eq!(ccc.access_control_rules, &[]);
    assert_eq!(
        (ccc.container_version, ccc.grammar_version, ccc.pkcs15),
        (None, None, None)
    );
    assert_eq!(
        CardCapabilityContainer::read(&caps, true),
        Err(Error(TC_FFI_INVALID))
    );
    let mut wrapped = vec![0x53, 0x1b];
    wrapped.extend_from_slice(&caps);
    assert_eq!(CardCapabilityContainer::read(&wrapped, true), Ok(ccc));
    let fields = decode_hex(concat!(
        "f015a00000007950495620322e332e3220636172642020f10121f20121f300f40111",
        "f50110f6110000000000000000000000000000000000f700fa00fb00fc00fd00fe00"
    ));
    let populated = CardCapabilityContainer::read(&fields, false).unwrap();
    assert_eq!(populated.card_identifier.as_ptr(), fields[2..].as_ptr());
    assert_eq!(populated.card_identifier.len(), 21);
    assert_eq!(populated.access_control_rules.len(), 17);
    assert_eq!(
        (
            populated.container_version,
            populated.grammar_version,
            populated.pkcs15
        ),
        (Some(0x21), Some(0x21), Some(0x11))
    );

    let retired = KeyHistory::read(&history, true).unwrap();
    assert_eq!(
        (retired.on_card, retired.off_card, retired.url),
        (2, 0, None)
    );
    assert_eq!(KeyHistory::read(&history[2..], false), Ok(retired));
    let mut invalid = history;
    invalid[7] = 1;
    assert_eq!(KeyHistory::read(&invalid, true), Err(Error(TC_FFI_INVALID)));
    let url = format!("http://example.com/{}", "a".repeat(64));
    let mut with_url = vec![0xc1, 1, 2, 0xc2, 1, 1, 0xf3, url.len() as u8];
    with_url.extend_from_slice(url.as_bytes());
    with_url.extend_from_slice(&[0xfe, 0]);
    let external = KeyHistory::read(&with_url, false).unwrap();
    assert_eq!(external.url, Some(url.as_str()));
    assert_eq!(external.url.unwrap().as_ptr(), with_url[8..].as_ptr());

    assert!(BitGroup::read(&empty).unwrap().templates().is_empty());
    assert_eq!(BitGroup::read(&empty[..5]).err(), Some(Error(TC_FFI_MORE)));
    let one = decode_hex("7f61070201017f600141");
    assert_eq!(BitGroup::read(&one).unwrap().templates(), &[&b"A"[..]]);
    let mut bits = decode_hex("7f610b0201027f60010a7f600114");
    let group = BitGroup::read(&bits).unwrap();
    assert_eq!(group.templates(), &[&[10][..], &[20][..]]);
    assert_eq!(group.templates()[0].as_ptr(), bits[9..].as_ptr());
    assert_eq!(group.templates()[1].as_ptr(), bits[13..].as_ptr());
    bits[5] = 1;
    assert_eq!(BitGroup::read(&bits).err(), Some(Error(TC_FFI_INVALID)));
}

fn check_application(full: bool) {
    use super::piv_objects::{pairing_code, Command, Status};
    let template = decode_hex("61154f0ba00000030800001000010079064f04a0000003");
    let pairing = b"\x53\x0c\x99\x0800000000\xfe\x00";
    let piv = PivApplication::Piv;
    if !full {
        assert!(matches!(
            piv.read(&template, false),
            Err(Error(TC_FFI_UNSUPPORTED))
        ));
        assert_eq!(
            piv.classify(Command::Select, 0x9000),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        assert_eq!(
            pairing_code(pairing, ContainerEncoding::Container),
            Err(Error(TC_FFI_UNSUPPORTED))
        );
        return;
    }
    let transport = |_: &[u8], output: &mut [u8]| {
        let n = template.len();
        output[..n].copy_from_slice(&template);
        output[n..n + 2].copy_from_slice(&[0x90, 0]);
        Some(n + 2)
    };
    let mut link = super::piv_link::Link::new(transport, super::piv_link::Options::new(1)).unwrap();
    let mut response = [0; 512];
    assert_eq!(
        link.select(piv, false, &mut response).unwrap().version(),
        [1, 0]
    );
    assert_eq!(link.info().unwrap().application, piv);
    let selection = piv.read(&template, false).unwrap();
    assert_eq!(selection.version(), [1, 0]);
    assert!(matches!(selection.profile, CardProfile::Piv));
    assert_eq!(selection.aid, &template[4..15]);
    assert!(PivApplication::Twic.read(&template, false).is_err());
    assert_eq!(piv.classify(Command::Verify, 0x6300).unwrap().retries, None);
    assert_eq!(
        piv.classify(Command::Verify, 0x63c0).unwrap().retries,
        Some(0)
    );
    assert_eq!(
        PivApplication::Twic
            .classify(Command::GetData, 0x6a88)
            .unwrap()
            .status,
        Status::NotFound
    );
    assert_eq!(
        pairing_code(pairing, ContainerEncoding::Container).unwrap(),
        &pairing[4..12]
    );
    assert!(pairing_code(&pairing[1..], ContainerEncoding::Container).is_err());
}

pub fn check_identifiers(card: &[u8], fascn: &[u8; 25], guid: &[u8; 16]) {
    use super::parse::ParseLimits;
    use super::piv_objects::identifiers::{CertificateIdentity, Identifiers, Policy, Slot};
    let mut limits = ParseLimits {
        max_input: 65536,
        max_value: 65536,
        max_elements: 1024,
        max_depth: 32,
        work: 1_000_000,
    };
    let identity = CertificateIdentity::read(
        card,
        CardProfile::TwicNexgen,
        Slot::CardAuthentication,
        &mut limits,
    )
    .unwrap();
    assert_eq!(identity.identifiers.fascn, Some(fascn.as_slice()));
    assert!(identity.extended_key_usage.is_some());
    let mut names = decode_hex("302ba029060a2b0601040181e3520606a01b0419");
    names.extend_from_slice(fascn);
    let ids = Identifiers::card(
        &names,
        CardProfile::TwicNexgen,
        Policy::TwicReader,
        &mut limits,
    )
    .unwrap();
    assert_eq!(ids.uuid_urn, None);
    assert!(!ids
        .matches(fascn, guid, Policy::Strict, &mut limits.work)
        .unwrap());
    assert!(ids
        .matches(fascn, guid, Policy::TwicReader, &mut limits.work)
        .unwrap());
    let auth = Identifiers::authentication(&names, guid, Policy::TwicReader, &mut limits).unwrap();
    assert_eq!(auth.fascn, ids.fascn);
    assert!(Identifiers::authentication(&names, guid, Policy::Strict, &mut limits).is_err());
}

fn check_discovery(full: bool) {
    let piv = decode_hex("7e124f0ba0000003080000100001005f2f026020");
    let twic = decode_hex("7e124f0ba0000003672000000101035f2f020000");
    let first = Discovery::read(&piv, ObjectProfile::Piv);
    let second = Discovery::read(&twic, ObjectProfile::Twic);
    if !full {
        assert_eq!(first, Err(Error(TC_FFI_UNSUPPORTED)));
        assert_eq!(second, Err(Error(TC_FFI_UNSUPPORTED)));
        return;
    }
    let standard = first.unwrap();
    assert_eq!(standard.aid, &piv[4..15]);
    assert_eq!(standard.aid.as_ptr(), piv[4..].as_ptr());
    assert_eq!((standard.policy, standard.preference), (0x60, 0x20));
    assert_eq!(standard.preferred_pin, Some(PinReference::Global));
    let selected = second.unwrap();
    assert_eq!(selected.aid, &twic[4..15]);
    assert_eq!(selected.preferred_pin, Some(PinReference::Application));
    assert_eq!(
        Discovery::read(&piv, ObjectProfile::Twic),
        Err(Error(TC_FFI_INVALID))
    );
    assert_eq!(
        Discovery::read(&twic, ObjectProfile::Piv),
        Err(Error(TC_FFI_INVALID))
    );
    assert_eq!(
        Discovery::read(&piv[..19], ObjectProfile::Piv),
        Err(Error(TC_FFI_MORE))
    );
}

fn check_printed(full: bool) {
    use ContainerEncoding::{Container, Contents};
    use ObjectProfile::{Piv, Twic};

    let piv = decode_hex(
        "532901045445535402000409323032365345503130050131060f313233343536373839303132333435fe00",
    );
    let twic = decode_hex(
        "01045445535402000409313053455032303236050831323334353637380608373039393132333407000800",
    );
    let first = PrintedInformation::read(&piv, Container, Piv);
    let second = PrintedInformation::read(&twic, Contents, Twic);
    let last = UtcTime {
        year: 2026,
        month: 9,
        day: 10,
        hour: 23,
        minute: 59,
        second: 59,
    };
    let date = ExpirationDate {
        year: 2026,
        month: 9,
        day: 10,
    };
    if !full {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(first.err(), Some(unsupported));
        assert_eq!(second.err(), Some(unsupported));
        assert_eq!(date.check_expiration(b"20260910", last), Err(unsupported));
        return;
    }
    let standard = first.unwrap();
    assert_eq!(standard.name.as_ptr(), piv[4..].as_ptr());
    assert_eq!(standard.expiration_text, "2026SEP10");
    assert_eq!(standard.card_serial_number, "1");
    assert_eq!(standard.issuer_identification, "123456789012345");
    assert_eq!(
        (standard.organization_1, standard.organization_2),
        (None, None)
    );
    let personal = second.unwrap();
    assert_eq!(personal.expiration_text, "10SEP2026");
    assert_eq!(personal.card_serial_number, "12345678");
    assert_eq!(personal.issuer_identification, "70991234");
    assert_eq!(
        (personal.organization_1, personal.organization_2),
        (Some(""), Some(""))
    );
    let after = UtcTime {
        day: 11,
        hour: 0,
        minute: 0,
        second: 0,
        ..last
    };
    for printed in [standard, personal] {
        assert_eq!(printed.name, "TEST");
        assert_eq!(printed.employee_affiliation, "");
        assert_eq!(printed.expiration, date);
        assert_eq!(
            printed.expiration.check_expiration(b"20260910", last),
            Ok(true)
        );
        assert_eq!(
            printed.expiration.check_expiration(b"20260910", after),
            Ok(false)
        );
        assert_eq!(
            printed.expiration.check_expiration(b"20260911", last),
            Ok(false)
        );
    }
    let invalid = Error(TC_FFI_INVALID);
    assert_eq!(date.check_expiration(b"20260230", last), Err(invalid));
    // A three-digit month or day would carry into the next field in YYYYMMDD.
    for malformed in [
        ExpirationDate {
            year: 2025,
            month: 109,
            ..date
        },
        ExpirationDate {
            month: 8,
            day: 110,
            ..date
        },
    ] {
        assert_eq!(malformed.check_expiration(b"20260910", last), Err(invalid));
    }
    assert_eq!(
        date.check_expiration(b"20260910", UtcTime { hour: 24, ..last }),
        Err(invalid)
    );
    assert_eq!(
        PrintedInformation::read(&twic, Contents, Piv).err(),
        Some(invalid)
    );
    assert_eq!(
        PrintedInformation::read(&piv[..42], Container, Piv).err(),
        Some(Error(TC_FFI_MORE))
    );
    assert_eq!(
        PrintedInformation::read(&[0; 201], Contents, Twic).err(),
        Some(Error(TC_FFI_LIMIT))
    );
}

fn check_biometric(full: bool) {
    use super::piv_objects::biometric::{
        Envelope, FaceRecord, FingerprintRecord, Format, FormatIdentifiers, ImageEncoding, Metadata,
    };
    use ObjectProfile::{Piv, Twic};
    let bc = decode_hex("030d0000002c0002001b02011418021d0c1e005a1418021d0c1e005a1418021d0c1e005a00000880fe5445535400000000000000000000000000000000000000000000000000000000000000000000000000000000000000464d520020323000002c0001000280010100010000c500c5020002006401400a00145a5000000702640000007878");
    let piv = decode_hex("46414300303130000000003200010000002400000000000000000001000000000000010001a50258010200000000ffd8ffd9");
    let twic = decode_hex("46414300303130000000003200010000002400000000000000000000000000000000000001120258010200000000ffd8ffd9");
    let ids = FormatIdentifiers {
        format_owner: 0x1b,
        format_type: 0x0201,
        biometric_type: 8,
        data_type: 0x80,
    };
    let envelope = Envelope::read(&bc);
    let metadata = Metadata::read(&bc);
    let standard = FaceRecord::read(&piv, Piv);
    let basic = FaceRecord::read(&twic, Twic);
    if !full {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(envelope.err(), Some(unsupported));
        assert_eq!(metadata.err(), Some(unsupported));
        assert_eq!(ids.classify(), Err(unsupported));
        assert_eq!(
            FingerprintRecord::read(&bc[88..132]).err(),
            Some(unsupported)
        );
        assert_eq!(standard.err(), Some(unsupported));
        assert_eq!(basic.err(), Some(unsupported));
        return;
    }
    let invalid = Error(TC_FFI_INVALID);
    let parts = envelope.unwrap();
    for (field, expected) in [
        (parts.signed_content, &bc[..132]),
        (parts.record, &bc[88..132]),
        (parts.signature, &bc[132..]),
        (&parts.fascn[..], &bc[59..84]),
    ] {
        assert!(core::ptr::eq(field, expected));
    }
    assert_eq!(Envelope::read(&bc[..133]).err(), Some(invalid));
    let info = metadata.unwrap();
    assert_eq!(info.creator, "TEST");
    assert_eq!(info.creator.as_ptr(), bc[41..].as_ptr());
    assert!(!info.encrypted);
    assert_eq!(info.quality, -2);
    for time in [info.created, info.valid_from, info.valid_until] {
        assert_eq!(time.fields(), [2024, 2, 29, 12, 30, 0]);
    }
    assert_eq!(info.format, ids);
    assert_eq!(info.format.classify(), Ok(Format::FingerprintTemplate));
    assert_eq!(
        FormatIdentifiers {
            format_owner: 0,
            ..ids
        }
        .classify(),
        Ok(Format::Unknown)
    );
    let mut altered = bc.clone();
    altered[40] = 101;
    assert_eq!(Metadata::read(&altered).err(), Some(invalid));
    altered[40] = 100;
    altered[1] = 0x0f;
    let changed = Metadata::read(&altered).unwrap();
    assert!(changed.encrypted);
    assert_eq!(changed.quality, 100);

    let fp = FingerprintRecord::read(parts.record).unwrap();
    assert!(core::ptr::eq(fp.encoded, parts.record));
    assert_eq!(
        (fp.product_owner, fp.product_type, fp.capture_equipment),
        (1, 2, 0x8001)
    );
    assert_eq!((fp.width, fp.height, fp.view_count), (256, 256, 2));
    assert_eq!(
        FingerprintRecord::read(&parts.record[..43]).err(),
        Some(invalid)
    );
    assert_eq!(FaceRecord::read(&twic, Piv).err(), Some(invalid));
    for (face, input, width, kind) in [
        (standard.unwrap(), &piv, 421, 1),
        (basic.unwrap(), &twic, 274, 0),
    ] {
        assert!(core::ptr::eq(face.encoded(), &input[..]));
        assert_eq!(face.image_count(), 1);
        let image = face.image(0).unwrap();
        assert!(core::ptr::eq(image.encoded, &input[46..]));
        assert_eq!(image.encoding, ImageEncoding::Jpeg);
        assert_eq!(
            (image.width, image.height, image.image_type),
            (width, 600, kind)
        );
        assert_eq!((image.color_space, image.source_type), (1, 2));
        assert_eq!(
            (image.quality, image.device_type, image.feature_count),
            (0, 0, 0)
        );
        assert_eq!(
            face.image(1).err(),
            Some(Error(super::ffi::TC_FFI_ARGUMENT))
        );
    }
}

fn check_oids(enabled: bool) {
    use super::piv_objects::{civ_content_signing_policy_oid, OidProfile, OidRole};
    let policy = civ_content_signing_policy_oid();
    let piv = decode_hex("6086480165030606");
    let fascn = OidProfile::Piv.identify_oid(&piv);
    if !enabled {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(policy, Err(unsupported));
        assert_eq!(fascn, Err(unsupported));
        return;
    }
    let contents = policy.unwrap();
    assert_eq!(&contents[..], decode_hex("2b0601040181bb5301010204"));
    assert_eq!(
        OidProfile::Civ.identify_oid(&contents),
        Ok(Some(OidRole::ContentSigningPolicy))
    );
    assert_eq!(OidProfile::Piv.identify_oid(&contents), Ok(None));
    assert_eq!(OidProfile::PivI.identify_oid(&contents), Ok(None));
    assert_eq!(fascn, Ok(Some(OidRole::Fascn)));
    let twic = decode_hex("2b0601040181e3520606");
    for bytes in [&piv, &twic] {
        assert_eq!(OidProfile::TwicCompatible.identify_oid(bytes), fascn);
    }
    for unknown in [
        &twic[..],
        &decode_hex("06086086480165030606"),
        &[],
        &[0x80],
        &piv[..7],
    ] {
        assert_eq!(OidProfile::Piv.identify_oid(unknown), Ok(None));
    }
    assert_eq!(
        OidProfile::Civ.identify_oid(&decode_hex("6086480165030607")),
        Ok(Some(OidRole::ContentSigning))
    );
}

fn check_certificate(full: bool) {
    use super::piv_objects::certificate::{
        decode, read, Der, EncodedCertificate,
        Profile::{PivSlot, PivSmSigner, Twic},
        RECOMMENDED_ENCODED_BYTES,
    };
    use core::num::NonZeroUsize;
    let bound = RECOMMENDED_ENCODED_BYTES;
    let slot = decode_hex("530f70053003020105710100720142fe00");
    let twic = decode_hex("531e70191f8b08000000000002ff33606662640500d5f1431f05000000710101");
    let signer = decode_hex("5310700530030201057101007f210142fe00");
    let mut output = [0xa5; 5];
    let mut work = 100_000;
    let plain = read(&slot, PivSlot, bound);
    let compressed = read(&twic, Twic, bound);
    if !full {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(plain.err(), Some(unsupported));
        assert_eq!(compressed.err(), Some(unsupported));
        assert_eq!(
            decode(&twic, Twic, bound, &mut work, &mut output).err(),
            Some(unsupported)
        );
        assert_eq!(work, 100_000);
        assert_eq!(output, [0xa5; 5]);
        return;
    }
    let original = plain.unwrap();
    let EncodedCertificate::Plain(der) = original.certificate else {
        panic!("expected plain certificate")
    };
    assert!(core::ptr::eq(der, &slot[4..9]));
    assert_eq!(original.metadata.mscuid, Some(&[0x42][..]));
    assert!(original.metadata.intermediate_cvc.is_none());
    let decoded = decode(&slot, PivSlot, bound, &mut work, &mut output).unwrap();
    assert_eq!(decoded.metadata, original.metadata);
    let Der::Borrowed(view) = decoded.certificate else {
        panic!("expected borrowed certificate")
    };
    assert!(core::ptr::eq(view, der));
    assert_eq!(output, [0xa5; 5]);
    assert_eq!(work, 100_000);

    let zipped = compressed.unwrap();
    let EncodedCertificate::Gzip(member) = zipped.certificate else {
        panic!("expected compressed certificate")
    };
    assert!(core::ptr::eq(member, &twic[4..29]));
    assert!(zipped.metadata.mscuid.is_none());
    assert!(zipped.metadata.intermediate_cvc.is_none());
    let start = output.as_ptr();
    let expanded = decode(&twic, Twic, bound, &mut work, &mut output).unwrap();
    assert_eq!(expanded.metadata, zipped.metadata);
    assert_eq!(expanded.certificate.as_ref(), der);
    let Der::Decompressed(unpacked) = expanded.certificate else {
        panic!("expected decompressed certificate")
    };
    assert_eq!(unpacked.as_ptr(), start);
    assert!(work < 100_000);

    // A compressed slot borrows metadata and DER from different buffers.
    let mut zipped_slot = twic.clone();
    zipped_slot.extend_from_slice(&slot[12..]);
    zipped_slot[1] = (zipped_slot.len() - 2) as u8;
    let combined = decode(&zipped_slot, PivSlot, bound, &mut work, &mut output).unwrap();
    assert_eq!(combined.certificate.as_ref().as_ptr(), start);
    assert!(core::ptr::eq(
        combined.metadata.mscuid.unwrap(),
        &zipped_slot[34..35]
    ));

    let sm = read(&signer, PivSmSigner, bound).unwrap();
    assert!(sm.metadata.mscuid.is_none());
    assert!(core::ptr::eq(
        sm.metadata.intermediate_cvc.unwrap(),
        &signer[12..16]
    ));
    let cert = decode(&signer, PivSmSigner, bound, &mut work, &mut []).unwrap();
    assert_eq!(cert.metadata, sm.metadata);
    assert_eq!(cert.certificate.as_ref(), der);

    let invalid = Error(TC_FFI_INVALID);
    let limit = Error(TC_FFI_LIMIT);
    assert_eq!(read(&signer, PivSlot, bound).err(), Some(invalid));
    assert_eq!(read(&twic, PivSlot, bound).err(), Some(invalid));
    assert_eq!(read(&slot[..16], PivSlot, bound).err(), Some(invalid));
    assert_eq!(
        read(&twic, Twic, NonZeroUsize::new(24).unwrap()).err(),
        Some(limit)
    );
    output.fill(0xa5);
    assert_eq!(
        decode(&twic, Twic, bound, &mut work, &mut output[..4]).err(),
        Some(limit)
    );
    assert_eq!(output, [0, 0, 0, 0, 0xa5]);
    work = 0;
    output.fill(0xa5);
    assert_eq!(
        decode(&twic, Twic, bound, &mut work, &mut output).err(),
        Some(limit)
    );
    assert_eq!(output, [0; 5]);
    let mut malformed = slot.clone();
    malformed[4] = 0x31;
    assert!(read(&malformed, PivSlot, bound).is_ok());
    output.fill(0xa5);
    assert_eq!(
        decode(&malformed, PivSlot, bound, &mut work, &mut output).err(),
        Some(invalid)
    );
    assert_eq!(output, [0; 5]);
}
