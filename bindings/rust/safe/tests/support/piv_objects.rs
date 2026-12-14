// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(any(tc_piv_simple_objects, tc_piv_chuid, tc_piv_discovery))]
use tiny_crypto_rust::Error;

#[cfg(any(
    tc_piv_simple_objects,
    tc_piv_chuid,
    tc_piv_discovery,
    tc_piv_certificate_read,
    tc_piv_certificate_decode,
    tc_piv_face,
    tc_piv_security,
    tc_capability = "piv-object-cbeff",
    tc_capability = "piv-object-cbeff-metadata",
    tc_capability = "piv-object-printed",
    tc_capability = "piv-object-fingerprint"
))]
fn vector(relative: &str) -> Vec<u8> {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let path = std::path::PathBuf::from(root).join(relative);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[cfg(any(tc_piv_printed, tc_piv_face, tc_capability = "piv-object-fingerprint"))]
#[path = "piv_printed_biometric.rs"]
mod printed_biometric;

#[cfg(any(tc_piv_cbeff, tc_piv_security))]
#[path = "piv_signed.rs"]
mod signed_objects;

#[cfg(any(tc_piv_certificate_read, tc_piv_certificate_decode))]
#[path = "piv_certificate.rs"]
mod certificate;

#[cfg(tc_capability = "piv-object-discovery")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn piv_discovery_reads_the_global_pin_policy_and_borrows_the_aid() {
    use tiny_crypto_rust::piv::objects::{Discovery, DiscoveryProfile};

    let input =
        vector("piv/icam_cards/28_Disco_Object_Present_Global_PIN_Primary/1_Discovery_Object.bin");
    let parsed = Discovery::read(&input, DiscoveryProfile::Piv).unwrap();
    assert_eq!(parsed.aid, &input[4..15]);
    assert_eq!(parsed.aid.as_ptr(), input[4..].as_ptr());
    assert_eq!(
        (parsed.pin_usage.policy, parsed.pin_usage.preference),
        (0x60, 0x20)
    );
    assert!(matches!(
        Discovery::read(&input[..input.len() - 1], DiscoveryProfile::Piv),
        Err(Error::Truncated)
    ));
}

#[cfg(tc_capability = "twic-object-discovery")]
#[test]
#[ignore = "requires the checked-out TWIC card fixtures"]
fn twic_discovery_reads_both_applications_on_nexgen() {
    use tiny_crypto_rust::piv::objects::{Discovery, DiscoveryProfile};

    let piv = vector("twic/synthetic/nexgen/piv-twic-discovery.bin");
    let parsed = Discovery::read(&piv, DiscoveryProfile::Twic).unwrap();
    assert_eq!(parsed.aid, &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0]);
    assert_eq!(
        (parsed.pin_usage.policy, parsed.pin_usage.preference),
        (0x40, 0)
    );

    let mut twic = vector("twic/synthetic/nexgen/discovery.bin");
    let parsed = Discovery::read(&twic, DiscoveryProfile::Twic).unwrap();
    assert_eq!(parsed.aid, &[0xa0, 0, 0, 3, 0x67, 0x20, 0, 0, 1, 1, 3]);
    assert_eq!(
        (parsed.pin_usage.policy, parsed.pin_usage.preference),
        (0, 0)
    );
    twic[14] = 4;
    let parsed = Discovery::read(&twic, DiscoveryProfile::Twic).unwrap();
    assert_eq!(parsed.aid[10], 4);
    twic[18] = 0x40;
    assert!(matches!(
        Discovery::read(&twic, DiscoveryProfile::Twic),
        Err(Error::Invalid)
    ));
    twic[18] = 0;
    twic[14] = 2;
    assert!(matches!(
        Discovery::read(&twic, DiscoveryProfile::Twic),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "piv-object-ccc")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn capability_container_borrows_the_gsa_test_card_fields() {
    use tiny_crypto_rust::piv::objects::{CardCapabilityContainer, ContainerEncoding};

    let input = vector("piv/icam_cards/01_Golden_PIV/7_CCC.bin");
    let ccc = CardCapabilityContainer::read(&input, ContainerEncoding::Contents).unwrap();
    assert_eq!(ccc.card_identifier, &input[2..23]);
    assert_eq!(ccc.card_identifier.as_ptr(), input[2..].as_ptr());
    assert_eq!(ccc.container_version, Some(0x21));
    assert_eq!(ccc.grammar_version, Some(0x21));
    assert_eq!(ccc.pkcs15, Some(0x11));
    assert_eq!(ccc.data_model, 0x10);
    assert_eq!(ccc.access_control_rules.len(), 17);
    assert_eq!(
        CardCapabilityContainer::read(&input, ContainerEncoding::Container),
        Err(Error::Invalid)
    );

    let mut container = vec![0x53, u8::try_from(input.len()).unwrap()];
    container.extend_from_slice(&input);
    assert_eq!(
        CardCapabilityContainer::read(&container, ContainerEncoding::Container),
        Ok(ccc)
    );
    container.pop();
    assert_eq!(
        CardCapabilityContainer::read(&container, ContainerEncoding::Container),
        Err(Error::Truncated)
    );
}

#[cfg(tc_capability = "piv-object-key-history")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn key_history_reads_counts_and_borrows_the_url_from_sd33_card03() {
    use tiny_crypto_rust::piv::objects::{ContainerEncoding, KeyHistory};

    let input = vector("piv/sd33/card03/key_history_5FC10C.bin");
    let history = KeyHistory::read(&input, ContainerEncoding::Container).unwrap();
    assert_eq!((history.on_card, history.off_card), (7, 2));
    let url = history.url.unwrap();
    assert_eq!(url.len(), 87);
    assert!(url.starts_with("http://smime2.nist.gov/8"));
    assert_eq!(url.as_ptr(), input[10..].as_ptr());

    let no_url = vector("piv/sd33/card02/key_history_5FC10C.bin");
    let history = KeyHistory::read(&no_url, ContainerEncoding::Container).unwrap();
    assert_eq!(
        (history.on_card, history.off_card, history.url),
        (4, 0, None)
    );
    let mut invalid = no_url;
    invalid[7] = 1;
    assert_eq!(
        KeyHistory::read(&invalid, ContainerEncoding::Container),
        Err(Error::Invalid)
    );
}

#[cfg(feature = "full")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn piv_auto_demo_embedded_objects() {
    use tiny_crypto_rust::{
        credentials::fascn::Fascn,
        tlv::{Iso7816, Limits},
        x509::{read_public_key, PublicKeyKind},
    };

    const LIMITS: Limits = Limits {
        max_input: 512,
        max_value: 512,
        max_elements: 8,
        max_depth: 3,
    };

    fn value<'a>(input: &'a [u8], tag: &[u8]) -> &'a [u8] {
        let element = Iso7816::read(input, LIMITS).unwrap();
        assert_eq!(element.header().tag(), tag);
        assert_eq!(element.encoded(), input);
        element.value()
    }

    // These slices apply only to the vendored osdp-piv-latex dc80bdf
    // simulator fixtures. Each public reader receives one embedded object.
    let mode = vector("piv/piv_auto_demo/pivmode-payload.bin");
    assert_eq!(value(mode.last_chunk::<5>().unwrap(), &[1]), &[1, 3, 0]);

    let status = vector("piv/piv_auto_demo/pivstatusr-payload.bin");
    let encoded = &status[10..35];
    assert_eq!(Fascn::decode(encoded).unwrap().encode().unwrap(), encoded);
    let response = value(status.last_chunk::<264>().unwrap(), &[0x7c]);
    assert_eq!(value(response, &[0x82]).len(), 256);

    let load = vector("piv/piv_auto_demo/pivvciloadta-payload.bin");
    let anchor = vector("piv/piv_auto_demo/loaded-intermediate-ca-trust-anchor.bin");
    let record = &load[load.len() - anchor.len()..];
    assert_eq!(record, anchor);
    let mut fields = Iso7816::cursor(value(record, &[0x7f, 0x50]), LIMITS).unwrap();
    let version = fields.next().unwrap().unwrap();
    assert_eq!(version.header().tag(), &[0x80]);
    assert_eq!(version.value(), &[1]);
    let issuer = fields.next().unwrap().unwrap();
    assert_eq!(issuer.header().tag(), &[0x42]);
    assert_eq!(issuer.value().len(), 8);
    let spki = fields.next().unwrap().unwrap();
    assert_eq!(spki.header().tag(), &[0x7f, 0x49]);
    assert!(fields.next().is_none());

    let key = read_public_key(spki.value()).unwrap();
    assert_eq!(key.bits.unwrap().get(), 2048);
    let PublicKeyKind::Rsa {
        modulus,
        exponent,
        pss_only: false,
    } = key.kind
    else {
        panic!("expected an RSA public key")
    };
    assert_eq!(modulus.len(), 256);
    assert_eq!(exponent, &[1, 0, 1]);
    assert!(read_public_key(&spki.value()[..spki.value().len() - 1]).is_err());
}

#[cfg(tc_capability = "piv-object-bit-group")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn bit_group_borrows_finger_templates_in_card_order() {
    use tiny_crypto_rust::piv::objects::BitGroup;

    let empty = vector("piv/synthetic/empty_bit_group.bin");
    assert!(BitGroup::read(&empty).unwrap().templates().is_empty());
    assert!(matches!(
        BitGroup::read(&empty[..empty.len() - 1]),
        Err(Error::Truncated)
    ));

    let mut input = [
        0x7f, 0x61, 11, 0x02, 1, 2, 0x7f, 0x60, 1, 10, 0x7f, 0x60, 1, 20,
    ];
    let group = BitGroup::read(&input).unwrap();
    assert_eq!(group.templates(), &[&[10][..], &[20][..]]);
    assert_eq!(group.templates()[0].as_ptr(), input[9..].as_ptr());
    assert_eq!(group.templates()[1].as_ptr(), input[13..].as_ptr());
    input[5] = 1;
    assert!(matches!(BitGroup::read(&input), Err(Error::Invalid)));
}

#[cfg(tc_capability = "piv-object-pairing-code")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn pairing_code_borrows_eight_ascii_digits_in_either_framing() {
    use tiny_crypto_rust::piv::objects::{ContainerEncoding, PairingCode};

    let mut input = vector("piv/synthetic/pairing_code.bin");
    for (bytes, framing) in [
        (&input[..], ContainerEncoding::Container),
        (&input[2..], ContainerEncoding::Contents),
    ] {
        let code = PairingCode::read(bytes, framing).unwrap();
        assert_eq!(code.as_ascii_digits(), b"14159265");
        assert_eq!(code.as_ascii_digits().as_ptr(), input[4..].as_ptr());
    }
    input[4] = b'A';
    assert!(matches!(
        PairingCode::read(&input, ContainerEncoding::Container),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "piv-object-chuid")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn modern_piv_chuid_borrows_the_signed_sd33_fields() {
    use tiny_crypto_rust::piv::objects::{Chuid, ChuidProfile, ContainerEncoding};

    let encoded = vector("piv/sd33/card02/chuid_5FC102.bin");
    // Remove the outer 53 and the legacy Buffer Length field. The CMS
    // signature covers the remaining fields, including the trailing FE.
    let contents = &encoded[8..];
    let parsed = Chuid::read(contents, ContainerEncoding::Contents, ChuidProfile::Piv).unwrap();
    assert_eq!(parsed.fascn.as_ptr(), contents[2..].as_ptr());
    assert_eq!(parsed.card_uuid, &contents[29..45]);
    assert_eq!(parsed.cardholder_uuid.unwrap(), &contents[57..73]);
    assert_eq!(parsed.expiration, "20401231");
    let signature = parsed.signature.unwrap();
    assert_eq!(signature.signed_content[0], &contents[..73]);
    assert_eq!(signature.signed_content[1], [0xfe, 0x00]);
    assert_eq!(signature.cms, &contents[77..contents.len() - 2]);
    assert!(matches!(
        Chuid::read(&encoded, ContainerEncoding::Container, ChuidProfile::Piv),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "piv-object-chuid-legacy")]
#[test]
#[ignore = "requires the checked-out PIV and TWIC card fixtures"]
fn legacy_piv_chuid_handles_buffer_length_and_preserves_the_twic_key_map() {
    use tiny_crypto_rust::piv::objects::{Chuid, ChuidProfile, ContainerEncoding};

    let sd33 = vector("piv/sd33/card02/chuid_5FC102.bin");
    let parsed = Chuid::read(
        &sd33,
        ContainerEncoding::Container,
        ChuidProfile::PivSp80073_4,
    )
    .unwrap();
    assert!(parsed.authentication_key_map.is_none());
    assert_eq!(parsed.signature.unwrap().signed_content[0], &sd33[8..81]);
    assert!(matches!(
        Chuid::read(
            &sd33[..sd33.len() - 1],
            ContainerEncoding::Container,
            ChuidProfile::PivSp80073_4
        ),
        Err(Error::Truncated)
    ));

    let twic = vector("twic/synthetic/nexgen/piv-signed-chuid.bin");
    let parsed = Chuid::read(
        &twic,
        ContainerEncoding::Container,
        ChuidProfile::PivSp80073_4,
    )
    .unwrap();
    assert_eq!(parsed.authentication_key_map, Some(&[][..]));
    assert!(parsed.signature.unwrap().signed_content[0].ends_with(&[0x3d, 0x00]));
}

#[cfg(tc_capability = "twic-object-chuid-signed")]
#[test]
#[ignore = "requires the checked-out TWIC card fixtures"]
fn signed_twic_chuid_keeps_legacy_and_nexgen_guids() {
    use tiny_crypto_rust::piv::objects::{Chuid, ChuidProfile, ContainerEncoding};

    for (profile, zero_guid) in [("legacy", true), ("nexgen", false)] {
        let signed = vector(&format!("twic/synthetic/{profile}/signed-chuid.bin"));
        let parsed = Chuid::read(
            &signed,
            ContainerEncoding::Container,
            ChuidProfile::TwicSigned,
        )
        .unwrap();
        assert_eq!(parsed.card_uuid == &[0; 16], zero_guid);
        assert_eq!(parsed.expiration, "20271231");
        assert!(parsed.cardholder_uuid.is_none());
        let signature = parsed.signature.unwrap();
        assert_eq!(signature.cms.len(), 1536);
        assert_eq!(signature.signed_content[1], [0xfe, 0]);
    }

    let unsigned = vector("twic/synthetic/legacy/unsigned-chuid.bin");
    assert!(matches!(
        Chuid::read(
            &unsigned,
            ContainerEncoding::Container,
            ChuidProfile::TwicSigned
        ),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "twic-object-chuid-unsigned")]
#[test]
#[ignore = "requires the checked-out TWIC card fixtures"]
fn unsigned_twic_chuid_requires_the_unsigned_object() {
    use tiny_crypto_rust::piv::objects::{Chuid, ChuidProfile, ContainerEncoding};

    for (profile, zero_guid) in [("legacy", true), ("nexgen", false)] {
        let unsigned = vector(&format!("twic/synthetic/{profile}/unsigned-chuid.bin"));
        let parsed = Chuid::read(
            &unsigned,
            ContainerEncoding::Container,
            ChuidProfile::TwicUnsigned,
        )
        .unwrap();
        assert_eq!(parsed.card_uuid == &[0; 16], zero_guid);
        assert_eq!(parsed.expiration, "20271231");
        assert!(parsed.cardholder_uuid.is_none());
        #[cfg(tc_piv_chuid_signature)]
        assert!(parsed.signature.is_none());
    }

    let signed = vector("twic/synthetic/legacy/signed-chuid.bin");
    assert!(matches!(
        Chuid::read(
            &signed,
            ContainerEncoding::Container,
            ChuidProfile::TwicUnsigned
        ),
        Err(Error::Invalid)
    ));
}
