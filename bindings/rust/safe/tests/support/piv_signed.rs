// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(any(
    tc_piv_security,
    tc_capability = "piv-object-cbeff",
    tc_capability = "piv-object-cbeff-metadata"
))]
use super::vector;
#[cfg(any(
    tc_piv_security,
    tc_capability = "piv-object-cbeff",
    tc_capability = "piv-object-cbeff-metadata"
))]
use tiny_crypto_rust::Error;

#[cfg(tc_piv_security)]
#[test]
fn security_object_rejects_its_own_container() {
    use tiny_crypto_rust::piv::objects::{security::SecurityObject, ContainerEncoding};

    let bytes = [0xba, 3, 1, 0x90, 0, 0xbb, 1, 0, 0xfe, 0];
    assert_eq!(
        SecurityObject::read(&bytes, ContainerEncoding::Contents),
        Err(Error::Invalid)
    );
}

#[cfg(tc_piv_security)]
#[test]
#[ignore = "requires the checked-out PIV and TWIC card fixtures"]
fn security_object_borrows_the_card_map_and_cms() {
    use tiny_crypto_rust::piv::objects::{
        security::{DataGroupMap, MappingEntry, SecurityObject},
        ContainerEncoding,
    };

    fn check_order(map: DataGroupMap<'_>, expected: &[(u8, u16)]) {
        let mut entries = map.entries();
        for &(group, container_id) in expected {
            assert_eq!(
                entries.next(),
                Some(Ok(MappingEntry {
                    group,
                    container_id
                }))
            );
        }
        assert_eq!(entries.next(), None);
        assert_eq!(entries.next(), None);
    }

    let mut piv = vector("piv/sd33/card02/security_object_5FC106.bin");
    let object = SecurityObject::read(&piv, ContainerEncoding::Container).unwrap();
    assert_eq!(object.mapping.encoded(), &piv[6..24]);
    assert_eq!(object.mapping.encoded().as_ptr(), piv[6..].as_ptr());
    assert_eq!(object.mapping.group_mask(), 0x0c69);
    check_order(
        object.mapping,
        &[
            (1, 0xdb00),
            (4, 0x6010),
            (6, 0x3001),
            (7, 0x6030),
            (11, 0x6050),
            (12, 0x6060),
        ],
    );
    assert_eq!(object.mapping.group_for(0x6030), Some(7));
    assert_eq!(object.mapping.group_for(0x0203), None);
    assert_eq!(object.cms, &piv[28..876]);
    assert_eq!(object.cms.as_ptr(), piv[28..].as_ptr());
    assert_eq!(
        SecurityObject::read(&piv[..piv.len() - 1], ContainerEncoding::Container),
        Err(Error::Truncated)
    );
    piv[9] = piv[6];
    assert_eq!(
        SecurityObject::read(&piv, ContainerEncoding::Container),
        Err(Error::Invalid)
    );

    let twic = vector("twic/synthetic/nexgen/security.bin");
    let object = SecurityObject::read(&twic[4..], ContainerEncoding::Contents).unwrap();
    check_order(
        object.mapping,
        &[
            (9, 0x3002),
            (2, 0x3000),
            (7, 0x6030),
            (6, 0x3001),
            (4, 0x2003),
        ],
    );
    assert_eq!(object.mapping.group_for(0x3002), Some(9));
}

#[cfg(any(
    tc_capability = "piv-object-cbeff",
    tc_capability = "piv-object-cbeff-metadata"
))]
const SD33_FACE: &str = "piv/sd33/card02/facial_image_5FC108.bin";

#[cfg(tc_capability = "piv-object-cbeff")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn cbeff_envelope_preserves_sd33_signed_bytes() {
    use tiny_crypto_rust::piv::objects::cbeff::Envelope;

    let fixture = vector(SD33_FACE);
    let input = &fixture[8..12078];
    let object = Envelope::read(input).unwrap();
    assert_eq!(object.signed_content.as_ptr(), input.as_ptr());
    assert_eq!(object.signed_content.len(), 88 + 9233);
    assert_eq!(object.record.as_ptr(), input[88..].as_ptr());
    assert_eq!(object.record.len(), 9233);
    assert_eq!(object.signature, &input[88 + 9233..]);
    assert_eq!(object.signature.len(), 2749);
    assert_eq!(object.fascn.as_ptr(), input[59..].as_ptr());

    assert!(matches!(
        Envelope::read(&input[..input.len() - 1]),
        Err(Error::Invalid)
    ));
    let mut unsupported = input.to_vec();
    unsupported[0] = 2;
    assert!(matches!(
        Envelope::read(&unsupported),
        Err(Error::Unsupported)
    ));
}

#[cfg(tc_capability = "piv-object-cbeff-metadata")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn cbeff_metadata_checks_dates_and_preserves_declarations() {
    use tiny_crypto_rust::piv::objects::cbeff::{FormatIdentifiers, Metadata, Timestamp};

    let fixture = vector(SD33_FACE);
    let input = &fixture[8..12078];
    let metadata = Metadata::read(input).unwrap();
    assert_eq!(
        metadata.created,
        Timestamp {
            year: 2019,
            month: 8,
            day: 5,
            hour: 8,
            minute: 30,
            second: 0,
        }
    );
    assert_eq!(metadata.valid_from, metadata.created);
    assert_eq!(metadata.valid_until.year, 2041);
    assert_eq!(metadata.quality, -2);
    assert!(!metadata.encrypted);
    assert_eq!(metadata.creator.as_ptr(), input[41..].as_ptr());
    assert_eq!(
        metadata.format,
        FormatIdentifiers {
            format_owner: 0x001b,
            format_type: 0x0501,
            biometric_type: 2,
            data_type: 0x20,
        }
    );

    let mut bad = input.to_vec();
    bad[21] = 18;
    assert!(matches!(Metadata::read(&bad), Err(Error::Invalid)));
    bad[21] = 19;
    bad[40] = 101;
    assert!(matches!(Metadata::read(&bad), Err(Error::Invalid)));
}

#[cfg(tc_capability = "piv-object-cbeff-format")]
#[test]
fn cbeff_identifies_the_native_format_tuples() {
    use tiny_crypto_rust::piv::objects::cbeff::{Format, FormatIdentifiers};

    for (owner, kind, biometric, processing, expected) in [
        (0x001b, 0x0401, 8, 0x20, Format::FingerprintImage),
        (0x001b, 0x0201, 8, 0x80, Format::FingerprintTemplate),
        (0x0101, 0x0009, 16, 0x40, Format::IrisImage),
        (0x001b, 0x0501, 2, 0x20, Format::FaceImage),
        (0x001a, 0x0501, 2, 0x20, Format::Unknown),
    ] {
        let identifiers = FormatIdentifiers {
            format_owner: owner,
            format_type: kind,
            biometric_type: biometric,
            data_type: processing,
        };
        assert_eq!(identifiers.classify(), expected);
    }
}
