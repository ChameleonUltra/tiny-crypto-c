// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(any(
    tc_piv_face,
    tc_capability = "piv-object-printed",
    tc_capability = "piv-object-fingerprint"
))]
use super::vector;
use tiny_crypto_rust::Error;

#[cfg(tc_capability = "piv-object-fingerprint")]
#[path = "c_byte_fixture.rs"]
mod c_byte_fixture;

#[cfg(tc_capability = "piv-object-printed")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn piv_printed_borrows_sd33_fields_and_reports_the_calendar_date() {
    use tiny_crypto_rust::piv::objects::{
        printed::{ExpirationDate, PrintedInformation, Profile},
        ContainerEncoding,
    };

    let input = vector("piv/sd33/card02/printed_information_5FC109.bin");
    let printed =
        PrintedInformation::read(&input, ContainerEncoding::Container, Profile::Piv).unwrap();
    assert_eq!(printed.name.as_ptr(), input[4..].as_ptr());
    assert_eq!(printed.expiration_text, "2040DEC31");
    assert_eq!(
        printed.expiration,
        ExpirationDate {
            year: 2040,
            month: 12,
            day: 31
        }
    );
    assert_eq!(printed.organization_1, None);
    #[cfg(all(tc_piv_chuid, tc_capability = "x509-time-compare"))]
    {
        use tiny_crypto_rust::x509::UtcTime;
        let last = UtcTime::new(2040, 12, 31, 23, 59, 59).unwrap();
        let after = UtcTime::new(2041, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(printed.check_expiration(b"20401231", last), Ok(true));
        assert_eq!(printed.check_expiration(b"20401231", after), Ok(false));
        assert_eq!(printed.check_expiration(b"20401230", last), Ok(false));
        assert_eq!(
            printed.check_expiration(b"20400230", last),
            Err(Error::Invalid)
        );
    }
    assert!(matches!(
        PrintedInformation::read(
            &input[..input.len() - 1],
            ContainerEncoding::Container,
            Profile::Piv
        ),
        Err(Error::Truncated)
    ));

    let mut bad = input;
    bad[24] = 0x7f;
    assert!(matches!(
        PrintedInformation::read(&bad, ContainerEncoding::Container, Profile::Piv),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "twic-object-printed")]
#[test]
fn decrypted_twic_printed_checks_the_issuer_and_the_contents_limit() {
    use tiny_crypto_rust::piv::objects::{
        printed::{ExpirationDate, PrintedInformation, Profile},
        ContainerEncoding,
    };

    // Same decrypted fields as the native TWIC fixture in tests/piv/printed.c.
    let decrypted = b"\x01\x0bTEST PERSON\x02\x0bPORT WORKER\x04\x0910SEP2026\x05\x0812345678\x06\x0870991234\x07\x07EXAMPLE\x08\x00";
    let printed =
        PrintedInformation::read(decrypted, ContainerEncoding::Contents, Profile::Twic).unwrap();
    assert_eq!(
        printed.expiration,
        ExpirationDate {
            year: 2026,
            month: 9,
            day: 10
        }
    );
    assert_eq!(printed.card_serial_number, "12345678");
    assert_eq!(printed.issuer_identification, "70991234");
    assert_eq!(printed.organization_2, Some(""));
    assert!(matches!(
        PrintedInformation::read(&[0; 201], ContainerEncoding::Contents, Profile::Twic),
        Err(Error::Limit)
    ));
    assert!(matches!(
        PrintedInformation::read(
            &decrypted[..decrypted.len() - 2],
            ContainerEncoding::Contents,
            Profile::Twic
        ),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "piv-object-fingerprint")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn piv_fingerprint_borrows_both_views_and_rejects_a_legacy_icam_view_number() {
    use tiny_crypto_rust::piv::objects::biometric::FingerprintRecord;

    let fixture = vector("piv/icam_cards/01_Golden_PIV/9_Fingerprints.bin");
    let captured = &fixture[92..92 + 584];
    assert!(matches!(
        FingerprintRecord::read(captured),
        Err(Error::Invalid)
    ));
    let input = c_byte_fixture::read_bytes("piv/fingerprint.inc").unwrap();
    let record = FingerprintRecord::read(&input).unwrap();
    assert_eq!(record.encoded.as_ptr(), input.as_ptr());
    assert_eq!(
        (record.width, record.height, record.view_count),
        (256, 256, 2)
    );
    let mut invalid = input.to_vec();
    invalid[25] = 1;
    assert!(matches!(
        FingerprintRecord::read(&invalid),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        FingerprintRecord::read(&input[..input.len() - 1]),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "piv-object-face")]
#[test]
#[ignore = "requires the checked-out PIV card fixtures"]
fn piv_face_borrows_the_sd33_jpeg2000_image() {
    use tiny_crypto_rust::piv::objects::biometric::{FaceProfile, FaceRecord, ImageEncoding};

    let fixture = vector("piv/sd33/card02/facial_image_5FC108.bin");
    let input = &fixture[96..96 + 9233];
    let record = FaceRecord::read(input, FaceProfile::Piv).unwrap();
    assert_eq!(record.encoded().as_ptr(), input.as_ptr());
    assert_eq!(record.image_count(), 1);
    let image = record.image(0).unwrap();
    assert_eq!(image.encoded.as_ptr(), input[46..].as_ptr());
    assert_eq!(image.encoding, ImageEncoding::Jpeg2000);
    assert_eq!((image.width, image.height), (480, 640));
    assert!(matches!(record.image(1), Err(Error::Argument)));
    assert!(matches!(
        FaceRecord::read(&input[..input.len() - 1], FaceProfile::Piv),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "twic-object-face")]
#[test]
#[ignore = "requires the checked-out TWIC card fixtures"]
fn twic_face_accepts_the_narrower_image_record() {
    use tiny_crypto_rust::piv::objects::biometric::{FaceProfile, FaceRecord, ImageEncoding};

    let fixture = vector("twic/synthetic/nexgen/piv-face.bin");
    let mut input = fixture[96..96 + 9713].to_vec();
    let record = FaceRecord::read(&input, FaceProfile::Twic).unwrap();
    let image = record.image(0).unwrap();
    assert_eq!(image.encoding, ImageEncoding::Jpeg);
    assert_eq!((image.width, image.height), (274, 364));
    #[cfg(tc_capability = "piv-object-face")]
    assert!(matches!(
        FaceRecord::read(&input, FaceProfile::Piv),
        Err(Error::Invalid)
    ));
    input[13] = 2;
    assert!(matches!(
        FaceRecord::read(&input, FaceProfile::Twic),
        Err(Error::Invalid)
    ));
}
