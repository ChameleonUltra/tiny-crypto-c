// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "x509-certificate-read")]

use tiny_crypto_rust::{
    tlv::Limits,
    x509::{read_certificate, CertificateWorkspace, PublicKeyKind},
    Error,
};

const LIMITS: Limits = Limits {
    max_input: 1024,
    max_value: 1024,
    max_elements: 100,
    max_depth: 12,
};

#[path = "support/x509_fixture.rs"]
mod fixture;
use fixture::certificate;

#[test]
fn certificate_borrows_signed_bytes_and_releases_workspace_after_reading() {
    let der = certificate(1);
    let mut workspace = CertificateWorkspace::<12, 1>::new();
    let view = read_certificate(&der, LIMITS, &mut workspace).unwrap();
    assert_eq!(view.encoded().as_ptr(), der.as_ptr());
    assert!(view.signed_bytes().as_ptr() > der.as_ptr());
    assert_eq!(view.serial(), [0, 0x80]);
    assert!(!view.serial_negative());
    assert_eq!(view.issuer(), view.subject());
    assert_eq!(view.signature(), [0x41]);
    assert_eq!(view.not_before().date(), (2024, 2, 29));
    assert_eq!(view.version(), 3);
    assert!(matches!(
        view.public_key().kind,
        PublicKeyKind::Rsa {
            pss_only: false,
            ..
        }
    ));
    let second = read_certificate(&der, LIMITS, &mut workspace).unwrap();
    assert_eq!(view, second);
}

#[test]
fn certificate_rejects_incomplete_or_duplicate_extensions_and_exhausted_scratch() {
    let der = certificate(1);
    let duplicate = certificate(2);
    let mut workspace = CertificateWorkspace::<12, 2>::new();
    assert_eq!(
        read_certificate(&duplicate, LIMITS, &mut workspace),
        Err(Error::Invalid)
    );
    assert_eq!(
        read_certificate(&der[..der.len() - 1], LIMITS, &mut workspace),
        Err(Error::Invalid)
    );
    let mut shallow = CertificateWorkspace::<1, 2>::new();
    assert_eq!(
        read_certificate(&der, LIMITS, &mut shallow),
        Err(Error::Limit)
    );
    let mut no_extensions = CertificateWorkspace::<12, 0>::new();
    assert_eq!(
        read_certificate(&der, LIMITS, &mut no_extensions),
        Err(Error::Limit)
    );
}

#[cfg(tc_capability = "x509-time-valid-at")]
#[test]
fn certificate_validity_includes_both_endpoints() {
    use tiny_crypto_rust::x509::UtcTime;
    let der = certificate(1);
    let mut scratch = CertificateWorkspace::<12, 1>::new();
    let cert = read_certificate(&der, LIMITS, &mut scratch).unwrap();
    assert_eq!(cert.valid_at(cert.not_before()), Ok(true));
    assert_eq!(cert.valid_at(cert.not_after()), Ok(true));
    assert_eq!(
        cert.valid_at(UtcTime::new(2030, 1, 1, 0, 0, 1).unwrap()),
        Ok(false)
    );
}

#[cfg(all(
    tc_capability = "x509-name-equal",
    tc_capability = "x509-signature-certificate"
))]
#[test]
fn issuer_check_compares_names_before_verifying_the_original_certificate() {
    use tiny_crypto_rust::x509::{check_issuer, name::NameWorkspace, SignatureBudget};
    let der = certificate(1);
    let mut scratch = CertificateWorkspace::<12, 1>::new();
    let cert = read_certificate(&der, LIMITS, &mut scratch).unwrap();
    let mut left = [0; 32];
    let mut right = [0; 32];
    let mut matched = [0; 4];
    let mut names = NameWorkspace::new(&mut left, &mut right, &mut matched).unwrap();
    let mut calls = 0;
    let mut check = |issuer: &[u8], budget: &mut SignatureBudget, result| {
        check_issuer(
            &cert,
            issuer,
            &cert.public_key(),
            LIMITS,
            &mut names,
            budget,
            |signed, key, budget| {
                calls += 1;
                assert_eq!(
                    signed.parts[0].as_bytes().as_ptr(),
                    cert.signed_bytes().as_ptr()
                );
                assert_eq!(signed.signature, cert.signature());
                assert_eq!(key, &cert.public_key());
                budget.charge(1)?;
                result
            },
        )
    };
    let mut budget = SignatureBudget::new(10_000);
    assert_eq!(check(cert.subject(), &mut budget, Ok(())), Ok(()));
    let used = 10_000 - budget.remaining();
    let mut different = cert.subject().to_vec();
    *different.last_mut().unwrap() = b'x';
    assert_eq!(check(&different, &mut budget, Ok(())), Err(Error::Invalid));
    assert_eq!(
        check(cert.subject(), &mut SignatureBudget::new(used - 1), Ok(())),
        Err(Error::Limit)
    );
    assert_eq!(
        check(cert.subject(), &mut budget, Err(Error::Invalid)),
        Err(Error::Invalid)
    );
    assert_eq!(calls, 3);
}

#[cfg(tc_capability = "x509-name-constraints-check")]
#[test]
fn certificate_name_constraints_check_subject_and_limits() {
    use tiny_crypto_rust::{
        tlv::Frames,
        x509::name::{check_certificate_names, ConstraintLists, NameWorkspace},
    };
    let der = certificate(1);
    let mut scratch = CertificateWorkspace::<12, 1>::new();
    let cert = read_certificate(&der, LIMITS, &mut scratch).unwrap();
    let mut left = [0; 32];
    let mut right = [0; 32];
    let mut matched = [0; 4];
    let mut names = NameWorkspace::new(&mut left, &mut right, &mut matched).unwrap();
    let mut frames = Frames::<12>::new();
    let mut check = |permitted, excluded, mut work| {
        check_certificate_names(
            &cert,
            ConstraintLists {
                permitted,
                excluded,
            },
            LIMITS,
            &mut frames,
            &mut names,
            &mut work,
        )
    };
    let subtree = [b"\x30\x16\xa4\x14".as_slice(), cert.subject()].concat();
    assert_eq!(check(&subtree, &[], 10_000), Ok(true));
    assert_eq!(check(&[], &subtree, 10_000), Ok(false));
    assert_eq!(check(&subtree, &[], 0), Err(Error::Limit));
    assert_eq!(check(&subtree[..3], &[], 10_000), Err(Error::Invalid));
}

#[cfg(tc_capability = "x509-name-constraints-check")]
#[test]
#[ignore = "requires the checked-out PKITS corpus"]
fn certificate_name_constraints_reach_dns_subject_alternative_names() {
    use tiny_crypto_rust::{
        tlv::Frames,
        x509::name::{check_certificate_names, ConstraintLists, NameWorkspace},
    };
    let fixture = std::path::PathBuf::from(
        std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT"),
    )
    .join("x509/nist/pkits/certs/ValidDNSnameConstraintsTest30EE.crt");
    let der = std::fs::read(fixture).unwrap();
    let mut scratch = CertificateWorkspace::<24, 32>::new();
    let limits = Limits {
        max_elements: 512,
        max_depth: 24,
        ..LIMITS
    };
    let cert = read_certificate(&der, limits, &mut scratch).unwrap();
    let mut left = [0; 128];
    let mut right = [0; 128];
    let mut matched = [0; 16];
    let mut names = NameWorkspace::new(&mut left, &mut right, &mut matched).unwrap();
    let mut frames = Frames::<24>::new();
    // The subjectAltName is testserver.testcertificates.gov.
    for (excluded, expected) in [
        (b"\x30\x05\x82\x03gov", false),
        (b"\x30\x05\x82\x03org", true),
    ] {
        assert_eq!(
            check_certificate_names(
                &cert,
                ConstraintLists {
                    permitted: &[],
                    excluded
                },
                limits,
                &mut frames,
                &mut names,
                &mut 100_000,
            ),
            Ok(expected)
        );
    }
}
