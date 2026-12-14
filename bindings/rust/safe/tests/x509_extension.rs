// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_extension)]

use tiny_crypto_rust::{tlv::Limits, x509::extension, Error};

const LIMITS: Limits = Limits {
    max_input: 100,
    max_value: 100,
    max_elements: 50,
    max_depth: 8,
};

#[cfg(tc_capability = "x509-extension-subject-key-id")]
#[test]
fn subject_key_identifier_borrows_the_octet_string() {
    let input = [4, 1, 0x77];
    let identifier = extension::subject_key_identifier(&input, LIMITS).unwrap();
    assert_eq!(identifier.as_ptr(), input[2..].as_ptr());
    assert_eq!(
        extension::subject_key_identifier(&input[..2], LIMITS),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "x509-extension-authority-key-id")]
#[test]
fn authority_identifier_requires_both_the_issuer_and_serial() {
    let input = b"\x30\x0b\x80\x01\xff\xa1\x03\x82\x01a\x82\x01\xff";
    let identifier = extension::authority_key_identifier(input, LIMITS).unwrap();
    let certificate = identifier.certificate.unwrap();
    assert_eq!(identifier.key_identifier, Some(&[0xff][..]));
    assert_eq!(certificate.issuer_names, b"\x82\x01a");
    assert_eq!(certificate.serial, [0xff]);
    assert!(certificate.serial_negative);
    assert_eq!(
        extension::authority_key_identifier(b"\x30\x05\xa1\x03\x82\x01a", LIMITS),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "x509-extension-iterate")]
#[test]
fn extension_walk_preserves_value_and_stops_after_invalid_entry() {
    let input = b"\x30\x0c\x30\x08\x06\x02\x2a\x03\x04\x02\x30\x00\x30\x00";
    let mut reader = extension::Extensions::new(Some(input), LIMITS).unwrap();
    let first = reader.next().unwrap().unwrap();
    assert_eq!(first.oid, [0x2a, 3]);
    assert_eq!(first.value, [0x30, 0]);
    assert!(!first.critical);
    assert_eq!(reader.next(), Some(Err(Error::Invalid)));
    assert_eq!(reader.next(), None);
    assert_eq!(extension::Extensions::new(None, LIMITS).unwrap().count(), 0);
}

#[cfg(tc_capability = "x509-extension-name-constraints")]
#[test]
fn name_constraints_preserve_subtree_contents_under_limits() {
    let input = b"\x30\x07\xa0\x05\x30\x03\x82\x01a";
    let constraint = extension::name_constraints(input, LIMITS).unwrap();
    assert_eq!(constraint.permitted, Some(b"\x30\x03\x82\x01a".as_slice()));
    assert_eq!(constraint.excluded, None);
    assert_eq!(
        extension::name_constraints(b"\x30\x02\xa0\x00", LIMITS),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "x509-extension-policy-mappings")]
#[test]
fn policy_mappings_require_two_specific_policies() {
    let input = b"\x30\x0a\x30\x08\x06\x02\x2a\x03\x06\x02\x2a\x04";
    let mut reader = extension::PolicyMappings::new(input, LIMITS).unwrap();
    let mapping = reader.next().unwrap().unwrap();
    assert_eq!(mapping.issuer_policy, [0x2a, 3]);
    assert_eq!(mapping.subject_policy, [0x2a, 4]);
    assert!(reader.next().is_none());
    let any_policy = b"\x30\x0c\x30\x0a\x06\x04\x55\x1d\x20\x00\x06\x02\x2a\x04";
    let mut reader = extension::PolicyMappings::new(any_policy, LIMITS).unwrap();
    assert_eq!(reader.next(), Some(Err(Error::Invalid)));
    let mut reader = extension::PolicyMappings::new(
        input,
        Limits {
            max_elements: 1,
            ..LIMITS
        },
    )
    .unwrap();
    assert_eq!(reader.next(), Some(Err(Error::Limit)));
}

#[cfg(tc_capability = "x509-extension-policies")]
#[test]
fn policies_detect_duplicate_identifiers_and_exhausted_slots() {
    let input = b"\x30\x0c\x30\x04\x06\x02\x2a\x03\x30\x04\x06\x02\x2a\x03";
    let mut workspace = extension::OidWorkspace::<2>::new();
    let mut reader = extension::Policies::new(input, LIMITS, &mut workspace).unwrap();
    let registered = reader.next().unwrap().unwrap();
    assert_eq!(registered.oid, [0x2a, 3]);
    assert_eq!(registered.qualifiers, None);
    assert_eq!(reader.next(), Some(Err(Error::Invalid)));
    assert!(reader.next().is_none());
    let mut workspace = extension::OidWorkspace::<0>::new();
    let mut reader = extension::Policies::new(input, LIMITS, &mut workspace).unwrap();
    assert_eq!(reader.next(), Some(Err(Error::Limit)));
}

#[cfg(tc_capability = "x509-extension-policy-qualifiers")]
#[test]
fn policy_qualifiers_preserve_their_typed_der_value() {
    let input = b"\x30\x09\x30\x07\x06\x02\x2a\x03\x02\x01\x07";
    let mut reader = extension::PolicyQualifiers::new(Some(input), LIMITS).unwrap();
    let qualifier = reader.next().unwrap().unwrap();
    assert_eq!(qualifier.oid, [0x2a, 3]);
    assert_eq!(qualifier.value, [2, 1, 7]);
    assert!(reader.next().is_none());
    assert!(matches!(
        extension::PolicyQualifiers::new(Some(b"\x30\x00"), LIMITS),
        Err(Error::Invalid)
    ));
}

#[cfg(tc_capability = "x509-extension-basic-constraints")]
#[test]
fn basic_constraints_preserve_a_zero_path_length() {
    let constraints =
        extension::basic_constraints(b"\x30\x06\x01\x01\xff\x02\x01\x00", LIMITS).unwrap();
    assert!(constraints.ca);
    assert_eq!(constraints.path_length, Some(0));
    assert_eq!(
        extension::basic_constraints(b"\x30\x03\x02\x01\x00", LIMITS),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "x509-extension-key-usage")]
#[test]
fn key_usage_bits_match_the_native_signing_flags() {
    use tiny_crypto_rust::constants::{KEY_USAGE_CERT_SIGN, KEY_USAGE_CRL_SIGN};
    let usage = extension::key_usage(&[3, 2, 1, 6], LIMITS).unwrap();
    assert_eq!(
        i32::from(usage.bits()),
        KEY_USAGE_CERT_SIGN | KEY_USAGE_CRL_SIGN
    );
    assert!(usage.contains(extension::KeyPurpose::CertificateSigning));
    assert!(usage.contains(extension::KeyPurpose::CrlSigning));
}

#[cfg(tc_capability = "x509-extension-key-usage")]
#[test]
fn key_usage_rejects_bits_after_the_last_purpose() {
    let usage = extension::key_usage(b"\x03\x02\x07\x80", LIMITS).unwrap();
    assert!(usage.contains(extension::KeyPurpose::DigitalSignature));
    assert!(!usage.contains(extension::KeyPurpose::CertificateSigning));
    assert_eq!(
        extension::key_usage(b"\x03\x02\x00\x80", LIMITS),
        Err(Error::Invalid)
    );
}

#[cfg(tc_capability = "x509-extension-extended-key-usage")]
#[test]
fn extended_key_usage_reads_every_oid_or_reports_capacity() {
    let input = b"\x30\x08\x06\x02\x2a\x03\x06\x02\x2a\x04";
    let mut workspace = extension::OidWorkspace::<2>::new();
    let usage = extension::extended_key_usage(input, LIMITS, &mut workspace).unwrap();
    let seen: Result<Vec<_>, _> = usage.iter().collect();
    assert_eq!(seen.unwrap(), [&[0x2a, 3][..], &[0x2a, 4][..]]);
    let mut workspace = extension::OidWorkspace::<1>::new();
    assert!(matches!(
        extension::extended_key_usage(input, LIMITS, &mut workspace),
        Err(Error::Limit)
    ));
}

#[cfg(tc_capability = "x509-extension-policy-constraints")]
#[test]
fn policy_constraints_distinguish_zero_and_absent() {
    let constraints = extension::policy_constraints(b"\x30\x03\x80\x01\x00", LIMITS).unwrap();
    assert_eq!(constraints.require_explicit_policy, Some(0));
    assert_eq!(constraints.inhibit_policy_mapping, None);
    assert_eq!(
        extension::policy_constraints(b"\x30\x00", LIMITS),
        Err(Error::Invalid)
    );
}
