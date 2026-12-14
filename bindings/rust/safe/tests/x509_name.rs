// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_x509_name)]
use tiny_crypto_rust::tlv::Limits;
use tiny_crypto_rust::Error;

#[cfg(any(
    tc_capability = "x509-name-distinguished-read",
    tc_capability = "x509-name-equal",
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-within"
))]
#[path = "support/c_byte_fixture.rs"]
mod c_byte_fixture;

const LIMITS: Limits = Limits {
    max_input: 1024,
    max_value: 1024,
    max_elements: 32,
    max_depth: 3,
};

#[cfg(any(
    tc_capability = "x509-name-distinguished-read",
    tc_capability = "x509-name-equal",
    tc_capability = "x509-name-within"
))]
fn multi_rdn() -> Option<Vec<u8>> {
    c_byte_fixture::read_bytes("x509/name_multi_rdn.inc")
}

#[cfg(tc_capability = "x509-name-distinguished-read")]
#[test]
fn rdns_borrow_the_input_and_validate_the_whole_set() {
    use tiny_crypto_rust::x509::name::DistinguishedName;

    let Some(input) = multi_rdn() else {
        return;
    };
    let mut reader = DistinguishedName::new(&input, LIMITS).unwrap();
    let rdn = reader.next().unwrap().unwrap();
    assert_eq!(rdn.contents().as_ptr(), input[4..].as_ptr());
    assert!(reader.next().is_none());
    let mut attributes = rdn.attributes(LIMITS).unwrap();
    let common_name = attributes.next().unwrap().unwrap();
    assert_eq!(common_name.oid, [0x55, 4, 3]);
    assert_eq!(common_name.value, b"\x0c\x01A");
    let organization = attributes.next().unwrap().unwrap();
    assert_eq!(organization.oid, [0x55, 4, 10]);
    assert_eq!(organization.value, b"\x13\x01Z");
    assert!(attributes.next().is_none());

    for max_elements in 1..8 {
        let limits = Limits {
            max_elements,
            ..LIMITS
        };
        let mut reader = DistinguishedName::new(&input, limits).unwrap();
        assert_eq!(reader.next(), Some(Err(Error::Limit)));
        assert_eq!(reader.next(), None);
    }
    let mut invalid = input;
    invalid[13] = 0xc0;
    let mut reader = DistinguishedName::new(&invalid, LIMITS).unwrap();
    assert_eq!(reader.next(), Some(Err(Error::Invalid)));
}

#[cfg(any(
    tc_capability = "x509-name-general-read",
    tc_capability = "x509-name-general-contents-read"
))]
#[test]
fn general_names_borrow_the_value_and_check_remaining_fields() {
    use tiny_crypto_rust::{
        tlv::Frames,
        x509::name::{GeneralNameKind, GeneralNames},
    };
    let input = b"\x30\x07\x82\x01a\x87\x02\x01\x02";
    let mut frames = Frames::<3>::new();
    #[cfg(tc_capability = "x509-name-general-read")]
    let mut reader = GeneralNames::new(input, LIMITS, &mut frames).unwrap();
    #[cfg(not(tc_capability = "x509-name-general-read"))]
    let mut reader = GeneralNames::from_contents(&input[2..], LIMITS, &mut frames).unwrap();
    let name = reader.next().unwrap().unwrap();
    assert_eq!(name.value.kind, GeneralNameKind::DnsName);
    assert_eq!(name.value.contents, b"a");
    assert_eq!(name.encoded.as_ptr(), input[2..].as_ptr());
    assert_eq!(reader.next(), Some(Err(Error::Invalid)));
    assert_eq!(reader.next(), None);
    #[cfg(tc_capability = "x509-name-general-contents-read")]
    assert!(GeneralNames::from_contents(&[], LIMITS, &mut frames)
        .unwrap()
        .next()
        .is_none());
}

#[cfg(tc_capability = "x509-name-subtree-read")]
#[test]
fn general_subtrees_keep_optional_distances_and_enforce_der_default() {
    use tiny_crypto_rust::{tlv::Frames, x509::name::GeneralSubtrees};
    let mut frames = Frames::<3>::new();
    let input = b"\x30\x06\x82\x01a\x81\x01\x03";
    let mut reader = GeneralSubtrees::from_contents(input, LIMITS, &mut frames).unwrap();
    let subtree = reader.next().unwrap().unwrap();
    assert_eq!(subtree.encoded_base, b"\x82\x01a");
    assert_eq!(subtree.value.minimum, 0);
    assert_eq!(subtree.value.maximum, Some(3));
    assert_eq!(reader.next(), None);

    let invalid = b"\x30\x06\x82\x01a\x80\x01\x00";
    let mut reader = GeneralSubtrees::from_contents(invalid, LIMITS, &mut frames).unwrap();
    assert_eq!(reader.next(), Some(Err(Error::Invalid)));
}

#[cfg(any(tc_capability = "x509-name-equal", tc_capability = "x509-name-within"))]
#[test]
fn name_comparison_applies_the_rfc4518_space_and_repertoire_rules() {
    use tiny_crypto_rust::x509::name as x509_name;
    #[cfg(tc_capability = "x509-name-equal")]
    let compare = x509_name::equal;
    #[cfg(not(tc_capability = "x509-name-equal"))]
    let compare = x509_name::within;
    let meteg = b"\x30\x0d\x31\x0b\x30\x09\x06\x03\x55\x04\x03\x0c\x02\xd6\xbd";
    let spaced = b"\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03 \xd6\xbd";
    let rupee = b"\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\xe2\x82\xb9";
    let mut lhs = [0; 8];
    let mut rhs = [0; 8];
    let mut rdn = [0; 1];
    let mut workspace = x509_name::NameWorkspace::new(&mut lhs, &mut rhs, &mut rdn).unwrap();
    assert_eq!(
        compare(spaced, meteg, LIMITS, &mut workspace, &mut 1000),
        Ok(true)
    );
    assert_eq!(
        compare(rupee, rupee, LIMITS, &mut workspace, &mut 1000),
        Err(Error::Invalid)
    );
}

#[cfg(any(tc_capability = "x509-name-equal", tc_capability = "x509-name-within"))]
#[test]
fn name_comparison_folds_case_with_the_native_workspace_and_budget() {
    use tiny_crypto_rust::x509::name as x509_name;
    #[cfg(tc_capability = "x509-name-equal")]
    let compare = x509_name::equal;
    #[cfg(not(tc_capability = "x509-name-equal"))]
    let compare = x509_name::within;
    let Some(input) = multi_rdn() else {
        return;
    };
    let mut alternate = input.clone();
    alternate[13] = b'a';
    alternate[23] = b'z';
    let mut lhs = [0; 4];
    let mut rhs = [0; 4];
    let mut rdn = [0; 2];
    let mut workspace = x509_name::NameWorkspace::new(&mut lhs, &mut rhs, &mut rdn).unwrap();
    let mut work = 1000;
    assert_eq!(
        compare(&input, &alternate, LIMITS, &mut workspace, &mut work),
        Ok(true)
    );
    assert!(work < 1000);
    assert_eq!(
        compare(&input, &alternate, LIMITS, &mut workspace, &mut 0),
        Err(Error::Limit)
    );
    alternate[23] = b'x';
    assert_eq!(
        compare(&input, &alternate, LIMITS, &mut workspace, &mut 1000),
        Ok(false)
    );
    #[cfg(tc_capability = "x509-name-within")]
    assert_eq!(
        x509_name::within(&input, b"\x30\x00", LIMITS, &mut workspace, &mut 1000),
        Ok(true)
    );
}

#[cfg(any(
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-constraints-check"
))]
fn dns(value: &str) -> tiny_crypto_rust::x509::name::GeneralNameValue<'_> {
    use tiny_crypto_rust::x509::name::{GeneralNameKind, GeneralNameValue};
    GeneralNameValue {
        kind: GeneralNameKind::DnsName,
        contents: value.as_bytes(),
    }
}

#[cfg(tc_capability = "x509-name-general-within")]
#[test]
fn dns_subtrees_match_the_native_vectors_and_bound_work() {
    use tiny_crypto_rust::x509::name::{general_within, SubtreeValue};
    let Some(cases) = c_byte_fixture::read_text("x509/name_dns_vectors.inc") else {
        return;
    };
    for line in cases.lines().skip(1) {
        let case = line
            .strip_prefix("DNS_CASE(")
            .unwrap()
            .strip_suffix(')')
            .unwrap();
        let fields: Vec<_> = case.split(", ").collect();
        let name = dns(fields[0].trim_matches('"'));
        let subtree = SubtreeValue {
            base: dns(fields[1].trim_matches('"')),
            minimum: 0,
            maximum: None,
        };
        let expected = match fields[2] {
            "TC_TLV_OK" => Ok(fields[3] == "1"),
            "TC_TLV_INVALID" => Err(Error::Invalid),
            "TC_TLV_UNSUPPORTED" => Err(Error::Unsupported),
            unknown => panic!("unknown result {unknown}"),
        };
        let mut work = 10000;
        assert_eq!(
            general_within(name, subtree, LIMITS, None, &mut work),
            expected,
            "{case}"
        );
        if expected.is_ok() {
            for mut budget in 0..10000 - work {
                assert_eq!(
                    general_within(name, subtree, LIMITS, None, &mut budget),
                    Err(Error::Limit)
                );
            }
        }
    }
}

#[cfg(tc_capability = "x509-name-constraints-check")]
#[test]
fn permitted_and_excluded_lists_fail_closed() {
    use tiny_crypto_rust::{
        tlv::Frames,
        x509::name::{check_constraints, ConstraintLists},
    };
    let constraints = ConstraintLists {
        permitted: b"\x30\x0d\x82\x0bexample.com\x30\x0b\x82\x09other.com",
        excluded: b"\x30\x11\x82\x0fbad.example.com",
    };
    let mut frames = Frames::<4>::new();
    for (name, expected) in [
        ("example.com", true),
        ("a.example.com", true),
        ("other.com", true),
        ("bad.example.com", false),
        ("a.bad.example.com", false),
        ("unlisted.com", false),
    ] {
        let mut work = 10000;
        assert_eq!(
            check_constraints(dns(name), constraints, LIMITS, &mut frames, None, &mut work),
            Ok(expected)
        );
        assert!(work < 10000);
    }
    let small = Limits {
        max_elements: 5,
        ..LIMITS
    };
    assert_eq!(
        check_constraints(
            dns("example.com"),
            constraints,
            small,
            &mut frames,
            None,
            &mut 10000
        ),
        Err(Error::Limit)
    );
}

#[cfg(all(
    tc_capability = "x509-name-constraints-check",
    tc_capability = "x509-extension-name-constraints"
))]
#[test]
fn extension_constraints_feed_the_matcher() {
    use tiny_crypto_rust::{
        tlv::Frames,
        x509::{extension::name_constraints, name::check_constraints},
    };
    let encoded = b"\x30\x11\xa0\x0f\x30\x0d\x82\x0bexample.com";
    let constraints = name_constraints(encoded, LIMITS).unwrap().into();
    let mut frames = Frames::<3>::new();
    assert_eq!(
        check_constraints(
            dns("mail.example.com"),
            constraints,
            LIMITS,
            &mut frames,
            None,
            &mut 10000
        ),
        Ok(true)
    );
    assert_eq!(
        check_constraints(
            dns("other.com"),
            constraints,
            LIMITS,
            &mut frames,
            None,
            &mut 10000
        ),
        Ok(false)
    );
}
