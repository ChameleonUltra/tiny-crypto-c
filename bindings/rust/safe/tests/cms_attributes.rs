// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_cms_attributes)]

use tiny_crypto_rust::{
    cms::{
        read_signed_attributes, AttributeEncoding, AttributeOids, AttributePolicy, OtherAttributes,
    },
    tlv::{Frames, Limits},
    Error,
};

#[cfg(tc_capability = "cms-attributes-der")]
const ENCODING: AttributeEncoding = AttributeEncoding::Der;
#[cfg(not(tc_capability = "cms-attributes-der"))]
const ENCODING: AttributeEncoding = AttributeEncoding::BerDefiniteOrder;

const LIMITS: Limits = Limits {
    max_input: 256,
    max_value: 256,
    max_elements: 64,
    max_depth: 12,
};
const WORK: usize = 4096;
const DATA_OID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const PIV_FASCN_OID: &[u8] = b"\x60\x86\x48\x01\x65\x03\x06\x06";
const TWIC_FASCN_OID: &[u8] = b"\x2b\x06\x01\x04\x01\x81\xe3\x52\x06\x06";

// The contentType and messageDigest structure from tests/cms/attributes.c.
const DIGEST: &[u8] = b"\x30\x10\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04\x31\x03\x04\x01\xaa";
const CONTENT_TYPE: &[u8] =
    b"\x30\x18\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x03\x31\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";

fn wrap(tag: u8, values: &[&[u8]]) -> Vec<u8> {
    let length = u8::try_from(values.iter().map(|value| value.len()).sum::<usize>()).unwrap();
    assert!(length < 128);
    let mut result = vec![tag, length];
    for value in values {
        result.extend_from_slice(value);
    }
    result
}

fn attribute(oid: &[u8], value: &[u8]) -> Vec<u8> {
    wrap(0x30, &[&wrap(6, &[oid]), &wrap(0x31, &[value])])
}

#[test]
fn checks_required_attributes_and_resource_limits() {
    let policy = AttributePolicy::new(ENCODING);
    let encoded = wrap(0xa0, &[DIGEST, CONTENT_TYPE]);
    let mut frames = Frames::<12>::new();
    let mut work = WORK;
    let attributes =
        read_signed_attributes(&encoded, policy, LIMITS, &mut frames, &mut work).unwrap();
    assert_eq!(attributes.content_type_oid, DATA_OID);
    assert_eq!(attributes.message_digest, &[0xaa]);
    assert_eq!(attributes.signing_time, None);
    assert_eq!(
        attributes.signature_input,
        [b"\x31".as_slice(), &encoded[1..]]
    );
    assert_eq!(
        attributes.signature_input[1].as_ptr(),
        encoded[1..].as_ptr()
    );

    let mut too_little = WORK - work - 1;
    assert_eq!(
        read_signed_attributes(&encoded, policy, LIMITS, &mut frames, &mut too_little),
        Err(Error::Limit)
    );
    let mut work = WORK;
    assert_eq!(
        read_signed_attributes(&encoded, policy, LIMITS, &mut Frames::<1>::new(), &mut work),
        Err(Error::Limit)
    );
    for malformed in [
        wrap(0xa0, &[CONTENT_TYPE]),
        wrap(0xa0, &[DIGEST, DIGEST, CONTENT_TYPE]),
    ] {
        let mut work = WORK;
        assert_eq!(
            read_signed_attributes(&malformed, policy, LIMITS, &mut frames, &mut work),
            Err(Error::Invalid)
        );
    }
    let indefinite = [&b"\xa0\x80"[..], DIGEST, CONTENT_TYPE, &[0, 0]].concat();
    let mut work = WORK;
    #[cfg(tc_capability = "cms-attributes-der")]
    let expected = Error::Invalid;
    #[cfg(not(tc_capability = "cms-attributes-der"))]
    let expected = Error::Unsupported;
    assert_eq!(
        read_signed_attributes(&indefinite, policy, LIMITS, &mut frames, &mut work),
        Err(expected)
    );
}

#[test]
fn compatibility_preserves_original_length_and_order() {
    let encoded = [&b"\xa0\x81\x2c"[..], CONTENT_TYPE, DIGEST].concat();
    let mut frames = Frames::<12>::new();
    #[cfg(tc_capability = "cms-attributes-der")]
    {
        let policy = AttributePolicy::new(AttributeEncoding::Der);
        let reversed = wrap(0xa0, &[CONTENT_TYPE, DIGEST]);
        for input in [&encoded, &reversed] {
            assert_eq!(
                read_signed_attributes(input, policy, LIMITS, &mut frames, &mut { WORK }),
                Err(Error::Invalid)
            );
        }
    }
    #[cfg(tc_capability = "cms-attributes-ber-definite")]
    {
        let policy = AttributePolicy::new(AttributeEncoding::BerDefiniteOrder);
        let attributes =
            read_signed_attributes(&encoded, policy, LIMITS, &mut frames, &mut { WORK }).unwrap();
        assert_eq!(
            attributes.signature_input,
            [b"\x31".as_slice(), &encoded[1..]]
        );
    }
}

#[test]
fn card_oid_policy_preserves_the_matched_alias() {
    let mut frames = Frames::<12>::new();
    let octets = wrap(4, &[&[0x11; 25]]);
    for oid in [PIV_FASCN_OID, TWIC_FASCN_OID] {
        let encoded = wrap(0xa0, &[DIGEST, CONTENT_TYPE, &attribute(oid, &octets)]);
        let mut policy = AttributePolicy::new(ENCODING);
        assert_eq!(
            read_signed_attributes(&encoded, policy, LIMITS, &mut frames, &mut { WORK }),
            Err(Error::Unsupported)
        );
        policy.oids = AttributeOids::PivTwic;
        let result =
            read_signed_attributes(&encoded, policy, LIMITS, &mut frames, &mut { WORK }).unwrap();
        let fascn = result.fascn.unwrap();
        assert_eq!(fascn.oid, oid);
        assert_eq!(fascn.octets, octets);

        if oid == TWIC_FASCN_OID {
            policy.oids = AttributeOids::Piv;
            policy.other_attributes = OtherAttributes::SkipAll;
            assert_eq!(
                read_signed_attributes(&encoded, policy, LIMITS, &mut frames, &mut { WORK }),
                Err(Error::Unsupported)
            );
        }
    }
}

#[test]
fn unknown_attribute_policy_rejects_or_skips_without_changing_signed_input() {
    let mut policy = AttributePolicy::new(ENCODING);
    let unknown = attribute(&[0x2a, 3], &[4, 1, 0xde]);
    let encoded = wrap(0xa0, &[&unknown, DIGEST, CONTENT_TYPE]);
    let mut frames = Frames::<12>::new();
    assert_eq!(
        read_signed_attributes(&encoded, policy, LIMITS, &mut frames, &mut { WORK }),
        Err(Error::Unsupported)
    );
    policy.other_attributes = OtherAttributes::SkipAll;
    let result =
        read_signed_attributes(&encoded, policy, LIMITS, &mut frames, &mut { WORK }).unwrap();
    assert_eq!(result.signature_input[1], &encoded[1..]);
    let duplicate = wrap(0xa0, &[&unknown, &unknown, DIGEST, CONTENT_TYPE]);
    assert_eq!(
        read_signed_attributes(&duplicate, policy, LIMITS, &mut frames, &mut { WORK }),
        Err(Error::Invalid)
    );
}

#[cfg(all(
    tc_capability = "piv-object-chuid-legacy",
    tc_capability = "cms-signed-data-ber",
    tc_capability = "cms-signers-ber",
    tc_capability = "cms-attributes-der"
))]
#[test]
#[ignore = "requires a checked-out PIV SD33 capture"]
fn reads_the_signing_time_and_digest_from_a_piv_chuid_capture() {
    use std::{env, fs, path::PathBuf};
    use tiny_crypto_rust::{
        cms::{read_signed_data_ber, EnvelopeEncoding, Signers},
        piv::objects::{Chuid, ChuidProfile, ContainerEncoding},
    };

    let root = PathBuf::from(env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"));
    let input = fs::read(root.join("piv/sd33/card03/chuid_5FC102.bin")).unwrap();
    let chuid = Chuid::read(
        &input,
        ContainerEncoding::Container,
        ChuidProfile::PivSp80073_4,
    )
    .unwrap();
    let cms = chuid.signature.unwrap().cms;
    let limits = Limits {
        max_input: cms.len(),
        max_value: cms.len(),
        max_elements: 1024,
        max_depth: 24,
    };
    let mut frames = Frames::<24>::new();
    let mut work = 100_000;
    let envelope = read_signed_data_ber(cms, limits, &mut frames, &mut work).unwrap();
    let mut signers = Signers::new(
        envelope.signers,
        EnvelopeEncoding::Ber,
        limits,
        &mut frames,
        &mut work,
    )
    .unwrap();
    let signer = signers.next(&mut frames, &mut work).unwrap().unwrap();
    let encoded = signer.signed_attributes.unwrap();
    let policy = AttributePolicy {
        oids: AttributeOids::Piv,
        ..AttributePolicy::new(AttributeEncoding::Der)
    };
    let attributes =
        read_signed_attributes(encoded, policy, limits, &mut frames, &mut work).unwrap();
    assert_eq!(attributes.content_type_oid, envelope.content_type_oid);
    assert_eq!(attributes.signing_time.unwrap().date(), (2019, 8, 5));
    assert_eq!(attributes.signing_time.unwrap().time(), (8, 30, 0));
    assert_eq!(attributes.signer_name.unwrap().len(), 102);
    assert_eq!(
        attributes.message_digest,
        b"\x8b\x60\xc4\xa8\x1a\x75\x5c\x75\xbe\x71\xec\x47\x83\x01\x6f\x85\x58\x21\xd8\xd4\x1c\x8e\xce\x9f\x43\xee\xb5\x6d\xf1\x3e\x1a\x15"
    );
    assert_eq!(
        attributes.signature_input[1].as_ptr(),
        encoded[1..].as_ptr()
    );
    assert_eq!(signers.next(&mut frames, &mut work), Ok(None));
}

#[test]
fn external_digest_binds_content_type_and_message() {
    use tiny_crypto_rust::DigestAlgorithm::Sha256;
    let expected = [0x42; 32];
    let digest = attribute(&DIGEST[4..13], &wrap(4, &[&expected]));
    let encoded = wrap(0xa0, &[CONTENT_TYPE, &digest]);
    let mut frames = Frames::<12>::new();
    let mut work = WORK;
    let attrs = read_signed_attributes(
        &encoded,
        AttributePolicy::new(ENCODING),
        LIMITS,
        &mut frames,
        &mut work,
    )
    .unwrap();
    let before = work;
    assert_eq!(
        attrs.check_content_digest(DATA_OID, Sha256, &expected[..31], &mut work),
        Err(Error::Argument)
    );
    assert_eq!(work, before);
    assert_eq!(
        attrs.check_content_digest(DATA_OID, Sha256, &expected, &mut 0),
        Err(Error::Limit)
    );
    assert_eq!(
        attrs.check_content_digest(DATA_OID, Sha256, &expected, &mut work),
        Ok(true)
    );
    assert_eq!(
        attrs.check_content_digest(&[0x2a], Sha256, &expected, &mut work),
        Ok(false)
    );
    assert_eq!(
        attrs.check_content_digest(DATA_OID, Sha256, &[0; 32], &mut work),
        Ok(false)
    );
}
