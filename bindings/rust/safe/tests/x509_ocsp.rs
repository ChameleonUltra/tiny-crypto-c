// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "x509-ocsp-read")]

use std::{env, fs, path::PathBuf};
use tiny_crypto_rust::{
    tlv::{Frames, Limits},
    x509::ocsp::{read_response, ResponderId, Response, ResponseError},
    Error,
};

const SHA1: &[u8] = b"\x30\x07\x06\x05\x2b\x0e\x03\x02\x1a";
const TIME: &[u8] = b"\x18\x0f20240101000000Z";
const BASIC_OID: &[u8] = b"\x06\x09\x2b\x06\x01\x05\x05\x07\x30\x01\x01";

fn tlv(tag: u8, fields: &[&[u8]]) -> Vec<u8> {
    let length = u8::try_from(fields.iter().map(|field| field.len()).sum::<usize>()).unwrap();
    let mut out = vec![tag];
    if length >= 128 {
        out.push(0x81);
    }
    out.push(length);
    for field in fields {
        out.extend_from_slice(field);
    }
    out
}

fn single(serial: u8, cert_status: &[u8]) -> Vec<u8> {
    let issuer_hash = tlv(4, &[&[0x11; 20]]);
    let issuer_key_hash = tlv(4, &[&[0x22; 20]]);
    let id = tlv(
        0x30,
        &[SHA1, &issuer_hash, &issuer_key_hash, &[2, 1, serial]],
    );
    tlv(0x30, &[&id, cert_status, TIME])
}

fn response(records: &[&[u8]]) -> Vec<u8> {
    let key_hash = tlv(0xa2, &[&tlv(4, &[&[0x33; 20]])]);
    let responses = tlv(0x30, records);
    let data = tlv(0x30, &[&key_hash, TIME, &responses]);
    let basic = tlv(0x30, &[&data, SHA1, &[3, 2, 0, 0x7a]]);
    let bytes = tlv(0x30, &[BASIC_OID, &tlv(4, &[&basic])]);
    tlv(0x30, &[&[0x0a, 1, 0], &tlv(0xa0, &[&bytes])])
}

fn limits(input: &[u8]) -> Limits {
    Limits {
        max_input: input.len(),
        max_value: input.len(),
        max_elements: input.len() / 2 + 1,
        max_depth: 32,
    }
}

fn inside(input: &[u8], field: &[u8]) -> bool {
    let offset = (field.as_ptr() as usize).checked_sub(input.as_ptr() as usize);
    offset.is_some_and(|offset| {
        input
            .get(offset..)
            .is_some_and(|tail| tail.starts_with(field))
    })
}

#[test]
fn response_borrows_signed_fields_and_bounds_resources() {
    let encoded = response(&[&single(1, &[0x80, 0]), &single(2, &[0x82, 0])]);
    let mut frames = Frames::<32>::new();
    let mut work = 4096;
    let parsed = read_response(&encoded, limits(&encoded), &mut frames, 2, &mut work).unwrap();
    let Response::Basic(basic) = parsed else {
        panic!("expected signed response")
    };
    assert_eq!(basic.response_count, 2);
    assert_eq!(basic.produced_at.date(), (2024, 1, 1));
    assert_eq!(basic.responder, ResponderId::ByKey(&[0x33; 20]));
    assert_eq!(basic.signature, &[0x7a]);
    assert_eq!(basic.signature_algorithm.oid, &SHA1[4..]);
    assert!(inside(&encoded, basic.signed_bytes));
    assert!(inside(basic.signed_bytes, basic.responses));
    assert!(inside(&encoded, basic.signature));
    assert_eq!(basic.certificates, None);
    assert_eq!(basic.extensions, None);

    let mut exact = 4096 - work;
    assert_eq!(
        read_response(&encoded, limits(&encoded), &mut frames, 2, &mut exact),
        Ok(parsed)
    );
    assert_eq!(exact, 0);
    assert_eq!(
        read_response(
            &encoded,
            limits(&encoded),
            &mut frames,
            2,
            &mut (4095 - work)
        ),
        Err(Error::Limit)
    );
    assert_eq!(
        read_response(&encoded, limits(&encoded), &mut frames, 1, &mut 4096),
        Err(Error::Limit)
    );
    assert_eq!(
        read_response(
            &encoded,
            limits(&encoded),
            &mut Frames::<1>::new(),
            2,
            &mut 4096
        ),
        Err(Error::Limit)
    );
    assert_eq!(
        read_response(&encoded, limits(&encoded), &mut frames, 0, &mut 4096),
        Err(Error::Argument)
    );
}

#[test]
fn response_checks_record_syntax_and_outer_status() {
    let mut frames = Frames::<32>::new();
    for (code, expected) in [
        (1, ResponseError::MalformedRequest),
        (2, ResponseError::InternalError),
        (3, ResponseError::TryLater),
        (5, ResponseError::SignatureRequired),
        (6, ResponseError::Unauthorized),
    ] {
        let der = [0x30, 3, 0x0a, 1, code];
        assert_eq!(
            read_response(&der, limits(&der), &mut frames, 1, &mut 64),
            Ok(Response::Unsuccessful(expected))
        );
    }
    let good = response(&[&single(1, &[0x80, 0])]);
    assert_eq!(
        read_response(
            &good[..good.len() - 1],
            limits(&good),
            &mut frames,
            1,
            &mut 4096
        ),
        Err(Error::Truncated)
    );
    for length in 0..good.len() - 1 {
        assert!(read_response(&good[..length], limits(&good), &mut frames, 1, &mut 4096).is_err());
    }
    for malformed in [
        response(&[]),
        response(&[&single(1, &[0x80, 1, 0])]),
        [good, vec![0]].concat(),
    ] {
        assert_eq!(
            read_response(&malformed, limits(&malformed), &mut frames, 1, &mut 4096),
            Err(Error::Invalid)
        );
    }
}

#[test]
#[ignore = "requires the checked-out OCSP corpora"]
fn ocsp_native_der_corpora() {
    let root = PathBuf::from(env::var_os("TINY_CRYPTO_VECTOR_ROOT").unwrap()).join("x509/ocsp");
    let mut frames = Frames::<32>::new();
    for (name, count) in [
        ("sd33/card01_response.der", 5),
        ("sd33/card02_response.der", 5),
        ("sd33/card03_response.der", 9),
        ("sd33/card04_response.der", 5),
        ("sd33/card10_response.der", 5),
        ("icam/card43_delegate_nocheck.der", 1),
        ("icam/card43_issuer_by_key.der", 1),
        ("icam/card44_delegate.der", 1),
        ("icam/card44_delegate_no_certs.der", 1),
        ("icam/content_signer_good.der", 1),
        ("icam/content_signer_revoked.der", 1),
        ("icam/content_signer_unknown.der", 1),
        ("local/good_no_next_update.der", 1),
        ("local/revoked_key_compromise.der", 1),
    ] {
        let bytes = fs::read(root.join(name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        let parsed = read_response(&bytes, limits(&bytes), &mut frames, 16, &mut 100_000)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let Response::Basic(basic) = parsed else {
            panic!("{name}: expected signed response")
        };
        assert_eq!(basic.response_count, count, "{name}");
        assert!(inside(&bytes, basic.signed_bytes), "{name}");
        assert!(inside(basic.signed_bytes, basic.responses), "{name}");
        assert!(inside(&bytes, basic.signature), "{name}");
        if name == "icam/card43_issuer_by_key.der" {
            assert!(matches!(basic.responder, ResponderId::ByKey(_)), "{name}");
        }
        if name.ends_with("no_certs.der") {
            assert_eq!(basic.certificates, None, "{name}");
        }
    }
}
