// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_capability = "x509-crl-read", tc_capability = "x509-crl-extensions"))]

#[cfg(tc_capability = "x509-crl-read")]
use std::{
    env, fs,
    path::{Path, PathBuf},
};
#[cfg(tc_capability = "x509-crl-read")]
use tiny_crypto_rust::x509::read_revocation_list;
use tiny_crypto_rust::{
    tlv::{Frames, Limits},
    Error,
};

// Version 1, CN=X, thisUpdate 2024-01-01, no optional fields. The last
// octet is an arbitrary signature payload for the structural reader.
#[cfg(tc_capability = "x509-crl-read")]
const CRL: &[u8] = b"\x30\x41\x30\x2c\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00\
                     \x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01X\x17\x0d240101000000Z\
                     \x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00\x03\x02\x00\x05";

fn limits(input: &[u8]) -> Limits {
    Limits {
        max_input: input.len(),
        max_value: input.len(),
        max_elements: input.len() / 2 + 1,
        max_depth: 32,
    }
}

#[test]
#[cfg(tc_capability = "x509-crl-read")]
fn crl_borrows_the_original_fields_and_charges_work() {
    let mut frames = Frames::<32>::new();
    let mut work = 4096;
    let read = read_revocation_list(CRL, limits(CRL), &mut frames, &mut work).unwrap();
    let used = 4096 - work;
    assert_eq!(read.encoded().as_ptr(), CRL.as_ptr());
    assert_eq!(read.signed_bytes().as_ptr(), CRL[2..].as_ptr());
    assert_eq!(read.issuer().as_ptr(), CRL[19..].as_ptr());
    assert_eq!(read.this_update().date(), (2024, 1, 1));
    assert_eq!(read.signature(), &[5]);
    assert_eq!(
        read.signature_algorithm().oid,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]
    );
    assert_eq!(read.version(), 1);
    assert_eq!(read.next_update(), None);
    assert_eq!(read.revoked_certificates(), None);
    assert_eq!(read.extensions(), None);
    let mut exact = used;
    assert_eq!(
        read_revocation_list(CRL, limits(CRL), &mut frames, &mut exact),
        Ok(read)
    );
    assert_eq!(exact, 0);
    assert_eq!(
        read_revocation_list(CRL, limits(CRL), &mut frames, &mut (used - 1)),
        Err(Error::Limit)
    );
    assert_eq!(
        read_revocation_list(&CRL[..CRL.len() - 1], limits(CRL), &mut frames, &mut 4096),
        Err(Error::Truncated)
    );
    for cut in 0..CRL.len() - 1 {
        assert!(read_revocation_list(&CRL[..cut], limits(CRL), &mut frames, &mut 4096).is_err());
    }
}

#[cfg(tc_capability = "x509-crl-read")]
fn crl_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            crl_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "crl") {
            files.push(path);
        }
    }
}

#[test]
#[cfg(tc_capability = "x509-crl-read")]
#[ignore = "requires the checked-out CRL corpora"]
fn crl_native_der_corpora() {
    let root = PathBuf::from(env::var_os("TINY_CRYPTO_VECTOR_ROOT").unwrap()).join("x509");
    let mut frames = Frames::<32>::new();
    let mut check = |path: &Path, valid| {
        let input = fs::read(path).unwrap();
        let mut work = (input.len() * 32).max(10_000_000);
        let result = read_revocation_list(&input, limits(&input), &mut frames, &mut work);
        if valid {
            let crl = result.unwrap_or_else(|error| panic!("{}: {error:?}", path.display()));
            assert_eq!(crl.encoded().as_ptr(), input.as_ptr());
            #[cfg(tc_capability = "x509-crl-extensions")]
            tiny_crypto_rust::x509::read_crl_extensions(
                crl.extensions(),
                limits(&input),
                &mut frames,
                &mut tiny_crypto_rust::x509::OidWorkspace::<256>::new(),
                &mut work,
            )
            .unwrap_or_else(|error| panic!("{} extensions: {error:?}", path.display()));
        } else {
            assert_eq!(result, Err(Error::Invalid), "{}", path.display());
        }
    };
    for (directory, count) in [
        ("nist/pkits/crls", 173),
        ("nist/x509tests_2001", 199),
        ("icam/ca/crls", 55),
        ("fpki", 1),
        ("crl/sd33", 3),
    ] {
        let mut files = Vec::new();
        crl_files(&root.join(directory), &mut files);
        assert_eq!(files.len(), count, "{directory}");
        for path in files {
            let valid = path != root.join("nist/pkits/crls/BadCRLSignatureCACRL.crl");
            check(&path, valid);
        }
    }
    for (file, valid) in [
        ("crl_v2_bad_signature.der", true),
        ("crl_v2_empty.der", true),
        ("crl_v2_signature_from_other_issuer.der", false),
        ("crl_v2_ten_entries_all_reasons.der", true),
    ] {
        check(&root.join("synthetic/crls").join(file), valid);
    }
}

#[test]
#[cfg(tc_capability = "x509-crl-extensions")]
fn crl_extension_decode_checks_syntax_and_duplicates() {
    use tiny_crypto_rust::x509::{
        read_crl_extensions, CrlExtension, DistributionScope, OidWorkspace,
    };

    let number = b"\x30\x0c\x30\x0a\x06\x03\x55\x1d\x14\x04\x03\x02\x01\x04";
    let distribution =
        b"\x30\x11\x30\x0f\x06\x03\x55\x1d\x1c\x01\x01\xff\x04\x05\x30\x03\x81\x01\xff";
    let unknown = b"\x30\x0d\x30\x0b\x06\x02\x2a\x03\x01\x01\xff\x04\x02\x05\x00";
    let mut frames = Frames::<8>::new();
    let mut oids = OidWorkspace::<4>::new();
    assert_eq!(
        read_crl_extensions(
            Some(&number[..number.len() - 1]),
            limits(number),
            &mut frames,
            &mut oids,
            &mut 1024,
        ),
        Err(Error::Truncated)
    );
    let extensions = read_crl_extensions(
        Some(number),
        limits(number),
        &mut frames,
        &mut oids,
        &mut 1024,
    )
    .unwrap();
    assert_eq!(extensions.number, Some(&number[13..]));
    assert_eq!(extensions.number.unwrap().as_ptr(), number[13..].as_ptr());
    assert!(!extensions.is_critical(CrlExtension::Number));
    assert_eq!(
        read_crl_extensions(
            Some(number),
            limits(number),
            &mut frames,
            &mut OidWorkspace::<0>::new(),
            &mut 1024
        ),
        Err(Error::Limit)
    );

    let extensions = read_crl_extensions(
        Some(distribution),
        limits(distribution),
        &mut frames,
        &mut oids,
        &mut 1024,
    )
    .unwrap();
    assert!(extensions.is_critical(CrlExtension::IssuingDistributionPoint));
    let point = extensions.issuing_distribution_point.unwrap();
    assert_eq!(point.scope, DistributionScope::EndEntity);
    assert_eq!(point.encoded.as_ptr(), distribution[14..].as_ptr());
    assert_eq!(point.name, None);

    let extensions = read_crl_extensions(
        Some(unknown),
        limits(unknown),
        &mut frames,
        &mut oids,
        &mut 1024,
    )
    .unwrap();
    assert_eq!(extensions.unknown_critical_oid, Some(&unknown[6..8]));

    let duplicate = [&[0x30, 0x18], &number[2..], &number[2..]].concat();
    assert_eq!(
        read_crl_extensions(
            Some(&duplicate),
            limits(&duplicate),
            &mut frames,
            &mut oids,
            &mut 1024
        ),
        Err(Error::Invalid)
    );
    assert!(
        read_crl_extensions(None, limits(&[]), &mut frames, &mut oids, &mut 1024)
            .unwrap()
            .number
            .is_none()
    );
}
