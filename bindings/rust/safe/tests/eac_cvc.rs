// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(any(
    tc_capability = "eac-cvc-read",
    tc_capability = "eac-cvc-public-key",
    tc_capability = "eac-cvc-extensions"
))]
fn limits(input: &[u8], elements: usize, depth: usize) -> tiny_crypto_rust::tlv::Limits {
    tiny_crypto_rust::tlv::Limits {
        max_input: input.len(),
        max_value: input.len(),
        max_elements: elements,
        max_depth: depth,
    }
}

#[cfg(any(tc_capability = "eac-cvc-read", tc_capability = "eac-cvc-public-key"))]
fn fixture(relative: &str) -> Vec<u8> {
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let path = std::path::PathBuf::from(root)
        .join("eac/cvc")
        .join(relative);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[cfg(tc_capability = "eac-cvc-public-key")]
#[test]
fn standalone_key_reads_native_key_limits_vector() {
    use tiny_crypto_rust::{
        eac_cvc::{Key, PublicKey, RsaPadding},
        Error,
    };

    // The key_limits vector in the native munit suite.
    let input = [
        0x7f, 0x49, 19, 6, 10, 4, 0, 0x7f, 0, 7, 2, 2, 2, 1, 1, 0x81, 2, 0x0c, 0xa1, 0x82, 1, 17,
    ];
    let bounds = limits(&input, 4, 1);
    let key = PublicKey::read(&input, bounds).unwrap();
    assert_eq!(key.hash_bits, 160);
    assert_eq!(
        key.key,
        Key::Rsa {
            padding: RsaPadding::Pkcs1v15,
            modulus: &input[17..19],
            exponent: &input[21..]
        }
    );
    for prefix in 0..input.len() {
        assert_eq!(
            PublicKey::read(&input[..prefix], bounds),
            Err(Error::Invalid)
        );
    }
    assert_eq!(
        PublicKey::read(&input, limits(&input, 3, 1)),
        Err(Error::Limit)
    );
}

#[cfg(tc_capability = "eac-cvc-read")]
#[test]
#[ignore = "requires the checked-out EAC corpus"]
fn certificate_reads_native_corpus_cases() {
    use tiny_crypto_rust::{
        eac_cvc::{Certificate, Key, Role},
        tlv::Frames,
        Error,
    };

    let root = fixture("generated/certs/BP256_cvca.cvcert");
    let mut frames = Frames::<8>::new();
    let cert = Certificate::read(&root, limits(&root, 100, 8), &mut frames).unwrap();
    assert_eq!(cert.encoded, root);
    assert_eq!(cert.role, Role::CertificationAuthority);
    assert_eq!(cert.issuer, cert.holder);
    assert!(
        matches!(cert.public_key.key, Key::Ec { domain: Some(domain), .. } if domain.prime.len() == 32)
    );
    assert_eq!(&cert.signed_data[..2], &[0x7f, 0x4e]);
    assert_eq!(cert.signature.len(), 64);
    assert_eq!(
        Certificate::read(&root, limits(&root, 100, 8), &mut Frames::<1>::new()),
        Err(Error::Limit)
    );
    for prefix in 0..root.len() {
        assert_eq!(
            Certificate::read(&root[..prefix], limits(&root, 100, 8), &mut frames),
            Err(Error::Invalid)
        );
    }

    let unsupported = fixture("generated/certs/BP256_terminal_profile_id_1.cvcert");
    assert_eq!(
        Certificate::read(&unsupported, limits(&unsupported, 100, 8), &mut frames),
        Err(Error::Unsupported)
    );
    let malformed = fixture("generated/malformed/signature_short.cvcert");
    let cert_with_short_signature =
        Certificate::read(&malformed, limits(&malformed, 100, 8), &mut frames).unwrap();
    assert!(cert_with_short_signature.signature.len() < cert.signature.len());

    #[cfg(tc_capability = "eac-cvc-check-encoding")]
    {
        use tiny_crypto_rust::eac_cvc::check_encoding;
        let Key::Ec {
            domain: Some(domain),
            ..
        } = cert.public_key.key
        else {
            panic!("missing explicit domain")
        };
        assert_eq!(
            check_encoding(&cert.public_key, cert.signature, &cert.public_key, None),
            Ok(())
        );
        assert_eq!(
            check_encoding(
                &cert_with_short_signature.public_key,
                cert_with_short_signature.signature,
                &cert.public_key,
                Some(&domain)
            ),
            Err(Error::Invalid)
        );
    }
}

#[cfg(tc_capability = "eac-cvc-public-key")]
#[test]
#[ignore = "requires the checked-out EAC corpus"]
fn standalone_key_reads_native_corpus_cases() {
    use tiny_crypto_rust::{
        eac_cvc::{EcUsage, Key, PublicKey},
        Error,
    };
    let key = fixture("eid_testbeds/public_keys/TERM_SECTOR2.x509.cv");
    let key = PublicKey::read(&key, limits(&key, 100, 8)).unwrap();
    assert!(matches!(
        key.key,
        Key::Ec {
            usage: EcUsage::KeyAgreement,
            domain: Some(_),
            ..
        }
    ));
    let wrong_oid = fixture("generated/public_keys/XXCVRPSS256.x509.cv");
    assert_eq!(
        PublicKey::read(&wrong_oid, limits(&wrong_oid, 100, 8)),
        Err(Error::Unsupported)
    );
}

#[cfg(tc_capability = "eac-cvc-extensions")]
#[test]
fn iterates_native_extension_limits_vector() {
    use tiny_crypto_rust::{
        eac_cvc::{Extension, Extensions},
        Error,
    };

    // The extension_limits vector in the native munit suite.
    let input = [0x65, 9, 0x73, 7, 6, 2, 0x2a, 3, 0x80, 1, 42];
    let mut extensions = Extensions::new(Some(&input), limits(&input, 3, 3)).unwrap();
    assert_eq!(
        extensions.next(),
        Some(Ok(Extension {
            oid: &input[6..8],
            fields: &input[8..]
        }))
    );
    assert_eq!(extensions.next(), None);
    let mut short = Extensions::new(Some(&input), limits(&input, 2, 3)).unwrap();
    assert_eq!(short.next(), Some(Err(Error::Limit)));
    assert_eq!(short.next(), None);
    assert_eq!(
        Extensions::new(None, limits(&[], 0, 0)).unwrap().next(),
        None
    );
}

#[cfg(tc_capability = "eac-cvc-check-encoding")]
#[test]
fn width_checks_use_issuer_and_inherited_domain() {
    use tiny_crypto_rust::{
        eac_cvc::{check_encoding, EcDomain, EcUsage, Key, PublicKey},
        Error,
    };
    let prime = [0x80; 32];
    let order = [0x80; 48];
    let signature = [1; 96];
    let mut point = [0; 65];
    point[0] = 4;
    let domain = EcDomain {
        prime: &prime,
        a: &[],
        b: &[],
        generator: &[],
        order: &order,
        cofactor: None,
    };
    let subject = PublicKey {
        algorithm_oid: &[],
        hash_bits: 256,
        key: Key::Ec {
            usage: EcUsage::Signature,
            point: &point,
            domain: None,
        },
    };
    let issuer = PublicKey {
        key: Key::Ec {
            usage: EcUsage::Signature,
            point: &point,
            domain: Some(domain),
        },
        ..subject
    };
    assert_eq!(
        check_encoding(&subject, &signature, &issuer, Some(&domain)),
        Ok(())
    );
    assert_eq!(
        check_encoding(&subject, &signature, &issuer, None),
        Err(Error::Argument)
    );
    assert_eq!(
        check_encoding(&subject, &[], &issuer, Some(&domain)),
        Err(Error::Argument)
    );
    assert_eq!(
        check_encoding(&subject, &signature[..95], &issuer, Some(&domain)),
        Err(Error::Invalid)
    );
    let key_agreement = PublicKey {
        key: Key::Ec {
            usage: EcUsage::KeyAgreement,
            point: &point,
            domain: None,
        },
        ..subject
    };
    assert_eq!(
        check_encoding(&key_agreement, &signature, &issuer, Some(&domain)),
        Err(Error::Unsupported)
    );
}
