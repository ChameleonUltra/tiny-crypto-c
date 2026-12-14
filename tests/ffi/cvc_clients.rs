// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::host::{
    ffi::*,
    parse::{Error, ParseLimits},
    piv_cvc::{Certificate, Chain, Curve, Signature, Subject},
    validation::{CardProfile, Revocation, Trust, UtcTime},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub fn check(mode: &str) {
    check_eac(mode == "full");
    let base = PathBuf::from(std::env::var_os("TC_VALIDATION_VECTORS").unwrap());
    let read = |name: &str| fs::read(base.join(name)).unwrap();
    let card = read("piv/cvc/sd33_card01_sm_cvc_7f21.bin");
    let signer = read("piv/vci_trust_anchors/card-2-direct/content-signing-certificate.der");
    let issuer = read("x509/ocsp/sd33/card04_issuer.der");
    let anchors: &[&[u8]] = &[&issuer];
    let mut trust = Trust::new(
        anchors,
        UtcTime {
            year: 2026,
            month: 9,
            day: 29,
            hour: 18,
            minute: 0,
            second: 0,
        },
    );
    let limits = ParseLimits {
        max_input: 4096,
        max_value: 4096,
        max_elements: 256,
        max_depth: 32,
        work: 1_000_000,
    };
    let profile = CardProfile::Piv;
    let uuid: [u8; 16] = crate::decode_hex("44be53852e86434db45eb3e09fcc0dca")
        .try_into()
        .unwrap();
    let chain = Chain {
        card: &card,
        intermediate: None,
        expected_uuid: Some(&uuid),
        curve: Curve::P384,
    };
    if mode != "full" {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(Certificate::read(&card).unwrap_err(), unsupported);
        assert_eq!(
            chain
                .verify_with_validated_signer(&signer, &mut limits.clone())
                .unwrap_err(),
            unsupported
        );
        assert_eq!(
            trust.validate_content_signer(&signer, profile).unwrap_err(),
            unsupported
        );
        assert_eq!(
            chain.validate(&signer, profile, &trust).unwrap_err(),
            unsupported
        );
        return;
    }
    let parsed = Certificate::read(&card).unwrap();
    assert_eq!(parsed.subject, Subject::Card(&uuid));
    assert_eq!(
        parsed.issuer,
        &[0xb6, 0x10, 0x37, 0x92, 0x27, 0x0f, 0xbd, 0x08]
    );
    assert_eq!(parsed.signed_data, &card[5..151]);
    assert_eq!(parsed.curve, Curve::P384);
    assert_eq!(parsed.curve_oid, &card[43..48]);
    assert_eq!(parsed.public_key, &card[50..147]);
    assert_eq!(parsed.signature_algorithm.oid, &card[160..168]);
    assert_eq!(parsed.signature_algorithm.parameters, None);
    assert_eq!(
        parsed.signature,
        Signature::Ecdsa {
            der: &card[171..],
            r: &card[176..224],
            s: &card[227..]
        }
    );
    assert_eq!(
        Certificate::read(&card[..card.len() - 1]).unwrap_err(),
        Error(TC_FFI_INVALID)
    );
    let mut budget = limits;
    assert_eq!(
        chain
            .verify_with_validated_signer(&signer, &mut budget)
            .unwrap(),
        parsed
    );
    assert!(budget.work < limits.work - signer.len());
    budget.work = signer.len() - 1;
    assert_eq!(
        chain
            .verify_with_validated_signer(&signer, &mut budget)
            .unwrap_err(),
        Error(TC_FFI_LIMIT)
    );
    let empty = Chain {
        intermediate: Some(&[]),
        ..chain
    };
    assert_eq!(
        empty
            .verify_with_validated_signer(&signer, &mut limits.clone())
            .unwrap_err(),
        Error(TC_FFI_ARGUMENT)
    );
    let wrong = Chain {
        expected_uuid: Some(&[0; 16]),
        ..chain
    };
    assert_eq!(
        wrong
            .verify_with_validated_signer(&signer, &mut limits.clone())
            .unwrap_err(),
        Error(TC_FFI_INVALID)
    );
    assert_eq!(
        trust.validate_content_signer(&signer, profile).unwrap_err(),
        Error(TC_FFI_UNAVAILABLE)
    );
    assert_eq!(
        chain.validate(&signer, profile, &trust).unwrap_err(),
        Error(TC_FFI_UNAVAILABLE)
    );
    trust.revocation = Revocation::WhenAvailable;
    let report = trust.validate_content_signer(&signer, profile).unwrap();
    assert_eq!(report.anchor_index, Some(0));
    assert!(!report.revocation_checked);
    let accepted = chain.validate(&signer, profile, &trust).unwrap();
    assert_eq!(accepted.certificate, parsed);
    assert!(accepted.remaining < report.remaining);
    assert_eq!(
        wrong.validate(&signer, profile, &trust).unwrap_err(),
        Error(TC_FFI_INVALID)
    );
    trust.work = 1;
    assert_eq!(
        chain.validate(&signer, profile, &trust).unwrap_err(),
        Error(TC_FFI_LIMIT)
    );

    check_chains(&base, limits);
}

fn check_chains(base: &Path, limits: ParseLimits) {
    for name in ["card-2-direct", "card-4-direct", "card-5-direct"] {
        let folder = base.join("piv/vci_trust_anchors").join(name);
        let card = fs::read(folder.join("secure-messaging-cvc-7f21.bin")).unwrap();
        let signer = fs::read(folder.join("content-signing-certificate.der")).unwrap();
        let parsed = Certificate::read(&card).unwrap();
        let chain = Chain {
            card: &card,
            intermediate: None,
            expected_uuid: None,
            curve: parsed.curve,
        };
        assert_eq!(
            chain
                .verify_with_validated_signer(&signer, &mut limits.clone())
                .unwrap(),
            parsed
        );
        let mut altered = card.clone();
        *altered.last_mut().unwrap() ^= 1;
        let damaged = Chain {
            card: &altered,
            ..chain
        };
        assert_eq!(
            damaged
                .verify_with_validated_signer(&signer, &mut limits.clone())
                .unwrap_err(),
            Error(TC_FFI_INVALID)
        );
    }
    // These intermediates fail the subject-key binding despite correctly signed bytes.
    for name in ["card-3-intermediate", "card-16-intermediate"] {
        let folder = base.join("piv/vci_trust_anchors").join(name);
        let intermediate = fs::read(folder.join("intermediate-cvc-7f21.bin")).unwrap();
        let cvc = Certificate::read(&intermediate).unwrap();
        assert!(matches!(cvc.subject, Subject::Intermediate(_)));
        assert!(matches!(cvc.signature, Signature::RsaSha256(_)));
        assert_eq!(cvc.signature_algorithm.parameters, Some(&[5, 0][..]));
        let card = fs::read(folder.join("secure-messaging-cvc-7f21.bin")).unwrap();
        let signer = fs::read(folder.join("content-signing-certificate.der")).unwrap();
        let chain = Chain {
            card: &card,
            intermediate: Some(&intermediate),
            expected_uuid: None,
            curve: Certificate::read(&card).unwrap().curve,
        };
        assert_eq!(
            chain
                .verify_with_validated_signer(&signer, &mut limits.clone())
                .unwrap_err(),
            Error(TC_FFI_INVALID)
        );
    }
}

fn check_eac(full: bool) {
    use crate::host::eac_cvc::{
        extensions, Algorithm, Certificate, Date, PublicKey, Role, TerminalType,
    };
    let input=crate::decode_hex("7f21637f4e5b5f2901004207444530303030317f4913060a04007f0007020202010181020ca18201115f2007444530303030327f4c0e060904007f0007030102015301005f25060204000202095f24060209000100016509730706022a0380012a5f37027878");
    let key = crate::decode_hex("7f4913060a04007f0007020202010181020ca1820111");
    let template = crate::decode_hex("6509730706022a0380012a");
    let limits = ParseLimits {
        max_input: 256,
        max_value: 256,
        max_elements: 64,
        max_depth: 8,
        work: 0,
    };
    let parsed = Certificate::read(&input, limits);
    let issuer = PublicKey::read(&key, limits);
    let items = extensions(Some(&template), limits);
    if !full {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(parsed.err(), Some(unsupported));
        assert_eq!(issuer.err(), Some(unsupported));
        assert_eq!(items.err(), Some(unsupported));
        return;
    }
    let cert = parsed.unwrap();
    let rsa = issuer.unwrap();
    assert!(core::ptr::eq(cert.encoded, &input[..]));
    assert!(core::ptr::eq(cert.signed_data, &input[3..97]));
    assert_eq!(cert.issuer, b"DE00001");
    assert_eq!(cert.holder, b"DE00002");
    assert_eq!(
        cert.effective,
        Date {
            year: 2024,
            month: 2,
            day: 29
        }
    );
    assert_eq!(
        cert.expiration,
        Date {
            year: 2029,
            month: 1,
            day: 1
        }
    );
    assert_eq!(cert.role, Role::Terminal);
    assert_eq!(cert.terminal_type, TerminalType::Inspection);
    assert_eq!(cert.authorization_oid, &[4, 0, 127, 0, 7, 3, 1, 2, 1]);
    assert_eq!(cert.authorization, &[0]);
    assert_eq!(cert.signature, b"xx");
    assert_eq!(cert.public_key, rsa);
    assert_eq!(rsa.algorithm, Algorithm::RsaV15);
    assert_eq!(rsa.hash_bits, 160);
    assert!(core::ptr::eq(rsa.algorithm_oid, &key[5..15]));
    assert!(core::ptr::eq(rsa.modulus.unwrap(), &key[17..19]));
    assert!(core::ptr::eq(rsa.exponent.unwrap(), &key[21..]));
    assert!(!rsa.has_domain);
    assert_eq!(rsa.point, None);
    assert_eq!(cert.check_encoding(&rsa, None), Ok(()));
    let invalid = Error(TC_FFI_INVALID);
    let mut short = input.clone();
    short[2] -= 1;
    short[99] = 1;
    short.pop();
    let truncated_signature = Certificate::read(&short, limits).unwrap();
    assert_eq!(truncated_signature.check_encoding(&rsa, None), Err(invalid));
    assert_eq!(
        Certificate::read(&input[..101], limits).err(),
        Some(invalid)
    );
    assert_eq!(PublicKey::read(&key[..21], limits).err(), Some(invalid));
    let fields = items.unwrap();
    assert_eq!(fields.len(), 1);
    assert!(core::ptr::eq(fields[0].oid, &template[6..8]));
    assert!(core::ptr::eq(fields[0].fields, &template[8..]));
    assert_eq!(cert.extension_template, Some(&template[..]));
    assert_eq!(extensions(cert.extension_template, limits).unwrap(), fields);
    assert!(extensions(None, limits).unwrap().is_empty());
    let bound = ParseLimits {
        max_elements: 2,
        ..limits
    };
    assert_eq!(extensions(Some(&template), bound), Err(Error(TC_FFI_LIMIT)));
    assert_eq!(
        Certificate::read(&input, bound).err(),
        Some(Error(TC_FFI_LIMIT))
    );
    assert_eq!(
        PublicKey::read(&key, bound).err(),
        Some(Error(TC_FFI_LIMIT))
    );

    let base = PathBuf::from(std::env::var_os("TC_VALIDATION_VECTORS").unwrap())
        .join("eac/cvc/generated/certs");
    let root = fs::read(base.join("BP256_cvca.cvcert")).unwrap();
    let child = fs::read(base.join("BP256_dv.cvcert")).unwrap();
    let bounds = ParseLimits {
        max_input: 4096,
        max_value: 4096,
        max_elements: 100,
        ..limits
    };
    let authority = Certificate::read(&root, bounds).unwrap();
    let verifier = Certificate::read(&child, bounds).unwrap();
    let ec = &authority.public_key;
    assert_eq!(ec.algorithm, Algorithm::Ecdsa);
    assert!(ec.has_domain);
    assert!(ec.modulus.is_none());
    for field in [ec.prime, ec.a, ec.b, ec.order] {
        assert_eq!(field.unwrap().len(), 32);
    }
    assert_eq!(ec.cofactor, Some(&[1][..]));
    assert_eq!(ec.generator.unwrap().len(), 65);
    assert_eq!(ec.point.unwrap().len(), 65);
    assert_eq!(authority.check_encoding(ec, None), Ok(()));
    assert!(!verifier.public_key.has_domain);
    assert_eq!(verifier.public_key.prime, None);
    assert_eq!(
        verifier.check_encoding(ec, None),
        Err(Error(TC_FFI_ARGUMENT))
    );
    assert_eq!(verifier.check_encoding(ec, ec.prime), Ok(()));
    assert_eq!(verifier.check_encoding(ec, Some(&[1])), Err(invalid));
}
