// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    decode_hex,
    ffi::{TC_FFI_INVALID, TC_FFI_LIMIT, TC_FFI_UNSUPPORTED},
    x509_extensions::*,
};

const LIMITS: ParseLimits = ParseLimits {
    max_input: 64,
    max_value: 64,
    max_elements: 16,
    max_depth: 8,
    work: 0,
};

pub fn check(mode: &str) {
    check_trust_anchors(mode);
    check_ocsp(mode);
    check_crl(mode);
    check_lists(mode);
    let basic = decode_hex("30060101ff020100");
    let bits = decode_hex("03020106");
    let ski = decode_hex("0403aabbcc");
    let aki = decode_hex("30058003aabbcc");
    let eku = decode_hex("300f06082b0601050507030106032a0304");
    let policy = decode_hex("3003800100");
    let names = decode_hex("300fa00d300b82092e746573742e6f7267");
    if !matches!(mode, "card" | "full") {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(basic_constraints(&basic, LIMITS), Err(unsupported));
        assert_eq!(key_usage(&bits, LIMITS), Err(unsupported));
        assert_eq!(subject_key_identifier(&ski, LIMITS), Err(unsupported));
        assert_eq!(authority_key_identifier(&aki, LIMITS), Err(unsupported));
        assert_eq!(extended_key_usage(&eku, LIMITS), Err(unsupported));
        assert_eq!(policy_constraints(&policy, LIMITS), Err(unsupported));
        assert_eq!(name_constraints(&names, LIMITS), Err(unsupported));
        return;
    }
    let invalid = Error(TC_FFI_INVALID);
    let ca = basic_constraints(&basic, LIMITS).unwrap();
    assert!(ca.ca);
    assert_eq!(ca.path_length, Some(0));
    let leaf = basic_constraints(&[0x30, 0], LIMITS).unwrap();
    assert!(!leaf.ca);
    assert_eq!(leaf.path_length, None);
    assert_eq!(basic_constraints(&[0x30, 3, 2, 1, 0], LIMITS), Err(invalid));

    let usage = key_usage(&bits, LIMITS).unwrap();
    assert_eq!(usage.bits(), 96);
    assert!(usage.contains(KeyPurpose::CertificateSigning));
    assert!(usage.contains(KeyPurpose::CrlSigning));
    assert!(!usage.contains(KeyPurpose::KeyAgreement));
    assert_eq!(key_usage(&[3, 2, 0, 0x80], LIMITS), Err(invalid));

    let subject = subject_key_identifier(&ski, LIMITS).unwrap();
    assert_eq!(subject.as_ptr(), ski[2..].as_ptr());
    assert_eq!(subject, &[0xaa, 0xbb, 0xcc]);
    assert_eq!(subject_key_identifier(&ski[..2], LIMITS), Err(invalid));
    let authority = authority_key_identifier(&aki, LIMITS).unwrap();
    assert_eq!(authority.key_identifier, Some(subject));
    assert_eq!(
        authority.key_identifier.unwrap().as_ptr(),
        aki[4..].as_ptr()
    );
    assert_eq!(authority.certificate, None);
    let issuer = decode_hex("3008a1038201618201ff");
    let issuer_only = authority_key_identifier(&issuer, LIMITS).unwrap();
    assert_eq!(issuer_only.key_identifier, None);
    let certificate = issuer_only.certificate.unwrap();
    assert_eq!(certificate.issuer_names, &[0x82, 1, b'a']);
    assert_eq!(certificate.serial, &[0xff]);
    assert!(certificate.serial_negative);
    assert_eq!(
        authority_key_identifier(&decode_hex("3005a103820161"), LIMITS),
        Err(invalid)
    );

    let constraints = policy_constraints(&policy, LIMITS).unwrap();
    assert_eq!(constraints.require_explicit_policy, Some(0));
    assert_eq!(constraints.inhibit_policy_mapping, None);
    let mapping = policy_constraints(&[0x30, 3, 0x81, 1, 2], LIMITS).unwrap();
    assert_eq!(mapping.require_explicit_policy, None);
    assert_eq!(mapping.inhibit_policy_mapping, Some(2));
    assert_eq!(policy_constraints(&[0x30, 0], LIMITS), Err(invalid));

    let ranges = name_constraints(&names, LIMITS).unwrap();
    assert_eq!(ranges.permitted, Some(&names[4..]));
    assert_eq!(ranges.excluded, None);
    let mut excluded = names;
    excluded[2] = 0xa1;
    let blocked = name_constraints(&excluded, LIMITS).unwrap();
    assert_eq!(blocked.permitted, None);
    assert_eq!(blocked.excluded, Some(&excluded[4..]));
    assert_eq!(name_constraints(&[0x30, 2, 0xa0, 0], LIMITS), Err(invalid));

    let purposes = extended_key_usage(&eku, LIMITS).unwrap();
    assert_eq!(purposes, [&eku[4..12], &eku[14..]]);
    assert_eq!(purposes[1].as_ptr(), eku[14..].as_ptr());
    assert_eq!(extended_key_usage(&[0x30, 0], LIMITS), Err(invalid));
    let small = ParseLimits {
        max_elements: 1,
        ..LIMITS
    };
    assert_eq!(extended_key_usage(&eku, small), Err(Error(TC_FFI_LIMIT)));

    // A long list exercises DER long-form length, outside any fixed slot count.
    let mut long = vec![0x30, 0x82, 2, 0];
    for i in 0..128 {
        long.extend_from_slice(&[6, 2, 42, i]);
    }
    let large = ParseLimits {
        max_input: 516,
        max_value: 512,
        max_elements: 129,
        ..LIMITS
    };
    let all = extended_key_usage(&long, large).unwrap();
    assert_eq!(all.len(), 128);
    for (index, oid) in all.iter().enumerate() {
        assert_eq!(*oid, &[42, index as u8]);
    }
}

fn check_lists(mode: &str) {
    let name = decode_hex("300c310a300806035504030c0141");
    let ext = decode_hex("3011300f0603551d130101ff040530030101ff");
    let policy = decode_hex("300f300d06022a033007300506012a0500");
    let mapping = decode_hex("300a300806022a0306022a04");
    let names = decode_hex("30088206612e74657374");
    let subtrees = decode_hex("300b82092e746573742e6f7267");
    if !matches!(mode, "card" | "full") {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(rdns(&name, LIMITS), Err(unsupported));
        assert_eq!(attributes(&name[4..], LIMITS), Err(unsupported));
        assert_eq!(extensions(Some(&ext), LIMITS), Err(unsupported));
        assert_eq!(policies(&policy, LIMITS), Err(unsupported));
        assert_eq!(
            policy_qualifiers(Some(&policy[8..]), LIMITS),
            Err(unsupported)
        );
        assert_eq!(policy_mappings(&mapping, LIMITS), Err(unsupported));
        assert_eq!(general_names(&names, LIMITS), Err(unsupported));
        assert_eq!(
            general_names_contents(&names[2..], LIMITS),
            Err(unsupported)
        );
        assert_eq!(general_subtrees(&subtrees, LIMITS), Err(unsupported));
        return;
    }

    let sequence = rdns(&name, LIMITS).unwrap();
    assert_eq!(sequence.len(), 1);
    assert_eq!(sequence[0].contents(), &name[4..]);
    let attrs = sequence[0].attributes(LIMITS).unwrap();
    assert_eq!(attrs.len(), 1);
    assert_eq!(attrs[0].encoded, &name[4..]);
    assert_eq!(attrs[0].oid, &[0x55, 4, 3]);
    assert_eq!(attrs[0].value, b"\x0c\x01A");
    assert_eq!(attrs[0].value.as_ptr(), name[11..].as_ptr());

    assert!(extensions(None, LIMITS).unwrap().is_empty());
    let entries = extensions(Some(&ext), LIMITS).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].critical);
    assert_eq!(entries[0].oid, &[0x55, 0x1d, 0x13]);
    assert!(basic_constraints(entries[0].value, LIMITS).unwrap().ca);
    assert_eq!(entries[0].value.as_ptr(), ext[14..].as_ptr());
    let invalid = Error(TC_FFI_INVALID);
    let late = decode_hex("300c300806022a03040230003000");
    assert_eq!(extensions(Some(&late), LIMITS), Err(invalid));
    assert_eq!(extensions(Some(&[0x30, 0]), LIMITS), Err(invalid));

    let values = policies(&policy, LIMITS).unwrap();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].oid, &[0x2a, 3]);
    assert_eq!(values[0].qualifiers, Some(&policy[8..]));
    let qualifiers = policy_qualifiers(values[0].qualifiers, LIMITS).unwrap();
    assert_eq!(qualifiers.len(), 1);
    assert_eq!(qualifiers[0].oid, &[42]);
    assert_eq!(qualifiers[0].value, &[5, 0]);
    let plain = decode_hex("3006300406022a03");
    assert_eq!(policies(&plain, LIMITS).unwrap()[0].qualifiers, None);
    assert!(policy_qualifiers(None, LIMITS).unwrap().is_empty());
    let duplicate = decode_hex("300c300406022a03300406022a03");
    assert_eq!(policies(&duplicate, LIMITS), Err(invalid));

    let pairs = policy_mappings(&mapping, LIMITS).unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].issuer_policy, &[42, 3]);
    assert_eq!(pairs[0].subject_policy, &[42, 4]);

    let dns = general_names(&names, LIMITS).unwrap();
    assert_eq!(dns.len(), 1);
    assert_eq!(dns[0].encoded.as_ptr(), names[2..].as_ptr());
    assert_eq!(dns[0].value.kind, GeneralNameKind::DnsName);
    assert_eq!(dns[0].value.contents, b"a.test");
    assert_eq!(general_names_contents(&names[2..], LIMITS).unwrap(), dns);
    assert!(general_names_contents(&[], LIMITS).unwrap().is_empty());
    assert_eq!(
        general_names(&decode_hex("300782016187020102"), LIMITS),
        Err(invalid)
    );

    let paths = general_subtrees(&subtrees, LIMITS).unwrap();
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].encoded_base, &subtrees[2..]);
    assert_eq!(paths[0].value.base.kind, GeneralNameKind::DnsName);
    assert_eq!(paths[0].value.base.contents, b".test.org");
    assert_eq!(paths[0].value.minimum, 0);
    assert_eq!(paths[0].value.maximum, None);
    let bounded = decode_hex("3006820161810103");
    assert_eq!(
        general_subtrees(&bounded, LIMITS).unwrap()[0].value.maximum,
        Some(3)
    );

    let tight = ParseLimits {
        max_elements: 1,
        ..LIMITS
    };
    assert_eq!(policy_mappings(&mapping, tight), Err(Error(TC_FFI_LIMIT)));
    let tiny = ParseLimits {
        max_input: 3,
        ..LIMITS
    };
    assert_eq!(rdns(&name, tiny), Err(Error(TC_FFI_LIMIT)));

    // Only one row fits. Discard the layout on failure, even when the
    // first name was valid. The safe reader returns the complete list.
    let two = decode_hex("3006820161820162");
    let mut row = [usize::MAX; 1 + super::ffi::TC_FFI_X509_ROW_ENTRIES as usize];
    // SAFETY: The encoded field and output row are disjoint. GeneralNames needs no scratch.
    let status = unsafe {
        super::ffi::TC_FFI_x509_list_read(
            super::ffi::TC_FFI_X509_LIST_GENERAL_NAMES,
            super::parse::span(&two),
            LIMITS.native(),
            core::ptr::null(),
            row.as_mut_ptr(),
            row.len(),
        )
    };
    assert_eq!(status, TC_FFI_LIMIT);
    assert_eq!(general_names(&two, tight), Err(Error(TC_FFI_LIMIT)));
    let complete = general_names(&two, LIMITS).unwrap();
    assert_eq!(complete.len(), 2);
    assert_eq!(complete[1].value.contents, b"b");
}

fn check_crl(mode: &str) {
    use super::x509_crl::{
        read_crl_extensions, read_revocation_list, CrlExtension, DistributionScope,
    };
    let der=decode_hex("30753069020101300406022a03300c310a300806035504030c0141170d3236303130313030303030305a170d3236303230313030303030305a30143012020101170d3236303130313030303030305aa01c301a300a0603551d140403020107300c0603551d2304053003800142300406022a0303020007");
    let raw = &der[81..109];
    let budget = ParseLimits {
        max_input: 256,
        max_value: 256,
        max_elements: 128,
        max_depth: 16,
        work: 10_000,
    };
    let mut limits = budget;
    let parsed = read_revocation_list(&der, &mut limits);
    if !matches!(mode, "card" | "full") {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(parsed.err(), Some(unsupported));
        assert_eq!(
            read_crl_extensions(Some(raw), &mut limits).err(),
            Some(unsupported)
        );
        assert_eq!(limits.work, budget.work);
        return;
    }
    let list = parsed.unwrap();
    assert_eq!(list.version, 2);
    assert!(core::ptr::eq(list.encoded, &der[..]));
    assert!(core::ptr::eq(list.signed_bytes, &der[2..109]));
    assert!(core::ptr::eq(list.issuer, &der[13..27]));
    assert!(core::ptr::eq(
        list.revoked_certificates.unwrap(),
        &der[57..79]
    ));
    assert!(core::ptr::eq(list.extensions.unwrap(), raw));
    assert_eq!(list.signature_algorithm.oid, &[42, 3]);
    assert_eq!(list.signature_algorithm.parameters, None);
    assert_eq!(list.signature, &[7]);
    assert_eq!(list.this_update.fields(), [2026, 1, 1, 0, 0, 0]);
    assert_eq!(list.next_update.unwrap().fields(), [2026, 2, 1, 0, 0, 0]);
    let after_read = limits.work;
    assert!(after_read < budget.work);
    let values = read_crl_extensions(list.extensions, &mut limits).unwrap();
    assert!(limits.work < after_read);
    assert!(values.present.contains(CrlExtension::Number));
    assert!(values
        .present
        .contains(CrlExtension::AuthorityKeyIdentifier));
    assert!(!values.present.contains(CrlExtension::DeltaIndicator));
    assert_eq!(values.critical.bits(), 0);
    assert!(core::ptr::eq(values.number.unwrap(), &der[94..95]));
    let authority = values.authority_key_identifier.unwrap();
    assert!(core::ptr::eq(
        authority.key_identifier.unwrap(),
        &der[108..109]
    ));
    assert_eq!(authority.certificate, None);
    assert!(values.base_number.is_none());
    assert!(values.issuing_distribution_point.is_none());
    assert!(values.freshest.is_none());
    assert!(values.issuer_alternative_names.is_none());
    assert!(values.unknown_critical_oid.is_none());

    let v1=decode_hex("3041302c300d06092a864886f70d01010b0500300c310a300806035504030c0158170d3234303130313030303030305a300d06092a864886f70d01010b050003020005");
    let empty = read_revocation_list(&v1, &mut limits).unwrap();
    assert_eq!(empty.version, 1);
    assert_eq!(empty.signature_algorithm.parameters, Some(&[5, 0][..]));
    assert!(empty.next_update.is_none());
    assert!(empty.revoked_certificates.is_none());
    assert!(empty.extensions.is_none());
    let none = read_crl_extensions(empty.extensions, &mut limits).unwrap();
    assert_eq!(none.present.bits(), 0);
    assert!(none.number.is_none());
    assert!(none.authority_key_identifier.is_none());

    let idp = decode_hex("3011300f0603551d1c0101ff040530038101ff");
    let scope = read_crl_extensions(Some(&idp), &mut limits).unwrap();
    assert!(scope
        .critical
        .contains(CrlExtension::IssuingDistributionPoint));
    let point = scope.issuing_distribution_point.unwrap();
    assert!(core::ptr::eq(point.encoded, &idp[14..]));
    assert_eq!(point.scope, DistributionScope::EndEntity);
    assert!(point.name.is_none());
    assert_eq!(point.reasons, None);
    assert!(!point.indirect);
    let named =
        decode_hex("3021301f0603551d1c0101ff04153013a00aa0088206612e74657374830206408401ff");
    let scoped = read_crl_extensions(Some(&named), &mut limits).unwrap();
    let point = scoped.issuing_distribution_point.unwrap();
    assert_eq!(point.scope, DistributionScope::Any);
    assert_eq!(point.reasons, Some(2));
    assert!(point.indirect);
    let name = point.name.unwrap();
    assert!(!name.relative);
    assert_eq!(name.encoded, &named[18..28]);
    assert_eq!(name.contents, &named[20..28]);
    let unknown = decode_hex("300d300b06022a030101ff04020500");
    let other = read_crl_extensions(Some(&unknown), &mut limits).unwrap();
    assert_eq!(other.unknown_critical_oid, Some(&unknown[6..8]));
    let invalid = Error(TC_FFI_INVALID);
    let duplicate = [&[0x30, 0x18][..], &raw[2..14], &raw[2..14]].concat();
    assert_eq!(
        read_crl_extensions(Some(&duplicate), &mut limits).err(),
        Some(invalid)
    );
    assert_eq!(
        read_revocation_list(&der[..der.len() - 1], &mut limits).err(),
        Some(Error(super::ffi::TC_FFI_MORE))
    );
    let exhausted = Error(TC_FFI_LIMIT);
    limits.work = 0;
    assert_eq!(
        read_revocation_list(&der, &mut limits).err(),
        Some(exhausted)
    );
    assert_eq!(
        read_crl_extensions(Some(raw), &mut limits).err(),
        Some(exhausted)
    );
}

fn check_ocsp(mode: &str) {
    use super::ffi::{TC_FFI_ARGUMENT, TC_FFI_MORE};
    use super::x509_ocsp::{
        read_response, CertId, IssuerHashes, Request, ResponderId, Response, ResponseError,
    };

    let request = Request {
        cert_id: CertId {
            issuer: IssuerHashes::Sha256 {
                name: &[0x11; 32],
                key: &[0x22; 32],
            },
            serial: &[7],
        },
        nonce: &[],
    };
    let mut limits = ParseLimits {
        max_input: 1024,
        max_value: 1024,
        max_elements: 128,
        max_depth: 16,
        work: 10_000,
    };
    let mut output = [0xa5; 128];
    let retry = decode_hex("30030a0103");
    if mode != "full" {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(request.encoded_size(), Err(unsupported));
        assert_eq!(request.encode(&mut output), Err(unsupported));
        assert_eq!(output, [0xa5; 128]);
        assert_eq!(
            read_response(&retry, &mut limits, 1).err(),
            Some(unsupported)
        );
        assert_eq!(limits.work, 10_000);
        return;
    }

    let limit = Error(TC_FFI_LIMIT);
    let invalid = Error(TC_FFI_INVALID);
    let argument = Error(TC_FFI_ARGUMENT);
    assert_eq!(request.encoded_size(), Ok(96));
    assert_eq!(request.encode(&mut output[..95]), Err(limit));
    assert_eq!(output, [0xa5; 128]);
    let expected = [
        &decode_hex("305e305c305a30583056300d060960864801650304020105000420")[..],
        &[0x11; 32],
        &[4, 32],
        &[0x22; 32],
        &[2, 1, 7],
    ]
    .concat();
    assert_eq!(request.encode(&mut output).unwrap(), expected);
    assert_eq!(output[96..], [0xa5; 32]);
    let malformed = Request {
        cert_id: CertId {
            serial: &[0x80],
            ..request.cert_id
        },
        ..request
    };
    assert_eq!(malformed.encoded_size(), Err(invalid));
    assert_eq!(
        Request {
            nonce: &[3; 31],
            ..request
        }
        .encoded_size(),
        Err(argument)
    );
    let legacy = Request {
        cert_id: CertId {
            issuer: IssuerHashes::Sha1 {
                name: &[0x11; 20],
                key: &[0x22; 20],
            },
            serial: &[0, 0x80],
        },
        nonce: &[0xaa; 32],
    };
    let encoded = legacy.encode(&mut output).unwrap();
    assert_eq!(legacy.encoded_size(), Ok(encoded.len()));
    assert!(encoded.ends_with(legacy.nonce));

    for (code, expected) in [
        (1, ResponseError::MalformedRequest),
        (2, ResponseError::InternalError),
        (3, ResponseError::TryLater),
        (5, ResponseError::SignatureRequired),
        (6, ResponseError::Unauthorized),
    ] {
        let response = [0x30, 3, 10, 1, code];
        let Response::Unsuccessful(error) = read_response(&response, &mut limits, 1).unwrap()
        else {
            panic!("expected only response status")
        };
        assert_eq!(error, expected);
    }
    assert!(limits.work < 10_000);
    assert_eq!(
        read_response(&retry[..4], &mut limits, 1).err(),
        Some(Error(TC_FFI_MORE))
    );
    assert_eq!(
        read_response(&[0x30, 3, 10, 1, 4], &mut limits, 1).err(),
        Some(invalid)
    );
    assert_eq!(read_response(&retry, &mut limits, 0).err(), Some(argument));

    let base = std::path::PathBuf::from(std::env::var_os("TC_VALIDATION_VECTORS").unwrap());
    let good = std::fs::read(base.join("twic/synthetic/nexgen/card-ocsp-good.der")).unwrap();
    let Response::Basic(parsed) = read_response(&good, &mut limits, 1).unwrap() else {
        panic!("expected signed response")
    };
    assert_eq!(parsed.response_count, 1);
    assert!(core::ptr::eq(parsed.signed_bytes, &good[34..223]));
    assert!(core::ptr::eq(parsed.responses, &good[92..223]));
    assert!(core::ptr::eq(parsed.signature, &good[243..]));
    assert_eq!(parsed.signature_algorithm.oid, &good[227..236]);
    assert_eq!(parsed.signature_algorithm.parameters, Some(&[5, 0][..]));
    assert_eq!(parsed.produced_at.fields(), [2026, 1, 1, 0, 0, 0]);
    assert_eq!(parsed.responder, ResponderId::ByName(&good[39..75]));
    assert!(parsed.certificates.is_none());
    assert!(parsed.extensions.is_none());

    let batch = std::fs::read(base.join("x509/ocsp/sd33/card01_response.der")).unwrap();
    let mut large = ParseLimits {
        max_input: 4096,
        max_value: 4096,
        max_elements: 1024,
        max_depth: 32,
        work: 100_000,
    };
    assert_eq!(read_response(&batch, &mut large, 4).err(), Some(limit));
    let Response::Basic(multiple) = read_response(&batch, &mut large, 5).unwrap() else {
        panic!("expected a batch of five responses")
    };
    assert_eq!(multiple.response_count, 5);
    assert_eq!(
        multiple.responder,
        ResponderId::ByKey(batch[42..62].try_into().unwrap())
    );
    assert!(core::ptr::eq(
        multiple.certificates.unwrap(),
        &batch[1047..]
    ));
    limits.work = 0;
    assert_eq!(read_response(&retry, &mut limits, 1).err(), Some(limit));
}

fn check_trust_anchors(mode: &str) {
    use super::{
        ffi::{TC_FFI_ARGUMENT, TC_FFI_VALIDATION_MAX_ANCHORS},
        x509_trust_anchor::{read_trust_anchors, NamedCurve, PublicKeyKind},
    };
    let input = decode_hex("3015a2133011300c300506032a03040303000102040101");
    let limits = ParseLimits {
        max_input: 256,
        max_value: 256,
        max_elements: 128,
        max_depth: 16,
        work: 0,
    };
    let parsed = read_trust_anchors(&input, limits, 1);
    if mode != "full" {
        assert_eq!(parsed.err(), Some(Error(TC_FFI_UNSUPPORTED)));
        return;
    }
    let records = parsed.unwrap();
    assert_eq!(records.len(), 1);
    let info = &records[0];
    assert!(info.x509_unusable);
    assert!(info.subject.is_none());
    assert!(core::ptr::eq(info.key_identifier.unwrap(), &input[22..]));
    assert_eq!(info.public_key.kind, PublicKeyKind::Unknown);
    assert!(core::ptr::eq(info.public_key.encoded_key, &input[18..20]));
    assert_eq!(info.public_key.algorithm.oid, &[42, 3, 4]);
    assert!(info.public_key.algorithm.parameters.is_none());
    assert!(info.public_key.bits.is_none());
    assert!(info.title.is_none());
    assert!(info.title_language.is_none());
    assert!(info.names.permitted.is_none());
    assert!(info.names.excluded.is_none());
    assert!(info.policy_set.is_none());
    assert_eq!(info.policy_flags, Default::default());
    assert_eq!(info.replaced_controls, Default::default());
    assert!(info.path_length.is_none());
    assert!(info.extensions.is_none());
    assert!(info.certificate_extensions.is_none());
    let pair = [&[0x30, 42][..], &input[2..], &input[2..]].concat();
    let two = read_trust_anchors(&pair, limits, 2).unwrap();
    assert_eq!(two.len(), 2);
    assert!(core::ptr::eq(two[1].key_identifier.unwrap(), &pair[43..]));
    let limit = Error(TC_FFI_LIMIT);
    let invalid = Error(TC_FFI_INVALID);
    assert_eq!(read_trust_anchors(&pair, limits, 1).err(), Some(limit));
    assert_eq!(
        read_trust_anchors(&input, limits, 0).err(),
        Some(Error(TC_FFI_ARGUMENT))
    );
    // The validation cap applies to one trust decision, not to list parsing.
    let count = TC_FFI_VALIDATION_MAX_ANCHORS as usize + 1;
    let body = input[2..].repeat(count);
    let length = u16::try_from(body.len()).unwrap().to_be_bytes();
    let many = [&[0x30, 0x82][..], &length, &body].concat();
    let many_limits = ParseLimits {
        max_input: many.len(),
        max_value: many.len(),
        max_elements: 1024,
        ..limits
    };
    assert_eq!(
        read_trust_anchors(&many, many_limits, count).unwrap().len(),
        count
    );
    assert_eq!(
        read_trust_anchors(&many, many_limits, count - 1).err(),
        Some(limit)
    );
    assert_eq!(
        read_trust_anchors(&pair, limits, usize::MAX).unwrap().len(),
        2
    );
    assert_eq!(read_trust_anchors(&[48, 0], limits, 1).err(), Some(invalid));
    let mut malformed = pair.clone();
    malformed[23] = 0xa3;
    assert_eq!(
        read_trust_anchors(&malformed, limits, 2).err(),
        Some(invalid)
    );

    let base = std::path::PathBuf::from(std::env::var_os("TC_VALIDATION_VECTORS").unwrap());
    let root =
        std::fs::read(base.join("x509/nist/pkits/certs/TrustAnchorRootCertificate.crt")).unwrap();
    let size = u16::try_from(root.len()).unwrap().to_be_bytes();
    let wrapped = [&[0x30, 0x82][..], &size, &root].concat();
    let larger = ParseLimits {
        max_input: 8192,
        max_value: 8192,
        max_elements: 256,
        ..limits
    };
    let anchors = read_trust_anchors(&wrapped, larger, 1).unwrap();
    let anchor = &anchors[0];
    assert!(!anchor.x509_unusable);
    assert!(anchor.subject.is_some());
    assert!(anchor.allows_crl_signing);
    assert!(anchor.certificate_extensions.is_some());
    assert_eq!(anchor.public_key.bits.unwrap().get(), 2048);
    let PublicKeyKind::Rsa {
        modulus,
        exponent,
        pss_only,
    } = anchor.public_key.kind
    else {
        panic!("expected RSA root")
    };
    assert_eq!(modulus.len(), 256);
    assert_eq!(exponent, &[1, 0, 1]);
    assert!(!pss_only);

    let controls = std::fs::read(base.join("twic/synthetic/nexgen/trust-anchors.der")).unwrap();
    let list = read_trust_anchors(&controls, larger, 1).unwrap();
    assert_eq!(list[0].path_length, Some(2));
    assert!(core::ptr::eq(list[0].subject.unwrap(), &controls[332..366]));

    // These key templates exercise named curves absent from the host point API.
    for (suffix, width, expected) in [
        (33u8, 28, NamedCurve::P224),
        (10u8, 32, NamedCurve::Secp256k1),
    ] {
        let mut spki = decode_hex("301006072a8648ce3d020106052b810400");
        spki.extend_from_slice(&[suffix, 3, 2 * width + 2, 0, 4]);
        spki.extend(core::iter::repeat_n(1, 2 * usize::from(width)));
        let length = u8::try_from(spki.len()).unwrap();
        let anchor = [
            &[48, length + 9, 162, length + 7, 48, length + 5, 48, length][..],
            &spki,
            &[4, 1, 1],
        ]
        .concat();
        let ec = read_trust_anchors(&anchor, limits, 1).unwrap();
        let PublicKeyKind::Ec { curve, curve_oid } = ec[0].public_key.kind else {
            panic!("expected EC template")
        };
        assert_eq!(curve, Some(expected));
        assert_eq!(curve_oid.last(), Some(&suffix));
    }
}
