// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::host::{
    ffi::{TC_FFI_LIMIT, TC_FFI_UNSUPPORTED},
    parse::{Error, ParseLimits},
    validation::UtcTime,
    x509_path::{Capacity, Policy, Workspace},
};

pub fn check(base: &std::path::Path, mode: &str) {
    let workspace = Workspace::new(Capacity::default());
    if !matches!(mode, "card" | "full") {
        assert_eq!(workspace.err(), Some(Error(TC_FFI_UNSUPPORTED)));
        return;
    }
    let mut job = workspace.unwrap();
    let read = |name: &str| std::fs::read(base.join("twic/synthetic/nexgen").join(name)).unwrap();
    let root = read("root.der");
    let issuer = read("issuer.der");
    let card = read("card.der");
    let at = UtcTime {
        year: 2026,
        month: 9,
        day: 29,
        hour: 0,
        minute: 0,
        second: 0,
    };
    let mut policy = Policy::new(
        at,
        ParseLimits {
            max_input: 4096,
            max_value: 4096,
            max_elements: 1024,
            max_depth: 16,
            work: 200000000,
        },
    );
    let report = job.build(&card, &[&root], &[&issuer], &policy).unwrap();
    assert!(job.size() > 0 && report.work_used > 0);
    assert_eq!(report.anchor_index, 0);
    assert_eq!(report.intermediate_indices, [0]);
    let ordered = job.validate(&card, &root, &[&issuer], &policy).unwrap();
    assert_eq!(report.intermediate_indices, ordered.intermediate_indices);
    let bare = job
        .validate_bare(&card, &issuer[97..133], &issuer[133..427], &[], &policy)
        .unwrap();
    assert_eq!(
        bare.policies,
        [vec![43, 6, 1, 4, 1, 129, 227, 82, 2, 1, 3, 17]]
    );
    let request = job.ocsp_request(
        &card,
        &issuer,
        policy.limits,
        super::host::hashing::Algorithm::Sha256,
        &[],
    );
    if mode == "full" {
        assert_eq!(request.unwrap().len(), 96);
        let settings = super::host::x509_path::OcspPolicy {
            at: UtcTime {
                month: 1,
                day: 1,
                ..at
            },
            limits: policy.limits,
            max_responses: 1,
            max_certificates: 0,
            candidates: &[],
            nonce: &[],
            skew_seconds: 0,
            max_age_seconds: 0,
        };
        for (file, revoked) in [
            ("card-ocsp-good.der", false),
            ("card-ocsp-revoked.der", true),
        ] {
            let result = job
                .verify_ocsp(&read(file), &card, &issuer, &settings)
                .unwrap();
            assert_eq!(result.revoked, revoked);
            assert_eq!(result.revoked_at.is_some(), revoked);
            assert!(result.responder.is_none());
        }
    } else {
        assert_eq!(request.err(), Some(Error(TC_FFI_UNSUPPORTED)));
    }
    policy.limits.work = 0;
    assert_eq!(
        job.validate(&card, &root, &[&issuer], &policy),
        Err(Error(TC_FFI_LIMIT))
    );
}
