// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;
#[path = "support/icam.rs"]
mod icam;

use serde_json::Value;
use std::{env, path::Path, process::Command};
use tiny_crypto_rust::{
    tlv::Limits,
    x509::{
        crl_index::{Index, RecordSlot},
        name::{equal, NameWorkspace},
        path::{
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, PolicyOid, PolicyRequirement, SearchWorkspace,
        },
        revocation::{self, Decision, DeltaPolicy, OrderPolicy},
        trust_anchor::from_certificate_der,
        CertificateWorkspace, NativeVerifier, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};

fn cases(suite: &str, expected: usize, mut replay: impl FnMut(&Value)) {
    let root = env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT");
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/rust/validation_cases.py");
    let python = if cfg!(windows) { "python" } else { "python3" };
    let output = Command::new(python)
        .arg("-B")
        .arg(script)
        .arg(suite)
        .arg(root)
        .output()
        .expect("start validation corpus reader");
    assert!(
        output.status.success(),
        "{suite}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(rows.lines().count(), expected, "{suite}");
    for line in rows.lines() {
        replay(&serde_json::from_str(line).unwrap());
    }
}

fn bytes(value: &Value) -> Vec<u8> {
    cavp::decode_hex(value.as_str().expect("hex string"), "validation corpus")
}

fn records(value: &Value) -> Vec<Vec<u8>> {
    value.as_array().unwrap().iter().map(bytes).collect()
}

// Match the native path reader's resource limits and review tables.
const WORK: usize = 4_000_000;
const LIMITS: Limits = Limits {
    max_input: 65536,
    max_value: 65536,
    max_elements: 4096,
    max_depth: 32,
};
const CAPACITY: PathCapacity = PathCapacity {
    frames: 32,
    extension_oids: 32,
    name_scalars: 256,
    name_attributes: 32,
    policy_nodes: 64,
    policy_edges: 128,
    policy_expected: 64,
    policy_mappings: 32,
    policies: 64,
    certificates: 16,
};

fn instant(value: &str) -> UtcTime {
    assert_eq!(value.len(), 14);
    let pair = |i| value[i..i + 2].parse::<u8>().unwrap();
    UtcTime::new(
        value[..4].parse().unwrap(),
        pair(4),
        pair(6),
        pair(8),
        pair(10),
        pair(12),
    )
    .unwrap()
}

fn error_label(error: Error) -> &'static str {
    match error {
        Error::Invalid => "invalid",
        Error::Unsupported => "unsupported",
        Error::Limit => "limit",
        other => panic!("unexpected validation error {other:?}"),
    }
}

fn check_path(row: &Value, validation: &mut PathWorkspace<'_>) {
    let name = row["name"].as_str().unwrap();
    let target = bytes(&row["target"]);
    let roots = records(&row["anchors"]);
    let intermediates = records(&row["candidates"]);
    let crls = records(&row["crls"]);
    let policy_bytes = records(&row["policies"]);
    let policies: Vec<_> = policy_bytes.iter().map(|v| PolicyOid::new(v)).collect();
    let flags = row["flags"].as_u64().unwrap();
    assert_eq!(flags & !7, 0, "{name}");
    let settings = &row["settings"];
    let depth = settings["TC_X509_MAX_CERTIFICATES"]
        .as_str()
        .map_or(16, |n| n.parse().unwrap());
    let eku = settings.get("TC_X509_PURPOSE").map(bytes);
    let mut options = PathOptions::new(
        instant(row["at"].as_str().unwrap()),
        LIMITS,
        depth,
        512 * 1024,
        WORK,
    );
    options.required_eku = eku.as_deref();
    options.required_key_usage = settings["TC_X509_KEY_USAGE"]
        .as_str()
        .map(|n| n.parse().unwrap());
    options.initial_policies = &policies;
    if flags & 1 != 0 {
        options.policy_requirement = PolicyRequirement::Explicit;
    }
    let mut parser = CertificateWorkspace::<32, 32>::new();
    let mut anchors = Vec::new();
    let mut last = Error::Invalid;
    for root in &roots {
        match from_certificate_der(root, LIMITS, &mut parser) {
            Ok(mut anchor) => {
                // PKITS has one common root. Its policy controls apply to every branch.
                anchor.policy_flags.inhibit_mapping |= flags & 2 != 0;
                anchor.policy_flags.inhibit_any_policy |= flags & 4 != 0;
                anchors.push(AnchorRecord::new(anchor));
            }
            Err(error) => last = error,
        }
    }

    let expected = row["path"].as_str().unwrap();
    if anchors.is_empty() {
        assert_eq!(error_label(last), expected, "{name}");
        return;
    }
    let mut candidates: Vec<_> = intermediates
        .iter()
        .map(|v| CertificateDer::new(v))
        .collect();
    let rev = row["revocation"].as_str();
    // The held path retains its original source for signer discovery. Include
    // the issuer certificate when it may also sign a CRL.
    if rev.is_some() {
        candidates.extend(roots.iter().map(|v| CertificateDer::new(v)));
    }
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    let mut search = SearchWorkspace::<16>::new();
    let mut storage = [const { CertificateDer::new(&[]) }; 16];
    let mut verifier = NativeVerifier::default();
    let path = revocation::discover(
        &target,
        source,
        &options,
        validation,
        &mut search,
        &mut storage,
        |message, key, budget| verifier.verify_message(message, key, budget),
    );
    let path = match path {
        Err(error) => {
            assert_eq!(error_label(error), expected, "{name}");
            return;
        }
        Ok(path) => path,
    };
    assert_eq!(expected, "valid", "{name}");
    let Some(rev) = rev else { return };
    let mut slots = [const { RecordSlot::new() }; 16];
    let mut index = Index::new(&mut slots);
    let mut work = WORK;
    let loaded = crls
        .iter()
        .try_for_each(|der| index.push_der(der, LIMITS, &mut parser, &mut work));
    if rev == "crl_invalid" {
        assert_eq!(loaded, Err(Error::Invalid), "{name}");
        return;
    }
    loaded.unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let policy = revocation::Options {
        signer_policy: options,
        max_candidate_bytes: 512 * 1024,
        delta_policy: if row["delta"].as_bool().unwrap() {
            DeltaPolicy::IfAvailable
        } else {
            DeltaPolicy::CompleteOnly
        },
        order_policy: OrderPolicy::Number,
        clock_skew_seconds: 0,
        max_age_seconds: 0,
    };
    let mut resource = revocation::Workspace::<16, 16, 16, 64>::new();
    let decision = path.check_crls(
        &index,
        &policy,
        revocation::Scratch {
            validation,
            search: &mut search,
            revocation: &mut resource,
        },
        &mut SignatureBudget::new(WORK),
        |input, key, budget| match input {
            SignatureInput::Message(message) => verifier.verify_message(message, key, budget),
            SignatureInput::Digest(digest) => verifier.verify_digest(digest, key, budget),
        },
    );
    let actual = match decision {
        Ok(Decision::Good) => "unrevoked",
        Ok(Decision::Revoked { .. }) => "revoked",
        Err(error) => error_label(error),
    };
    assert_eq!(actual, rev, "{name}");
}

fn paths(suite: &str, count: usize) {
    let mut arena: Vec<_> = (0..CAPACITY.storage_len().unwrap())
        .map(|_| PathStorage::new())
        .collect();
    let mut workspace = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
    cases(suite, count, |row| check_path(row, &mut workspace));
}

#[test]
#[ignore = "requires the checked-out PKITS corpus and Python"]
fn pkits_end_entities() {
    paths("pkits", 223 + 35 + 2);
}

#[test]
#[ignore = "requires the checked-out x509-limbo corpus and Python"]
fn reviewed_limbo_paths() {
    paths("limbo", 421);
}

#[test]
#[ignore = "requires the checked-out Unicode 3.2 corpus and Python"]
fn directory_string_comparisons() {
    let mut left = [0; 1024];
    let mut right = [0; 1024];
    let mut attributes = [0; 1];
    let mut workspace = NameWorkspace::new(&mut left, &mut right, &mut attributes).unwrap();
    let (mut matched, mut different, mut invalid) = (0, 0, 0);
    cases("names", 27_023 + 16_992, |row| {
        let expected = match row.get(2) {
            Some(Value::Bool(matched)) => Ok(*matched),
            Some(Value::Null) => Err(Error::Invalid),
            _ => panic!("missing or invalid name verdict: {row}"),
        };
        let mut work = WORK;
        let result = equal(
            &bytes(&row[0]),
            &bytes(&row[1]),
            LIMITS,
            &mut workspace,
            &mut work,
        );
        assert_eq!(result, expected, "{row}");
        match result {
            Ok(true) => matched += 1,
            Ok(false) => different += 1,
            Err(Error::Invalid) => invalid += 1,
            Err(error) => panic!("{row}: {error}"),
        }
    });
    assert_eq!((matched, different, invalid), (41_081, 893, 2_041));
}
