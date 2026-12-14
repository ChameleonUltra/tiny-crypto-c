// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_capability = "scp11-host-core", tc_capability = "scp11-card-core"))]

#[cfg(all(
    tc_capability = "scp11-gp-certificates-core",
    tc_capability = "scp11-p256-core"
))]
use tiny_crypto_rust::{
    ec::{VerificationWorkspace, WorkBudget},
    scp11::{
        certificates::{CertificateStore, DigestAlgorithm, GpAnchor},
        Curve,
    },
};
use tiny_crypto_rust::{
    scp11::certificates::{GpCertificate, GpUsage},
    Error,
};

// Same synthetic LibreSSL-signed fixture as tests/scp/scp11_test.c.
const FIXTURE: &str = "7f2181a19301014201025f200103950200805f2404203112317f4946b041043afb1a6a8bef270e67c732d3fab107022f913ea9f28d452e21a837305f5778753d5ebcf70ecb885a0086b540e3b7f2943c226044488cb3d9a251686d3c8848e1f001005f374043f2a5fb364123b07b0e362123ff430ef2373057bc031cb650cc84dc63b64cd3092b1a7dd121fb35277a3fdff47e2a4cfc253d7f644ca71eda6dbf2cc5a4f875";
const ISSUER_PUBLIC: &str = "043afb1a6a8bef270e67c732d3fab107022f913ea9f28d452e21a837305f5778753d5ebcf70ecb885a0086b540e3b7f2943c226044488cb3d9a251686d3c8848e1";

fn decode(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|part| u8::from_str_radix(core::str::from_utf8(part).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn read_one_gp_certificate_and_preserve_signed_bytes() {
    let fixture = decode(FIXTURE);
    let cert = GpCertificate::parse(&fixture).unwrap();
    assert_eq!(cert.usage(), GpUsage::KeyAgreement);
    assert_eq!(cert.serial(), &[1]);
    assert_eq!(cert.issuer(), &[2]);
    assert_eq!(cert.subject(), &[3]);
    assert_eq!(cert.effective_date(), None);
    assert_eq!(cert.expiration_date(), &[0x20, 0x31, 0x12, 0x31]);
    assert_eq!(cert.authorizations(), None);
    assert_eq!(cert.public_key(), decode(ISSUER_PUBLIC));
    assert_eq!(cert.key_parameter_reference(), &[0]);
    let signature = fixture.len() - 64;
    assert_eq!(cert.signature(), &fixture[signature..]);
    assert_eq!(cert.signed_data(), &fixture[4..signature - 3]);
    assert_eq!(cert.signed_data().as_ptr(), fixture[4..].as_ptr());
    assert!(matches!(
        GpCertificate::parse(&fixture[..signature]),
        Err(Error::Invalid)
    ));
}

#[cfg(all(
    tc_capability = "scp11-gp-certificates-core",
    tc_capability = "scp11-p256-core"
))]
#[test]
fn check_one_gp_signature_with_an_explicit_issuer_and_work_limit() {
    let mut fixture = decode(FIXTURE);
    let issuer = decode(ISSUER_PUBLIC);
    let mut workspace = VerificationWorkspace::new();
    let mut verify = |input: &[u8], hash, limit| {
        GpCertificate::parse(input).unwrap().verify_signature(
            Curve::P256,
            hash,
            &issuer,
            &mut workspace,
            &mut WorkBudget::new(limit),
        )
    };
    assert_eq!(
        verify(&fixture, DigestAlgorithm::Sha256, 0),
        Err(Error::Limit)
    );
    assert_eq!(
        verify(&fixture, DigestAlgorithm::Sha1, u32::MAX),
        Err(Error::Unsupported)
    );
    assert_eq!(verify(&fixture, DigestAlgorithm::Sha256, u32::MAX), Ok(()));
    fixture[6] ^= 1;
    assert_eq!(
        verify(&fixture, DigestAlgorithm::Sha256, u32::MAX),
        Err(Error::Invalid)
    );
}

#[cfg(all(
    tc_capability = "scp11-gp-certificates-core",
    tc_capability = "scp11-p256-core"
))]
#[test]
fn authorize_gp_leaf_and_borrow_its_public_key() {
    let fixture = decode(FIXTURE);
    let issuer = decode(ISSUER_PUBLIC);
    let mut encoded = vec![0xbf, 0x21, 0x81, fixture.len() as u8];
    encoded.extend_from_slice(&fixture);
    assert!(matches!(
        CertificateStore::parse(&encoded, 0),
        Err(Error::Limit)
    ));
    let store = CertificateStore::parse(&encoded, 1).unwrap();
    assert_eq!(store.count(), 1);
    assert!(store.intermediates().is_empty());
    assert_eq!(store.leaf(), fixture);
    let anchor = GpAnchor {
        identifier: &[2],
        public_key: &issuer,
        curve: Curve::P256,
    };
    let mut workspace = VerificationWorkspace::new();
    let mut work = WorkBudget::new(u32::MAX);
    let leaf = store
        .authorize_gp(anchor, &[3], 20311231, &mut workspace, &mut work)
        .unwrap();
    assert_eq!(leaf.public_key(), issuer);
    assert_eq!(leaf.subject(), [3]);
    assert_eq!(leaf.serial(), [1]);
    assert!(matches!(
        store.authorize_gp(anchor, &[3], 20320101, &mut workspace, &mut work),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        store.authorize_gp(anchor, &[2], 20311231, &mut workspace, &mut work),
        Err(Error::Invalid)
    ));
    encoded[10] ^= 1;
    let altered = CertificateStore::parse(&encoded, 1).unwrap();
    assert!(matches!(
        altered.authorize_gp(anchor, &[3], 20311231, &mut workspace, &mut work),
        Err(Error::Invalid)
    ));
}
