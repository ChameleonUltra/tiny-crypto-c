// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_cms_signed_data)]
use tiny_crypto_rust::{
    cms,
    tlv::{Frames, Limits},
    Error,
};

#[path = "support/c_byte_fixture.rs"]
mod c_byte_fixture;

const LIMITS: Limits = Limits {
    max_input: 128,
    max_value: 128,
    max_elements: 32,
    max_depth: 8,
};
const WORK_BUDGET: usize = 4096;

fn detached_fixture() -> Option<Vec<u8>> {
    c_byte_fixture::read_bytes("cms/signed_data_detached.inc")
}

#[test]
fn detached_fixture_preserves_spans_and_enforces_work_and_version() {
    #[cfg(tc_capability = "cms-signed-data-der")]
    let read = cms::read_signed_data_der;
    #[cfg(not(tc_capability = "cms-signed-data-der"))]
    let read = cms::read_signed_data_ber;

    let Some(mut encoded) = detached_fixture() else {
        return;
    };
    let mut frames = Frames::<8>::new();
    let mut work = WORK_BUDGET;
    let data = read(&encoded, LIMITS, &mut frames, &mut work).unwrap();
    assert_eq!(data.version, 1);
    assert_eq!(data.content, None);
    assert_eq!(data.certificates, None);
    assert_eq!(data.revocations, None);
    assert_eq!(data.content_type_oid.as_ptr(), encoded[26..].as_ptr());
    assert_eq!(data.signers.as_ptr(), encoded[35..].as_ptr());
    assert_eq!(data.encoded.as_ptr(), encoded.as_ptr());
    for mut budget in 0..WORK_BUDGET - work {
        assert_eq!(
            read(&encoded, LIMITS, &mut frames, &mut budget),
            Err(Error::Limit)
        );
    }
    encoded[19] = 3;
    work = WORK_BUDGET;
    assert_eq!(
        read(&encoded, LIMITS, &mut frames, &mut work),
        Err(Error::Invalid)
    );
}

#[test]
fn indefinite_envelope_follows_the_selected_profile() {
    let Some(mut encoded) = detached_fixture() else {
        return;
    };
    encoded[1] = 0x80;
    encoded.extend([0, 0]);
    let mut frames = Frames::<8>::new();
    #[cfg(tc_capability = "cms-signed-data-der")]
    {
        let mut work = WORK_BUDGET;
        assert_eq!(
            cms::read_signed_data_der(&encoded, LIMITS, &mut frames, &mut work),
            Err(Error::Invalid)
        );
    }
    #[cfg(tc_capability = "cms-signed-data-ber")]
    {
        let mut work = WORK_BUDGET;
        let data = cms::read_signed_data_ber(&encoded, LIMITS, &mut frames, &mut work).unwrap();
        assert_eq!(data.encoded, encoded);
        assert_eq!(data.content, None);
    }
}

#[test]
fn empty_embedded_content_retains_the_octet_string() {
    #[cfg(tc_capability = "cms-signed-data-der")]
    let read = cms::read_signed_data_der;
    #[cfg(not(tc_capability = "cms-signed-data-der"))]
    let read = cms::read_signed_data_ber;
    let Some(mut encoded) = detached_fixture() else {
        return;
    };
    let content = [0xa0, 2, 4, 0];
    for offset in [1, 14, 16, 23] {
        encoded[offset] += content.len() as u8;
    }
    encoded.splice(35..35, content);
    let mut frames = Frames::<8>::new();
    let mut work = WORK_BUDGET;
    let data = read(&encoded, LIMITS, &mut frames, &mut work).unwrap();
    assert_eq!(data.content, Some(&encoded[37..39]));
}

#[test]
fn signer_issuer_uses_the_native_structural_name_checks() {
    #[cfg(tc_capability = "cms-signed-data-der")]
    let read = cms::read_signed_data_der;
    #[cfg(not(tc_capability = "cms-signed-data-der"))]
    let read = cms::read_signed_data_ber;
    let limits = Limits {
        max_depth: 12,
        max_elements: 64,
        ..LIMITS
    };
    let Some(mut encoded) = c_byte_fixture::read_bytes("cms/signed_data_issuer.inc") else {
        return;
    };
    let mut frames = Frames::<12>::new();
    let mut work = WORK_BUDGET;
    let data = read(&encoded, limits, &mut frames, &mut work).unwrap();
    assert_eq!(data.signers, &encoded[48..]);
    #[cfg(tc_cms_signers)]
    check_signer_digest(&data, limits, &mut frames, &mut work);
    encoded[70] = 0xc0;
    work = WORK_BUDGET;
    assert_eq!(
        read(&encoded, limits, &mut frames, &mut work),
        Err(Error::Invalid)
    );
}

#[test]
#[ignore = "requires the checked-out CMS certificate bundle"]
fn certificate_bundle_borrows_certificate_collection() {
    #[cfg(tc_capability = "cms-signed-data-der")]
    let read = cms::read_signed_data_der;
    #[cfg(not(tc_capability = "cms-signed-data-der"))]
    let read = cms::read_signed_data_ber;
    let root = std::env::var_os("TINY_CRYPTO_VECTOR_ROOT")
        .expect("set TINY_CRYPTO_VECTOR_ROOT to the checkout's tests/vectors directory");
    let path = std::path::PathBuf::from(root).join("x509/synthetic/chains/pss/chain.p7b");
    let encoded =
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let limits = Limits {
        max_input: encoded.len(),
        max_value: encoded.len(),
        max_elements: 1024,
        max_depth: 24,
    };
    let mut frames = Frames::<24>::new();
    let mut work = 100_000;
    let data = read(&encoded, limits, &mut frames, &mut work).unwrap();
    assert_eq!(data.version, 1);
    assert_eq!(data.content, None);
    assert_eq!(data.signers, [0x31, 0]);
    let certificates = data.certificates.unwrap();
    assert_eq!(certificates[0], 0xa0);
    assert!(certificates.len() > 2000);
}

#[cfg(tc_cms_signers)]
fn check_signer_digest(
    data: &cms::SignedData<'_>,
    limits: Limits,
    frames: &mut Frames<12>,
    work: &mut usize,
) {
    use tiny_crypto_rust::DigestAlgorithm;
    #[cfg(tc_capability = "cms-signers-der")]
    let encoding = cms::EnvelopeEncoding::Der;
    #[cfg(not(tc_capability = "cms-signers-der"))]
    let encoding = cms::EnvelopeEncoding::Ber;

    let mut signers = cms::Signers::new(data.signers, encoding, limits, frames, work).unwrap();
    let signer = signers.next(frames, work).unwrap().unwrap();
    let mut check =
        |algorithm, work: &mut usize| data.check_digest_algorithm(algorithm, limits, frames, work);
    let mut digest = signer.digest_algorithm;
    assert_eq!(check(digest, &mut 0), Err(Error::Limit));
    assert_eq!(check(digest, work), Ok(DigestAlgorithm::Sha256));
    digest.parameters = Some(b"\x05\x00");
    assert_eq!(check(digest, work), Ok(DigestAlgorithm::Sha256));
    digest.parameters = Some(b"\x04\x00");
    assert_eq!(check(digest, work), Err(Error::Invalid));
    digest.parameters = None;
    digest.oid = b"\x2b\x0e\x03\x02\x1a"; // SHA-1 is absent from this SET.
    assert_eq!(check(digest, work), Err(Error::Invalid));
    digest.oid = b"\x2a\x03";
    assert_eq!(check(digest, work), Err(Error::Unsupported));
}
