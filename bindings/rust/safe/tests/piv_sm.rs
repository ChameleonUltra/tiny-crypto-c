// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_sm)]

use std::path::PathBuf;
use tiny_crypto_rust::piv::secure_messaging::{
    ciphertext_size, AuthenticatedPeer, Frame, PeerResponse, Session, SessionStorage, State, Suite,
    Workspace,
};
use tiny_crypto_rust::{Entropy, EntropyError, Error};

struct ScalarOne;

impl Entropy for ScalarOne {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        bytes.fill(0);
        *bytes.last_mut().unwrap() = 1;
        Ok(())
    }
}

struct NoEntropy;

impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
        Err(EntropyError)
    }
}

#[test]
fn handshake_abandonment_allows_reuse() {
    for (suite, key_bytes) in [
        #[cfg(tc_capability = "piv-sm-cs2")]
        (Suite::Cs2, 65),
        #[cfg(tc_capability = "piv-sm-cs7")]
        (Suite::Cs7, 97),
    ] {
        let mut storage = SessionStorage::new();
        let mut work = Workspace::new();
        assert_eq!(storage.state(), Ok(State::Idle));
        assert!(matches!(
            storage.begin(suite, &[0; 8], &mut NoEntropy, &mut work),
            Err(Error::Entropy)
        ));
        assert_eq!(storage.state(), Ok(State::Idle));
        for host_id in [[0; 8], [1; 8]] {
            let handshake = storage
                .begin(suite, &host_id, &mut ScalarOne, &mut work)
                .unwrap();
            assert_eq!(handshake.state(), Ok(State::Establishing));
            assert_eq!(handshake.host_identifier(), &host_id);
            assert_eq!(handshake.public_key().len(), key_bytes);
            assert_eq!(handshake.public_key()[0], 4);
        }
        assert_eq!(storage.state(), Ok(State::Idle));
    }
    for (input, needed) in [(0, 0), (1, 16), (16, 32)] {
        assert_eq!(ciphertext_size(input).unwrap(), needed);
    }
    assert!(ciphertext_size(usize::MAX).is_err());
}

fn fixture(bits: u16) -> [Vec<u8>; 10] {
    let root = PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set vector root"));
    let directory = root.join("piv/synthetic/sm");
    let encoded = std::fs::read_to_string(directory.join(format!("p{bits}.txt"))).unwrap();
    encoded
        .lines()
        .map(|line| {
            (0..line.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&line[index..index + 2], 16).unwrap())
                .collect()
        })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

fn establish<'s>(
    storage: &'s mut SessionStorage,
    work: &mut Workspace,
    suite: Suite,
    point: &[u8],
    peer: AuthenticatedPeer<'_>,
) -> Session<'s> {
    let handshake = storage.begin(suite, &[0; 8], &mut ScalarOne, work).unwrap();
    assert_eq!(handshake.public_key(), point);
    handshake.finish(peer, work).unwrap()
}

fn run_transcript(suite: Suite, bits: u16) {
    let [point, cvc, nonce, confirmation, command_tag, response_tag, command_cipher, encrypted_command_tag, response_cipher, encrypted_response_tag] =
        fixture(bits);
    let peer = |cryptogram| PeerResponse {
        certificate: &cvc,
        nonce: &nonce,
        cryptogram,
        card_control: 0,
    };
    let validate = |certificate: &[u8]| {
        // The synthetic certificate is pinned for this test.
        (certificate == cvc)
            .then_some(point.as_slice())
            .ok_or(Error::Invalid)
    };
    assert!(matches!(
        peer(confirmation.as_slice().try_into().unwrap())
            .authenticate_with(|_| Err(Error::Invalid)),
        Err(Error::Invalid)
    ));

    let mut storage = SessionStorage::new();
    let mut work = Workspace::new();
    let handshake = storage
        .begin(suite, &[0; 8], &mut ScalarOne, &mut work)
        .unwrap();
    let invalid_peer = peer(&[0; 16]).authenticate_with(validate).unwrap();
    assert!(matches!(
        handshake.finish(invalid_peer, &mut work),
        Err(Error::Invalid)
    ));
    assert_eq!(storage.state(), Ok(State::Idle));

    let validated_peer = || {
        peer(confirmation.as_slice().try_into().unwrap())
            .authenticate_with(validate)
            .unwrap()
    };
    let exchange = |session: &mut Session<'_>, work: &mut Workspace, response: &[u8; 8]| {
        let command_header = [0x0c, 0x20, 0, 0x80, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let command_frame = Frame {
            before: &[&command_header],
            after: &[],
        };
        let (_, pending) = session.protect(&[], command_frame, &mut [], work).unwrap();
        assert_eq!(pending.state(), Ok(State::Pending));
        assert_eq!(pending.tag(), command_tag.as_slice());
        let response_frame = Frame {
            before: &[],
            after: &[&[0x99, 2, 0x90, 0]],
        };
        pending
            .unprotect(&[], response, response_frame, &mut [], work)
            .map(|_| ())
    };

    let mut session = establish(&mut storage, &mut work, suite, &point, validated_peer());
    assert_eq!(session.state(), Ok(State::Ready));
    assert!(session.peer_matches(&cvc));
    assert!(!session.peer_matches(&cvc[1..]));
    exchange(
        &mut session,
        &mut work,
        response_tag.as_slice().try_into().unwrap(),
    )
    .unwrap();

    let mut cipher = [0; 16];
    let header = [
        0x0c, 0xcb, 0x3f, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let command_frame = Frame {
        before: &[&header, &[0x87, 0x11, 1]],
        after: &[&[0x97, 1, 0]],
    };
    let response_frame = Frame {
        before: &[&[0x87, 0x11, 1]],
        after: &[&[0x99, 2, 0x90, 0]],
    };
    let message = [0x5c, 3, 0x5f, 0xc1, 2];
    assert!(matches!(
        session.protect(&message, command_frame, &mut [], &mut work),
        Err(Error::Limit)
    ));
    let (ciphertext, pending) = session
        .protect(&message, command_frame, &mut cipher, &mut work)
        .unwrap();
    assert_eq!(ciphertext, command_cipher);
    assert_eq!(pending.tag(), encrypted_command_tag.as_slice());
    let mut plaintext = [0x5a; 16];
    let plain = pending
        .unprotect(
            &response_cipher,
            encrypted_response_tag.as_slice().try_into().unwrap(),
            response_frame,
            &mut plaintext,
            &mut work,
        )
        .unwrap();
    assert_eq!(plain, b"PIV response");
    assert_eq!(session.state(), Ok(State::Ready));
    assert!(session.peer_matches(&cvc));
    let (_, pending) = session
        .protect(&message, command_frame, &mut cipher, &mut work)
        .unwrap();
    drop(pending);
    assert_eq!(session.state(), Ok(State::Idle));
    assert!(!session.peer_matches(&cvc));
    drop(session);

    let mut session = establish(&mut storage, &mut work, suite, &point, validated_peer());
    exchange(
        &mut session,
        &mut work,
        response_tag.as_slice().try_into().unwrap(),
    )
    .unwrap();
    let (_, pending) = session
        .protect(&message, command_frame, &mut cipher, &mut work)
        .unwrap();
    plaintext.fill(0x5a);
    assert!(matches!(
        pending.unprotect(
            &response_cipher,
            &[0; 8],
            response_frame,
            &mut plaintext,
            &mut work
        ),
        Err(Error::Invalid)
    ));
    assert_eq!(plaintext, [0x5a; 16]);
    assert_eq!(session.state(), Ok(State::Idle));
    assert!(!session.peer_matches(&cvc));
}

#[cfg(tc_piv_sm_authentication)]
#[test]
#[ignore = "requires synthetic SM and issuer fixtures via TINY_CRYPTO_VECTOR_ROOT"]
fn authenticate_response_under_content_signer() {
    use tiny_crypto_rust::{
        piv::{
            cvc::{read_signer, TrustedSigner},
            secure_messaging::ResponseAuthentication,
        },
        tlv::Limits,
        x509::CertificateWorkspace,
    };
    enum Case {
        Control,
        Work,
        Identity,
        Signature,
        Valid,
    }
    let limits = Limits {
        max_input: 4096,
        max_value: 4096,
        max_elements: 256,
        max_depth: 24,
    };
    for (suite, bits, issuer) in [
        #[cfg(all(tc_capability = "piv-sm-cs2", tc_capability = "piv-cvc-verify-p256"))]
        (Suite::Cs2, 256, "card-4-direct"),
        #[cfg(all(tc_capability = "piv-sm-cs7", tc_capability = "piv-cvc-verify-p384"))]
        (Suite::Cs7, 384, "card-2-direct"),
    ] {
        let [_, cvc, nonce, confirmation, ..] = fixture(bits);
        let root = PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").unwrap());
        let path = root
            .join("piv/vci_trust_anchors")
            .join(issuer)
            .join("content-signing-certificate.der");
        let mut der = std::fs::read(path).unwrap();
        // Match the synthetic CVC's issuer in a private copy. The test provider
        // checks the borrowed message and issuer key, independent of signer trust.
        let ski = [6, 3, 0x55, 0x1d, 0x0e, 4, 22, 4, 20];
        let offset = der.windows(ski.len()).position(|part| part == ski).unwrap() + ski.len();
        der[offset..offset + 8].copy_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);
        let signer = read_signer(&der, limits, &mut CertificateWorkspace::<24, 32>::new()).unwrap();
        let mut storage = SessionStorage::new();
        let mut workspace = Workspace::new();
        for (case, expected, calls) in [
            (Case::Control, Err(Error::Invalid), 0),
            (Case::Work, Err(Error::Limit), 0),
            (Case::Identity, Err(Error::Invalid), 0),
            (Case::Signature, Err(Error::Invalid), 1),
            (Case::Valid, Ok(State::Ready), 1),
        ] {
            let handshake = storage
                .begin(suite, &[0; 8], &mut ScalarOne, &mut workspace)
                .unwrap();
            let peer = PeerResponse {
                certificate: &cvc,
                nonce: &nonce,
                cryptogram: confirmation.as_slice().try_into().unwrap(),
                card_control: u8::from(matches!(case, Case::Control)),
            };
            let uuid = if matches!(case, Case::Identity) {
                [0; 16]
            } else {
                core::array::from_fn(|index| index as u8)
            };
            let auth = ResponseAuthentication::new(
                TrustedSigner::for_validated_certificate(&signer),
                limits,
            )
            .with_expected_uuid(&uuid);
            let mut work = if matches!(case, Case::Work) {
                0
            } else {
                1_000_000
            };
            let mut count = 0;
            let result = handshake.authenticate_response(
                peer,
                auth,
                &mut workspace,
                &mut work,
                |message, key, budget| {
                    count += 1;
                    assert_eq!(*key, signer.public_key());
                    assert_eq!(message.parts[0].as_bytes().as_ptr(), cvc[4..].as_ptr());
                    if matches!(case, Case::Signature) {
                        return Err(Error::Invalid);
                    }
                    budget.charge(1)
                },
            );
            assert_eq!(result.and_then(|session| session.state()), expected);
            assert_eq!(count, calls);
            assert_eq!(storage.state(), Ok(State::Idle));
            if matches!(case, Case::Control) {
                assert_eq!(work, 1_000_000);
            }
        }
    }
}

#[cfg(tc_capability = "piv-sm-cs2")]
#[test]
#[ignore = "requires checkout test vectors via TINY_CRYPTO_VECTOR_ROOT"]
fn synthetic_cs2() {
    run_transcript(Suite::Cs2, 256);
}

#[cfg(tc_capability = "piv-sm-cs7")]
#[test]
#[ignore = "requires checkout test vectors via TINY_CRYPTO_VECTOR_ROOT"]
fn synthetic_cs7() {
    run_transcript(Suite::Cs7, 384);
}
