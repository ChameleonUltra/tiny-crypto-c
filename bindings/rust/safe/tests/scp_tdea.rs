// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(any(tc_scp01, tc_scp02))]

#[cfg(tc_scp01)]
use tiny_crypto_rust::scp_tdea::scp01;
#[cfg(tc_scp02)]
use tiny_crypto_rust::scp_tdea::scp02;
#[cfg(tc_scp_tdea_card)]
use tiny_crypto_rust::scp_tdea::CardAuthentication;
#[cfg(tc_scp_tdea_card)]
use tiny_crypto_rust::scp_tdea::Command;
#[cfg(tc_scp_tdea_host)]
use tiny_crypto_rust::scp_tdea::HostAuthentication;
#[cfg(all(tc_capability = "scp02-host", tc_capability = "scp02-card"))]
use tiny_crypto_rust::scp_tdea::{Card, Host, Implicit};
use tiny_crypto_rust::scp_tdea::{Explicit, Keys, SessionStorage, Workspace};
use tiny_crypto_rust::Error;

const KEY: [u8; 16] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];
const HOST: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
#[cfg(tc_scp01)]
const CARD01: [u8; 8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33];
#[cfg(tc_scp02)]
const CARD02: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11];
#[cfg(tc_scp02)]
const COUNTER: [u8; 2] = [0, 1];

fn keys(implementation: u8) -> Keys<'static> {
    Keys {
        implementation,
        encryption: &KEY,
        mac: &KEY,
    }
}

// Both protocols run the same role-specific assertions, including in
// profiles that omit the other half of the exchange.
macro_rules! check_proofs {
    ($host:literal, $card:literal, $inputs:expr, $key:expr, $proof:expr, $auth:expr, $fixture:expr) => {{
        let challenges = $inputs;
        let enc = $key;
        let mut scratch = Workspace::new();
        let host_proof: &[u8; 8] = $auth[..8].try_into().unwrap();
        #[cfg(tc_capability = $host)]
        {
            challenges
                .verify_card_cryptogram(&mut scratch, enc, &$proof)
                .unwrap();
            assert_eq!(
                challenges.verify_card_cryptogram(&mut scratch, enc, host_proof),
                Err(Error::Invalid)
            );
            assert_eq!(
                challenges.host_cryptogram(&mut scratch, enc).unwrap(),
                *host_proof
            );
            check_host_abort($fixture, &$proof);
        }
        #[cfg(tc_capability = $card)]
        {
            assert_eq!(
                challenges.card_cryptogram(&mut scratch, enc).unwrap(),
                $proof
            );
            challenges
                .verify_host_cryptogram(&mut scratch, enc, host_proof)
                .unwrap();
            assert_eq!(
                challenges.verify_host_cryptogram(&mut scratch, enc, &$proof),
                Err(Error::Invalid)
            );
            check_card_abort($fixture, &$auth);
        }
        #[cfg(all(tc_capability = $host, tc_capability = $card))]
        check_exchange($fixture, $proof, $auth);
    }};
}

#[cfg(tc_scp01)]
#[test]
fn scp01_proofs_and_session_keys() {
    let proof = [0xd9, 0x06, 0x0a, 0x3c, 0x0d, 0x22, 0x9b, 0x55];
    let auth = [
        0x05, 0x96, 0x49, 0xb4, 0x9d, 0xdc, 0xea, 0x97, 0x28, 0xa6, 0x82, 0x0f, 0xf9, 0xc4, 0x47,
        0xe4,
    ];
    let fixture = || Explicit::Scp01 {
        keys: keys(0x15),
        host: &HOST,
        card: &CARD01,
    };
    assert_eq!(scp01::check_implementation(0x15), Ok(()));
    assert_eq!(scp01::check_implementation(0xff), Err(Error::Unsupported));
    let mut scratch = Workspace::new();
    let mut storage = scp01::KeyStorage::new();
    let challenges = scp01::Challenges {
        host: &HOST,
        card: &CARD01,
    };
    let derived = storage
        .derive(&mut scratch, &KEY, &KEY, challenges)
        .unwrap();
    assert_eq!(
        derived.encryption,
        &[
            0x26, 0x0c, 0x30, 0x98, 0xa9, 0xde, 0xce, 0x2a, 0xab, 0x17, 0x6c, 0xf0, 0xa4, 0xd1,
            0xaf, 0xe0
        ]
    );
    assert_eq!(derived.command_mac, derived.encryption);
    check_proofs!(
        "scp01-host",
        "scp01-card",
        challenges,
        derived.encryption,
        proof,
        auth,
        fixture
    );
    storage.clear();
}

#[cfg(tc_scp02)]
#[test]
fn scp02_proofs_and_session_keys() {
    let proof = [0x9f, 0xb4, 0xa9, 0x22, 0x70, 0x81, 0xe1, 0xd0];
    let auth = [
        0x77, 0x40, 0x51, 0xb3, 0x2e, 0x61, 0xe0, 0x46, 0x22, 0xbf, 0x4e, 0x93, 0xd8, 0xc1, 0x83,
        0x34,
    ];
    let fixture = || Explicit::Scp02 {
        keys: keys(0x35),
        data_encryption: &KEY,
        host: &HOST,
        card: &CARD02,
        sequence_counter: &COUNTER,
    };
    assert_eq!(scp02::check_implementation(0x35), Ok(()));
    assert_eq!(scp02::check_implementation(0xff), Err(Error::Unsupported));
    let mut scratch = Workspace::new();
    let mut storage = scp02::KeyStorage::new();
    let challenges = scp02::Challenges {
        host: &HOST,
        sequence_counter: &COUNTER,
        card: &CARD02,
    };
    let derived = storage
        .derive(&mut scratch, &KEY, &KEY, &KEY, &COUNTER)
        .unwrap();
    assert_eq!(
        derived.encryption,
        &[
            0x25, 0xc9, 0x79, 0x4a, 0x12, 0x05, 0xff, 0x24, 0x4f, 0x5f, 0xa0, 0x37, 0x8d, 0x2f,
            0x8d, 0x59
        ]
    );
    assert_eq!(
        derived.command_mac,
        &[
            0x9b, 0xed, 0x98, 0x89, 0x15, 0x80, 0xc3, 0xb2, 0x45, 0xfe, 0x9e, 0xc5, 0x8b, 0xfa,
            0x8d, 0x2a
        ]
    );
    // Independent OpenSSL DES-EDE-CBC result for 0102 || counter || 12 zero bytes.
    assert_eq!(
        derived.response_mac,
        &[
            0x8e, 0xb6, 0xcf, 0x25, 0xba, 0x4d, 0xec, 0xd8, 0x20, 0xbf, 0x4e, 0x9f, 0xa6, 0x16,
            0xc5, 0x0a
        ]
    );
    assert_eq!(
        derived.data_encryption,
        &[
            0x0e, 0x51, 0xfd, 0xf1, 0x96, 0x14, 0x1f, 0x22, 0x7a, 0x57, 0xbd, 0x15, 0x40, 0x12,
            0xfd, 0x39
        ]
    );
    check_proofs!(
        "scp02-host",
        "scp02-card",
        challenges,
        derived.encryption,
        proof,
        auth,
        fixture
    );
    storage.clear();
}

#[cfg(tc_scp_tdea_host)]
fn check_host_abort(fixture: fn() -> Explicit<'static>, proof: &[u8; 8]) {
    let mut storage = SessionStorage::new();
    let host = HostAuthentication::begin(&mut storage, fixture(), proof).unwrap();
    let (pending, _) = host.external_authenticate(0x84, 3).unwrap();
    pending.finish(0x9000).unwrap().abort();
    let host = HostAuthentication::begin(&mut storage, fixture(), proof).unwrap();
    core::mem::forget(host);
    let mut relocated = Box::new(storage);
    relocated.clear();
    HostAuthentication::begin(&mut relocated, fixture(), proof).unwrap();
}

#[cfg(tc_scp_tdea_card)]
fn check_card_abort(fixture: fn() -> Explicit<'static>, auth: &[u8; 16]) {
    let mut storage = SessionStorage::new();
    let (card, _) = CardAuthentication::begin(&mut storage, fixture()).unwrap();
    card.accept(Command {
        header: [0x84, 0x82, 3, 0],
        data: auth,
    })
    .unwrap()
    .abort();
    CardAuthentication::begin(&mut storage, fixture()).unwrap();
}

#[cfg(any(
    all(tc_capability = "scp01-host", tc_capability = "scp01-card"),
    all(tc_capability = "scp02-host", tc_capability = "scp02-card")
))]
fn check_exchange(fixture: fn() -> Explicit<'static>, proof: [u8; 8], auth: [u8; 16]) {
    let mut a = SessionStorage::new();
    let mut b = SessionStorage::new();
    let (card, card_proof) = CardAuthentication::begin(&mut b, fixture()).unwrap();
    assert_eq!(card_proof, proof);
    let host = HostAuthentication::begin(&mut a, fixture(), &card_proof).unwrap();
    let (host, external) = host.external_authenticate(0x84, 3).unwrap();
    assert_eq!(external.command().data, auth);
    let mut card = card.accept(external.command()).unwrap();
    let mut host = host.finish(0x9000).unwrap();

    let command = Command {
        header: [0x80, 0xca, 0, 0],
        data: b"card data",
    };
    let mut wire = [0; 64];
    let mut plaintext = [0xa5; 32];
    assert_eq!(host.protect(command, &mut wire[..5]), Err(Error::Limit));
    let secured = host.protect(command, &mut wire).unwrap();
    assert_eq!(card.unprotect(secured, &mut plaintext).unwrap(), command);
    let length = host.protect(command, &mut wire).unwrap().len();
    wire[length - 1] ^= 1;
    plaintext.fill(0xa5);
    assert_eq!(
        card.unprotect(&wire[..length], &mut plaintext),
        Err(Error::Invalid)
    );
    assert_eq!(plaintext, [0xa5; 32]);
}

#[cfg(all(tc_capability = "scp02-host", tc_capability = "scp02-card"))]
#[test]
fn scp02_implicit_and_response_mac() {
    fn implicit() -> Implicit<'static> {
        Implicit {
            keys: keys(0x3a),
            data_encryption: &KEY,
            sequence_counter: &[0, 1],
            application_aid: &[0xa0, 0, 0, 0, 3],
        }
    }
    for (status_word, corrupt) in [(0x9000, false), (0x9000, true), (0x6985, false)] {
        let mut a = SessionStorage::new();
        let mut b = SessionStorage::new();
        let mut host = Host::implicit(&mut a, implicit()).unwrap();
        let mut card = Card::implicit(&mut b, implicit()).unwrap();
        let mut wire = [0; 64];
        let mut plaintext = [0; 32];
        let begin = Command {
            header: [0x80, 0x7a, 0x10, 1],
            data: &[0],
        };
        let protected = host.protect(begin, &mut wire).unwrap();
        let decoded = card.unprotect(protected, &mut plaintext).unwrap();
        host.begin_response_mac(begin).unwrap();
        card.begin_response_mac(decoded).unwrap();
        let mut reply = [0; 32];
        let protected = card
            .protect_response(decoded, 0x9000, b"reply", &mut reply)
            .unwrap();
        let reply = host
            .unprotect_response(begin, protected, &mut plaintext)
            .unwrap();
        assert_eq!(reply.status_word, 0x9000);
        assert_eq!(reply.data, b"reply");

        let end = Command {
            header: [0x80, 0x78, 0, 3],
            data: &[],
        };
        let protected = host.protect(end, &mut wire).unwrap();
        let decoded = card.unprotect(protected, &mut plaintext).unwrap();
        let mut mac = card.end_response_mac(decoded).unwrap();
        if corrupt {
            mac[0] ^= 1;
        }
        let received = if status_word == 0x9000 { &mac[..] } else { &[] };
        let ended = host.finish_response_mac(end, status_word, received);
        if status_word == 0x9000 && !corrupt {
            ended.unwrap();
        } else {
            assert_eq!(ended, Err(Error::Invalid));
            assert_eq!(host.protect(end, &mut wire), Err(Error::Argument));
        }
    }
}

#[cfg(tc_capability = "scp02-card")]
#[test]
fn scp02_card_challenge_matches_independent_retail_mac() {
    let mut storage = SessionStorage::new();
    let aid = [0xa0, 0, 0, 0, 3, 0, 0, 0];
    assert_eq!(
        storage.derive_scp02_card_challenge(&KEY, &aid),
        Ok([0xb6, 0xad, 0x9a, 0x63, 0x97, 0x2f])
    );
    assert_eq!(
        storage.derive_scp02_card_challenge(&KEY, &aid[..4]),
        Err(Error::Argument)
    );
}
