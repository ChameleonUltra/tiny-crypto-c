// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    decode_hex, ffi,
    scp_tdea::{
        derive_scp02_card_challenge, Card, CardAuthentication, Command, Error, Explicit, Host,
        HostAuthentication, Implicit, Keys, Proof, Protocol,
    },
};

const KEY: &[u8; 16] = b"@ABCDEFGHIJKLMNO";
const AID: &[u8] = &[0xa0, 0, 0, 0, 3, 0, 0, 0];
const REQUEST: Command<'static> = Command {
    header: [0x80, 0xca, 0, 0],
    data: &[0xde, 0xad, 0, 0xbe, 0xef],
};

fn keys(implementation: u8) -> Keys<'static> {
    Keys {
        implementation,
        encryption: KEY,
        mac: KEY,
    }
}

fn exchange(host: &mut Host, card: &mut Card) {
    let mut wire = [0; 260];
    let mut plain = [0; 255];
    let bytes = host.protect(REQUEST, &mut wire).unwrap();
    assert_eq!(card.unprotect(bytes, &mut plain).unwrap(), REQUEST);
}

fn response_mac(host: &mut Host, card: &mut Card, tamper: bool) {
    let begin = Command {
        header: [0x80, 0x7a, 0x10, 1],
        data: &[0],
    };
    let mut wire = [0; 260];
    let mut plain = [0; 255];
    let command = host.protect(begin, &mut wire).unwrap();
    let decoded = card.unprotect(command, &mut plain).unwrap();
    host.begin_response_mac(begin).unwrap();
    card.begin_response_mac(decoded).unwrap();
    let response = card
        .protect_response(decoded, 0x9000, b"message", &mut wire)
        .unwrap();
    let result = host
        .unprotect_response(begin, response, &mut plain)
        .unwrap();
    assert_eq!(result.status_word, 0x9000);
    assert_eq!(result.data, b"message");
    let end = Command {
        header: [0x80, 0x78, 0, 3],
        data: &[],
    };
    let command = host.protect(end, &mut wire).unwrap();
    let decoded = card.unprotect(command, &mut plain).unwrap();
    let mut tag = card.end_response_mac(decoded).unwrap();
    tag[0] ^= u8::from(tamper);
    let result = host.finish_response_mac(end, 0x9000, &tag);
    if tamper {
        assert_eq!(result, Err(Error(ffi::TC_FFI_INVALID)));
        assert!(host.protect(REQUEST, &mut wire).is_err());
    } else {
        result.unwrap();
    }
}

fn authenticate(input: Explicit<'_>, expected_proof: &str, expected_command: &str) -> (Host, Card) {
    let mut derived = input.derive_keys().unwrap();
    for (peer, expected) in [
        (Proof::Card, expected_proof),
        (Proof::Host, &expected_command[..16]),
    ] {
        let mut value = derived.cryptogram(peer).unwrap();
        assert_eq!(value.as_slice(), decode_hex(expected));
        derived.verify(peer, &value).unwrap();
        value[0] ^= 1;
        assert_eq!(
            derived.verify(peer, &value),
            Err(Error(ffi::TC_FFI_INVALID))
        );
    }
    let (card, proof) = CardAuthentication::begin(input).unwrap();
    assert_eq!(proof.as_slice(), decode_hex(expected_proof));
    let mut incorrect = proof;
    incorrect[0] ^= 1;
    assert_eq!(
        HostAuthentication::begin(input, &incorrect).err(),
        Some(Error(ffi::TC_FFI_INVALID))
    );
    let host = HostAuthentication::begin(input, &proof).unwrap();
    let (pending, external) = host.external_authenticate(0x84, 3).unwrap();
    let command = external.command();
    assert_eq!(command.header, [0x84, 0x82, 3, 0]);
    assert_eq!(command.data, decode_hex(expected_command));
    let card = card.accept(command).unwrap();
    (pending.finish(0x9000).unwrap(), card)
}

pub fn check(mode: &str) {
    let full = mode == "full";
    let host = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let scp01 = Explicit::Scp01 {
        keys: keys(0x15),
        host,
        card: &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33],
    };
    let scp02 = Explicit::Scp02 {
        keys: keys(0x35),
        data_encryption: KEY,
        host,
        card: &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11],
        sequence_counter: &[0, 1],
    };
    for (protocol, input, expected_proof, expected_command) in [
        (
            Protocol::Scp01,
            scp01,
            "d9060a3c0d229b55",
            "059649b49ddcea9728a6820ff9c447e4",
        ),
        (
            Protocol::Scp02,
            scp02,
            "9fb4a9227081e1d0",
            "774051b32e61e04622bf4e93d8c18334",
        ),
    ] {
        assert_eq!(protocol.session_layout().is_some(), full);
        assert_eq!(protocol.check_implementation(0x15).is_ok(), full);
        assert!(protocol.check_implementation(0x80).is_err());
        if !full {
            assert_eq!(
                CardAuthentication::begin(input).err(),
                Some(Error(ffi::TC_FFI_UNSUPPORTED))
            );
            assert_eq!(
                HostAuthentication::begin(input, &[0; 8]).err(),
                Some(Error(ffi::TC_FFI_UNSUPPORTED))
            );
            continue;
        }
        let (mut host, mut card) = authenticate(input, expected_proof, expected_command);
        exchange(&mut host, &mut card);
        if protocol == Protocol::Scp02 {
            response_mac(&mut host, &mut card, false);
            let (mut other_host, mut other_card) =
                authenticate(input, expected_proof, expected_command);
            response_mac(&mut other_host, &mut other_card, true);
        }
        let mut tampered = host.protect(REQUEST, &mut [0; 260]).unwrap().to_vec();
        host.abort().unwrap();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            card.unprotect(&tampered, &mut [0; 255]),
            Err(Error(ffi::TC_FFI_INVALID))
        );
        card.abort().unwrap();
    }
    let challenge = derive_scp02_card_challenge(KEY, AID);
    if !full {
        assert_eq!(challenge, Err(Error(ffi::TC_FFI_UNSUPPORTED)));
        return;
    }
    assert_eq!(challenge.unwrap(), [0xb6, 0xad, 0x9a, 0x63, 0x97, 0x2f]);
    let implicit = Implicit {
        keys: keys(0x1a),
        data_encryption: KEY,
        sequence_counter: &[0, 1],
        application_aid: AID,
    };
    let mut host = Host::implicit(implicit).unwrap();
    let mut card = Card::implicit(implicit).unwrap();
    exchange(&mut host, &mut card);
    assert_eq!(
        Host::implicit(Implicit {
            sequence_counter: &[0xff; 2],
            ..implicit
        })
        .err(),
        Some(Error(ffi::TC_FFI_LIMIT))
    );
    assert_eq!(
        host.protect(REQUEST, &mut [0; 1]),
        Err(Error(ffi::TC_FFI_LIMIT))
    );
}
