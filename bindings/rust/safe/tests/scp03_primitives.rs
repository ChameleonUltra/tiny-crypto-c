// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

#![cfg(all(
    any(tc_capability = "scp03-host-core", tc_capability = "scp03-card-core"),
    tc_capability = "scp03-aes128-core"
))]

use tiny_crypto_rust::{
    scp03::{primitives::*, Challenges},
    Error,
};

// Public Gp4Net AES-128 test keys, also used by tests/scp/test.c.
const ENC: &[u8; 16] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
const MAC: &[u8; 16] = b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";

fn check_handshake(challenges: Challenges<'_>, expected_host: &[u8], expected_card: &[u8]) {
    let mut storage = [0xa5; 49];
    assert!(matches!(
        SessionKeys::derive(ENC, MAC, challenges, &mut storage[..47]),
        Err(Error::Limit)
    ));
    assert_eq!(storage, [0xa5; 49]);
    {
        let keys = SessionKeys::derive(ENC, MAC, challenges, &mut storage).unwrap();
        let smac = keys.command_mac_key();
        let mut output = [0xa5; 17];
        #[cfg(tc_capability = "scp03-host-core")]
        {
            verify_card_cryptogram(smac, challenges, expected_card).unwrap();
            assert_eq!(
                verify_card_cryptogram(smac, challenges, expected_host),
                Err(Error::Invalid)
            );
            assert_eq!(
                host_cryptogram(smac, challenges, &mut output).unwrap(),
                expected_host
            );
        }
        #[cfg(tc_capability = "scp03-card-core")]
        {
            verify_host_cryptogram(smac, challenges, expected_host).unwrap();
            assert_eq!(
                verify_host_cryptogram(smac, challenges, expected_card),
                Err(Error::Invalid)
            );
            assert_eq!(
                card_cryptogram(smac, challenges, &mut output).unwrap(),
                expected_card
            );
        }
        assert_eq!(output[expected_host.len()], 0xa5);
    }
    assert_eq!(&storage[..48], &[0; 48]);
    assert_eq!(storage[48], 0xa5);
}

#[test]
fn mode_and_pseudorandom_challenge() {
    let counter = [0, 8, 0x2a];
    let aid = [0xa0, 0, 0, 0, 3, 0, 0, 0];
    let mut out = [0; 16];
    assert_eq!(check_implementation(0x40), Err(Error::Invalid));
    // Independent AES-CMAC results per Amendment D v1.2 section 6.2.2.1.
    #[cfg(tc_capability = "scp03-s8")]
    {
        check_implementation(0x70).unwrap();
        assert_eq!(
            pseudorandom_card_challenge(ENC, Mode::S8, &counter, &aid, &mut out).unwrap(),
            b"\x30\x9d\xc6\xd2\x10\x7a\x00\x6c"
        );
    }
    #[cfg(tc_capability = "scp03-s16")]
    {
        check_implementation(0x71).unwrap();
        assert_eq!(
            pseudorandom_card_challenge(ENC, Mode::S16, &counter, &aid, &mut out[..8]),
            Err(Error::Limit)
        );
        assert_eq!(
            pseudorandom_card_challenge(ENC, Mode::S16, &counter, &aid, &mut out).unwrap(),
            b"\xc3\xe3\xd8\xeb\xe3\xd3\xc0\x69\x61\x92\x6e\x97\xa8\xc1\xf9\xb8"
        );
    }
}

#[cfg(tc_capability = "scp03-s16")]
#[test]
fn s16_mutual_authentication() {
    // Independent AES-CMAC calculation using consecutive challenge bytes 00 through 1f.
    let nonce: [u8; 32] = core::array::from_fn(|i| i as u8);
    check_handshake(
        Challenges::s16(
            nonce[..16].try_into().unwrap(),
            nonce[16..].try_into().unwrap(),
        ),
        b"\xe1\x0f\x25\xd4\x8d\xce\x68\x4a\x5b\x56\xeb\x04\xae\xf8\x77\xb0",
        b"\x65\x6a\xb0\x46\x34\xd1\xda\x9c\x5c\x70\x66\x52\x59\x34\x08\x52",
    );
}

#[cfg(tc_capability = "scp03-s8")]
#[test]
fn s8_authentication_and_message_directions() {
    use core::num::NonZeroU32;
    use tiny_crypto_rust::apdu::{Command, Response, StatusWord};
    let challenges = Challenges::s8(
        b"\x00\x01\x02\x03\x04\x05\x06\x07",
        b"\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
    );
    check_handshake(
        challenges,
        b"\xc4\x4d\x56\xde\xd3\x51\xf5\xa4",
        b"\x6e\x3e\x56\x09\x16\x76\x3f\xaa",
    );
    let mut storage = [0; 48];
    let keys = SessionKeys::derive(ENC, MAC, challenges, &mut storage).unwrap();
    let count = NonZeroU32::MIN;
    let data = [1, 2, 3];
    let mut wire = [0; 17];
    let mut tag = [0; 16];
    let enc = keys.encryption_key();
    // Independent Python cryptography AES and CMAC results, counter one and zero input chain.
    assert_eq!(
        Direction::Command.encrypt(enc, count, &data, &mut wire[..15]),
        Err(Error::Limit)
    );
    let encrypted = Direction::Command
        .encrypt(enc, count, &data, &mut wire)
        .unwrap();
    assert_eq!(
        encrypted,
        b"\xf7\x0e\x53\xd9\x7f\x7f\xd9\xf8\xc5\x1e\xbf\x79\x4a\xc3\x99\x43"
    );
    let command = Command::new(0x80, 0xca, [0, 0]).with_data(encrypted);
    let (mac, chain) = command_mac(
        keys.command_mac_key(),
        Mode::S8,
        &[0; 16],
        &command,
        &mut tag,
    )
    .unwrap();
    assert_eq!(
        chain,
        *b"\xac\x2e\xfe\x93\x59\x96\x06\xc3\x3c\x4c\x39\x77\x98\x2b\x07\x90"
    );
    assert_eq!(mac, &chain[..8]);
    assert_eq!(
        Direction::Command.decrypt(enc, count, encrypted).unwrap(),
        data
    );
    let encrypted = Direction::Response
        .encrypt(enc, count, &data, &mut wire)
        .unwrap();
    assert_eq!(
        encrypted,
        b"\x90\x1d\x67\xe7\xc4\x5e\x76\x00\xa1\x90\xb2\xfb\xa4\x41\x2e\x7e"
    );
    let rmac = keys.response_mac_key();
    let response = Response::from_parts(encrypted, StatusWord::from_bytes([0x69, 0x82]));
    assert_eq!(
        response_mac(rmac, Mode::S8, &chain, response, &mut tag),
        Err(Error::Unsupported)
    );
    let response = Response::from_parts(encrypted, StatusWord::from_bytes([0x90, 0]));
    assert_eq!(
        response_mac(rmac, Mode::S8, &chain, response, &mut tag).unwrap(),
        b"\xd0\x63\xe0\x71\x46\xb2\x7e\x8f"
    );
    assert_eq!(
        Direction::Response.decrypt(enc, count, encrypted).unwrap(),
        data
    );
}
