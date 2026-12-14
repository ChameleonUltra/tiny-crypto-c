// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

#![cfg(all(
    tc_capability = "scp03-host-core",
    tc_capability = "scp03-s8",
    tc_capability = "scp03-aes128-core"
))]

use tiny_crypto_rust::{
    scp03::{Challenges, Configuration, Host, PendingHostAuthentication},
    Error,
};

#[test]
fn session_storage_matches_native_layout() {
    use tiny_crypto_rust::scp03::{storage_layout, storage_words, KeyWidth};

    let layout = storage_layout(KeyWidth::Aes128).unwrap();
    assert!(core::mem::align_of::<u64>() % layout.align() == 0);
    assert_eq!(
        storage_words(KeyWidth::Aes128),
        Some(layout.size().div_ceil(core::mem::size_of::<u64>()))
    );
}

#[test]
fn authenticates_gp4net_transcript_and_wipes_storage() {
    // Same pinned Gp4Net transcript as the C SCP03 test.
    let encryption = *b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
    let mac = *b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";
    let challenges = Challenges::s8(
        b"\x00\x01\x02\x03\x04\x05\x06\x07",
        b"\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
    );
    let configuration = Configuration {
        implementation: 0x60,
        encryption_key: &encryption,
        mac_key: &mac,
    };
    let card_cryptogram = b"\x6e\x3e\x56\x09\x16\x76\x3f\xaa";
    let mut storage = [0u64; 32];
    let mut tampered = *card_cryptogram;
    tampered[0] ^= 1;
    assert!(matches!(
        Host::start(&mut storage, &configuration, challenges, &tampered),
        Err(Error::Invalid)
    ));
    assert_eq!(storage, [0; 32]);

    #[cfg(tc_capability = "scp03-card-core")]
    {
        use tiny_crypto_rust::scp03::Card;
        let mut output = [0; 16];
        let (card, output) =
            Card::start(&mut storage, &configuration, challenges, &mut output).unwrap();
        assert_eq!(output, card_cryptogram);
        drop(card);
        assert_eq!(storage, [0; 32]);
    }
    let peer = {
        let host_challenge = *b"\x00\x01\x02\x03\x04\x05\x06\x07";
        let card_challenge = *b"\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
        Host::start(
            &mut storage,
            &configuration,
            Challenges::s8(&host_challenge, &card_challenge),
            card_cryptogram,
        )
        .unwrap()
    };
    use tiny_crypto_rust::{
        apdu::{LengthFormat, Response},
        scp03::SecurityLevel,
    };
    let mut authentication = [0; 32];
    let (pending, command): (PendingHostAuthentication<'_>, _) = peer
        .external_authenticate(
            0x84,
            SecurityLevel::CommandAndResponseEncryption,
            &mut authentication,
        )
        .unwrap();
    let mut encoded = [0; 37];
    assert!(matches!(
        command.encode(LengthFormat::Short, &mut encoded),
        Err(Error::Unsupported)
    ));
    let wire = command
        .encode_proprietary(LengthFormat::Short, &mut encoded)
        .unwrap();
    assert_eq!(&wire[..5], &[0x84, 0x82, 0x33, 0x00, 0x10]);
    assert_eq!(&wire[5..13], b"\xc4\x4d\x56\xde\xd3\x51\xf5\xa4");
    #[cfg(tc_capability = "scp03-card-core")]
    use tiny_crypto_rust::scp03::Card;
    #[cfg(tc_capability = "scp03-card-core")]
    let mut card_storage = [0u64; 32];
    #[cfg(tc_capability = "scp03-card-core")]
    let active_card = {
        let card = {
            let host_challenge = *b"\x00\x01\x02\x03\x04\x05\x06\x07";
            let card_challenge = *b"\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
            let challenges = Challenges::s8(&host_challenge, &card_challenge);
            let mut cryptogram = [0; 16];
            let (card, output) = Card::start(
                &mut card_storage,
                &configuration,
                challenges,
                &mut cryptogram,
            )
            .unwrap();
            assert_eq!(output, card_cryptogram);
            card
        };
        card.accept_external_authentication(&command).unwrap()
    };
    let active = pending
        .finish(Response::parse(&[0x90, 0x00]).unwrap())
        .unwrap();
    let clear = tiny_crypto_rust::apdu::Command::new(0xc7, 0xca, [0x9f, 0x7f])
        .with_data(b"query")
        .expecting(core::num::NonZeroU32::new(8).unwrap());
    let mut protected = [0; 32];
    let required = active.protect_command_capacity(&clear).unwrap();
    let active = match active.protect_command(&clear, &mut protected[..required - 1]) {
        Err(tiny_crypto_rust::TransitionError::Buffer {
            state,
            required: needed,
        }) => {
            assert_eq!(needed, required);
            state
        }
        _ => panic!("short output should return the current host state"),
    };
    let (awaiting, command) = active
        .protect_command(&clear, &mut protected[..required])
        .unwrap();
    assert_eq!(command.data().len(), required);
    #[cfg(tc_capability = "scp03-card-core")]
    {
        use tiny_crypto_rust::apdu::StatusWord;
        let required_clear = active_card.unprotect_command_capacity(&command).unwrap();
        assert!(required_clear < required);
        let mut decoded = [0xa5; 32];
        let active_card =
            match active_card.unprotect_command(&command, &mut decoded[..required_clear - 1]) {
                Err(tiny_crypto_rust::TransitionError::Buffer { state, required }) => {
                    assert_eq!(required, required_clear);
                    state
                }
                _ => panic!("short output should return the current card state"),
            };
        assert_eq!(decoded, [0xa5; 32]);
        let (replying, received) = active_card
            .unprotect_command(&command, &mut decoded[..required_clear])
            .unwrap();
        assert_eq!(
            received,
            clear.expecting(core::num::NonZeroU32::new(24).unwrap())
        );
        let mut response_wire = [0; 34];
        let answer = Response::from_parts(b"response", StatusWord::from_bytes([0x90, 0x00]));
        let required_reply = replying.protect_response_capacity(answer).unwrap();
        let replying =
            match replying.protect_response(answer, &mut response_wire[..required_reply - 1]) {
                Err(tiny_crypto_rust::TransitionError::Buffer { state, required }) => {
                    assert_eq!(required, required_reply);
                    state
                }
                _ => panic!("short output should return the pending card response"),
            };

        let (active_card, response) = replying
            .protect_response(answer, &mut response_wire[..required_reply])
            .unwrap();
        let size = response.data().len();
        let status = response.status().to_bytes();
        assert_eq!(status, [0x90, 0x00]);
        response_wire[size..size + 2].copy_from_slice(&status);
        let mut output = [0; 32];
        let wire_answer = Response::parse(&response_wire[..size + 2]).unwrap();
        let required_answer = awaiting.unprotect_response_capacity(wire_answer).unwrap();
        let awaiting =
            match awaiting.unprotect_response(wire_answer, &mut output[..required_answer - 1]) {
                Err(tiny_crypto_rust::TransitionError::Buffer { state, required }) => {
                    assert_eq!(required, required_answer);
                    state
                }
                _ => panic!("short output should return the pending host response"),
            };

        let (active, response) = awaiting
            .unprotect_response(wire_answer, &mut output[..required_answer])
            .unwrap();
        assert_eq!(response.data(), b"response");
        assert_eq!(response.status().to_bytes(), [0x90, 0x00]);
        let (awaiting, command) = active.protect_command(&clear, &mut protected).unwrap();
        let (replying, _) = active_card
            .unprotect_command(&command, &mut decoded)
            .unwrap();
        let (active_card, response) = replying
            .protect_response(answer, &mut response_wire)
            .unwrap();
        let size = response.data().len();
        let status = response.status().to_bytes();
        response_wire[size - 1] ^= 1;
        response_wire[size..size + 2].copy_from_slice(&status);
        assert!(matches!(
            awaiting.unprotect_response(
                Response::parse(&response_wire[..size + 2]).unwrap(),
                &mut output
            ),
            Err(tiny_crypto_rust::TransitionError::Failed(Error::Invalid))
        ));
        assert_eq!(output, [0; 32]);
        drop(active_card);
        assert_eq!(card_storage, [0; 32]);
    }
    #[cfg(not(tc_capability = "scp03-card-core"))]
    {
        assert!(command
            .encode_proprietary(LengthFormat::Short, &mut encoded)
            .is_ok());
        let mut output = [0; 32];
        let (active, response) = awaiting
            .unprotect_response(Response::parse(&[0x69, 0x85]).unwrap(), &mut output)
            .unwrap();
        assert!(response.data().is_empty());
        assert_eq!(response.status().to_bytes(), [0x69, 0x85]);
        drop(active);
    }
    assert_eq!(storage, [0; 32]);
}

#[test]
fn uses_one_channel_exchange_per_protected_apdu() {
    use core::num::{NonZeroU32, NonZeroUsize};
    use tiny_crypto_rust::{
        apdu::{
            Channel, ChannelOptions, Command, LengthFormat, SecureExchangeScratch, Transport,
            TransportError,
        },
        scp03::SecurityLevel,
    };

    struct TwoReplies(usize);
    impl Transport for TwoReplies {
        fn exchange(
            &mut self,
            command: &[u8],
            response: &mut [u8],
        ) -> Result<usize, TransportError> {
            let status = match self.0 {
                0 if command.starts_with(&[0x84, 0x82, 1, 0, 16]) => [0x90, 0x00],
                1 if command.starts_with(&[0x84, 0xca, 0, 0, 8]) && command.last() == Some(&16) => {
                    [0x6c, 0x02]
                }
                _ => return Err(TransportError),
            };
            response[..2].copy_from_slice(&status);
            self.0 += 1;
            Ok(2)
        }
    }

    let encryption = *b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
    let mac = *b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";
    let mut storage = [0u64; 32];
    let mut transport = TwoReplies(0);
    let mut channel_storage = [0; 261];
    let options = ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(3).unwrap());
    let mut channel = Channel::new(&mut transport, &mut channel_storage, options).unwrap();
    let active = {
        let host_challenge = *b"\x00\x01\x02\x03\x04\x05\x06\x07";
        let card_challenge = *b"\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
        let challenges = Challenges::s8(&host_challenge, &card_challenge);
        let configuration = Configuration {
            implementation: 0,
            encryption_key: &encryption,
            mac_key: &mac,
        };
        Host::start(
            &mut storage,
            &configuration,
            challenges,
            b"\x6e\x3e\x56\x09\x16\x76\x3f\xaa",
        )
        .unwrap()
        .activate_over(&mut channel, 0x84, SecurityLevel::CommandMac)
        .unwrap()
    };
    let command = Command::new(0x80, 0xca, [0, 0]).expecting(NonZeroU32::new(16).unwrap());
    let mut scratch = SecureExchangeScratch {
        command: &mut [0; 16],
        response: &mut [0; 16],
    };
    let (active, answer) = active
        .exchange(&mut channel, &command, &mut scratch, &mut [])
        .unwrap();
    assert_eq!(answer.status().to_bytes(), [0x6c, 0x02]);
    assert_eq!(channel.exchanges_left(), 1);
    drop(active);
    drop(channel);
    assert_eq!(transport.0, 2);
    assert_eq!(storage, [0; 32]);
}

#[cfg(tc_capability = "scp03-card-core")]
#[test]
fn changes_response_protection_between_commands_and_aborts() {
    use tiny_crypto_rust::{
        apdu::{Command, Response, StatusWord},
        scp03::{storage_words, Card, KeyWidth, ResponseProtection, SecurityLevel},
    };

    let count = storage_words(KeyWidth::Aes128).unwrap();
    let mut host_storage = vec![0; count];
    let mut card_storage = vec![0; count];
    let mut cryptogram = [0; 8];
    let mut authentication = [0; 16];
    let configuration = Configuration {
        implementation: 0x60,
        encryption_key: &[0x17; 16],
        mac_key: &[0x92; 16],
    };
    let challenges = Challenges::s8(&[0x12; 8], &[0x34; 8]);
    let (card, tag) = Card::start(
        &mut card_storage,
        &configuration,
        challenges,
        &mut cryptogram,
    )
    .unwrap();
    let (host, command) = Host::start(&mut host_storage, &configuration, challenges, tag)
        .unwrap()
        .external_authenticate(0x84, SecurityLevel::CommandEncryption, &mut authentication)
        .unwrap();
    let mut card = card.accept_external_authentication(&command).unwrap();
    let ok = StatusWord::from_bytes([0x90, 0]);
    let mut host = host.finish(Response::from_parts(&[], ok)).unwrap();
    assert_eq!(host.end_rmac(), Err(Error::Invalid));
    assert_eq!(card.end_rmac(), Err(Error::Invalid));

    let query = Command::new(0x80, 0xca, [0, 0])
        .with_data(b"test")
        .expecting(core::num::NonZeroU32::new(8).unwrap());
    let answer = Response::from_parts(b"response", ok);
    let mut protected_command = [0; 32];
    let mut plaintext_command = [0; 32];
    let mut protected_response = [0; 32];
    let mut plaintext_response = [0; 32];
    for (protection, wire_size) in [
        (Some(ResponseProtection::Mac), 16),
        (Some(ResponseProtection::MacAndEncryption), 24),
        (None, 8),
    ] {
        if let Some(protection) = protection {
            host.begin_rmac(protection).unwrap();
            card.begin_rmac(protection).unwrap();
            assert_eq!(host.begin_rmac(protection), Err(Error::Invalid));
            assert_eq!(card.begin_rmac(protection), Err(Error::Invalid));
        }
        let (pending_host, wire) = host
            .protect_command(&query, &mut protected_command)
            .unwrap();
        let (pending_card, clear) = card
            .unprotect_command(&wire, &mut plaintext_command)
            .unwrap();
        assert_eq!(
            clear,
            query.expecting(core::num::NonZeroU32::new(wire_size as u32).unwrap())
        );
        let (next_card, wire) = pending_card
            .protect_response(answer, &mut protected_response)
            .unwrap();
        assert_eq!(wire.data().len(), wire_size);
        let (next_host, clear) = pending_host
            .unprotect_response(wire, &mut plaintext_response)
            .unwrap();
        assert_eq!(clear.data(), answer.data());
        assert_eq!(clear.status(), ok);
        host = next_host;
        card = next_card;
        if protection.is_some() {
            host.end_rmac().unwrap();
            card.end_rmac().unwrap();
        }
    }
    host.abort();
    card.abort();
    assert!(host_storage.iter().all(|&word| word == 0));
    assert!(card_storage.iter().all(|&word| word == 0));
}

#[cfg(tc_capability = "scp03-card-core")]
#[test]
fn protected_exchange_separates_wire_and_clear_response_limits() {
    use core::num::{NonZeroU32, NonZeroUsize};
    use tiny_crypto_rust::{
        apdu::{
            Channel, ChannelOptions, Command, LengthFormat, Response, SecureExchangeScratch,
            StatusWord, Transport, TransportError,
        },
        scp03::{ActiveCard, Card, SecurityLevel},
    };

    struct CardTransport<'a> {
        card: Option<ActiveCard<'a>>,
        clear: &'a [u8],
        wire_ne: u8,
        calls: usize,
    }

    impl Transport for CardTransport<'_> {
        fn exchange(
            &mut self,
            command: &[u8],
            response: &mut [u8],
        ) -> Result<usize, TransportError> {
            self.calls += 1;
            if command.len() != 14
                || command[..5] != [0x84, 0xca, 0, 0, 8]
                || command[13] != self.wire_ne
            {
                return Err(TransportError);
            }
            let command = Command::new(command[0], command[1], [0, 0]).with_data(&command[5..13]);
            let (card, _) = self
                .card
                .take()
                .unwrap()
                .unprotect_command(&command, &mut [])
                .unwrap();
            let (card, protected) = card
                .protect_response(
                    Response::from_parts(self.clear, StatusWord::from_bytes([0x90, 0])),
                    response,
                )
                .unwrap();
            let size = protected.data().len();
            response[size..size + 2].copy_from_slice(&[0x90, 0]);
            self.card = Some(card);
            Ok(size + 2)
        }
    }

    let full_short = [0x7b; 248];
    for (expected, clear, wire_ne, security, accepted) in [
        (
            3,
            b"abc".as_slice(),
            24,
            SecurityLevel::CommandAndResponseEncryption,
            true,
        ),
        (
            0,
            b"".as_slice(),
            8,
            SecurityLevel::CommandAndResponseEncryption,
            true,
        ),
        (
            3,
            b"abcd".as_slice(),
            24,
            SecurityLevel::CommandAndResponseEncryption,
            false,
        ),
        (
            256,
            full_short.as_slice(),
            0,
            SecurityLevel::CommandAndResponseMac,
            true,
        ),
    ] {
        let configuration = Configuration {
            implementation: 0x60,
            encryption_key: &[0x17; 16],
            mac_key: &[0x92; 16],
        };
        let challenges = Challenges::s8(&[0x12; 8], &[0x34; 8]);
        let mut host_storage = [0u64; 32];
        let mut card_storage = [0u64; 32];
        let mut cryptogram = [0; 8];
        let (card, cryptogram) = Card::start(
            &mut card_storage,
            &configuration,
            challenges,
            &mut cryptogram,
        )
        .unwrap();
        let mut auth = [0; 16];
        let (host, command) =
            Host::start(&mut host_storage, &configuration, challenges, cryptogram)
                .unwrap()
                .external_authenticate(0x84, security, &mut auth)
                .unwrap();
        let card = card.accept_external_authentication(&command).unwrap();
        let host = host
            .finish(Response::from_parts(&[], StatusWord::from_bytes([0x90, 0])))
            .unwrap();
        let command = Command::new(0x80, 0xca, [0, 0]);
        let command = match NonZeroU32::new(expected) {
            Some(expected) => command.expecting(expected),
            None => command,
        };
        let mut transport = CardTransport {
            card: Some(card),
            clear,
            wire_ne,
            calls: 0,
        };
        let mut channel_storage = [0; 261];
        let mut channel = Channel::new(
            &mut transport,
            &mut channel_storage,
            ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(2).unwrap()),
        )
        .unwrap();
        let mut output = [0xa5; 256];
        let mut scratch = SecureExchangeScratch {
            command: &mut [0; 32],
            response: &mut [0; 258],
        };
        match (
            host.exchange(&mut channel, &command, &mut scratch, &mut output),
            accepted,
        ) {
            (Ok((host, answer)), true) => {
                assert_eq!(answer.data(), clear);
                assert_eq!(answer.status().to_bytes(), [0x90, 0]);
                drop(host);
            }
            (Err(Error::Invalid), false) => assert_eq!(output, [0; 256]),
            _ => panic!("unexpected exchange result"),
        }
        drop(channel);
        assert_eq!(transport.calls, 1);
        assert_eq!(host_storage, [0; 32]);
    }
}
