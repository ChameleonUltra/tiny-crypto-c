// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "scp11-card-core",
    tc_capability = "scp11b",
    tc_capability = "scp11-p256-core",
    tc_capability = "scp11-aes128-core"
))]

use tiny_crypto_rust::{
    ec::{KeyWorkspace, WorkBudget},
    scp11::*,
};

fn decode(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|part| u8::from_str_radix(core::str::from_utf8(part).unwrap(), 16).unwrap())
        .collect()
}

fn points() -> (Vec<u8>, Vec<u8>) {
    let generator = decode(concat!(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    ));
    let doubled_generator = decode(concat!(
        "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
    ));
    (generator, doubled_generator)
}

#[test]
fn derive_scp11b_card_keys_with_only_the_host_ephemeral_point() {
    let (host, _) = points();
    let mut card_static = [0u8; 32];
    let mut card_ephemeral = [0u8; 32];
    card_static[31] = 1;
    card_ephemeral[31] = 2;
    let agreement = KeyAgreement {
        role: AgreementRole::Card,
        variant: Variant::B,
        curve: Curve::P256,
        local_static_private: Some(&card_static),
        local_ephemeral_private: Some(&card_ephemeral),
        peer_static_public: None,
        peer_ephemeral_public: Some(&host),
        shared_info: &[0x3c, 0x88, 0x10],
    };
    let mut storage = [0xa5; 80];
    let mut workspace = HandshakeWorkspace {
        ec: &mut KeyWorkspace::new(),
        budget: &mut WorkBudget::new(u32::MAX),
        scratch: &mut [0; 63],
    };
    assert!(matches!(
        agreement.derive(KeyWidth::Aes128, &mut storage, &mut workspace),
        Err(tiny_crypto_rust::Error::Limit)
    ));
    let mut scratch = [0; 64];
    workspace.scratch = &mut scratch;
    let keys = agreement
        .derive(KeyWidth::Aes128, &mut storage, &mut workspace)
        .unwrap();
    // First 16 bytes of SHA-256(x(2G) || x(G) || 00000001 || 3c8810), via Python hashlib.
    assert_eq!(
        keys.receipt_key(),
        decode("e699dfa6c3e00b41b8d2ad1f9c1086d5")
    );
}

#[test]
fn card_generates_reply_and_clears_provisional_session() {
    let (generator, doubled_generator) = points();
    let mut command = vec![
        0xa6, 13, 0x90, 2, 0x11, 0, 0x95, 1, 0x3c, 0x80, 1, 0x88, 0x81, 1, 16, 0x5f, 0x49, 65,
    ];
    command.extend(&generator);
    let mut card_static = [0u8; 32];
    let mut card_ephemeral = [0u8; 32];
    card_static[31] = 1;
    card_ephemeral[31] = 2;
    let mut keys = [0xa5; 80];
    let mut scratch = [0x5a; 67];
    let mut workspace = KeyWorkspace::new();
    let mut budget = WorkBudget::new(u32::MAX);
    let mut output = [0u8; 86];
    let card = CardHandshake::parse(Curve::P256, 0x11, &command).unwrap();
    assert_eq!(card.scratch_bytes(Identifiers::default()), Ok(67));
    let reply = card
        .reply(
            CardCredentials {
                trusted_host: None,
                static_private: &card_static,
                ephemeral_private: Some(&card_ephemeral),
                public_point: &doubled_generator,
            },
            Identifiers::default(),
            &mut keys,
            &mut HandshakeWorkspace {
                ec: &mut workspace,
                budget: &mut budget,
                scratch: &mut scratch,
            },
            &mut output,
        )
        .unwrap();
    assert_eq!(&reply.response_data()[..3], &[0x5f, 0x49, 65]);
    assert_eq!(&reply.response_data()[3..68], doubled_generator);
    let mut storage = vec![0u64; storage_words(KeyWidth::Aes128).unwrap()];
    let provisional = reply.activate(&mut storage, Mode::S8, None).unwrap();
    drop(provisional);
    assert!(keys.iter().all(|byte| *byte == 0));
    assert!(scratch.iter().all(|byte| *byte == 0));
    assert!(storage.iter().all(|word| *word == 0));
}

#[cfg(tc_capability = "scp11-host-core")]
#[test]
fn bound_identifiers_size_the_handshake_scratch() {
    use tiny_crypto_rust::{
        apdu::{Response, StatusWord},
        Error,
    };

    let (generator, doubled_generator) = points();
    let mut generator_scalar = [0; 32];
    let mut doubled_scalar = [0; 32];
    generator_scalar[31] = 1;
    doubled_scalar[31] = 2;
    let identifiers = Identifiers::SecurityDomain {
        sin: b"sin00001",
        sdin: b"sdin0001",
    };

    for enough in [false, true] {
        let mut command_wire = [0; 91];
        let host = {
            let host_id = *b"host01";
            let mut parameters = Parameters::new(
                Variant::B,
                KeyWidth::Aes128,
                KeyUsage::CommandAndResponseEncryption,
                0x11,
            );
            parameters.host_id = Some(&host_id);
            HostHandshake::prepare(Curve::P256, parameters, &generator, &mut command_wire).unwrap()
        };
        assert_eq!(host.scratch_bytes(identifiers), Ok(92));
        assert_eq!(
            host.scratch_bytes(Identifiers::default()),
            Err(Error::Invalid)
        );
        assert_eq!(
            host.scratch_bytes(Identifiers::SecurityDomain {
                sin: &[0; 256],
                sdin: b"sdin0001",
            }),
            Err(Error::Limit)
        );

        let mut keys = [0; 80];
        let mut scratch = [0; 92];
        let mut ec = KeyWorkspace::new();
        let mut budget = WorkBudget::new(u32::MAX);
        let mut output = [0; 86];
        let card = CardHandshake::parse(Curve::P256, 0x11, host.command_data()).unwrap();
        assert_eq!(card.scratch_bytes(identifiers), Ok(92));
        let credentials = || CardCredentials {
            trusted_host: None,
            static_private: &generator_scalar,
            ephemeral_private: Some(&doubled_scalar),
            public_point: &doubled_generator,
        };
        let card = if enough {
            card
        } else {
            assert!(matches!(
                card.reply(
                    credentials(),
                    identifiers,
                    &mut keys,
                    &mut HandshakeWorkspace {
                        ec: &mut ec,
                        budget: &mut budget,
                        scratch: &mut scratch[..91],
                    },
                    &mut output,
                ),
                Err(Error::Limit)
            ));
            assert_eq!(budget.remaining(), u32::MAX);
            CardHandshake::parse(Curve::P256, 0x11, host.command_data()).unwrap()
        };

        let reply = card
            .reply(
                credentials(),
                identifiers,
                &mut keys,
                &mut HandshakeWorkspace {
                    ec: &mut ec,
                    budget: &mut budget,
                    scratch: &mut scratch,
                },
                &mut output,
            )
            .unwrap();
        assert_eq!(scratch, [0; 92]);

        let remaining = budget.remaining();
        let mut host_keys = [0; 80];
        let scratch_length = if enough { 92 } else { 91 };
        let result = host.confirm(
            Response::from_parts(reply.response_data(), StatusWord::from_bytes([0x90, 0])),
            HostCredentials {
                trusted_card: &generator,
                static_private: None,
                ephemeral_private: &generator_scalar,
            },
            identifiers,
            &mut host_keys,
            &mut HandshakeWorkspace {
                ec: &mut ec,
                budget: &mut budget,
                scratch: &mut scratch[..scratch_length],
            },
        );
        if enough {
            assert!(result.is_ok());
            assert!(budget.remaining() < remaining);
        } else {
            assert!(matches!(result, Err(Error::Limit)));
            assert_eq!(budget.remaining(), remaining);
        }
    }
}

#[cfg(all(tc_capability = "scp11-host-core", tc_capability = "scp11c"))]
#[test]
fn scp11c_checks_the_verified_command_with_the_card_policy() {
    use tiny_crypto_rust::{
        apdu::{Command, Response, StatusWord},
        Error,
    };

    use tiny_crypto_rust::scp11::authorization::{AidRule, Authorizations};

    let (generator, doubled_generator) = points();
    let mut one = [0; 32];
    let mut two = [0; 32];
    one[31] = 1;
    two[31] = 2;
    struct PolicyPanic;

    let aid = [0xa0, 0, 0, 1, 0x51];
    for (accepts, usage, mode) in [
        (Some(true), KeyUsage::CommandAndResponseEncryption, Mode::S8),
        (
            Some(false),
            KeyUsage::CommandAndResponseEncryption,
            Mode::S16,
        ),
        (None, KeyUsage::CommandAndResponseEncryption, Mode::S8),
        (Some(true), KeyUsage::CommandEncryption, Mode::S8),
    ] {
        let prefix = if accepts == Some(true) { 0x51 } else { 0x52 };
        let bf20 = [0xe3, 7, 0x90, 5, 0xa0, 0, 0, 1, prefix];
        let rules = Authorizations::parse(&bf20).unwrap();
        let mut command_wire = [0; 91];
        let mut response_wire = [0; 88];
        let mut host_keys = [0; 80];
        let mut card_keys = [0; 80];
        let mut scratch = [0; 83];
        let mut workspace = KeyWorkspace::new();
        let mut budget = WorkBudget::new(u32::MAX);
        let mut parameters = Parameters::new(Variant::C, KeyWidth::Aes128, usage, 0x11);
        parameters.host_id = Some(b"host01");
        let identifiers = Identifiers::CardGroup(b"group001");
        let host =
            HostHandshake::prepare(Curve::P256, parameters, &generator, &mut command_wire).unwrap();
        assert_eq!(host.scratch_bytes(identifiers), Ok(83));
        assert_eq!(
            host.scratch_bytes(Identifiers::SecurityDomain {
                sin: b"group001",
                sdin: b"sdin0001",
            }),
            Err(Error::Invalid)
        );
        let card = CardHandshake::parse(Curve::P256, 0x11, host.command_data()).unwrap();
        assert_eq!(card.scratch_bytes(identifiers), Ok(83));
        let card = card
            .reply(
                CardCredentials {
                    trusted_host: Some(&doubled_generator),
                    static_private: &one,
                    ephemeral_private: None,
                    public_point: &generator,
                },
                identifiers,
                &mut card_keys,
                &mut HandshakeWorkspace {
                    ec: &mut workspace,
                    budget: &mut budget,
                    scratch: &mut scratch,
                },
                &mut response_wire[..86],
            )
            .unwrap();
        let mut reply = card.response_data().to_vec();
        reply.extend([0x90, 0]);
        let host = host
            .confirm(
                Response::parse(&reply).unwrap(),
                HostCredentials {
                    trusted_card: &generator,
                    static_private: Some(&two),
                    ephemeral_private: &one,
                },
                identifiers,
                &mut host_keys,
                &mut HandshakeWorkspace {
                    ec: &mut workspace,
                    budget: &mut budget,
                    scratch: &mut scratch,
                },
            )
            .unwrap();
        let mut host_storage = [0; 32];
        let mut card_storage = [0; 32];
        let mut calls = Vec::new();
        let mut check = |command: CardCommand<'_>| {
            calls.push((
                command.instruction,
                command.parameters,
                command.data.to_vec(),
            ));
            if accepts.is_none() {
                std::panic::panic_any(PolicyPanic);
            }
            rules.check_aid(AidRule::Application, command.data).is_ok()
        };
        let mut policy = CardPolicy::new(&mut check);
        let host = host.activate(&mut host_storage, mode).unwrap();
        let card = card
            .activate(&mut card_storage, mode, Some(&mut policy))
            .unwrap();
        let mut wire_command = [0; 40];
        let mut clear_command = [0xa5; 40];
        if usage == KeyUsage::CommandEncryption {
            let command = Command::new(0x80, 0xca, [1, 2]).with_data(&aid);
            let required = host.protect_command_capacity(&command).unwrap();
            let (host, protected) = host
                .protect_offline_command(&command, &mut wire_command[..required])
                .unwrap();
            let required = card.unprotect_command_capacity(&protected).unwrap();
            let card = match card
                .unprotect_offline_command(&protected, &mut clear_command[..required - 1])
            {
                Err(tiny_crypto_rust::TransitionError::Buffer {
                    state,
                    required: needed,
                }) => {
                    assert_eq!(needed, required);
                    state
                }
                _ => panic!("short output should return the provisional offline card state"),
            };
            assert_eq!(clear_command, [0xa5; 40]);

            let (card, clear) = card
                .unprotect_offline_command(&protected, &mut clear_command[..required])
                .unwrap();
            assert_eq!(clear, command);
            let (host, protected) = host
                .protect_offline_command(&command, &mut wire_command)
                .unwrap();
            let (card, clear) = card
                .unprotect_offline_command(&protected, &mut clear_command)
                .unwrap();
            assert_eq!(clear, command);
            host.abort();
            card.abort();
            assert_eq!(calls.len(), 2);
            assert_eq!(host_storage, [0; 32]);
            assert_eq!(card_storage, [0; 32]);
            continue;
        }
        let (host, protected) = host
            .protect_command(
                &Command::new(0x80, 0xca, [1, 2])
                    .with_data(&aid)
                    .expecting(core::num::NonZeroU32::new(6).unwrap()),
                &mut wire_command,
            )
            .unwrap();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            card.unprotect_command(&protected, &mut clear_command)
        })) {
            Ok(Ok((pending, _))) if accepts == Some(true) => {
                let mut wire = [0; 40];
                let (card, protected) = pending
                    .protect_response(
                        Response::from_parts(b"answer", StatusWord::from_bytes([0x90, 0])),
                        &mut wire,
                    )
                    .unwrap();
                let mut output = [0; 40];
                let (host, answer) = host.unprotect_response(protected, &mut output).unwrap();
                assert_eq!(answer.data(), b"answer");
                host.abort();
                card.abort();
            }
            Ok(Err(tiny_crypto_rust::TransitionError::Failed(Error::Invalid)))
                if accepts == Some(false) =>
            {
                drop(host)
            }
            Err(panic) if accepts.is_none() && panic.is::<PolicyPanic>() => drop(host),
            _ => panic!("unexpected command authorization result"),
        }
        if accepts != Some(true) {
            assert_eq!(&clear_command[..16], &[0; 16]);
            assert_eq!(&clear_command[16..], &[0xa5; 24]);
        }
        assert_eq!(calls, [(0xca, [1, 2], aid.to_vec())]);
        assert_eq!(host_storage, [0; 32]);
        assert_eq!(card_storage, [0; 32]);
    }
}
