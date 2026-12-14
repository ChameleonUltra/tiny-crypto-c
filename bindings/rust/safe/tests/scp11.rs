// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "scp11-host-core",
    tc_capability = "scp11a",
    tc_capability = "scp11-p256-core",
    tc_capability = "scp11-aes128-core"
))]

use tiny_crypto_rust::{
    apdu::{
        Channel, ChannelOptions, Command, LengthFormat, Response, SecureExchangeScratch, Transport,
        TransportError,
    },
    ec::{KeyWorkspace, WorkBudget},
    scp11::*,
    Error,
};

// Samsung OpenSCP-Java fixture at b9876fc36a5b18fb90ce03d0894f39edb08a905b.
// The native fixture records provenance in tests/scp/scp11_test.c.
const OCE_EPHEMERAL_PUBLIC: &str = "0470b0bd7863e90e32da5401188354d1f41999442fdfdcba7472b7f1e5dbbf8a32f92d9d4f9d55c60d57d39bd6d7973306cea55f7a86884096651a9ccac8239c92";
const SD_EPHEMERAL_PUBLIC: &str = "0492cafd79d7e39ea433611e9aad9742d85b3bd06f3d6055d7cde28fc44d0ab556bc0f94d2100d87727fdfa2b49033c78f07a30aa8d5a6a505e59f99fcdfb25266";
const EXPECTED_RECEIPT: &str = "0b63c42c2d5138936ff5894f10c1234f";
const EXPECTED_KEYS: &str = concat!(
    "72c54b9c68a196b6eda4b0f9cf7733fe4c6b3e83965b676f0a52b42fceb3b2d3",
    "4cbbf2f343596805b47d8dfbef766c437922ccfb7ded0806b53d81eea29a01d8",
    "6d659c4ad557c2ce400eb38bf7fd1725"
);
const OCE_STATIC_PRIVATE: &str = "a5116b848d41bd93737f187abc03886bf7a80422d150025109c6749f45bb9b6d";
const OCE_EPHEMERAL_PRIVATE: &str =
    "b69d2d4a2544b5938ed3c4f6319810837e4dbbeff115bd9955607e8cdbbbace5";
const SD_STATIC_PUBLIC: &str = "044f92a07d168c309959eed99e288381dd192979cd452d8fbe1f163447979207c5e6cd1f4dd11609e2100c033bbd723be78b71477e64883eb41ec366713e44af1e";
const PROTECTED_COMMAND: &str = "e1ee3a92ef45551e8464a252f997230dc4e84f41ba692405";
const PROTECTED_REPLY: &str = "dc8d7d92f77bb20f4aea2c2eb70a7d93c5f0ea0f27d193679c3d1c970bed8f73c394c63a201c8d367a9f0990146d1ff5cec2e5f90f6956ef241d2cc899ba25b964fffb799f4c4246";
const CLEAR_REPLY: &str = "08a00000015141434c010010a0000002202003010101000000000006010010a0000002202003010101000000000011010005a0000002480100";

fn decode(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|part| u8::from_str_radix(core::str::from_utf8(part).unwrap(), 16).unwrap())
        .collect()
}

struct Transcript {
    reply: Vec<u8>,
    calls: usize,
    wire_ne: u8,
}

impl Transport for Transcript {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.calls += 1;
        assert_eq!(&command[..5], &[0x84, 0xf2, 0x20, 0, 24]);
        assert_eq!(&command[5..29], decode(PROTECTED_COMMAND));
        assert_eq!(&command[29..], &[self.wire_ne]);
        response[..self.reply.len()].copy_from_slice(&self.reply);
        Ok(self.reply.len())
    }
}

#[test]
fn session_storage_matches_native_layout() {
    use tiny_crypto_rust::scp11::{storage_layout, storage_words, KeyWidth};

    let layout = storage_layout(KeyWidth::Aes128).unwrap();
    assert!(core::mem::align_of::<u64>() % layout.align() == 0);
    assert_eq!(
        storage_words(KeyWidth::Aes128),
        Some(layout.size().div_ceil(core::mem::size_of::<u64>()))
    );
}

#[test]
fn verify_host_receipt_and_clear_keys() {
    let ephemeral_point = decode(OCE_EPHEMERAL_PUBLIC);
    let secret = decode(OCE_STATIC_PRIVATE);
    let ephemeral_secret = decode(OCE_EPHEMERAL_PRIVATE);
    let trusted_card = decode(SD_STATIC_PUBLIC);
    let mut response = vec![0x5f, 0x49, 65];
    response.extend(decode(SD_EPHEMERAL_PUBLIC));
    response.extend([0x86, 16]);
    response.extend(decode(EXPECTED_RECEIPT));

    for (tampered, status, bad_reply) in [
        (false, [0x90, 0], false),
        (false, [0x90, 0], true),
        (true, [0x90, 0], false),
        (false, [0x62, 0x82], false),
    ] {
        let mut response = response.clone();
        if tampered {
            *response.last_mut().unwrap() ^= 1;
        }
        response.extend(status);
        let mut wire = [0u8; 100];
        let mut keys = [0xa5; 80];
        let mut scratch = [0x5a; 67];
        let mut workspace = KeyWorkspace::new();
        let mut budget = WorkBudget::new(u32::MAX);
        let handshake = {
            let host_id = [];
            let mut parameters = Parameters::new(
                Variant::A,
                KeyWidth::Aes128,
                KeyUsage::CommandAndResponseEncryption,
                0x11,
            );
            parameters.host_id = Some(&host_id);
            HostHandshake::prepare(Curve::P256, parameters, &ephemeral_point, &mut wire).unwrap()
        };
        assert_eq!(
            &handshake.command_data()[..6],
            &[0xa6, 0x0d, 0x90, 2, 0x11, 1]
        );
        let result = handshake.confirm(
            Response::parse(&response).unwrap(),
            HostCredentials {
                trusted_card: &trusted_card,
                static_private: Some(&secret),
                ephemeral_private: &ephemeral_secret,
            },
            Identifiers::default(),
            &mut keys,
            &mut HandshakeWorkspace {
                ec: &mut workspace,
                budget: &mut budget,
                scratch: &mut scratch,
            },
        );
        match (tampered || status != [0x90, 0], result) {
            (true, Err(Error::Invalid)) => {}
            (false, Ok(confirmed)) => {
                let mut storage = vec![0u64; storage_words(KeyWidth::Aes128).unwrap()];
                use core::num::{NonZeroU32, NonZeroUsize};

                let active = confirmed.activate(&mut storage, Mode::S8).unwrap();
                let command = Command::new(0x80, 0xf2, [0x20, 0])
                    .with_data(&[0x4f, 0])
                    .expecting(NonZeroU32::new(decode(CLEAR_REPLY).len() as u32).unwrap());
                let mut reply = decode(PROTECTED_REPLY);
                if bad_reply {
                    *reply.last_mut().unwrap() ^= 1;
                }
                reply.extend([0x90, 0]);
                let mut transport = Transcript {
                    wire_ne: (reply.len() - 2) as u8,
                    reply,
                    calls: 0,
                };
                let mut channel_storage = [0u8; 261];
                let mut channel = Channel::new(
                    &mut transport,
                    &mut channel_storage,
                    ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(2).unwrap()),
                )
                .unwrap();
                let mut output = [0xa5; 64];
                match active.exchange(
                    &mut channel,
                    &command,
                    &mut SecureExchangeScratch {
                        command: &mut [0; 32],
                        response: &mut [0; 80],
                    },
                    &mut output,
                ) {
                    Ok((active, answer)) if !bad_reply => {
                        assert_eq!(answer.data(), decode(CLEAR_REPLY));
                        assert_eq!(answer.status().to_bytes(), [0x90, 0]);
                        drop(active);
                    }
                    Err(Error::Invalid) if bad_reply => assert_eq!(output, [0; 64]),
                    _ => panic!("unexpected secure response result"),
                }
                assert_eq!(channel.exchanges_left(), 1);
                drop(channel);
                assert_eq!(transport.calls, 1);
                assert!(storage.iter().all(|word| *word == 0));
            }
            _ => panic!("unexpected handshake result"),
        }
        if status == [0x90, 0] {
            assert!(keys.iter().all(|byte| *byte == 0));
            assert!(scratch.iter().all(|byte| *byte == 0));
        } else {
            assert_eq!(keys, [0xa5; 80]);
            assert_eq!(scratch, [0x5a; 67]);
        }
    }
}

#[test]
fn prepare_rejects_a_point_for_another_curve() {
    let ephemeral_point = decode(OCE_EPHEMERAL_PUBLIC);
    let mut wire = [0xa5; 100];
    let result = HostHandshake::prepare(
        Curve::P384,
        Parameters::new(
            Variant::A,
            KeyWidth::Aes128,
            KeyUsage::CommandAndResponseEncryption,
            0x11,
        ),
        &ephemeral_point,
        &mut wire,
    );
    if cfg!(tc_capability = "scp11-p384-core") {
        assert!(matches!(result, Err(Error::Invalid)));
    } else {
        assert!(matches!(result, Err(Error::Unsupported)));
    }
    assert_eq!(wire, [0xa5; 100]);
}

#[test]
fn standalone_agreement_matches_all_five_scp11a_keys_and_wipes_storage() {
    let oce_static_private = decode(OCE_STATIC_PRIVATE);
    let oce_ephemeral_private = decode(OCE_EPHEMERAL_PRIVATE);
    let sd_static_public = decode(SD_STATIC_PUBLIC);
    let sd_ephemeral_public = decode(SD_EPHEMERAL_PUBLIC);
    let agreement = KeyAgreement {
        role: AgreementRole::Host,
        variant: Variant::A,
        curve: Curve::P256,
        local_static_private: Some(&oce_static_private),
        local_ephemeral_private: Some(&oce_ephemeral_private),
        peer_static_public: Some(&sd_static_public),
        peer_ephemeral_public: Some(&sd_ephemeral_public),
        shared_info: &[0x3c, 0x88, 0x10],
    };
    let width = KeyWidth::Aes128;
    let expected = decode(EXPECTED_KEYS);
    assert_eq!(agreement.scratch_bytes(), Ok(64));
    let mut keys = [0xa5; 81];
    let mut scratch = [0x5a; 64];
    let mut workspace = HandshakeWorkspace {
        ec: &mut KeyWorkspace::new(),
        budget: &mut WorkBudget::new(0),
        scratch: &mut scratch,
    };
    assert!(matches!(
        agreement.derive(width, &mut keys[..79], &mut workspace),
        Err(Error::Limit)
    ));
    assert_eq!(keys, [0xa5; 81]);
    assert!(matches!(
        agreement.derive(width, &mut keys, &mut workspace),
        Err(Error::Limit)
    ));
    assert_eq!(workspace.scratch, [0; 64]);
    assert_eq!(keys[..80], [0; 80]);
    *workspace.budget = WorkBudget::new(u32::MAX);
    let derived = agreement.derive(width, &mut keys, &mut workspace).unwrap();
    assert_eq!(derived.receipt_key(), &expected[..16]);
    assert_eq!(derived.encryption_key(), &expected[16..32]);
    assert_eq!(derived.command_mac_key(), &expected[32..48]);
    assert_eq!(derived.response_mac_key(), &expected[48..64]);
    assert_eq!(derived.data_encryption_key(), &expected[64..]);
    drop(derived);
    assert_eq!(keys[..80], [0; 80]);
    assert_eq!(keys[80], 0xa5);
    assert_eq!(scratch, [0; 64]);
}

#[test]
fn standalone_authentication_uses_the_same_transcript() {
    let options = Implementation::parse(&[0xfb, 0x07]).unwrap();
    assert_eq!(options.mode, Mode::S16);
    assert_eq!(options.variants, 7);
    assert!(Implementation::parse(&[0xfb]).is_err());
    let curve = Curve::P256;
    let sd = decode(SD_EPHEMERAL_PUBLIC);
    let oce = decode(OCE_EPHEMERAL_PUBLIC);
    let p = Parameters::new(
        Variant::A,
        KeyWidth::Aes128,
        KeyUsage::CommandAndResponseEncryption,
        0x11,
    );
    let mut info = [0; 3];
    assert_eq!(
        p.shared_info(Identifiers::None, &mut info).unwrap(),
        &[0x3c, 0x88, 0x10]
    );
    assert!(p.shared_info(Identifiers::None, &mut info[..2]).is_err());
    let mut keys = [0; 80];
    x963_sha256(&decode("3fba9cc3aad3f57736e3c339f28f84fccc9ecf78bde33acbe783a43c7fdee71a7c7306e02b167a061dbd9ea1f0438c4c3895d375389ed2ced7c2a1115b46084c"),&info,&mut keys).unwrap();
    assert_eq!(keys.as_slice(), decode(EXPECTED_KEYS));
    let transcript = ReceiptInput {
        crt: &decode("a60d9002110195013c800188810110"),
        oce_public: &oce,
        sd_public: &sd,
    };
    let mut receipt = transcript.receipt(&keys[..16]).unwrap();
    assert_eq!(receipt.as_slice(), decode(EXPECTED_RECEIPT));
    transcript.verify(&keys[..16], &receipt).unwrap();
    let mut output = vec![0xa5; AuthenticationResponse::encoded_size(curve).unwrap()];
    let reply = AuthenticationResponse {
        sd_public: &sd,
        receipt: &receipt,
    };
    assert_eq!(reply.encode(curve, &mut output[..85]), Err(Error::Limit));
    assert!(output.iter().all(|&b| b == 0xa5));
    let data = reply.encode(curve, &mut output).unwrap();
    let parsed = AuthenticationResponse::parse(curve, data).unwrap();
    assert_eq!(parsed.sd_public, sd);
    assert_eq!(parsed.receipt, &receipt);
    assert_eq!(parsed.sd_public.as_ptr(), data[3..].as_ptr());
    assert!(AuthenticationResponse::parse(curve, &data[..85]).is_err());
    receipt[0] ^= 1;
    assert!(transcript.verify(&keys[..16], &receipt).is_err());
}
