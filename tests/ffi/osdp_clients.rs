// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::ffi;
use super::osdp::{self, AcuChallenge, Channel, Error, Key, PdChallenge};

// Use the same transcript as the safe crate's OSDP tests.
const ACU_RANDOM: [u8; 8] = [0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7];
const PD_RANDOM: [u8; 8] = [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7];

fn establish(key: Key<'_>) -> (Channel, Channel) {
    let acu = AcuChallenge::start(key, &ACU_RANDOM).unwrap();
    let (pd, proof) = PdChallenge::start(key, &ACU_RANDOM, &PD_RANDOM).unwrap();
    let (acu, response) = acu.verify(&PD_RANDOM, &proof).unwrap();
    let (pd, rmac) = pd.complete(&response).unwrap();
    (acu.complete(&rmac).unwrap(), pd)
}

pub fn check(mode: &str) {
    let full = mode == "full";
    assert_eq!(osdp::available(), full);
    if !full {
        let unsupported = Error(ffi::TC_FFI_UNSUPPORTED);
        assert_eq!(osdp::ciphertext_size(1), Err(unsupported));
        assert_eq!(
            AcuChallenge::start(Key::Installation, &ACU_RANDOM).err(),
            Some(unsupported)
        );
        assert_eq!(
            PdChallenge::start(Key::Installation, &ACU_RANDOM, &PD_RANDOM).err(),
            Some(unsupported)
        );
        return;
    }
    assert_eq!(osdp::ciphertext_size(0), Ok(0));
    assert_eq!(osdp::ciphertext_size(16), Ok(32));
    assert_eq!(
        osdp::ciphertext_size(usize::MAX),
        Err(Error(ffi::TC_FFI_ARGUMENT))
    );

    let acu = AcuChallenge::start(Key::Provisioned(&[0x51; 16]), &ACU_RANDOM).unwrap();
    let (_, proof) =
        PdChallenge::start(Key::Provisioned(&[0x98; 16]), &ACU_RANDOM, &PD_RANDOM).unwrap();
    assert_eq!(
        acu.verify(&PD_RANDOM, &proof).err(),
        Some(Error(ffi::TC_FFI_AUTH))
    );

    let (mut acu, mut pd) = establish(Key::Installation);
    assert!(acu.uses_installation_key().unwrap());
    assert!(pd.uses_installation_key().unwrap());
    let prefix = [0x53, 0, 0x0e, 0, 0x0f, 2, 0x15, 0x60];
    let (empty, tag) = acu.seal(&prefix, &[], &mut []).unwrap();
    assert_eq!(tag, [0x69, 0xbd, 0xc6, 0x54]);
    assert_eq!(pd.open(&prefix, empty, &tag, &mut []).unwrap(), b"");

    let (mut acu, mut pd) = establish(Key::Provisioned(&[0x87; 16]));
    assert!(!acu.uses_installation_key().unwrap());
    let command = [0x53, 1, 0x1d, 0, 9, 2, 0x17, 0x69];
    let reply = [0x53, 0x81, 0x1d, 0, 9, 2, 0x18, 0x40];
    let mut ciphertext = [0xa5; 17];
    let mut plaintext = [0xa5; 16];
    assert_eq!(
        pd.seal(&reply, b"rsp", &mut ciphertext),
        Err(Error(ffi::TC_FFI_STATE))
    );
    assert_eq!(
        acu.seal(&command, b"cmd", &mut ciphertext[..15]),
        Err(Error(ffi::TC_FFI_LIMIT))
    );
    assert_eq!(ciphertext, [0xa5; 17]);
    let (data, tag) = acu.seal(&command, b"cmd", &mut ciphertext).unwrap();
    assert_eq!(data.len(), 16);
    assert_eq!(
        pd.open(&command, data, &tag, &mut plaintext[..15]),
        Err(Error(ffi::TC_FFI_LIMIT))
    );
    assert_eq!(plaintext, [0xa5; 16]);
    assert_eq!(
        pd.open(&command, data, &tag, &mut plaintext).unwrap(),
        b"cmd"
    );
    assert_eq!(ciphertext[16], 0xa5);

    let (data, mut tag) = pd.seal(&reply, b"rsp", &mut ciphertext).unwrap();
    plaintext.fill(0xa5);
    tag[0] ^= 1;
    assert_eq!(
        acu.open(&reply, data, &tag, &mut plaintext),
        Err(Error(ffi::TC_FFI_AUTH))
    );
    assert_eq!(plaintext, [0xa5; 16]);
    tag[0] ^= 1;
    assert_eq!(
        acu.open(&reply, data, &tag, &mut plaintext),
        Err(Error(ffi::TC_FFI_STATE))
    );
}
