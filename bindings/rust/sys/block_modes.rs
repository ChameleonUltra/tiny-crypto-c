// SPDX-License-Identifier: GPL-2.0-or-later

use super::*;
use core::mem::MaybeUninit;

fn input(bytes: &[u8]) -> TC_bytes {
    TC_bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}

fn output(bytes: &mut [u8]) -> TC_buffer {
    TC_buffer {
        data: bytes.as_mut_ptr(),
        capacity: bytes.len(),
    }
}

// Exercise the public C contexts directly. Safe Rust uses separate key and stream objects.
#[test]
fn raw_block_modes() {
    const OK: TC_status = TC_result_TC_RESULT_OK;
    let mut aes = MaybeUninit::<TC_AES_ctx>::uninit();
    let mut des = MaybeUninit::<TC_DES_ctx>::uninit();
    let aes = aes.as_mut_ptr();
    let des = des.as_mut_ptr();
    let mut block = [0u8; 16];
    let des_key = [0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];

    macro_rules! round_trip {
        ($ctx:ident, $set:ident, $width:literal, $enc:ident, $dec:ident $(, $bits:literal)?) => {{
            let iv = [0x52; $width];
            assert_eq!($set($ctx, input(&iv)), OK);
            assert_eq!($enc($ctx, output(&mut block) $(, $bits)?), OK);
            assert_ne!(block, [0; 16]);
            assert_eq!($set($ctx, input(&iv)), OK);
            assert_eq!($dec($ctx, output(&mut block) $(, $bits)?), OK);
            assert_eq!(block, [0; 16]);
        }};
    }

    // SAFETY: This is the only test in this process. Initialize any shared tables
    // first. Each context has native size and alignment, and every input and
    // writable buffer is disjoint and lives through the call.
    unsafe {
        #[cfg(tc_aes_runtime_sbox)]
        TC_AES_init_sbox();
        assert_eq!(TC_AES_init(aes, input(&[0; TC_AES_KEYLEN as usize])), OK);
        assert_eq!(
            TC_AES_CBC_encrypt(aes, output(&mut block)),
            TC_result_TC_RESULT_ERROR
        );
        assert_eq!(block, [0; 16]);
        round_trip!(
            aes,
            TC_AES_set_iv,
            16,
            TC_AES_CBC_encrypt,
            TC_AES_CBC_decrypt
        );
        round_trip!(aes, TC_AES_set_iv, 16, TC_AES_CTR_crypt, TC_AES_CTR_crypt);
        round_trip!(aes, TC_AES_set_iv, 16, TC_AES_OFB_crypt, TC_AES_OFB_crypt);
        TC_AES_ctx_clear(aes);

        assert_eq!(TC_DES_init(des, input(&des_key)), OK);
        assert_eq!(TC_DES_ECB_encrypt(des, output(&mut block[..8])), OK);
        assert_eq!(
            &block[..8],
            &[0x94, 0x8a, 0x43, 0xf9, 0x8a, 0x83, 0x4f, 0x7e]
        );
        assert_eq!(TC_DES_ECB_decrypt(des, output(&mut block[..8])), OK);
        assert_eq!(block, [0; 16]);
        round_trip!(
            des,
            TC_DES_set_iv,
            8,
            TC_DES_CBC_encrypt,
            TC_DES_CBC_decrypt
        );
        round_trip!(
            des,
            TC_DES_set_iv,
            8,
            TC_DES_CBC_encrypt_inverse,
            TC_DES_CBC_decrypt_inverse
        );
        round_trip!(des, TC_DES_set_iv, 8, TC_DES_CTR_crypt, TC_DES_CTR_crypt);
        round_trip!(des, TC_DES_set_iv, 8, TC_DES_OFB_crypt, TC_DES_OFB_crypt);
        round_trip!(
            des,
            TC_DES_set_iv,
            8,
            TC_DES_CFB1_encrypt,
            TC_DES_CFB1_decrypt,
            128
        );
        round_trip!(
            des,
            TC_DES_set_iv,
            8,
            TC_DES_CFB8_encrypt,
            TC_DES_CFB8_decrypt
        );
        round_trip!(
            des,
            TC_DES_set_iv,
            8,
            TC_DES_CFB64_encrypt,
            TC_DES_CFB64_decrypt
        );
        TC_DES_ctx_clear(des);
    }
}
