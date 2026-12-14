// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_pbkdf2)]

#[path = "support/cavp.rs"]
mod cavp;

use core::num::NonZeroU32;
use tiny_crypto_rust::{kdf::pbkdf2, Error};

// Binary inputs and a partial last block, checked with hashlib.pbkdf2_hmac.
macro_rules! check_hash {
    ($test:ident, $hash:ident, $feature:literal, $expected:expr) => {
        #[cfg(tc_capability = $feature)]
        #[test]
        fn $test() {
            let expected = cavp::decode_hex($expected, $feature);
            let mut key = [0; 65];
            let rounds = NonZeroU32::new(3).unwrap();
            pbkdf2::$hash::derive_into(b"p\0w", b"s\0t", rounds, 12, &mut key).unwrap();
            assert_eq!(
                pbkdf2::$hash::derive_into(b"p", b"s", rounds, 5, &mut key),
                Err(Error::Limit)
            );
            assert_eq!(key.as_slice(), expected.as_slice());
            assert_eq!(
                pbkdf2::$hash::derive_into(b"p", b"s", rounds, 12, &mut []),
                Err(Error::Limit)
            );
        }
    };
}

check_hash!(
    sha1,
    Sha1,
    "pbkdf2-sha1",
    concat!(
        "20aa917bcf76aebac87bb4b46c832ddac83ea58166052da88eaa407ecbea6747",
        "1c78be525606bda20ab1269600621a3558f8d61eefc3467d21c57ed46c48dabbdc"
    )
);
check_hash!(
    sha224,
    Sha224,
    "pbkdf2-sha224",
    concat!(
        "821f3b64d5e7250017ade34184d203894deef6d8ee4eadcca0715a73a2f0b36e",
        "b05022ba94438d7dc3925a706b7e960cd2d23bf94a693f31f8ea6c626a3a4ba2fa"
    )
);
check_hash!(
    sha256,
    Sha256,
    "pbkdf2-sha256",
    concat!(
        "8918e69cefa4e5dabd0885dc53e508d97e9c392ab4ae6860908bce86b7f902d6",
        "03905fc723081e3062abeab5dc9657383a95591e7a634a09d1c979feeb90ebf189"
    )
);
check_hash!(
    sha384,
    Sha384,
    "pbkdf2-sha384",
    concat!(
        "f96b4eb32c3db7167155624d9b66c8b69ccbe7a9e1c8b26ac788c4eb2f05e438",
        "f9ebb9fab26922ac6fddca4693374f8d04eba00affbc7e5ea0df6b8bdf8b122668"
    )
);
check_hash!(
    sha512,
    Sha512,
    "pbkdf2-sha512",
    concat!(
        "73468c675d5ef881da4ea8fb0729bf1ccbee2d07771b1bbc80775ffd7a5941f3",
        "ec7222cb09364c10c76f8d3f4298e923a03f35ef4776aaee8050c32fc6598da675"
    )
);
