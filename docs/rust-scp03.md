<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# SCP03 primitives in Rust

Use the [SCP03 session stages](scp.md#open-and-use-a-session) for complete
exchanges. The `tiny_crypto_rust::scp03::primitives` module supports applications
that track authentication, security level, counters and the MAC chaining value
themselves.

The `scp03` Cargo feature includes both roles, S8 and S16, and all three AES
widths. To select an AES-128 host using S16, use an
[application manifest](rust-reference.md#application-builds).

```toml
schema = 1
select = ["scp03-host", "scp03-s16", "scp03-aes128"]
```

The corresponding card selector is `scp03-card`. Use `scp03-s8` for eight-byte
challenges, cryptograms and wire MACs. The S16 mode uses sixteen bytes for each.

## Verify a card cryptogram

Require the implementation byte and key version that the application expects.
`check_implementation` checks the byte's encoding and compiled mode. For a
pseudorandom card challenge, supply `pseudorandom_card_challenge` with the
incremented, nonzero three-byte sequence counter and the invoking application's
5–16 byte AID.

This host example checks a single card cryptogram for AES-128 and S16. Both
challenges must come from the same exchange. Successful verification permits
the next authentication step. The example drops the temporary keys on return.

```rust
use tiny_crypto_rust::{
    scp03::{
        primitives::{verify_card_cryptogram, SessionKeys},
        Challenges, KeyWidth,
    },
    Error,
};

fn check_card(
    encryption: &[u8; 16],
    mac: &[u8; 16],
    host_challenge: &[u8; 16],
    card_challenge: &[u8; 16],
    cryptogram: &[u8; 16],
) -> Result<(), Error> {
    let challenges = Challenges::s16(host_challenge, card_challenge);
    let mut storage = [0; SessionKeys::storage_bytes(KeyWidth::Aes128)];
    let keys = SessionKeys::derive(encryption, mac, challenges, &mut storage)?;
    verify_card_cryptogram(keys.command_mac_key(), challenges, cryptogram)
}
```

`SessionKeys::derive` requires two static keys of the same enabled AES width
and space for three keys of that width. The guard borrows the storage
exclusively. Its accessors return read-only views of S-ENC, S-MAC and S-RMAC.
Dropping the guard wipes those key bytes and leaves any spare bytes untouched.
The caller owns the static keys and is responsible for clearing them.

The host verifies the card cryptogram before generating `host_cryptogram`.
The card generates `card_cryptogram` and checks `verify_host_cryptogram`.
EXTERNAL AUTHENTICATE also requires the command MAC and successful status.

## Message protection

Pass a `NonZeroU32` counter to `Direction::Command.encrypt` and
`Direction::Response.encrypt`. Start at one after authentication. A response
uses its command's counter. Nonempty data needs space for padding to the next
16-byte boundary. Use only the returned slice.

For `command_mac`, use S-MAC, the negotiated mode, the previous full chain and
the transmitted `apdu::Command` before appending its MAC. The result contains
the wire MAC slice and the next 16-byte chain. Retain the full chain even in
S8. Pass it to `response_mac` with S-RMAC and an `apdu::Response` carrying the
transmitted data and status word.

Verify received MACs before decryption. Pass the exact authenticated ciphertext
slice to the matching direction's `decrypt`. It removes padding in place and
returns the plaintext slice. On any authentication failure, discard the
exchange and drop the keys.
