<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# SCP03 primitives in C++11

Use `tiny_crypto::SCP03HostSession` or `tiny_crypto::SCP03CardSession` for the
[complete protocol](scp.md#open-and-use-a-session). The primitives in
`<tiny_crypto/scp03.hpp>` support callers that manage protocol state themselves.
The caller tracks the negotiated mode, security level, authentication state,
command counter and full MAC chaining value.

Enable `TINY_CRYPTO_ENABLE_SCP` and `TINY_CRYPTO_SCP_ENABLE_03`, then choose the
[role, mode and AES widths](scp.md#build-selection). A host build provides
`verify_card_cryptogram` and `host_cryptogram`. A card build provides
`card_cryptogram` and `verify_host_cryptogram`. S8 uses eight-byte challenges,
cryptograms and wire MACs. S16 uses sixteen bytes for each.

## Checking a card cryptogram

Check the implementation byte with `tiny_crypto::scp03::check_implementation`.
The application must also require the expected implementation and key version.
For pseudorandom card challenges, pass the incremented nonzero three-byte
sequence counter and the invoking application's 5–16 byte AID to
`pseudorandom_card_challenge`.

This host example checks the card's cryptogram using AES-128. Supply the selected
mode and the host and card challenges from the same exchange. It returns the
verification status and discards its temporary session keys. Completing EXTERNAL
AUTHENTICATE and establishing a channel require the remaining protocol steps.

```cpp
#include <tiny_crypto/scp03.hpp>

tiny_crypto::scp_result check_card(tiny_crypto::bytes static_encryption,
                                    tiny_crypto::bytes static_mac,
                                    tiny_crypto::scp03_mode mode,
                                    TC_SCP03_challenges challenges,
                                    tiny_crypto::bytes card_cryptogram) noexcept
{
  uint8_t enc[16], mac[16], rmac[16];
  tiny_crypto::SCP03SessionKeys keys;
  auto status = keys.init({enc, sizeof enc}, {mac, sizeof mac}, {rmac, sizeof rmac});
  if (status != TC_SCP_OK)
    return status;
  status = keys.derive(static_encryption, static_mac, mode, challenges);
  if (status != TC_SCP_OK)
    return status;
  return tiny_crypto::scp03::verify_card_cryptogram(
      {mac, sizeof mac}, mode, challenges, card_cryptogram);
}
```

Declare the three buffers before the guard. They must be disjoint, have the same
enabled AES width (16, 24 or 32 bytes) and stay alive through `clear()` or
destruction. Successful initialization clears and borrows them. Another `init`
returns `TC_SCP_INVALID` while they remain bound. Both `clear()` and destruction
wipe all three buffers. Keep the static keys and challenges separate from those
buffers. Use derived keys only after `TC_SCP_OK` and clear them on failure.

## Message processing

- `encrypt_command` and `encrypt_response` take S-ENC and the same per-command
  counter. Start at one after EXTERNAL AUTHENTICATE. Nonempty input is padded
  to the next 16-byte boundary, including a full block for aligned input.
- `command_mac` takes S-MAC, the previous 16-byte chain and the command before
  the MAC is appended. Encrypt its data first when required. Use separate
  buffers for the wire MAC and the next 16-byte chain.
- `response_mac` takes S-RMAC, the current command chain, the transmitted data
  and the status word. It returns `TC_SCP_UNSUPPORTED` outside the protected
  status classes 9000, 62xx and 63xx.
- Verify the MAC before decrypting. Pass the exact ciphertext length to
  `decrypt_command` or `decrypt_response`. They remove padding in place.
  Consume only the returned byte count after success.

With either session class, pass the original session storage to
`tiny_crypto::scp03::message_capacity` before processing a message. Select the
operation, supply the response status word (zero for commands) and input length
in bytes. The query preserves session state. Unprotect capacity includes padding.
Check the status before using the returned size.
