<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# C++11 sessions for SCP01 and SCP02

Use these wrappers for existing GlobalPlatform cards provisioned for two-key TDEA.
Include `<tiny_crypto/scp_tdea.hpp>` or `<tiny_crypto/tiny_crypto.hpp>`.
Enable `TINY_CRYPTO_ENABLE_SCP` and choose the [protocol and roles](scp.md#build-selection).
The wrappers use the private TDEA operations even when public DES support is off.

| Protocol | Host               | Card               | Request         |
| -------- | ------------------ | ------------------ | --------------- |
| SCP01    | `SCP01HostSession` | `SCP01CardSession` | `scp01_request` |
| SCP02    | `SCP02HostSession` | `SCP02CardSession` | `scp02_request` |

Each class is available in `tiny_crypto` when its role is enabled. A session owns its
state and cannot be copied or moved. Declare a `scp_tdea_workspace` before the session
so it remains alive through destruction. Sequential sessions can share one workspace.
Use separate workspaces for concurrent calls. Keep input, output, workspace and session
storage disjoint.

## Explicit initiation

Use the class's static `check_implementation` to check a provisioned option byte.
Set the request role to `TC_SCP_ROLE_HOST` or `TC_SCP_ROLE_CARD` to match the session.
Pass the provisioned keys, implementation option and fresh challenge values. The host
challenge is eight bytes. The card challenge is eight bytes for SCP01 and six for SCP02.
SCP02 also uses a two-byte sequence counter. The request and its spans need to remain
valid only through `begin`. For a card provisioned for the SCP02 pseudorandom
challenge, `SCP02CardSession::pseudorandom_challenge` writes six bytes using the
command MAC key and application AID.

This SCP01 host example runs after INITIALIZE UPDATE. The exchange callback sends the
complete EXTERNAL AUTHENTICATE command synchronously and returns true when the card
status word is available. The example uses the basic logical channel.

```cpp
#include <tiny_crypto/scp_tdea.hpp>

using Exchange = bool (*)(const tiny_crypto::scp_command&, uint16_t&);

tiny_crypto::scp_result open_scp01(tiny_crypto::SCP01HostSession& host,
                                   tiny_crypto::scp_tdea_workspace& workspace,
                                   const tiny_crypto::scp01_request& request,
                                   tiny_crypto::bytes card_cryptogram, Exchange exchange)
{
  if (!exchange)
    return TC_SCP_ARGUMENT;
  auto result = host.begin(workspace, request);
  if (result != TC_SCP_OK)
    return result;
  result = host.authenticate_peer(card_cryptogram);
  uint8_t data[16];
  tiny_crypto::scp_command command{};
  if (result == TC_SCP_OK)
    result = host.external_authenticate(0x84, TC_SCP_SECURITY_C_MAC |
                                               TC_SCP_SECURITY_C_ENCRYPTION,
                                        {data, sizeof data}, command);
  if (result == TC_SCP_OK) {
    uint16_t status = 0;
    result = exchange(command, status) ? host.finish_external_authentication(status)
                                       : TC_SCP_ERROR;
  }
  if (result != TC_SCP_OK)
    host.clear();
  return result;
}
```

On the card, call `begin`, then `card_cryptogram` with eight bytes of output storage.
Pass the received command to `accept_external_authentication`. Check for `TC_SCP_OK`
before using the session. An SCP02 implementation with implicit initiation uses the
application AID and sequence counter in `begin` and skips this explicit exchange.

## Protected messages and cleanup

With command MAC enabled, `host.protect` writes a short command with its header and
MAC. Supply Le separately. A 260-byte buffer accommodates the largest short command.
Pass the protected bytes to `card.unprotect`. The resulting command borrows the clear
output buffer. Use returned bytes and lengths only on success.

For SCP02, call `begin_rmac` on both peers after protecting and accepting BEGIN R-MAC.
Keep the clear command available for `card.protect_response` and
`host.unprotect_response`. The protected response includes its eight-byte MAC and
two status bytes. For END R-MAC, use `card.end_rmac` to write the current MAC and
`host.end_rmac` to verify it with the returned status word.

An uncertain exchange requires a fresh channel. `abort` wipes session keys and keeps
the workspace borrowed. `clear` or destruction wipes the session and workspace and
releases the borrow. A second `begin` before `clear` returns `TC_SCP_INVALID` and
preserves the existing session. A mismatched role returns `TC_SCP_ARGUMENT` on a
fresh session. See [API contracts](api.md) for result and buffer conventions.

## Standalone key derivation and cryptograms

Use these operations when an existing protocol engine manages explicit initiation.
They leave session state, security level and command authentication to that engine.
For a complete exchange, use the host and card sessions above.

- `SCP01SessionKeys::derive` takes the workspace, static encryption and MAC keys, then
  `scp01_challenges{host, card}`. Both challenges are eight bytes.
- `SCP02SessionKeys::derive` takes the workspace, static encryption, MAC and data-encryption
  keys, then the two-byte sequence counter. Use that same counter in
  `scp02_challenges{host, sequence_counter, card}` with eight host bytes and six card bytes.

Each key input is a 16-byte two-key TDEA bundle. The workspace and static keys are borrowed
only during derivation. The challenge structures borrow their input bytes for as long as
you use them. After a successful derivation, `encryption()` and `command_mac()` return
read-only views of S-ENC and S-MAC. SCP02 also exposes `response_mac()` and
`data_encryption()`. Views are empty before derivation and after `clear()`.
Key owners cannot be copied or moved. A second derivation returns `TC_SCP_INVALID` and
preserves the current keys. Clearing or destroying the owner wipes every key and ends the
lifetime of all views. The caller remains responsible for the static keys.

The following SCP02 host routine checks the received card proof before writing the eight-byte
host proof. The key owner wipes its contents on every return path.

```cpp
#include <tiny_crypto/scp_tdea.hpp>

tiny_crypto::scp_result make_host_proof(tiny_crypto::scp_tdea_workspace& scratch,
                                        tiny_crypto::bytes enc, tiny_crypto::bytes mac,
                                        tiny_crypto::bytes dek,
                                        tiny_crypto::scp02_challenges challenges,
                                        tiny_crypto::bytes received,
                                        uint8_t (&proof)[TC_SCP_TDEA_CRYPTOGRAM_BYTES])
{
  tiny_crypto::SCP02SessionKeys keys;
  auto result = keys.derive(scratch, enc, mac, dek, challenges.sequence_counter);
  if (result != TC_SCP_OK)
    return result;
  result = challenges.verify_card_cryptogram(scratch, keys.encryption(), received);
  if (result != TC_SCP_OK)
    return result;
  return challenges.host_cryptogram(scratch, keys.encryption(), {proof, sizeof proof});
}
```

The card role provides `card_cryptogram` and `verify_host_cryptogram`. Both protocols accept
a separately held S-ENC span for these calls. Keep workspace, key inputs and output separate.
A short output returns `TC_SCP_LIMIT`. An incorrect eight-byte proof returns
`TC_SCP_INVALID`. Use generated bytes only after `TC_SCP_OK`.
