<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Migrating to 3.0

## Rebuild consumers

Request major version 3 in CMake. Install the library and its generated configuration together.
Recompile all C and C++ consumers with matching headers. The AES dynamic key, CMAC and GCM
contexts and EC workspaces have changed layout. Size storage from the headers for the selected
profile. Initialize a fresh context before using a key.

## Update CMS envelope settings

A zero-initialized `TC_CMS_verification_policy` now requires a DER envelope.
Migrate stored 2.x `envelope` values by name. Old `0` means
`TC_CMS_ENVELOPE_BER` (now `1`) and old `1` means `TC_CMS_ENVELOPE_DER`
(now `0`). Version the stored values so the conversion runs once.

For BER framing, set `policy.envelope = TC_CMS_ENVELOPE_BER`.
The [signed attribute policy](cms.md#verification-policy) remains separate
and defaults to DER.

## Check DES and triple DES performance

Version 2.1.0 changed the DES and triple DES default from the 2.0 table
implementation to constant-time S-boxes. Version 3.0 keeps that default.
The [Cortex-M4 benchmark](benchmarks.md#speed-by-s-box-mode) counts 2,873,768
guest instructions in constant-time mode and 147,588 in fast mode for key and
IV setup plus 256 bytes of three-key 3DES CBC encryption. Measure latency on
your target. The table implementation uses secret-dependent lookups
that can expose timing information. To select it explicitly, set
`TINY_CRYPTO_DES_SBOX_MODE=fast` in CMake or compile the library and all consumers
with `-DTC_DES_SBOX_MODE=TC_DES_SBOX_MODE_FAST`. Rebuild together because this
setting changes the DES context layout.

For an existing DES-enabled CMake build, the following command selects the 2.0 table
implementation. Use it only if the application's timing policy permits table lookups.

```sh
cmake -B build -DTINY_CRYPTO_DES_SBOX_MODE=fast
cmake --build build --config Release
```

To restore the default, reconfigure with `-DTINY_CRYPTO_DES_SBOX_MODE=constant-time`
and rebuild the library and application. Each [benchmark row](benchmarks.md#speed-by-s-box-mode)
lists its CMake option.

## Replace AES test hooks

The library now keeps `TC_AES_CAVP_encrypt_block` and `TC_AES_CAVP_decrypt_block`
private. Remove `TC_AES_CAVP` from application tests. Call `TC_AES_key_init`,
then `TC_AES_ECB_encrypt` or `TC_AES_ECB_decrypt` on one writable 16-byte block.
Check both return values and clear the key schedule with `TC_AES_key_ctx_clear`
on every exit.

## Pass the block size to C++ ECB operations

Pass a fixed-size byte array to `encrypt_ecb` or `decrypt_ecb`. For a pointer,
pass `tiny_crypto::buffer{data, length}` with the actual writable byte count.
AES requires one 16-byte block and DES requires one 8-byte block. Check the
returned status before consuming the output.

## Update PIV workspaces

In `TC_PIV_card_check_workspace`, replace `gzip` and `point` with `scratch.gzip` and
`scratch.point`. These operations share a union. Finish one operation before reusing the
storage. The point workspace is present when PIV CVC support is enabled.

Zero-initialize `TC_PIV_crl_target_workspace` before assigning the buffers and parser workspace.
Set `include_retired` to 1 to enumerate retired key management certificates alongside active
certificates. Size report storage using `TC_PIV_CARD_CHECKS_MAX` for the configured profile.

## Select operations

The [application targets](targets.md) select related capabilities. The
[configuration reference](configuration.md) lists individual directions, key sizes and
algorithms. Check the installed target with a consumer using the same selections as the
application. For TWIC, select the [proof algorithm](piv-card.md) explicitly and test both
RSA and elliptic-curve cards with [offline replay](twic-replay.md).
