<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# CRC checksums

Enable `TINY_CRYPTO_ENABLE_CRC` (direct-source builds: `TC_ENABLE_CRC=1`) and include
`<tiny_crypto/crc.h>`. The desktop profile and the `desfire` [application target](targets.md)
enable it. The module builds independently of every cipher, and GZIP decoding shares its CRC-32
without exposing the public functions.

A cyclic redundancy check (CRC) keeps a running checksum in an integer called a register. Set
it to the initial value for your protocol. Pass the same register to `TC_CRC32_update` or
`TC_CRC16_update` for every chunk. Apply the final transform once, after the last byte.

| Checksum                | Initial value             | Final step | Check value of `123456789` |
| ----------------------- | ------------------------- | ---------- | -------------------------- |
| CRC-32 (IEEE, RFC 1952) | `TC_CRC32_INIT`           | complement | `0xCBF43926`               |
| MIFARE DESFire CRC-32   | `TC_CRC32_INIT`           | none       | `0x340BC6D9`               |
| ISO/IEC 14443-3 CRC_A   | `TC_CRC16_ISO14443A_INIT` | none       | `0xBF05`                   |
| ISO/IEC 14443-3 CRC_B   | `TC_CRC16_ISO14443B_INIT` | complement | `0x906E`                   |

Successive calls continue one checksum, so a frame can be checked as it arrives. Both ISO/IEC
14443 checksums and the DESFire CRC-32 travel least significant byte first. Non-`micro` profiles use
4-bit nibble tables (96 bytes total in read-only memory) for throughput, while `micro` uses bitwise
loops to minimize flash.

```c
#include <tiny_crypto/crc.h>
#include <stdio.h>

/* Appends CRC_A to a frame in place. Returns 0 when the frame does not fit. */
int append_crc_a(uint8_t* frame, size_t length, size_t capacity)
{
  uint16_t crc = TC_CRC16_ISO14443A_INIT;
  if (!frame || length > capacity || capacity - length < 2)
    return 0;
  if (TC_CRC16_update(&crc, (TC_bytes){frame, length}) != TC_OK)
    return 0;
  frame[length] = (uint8_t)crc;
  frame[length + 1] = (uint8_t)(crc >> 8);
  return 1;
}

int main(void)
{
  uint8_t frame[8] = {0x12, 0x34};
  if (append_crc_a(frame, 9, sizeof frame) || append_crc_a(frame, 7, sizeof frame))
    return 1;
  if (!append_crc_a(frame, 2, sizeof frame))
    return 1;
  printf("%02x %02x\n", frame[2], frame[3]);
  return 0;
}
```

## Check four profiles across two chunks

IEEE and DESFire share the same register until the final step. Keep the register disjoint from
the input. An invalid span returns `TC_ERROR` and preserves the register. A CRC detects transmission
errors. Use a MAC to authenticate messages.

```c
#include <tiny_crypto/crc.h>

int main(void)
{
  const uint8_t frame[] = "123456789";
  const TC_bytes chunks[] = {{frame, 4}, {frame + 4, 5}};
  uint32_t crc = TC_CRC32_INIT;
  uint16_t a = TC_CRC16_ISO14443A_INIT;
  uint16_t b = TC_CRC16_ISO14443B_INIT;
  for (size_t i = 0; i < 2; ++i) {
    if (TC_CRC32_update(&crc, chunks[i]) != TC_OK ||
        TC_CRC16_update(&a, chunks[i]) != TC_OK ||
        TC_CRC16_update(&b, chunks[i]) != TC_OK)
      return 1;
  }
  if (crc != 0x340bc6d9u || (uint32_t)~crc != 0xcbf43926u ||
      a != 0xbf05u || (uint16_t)~b != 0x906eu)
    return 1;
  return 0;
}
```

Run the checksum tests with `ctest --test-dir build -R '^test_crc$'`.
