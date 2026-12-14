<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Application targets

Use `TINY_CRYPTO_TARGET` to select algorithms and formats for your application.
Pair it with a `TINY_CRYPTO_RESOURCE_PROFILE` of `micro`, `mini` or `desktop` to
tune byte-limb arithmetic, GHASH and other implementation choices.

```sh
cmake -S . -B build -DTINY_CRYPTO_TARGET=piv -DTINY_CRYPTO_RESOURCE_PROFILE=mini
```

Leave the target empty to [select operations individually](configuration.md#select-operations).
If an explicit setting conflicts with a target, CMake stops with `conflicts with <target>`.
You can disable EC or RSA key generation even when a target uses those algorithms.
A platform port can add required features, such as the ESP-IDF image hashes, to any target.

All profiles default to `constant-time` for `TINY_CRYPTO_AES_SBOX_MODE` and
`TINY_CRYPTO_DES_SBOX_MODE`. Select each [implementation](configuration.md) independently.

## full

Every algorithm and format the library provides, including MD5, single DES, P-192, RSA-1024, the
TDEA-CMAC KBKDF PRF, OCSP, the EAC CVC reader and the DRBGs.

## piv

The PIV target selects the following SP 800-78-5 algorithms for SP 800-73-5 cards.

| Use                                 | Algorithms                                           | Source                        |
| ----------------------------------- | ---------------------------------------------------- | ----------------------------- |
| Card keys 9A, 9C, 9D, 9E            | RSA 2048 and 3072, ECDSA and ECDH on P-256 and P-384 | SP 800-78-5 Table 1           |
| Signed objects, certificates, CRLs  | RSA 2048, 3072 and 4096, ECDSA, SHA-256 and SHA-384  | SP 800-78-5 Table 2           |
| Card Application Administration Key | AES-128, AES-192 and AES-256                         | SP 800-78-5 Tables 7 and 9    |
| Secure messaging CS2 and CS7        | ECDH, one-step KDF, AES-CBC, AES-CMAC                | SP 800-73-5 Part 2 section 4  |
| Compressed certificates             | GZIP                                                 | SP 800-73-5 Part 1 appendix A |

The target also enables the [APDU channel](apdu.md), [PIV commands](piv-card.md),
secure messaging and VCI. Readers handle TLV with BER, DER, OIDs, CHUID, FASC-N,
PIV CVCs and other catalog objects. For validation, the target includes
key challenges and proofs, X.509 parsing and path validation, CRL revocation,
CMS validation, [credential validation](credential-validation.md) and the
[card check](piv-card-check.md). You can prepare CRLs incrementally from byte
sources. For TWIC cards, select [twic](#twic).

SP 800-78-5 still lists two items this target omits:

- 3TDEA for the administration key (Tables 7 and 9). Footnote 9 notes that SP 800-131A Rev. 2
  disallowed it after 2023.
- RSA-1024 for retired key-management keys (Table 10). SP 800-73-5 Part 1 Table 6 excludes them
  from on-card key generation.

OCSP is outside the target because RFC 6960 section 4.2.1 byKey responder IDs need SHA-1.

## twic

`piv` plus the TWIC Legacy and NEXGEN additions from TWIC Part 2 v5 and v11.
`TINY_CRYPTO_ENABLE_TWIC` adds
the TWIC application, card profiles and their rules to the PIV modules, with the NEXGEN UUID
helpers. The target also enables:

- SHA-1 and RSA-1024 for Legacy TWIC signatures and key proofs (section 3.3.4)
- SHA-384 and P-384 for current NEXGEN signatures and key proofs
- the TWIC Privacy Key and its AAMVA barcode fields (section 4.9)
- private-object encryption with AES-128 ECB
- the canceled card list reader (TWIC Part 4)

## desfire

This target covers the primitives dfc-core uses for MIFARE DESFire. It enables ECB, CBC
and CMAC with AES-128, 8-byte single DES, 16-byte two-key TDEA and 24-byte three-key TDEA.
It also includes CBC with the block primitive swapped, chained CMAC,
[AN10922 key diversification](an10922.md) and [ISO/IEC 14443-3 checksums](crc.md).
Hash, KDF, TLV and public-key code stay out of the build.

## mrtd

The primitives for ICAO Doc 9303 ePassport and MRTD readers:

- BAC secure messaging: 2-key/3-key TDEA ECB/CBC and ISO/IEC 9797-1 Algorithm 3 retail MAC
- PACE secure messaging: AES-128/192/256 ECB/CBC and CMAC
- Passive Authentication: SHA-1 and SHA-2 (224/256/384/512), CMS SignedData validation, X.509
  path and CRL revocation validation, and `TC_LDS_*` (`LDSSecurityObject`)
- Active Authentication and EAC: RSA 2048/3072/4096, EC P-256/P-384, EAC CVC (`TC_EAC_CVC_*`),
  and ISO/IEC 7816-4 APDUs

PIV object readers, FASC-N, CHUID, TWIC, DESFire, GZIP, and MD5 stay off.

## Standards status

Targets enable algorithms and formats. Each operation enforces its own inputs and policies.
Use the status below to decide which legacy algorithms your application needs.

| Algorithm           | Status                                                                                          |
| ------------------- | ----------------------------------------------------------------------------------------------- |
| RSA-1024            | SP 800-131A Rev. 2 Table 2: disallowed for signature generation, legacy use for verification    |
| P-192               | SP 800-186 section 3.2.1.1: legacy use, which section 3.1.2 limits to processing protected data |
| Two-key TDEA        | SP 800-131A Rev. 2 Table 1: disallowed for encryption, legacy use for decryption                |
| Three-key TDEA      | SP 800-131A Rev. 2 Table 1: encryption disallowed after 2023, legacy use for decryption         |
| TDEA-CMAC KBKDF PRF | SP 800-131A Rev. 2 Table 7: disallowed with two-key TDEA, and with three-key TDEA after 2023    |
| SHA-1 signatures    | SP 800-131A Rev. 2 Table 8: disallowed for signature generation                                 |
| MD5                 | RFC 6151: broken collision resistance                                                           |

## Testing

`test_application_targets` configures, builds and runs `tests/cmake/target_consumer` for every
target under each resource profile. The consumer checks each set at compile time and runs
known-answer tests. The test also checks that forcing a switch against a target fails
configuration.
