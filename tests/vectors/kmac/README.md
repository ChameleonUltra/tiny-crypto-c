<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# KMAC-256 fixed-output vectors

`kmac256.tsv` contains 57 matching outputs and one rejected tag. The tab-separated
columns are key, message, customization, tag, case ID and verdict (`valid` or
`invalid`). Binary values are hex, and `-` represents an empty value.

## NIST ACVP selection

The [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) sample files
are in `gen-val/json-files/KMAC-256-1.0/`. See the
[NIST license](https://github.com/usnistgov/ACVP-Server/blob/8e6f5ee70a96fc634b4751386d3733e29f4bf5c6/README.md#license).

Each of the three prompt revisions below contains 800 cases. The API accepts
fixed-output KMAC256 on whole bytes. Exclude the 400 KMACXOF cases per revision
(`xof` is true). Of the fixed-output cases, retain every row whose `keyLen`,
`msgLen` and `macLen` are all multiples of eight. Match each prompt to its
answer by `tgId` and `tcId`. Both retained rows use `customizationHex`.

- [v1.1.0.24](https://github.com/usnistgov/ACVP-Server/tree/b633d3fd5fabd375ef572f9b4feb38cd26932596/gen-val/json-files/KMAC-256-1.0)
  has one applicable algorithm functional test (AFT), group 4, case 307.
  The expected `mac` is 32 bytes for a 512-byte key and an 8-byte message.
- [v1.1.0.25](https://github.com/usnistgov/ACVP-Server/tree/8e6f5ee70a96fc634b4751386d3733e29f4bf5c6/gen-val/json-files/KMAC-256-1.0)
  has one applicable MAC verification test (MVT), group 8, case 702.
  Its 42-byte key, empty message and 3-byte customization accompany a
  supplied 37-byte `mac`. NIST sets `testPassed` to false. Check that the
  verifier returns a mismatch for the original supplied bytes.
- The [revision pinned for HKDF](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/KMAC-256-1.0)
  has no applicable cases. All 400 fixed-output rows require partial bytes.

### Upstream SHA-256

```text
b633d3fd5fabd375ef572f9b4feb38cd26932596
747090e5e1ff53ed06dda578da79b667eca1e2394226b8bbca1488ab24c8a14e  prompt.json
d19fd5ba2ccaf393e16f34cf691c7ce544e3881a2eda2010329ca1ac97e8bf92  expectedResults.json

8e6f5ee70a96fc634b4751386d3733e29f4bf5c6
fcbdb1b7b8350e1289af16f8d9e093340332a36084c29fba01065a6028285b88  prompt.json
9cd291dcb0f6f90d1c3a362a6f36c7eaeb56ad913590b35d4d6b90d682f0c966  expectedResults.json

975de31eb83d87039ec88934fdc47d8c312b892d
5b4b3c21edac5aae5a52dffe49ddba5576e90fb584c0e23fdedda5e51ec11548  prompt.json
7a54cc6e3899453156acbd73887262d5b1adb97939eba68ede3d44876da87881  expectedResults.json
```

## NIST ACVP key derivation

The [v1.1.0.26 KDF-KMAC-Sp800-108r1 vectors](https://github.com/usnistgov/ACVP-Server/tree/5b141d40db121ae8c1d9ed33a9ef85bbe03a019f/gen-val/json-files/KDF-KMAC-Sp800-108r1)
contribute all 50 KMAC-256 AFT cases in group 2, labeled `kdf-256-51` through
`kdf-256-100`. Group 1 specifies KMAC-128.

[SP 800-108 Rev. 1, section 4.4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf)
defines this derivation as one fixed-output KMAC call. Join `prompt.json` and
`expectedResults.json` on `tgId` and `tcId`. The first four columns are
`keyDerivationKey`, `context`, `label` and `derivedKey` in lowercase hex.
Each `derivedKeyLength` equals the output length in bits. The C and Rust
tests also verify the derived bytes as a KMAC tag.

The [v1.1.0.25 prompt](https://github.com/usnistgov/ACVP-Server/tree/8e6f5ee70a96fc634b4751386d3733e29f4bf5c6/gen-val/json-files/KDF-KMAC-Sp800-108r1)
declares zero output bits for all 50 group 2 answers, each of which contains
nonempty output. The corpus uses the consistent v1.1.0.26 release because the
requested length is an input to KMAC.

### Key derivation SHA-256

```text
5b141d40db121ae8c1d9ed33a9ef85bbe03a019f
e72969ed5d224ea04c4c10237d2e35568e94c5d9d8406b9801c469fba3fb8824  prompt.json
b2d0aa066beef9fac6daa54f6f302539a85e2212f02d774f3235b4605ad9263d  expectedResults.json
```

## OpenSSL vectors

The other six rows are independent answers from OpenSSL 3.6.3 `KMAC256`, using
`openssl mac -macopt hexkey:<key> -macopt hexcustom:<custom> -macopt size:<bytes> KMAC256` with the message on stdin. They cover empty and nonempty customization,
empty and multi-block messages, and 33-, 35-, 47-, 49-, 63-, and 65-byte MACs.

`tests/test_vector_manifests.py` checks the local file against `SHA256SUMS`.
