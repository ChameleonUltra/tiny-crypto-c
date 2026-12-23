<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Test vectors and CI verification

`test_vector_manifests` compares the SHA-256 digests of files under `tests/vectors/` with the
checked-in `SHA256SUMS` manifests. The tables list the suites that exercise those vectors and the
checks run in CI. [Run the tests locally](testing.md)

## Test counts

One CTest entry can run thousands of vectors. For example, the three DRBG tests
check 11,520 trials. The figures below count each selected vector once within
its suite, including expected rejections. Running the same input on another
backend, operating system or language exercises another implementation of the
same case. Keep those counts separate.

### Tests by language

These counts use the 3.0.0 source. On macOS with OpenSSL 3 and the AVR tools
installed, the default Release build lists **435** fast CTest entries.
The full Release build lists **749** entries, including 281 extended entries.
The set depends on the platform, tools and build options.

- **C.** The full build registers 312 µnit runs. Their parameters and fixture
  selections give **2,630 cases** after profile exclusions. This count includes
  repeated tests under different build configurations.
- **C++.** 52 doctest executables run **244 cases**. The native suite also has
  21 CTest entries named for examples, including eight µnit and two doctest entries.
- **Rust.** The all-feature workspace runs **1,667 tests**. These comprise
  15 unit tests, 1,584 integration tests and 68 documentation tests. The
  [extended command](rust-testing.md#run-the-extended-tests) includes 139 of
  the integration tests that the regular run leaves out.
- **Python, Rust FFI and .NET.** The [installed library matrix](ffi.md#interop-examples)
  runs each client against four profiles (enabled, disabled, card and full),
  giving **12 client runs** per platform. The full profile exercises 85 Python
  check functions, 76 Rust FFI check functions and 83 .NET check methods.
  The Rust FFI client also runs 21 documentation tests separately from the
  Cargo workspace.
- **Python vector replay.** With `python3 tests/ffi/matrix.py --full`, the installed
  Python client checks **10,133** of the native Wycheproof cases. These comprise
  419 key wraps, 1,108 authenticated encryption cases, 5,090 RSA signatures and
  3,516 fixed-width ECDSA signatures.

Use `ctest --test-dir BUILD -N` to list registrations in your build. Add
`-LE extended` for the fast selection. Run with `-V` to see the individual
µnit and doctest summaries. For the complete native replay, use
[`make test-full`](testing.md).

### NIST vectors

The following suites check **116,662 NIST vector cases**. The count includes
115,238 cases from the Cryptographic Algorithm Validation Program (CAVP) and
1,424 from the Automated Cryptographic Validation Protocol (ACVP).

| CAVP suite                                                  |  Cases | What the tests check                                                                                 |
| ----------------------------------------------------------- | -----: | ---------------------------------------------------------------------------------------------------- |
| [AES](../tests/vectors/aes/cavp/README.md)                  | 65,520 | 8,214 ECB, CBC and OFB records, 47,250 GCM, 2,880 CCM, 1,176 CMAC and 6,000 KW/KWP                   |
| [Triple DES](../tests/vectors/des/README.md)                | 10,992 | 10,200 mode cases and 792 CMAC records, including 72 malformed key bundles caught by the reader      |
| [SHA and HMAC](../tests/vectors/hash/README.md)             |  2,976 | 901 messages, 500 Monte Carlo checkpoints and 1,575 HMAC cases                                       |
| [Key-based derivation](../tests/vectors/kdf/cavp/README.md) | 20,000 | 4,800 counter, 10,000 feedback and 5,200 double-pipeline cases                                       |
| [Random bit generators](../tests/drbg/cavp.c)               | 11,520 | 3,600 Hash_DRBG, 3,600 HMAC_DRBG and 4,320 AES CTR_DRBG trials                                       |
| [Single-step derivation](../tests/vectors/kda/README.md)    |     18 | KAS 2014 key derivation answers                                                                      |
| [ECDSA](../tests/vectors/nist_dss/README.md)                |    568 | 48 public keys, 40 key pairs, 180 signing answers reused for verification and 300 verification cases |
| [ECDH](../tests/vectors/nist_ecccdh/README.md)              |    100 | 25 shared secret trials on each of four curves                                                       |
| [RSA signatures](../tests/nist_dss.py)                      |    700 | 160 signing and 540 verification cases                                                               |
| [RSA key validation](../tests/vectors/nist_dss/README.md)   |  2,640 | 2,639 accepted keys and one expected rejection                                                       |
| [RSA candidate testing](../tests/nist_dss.py)               |    204 | Individual primality decisions from 186 trials, some with two candidates                             |

| ACVP suite                                               | Cases | What the tests check                                                       |
| -------------------------------------------------------- | ----: | -------------------------------------------------------------------------- |
| [AES-CTR](../tests/vectors/aes/acvp_ctr/README.md)       |    98 | Byte-aligned inputs across all three key sizes                             |
| [HKDF](../tests/vectors/kdf/acvp_hkdf/README.md)         | 1,200 | 400 revision 1 and 800 revision 2 cases, including 120 expected rejections |
| [PBKDF2](../tests/vectors/kdf/acvp_pbkdf/README.md)      |    50 | HMAC-SHA-224 derivations                                                   |
| [Single-step derivation](../tests/vectors/kda/README.md) |    24 | SHA-224 and SHA-512 functional and validation cases across two revisions   |
| [KMAC256](../tests/vectors/kmac/README.md)               |    52 | Two direct MAC cases and 50 KDF-KMAC examples                              |

A Monte Carlo checkpoint counts once regardless of how many cipher or hash
operations it takes to produce the answer. The RSA key count measures records.
Some records reuse a key.

### Wycheproof

The full native suite checks **32,681 Wycheproof cases** from **53,148 source records**.
The [native adapter](../tests/wycheproof.py) and [HKDF runner](../tests/kdf/hkdf_wycheproof.py)
select the following cases across all workers.

| Operation                             | Cases checked | Selection                                                |
| ------------------------------------- | ------------: | -------------------------------------------------------- |
| ECDSA                                 |        14,338 | DER and fixed-width signatures on seven curves           |
| ECDH                                  |         6,915 | SEC 1 points and encoded public keys                     |
| RSA signature verification            |         5,090 | PKCS #1 v1.5 and PSS                                     |
| RSA signing                           |           126 | PKCS #1 v1.5                                             |
| RSA-OAEP                              |           838 | Decryption with supported key widths and hash pairs      |
| Primality                             |           316 | Includes 14 signed inputs checked as unsigned magnitudes |
| AES authenticated encryption and GMAC |         2,864 | 316 GCM, 552 CCM, 240 EAX, 414 GMAC and 1,342 SIV        |
| AES-CMAC and key wrap                 |           730 | 311 CMAC and 419 KW/KWP                                  |
| HMAC, HKDF and KMAC256                |         1,464 | 864 HMAC, 339 HKDF and 261 KMAC256                       |

The remaining **20,467** records fall outside the native replay. Nine other
curves account for 15,565 ECDSA cases. RSA accounts for 4,609 verification,
260 OAEP and 32 signing cases with other modulus widths, hashes or mask
generators. The primality reader tests odd RSA candidates and leaves out
the prime 2. The suite separately checks 157 RSA-PSS public key structures
shared by groups of signature cases.

### Other algorithm and encoding tests

- **BLAKE2** checks 512 keyed answers, one for each message length from 0 to
  255 bytes for both BLAKE2b and BLAKE2s.
- **Unicode** checks 16,992 normalization rows, each with five input forms.
  The [name preparation oracle](../tests/unicode/oracle.py) supplies 27,023
  inputs, with 25,150 expected successes and 1,873 expected rejections.
- **ASN.1 lengths** cover 31 Mbed TLS answers and 101 truncated prefixes.
  The same prefix can occur in more than one case.
- **RSA-OAEP** runs all 60 [RSA Laboratories examples](https://github.com/pyca/cryptography/blob/45.0.0/vectors/cryptography_vectors/asymmetric/RSA/pkcs-1v2-1d2-vec/oaep-vect.txt)
  in both arithmetic modes. Twelve compare encrypted bytes at 1,024 and 2,048 bits.
  The other 48 check the encoded message and the public API's rejection of unsupported
  modulus widths. [The importer](../tests/rsa/import_oaep.py) pins the source digest.
- **KMAC256** checks 57 known outputs and one rejection in C and Rust, including
  [50 NIST KDF-KMAC examples](../tests/vectors/kmac/README.md).

### Certificates and card credentials

- **X.509** includes 3,326 certificate parses covering 2,466 distinct DER encodings,
  433 reference CRLs and 101 CMS bundles. The PKITS suite checks 260 scenarios
  across 223 end-entity fixtures, 35 policy variants and two delegated signer variants.
  Path validation exercises all 421 pinned Limbo and BetterTLS cases with
  919 untrusted intermediate entries. The suite checks 294 definitive matches,
  26 unsupported or resource-limited rejections,
  25 [reviewed deviations](testing.md) and 76 path-only results for cases
  with separate service identity or Web PKI requirements.
- **DER** framing covers 1,547 cases in C and Rust. The 37 RFC fixtures include
  23 certificates, two CRLs, ten standalone public keys and two other containers.
  The latter two receive framing and identifier checks and must fail certificate parsing.
- **TWIC** replays 32 recorded SC QTL cards. The 94 signed objects include 32 card
  identifiers, 32 security objects and 30 facial records. Of 95 certificate paths,
  87 validate, three lack an issuer, two have expired and three have bad signatures.
- **CMS** checks 260 signed card records covering 70 card identifiers, 69 security
  objects and 121 biometric records. The card tests reuse these objects.
- **NIST SD 33** exercises 30 certificates under nine profiles for 270 trials.
  The secure messaging suite checks 35 exchanges.
- **EAC** checks 100 card-verifiable certificates, 54 malformed variants, 33 public
  keys and six description digests.
- **PIV** includes 55 ICAM inventories and captures from 10 NIST SD 33 cards. The extended
  `test_piv_icam` checks four certificate slots per inventory at 2020-05-01. Of 220 paths,
  179 pass and 41 fail. Default CRL number ordering yields 74 revocation passes and one
  revocation (card 24, slot 9A). The other 104 checks share one Gen3 PIV revocation list,
  `ICAMTestCardGen3SigningCA.crl`. It lacks a CRL number, so the default policy reports
  `unsupported` for four slots on each of 26 inventories.

The ICAM test also replays those 26 inventories with explicit
[`thisUpdate` ordering](x509-revocation.md). All 104 revocation checks pass under that policy.
The signed Cardholder Unique Identifier (CHUID) requires two further choices. The signer
certificate asserts the CITE PIV content-signing policy, and the CMS `rsaEncryption`
identifier omits its parameters. The strict control requires an explicit NULL.

With the ICAM test root, CITE policies, time ordering and
`TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT`, all 26 CHUIDs pass, including golden card 46.
The replay checks signer revocation and PIV authentication certificate identifiers.
Changing one signature byte in each CHUID produces 26 rejections. The strict RSA control
and the production policy control each reject the original 26. The compatibility setting
is local to the replay. The checks use the same validation date and require revocation evidence.

`test_piv_icam_cite` selects the [CITE test policy identifiers](configuration.md#piv-twic-and-credentials).
It checks all 55 embedded CHUID signer certificates independently of the signed object.
With time ordering for the unnumbered list, 45 pass with revocation evidence. Card 09
carries a hardware policy and nine PIV-I signers carry the APL lab policy .48.252.
The production control rejects all 55 test signers. Both modes exercise seven additional
inventories anchored at the ICAM test roots beyond the 26 CHUID cases.

The fast suite runs `test_piv_icam_policies` with **211 explicit certificate policy checks**
at 2020-05-01 UTC.
It covers the certificate checks in [GSA PACS FRTC Rev. D, cases 5.06.07–18](https://www.idmanagement.gov/docs/fips201ep-pacsfrtc.pdf#page=44)
and adds key management and digital signature paths. All three card 46 inventories use
root 00 and direct policies. Cards 39 and 54 use root 37 and the signed policy mappings
on the PIV-I signing CA. Under `2.16.840.1.101.3.2.1.48`, the issuer maps 78 to 248,
79 to 249 and 80 to 252 for authentication, card authentication and CHUID signing.

All 40 successful checks require revocation evidence. The 171 rejections cover disabled
mappings, absent policies, policies issued for other roles, incorrect roots and case
5.06.18 with the Common policies and root 00. The tests validate the signer certificate separately
from the card profile's CHUID signature and identifier checks.

The separate [Federal CA assets](../assets/fpki/README.md) have their own manifest.
`test_ca_assets` checks the G2 fingerprint and decodes both bundles. The 14 direct
issuers also appear in the 139-certificate collection. The same test checks every file in
the [DoD external PKI archive](../assets/dod/README.md), including the expected strict
rejection of DoD Root CA 4. It verifies all seven [WidePoint PIV-I](../assets/widepoint/README.md)
path candidates against the federal bundle and excludes the revoked G4 cross-certificate.

`make test` checks the complete file inventory and runs the routine cases. `make test-full`
adds extended native tests, including the SC QTL replay on Unix. The
[full Rust suite](testing.md) reuses many of the same inputs. The tables below describe the
scope of each runner. To verify the inventory and Wycheproof counts from the checkout, run
`python3 tests/test_vector_manifests.py`.

## Known-answer test corpora

### Secure channels and diversification

The full profile checks one SCP02 and one SCP03 fixture from OpenPhysical/Gp4Net
(`63b93d5e`). Samsung/OpenSCP-Java (`b9876fc3`) adds five SCP03 width and mode
combinations and four SCP11 cases (11a on P-256, P-384 and Brainpool P256, 11c
on P-256). Independent OpenSSL and Python fixtures cover SCP11b on P-256 and
SCP11a on P-521 and Brainpool P384/P512, with both roles checked on each wide
curve. OSDP checks the v2.1.5 Appendix F installation handshake, an independent
provisioned handshake, 20 protected frames and two invalid-padding frames.
The suite checks three NXP AN10922 worked examples and compares 32 additional
diversified keys with CMAC, 16 for AES and eight each for two- and three-key TDEA.

### Symmetric ciphers and modes

| Corpus / standard                                                                                                                          | Location                      | Tests                                                                                           | Scope                                                                                                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------- | ----------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| [NIST CAVP AES](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (FIPS 197, SP 800-38A, SP 800-38C, SP 800-38D)  | `tests/vectors/aes/cavp/`     | `test_aes`, `test_aes_192`, `test_aes_256` (`TINY_CRYPTO_TEST_FULL=ON`)                         | ECB, CBC, OFB, CCM, and GCM KAT, MMT, and Monte Carlo vectors across 128-, 192-, and 256-bit keys                                  |
| [NIST ACVP AES-CTR-1.0](https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.38/gen-val/json-files/ACVP-AES-CTR-1.0) (SP 800-38A)          | `tests/vectors/aes/acvp_ctr/` | `test_aes_acvp_ctr`                                                                             | 98 byte-aligned CTR AFT vectors: 32 AES-128, 33 AES-192, and 33 AES-256; 52 bit-granular vectors are outside the byte-oriented API |
| [NIST CAVP CMAC](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-38B)                                   | `tests/vectors/aes/cmac/`     | `test_aes`, `test_aes_192`, `test_aes_256` (`TINY_CRYPTO_TEST_FULL=ON`)                         | AES-128, AES-192, and AES-256 CMAC generation and verification vectors                                                             |
| [NIST CAVP KWVS](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-38F)                                   | `tests/vectors/aes/kw/`       | `test_aes`, `test_aes_192`, `test_aes_256` (`TINY_CRYPTO_TEST_FULL=ON`)                         | AES-KW and AES-KWP wrap and unwrap vectors across 128-, 192-, and 256-bit KEKs                                                     |
| Bellare-Rogaway-Wagner EAX paper and ANSI C12.22 EAX' worked examples                                                                      | `tests/vectors/aes/eax/`      | `test_aes`                                                                                      | AES-EAX and ANSI C12.22 EAX' authenticated encryption and verification vectors                                                     |
| [C2SP Wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1` (RFC 5297, SP 800-38B/C/D/F)                                        | `tests/vectors/wycheproof/`   | `test_wycheproof_aead`, `test_wycheproof_keywrap`, `test_wycheproof_dynamic_cmac`               | Positive and adversarial vectors for AES-GCM, AES-GMAC, AES-CCM, AES-EAX, AES-SIV, AES-CMAC, KW, KWP                               |
| [NIST CAVP TDES](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-67, SP 800-38A, SP 800-38B)            | `tests/vectors/des/`          | `test_des_cavp_*`, `test_des_cmac_cavp`, `test_des_cmac_cavp_fast` (`TINY_CRYPTO_TEST_FULL=ON`) | 10,200 TDEA ECB, CBC, OFB and CFB1/8/64 cases per backend, plus TDEA-CMAC and edge cases                                           |
| ISO/IEC 9797-1:2011 Annex B and [ICAO Doc 9303 Part 11](https://www.icao.int/publications/pages/publication.aspx?docnum=9303) Appendix D.3 | `tests/vectors/des/iso9797/`  | `test_des`, `test_des_fast`                                                                     | ISO/IEC 9797-1 Algorithm 1 Annex B vectors, Algorithm 3 Retail MAC (Padding Method 2), and TDEA-CTR                                |

### Hashes, MACs, KDFs, and DRBGs

| Corpus / standard                                                                                                                                                      | Location                                                | Tests                                                                   | Scope                                                                                                                |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| [BLAKE2](https://www.blake2.net/) keyed known answers                                                                                                                  | `tests/vectors/blake2/`                                 | `test_blake2` (`TINY_CRYPTO_TEST_FULL=ON`), Rust `native_vectors`       | BLAKE2b and BLAKE2s at every message length from 0 through 255 bytes                                                 |
| [NIST CAVP SHS and HMAC](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (FIPS 180-4, FIPS 198-1)                                           | `tests/vectors/hash/cavp/`                              | `test_hash` (`TINY_CRYPTO_TEST_FULL=ON`)                                | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 short/long/Monte Carlo messages and HMAC vectors                           |
| [C2SP Wycheproof](https://github.com/C2SP/wycheproof) HMAC and HKDF (RFC 2104, RFC 5869)                                                                               | `tests/vectors/wycheproof/`                             | `test_wycheproof_hmac`, `test_hkdf_wycheproof`                          | HMAC-SHA-1/224/256/384/512 and HKDF-SHA-1/256/384/512 positive and negative vectors                                  |
| [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321)                                                                                                                     | `tests/hash/md5.c`                                      | `test_md5`                                                              | RFC 1321 digests, 55/56/63/64/65/128/256-byte padding boundaries, and 1,000,000-byte streaming digest                |
| [NIST ACVP KMAC-256](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-185) and [C2SP Wycheproof](https://github.com/C2SP/wycheproof) | `tests/vectors/kmac/`, `wycheproof/`                    | `test_kmac_acvp`, `test_kmac_acvp_table`, `test_wycheproof_kmac`        | Fixed-output KMAC256 generation and verification with and without customization strings                              |
| [NIST CAVP KBKDFVS](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-108r1)                                                          | `tests/vectors/kdf/cavp/`                               | `test_kdf`, `test_kdf_192`, `test_kdf_256` (`TINY_CRYPTO_TEST_FULL=ON`) | Counter, feedback, and double-pipeline KBKDF over HMAC and CMAC PRFs                                                 |
| [NIST ACVP PBKDF 1.0](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/PBKDF-1.0)                             | `tests/vectors/kdf/acvp_pbkdf/`                         | `test_pbkdf2_acvp`                                                      | All 50 PBKDF2-HMAC-SHA-224 functional cases                                                                          |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) and [NIST ACVP HKDF](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-56Cr1/r2)   | `tests/kdf/hkdf_test.c`, `tests/vectors/kdf/acvp_hkdf/` | `test_hkdf`, `test_hkdf_acvp`                                           | RFC and independent extract and expand vectors. ACVP combined derivation with SHA-224, SHA-256, SHA-384 and SHA-512. |
| [NIST KAS 2014 and ACVP KDA OneStep](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-56Cr1/r2)                                      | `tests/vectors/kda/`                                    | `test_sskdf`                                                            | One-step derivation with SHA-224, SHA-256, SHA-384, and SHA-512. Independent vectors cover SHA-1.                    |
| NXP AN10922                                                                                                                                                            | `tests/an10922/test.c`                                  | `test_an10922`                                                          | AES-128 and TDEA key diversification worked examples                                                                 |
| [NIST CAVP DRBGVS](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-90A)                                                             | `tests/vectors/drbg/cavp/`                              | `test_drbg_cavp`                                                        | Hash_DRBG, HMAC_DRBG, and CTR_DRBG across `no_reseed`, `pr_false`, and `pr_true` response files                      |

### Asymmetric cryptography

| Corpus / standard                                                                                               | Location                             | Tests                                                                                                                                                                                                                                                                                                              | Scope                                                                                                                                                                                                                      |
| --------------------------------------------------------------------------------------------------------------- | ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [NIST CAVP FIPS 186-4 ECDSA](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program)         | `tests/vectors/nist_dss/186-4ecdsa/` | `test_nist_dss_ec_0`, `test_nist_dss_ec_1`, `test_nist_dss_ecdsa_signatures_0`, `test_nist_dss_ecdsa_signatures_1`                                                                                                                                                                                                 | P-192, P-256, P-384, and P-521 PKV, KeyPair, SigVer, and explicit-nonce SigGen (`SigGen.txt`) on native and byte limbs                                                                                                     |
| [NIST CAVP ECC CDH](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) (SP 800-56A)     | `tests/vectors/nist_ecccdh/`         | `test_ec_0`, `test_ec_1`                                                                                                                                                                                                                                                                                           | P-192, P-256, P-384, and P-521 shared-secret derivation vectors on native and byte limbs                                                                                                                                   |
| [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979) Appendix A                                                   | `tests/vectors/ec/rfc6979/`          | `test_ec_rfc6979`, `test_ec_rfc6979_corpus`                                                                                                                                                                                                                                                                        | All 40 deterministic ECDSA vectors in Appendix A.2.3 (P-192), A.2.5 (P-256), A.2.6 (P-384), and A.2.7 (P-521), across SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512                                                        |
| [NIST CAVP FIPS 186-3 RSA](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program)           | `tests/vectors/nist_dss/186-3rsa/`   | `test_nist_dss_rsa_signatures`, `test_nist_dss_rsa_generation`, `test_nist_dss_rsa_keygen_validation`, `test_nist_dss_rsa_candidates`                                                                                                                                                                              | RSA-1024/2048/3072/4096 PKCS#1 v1.5 and PSS signing, verification, and 2,640 key records and 204 primality decisions in the full suite                                                                                     |
| [C2SP Wycheproof](https://github.com/C2SP/wycheproof) EC, ECDSA, RSA, and Primality (RFC 8017, RFC 4055, SEC 1) | `tests/vectors/wycheproof/`          | `test_wycheproof_ec`, `test_wycheproof_ec_extended`, `test_wycheproof_ecdsa`, `test_wycheproof_ecdsa_extended`, `test_wycheproof_rsa_signatures`, `test_wycheproof_rsa_pss_spki`, `test_wycheproof_rsa_generation`, `test_wycheproof_primality`, `test_wycheproof_primality_small_*`, `test_wycheproof_rsa_oaep_*` | ECDH (`asn` and `ecpoint`), ECDSA DER/P1363, RSA v1.5/PSS verify and sign, `id-RSASSA-PSS` DER SPKI decoding, RSA-OAEP decrypt, and Miller-Rabin primality across native, integrated, window, wide, and byte-limb backends |

### Encodings, Unicode, compression, and checksums

| Corpus / standard                                                                                                                                                   | Location                            | Tests                                                                                                     | Scope                                                                                                                |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- | --------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| [Unicode 3.2.0](https://www.unicode.org/Public/3.2-Update/), [RFC 3454](https://www.rfc-editor.org/rfc/rfc3454), [RFC 4518](https://www.rfc-editor.org/rfc/rfc4518) | `tests/vectors/unicode/`            | `test_unicode_reference_data`, `test_unicode_normalization`, `test_unicode_oracle`, `test_unicode_tables` | Table generation reproducibility, all 17,000+ `NormalizationTest-3.2.0.txt` rows, and LDAP Stringprep                |
| [Mbed TLS v3.6.2](https://github.com/Mbed-TLS/mbedtls/blob/v3.6.2/tests/suites/test_suite_asn1parse.data) (ITU-T X.690)                                             | `tests/vectors/tlv/`                | `test_tlv_external_lengths`, `test_tlv_corpus`                                                            | ASN.1 DER length-encoding vectors and TLV tree framing across all vendored binary fixtures                           |
| [RFC 1951](https://www.rfc-editor.org/rfc/rfc1951), [RFC 1952](https://www.rfc-editor.org/rfc/rfc1952)                                                              | `tests/gzip/`, `tests/vectors/piv/` | `test_inflate`, `test_gzip_decode`, `test_gzip_corpus`, `test_gzip_differential`                          | 480 differential cases against Python `zlib`, including 104 DEFLATE boundary streams, plus captured PIV certificates |
| IEEE 802.3 CRC-32 and ISO/IEC 14443-3 Annex B (CRC_A, CRC_B)                                                                                                        | `tests/crc/test.c`                  | `test_crc`                                                                                                | 102 binary answers across three CRCs, incremental updates, standard check values and Annex B frames                  |

### X.509, CRL, OCSP, CMS, and smart-card credentials

| Corpus / standard                                                                                                                                                                  | Location                         | Tests                                                                                                                                                  | Scope                                                                                                                                                                     |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [NIST PKITS](https://csrc.nist.gov/projects/pki-testing) (RFC 5280)                                                                                                                | `tests/vectors/x509/nist/pkits/` | `test_x509_pkits_corpus`, `test_x509_corpus`, `test_x509_crl_corpus`                                                                                   | 223 end-entity fixtures, 35 policy variants, and two delegated CRL signer variants. The runner asserts documented unsupported outcomes, including two positive DSA cases. |
| [x509-limbo](https://github.com/C2SP/x509-limbo) and [BetterTLS](https://github.com/Netflix/bettertls) (RFC 5280)                                                                  | `tests/vectors/x509/limbo/`      | `test_x509_path_corpus`                                                                                                                                | All 421 pinned cases (221 `limbo-core.json` + 200 `limbo-bettertls-sample.json`) with reviewed verdicts                                                                   |
| Synthetic X.509 chains, violations, extensions, fields, CRLs, and malformed DER                                                                                                    | `tests/vectors/x509/synthetic/`  | `test_x509_path_corpus`, `test_x509_malformed`, `test_x509_corpus`, `test_x509_crl_corpus`                                                             | 22 `path_violations` chains, malformed DER, CRLs, and five CSR files checked for key extraction and certificate rejection                                                 |
| Real-world X.509, CRL, OCSP, and CMS collections (NIST PDTS, `x509tests_2001`, DoD `.p7b`, FPKI `.p7c`/CRL, ICAM, SD 33, eID CSCA/TLS, CT, Let's Encrypt, web, Chrome/Mozilla/NSS) | `tests/vectors/x509/`            | `test_x509_corpus`, `test_x509_crl_corpus`, `test_x509_ocsp_sd33`, `test_x509_ocsp_icam`, `test_piv_corpus`                                            | 3,326 certificate parses, 433 reference CRLs, OCSP responses, and 101 CMS SignedData bundles including eight empty ICAM bags                                              |
| GSA ICAM PIV test cards and NIST SP 800-73-5 / SP 800-76-2 / SD 33 captures                                                                                                        | `tests/vectors/piv/`             | `test_piv_corpus`, `test_piv_card_objects`, `test_cms_corpus`, `test_piv_certificate_corpus`, `test_example_piv_inspect*`, `test_sm_primitives_corpus` | Objects from 55 ICAM and 10 SD 33 cards including 15 key histories, CVCs, CHUIDs, Printed Information, CCC, Discovery, CMS, biometrics and SM/VCI replay                  |
| TSA TWIC Legacy and NEXGEN synthetic fixtures (TWIC Part 2 v5/v11, ANSI AAMVA)                                                                                                     | `tests/vectors/twic/synthetic/`  | `test_twic_synthetic_fixture`, `test_twic_synthetic_validation`, `test_card_authentication`, `test_twic_ccl`, `test_aamva`                             | Legacy and NEXGEN CHUIDs, TPK, CCL, V8/V10 AIDs, RSA-2048 and P-384 card proofs, private-object encryption, and AAMVA barcode payloads                                    |
| [SC QTL 3.1 TWIC replay](twic-replay.md)                                                                                                                                           | `tests/vectors/twic/scqtl/`      | `test_twic_scqtl_integrity`, `test_twic_scqtl_replay` (Unix, extended)                                                                                 | 32 recorded cards, PIV and TWIC key proofs, 94 signed objects, 95 fixed-date certificate paths and synthetic cancellation lists                                           |
| BSI TR-03110 EAC CVCs (eID testbeds and generated malformed suite)                                                                                                                 | `tests/vectors/eac/cvc/`         | `test_eac_schema`, `test_eac_cvc`, `test_eac_corpus`                                                                                                   | 100 CVCs, 99 XML records, six description hashes, 54 malformed variants and 33 public keys                                                                                |

The PKITS runner also checks path verdicts for 35 non-default policy settings
from sections 4.8 through 4.12, including initial policy sets with multiple OIDs,
explicit policy, mapping inhibition, and anyPolicy inhibition.

The PKITS runner checks the encoded issuer names for indirect CRL fixtures with an explicit
`cRLIssuer`. The supplied CRLs omit the named issuers in 4.14.26 and 4.14.35. In 4.14.27,
the supplied CRL matches the named issuer and has no indirect issuing distribution point.
Case 4.14.30 checks the NIST valid-path result. The authenticated indirect CRL covers both
the delegated signer and the target. See [path revocation](x509-revocation.md).

## Rust vector replay

Run the Cargo integration tests to replay the checked-in vectors through the
safe Rust APIs. [Rust test commands](rust-testing.md#run-the-extended-tests)

| Coverage                | Rust test targets                                                                                           | Examples from the shared corpora                                                                                                |
| ----------------------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Ciphers and MACs        | `native_vectors`, `aes_mode_vectors`, `cmac_vectors`, `des_vectors`                                         | NIST AES block and mode tests, AES-CTR, CMAC, KW/KWP, CAVP TDEA known answers and multi-block tests, and Wycheproof AES vectors |
| Hashes, KDFs, and DRBGs | `native_vectors`, `hmac_wycheproof`, `hkdf_vectors`, `kdf_vectors`, `kmac_vectors`, `drbg_vectors`          | NIST SHA, HMAC, HKDF, KBKDF, KMAC256, and DRBG vectors, plus Wycheproof HMAC, HKDF, and KMAC256                                 |
| Public-key operations   | `ec_vectors`, `ecdsa_wycheproof`, `rsa_cavp`, `rsa_oaep`                                                    | NIST ECDH, ECDSA and RSA signatures, plus Wycheproof ECDH, ECDSA, RSA signatures and RSA-OAEP decryption                        |
| Certificates and cards  | `x509_trust`, `cms_trust`, `piv_federal_authentication`, `twic_legacy_replay`, `twic_nexgen_authentication` | NIST PKITS revocation, SD 33 contact and protected-response replay, and synthetic TWIC evidence and proofs                      |

The AES mode tests run the 316-case Wycheproof GCM set at 128, 192, and 256
bits. They cover one-shot and streaming seal, opening into a buffer and in
place, and cleanup on tag failure. The same test target runs 552 Wycheproof
CCM cases, 240 Wycheproof EAX cases, and 6,000 CAVP KW and KWP vectors across
all three key sizes.

The ECDH replay checks 6,915 Wycheproof cases. It covers SEC 1 points and
X.509 public keys for P-256, P-384 and P-521, plus X.509 public keys for
Brainpool P256r1, P384r1 and P512r1. C and Rust use the same verdict counts
for each curve and encoding.

ECDSA checks 14,338 SHA-2, SHA-3, and SHAKE
cases in DER and P1363 formats across P-192, P-256, P-384, P-521,
Brainpool P256r1, P384r1, and P512r1. The replay uses Python 3 and the native
runner's test-only prehash helper for SHA-3 and SHAKE.

The Rust `known_answers` target separately checks Brainpool ECDSA components.
For P256r1 and P384r1 it uses the empty and nonempty contexts in
[RFC 10073 Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E).
For P512r1 it uses the synthetic key and X.509 certificate in the
[COSE C509 Internet-Draft, revision 05, §§3.10.1–2][c509]. These
tests exercise prehashed ECDSA independently of certificate trust, C509
encoding and composite signature validation.

To reproduce P512r1, base64-decode each PEM body as published. Check the
SHA-256 fingerprints before parsing the DER. Re-encoding the PKCS #8 key
can change its bytes.

```text
PKCS #8  9680ff378d05e7e9c7d1b55026d5af26a86f675a723dc9087220e157b717025e
X.509    5d71778cc0e9ceed15a1f5cbb3305e8edf22411da6a2c2674a6521d71eabbfa6
TBS      971242809a7a90e2f57c4f8b7c91ce5acd2f314a9f0ae642996890e3d48e2194
```

Hash the 623 DER bytes of `TBSCertificate` with SHAKE256, taking 64 bytes per
[RFC 8692 §4.1.2](https://www.rfc-editor.org/rfc/rfc8692.html#section-4.1.2).
The certificate signature verifies with this digest and fails with SHA-512
of the same bytes. For the separate RFC 6979 signing answer, we signed those
bytes using SHA-512 and `deterministic_signing=True` in Python cryptography
48.0.0 with OpenSSL 3.6.3. Encode each signature as two unsigned, big-endian
64-byte integers, `r` followed by `s`.

The C509 draft is © 2026 IETF Trust and the document authors, under the
[IETF Trust Legal Provisions](https://trustee.ietf.org/license-info/).

The RSA Wycheproof replay checks 5,090 PKCS #1 v1.5 and PSS verification
cases and 126 PKCS #1 v1.5 signing cases. PSS uses the vector's MGF1 digest
and salt length. Strict PKCS #1 v1.5 verification rejects the 10 vectors
whose `DigestInfo` omits the required NULL parameter.

The Rust `validation_corpora` suite uses the same reviewed outcomes for the
421 x509-limbo cases and 260 PKITS scenarios. It also compares 44,015 Unicode
name pairs and checks [the ICAM inventories](rust-testing.md#run-the-extended-tests).
The native preparation oracle covers 27,023 inputs, including every Hangul syllable.
The normalization suite adds 16,992 rows.

The native suite also covers TDEA Monte Carlo, internal primality tests, Unicode table
generation, and alternative arithmetic backends. The Rust selector checks independently
exercise individual operations and verify which symbols their native archives contain.

## CI verification

The [CI workflow](../.github/workflows/ci.yml) runs fast checks on pushes and pull requests
targeting `master`. To test a release candidate before tagging it, open **Actions → CI →
Run workflow**, select the candidate branch, and enable `pre_release`. The manual run ends
with `Full verification`, which requires the release checks, full native suites and
Rust archive checks. Publishing requires both `Full verification` from a manual run
on the exact tagged commit and `Release gate` from the tag push. If the candidate
branch has moved or merging created a new commit, run pre-release CI on the tag.

### Push and pull-request checks

- Build C and C++ on Linux with GCC and Clang, on macOS with Apple Clang, and on Windows
  with MSVC. Run CTest with warnings treated as errors in the build and with the
  `extended` label excluded from the test run.
- Linux GCC also runs the installed TWIC replay with the PMO scenarios. Linux GCC and
  Clang enable the OpenSSL comparisons.
- Run the [installed FFI matrix](../tests/ffi/matrix.py) on Linux, macOS and Windows.
  Python, Rust FFI and .NET exercise the enabled, disabled, card and full profiles.
- Run Rust unit tests, rustdoc, lint and package checks, and representative
  feature-selection tests on Rust 1.85.
- Build the ESP32-P4 examples and check the linked AES-128 encrypt-only probes for the
  RP2040 and RP2350 Arm. Replay parser regression fixtures and check repository formatting.

Pull requests check embedded resource budgets and the shipped KDF profile.
Pre-release checks also cover RSA selectors, Unicode, AVR and PlatformIO.
For changes matching the [Flipper workflow](../.github/workflows/flipper.yml)
paths, the release and dev SDKs build the packaged apps and check resource budgets.

### Automatic tag checks

Version tags run the routine host and binding checks, both Flipper SDKs, RSA selectors,
Unicode, AVR, resource budgets and the PlatformIO package builds. The release gate
requires each of its dependencies to succeed. Select the tag and registry in
**Actions → Publish packages** after both gates pass for the tagged commit.

### Manual pre-release checks

- Run the [full native suites](../.github/workflows/full-tests.yml), including CAVP,
  Wycheproof, extended CTest cases, and the sanitizer configurations. The C host jobs
  also run extended tests on macOS and Windows.
- Replay the Rust vector corpus on Linux, macOS and Windows. Run the native selector
  matrices, check archive exports for isolated and mixed AES profiles and representative
  RSA operation and hash pairs, and inspect the linked Arm and Hazard3 probes.
- Run the pull-request checks, both Flipper SDKs, Cortex-M4 stack probes under QEMU
  and seeded parser fuzz campaigns.

### Separate qualification checks

Use the [independent EC comparisons](testing.md#vendored-vectors) for a second
implementation of the arithmetic. Record [physical-card results](testing.md#hardware-tests)
separately from fixture replay. Record the tested revision, reader and firmware, card
profile, interface, scenario and observed outcome. A skipped hardware case requires a
live run before counting it as qualified. Measure on-device heap and timing on the
target firmware alongside the automated linked flash and stack checks.

### Repository invariant tests

The host suites also execute repository-level structural checks. These checks
run routinely, except `test_application_targets`, which runs in the pre-release
suite because it builds every application profile.

- `test_heap_free`: verifies no library object links `malloc`, `calloc`, `realloc`, or `free`.
- `test_minimal_core`: verifies an all-features-off build links only `src/common.c`.
- `test_option_names` and `test_feature_registry`: validate `cmake/features.json` against
  `src/tiny_crypto/config.h` and all CMake option definitions.
- `test_argument_order` and `test_no_wall_clock`: check public API conventions and prohibit
  wall-clock calls in library sources.
- `test_doc_sync`: verifies every documented identifier, relative link, heading anchor, struct
  initializer, call arity, option table row, and 100-column prose wrap. With compilers configured,
  it also compiles self-contained C and C++ examples.
- `test_application_targets`: configures, builds with `-Werror`, and runs consumer checks for
  `full`, `piv`, `twic`, `desfire`, and `mrtd` across `micro`, `mini`, and `desktop` profiles.

[c509]: https://datatracker.ietf.org/doc/html/draft-ietf-cose-c509-test-vectors-05#section-3.10.1
