<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Offline TWIC SC QTL replay

Run the integrity check from the repository root with Python 3.9 or newer. It verifies the
capture inventory, the checksum manifest, the card index and the local TC-23 fixtures.

```sh
python3 tests/test_twic_scqtl.py --check
```

For replay, install the static TWIC target and use a host C compiler that accepts GCC flags.
The runner builds a temporary munit executable against the installed public headers and library.
The runner uses local fixtures and a scripted transport.

```sh
cmake -S . -B build-scqtl -DTINY_CRYPTO_TARGET=twic -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build-scqtl --parallel
cmake --install build-scqtl --prefix "$PWD/build-scqtl/install"
python3 tests/test_twic_scqtl.py --prefix "$PWD/build-scqtl/install"
python3 tests/test_twic_scqtl.py --prefix "$PWD/build-scqtl/install" --pmo
```

On Unix hosts, `make test-full` includes the installed-library replay with PMO
scenarios. Run it separately with `python3 tests/test_twic_scqtl.py --build --pmo`.
The temporary installation is removed after replay.

## Coverage

### Application selection and key proofs

The scripted transport checks the recorded TWIC SELECT, the first GET DATA and its continuations
for all 32 cards. It compares the reconstructed object with the saved certificate or Legacy CHUID.
The separate PR-01 diagnostic expects a command mismatch when the recorded continuation requests
255 bytes and the library requests 256.

For all 31 NEXGEN cards the test reuses the recorded challenge and verifies the proof against the
card certificate. TC-09 must fail with a mismatched key. A successful proof establishes possession
of the corresponding key only. Certificate trust, expiry and revocation are separate decisions.

The PIV replay checks all 850 recorded command and response pairs across 32 cards.
Each recording selects PIV with a nine-byte application identifier prefix.
`TC_PIV_select` sends the full eleven-byte identifier, so the scripted transport rejects
that command. A physical test of full selection requires a separate capture.
The test sends the recorded prefix with `TC_APDU_transceive` and parses the returned
application template with `TC_PIV_application_read`.

Of 224 PIV GET DATA requests, 221 return saved objects that must match byte for byte.
Legacy TC-38 returns only status `9000` for the card capability container, digital
signature certificate and key management certificate. The test also regenerates all
32 PIV slot 9E challenges from recorded randomness, replays GENERAL AUTHENTICATE and
verifies the returned signatures against the PIV card authentication certificates.
Only TC-09 must fail verification.

### Signed objects

The ordinary replay checks 94 TWIC CMS signatures across 32 signed CHUIDs,
32 Security Objects and 30 face records. The optional PMO replay adds two PIV
signatures from TC-39.
The verifier uses each CHUID's embedded signer key independently for each object. TC-38
has no TWIC face record. TC-12 fails face decryption and the test checks the buffer wipe.

| Recording                  | Expected verification result                                                                                                   |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| TC-04 CHUID and TC-13 face | The content digest differs. The signature over the recorded attributes verifies.                                               |
| TC-07 Security Object      | The content digest matches. The native verifier rejects the signature.                                                         |
| TC-38, TC-39 and TC-40     | The strict policy rejects omitted `rsaEncryption` parameters. The signatures verify with `TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT`. |

All other signed objects must verify under the strict policy. The test checks the original
encoded bytes and keeps issuer trust and card acceptance outside these signature checks.
These recordings exercise DER attribute ordering. Physical TWIC verification of signatures
over unsorted BER attributes remains open.

### Certificate paths

At 12:00 UTC on 8 December 2026, `TC_X509_path_build` checks 95 certificate paths.
These cover 32 TWIC CHUID signers, 32 PIV slot 9E certificates and 31 TWIC slot 9E
certificates. Only the three SC QTL V3 test roots are trust anchors. Their three
issuing CAs are candidates. The test checks the selected root, issuer and leaf on
all 87 valid paths.

The eight rejected paths come from five cards. Each 9E case covers both applications.
The test checks issuer names, validity dates and available issuer signatures separately
to distinguish the causes.

| Cause                             | Certificates                         | Paths |
| --------------------------------- | ------------------------------------ | ----- |
| Issuer absent from the test store | TC-05 CHUID signer and TC-10 slot 9E | 3     |
| Expired certificate               | TC-11 slot 9E                        | 2     |
| Invalid certificate signature     | TC-25 slot 9E and TC-26 CHUID signer | 3     |

These path checks exclude application-specific certificate purposes, revocation and
reader acceptance.

### Dated cancellation and revocation evidence

The two production snapshots from 8 December 2026 each contain 213,055 rows.
The test scans each list once and checks a known entry from each snapshot.

- The electronic CCL stream validates every row. The comparison across 32 captured
  CHUID FASC-Ns yields zero matches.
- The visual VCCL uses the eight-digit card identification number (CIN). The
  test compares literal digits, preserving leading zeroes. The 31 captured Printed
  Information records decrypt successfully. Strict parsing rejects all 31 records,
  which omit fields `07` and `08`. A diagnostic comparison of raw field `05`
  (TWIC Part 2 v11 section 4.7.2) yields zero matches. This comparison
  excludes legacy TC-38, whose capture omits Printed Information.

The five SC QTL certificate revocation lists (CRLs) have valid signatures under
their respective test issuer keys. Each update interval covers the replay time.
All five encode an empty `issuerAltName`. The strict extension reader and CRL
index both reject them under [RFC 5280 section 5.2.2](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.2.2)
and [the GeneralNames size constraint](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.6).

The EC issuing CA's recorded issuer and serial match both TC-23 slot 9E certificates.
The TC-01 certificates have different serials. This byte comparison is diagnostic.
The malformed CRLs leave revocation status undetermined for both cards.

### Cancellation and optional PMO scenarios

The synthetic cancellation tests compare CSV and packed-index lookups. The TC-24 certificate
shares its FASC-N with the TC-21 CHUID. The TC-24 CHUID has a different FASC-N.

The optional `--pmo` test profile exercises two application choices from TWIC Part 3
(2026), section 4.4.4, notes 27 and 28. Each route starts with its own SELECT.

- **TC-01, dual mode.** The PIV backward compatibility route and TWIC NEXGEN route
  both verify their recorded slot 9E proofs. Each certificate's identifiers must match
  the signed TWIC CHUID.
- **TC-40, NEXGEN only.** A synthetic PIV script keeps the successful SELECT and all
  seven recorded GET DATA commands. Each read returns only status `9000`. The certificate
  parser rejects the empty slot 9E object before key verification. The separate
  TWIC route verifies its recorded proof and matches the certificate to the signed CHUID.
  The ordinary replay retains the populated TC-40 PIV application and its successful proof.

The status-only encoding models the PMO description of empty objects. These tests cover
application choice and recorded evidence. The TC-01 PIV proof uses 48 recorded random
bytes. Reader qualification under section 4.4.4 step 12 requires at least 127 fresh
bytes for active authentication.

The expected TC-23 reader result is **Failed, Card Cancelled**. The local `pmo/tc23.csv`
lists the 25-byte FASC-N from the TC-23 signed CHUID with a synthetic cancellation date of
8 December 2026. The packed `pmo/tc23.bin` contains those same 25 bytes. TC-01 stays unlisted.
This case exercises CCL membership independently of certificate revocation.

**TC-39, Golden SHA-1 (4.10.4).** The PMO expects SHA-1 signatures.
The recorded TWIC application selects NEXGEN. Both routes pass the same
slot 9E proof and identifier checks as TC-01.

The PMO replay uses the signer key embedded in the PIV CHUID to verify its
detached signature and the attached PIV Security Object signature. Both omit
`rsaEncryption` parameters. Each fails strict verification and verifies with
`TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT`. These checks establish the binding to
the original signed bytes. Certificate trust and LDS validity remain separate.

- Both PIV and TWIC Security Object signers use SHA-1. Both signed CHUID
  signers use SHA-256. The TWIC facial image signer uses SHA-1.
- Both Security Objects declare SHA-1 for the data groups. Group 2 contains
  the SHA-256 digest of the corresponding signed CHUID container value.
  The four remaining TWIC groups match SHA-1 over the captured fingerprint,
  printed information, face and unsigned CHUID container values. For PIV
  groups 4, 6 and 7 the replay checks the 20-byte digest lengths.
- The LDS reader rejects both mixed-length lists. The test inspects individual
  groups separately for diagnostics. The captured TC-40 TWIC list passes
  the same reader with SHA-256 and matches the mapped group-number mask.

**Golden face records.** TC-01, TC-39 and TC-40 decrypt and their signatures
verify. Each record sets color space and source type to zero. NIST SP 800-76-2
Table 12, fields 24 and 25, specify sRGB (1) and digital still or digital video
(2 or 6). The strict TWIC face profile rejects these records. The PMO application
choices apply independently of facial metadata checks.

Keep BER compatibility explicit at the reader boundary. Preserve the original
signed bytes and record any ordering discrepancy separately for review.

## Provenance

The [SC QTL 3.1 test vectors](../tests/vectors/twic/scqtl/README.md)
are under `tests/vectors/twic/scqtl`. The upstream index and manifest cover eight PR cards,
24 TC cards, the PR-01 diagnostic, test trust material, CRLs, synthetic lists and the dated
production CCL and VCCL. The three upstream synthetic CSV files use CRLF here to reproduce their
published SHA-256 digests. The separate `pmo` directory contains local test fixtures.

Keep test roots and test-card privacy keys confined to tests. Use current, authenticated lists
for operational decisions. The snapshots dated 8 December 2026 are fixed regression inputs.
