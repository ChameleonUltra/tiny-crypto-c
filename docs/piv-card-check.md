<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# PIV card check

A card inventory records what the reader collected. A card report records which checks passed,
which failed and which lacked enough evidence. A required check needs a passing result.

Enable `TINY_CRYPTO_ENABLE_PIV_CARD_CHECK=ON` and include `<tiny_crypto/piv_card_check.h>`. The
module turns a card [inventory](piv-card.md#catalog-and-inventory) into a report whose entries are
`TC_PIV_CHECK_PASSED`, `TC_PIV_CHECK_FAILED`, or `TC_PIV_CHECK_NOT_CHECKABLE` with a reason.
`TC_PIV_card_report_accepts` compares the report with the application's requirements.

The full check includes report lookup and acceptance. To use these two functions alone,
enable `TINY_CRYPTO_ENABLE_PIV_CARD_REPORT`. A retained report must come from a trusted
producer with the same native layout, including `TC_PIV_CARD_CHECKS_MAX`. Keep the backing
storage alive and unchanged. A report contains pointers and cannot be serialized as raw bytes.

The module needs the credential validators, the catalog, X.509 paths and revocation, and GZIP.
OCSP evidence needs `TINY_CRYPTO_ENABLE_X509_OCSP`, key proofs `TINY_CRYPTO_ENABLE_PIV_KEY_PROOF`,
the card CVC check `TINY_CRYPTO_ENABLE_PIV_CVC` and TWIC `TC_ENABLE_TWIC`. It allocates nothing,
and the key proofs are its only card commands.

## Flow

1. Open a `TC_PIV_link` and select the application ([PIV card commands](piv-card.md)).
1. When secure messaging follows, first read `5FC122` and the CHUID in plaintext. Establish
   secure messaging, the VCI and the PIN as the card and the application allow
   ([PIV secure messaging](piv-sm.md)).
1. Read the inventory with `TC_PIV_inventory_read`.
1. Call `TC_PIV_card_check` with the inventory, the link, the profile and two validation contexts.
1. Call `TC_PIV_card_prove_keys` for the card keys to prove.
1. Decide with `TC_PIV_card_report_accepts`.
1. Clear the inventory, the link and the session on every exit path.

`TC_PIV_OK` from `TC_PIV_card_check` means the report is complete. Only `PASSED` entries count
toward acceptance, and a requirement that matches a `NOT_CHECKABLE` entry rejects the card.

## Inputs

`TC_PIV_card_check_request` borrows everything for the call. The report keeps views of the
inventory pool, the workspace buffers and the trust inputs, so keep them unchanged while it is in
use.

| Field                              | Purpose                                                                          |
| ---------------------------------- | -------------------------------------------------------------------------------- |
| `inventory`                        | the read inventory, whose `link` member gives the interface and access state     |
| `link`                             | the link that read it, or `NULL` for retained objects                            |
| `profile`                          | the credential profile (see below)                                               |
| `card`                             | trust, CRLs, time and revocation policy for the card certificates                |
| `content`                          | trust, CRLs, time and revocation policy for the signed objects and `5FC122`      |
| `ocsp`                             | one DER OCSP response per card certificate slot and its bounds, or `NULL`        |
| `sm_card_cvc`                      | the card CVC of the secure messaging session, or empty                           |
| `plain_copies`, `plain_copy_count` | objects read before secure messaging, for `COPY_MATCH`                           |
| `piv_card_chuid`                   | CHUID profile of a PIV card's PIV application, `TC_CHUID_PROFILE_PIV` by default |

On the TWIC application, copy the inventory's SELECT profile. On the PIV application, choose
`TC_PIV_CARD`, `TC_PIVI_CARD`, or `TC_CIV_CARD` for the credential you expect. Use its TWIC profile
for the PIV application of a TWIC card. Give both trust contexts the same evaluation time. They
may share one arena, and each context selects its own revocation evidence policy.
[Configure policy and trust](validation.md#configure-policy-and-trust)

A PIV card CHUID follows SP 800-73-5 Part 1 Table 10 by default. Set `piv_card_chuid` to
`TC_CHUID_PROFILE_PIV_SP800_73_4` for SP 800-73-4 cards with Buffer Length, Organizational
Identifier or DUNS fields, or a GUID of another UUID version. `TC_PIV_card_chuid_profile` returns
the profile in use.

`TC_PIV_card_check_workspace` holds shared GZIP and EC scratch (unioned in `scratch`) and two caller
buffers. `certificates` receives the decoded GZIP certificates (16 KiB holds the five of an SD 33
card), and `lds_content` the decoded LDS of the Security Object (4 KiB covers 16 data groups). Keep
the workspace and report off small stacks.

## Large CRLs

The composed check includes the inventory target reader. For extraction alone, enable
`TINY_CRYPTO_ENABLE_PIV_CARD_CRL_TARGETS` with inventory, X.509 certificate and BER CMS
SignedData readers, CBEFF, Security Object, CHUID and GZIP certificate decoding. Select the
secure messaging signer and the certificate and CHUID profiles of each application you read.
The resulting pairs identify candidates before authentication. A malformed object can contribute
no targets, so an empty list cannot establish revocation status.

An issuer CRL can be far larger than a card. TWIC CA 1 publishes about 17 MB with more than
750,000 entries. Prepare such a CRL from a byte source ([CRLs](x509-crl.md)) for only the
certificates the check will query:

1. Read the inventory.
1. `TC_PIV_card_crl_targets` lists each issuer and serial once: the active card certificates (`9A`,
   `9C`, `9D`, `9E`), the secure messaging signer and every certificate embedded in the CMS of the
   CHUID, the Security Object and the biometric objects. `TC_PIV_crl_target_workspace` holds GZIP
   scratch, a decoded-certificate buffer, and parser frames. Zero-initialize it or set
   `include_retired` explicitly. Set `workspace.include_retired = 1` to scan retired key-management
   certificate slots (`82`–`95`) as well. The default `0` skips retired slots.
1. Prepare each CRL for those targets with `TC_X509_crl_prepare_begin`,
   `TC_X509_crl_prepare_step` and `TC_X509_crl_prepare_finish`, and index the records.
1. Build the card and content contexts with that index and run `TC_PIV_card_check`.

Preparation scans each CRL once and keeps only the target entries. The resolver verifies each
prepared CRL's signature, issuer and dates, and the card check authenticates every certificate it
relies on. A certificate outside the targets lacks revocation evidence.

## Checks

The report lists the checks in this order. Container IDs follow SP 800-73-5 Part 1 Table 8.

| Check                     | Source                                                                  |
| ------------------------- | ----------------------------------------------------------------------- |
| `MANDATORY_OBJECT`        | each mandatory catalog entry: Part 1 Table 2 M rows, TWIC Part 2 v5 4.5 |
| `CERTIFICATE_PATH`        | each card certificate: GZIP decode and the path for the key's purpose   |
| `REVOCATION`              | OCSP or CRL evidence for a certificate or a signer path                 |
| `CERTIFICATE_IDENTIFIERS` | the subjectAltName of `9E`, and of `9A` against the CHUID               |
| `CHUID`                   | `TC_PIV_CHUID_validate`: signature, signer, policy and expiration       |
| `SECURITY_SIGNATURE`      | `TC_PIV_security_authenticate`: signature, signer and container map     |
| `SECURITY_DIGEST`         | `TC_PIV_security_digest_check` for each container in the signed map     |
| `BIOMETRIC`               | `TC_PIV_biometric_validate` for the fingerprints and the facial image   |
| `PRINTED_EXPIRATION`      | the printed expiration equals the CHUID and is current (Part 1 3.3.1)   |
| `DISCOVERY_CONSISTENCY`   | a nonempty BIT group needs the Discovery OCC bit (Part 1 3.3.6)         |
| `SM_SIGNER`               | the `5FC122` Certificate Signer as a content signer (Part 1 3.3.7)      |
| `SM_CVC`                  | the session CVC under that signer (Part 2 4.1.5)                        |
| `KEY_PROOF`               | a card key signed a fresh challenge (`TC_PIV_card_prove_keys`)          |
| `COPY_MATCH`              | a plain copy equals the inventory object byte for byte                  |

The card check processes `9E`, CHUID, `9A`, `9C`, and `9D` in that order. `9E` needs
`digitalSignature` and one card authentication EKU. PIV, PIV-I, and CIV use the PIV OID. TWIC
accepts either the PIV or TWIC OID (TWIC Part 2 v5 section 6). `9A` and `9C` need
`digitalSignature`. For `9D`, the check clears the purpose and the required-EKU flag and keeps
the rest of the card context's certificate policy. The path check can pass with missing
evidence, which `REVOCATION` reports. `certificate_valid[slot]` is 1 when the path is valid and
the card context accepts the evidence. Identifier checks and key proofs use those certificates.

A mapped container that is absent, denied or empty fails its digest, because the signed map
proves it exists. The Discovery Object digest covers the value of `7E`, and every other digest the
value of the `53` container. Iris records, the TPK-encrypted TWIC objects and the TWIC digest of
`3001`, which covers the plaintext printed information (TWIC Part 2 v5 section 4.6.5 note 1), are
`NOT_CHECKABLE/UNSUPPORTED`.

`SM_CVC` passes only on a secured link with no lost session and the curve of its suite. It
re-verifies the CVC chain under the signer the check validated itself.

On the PIV application of a TWIC card every object except the Discovery Object is Never on
contactless (TWIC Part 2 v5 section 4.2). A contactless denial there is `NOT_CHECKABLE` under a
TWIC profile and `FAILED` under `TC_PIV_CARD`.

## Outcomes and reasons

`TC_PIV_check.status` holds the validator status behind the outcome. `VALID` passes, `INVALID`
and `REVOKED` fail, and `UNAVAILABLE`, `UNSUPPORTED` and `LIMIT` are `NOT_CHECKABLE` with reason
`NO_EVIDENCE`, `UNSUPPORTED` or `LIMIT`. `ERROR` makes `TC_PIV_card_check` return `ERROR`.

| Reason          | Meaning                                                           |
| --------------- | ----------------------------------------------------------------- |
| `ABSENT`        | the card reported the object missing (`card_status` holds the SW) |
| `EMPTY`         | the object is `53 00`                                             |
| `RESTRICTED`    | the access rule was unmet, or the link is unsecured for `SM_CVC`  |
| `DENIED`        | the card refused a read whose rule was met                        |
| `NO_EVIDENCE`   | no current OCSP response or CRL covers a path member              |
| `UNSUPPORTED`   | an algorithm, format or object outside this build's support       |
| `DEPENDENCY`    | a prerequisite check has another outcome than `PASSED`            |
| `NOT_REQUESTED` | the input was missing, such as an empty `sm_card_cvc`             |
| `LIMIT`         | a capacity, parsing limit or work budget ran out                  |
| `CARD_STATUS`   | the card answered a key proof with `card_status`                  |
| `OVERSIZED`     | the object exceeded the inventory pool                            |

Prerequisites: the CHUID needs a usable `9E` certificate. The signed objects and the `9A`
identifiers need an accepted CHUID. The printed expiration needs a passed `3001` digest. Discovery
consistency needs an authenticated Security Object and a passed digest of the Discovery Object and
the BIT group when the map names them (Part 1 sections 3.3.2 and 3.3.6).

Without evidence, `TC_VALIDATION_REVOCATION_REQUIRED` makes the CHUID `NOT_CHECKABLE/NO_EVIDENCE`,
and every signed object check depends on it. `TC_VALIDATION_REVOCATION_WHEN_AVAILABLE` lets the
checks pass and reports each `REVOCATION` entry as `NOT_CHECKABLE/NO_EVIDENCE`, so an application
that requires revocation lists `REVOCATION` among its requirements.

## Requirements

`TC_PIV_check_requirement` names a check kind, narrowed by a nonzero `key_reference` or
`container`. `TC_PIV_card_report_accepts` returns 1 when every requirement matches at least one
entry and every matching entry passed, so `{TC_PIV_CHECK_SECURITY_DIGEST, 0, 0}` needs every mapped
container, PIN-gated ones included. `TC_PIV_card_report_find` returns the first matching entry.

A contactless reader without the VCI can accept a card on `{TC_PIV_CHECK_KEY_PROOF, 0x9e, 0}` with
the `9E` path and revocation, because the card authentication key is Always on both interfaces
(Part 1 Table 5).

## Key proofs

`TC_PIV_card_prove_keys` proves the keys of `TC_PIV_card_proof_request.keys` with
[`TC_PIV_key_prove`](piv-card.md#key-proofs) under the report profile and appends one `KEY_PROOF`
entry per key in the order `9C`, `9A`, `9E`. The PIN Always key `9C` runs first, directly after
the caller's PIN submission. A proof needs `certificate_valid` for its slot, or the entry is
`NOT_CHECKABLE/DEPENDENCY` and nothing is sent. `TC_PIV_REFUSED` becomes `RESTRICTED`, and
`TC_PIV_CARD_STATUS` becomes `CARD_STATUS` with the card's answer. The TWIC application proves
`9E` only. Keep the workspace certificate buffer and the inventory pool separate from the link
buffers.

## Retained certificates

For profile checks alone, enable `TINY_CRYPTO_ENABLE_PIV_CERTIFICATE_IDENTITY`
and call `TC_PIV_certificate_identity_read`. Add
`TINY_CRYPTO_ENABLE_TWIC_CERTIFICATE_IDENTITY` and TWIC UUID support for TWIC.
The reader checks digitalSignature on 9A and 9E, and returns the original
card-authentication EKU for 9E. The certificate's identifiers and OIDs remain
borrowed from the DER. Pass the authenticated CHUID GUID for 9A in the
PIV application. TWIC reader rules accept an absent UUID and validate the
format and correspondence of any UUID present.

Rust exposes this through `piv::certificate_profile::read` with
`piv-certificate-profile` or `twic-certificate-profile`.

The full card check includes retained certificate validation. To build it separately,
select `TINY_CRYPTO_ENABLE_PIV_CARD_CERTIFICATE_VALIDATION` with PIV certificate identity,
CMS validation and X.509 paths. Add TWIC certificate identity for TWIC reader rules.
Rust exposes [the same check](rust-reference.md#retained-card-certificates) through
`validation::Context`.

`TC_PIV_card_certificate_validate` checks one retained `9E` or `9A` certificate with the same
purpose rules and reads its identifiers. `9A` reads against the CHUID GUID, with the TWIC reader
rules of TWIC Part 3 v4 section 4.4.4 when `twic_reader_policy` is 1.
With OCSP verification enabled, `TC_PIV_card_certificate_validate_with_ocsp` accepts a
nonce-free DER response for that certificate. It uses the same held trust context and
evaluation time. Unusable OCSP falls back to the held CRLs, and other path members still use
CRLs. TWIC's canceled card list check remains separate.

`examples/credential_workflow.c` calls `TC_PIV_card_certificate_validate` before the
CHUID, Security Object and biometric validators and the TWIC canceled card list
([credential validation](credential-validation.md)).

## Example

```c
#include <tiny_crypto/piv_card_check.h>

/* Check an inventory read on link and accept the card on its card
 * authentication path and revocation, the CHUID and the Security Object.
 * card and content share one evaluation time. The report borrows the
 * inventory pool and the workspace buffers. Returns 1 to accept, 0 to reject
 * and -1 when the check failed. */
int check_card(const TC_PIV_link* link, const TC_PIV_inventory* inventory,
               const TC_validation_context* card, const TC_validation_context* content,
               TC_PIV_card_check_workspace* workspace, TC_PIV_card_report* report)
{
  static const TC_PIV_check_requirement required[] = {
      {TC_PIV_CHECK_CERTIFICATE_PATH, 0x9e, 0},
      {TC_PIV_CHECK_REVOCATION, 0x9e, 0},
      {TC_PIV_CHECK_CHUID, 0, 0},
      {TC_PIV_CHECK_SECURITY_SIGNATURE, 0, 0},
      {TC_PIV_CHECK_SECURITY_DIGEST, 0, 0x3000}};
  const TC_PIV_card_check_request request = {
      inventory, link, TC_PIV_CARD, card, content, NULL, {NULL, 0}, NULL, 0, 0};
  size_t work = 100000000;
  const TC_PIV_result result = TC_PIV_card_check(&request, workspace, &work, report);
  if (result != TC_PIV_OK)
    return -1; /* ARGUMENT changed nothing. LIMIT and ERROR wiped the report. */
  return TC_PIV_card_report_accepts(report, required, sizeof required / sizeof *required);
}
```

`<tiny_crypto/piv_card_check.hpp>` wraps the functions as `tiny_crypto::piv_card_check`,
`piv_card_report_find`, `piv_card_report_accepts`, `piv_card_certificate_validate`,
`piv_card_certificate_validate_with_ocsp`, and `piv_card_prove_keys`, which takes a `PIVLink`.

## Inspect a card

`example_piv_inspect_run` in `examples/piv_inspect.c` runs the whole flow on any
`TC_APDU_transport` and prints the report. It inventories and checks the TWIC application in
plaintext when present. On the PIV application it follows the [flow](#flow): it validates the
secure messaging signer, secures the link under that signer and the CHUID GUID, opens the VCI on
contactless, verifies the PIN with the reference the Discovery Object prefers, checks the
inventory with the plain copies and the card CVC, and proves `9E`, and `9A` after the PIN. A card
without secure messaging runs in plaintext, and on contactless without the VCI only the Always
objects are read. The example skips the PIN Always key `9C`.

`examples/piv_inspect_crl.c` prepares each CRL for the secure messaging signer before key
establishment, then for every inventory target before the check ([Large CRLs](#large-crls)). The
`piv_inspect` command reads each `--crl` file in pieces, so the 17 MB TWIC CA 1 CRL needs no more
memory than a small one.

The example accepts the card when no entry is `FAILED`, the card accepted every PIN and pairing
code supplied, and these requirements pass:

| Condition              | Requirements                                                       |
| ---------------------- | ------------------------------------------------------------------ |
| always                 | `9E` path, `REVOCATION` of `0500`, `9E` key proof, CHUID           |
| contact or VCI         | `SECURITY_SIGNATURE`                                               |
| secure messaging suite | `SM_SIGNER`, `SM_CVC`, `COPY_MATCH`                                |
| PIN verified           | `9A` key proof, every `SECURITY_DIGEST`, `BIOMETRIC` 6010 and 6030 |

On a NEXGEN TWIC card the TWIC application report must also have no `FAILED` entry and pass the
`9E` path, `REVOCATION` of `0500`, the `9E` key proof and the CHUID (TWIC Part 2 v5 sections 4.6
and 5.3). A card that offers a secure messaging suite must complete key establishment.

The run returns 0 for an accepted card, 1 for a rejected card or a failed step and 2 for invalid
options. It never prints or dumps objects flagged `TC_PIV_OBJECT_SECRET`, and the inventory skips
the pairing code. Every return clears the inventory, the link and the session and wipes the run's
storage.

Build the [installed client](examples.md#installed-clients) with `project=piv_inspect`.
It needs the card check, key proofs, secure messaging framing, VCI and
`TINY_CRYPTO_ENABLE_X509_CRL_PREPARE_SOURCE`. Run it on SD 33 card 2 with the pinned
issuing CAs ([SD 33 test cards](testing.md#sd-33-test-cards)).

```sh
build/piv_inspect/piv_inspect --reader 'ACR1552 1S CL Reader PICC' \
  --anchor tests/vectors/x509/ocsp/sd33/card01_issuer.der \
  --anchor tests/vectors/x509/ocsp/sd33/card04_issuer.der \
  --crl tests/vectors/x509/crl/sd33/RSA3072IssuingCA.crl \
  --crl tests/vectors/x509/crl/sd33/ECCP384IssuingCA.crl \
  --revocation when-available --pin-prompt
```

After the vendored evidence expires, live runs need `--revocation when-available` and leave the
`REVOCATION` entries unchecked. `--reader` defaults to `TC_PIV_READER`, a substring of exactly one
reader name. Before connecting, the PC/SC transport refuses Yubico reader names and ATRs, and a
contact request when the ATR shows a contactless card. `--interface` defaults to the interface the
ATR shows. The PIN and pairing code come from `TC_PIV_PIN` and `TC_PIV_PAIRING_CODE`, or a prompt
without echo. After a PIN the reader resets the card on disconnect, which clears its PIN status.
`--anchor-sha256` pins the preceding anchor, `--ocsp 9a|9c|9d|9e FILE` supplies one slot's OCSP
response, `--at` sets the evaluation time (`YYYY-MM-DDTHH:MM:SSZ`), `--min-retries` the
`TC_PIV_pin_verify` retry floor (2 to 15, default 3), `--extended` extended length and
`--chuid-sp800-73-4` the `TC_CHUID_PROFILE_PIV_SP800_73_4` profile. `--dump-dir` writes each
present object to a directory only its owner can read.

`TC_PIV_HARDWARE_GUARD=1` requires the transmit guard of the
[PIV card hardware tests](testing.md#piv-card-hardware-tests), which only the
`test_piv_inspect_live` build has. Other builds exit with status 2.

## Limits

- A report holds `TC_PIV_CARD_CHECKS_MAX` entries (`96` on default/desktop, `56` on `micro`, `64` on
  `mini`), and more return `TC_PIV_LIMIT` with the report wiped. SD 33 card 2 on contactless with
  secure messaging, the VCI, the PIN and two key proofs fills 40.
- Iris records, TWIC Privacy Key decryption and the TWIC canceled card list stay with the
  application.
- The card context takes one OCSP response per certificate slot. The other path members use its
  CRLs.
- Work covers the validators and the GZIP decoding. Exhausted work makes the remaining checks
  `NOT_CHECKABLE/LIMIT`.
