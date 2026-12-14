<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Composing PIV, PIV-I, CIV, and TWIC validation

A reader needs to establish who issued the credential, whether the card holds the matching
private key and whether the signed objects belong to that card. Keep the bytes from one card
together through all three checks.

Use [`examples/credential_workflow.c`](../examples/credential_workflow.c) when your application
already reads the card and holds the objects. Your application supplies the objects, trust
snapshots, and acceptance policy. `example_credential_validate` checks the evidence in this order.

1. Validate the card-key certificate under card-key trust and read its identifiers with
   `TC_PIV_card_certificate_validate` ([card check](piv-card-check.md#retained-certificates)).
1. For TWIC, check the held canceled-card-list snapshot and its freshness.
1. Ask the application for a fresh proof with the accepted public key.
1. Validate the signed CHUID under separate content-signer trust.
1. If supplied, validate the Security Object over the retained inventory.
1. If supplied, parse authenticated printed information and check its expiration against the
   CHUID.
1. If supplied, bind the unsigned TWIC CHUID to the inventory.
1. If supplied, check each biometric format and authenticate it against the CHUID.
1. For TWIC, check the CCL snapshot again.

To work with a live card, start with the [credential reader example](credential-reader.md).
For a report with one result per inventory check, use the [card check](piv-card-check.md).

## Profiles and identifiers

The request selects `TC_PIV_CARD`, `TC_PIVI_CARD`, `TC_CIV_CARD`, `TC_TWIC_LEGACY_CARD`, or
`TC_TWIC_NEXGEN_CARD`, along with a signed CHUID schema.
TWIC takes `TC_CHUID_PROFILE_TWIC_SIGNED`. PIV, PIV-I, and CIV take `TC_CHUID_PROFILE_PIV` for
SP 800-73-5, or `TC_CHUID_PROFILE_PIV_SP800_73_4` to opt in to SP 800-73-4 fields and the
historical `3D` field. `TC_PIV_CHUID_validate` also accepts the SP 800-73-4 schema under TWIC
profiles for a TWIC card's PIV application, where NEXGEN sends an empty `3D`.

- **PIV (`TC_PIV_CARD`)** applies strict federal identifier and OID rules
  (`TC_PIV_card_identifiers_read`, `TC_PIV_OIDS_ONLY`). Slot 9E requires a PIV FASC-N and an
  RFC 4122 v1/v4/v5 Card UUID. Content signers require `id-PIV-content-signing`
  (`2.16.840.1.101.3.6.7`) and `id-fpki-common-piv-contentSigning` (`2.16.840.1.101.3.2.1.3.39`).
  The path must authorize that policy. A caller-supplied initial set must permit it.
- **PIV-I (`TC_PIVI_CARD`)** follows FPKI PIV-I Certificate and CRL Profiles v1.3 and Common Policy
  v2.13 (`TC_PIV_OIDS_PIVI`). Slot 9E requires a `urn:uuid:` Card UUID with no other SAN name forms.
  The certificate binds to the CHUID by its 16-byte GUID. Content signers require
  `id-fpki-pivi-content-signing`
  (`2.16.840.1.101.3.8.7`) and `id-fpki-certpcy-pivi-contentSigning` (`2.16.840.1.101.3.2.1.3.20`)
  or `id-fpki-common-pivi-contentSigning` (`2.16.840.1.101.3.2.1.3.47`).
  Both the signer and path must satisfy the registered set as narrowed by the caller's
  `initial_policies`. An empty initial set or `anyPolicy` permits both registered policies.
- **CIV (`TC_CIV_CARD`)** follows the Smart Card Alliance CIV specification and CertiPath OID Arc
  v4.0 (`TC_PIV_OIDS_CIV`). The Smart Card Alliance profile uses a UUID as the credential number
  and says CIV cards should not use a FASC-N. This library requires an RFC 4122 v1/v4/v5 Card UUID
  so a credential cannot omit both UUID and the optional FASC-N. Enterprise SAN entries remain
  optional. The GUID and any present FASC-N bind the certificate to the CHUID. Content signers
  require `id-PIV-content-signing`
  (`2.16.840.1.101.3.6.7`). The issuing organization chooses certificate policies. Concrete
  `initial_policies` require an explicit policy path. PKIX validation applies the initial
  set, anyPolicy and permitted issuer policy mappings. Use
  `TC_PIV_civ_content_signing_policy()` for CertiPath `id-civContentSigning`
  (`1.3.6.1.4.1.24019.1.1.2.4`).
- **TWIC (`TC_TWIC_LEGACY_CARD`, `TC_TWIC_NEXGEN_CARD`)** follows Part 3 section 4.4.4
  (`TC_TWIC_card_identifiers_read`, `TC_TWIC_card_identifiers_match`,
  `TC_PIV_OIDS_TWIC_COMPATIBLE`). The full certificate FASC-N identifies the credential and must
  match the CHUID. A UUID URI is optional, and a present one must satisfy the profile and match the
  CHUID GUID. TWIC accepts the registered PIV or TWIC card-authentication OID and passes the
  certificate's exact encoded OID to path validation.

`card_key` selects slot 9E Card Authentication or slot 9A PIV Authentication. Slot 9A applies to
`TC_PIV_CARD`, `TC_PIVI_CARD`, and `TC_CIV_CARD` and takes the Card UUID from the signed CHUID
GUID. With `twic_reader_policy` on `TC_PIV_CARD`, slot 9A on a TWIC card's PIV application accepts
either registered FASC-N OID and an absent Card UUID, and still checks any UUIDs present.

The card context may name an exact card-authentication purpose OID. With an empty purpose,
`TC_PIV_card_certificate_validate` derives one exact PIV/TWIC-compatible purpose from the
certificate. Slot 9E requires digital-signature key usage, extended key usage and an explicit
purpose match. Slot 9A requires digital-signature key usage.

## Key proof and time

The proof callback owns the transport and challenge exchange. It receives the profile, the key
reference, the accepted public key, and the signature scheme, hash, MGF hash and salt length. The
request chooses RSA v1.5 or PSS. NEXGEN accepts RSA-2048 with SHA-256 or P-384 with SHA-384.
TWIC Legacy accepts RSA-1024 only with `allow_rsa1024`.

The two `TC_validation_context` values run in sequence, so they may share one initialized
validation arena. Both use the same evaluation time, which TWIC also requires to equal
`TC_TWIC_CCL_freshness_policy.now`. PIV leaves the CCL and freshness fields zero.

`required_objects` names the evidence the decision needs: the Security Object, unsigned CHUID,
printed information or each biometric modality. Missing required evidence returns
`EXAMPLE_CREDENTIAL_UNAVAILABLE` before the card proof.

## Inventory hash inputs

`TC_PIV_security_data.parts` selects the bytes hashed for each container. Choose them before the
check and keep them fixed for the decision. The library hashes the supplied spans as given, with no
decryption or fallback, and a mismatch fails.

The [TSA reader/card specification, section 11.3 note
4](https://www.ports.org/files/PDFs/TWIC%20Reader%20Hardware%20%26%20Card%20Application%20Specification.pdf)
defines TWIC hashes over stored object contents, which the section 11.5.2 GET DATA response wraps in
`53`. Hash the response's value bytes with the inner field tags and lengths, including the CHUID's
`FE 00`, and leave out the `53` wrapper:

- Encrypted fields, such as a biometric object's `BC` field with its tag and length, are hashed in
  their stored form. Decrypt into separate storage, since validation still needs the stored bytes.
- Under a printed-plaintext policy, container `0x3001` uses the decrypted printed-information TLVs.
  Keep that buffer stable until inventory validation ends, then wipe it.

`security.printed`, when supplied, must equal the authenticated `0x3001` bytes and is parsed with
`TC_PIV_printed_read`. TWIC applies the DFC109 rules of TWIC Part 2 section 4.7.2, including field
order, the eight-digit card serial and the `7099` issuer prefix. The printed expiration must match
the signed CHUID and be current at the validation time. The result then sets `result.has_printed`
and exposes borrowed fields in `result.printed`.

## Results and lifetimes

All encoded inputs and trust sources are borrowed. Keep the certificate, CHUID, inventory, CCL
snapshot and their storage unchanged until the decision ends. `ExampleCredentialValidationResult`
holds views into them. Its `biometrics` array holds one `TC_PIV_biometric_report` per supplied
biometric, in request order, with the authenticated record for a matcher.

The typed verdict separates invalid credentials, revocation, cancellation, stale data, unavailable
evidence, unsupported algorithms, exhausted limits and failed key possession.
`EXAMPLE_CREDENTIAL_VALID` is authentication evidence. Site authorization, live biometric matching
and required-object policy stay with the application.

For a later access decision, create fresh card and content contexts at the current time, acquire
the current CCL snapshot for TWIC, and call `example_credential_validate` again over the retained
bytes.
