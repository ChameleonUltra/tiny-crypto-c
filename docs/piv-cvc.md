<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# PIV secure-messaging CVCs

A card-verifiable certificate (CVC) links the public key used for secure messaging to a
signer. Start by validating the signer's certificate. Then check the CVC chain before using
the card key.

Include `<tiny_crypto/piv_cvc.h>`. `TC_PIV_CVC_read` reads a complete `7F21` container and returns
borrowed fields, including the original signed TLVs. `TC_PIV_CVC_chain_verify` verifies a card
CVC and an optional intermediate under a content-signing certificate that the caller has already
validated for trust path, content-signing usage, certificate policy, time and revocation. Hold
the certificate bytes and trust inputs stable through the call. See
[X.509 validation](x509-path.md) for path validation and [CMS](cms.md) for content signing.

In Rust, select `piv-cvc-read` in the [build profile](rust.md#select-an-application-profile) and call
`piv::cvc::Certificate::read` with the complete container. The issuer, typed subject, public key,
and signature borrow the input. This profile needs no signature verifier or elliptic curve
arithmetic. To trust a certificate, verify the chain and complete secure-messaging key confirmation.

For a signer from 5FC122, Rust can apply the card profile's content-signing
rules, validate the X.509 path and resolve its CRL evidence before the CVC
check. Use `piv::cvc::authenticate_signer` and pass the accepted signer to
`Chain::verify_authenticated`. The verified public key is ready for secure
messaging key confirmation. [Build selectors](rust-reference.md#piv-and-twic-cards)

The chain rules follow SP 800-73-5 Part 2, section 4.1.5:

- A direct card CVC names its signer by the first eight bytes of the certificate's
  subjectKeyIdentifier.
- An intermediate uses the same issuer link. Its subject identifier is the first eight bytes of
  SHA-1 over its public-key object, `04 || X || Y`, and the card CVC names it by that identifier.
- The intermediate signature uses RSA/SHA-256. Card signatures use ECDSA/SHA-256 for CS2 or
  ECDSA/SHA-384 for CS7.

The selected curve must match the CVC public keys, and both points are checked for curve
membership. Pass a known card UUID to bind the subject to that card, or an empty span to take the
identifier from the verified CVC. Accept the card session only after secure-messaging key
confirmation succeeds.

## Calling the verifier

Enable `TINY_CRYPTO_ENABLE_PIV_CVC_VERIFY_P256` or `TINY_CRYPTO_ENABLE_PIV_CVC_VERIFY_P384`
with DER, TLV, the X.509 certificate reader, and the selected EC curve. Enable
`TINY_CRYPTO_ENABLE_PIV_CVC_VERIFY_INTERMEDIATE` and SHA-1 for an intermediate link.
The legacy PIV CVC and X.509 bundle supports curves selected for public EC point
validation and allows intermediate links when SHA-1 is enabled. An explicit curve
switch uses the standalone curve and intermediate settings. Supply a signature
provider that supports the card and issuer signature algorithms.

```c
#include <tiny_crypto/piv_cvc.h>

TC_X509_signature_result verify_card_cvc(
    TC_bytes encoded, TC_bytes intermediate, TC_bytes expected_uuid,
    TC_EC_curve curve, const TC_X509_certificate* validated_signer,
    const TC_X509_signature_provider* provider,
    TC_EC_workspace* point_scratch, size_t* work, TC_PIV_CVC* result)
{
    const TC_TLV_limits limits = {4096, 4096, 128, 16};
    const TC_PIV_CVC_chain_request request = {
        encoded, intermediate, expected_uuid, curve, validated_signer
    };
    return TC_PIV_CVC_chain_verify(&request, &limits, provider,
        point_scratch, work, result);
}
```

Keep `TC_EC_workspace` off small task stacks and separate from the signature provider's scratch.
Inputs, result, work and point scratch must be disjoint. The verifier retains no storage and clears
point scratch after use. On `TC_X509_SIGNATURE_VALID` the result borrows the card CVC's original
bytes. Every other outcome preserves the result and ends this attempt. Handle `INVALID`,
`UNSUPPORTED`, `LIMIT` and `ERROR` explicitly.

## Signer trust and revocation

`TC_PIV_CVC_validate` in `<tiny_crypto/credential.h>` combines signer path discovery,
content-signing policy, revocation and CVC verification through a `TC_validation_context`.
`example_validate_cvc` in `examples/credential_object.c` adapts path and CRL inputs to it.

The signer needs `digitalSignature` key usage, a content-signing EKU compatible with the selected
profile, and a valid path at the evaluation time. Certificate and CRL policies must use that same
time. [Profiles and identifiers](credential-validation.md#profiles-and-identifiers)

The result is a `TC_credential_status`, shared with CMS credential validation. Only
`TC_CREDENTIAL_VALID` writes the borrowed CVC result. Revoked, unavailable, unsupported, invalid,
limit and API-error outcomes stay distinct. The EC point workspace may share the validation arena
buffers because the two phases run in sequence. Keep the point workspace separate from the context,
options, trust and workspace descriptors, work counter, result, and inputs. The example uses the
micro validation capacity with four certificate and four CRL slots and clears its workspace before
returning. Hold the snapshot, issuer candidates, anchors, CRLs and credential bytes stable through
the decision.

During key establishment, `TC_PIV_SM_authenticate_response` in `<tiny_crypto/piv_sm_authenticate.h>`
runs this chain check on the decoded GENERAL AUTHENTICATE answer and completes key confirmation.
`<tiny_crypto/piv_sm.h>` builds without the CVC and X.509 modules. EAC certificates use their own
profile. See [PIV secure messaging](piv-sm.md#key-establishment).
