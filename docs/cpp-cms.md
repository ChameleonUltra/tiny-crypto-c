<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# CMS and credential validation in C++

Include `<tiny_crypto/cms.hpp>` in a C++11 project. The [CMS selectors](cms.md) control which
readers, signature checks and path builders appear in `tiny_crypto::cms`. Enable
`TINY_CRYPTO_ENABLE_CMS_VALIDATION` for shared validation contexts. The
[credential checks](validation.md) use the same trust, time and revocation policy as the C API.

## Read and verify a message

`cms::Reader` copies a `TC_CMS_verification_policy` and parsing limits. It borrows the frame
array and the remaining work counter. A zero-initialized policy requires DER envelopes and DER
signed attributes. Set `policy.envelope = TC_CMS_ENVELOPE_BER` to accept BER framing.

1. Pass the complete ContentInfo to `read_signed_data`. Keep the original bytes stable while
   using any returned views.
1. Pass `data.signers` to `init_signers` and call `next_signer` until `TC_TLV_END`. Other
   failures stop the iteration. Use `check_digest_algorithm` for the selected signer.
1. Use `cms::verify_content` for a signature under a supplied key. Select
   `TC_CMS_CONTENT_BER_OCTETS` for an attached OCTET STRING or `TC_CMS_CONTENT_RAW` for raw
   bytes. For a cached digest, use `cms::verify_digest`. Keep the encoding and signed-attribute
   policy consistent across reading and verification.

With content verification enabled, `cms::content_digest` hashes an embedded OCTET STRING
using explicit limits, frames and work. `Reader::content_digest` reuses the reader's storage.
With a signed-attribute reader, `cms::check_content_digest` accepts an externally computed
digest. Require both `TC_TLV_OK` and a nonzero match.

Signature checks leave signer identity, trust and revocation to the application.
`cms::build_signed_data_path` and `cms::build_signer_path` also search for a trusted path.
Keep the message, source and path workspace stable while using their reports.
`cms::validate_credential` adds CRL checks with an explicit revocation policy.

## Require revocation evidence

The example takes a held trust snapshot, configured options, a request identifying the signer
and expected content type, and an aligned caller-owned arena. It accepts only complete CRL
coverage. Size the arena with `validation::workspace_size` for the chosen capacity.

```cpp
#include <tiny_crypto/cms.hpp>

TC_result validate_message(const TC_CMS_validation_request& request,
                           const TC_validation_trust& trust,
                           const TC_validation_options& options,
                           tiny_crypto::buffer arena, size_t& work)
{
  namespace validation = tiny_crypto::validation;
  TC_validation_capacity capacity{};
  TC_result status = validation::init_capacity(TC_VALIDATION_MICRO, capacity);
  if (status != TC_RESULT_OK)
    return status;
  validation::Workspace workspace;
  status = workspace.init(capacity, arena);
  if (status != TC_RESULT_OK)
    return status;
  TC_validation_context context{};
  status = validation::init_context(trust, options, workspace.credential(), context);
  if (status != TC_RESULT_OK)
    return status;
  uint8_t checked = 0;
  status = validation::validate_cms(request, context, work, checked);
  if (status == TC_CREDENTIAL_VALID && !checked)
    return TC_CREDENTIAL_UNAVAILABLE;
  return status;
}
```

Capacity presets select storage counts. An array of `TC_validation_storage` meets the alignment
requirement and can be passed directly to `Workspace::init`. For a byte arena, check
`validation::workspace_alignment()`. The workspace contains a pointer into itself, so copying
and moving are disabled. The context borrows the descriptor, its arena, options and trust
sources. Keep these stable and use the arena for one operation at a time. For independently
placed arrays, pass their `TC_CMS_credential_workspace` directly to `validation::init_context`.

## Validate card evidence

Use `validation::validate_certificate` for a DER certificate. For a PIV or TWIC content signer,
use `validate_content_signer` with the expected card profile. Keep the trust sources for card
certificates and content signers separate when they have different anchors or policies.

Use a successful `validate_chuid` report at the same evaluation time and under the same card
profile for `validate_security` and `validate_biometric`. For TWIC, `validate_unsigned_chuid`
requires a successfully validated inventory containing the exact bytes of container 3002.
Keep the inventory descriptors and all referenced bytes stable. Check each operation for
`TC_CREDENTIAL_VALID` before using its output. A successful `validate_cvc` still requires
separate key confirmation before secure messaging.
