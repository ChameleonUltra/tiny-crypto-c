<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# PIV and TWIC objects in C++11

Include `<tiny_crypto/piv_objects.hpp>`. The functions in `tiny_crypto::piv` follow
the individual C feature selectors. A full build includes the readers and the
credential checks. Each call returns the native status and uses caller-owned storage
under the [library contracts](api.md).

## Reading a card

Choose the expected application, profile and outer encoding before parsing. For
example, `read_chuid` distinguishes a complete tag 53 container from its contents.
Select `TC_CHUID_PROFILE_TWIC_UNSIGNED` only for the unsigned TWIC object. Authenticate
that object's relationship to the signed credential before using its fields.
For a signed CHUID, keep both `signed_content` spans in order, including the original
encoded tags and lengths.

Use results only on `TC_TLV_OK`. Field views borrow the original bytes. Keep them
stable until the last use, including later signature and identifier checks. In
particular, copy a card response into durable storage if the next command will
overwrite it and the response must stay available.

- `read_discovery` and `pin_reference` interpret the application policy.
  `read_ccc`, `read_key_history`, `read_bit_group` and `read_pairing_code` read the
  corresponding containers. Wipe the pairing code's source storage after use.
- `read_printed` uses the selected PIV or TWIC date format.
  `check_printed_expiration` takes the authenticated eight-byte CHUID date and a
  UTC time. Check the status first, then require a nonzero result.
- `read_certificate` exposes the encoded certificate. `decode_certificate` requires
  separate GZIP scratch, work and output storage even for plain certificates.
  Plain DER borrows the response. Decompressed DER borrows the output buffer.
  Validate the X.509 certificate and its path separately.

## Biometric and signature checks

Pass the complete BC value to both `read_cbeff` and `read_cbeff_metadata`.
Check the metadata, encryption state and `identify_cbeff_format` result before
interpreting a plaintext record. Use `read_fingerprint` for fingerprint templates
or `read_face` and zero-based `read_face_image` for face records. Choose the face
profile explicitly. These readers inspect structure. Accept biometric data only
after verifying its signature, signer trust and binding to the credential.

For `read_cms`, choose the envelope policy and set `attribute_oids` to
`TC_CMS_ATTRIBUTE_OIDS_PIV` or `TC_CMS_ATTRIBUTE_OIDS_PIV_TWIC`. The latter
permits the supported TWIC attribute mapping when enabled. Preserve the original
signed bytes. Use the same object kind with `match_cms_identifiers` and check both
the status and the returned match flag.

## Checking one Security Object digest

`read_security` exposes a container map and opaque CMS bytes.
`find_security_group` returns `TC_TLV_END` for an absent container. To rely on a
digest, authenticate the Security Object with an accepted CHUID, matching card
profile and validation time. The caller sets the trust anchors, signature providers,
revocation requirements and work budget in advance.

This example takes one container value in its exact hash order. The caller supplies
scratch large enough for the decoded LDS content, disjoint from the request and
validation storage. The local map borrows both the request bytes and the decoded
content. The caller can reuse that scratch when the function returns.

```cpp
#include <tiny_crypto/piv_objects.hpp>

tiny_crypto::credential_status check_container(
    const TC_PIV_security_signature_request& request,
    const TC_validation_context& context, tiny_crypto::buffer scratch,
    uint16_t container, tiny_crypto::bytes value, size_t& work) noexcept
{
  const TC_PIV_security_validation_workspace workspace{scratch.data, scratch.capacity};
  TC_PIV_security_map map{};
  const auto status = tiny_crypto::piv::authenticate_security(
      request, context, workspace, work, map);
  if (status != TC_CREDENTIAL_VALID)
    return status;
  const TC_PIV_security_data object{container, &value, 1};
  return tiny_crypto::piv::check_security_digest(map, object, work);
}
```

Require `TC_CREDENTIAL_VALID`. An absent container gives `TC_CREDENTIAL_UNAVAILABLE`
and a digest mismatch gives `TC_CREDENTIAL_INVALID`. For multiple objects, keep the
authenticated map and its backing storage stable and check each required container.

## Secure messaging

`read_cvc` parses a card verifiable certificate. `verify_cvc_chain` requires an
already validated content signer, independent curve scratch and the original CVC
bytes. Bind the card UUID when the application requires it. After successful
key confirmation, `sm_peer_matches` compares those bytes against the authenticated
session or its card link. Use `sm_ciphertext_size` to size a protected message,
checking the returned status before using the byte count.
