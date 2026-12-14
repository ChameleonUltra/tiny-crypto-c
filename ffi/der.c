/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/key.h>
#include "parse_internal.h"

#if TC_ENABLE_DER
typedef struct {
  TC_bytes fields[8];
  size_t scalar;
} der_result;

#if TC_DER_OPERATIONS & (TC_DER_OP_RSA_PRIVATE | TC_DER_OP_RSA_KEY_READ)
static void rsa_components(der_result* parsed, TC_DER_rsa_private_key value)
{
  parsed->fields[0] = value.modulus;
  parsed->fields[1] = value.public_exponent;
  parsed->fields[2] = value.private_exponent;
  parsed->fields[3] = value.prime1;
  parsed->fields[4] = value.prime2;
  parsed->fields[5] = value.exponent1;
  parsed->fields[6] = value.exponent2;
  parsed->fields[7] = value.coefficient;
}
#endif

/* Each enabled operation publishes borrowed fields only after its reader succeeds. */
static TC_TLV_result read_key_or_signature(uint32_t operation, TC_bytes input, der_result* parsed)
{
  (void)input;
  (void)parsed;
  switch (operation) {
#if TC_DER_OPERATIONS & TC_DER_OP_ALGORITHM_IDENTIFIER
  case TC_FFI_DER_ALGORITHM_IDENTIFIER: {
    TC_DER_algorithm value;
    TC_TLV_result result = TC_DER_algorithm_identifier(input, &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->fields[0] = value.oid;
    parsed->fields[1] = value.parameters;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_SUBJECT_PUBLIC_KEY
  case TC_FFI_DER_SUBJECT_PUBLIC_KEY: {
    TC_DER_public_key value;
    TC_TLV_result result = TC_DER_subject_public_key(input, &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->fields[0] = value.algorithm.oid;
    parsed->fields[1] = value.algorithm.parameters;
    parsed->fields[2] = value.key;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_PRIVATE_KEY_INFO
  case TC_FFI_DER_PRIVATE_KEY_INFO: {
    TC_DER_private_key value;
    TC_TLV_result result = TC_DER_private_key_info(input, &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->fields[0] = value.algorithm.oid;
    parsed->fields[1] = value.algorithm.parameters;
    parsed->fields[2] = value.key;
    parsed->fields[3] = value.attributes;
    parsed->fields[4] = value.public_key;
    parsed->scalar = value.public_key_unused;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_RSA_PUBLIC
  case TC_FFI_DER_RSA_PUBLIC: {
    TC_DER_rsa_public_key value;
    TC_TLV_result result = TC_DER_rsa_public(input, &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->fields[0] = value.modulus;
    parsed->fields[1] = value.exponent;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_RSA_KEY_READ
  case TC_FFI_DER_RSA_PKCS8: {
    TC_KEY_rsa_private_key key;
    TC_TLV_result result = TC_KEY_rsa_private_read(input, &key);
    if (result != TC_TLV_OK)
      return result;
    rsa_components(parsed, key.components);
    parsed->scalar = key.type == TC_KEY_RSA_PSS;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_RSA_PRIVATE
  case TC_FFI_DER_RSA_PRIVATE: {
    TC_DER_rsa_private_key value;
    TC_TLV_result result = TC_DER_rsa_private(input, &value);
    if (result != TC_TLV_OK)
      return result;
    rsa_components(parsed, value);
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_ECDSA_SIGNATURE
  case TC_FFI_DER_ECDSA_SIGNATURE: {
    TC_DER_signature_pair value;
    TC_TLV_result result = TC_DER_ecdsa_signature(input, &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->fields[0] = value.r;
    parsed->fields[1] = value.s;
    return TC_TLV_OK;
  }
#endif
  default:
    return TC_TLV_UNSUPPORTED;
  }
}

static TC_TLV_result read_der(uint32_t operation, TC_bytes input, der_result* parsed)
{
  switch (operation) {
#if TC_DER_OPERATIONS & TC_DER_OP_INTEGER
  case TC_FFI_DER_INTEGER: {
    int negative;
    TC_TLV_result result = TC_DER_integer(input, &parsed->fields[0], &negative);
    if (result != TC_TLV_OK)
      return result;
    parsed->scalar = (size_t)negative;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_POSITIVE_INTEGER
  case TC_FFI_DER_POSITIVE_INTEGER:
    return TC_DER_positive_integer(input, &parsed->fields[0]);
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_INTEGER_CONTENTS
  case TC_FFI_DER_INTEGER_CONTENTS:
    return TC_DER_integer_contents(input);
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_UINT32
  case TC_FFI_DER_UINT32: {
    uint32_t value;
    TC_TLV_result result = TC_DER_uint32(input, &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->scalar = (size_t)value;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_UINT32_CONTENTS
  case TC_FFI_DER_UINT32_CONTENTS: {
    uint32_t value;
    TC_TLV_result result = TC_DER_uint32_contents(input, &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->scalar = (size_t)value;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_BIT_STRING
  case TC_FFI_DER_BIT_STRING: {
    unsigned value;
    TC_TLV_result result = TC_DER_bit_string(input, &parsed->fields[0], &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->scalar = (size_t)value;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_OID
  case TC_FFI_DER_OID:
    return TC_DER_oid(input, &parsed->fields[0]);
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_OID_CONTENTS
  case TC_FFI_DER_OID_CONTENTS:
    return TC_DER_oid_contents(input);
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_BOOLEAN
  case TC_FFI_DER_BOOLEAN: {
    int value;
    TC_TLV_result result = TC_DER_boolean(input, &value);
    if (result != TC_TLV_OK)
      return result;
    parsed->scalar = (size_t)value;
    return TC_TLV_OK;
  }
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_NULL
  case TC_FFI_DER_NULL:
    return TC_DER_null(input);
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_SEQUENCE
  case TC_FFI_DER_SEQUENCE:
    return TC_DER_sequence(input, &parsed->fields[0]);
#endif
#if TC_DER_OPERATIONS & TC_DER_OP_SET
  case TC_FFI_DER_SET:
    return TC_DER_set(input, &parsed->fields[0]);
#endif
  default:
    return read_key_or_signature(operation, input, parsed);
  }
}
#endif

int32_t TC_FFI_CALL TC_FFI_der_read(uint32_t operation, TC_FFI_bytes encoded, size_t* layout,
                                    size_t capacity)
{
#if TC_ENABLE_DER
  const TC_bytes input = ffi_bytes(encoded);
  if (capacity > SIZE_MAX / sizeof *layout)
    return TC_FFI_ARGUMENT;
  const TC_bytes output = {(const uint8_t*)layout, capacity * sizeof *layout};
  if (!tc_internal_writes_disjoint(&output, 1, &input, 1))
    return TC_FFI_ARGUMENT;
  if (capacity < TC_FFI_DER_LAYOUT_ENTRIES)
    return TC_FFI_LIMIT;
  der_result parsed = {0};
  TC_TLV_result result = read_der(operation, input, &parsed);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  layout[0] = parsed.scalar;
  ffi_fields(input.data, parsed.fields, sizeof parsed.fields / sizeof *parsed.fields, layout + 1);
  return TC_FFI_OK;
#else
  (void)operation;
  (void)encoded;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_pkcs8_check(TC_FFI_bytes encoded, uint32_t scheme, uint32_t hash,
                                           uint32_t mgf_hash, uint32_t salt_length)
{
#if TC_ENABLE_DER && (TC_DER_OPERATIONS & TC_DER_OP_RSA_KEY_READ) &&                               \
    (TC_DER_OPERATIONS & TC_DER_OP_RSA_KEY_SIGNATURE_CHECK)
  TC_KEY_rsa_private_key key;
  TC_TLV_result result = TC_KEY_rsa_private_read(ffi_bytes(encoded), &key);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  if (scheme != TC_FFI_RSA_PSS && scheme != TC_FFI_RSA_V15)
    return TC_FFI_UNSUPPORTED;
  if (scheme == TC_FFI_RSA_V15 && (mgf_hash || salt_length))
    return TC_FFI_ARGUMENT;
  const TC_signature_algorithm signature = {
      scheme == TC_FFI_RSA_PSS ? TC_SIGNATURE_RSA_PSS : TC_SIGNATURE_RSA_V15,
      ffi_sha_algorithm(hash), ffi_sha_algorithm(mgf_hash), salt_length};
  if (signature.hash == TC_HASH_UNKNOWN ||
      (scheme == TC_FFI_RSA_PSS && signature.mgf_hash == TC_HASH_UNKNOWN))
    return TC_FFI_UNSUPPORTED;
  return ffi_result(TC_KEY_rsa_private_signature_check(&key, &signature));
#else
  (void)encoded;
  (void)scheme;
  (void)hash;
  (void)mgf_hash;
  (void)salt_length;
  return TC_FFI_UNSUPPORTED;
#endif
}
