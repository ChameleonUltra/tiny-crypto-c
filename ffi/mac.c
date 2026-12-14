/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes_dynamic.h>
#include <tiny_crypto/des.h>
#include <tiny_crypto/hash.h>
#include <tiny_crypto/kmac.h>
#include "des_iso9797_internal.h"
#include "mac_internal.h"
#include "internal_ffi.h"

typedef TC_status (*generate_fn)(TC_bytes, TC_bytes, TC_buffer);
typedef TC_status (*verify_fn)(TC_bytes, TC_bytes, TC_bytes);

typedef struct {
  uint32_t algorithm;
  size_t minimum_short, minimum, maximum;
  generate_fn generate[2];
  verify_fn verify[2];
} mac_entry;

#define HMAC_RANGE(hash)                                                                           \
  TC_FFI_HMAC_##hash, TC_HASH_MAC_MIN_TAG_LEN, TC_HMAC_MIN_TAG_LEN_FOR(TC_##hash##_DIGESTLEN),     \
      TC_##hash##_DIGESTLEN
#define MAC_PAIR(name) {name, name##_short_tag}

#if TC_AES_DYNAMIC_CMAC_VERIFY_MASK
static TC_status dynamic_cmac_verify(TC_bytes key, TC_bytes message, TC_bytes tag)
{
  if (!TC_AES_WIDTH_ALLOWED(TC_AES_DYNAMIC_CMAC_VERIFY_MASK, key.length))
    return TC_RESULT_ARGUMENT;
  TC_AES_dynamic_key expanded;
  TC_status result = TC_AES_dynamic_key_init(&expanded, key);
  if (result == TC_OK)
    result = TC_AES_dynamic_CMAC_verify(&expanded, message, tag);
  TC_AES_dynamic_key_clear(&expanded);
  return result;
}
#endif

static const mac_entry algorithms[] = {
#if TC_AES_DYNAMIC_CMAC_VERIFY_MASK
    {
        TC_FFI_AES_DYNAMIC_CMAC,
        TC_AES_BLOCKLEN,
        TC_AES_BLOCKLEN,
        TC_AES_BLOCKLEN,
        .verify = {dynamic_cmac_verify, NULL},
    },
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA1) || TC_HMAC_CAN_VERIFY(SHA1)
    {
        HMAC_RANGE(SHA1),
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA1)
        .generate = MAC_PAIR(TC_HMAC_SHA1_digest),
#endif
#if TC_HMAC_CAN_VERIFY(SHA1)
        .verify = MAC_PAIR(TC_HMAC_SHA1_verify),
#endif
    },
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA224) || TC_HMAC_CAN_VERIFY(SHA224)
    {
        HMAC_RANGE(SHA224),
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA224)
        .generate = MAC_PAIR(TC_HMAC_SHA224_digest),
#endif
#if TC_HMAC_CAN_VERIFY(SHA224)
        .verify = MAC_PAIR(TC_HMAC_SHA224_verify),
#endif
    },
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA256) || TC_HMAC_CAN_VERIFY(SHA256)
    {
        HMAC_RANGE(SHA256),
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA256)
        .generate = MAC_PAIR(TC_HMAC_SHA256_digest),
#endif
#if TC_HMAC_CAN_VERIFY(SHA256)
        .verify = MAC_PAIR(TC_HMAC_SHA256_verify),
#endif
    },
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA384) || TC_HMAC_CAN_VERIFY(SHA384)
    {
        HMAC_RANGE(SHA384),
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA384)
        .generate = MAC_PAIR(TC_HMAC_SHA384_digest),
#endif
#if TC_HMAC_CAN_VERIFY(SHA384)
        .verify = MAC_PAIR(TC_HMAC_SHA384_verify),
#endif
    },
#endif
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA512) || TC_HMAC_CAN_VERIFY(SHA512)
    {
        HMAC_RANGE(SHA512),
#if TC_HMAC_CAN_GENERATE_ONESHOT(SHA512)
        .generate = MAC_PAIR(TC_HMAC_SHA512_digest),
#endif
#if TC_HMAC_CAN_VERIFY(SHA512)
        .verify = MAC_PAIR(TC_HMAC_SHA512_verify),
#endif
    },
#endif
#if TC_AES_CMAC_GENERATE_ONESHOT_MASK || TC_AES_CMAC_VERIFY_MASK
    {
        TC_FFI_AES_CMAC,
        1,
        TC_MIN_TAG_LEN,
        16,
#if TC_AES_CMAC_GENERATE_ONESHOT_MASK
        .generate = MAC_PAIR(TC_AES_CMAC),
#endif
#if TC_AES_CMAC_VERIFY_MASK
        .verify = MAC_PAIR(TC_AES_CMAC_verify),
#endif
    },
#endif
#if TC_DES_CMAC_GENERATE_ONESHOT_MASK || TC_DES_CMAC_VERIFY_MASK
    {
        TC_FFI_DES_CMAC,
        1,
        TC_MIN_TAG_LEN,
        8,
#if TC_DES_CMAC_GENERATE_ONESHOT_MASK
        .generate = MAC_PAIR(TC_DES_CMAC),
#endif
#if TC_DES_CMAC_VERIFY_MASK
        .verify = MAC_PAIR(TC_DES_CMAC_verify),
#endif
    },
#endif
    {0, 0, 0, 0, {NULL, NULL}, {NULL, NULL}},
};

static const mac_entry* find_mac(uint32_t algorithm)
{
  for (const mac_entry* entry = algorithms; entry->algorithm; ++entry)
    if (entry->algorithm == algorithm)
      return entry;
  return NULL;
}

size_t TC_FFI_CALL TC_FFI_mac_generate_size(uint32_t algorithm)
{
  const mac_entry* entry = find_mac(algorithm);
  return entry && entry->generate[0] ? entry->maximum : 0;
}

size_t TC_FFI_CALL TC_FFI_mac_verify_size(uint32_t algorithm)
{
  const mac_entry* entry = find_mac(algorithm);
  return entry && entry->verify[0] ? entry->maximum : 0;
}

size_t TC_FFI_CALL TC_FFI_mac_minimum_size(uint32_t algorithm, uint32_t policy)
{
  const mac_entry* entry = find_mac(algorithm);
  if (!entry)
    return 0;
  if (policy == TC_FFI_MAC_SHORT && entry->minimum_short < entry->minimum)
    return entry->minimum_short;
  return policy == TC_FFI_MAC_DEFAULT ? entry->minimum : 0;
}

static int valid_tag(const mac_entry* entry, uint32_t policy, TC_bytes tag)
{
  if (!tag.data || !tc_internal_span_valid(tag.data, tag.length))
    return 0;
  if (policy == TC_FFI_MAC_SHORT)
    return tag.length >= entry->minimum_short && tag.length < entry->minimum;
  return policy == TC_FFI_MAC_DEFAULT && tag.length >= entry->minimum &&
         tag.length <= entry->maximum;
}

int32_t TC_FFI_CALL TC_FFI_mac_generate(uint32_t algorithm, uint32_t policy, const uint8_t* key,
                                        size_t key_length, const uint8_t* message,
                                        size_t message_length, uint8_t* tag, size_t tag_length)
{
  const mac_entry* entry = find_mac(algorithm);
  if (!entry || !entry->generate[0])
    return TC_FFI_UNSUPPORTED;
  const TC_bytes inputs[] = {{key, key_length}, {message, message_length}};
  const TC_bytes output = {tag, tag_length};
  if (!valid_tag(entry, policy, output) || !tc_internal_writes_disjoint(&output, 1, inputs, 2))
    return TC_FFI_ARGUMENT;
  return ffi_result(entry->generate[policy](inputs[0], inputs[1], (TC_buffer){tag, tag_length}));
}

int32_t TC_FFI_CALL TC_FFI_mac_verify(uint32_t algorithm, uint32_t policy, const uint8_t* key,
                                      size_t key_length, const uint8_t* message,
                                      size_t message_length, const uint8_t* tag, size_t tag_length)
{
  const mac_entry* entry = find_mac(algorithm);
  if (!entry || !entry->verify[0])
    return TC_FFI_UNSUPPORTED;
  const TC_bytes expected = {tag, tag_length};
  if (!valid_tag(entry, policy, expected) || !entry->verify[policy] ||
      !tc_internal_span_valid(key, key_length) || !tc_internal_span_valid(message, message_length))
    return TC_FFI_ARGUMENT;
  return ffi_result(entry->verify[policy]((TC_bytes){key, key_length},
                                          (TC_bytes){message, message_length}, expected));
}

uint32_t TC_FFI_CALL TC_FFI_kmac256_available(uint32_t operation)
{
  switch (operation) {
  case TC_FFI_MAC_GENERATE:
    return TC_KMAC256_CAN_GENERATE_ONESHOT;
  case TC_FFI_MAC_VERIFY:
    return TC_KMAC256_CAN_VERIFY;
  case TC_FFI_MAC_STREAM:
    return TC_KMAC256_CAN_GENERATE_STREAM;
  default:
    return 0;
  }
}

size_t TC_FFI_CALL TC_FFI_kmac256_minimum_size(uint32_t policy)
{
  if (!(TC_KMAC256_CAN_GENERATE_ONESHOT || TC_KMAC256_CAN_VERIFY || TC_KMAC256_CAN_GENERATE_STREAM))
    return 0;
  if (policy == TC_FFI_MAC_SHORT)
    return TC_HASH_MAC_MIN_TAG_LEN;
  return policy == TC_FFI_MAC_DEFAULT ? TC_MIN_TAG_LEN : 0;
}

int32_t TC_FFI_CALL TC_FFI_kmac256_generate(uint32_t policy, const uint8_t* key, size_t key_length,
                                            const uint8_t* message, size_t message_length,
                                            const uint8_t* custom, size_t custom_length,
                                            uint8_t* tag, size_t tag_length)
{
  if (!TC_KMAC256_CAN_GENERATE_ONESHOT)
    return TC_FFI_UNSUPPORTED;
  const TC_bytes inputs[] = {{key, key_length}, {message, message_length}, {custom, custom_length}};
  const TC_bytes output = {tag, tag_length};
  if (!ffi_kmac_tag_valid(policy, tag, tag_length) || !tc_kmac_length(key_length) ||
      !tc_kmac_length(custom_length) || !tc_internal_writes_disjoint(&output, 1, inputs, 3))
    return TC_FFI_ARGUMENT;
#if TC_KMAC256_CAN_GENERATE_ONESHOT
  const TC_buffer result = {tag, tag_length};
  return ffi_result(policy == TC_FFI_MAC_SHORT
                        ? TC_KMAC256_digest_short_tag(inputs[0], inputs[1], inputs[2], result)
                        : TC_KMAC256_digest(inputs[0], inputs[1], inputs[2], result));
#else
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_kmac256_verify(uint32_t policy, const uint8_t* key, size_t key_length,
                                          const uint8_t* message, size_t message_length,
                                          const uint8_t* custom, size_t custom_length,
                                          const uint8_t* tag, size_t tag_length)
{
  if (!TC_KMAC256_CAN_VERIFY)
    return TC_FFI_UNSUPPORTED;
  if (!ffi_kmac_tag_valid(policy, tag, tag_length) || !tc_kmac_span(key, key_length) ||
      !tc_kmac_span(custom, custom_length) || !tc_internal_span_valid(message, message_length))
    return TC_FFI_ARGUMENT;
#if TC_KMAC256_CAN_VERIFY
  const TC_bytes secret = {key, key_length}, data = {message, message_length},
                 label = {custom, custom_length}, expected = {tag, tag_length};
  return ffi_result(policy == TC_FFI_MAC_SHORT
                        ? TC_KMAC256_verify_short_tag(secret, data, label, expected)
                        : TC_KMAC256_verify(secret, data, label, expected));
#else
  return TC_FFI_UNSUPPORTED;
#endif
}

uint32_t TC_FFI_CALL TC_FFI_iso9797_available(uint32_t operation, uint32_t algorithm,
                                              uint32_t padding, size_t key_length)
{
#if TC_DES_ISO9797_MASK
  tc_iso9797_operation selected;
  switch (operation) {
  case TC_FFI_MAC_GENERATE:
    selected = TC_ISO9797_ONESHOT;
    break;
  case TC_FFI_MAC_VERIFY:
    selected = TC_ISO9797_VERIFY;
    break;
  case TC_FFI_MAC_STREAM:
    selected = TC_ISO9797_STREAM;
    break;
  default:
    return 0;
  }
  return tc_des_iso9797_selected(algorithm, padding, key_length, selected) ? 1u : 0u;
#else
  (void)operation;
  (void)algorithm;
  (void)padding;
  (void)key_length;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_iso9797_generate(uint32_t algorithm, uint32_t padding, uint32_t policy,
                                            const uint8_t* key, size_t key_length,
                                            const uint8_t* message, size_t message_length,
                                            uint8_t* tag, size_t tag_length)
{
  if (!TC_FFI_iso9797_available(TC_FFI_MAC_GENERATE, algorithm, padding, key_length))
    return TC_FFI_UNSUPPORTED;
  const TC_bytes inputs[] = {{key, key_length}, {message, message_length}};
  const TC_bytes output = {tag, tag_length};
  if (policy > TC_FFI_MAC_SHORT ||
      !tc_des_iso9797_tag_length(tag_length, policy == TC_FFI_MAC_SHORT) ||
      !tc_internal_writes_disjoint(&output, 1, inputs, 2))
    return TC_FFI_ARGUMENT;
#if TC_DES_ISO9797_DIRECTION_MASK(GENERATE_ONESHOT)
  const TC_buffer result = {tag, tag_length};
  const TC_DES_ISO9797_algorithm alg = (TC_DES_ISO9797_algorithm)algorithm;
  const TC_DES_ISO9797_padding pad = (TC_DES_ISO9797_padding)padding;
  return ffi_result(policy == TC_FFI_MAC_SHORT
                        ? TC_DES_ISO9797_MAC_short_tag(alg, pad, inputs[0], inputs[1], result)
                        : TC_DES_ISO9797_MAC(alg, pad, inputs[0], inputs[1], result));
#else
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_iso9797_verify(uint32_t algorithm, uint32_t padding, uint32_t policy,
                                          const uint8_t* key, size_t key_length,
                                          const uint8_t* message, size_t message_length,
                                          const uint8_t* tag, size_t tag_length)
{
  if (!TC_FFI_iso9797_available(TC_FFI_MAC_VERIFY, algorithm, padding, key_length))
    return TC_FFI_UNSUPPORTED;
  if (policy > TC_FFI_MAC_SHORT ||
      !tc_des_iso9797_tag_length(tag_length, policy == TC_FFI_MAC_SHORT) ||
      !tc_internal_span_valid(key, key_length) ||
      !tc_internal_span_valid(message, message_length) || !tc_internal_span_valid(tag, tag_length))
    return TC_FFI_ARGUMENT;
#if TC_DES_ISO9797_DIRECTION_MASK(VERIFY)
  const TC_bytes secret = {key, key_length}, data = {message, message_length},
                 expected = {tag, tag_length};
  const TC_DES_ISO9797_algorithm alg = (TC_DES_ISO9797_algorithm)algorithm;
  const TC_DES_ISO9797_padding pad = (TC_DES_ISO9797_padding)padding;
  return ffi_result(policy == TC_FFI_MAC_SHORT
                        ? TC_DES_ISO9797_verify_short_tag(alg, pad, secret, data, expected)
                        : TC_DES_ISO9797_verify(alg, pad, secret, data, expected));
#else
  return TC_FFI_UNSUPPORTED;
#endif
}
