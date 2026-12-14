/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/kdf.h>
#include "internal_ffi.h"

#if TC_ENABLE_KDF
typedef TC_status (*two_inputs)(TC_bytes, const struct TC_KBKDF_params*, TC_bytes, TC_bytes,
                                TC_buffer);
typedef TC_status (*one_input)(TC_bytes, const struct TC_KBKDF_params*, TC_bytes, TC_buffer);
typedef struct {
  uint32_t mac;
  two_inputs counter, feedback;
  one_input pipeline;
} kbkdf_entry;

static const kbkdf_entry algorithms[] = {
    {
        .mac = TC_FFI_HMAC_SHA1,
#if TC_KBKDF_HMAC_MODE(SHA1, COUNTER)
        .counter = TC_KBKDF_HMAC_SHA1_counter,
#endif
#if TC_KBKDF_HMAC_MODE(SHA1, FEEDBACK)
        .feedback = TC_KBKDF_HMAC_SHA1_feedback,
#endif
#if TC_KBKDF_HMAC_MODE(SHA1, PIPELINE)
        .pipeline = TC_KBKDF_HMAC_SHA1_pipeline,
#endif
    },
    {
        .mac = TC_FFI_HMAC_SHA224,
#if TC_KBKDF_HMAC_MODE(SHA224, COUNTER)
        .counter = TC_KBKDF_HMAC_SHA224_counter,
#endif
#if TC_KBKDF_HMAC_MODE(SHA224, FEEDBACK)
        .feedback = TC_KBKDF_HMAC_SHA224_feedback,
#endif
#if TC_KBKDF_HMAC_MODE(SHA224, PIPELINE)
        .pipeline = TC_KBKDF_HMAC_SHA224_pipeline,
#endif
    },
    {
        .mac = TC_FFI_HMAC_SHA256,
#if TC_KBKDF_HMAC_MODE(SHA256, COUNTER)
        .counter = TC_KBKDF_HMAC_SHA256_counter,
#endif
#if TC_KBKDF_HMAC_MODE(SHA256, FEEDBACK)
        .feedback = TC_KBKDF_HMAC_SHA256_feedback,
#endif
#if TC_KBKDF_HMAC_MODE(SHA256, PIPELINE)
        .pipeline = TC_KBKDF_HMAC_SHA256_pipeline,
#endif
    },
    {
        .mac = TC_FFI_HMAC_SHA384,
#if TC_KBKDF_HMAC_MODE(SHA384, COUNTER)
        .counter = TC_KBKDF_HMAC_SHA384_counter,
#endif
#if TC_KBKDF_HMAC_MODE(SHA384, FEEDBACK)
        .feedback = TC_KBKDF_HMAC_SHA384_feedback,
#endif
#if TC_KBKDF_HMAC_MODE(SHA384, PIPELINE)
        .pipeline = TC_KBKDF_HMAC_SHA384_pipeline,
#endif
    },
    {
        .mac = TC_FFI_HMAC_SHA512,
#if TC_KBKDF_HMAC_MODE(SHA512, COUNTER)
        .counter = TC_KBKDF_HMAC_SHA512_counter,
#endif
#if TC_KBKDF_HMAC_MODE(SHA512, FEEDBACK)
        .feedback = TC_KBKDF_HMAC_SHA512_feedback,
#endif
#if TC_KBKDF_HMAC_MODE(SHA512, PIPELINE)
        .pipeline = TC_KBKDF_HMAC_SHA512_pipeline,
#endif
    },
    {
        .mac = TC_FFI_AES_CMAC,
#if TC_AES_CMAC_KDF_MODE_MASK(COUNTER)
        .counter = TC_KBKDF_AES_CMAC_counter,
#endif
#if TC_AES_CMAC_KDF_MODE_MASK(FEEDBACK)
        .feedback = TC_KBKDF_AES_CMAC_feedback,
#endif
#if TC_AES_CMAC_KDF_MODE_MASK(PIPELINE)
        .pipeline = TC_KBKDF_AES_CMAC_pipeline,
#endif
    },
    {
        .mac = TC_FFI_DES_CMAC,
#if TC_DES_CMAC_KDF_MODE_MASK(COUNTER)
        .counter = TC_KBKDF_DES_CMAC_counter,
#endif
#if TC_DES_CMAC_KDF_MODE_MASK(FEEDBACK)
        .feedback = TC_KBKDF_DES_CMAC_feedback,
#endif
#if TC_DES_CMAC_KDF_MODE_MASK(PIPELINE)
        .pipeline = TC_KBKDF_DES_CMAC_pipeline,
#endif
    },
};

/* Only expose a mode with a linked native implementation. */
static const kbkdf_entry* find_mode(uint32_t mac, uint32_t mode)
{
  for (size_t i = 0; i < sizeof algorithms / sizeof algorithms[0]; ++i) {
    const kbkdf_entry* entry = &algorithms[i];
    if (mac == entry->mac && ((mode == TC_FFI_KBKDF_COUNTER && entry->counter) ||
                              (mode == TC_FFI_KBKDF_FEEDBACK && entry->feedback) ||
                              (mode == TC_FFI_KBKDF_PIPELINE && entry->pipeline)))
      return entry;
  }
  return NULL;
}
#endif

uint32_t TC_FFI_CALL TC_FFI_kbkdf_available(uint32_t mac, uint32_t mode)
{
#if TC_ENABLE_KDF
  return find_mode(mac, mode) != NULL;
#else
  (void)mac;
  (void)mode;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_kbkdf_derive(uint32_t mac, uint32_t mode, uint32_t bits,
                                        uint32_t location, const uint8_t* key, size_t key_length,
                                        const uint8_t* first, size_t first_length,
                                        const uint8_t* fixed, size_t fixed_length, uint8_t* output,
                                        size_t length)
{
#if TC_ENABLE_KDF
  const kbkdf_entry* entry = find_mode(mac, mode);
  if (!entry)
    return TC_FFI_UNSUPPORTED;
  if (!key || !key_length || !output || !length || (!first && first_length) ||
      (!fixed && fixed_length))
    return TC_FFI_ARGUMENT;
  if (bits > 32 || bits % 8 || location > TC_FFI_KBKDF_AFTER_FIXED ||
      (mode == TC_FFI_KBKDF_COUNTER ? (!bits || location) : ((bits == 0) != (location == 0))) ||
      (mode == TC_FFI_KBKDF_PIPELINE && first_length))
    return TC_FFI_ARGUMENT;
  /* Keep the numeric host selectors independent of the native layout. */
  static const uint8_t positions[] = {
      [TC_FFI_KBKDF_NONE] = 0,
      [TC_FFI_KBKDF_BEFORE_ITER] = TC_KBKDF_CTR_BEFORE_ITER,
      [TC_FFI_KBKDF_AFTER_ITER] = TC_KBKDF_CTR_AFTER_ITER,
      [TC_FFI_KBKDF_AFTER_FIXED] = TC_KBKDF_CTR_AFTER_FIXED,
  };
  const struct TC_KBKDF_params params = {(uint8_t)bits, positions[location], bits != 0};
  const TC_bytes k = {key, key_length}, prefix = {first, first_length},
                 info = {fixed, fixed_length};
  const TC_buffer out = {output, length};
  if (mode == TC_FFI_KBKDF_PIPELINE)
    return ffi_result(entry->pipeline(k, &params, info, out));
  const two_inputs derive = mode == TC_FFI_KBKDF_COUNTER ? entry->counter : entry->feedback;
  return ffi_result(derive(k, &params, prefix, info, out));
#else
  (void)mac;
  (void)mode;
  (void)bits;
  (void)location;
  (void)key;
  (void)key_length;
  (void)first;
  (void)first_length;
  (void)fixed;
  (void)fixed_length;
  (void)output;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_kbkdf_fixed_input(const uint8_t* label, size_t label_length,
                                             const uint8_t* context, size_t context_length,
                                             size_t derived_bytes, uint8_t* output, size_t capacity)
{
#if TC_KBKDF_FIXED_INPUT_PUBLIC
  return TC_KBKDF_fixed_input((TC_bytes){label, label_length}, (TC_bytes){context, context_length},
                              derived_bytes, (TC_buffer){output, capacity}) == TC_OK
             ? TC_FFI_OK
             : TC_FFI_ARGUMENT;
#else
  (void)label;
  (void)label_length;
  (void)context;
  (void)context_length;
  (void)derived_bytes;
  (void)output;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
