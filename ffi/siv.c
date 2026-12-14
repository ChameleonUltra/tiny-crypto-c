/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include "internal_ffi.h"

uint32_t TC_FFI_CALL TC_FFI_siv_can_seal(size_t key_length)
{
  return !(key_length & 1u) && TC_AES_WIDTH_ALLOWED(TC_AES_SIV_SEAL_MASK, key_length / 2);
}

uint32_t TC_FFI_CALL TC_FFI_siv_can_open(size_t key_length)
{
  return !(key_length & 1u) && TC_AES_WIDTH_ALLOWED(TC_AES_SIV_OPEN_MASK, key_length / 2);
}

#if TC_AES_SIV_WIDTH_MASK
typedef char siv_tag_length_matches[TC_FFI_SIV_TAG_LENGTH == TC_AES_SIV_V_LEN ? 1 : -1];
typedef char siv_component_limit_matches[TC_FFI_SIV_MAX_AD == TC_AES_SIV_MAX_AD ? 1 : -1];

/* TC_FFI_bytes and TC_bytes are distinct C types. Convert only descriptors,
 * retaining the original component boundaries and borrowed storage. */
static int32_t siv_prepare(TC_bytes* parts, const TC_FFI_bytes* ad, size_t count, TC_bytes key,
                           TC_bytes text, TC_buffer output, TC_bytes tag, int seal)
{
  if (count > TC_AES_SIV_MAX_AD || output.capacity < text.length)
    return TC_FFI_LIMIT;
  if (!tag.data || tag.length != TC_AES_SIV_V_LEN ||
      !tc_internal_ranges_disjoint(tag.data, tag.length, output.data, text.length))
    return TC_FFI_ARGUMENT;

  const TC_bytes inputs[] = {key, {(const uint8_t*)ad, count * sizeof *ad}};
  const TC_bytes writes[] = {{output.data, text.length}, tag};
  if (!tc_internal_writes_disjoint(writes, seal ? 2 : 1, inputs, 2))
    return TC_FFI_ARGUMENT;
  for (size_t i = 0; i < count; ++i)
    parts[i] = (TC_bytes){ad[i].data, ad[i].length};
  /* The native operation checks each component against text output. */
  if (seal && !tc_internal_parts_valid(parts, count, tag.data, tag.length))
    return TC_FFI_ARGUMENT;
  return TC_FFI_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_siv_seal(const uint8_t* key, size_t key_length, const TC_FFI_bytes* ad,
                                    size_t ad_count, const uint8_t* plaintext, size_t length,
                                    uint8_t* ciphertext, size_t capacity, uint8_t* tag,
                                    size_t tag_length)
{
#if TC_AES_SIV_SEAL_MASK
  if (!TC_FFI_siv_can_seal(key_length))
    return TC_FFI_UNSUPPORTED;
  TC_bytes parts[TC_AES_SIV_MAX_AD];
  const TC_bytes compound = {key, key_length}, input = {plaintext, length};
  const TC_buffer output = {ciphertext, capacity};
  const int32_t status =
      siv_prepare(parts, ad, ad_count, compound, input, output, (TC_bytes){tag, tag_length}, 1);
  if (status != TC_FFI_OK)
    return status;
  return ffi_result(
      TC_AES_SIV_encrypt(compound, parts, ad_count, input, (TC_buffer){tag, tag_length}, output));
#else
  (void)key;
  (void)key_length;
  (void)ad;
  (void)ad_count;
  (void)plaintext;
  (void)length;
  (void)ciphertext;
  (void)capacity;
  (void)tag;
  (void)tag_length;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_siv_open(const uint8_t* key, size_t key_length, const TC_FFI_bytes* ad,
                                    size_t ad_count, const uint8_t* ciphertext, size_t length,
                                    const uint8_t* tag, size_t tag_length, uint8_t* plaintext,
                                    size_t capacity)
{
#if TC_AES_SIV_OPEN_MASK
  if (!TC_FFI_siv_can_open(key_length))
    return TC_FFI_UNSUPPORTED;
  TC_bytes parts[TC_AES_SIV_MAX_AD];
  const TC_bytes compound = {key, key_length}, input = {ciphertext, length}, iv = {tag, tag_length};
  const TC_buffer output = {plaintext, capacity};
  const int32_t status = siv_prepare(parts, ad, ad_count, compound, input, output, iv, 0);
  if (status != TC_FFI_OK)
    return status;
  return ffi_result(TC_AES_SIV_decrypt(compound, parts, ad_count, iv, input, output));
#else
  (void)key;
  (void)key_length;
  (void)ad;
  (void)ad_count;
  (void)ciphertext;
  (void)length;
  (void)tag;
  (void)tag_length;
  (void)plaintext;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
