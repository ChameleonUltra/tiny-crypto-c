/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/an10922.h>
#include "internal_ffi.h"

#if TC_ENABLE_AN10922
typedef struct {
  TC_AN10922_algorithm algorithm;
  size_t key_size;
  size_t input_max;
} an10922_parameters;

/* Resolve the full ABI selector before converting to the native enum. */
static an10922_parameters parameters(uint32_t algorithm)
{
  switch (algorithm) {
#if TC_AN10922_HAVE_AES
  case TC_FFI_AN10922_AES128:
    return (an10922_parameters){TC_AN10922_AES128, TC_AN10922_AES128_KEYLEN,
                                TC_AN10922_AES128_INPUT_MAX};
#endif
#if TC_AN10922_HAVE_TDEA2
  case TC_FFI_AN10922_TDEA_2KEY:
    return (an10922_parameters){TC_AN10922_TDEA_2KEY, TC_AN10922_TDEA_2KEY_KEYLEN,
                                TC_AN10922_TDEA_INPUT_MAX};
#endif
#if TC_AN10922_HAVE_TDEA3
  case TC_FFI_AN10922_TDEA_3KEY:
    return (an10922_parameters){TC_AN10922_TDEA_3KEY, TC_AN10922_TDEA_3KEY_KEYLEN,
                                TC_AN10922_TDEA_INPUT_MAX};
#endif
  default:
    return (an10922_parameters){0};
  }
}
#endif

size_t TC_FFI_CALL TC_FFI_an10922_size(uint32_t algorithm)
{
#if TC_ENABLE_AN10922
  return parameters(algorithm).key_size;
#else
  (void)algorithm;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_an10922_diversify(uint32_t algorithm, const uint8_t* master_key,
                                             size_t master_key_length, const uint8_t* input,
                                             size_t input_length, uint8_t* output, size_t capacity)
{
#if TC_ENABLE_AN10922
  const an10922_parameters params = parameters(algorithm);
  if (params.key_size == 0)
    return TC_FFI_UNSUPPORTED;
  if (master_key_length != params.key_size ||
      !tc_internal_span_valid(master_key, master_key_length) || input_length == 0 ||
      input_length > params.input_max || !tc_internal_span_valid(input, input_length) ||
      !tc_internal_span_valid(output, capacity))
    return TC_FFI_ARGUMENT;
  if (capacity < params.key_size)
    return TC_FFI_LIMIT;
  if (!tc_internal_ranges_disjoint(output, params.key_size, master_key, master_key_length) ||
      !tc_internal_ranges_disjoint(output, params.key_size, input, input_length))
    return TC_FFI_ARGUMENT;
  return ffi_result(
      TC_AN10922_diversify(params.algorithm, (TC_bytes){master_key, master_key_length},
                           (TC_bytes){input, input_length}, (TC_buffer){output, capacity}));
#else
  (void)algorithm;
  (void)master_key;
  (void)master_key_length;
  (void)input;
  (void)input_length;
  (void)output;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
