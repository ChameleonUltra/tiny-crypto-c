/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/drbg.h>
#include "internal_ffi.h"

#if TC_ENABLE_DRBG
typedef struct {
  char pad;
  TC_DRBG value;
} aligned_drbg;

static TC_DRBG* generator(const TC_FFI_workspace* state)
{
  if (!ffi_workspace_valid(state, offsetof(aligned_drbg, value)) ||
      state->capacity < sizeof(TC_DRBG))
    return NULL;
  return state->data;
}

static int valid(const TC_FFI_workspace* state, const TC_FFI_entropy* entropy)
{
  return generator(state) && entropy && ffi_workspace_disjoint(state, entropy, sizeof *entropy) &&
         entropy->fill;
}

/* The native generator retains its entropy source between calls. Managed
 * clients can move or release a callback as soon as a call returns. */
static int32_t finish(TC_DRBG* drbg, TC_result result)
{
  drbg->entropy = (TC_random_source){NULL, NULL};
  return ffi_result(result);
}
#endif

size_t TC_FFI_CALL TC_FFI_drbg_size(void)
{
#if TC_ENABLE_DRBG
  return sizeof(TC_DRBG);
#else
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_drbg_alignment(void)
{
#if TC_ENABLE_DRBG
  return offsetof(aligned_drbg, value);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_drbg_instantiate(const TC_FFI_workspace* state,
                                            const TC_FFI_entropy* entropy, uint32_t mechanism,
                                            uint32_t hash, uint8_t aes_key_bytes,
                                            uint8_t derivation_function,
                                            uint8_t prediction_resistance, size_t entropy_bytes,
                                            uint64_t reseed_interval, TC_FFI_bytes nonce,
                                            TC_FFI_bytes personalization)
{
#if TC_ENABLE_DRBG
  if (!valid(state, entropy) || mechanism < TC_FFI_DRBG_HASH || mechanism > TC_FFI_DRBG_CTR)
    return TC_FFI_ARGUMENT;
  if (mechanism == TC_FFI_DRBG_CTR
          ? hash != 0
          : (ffi_sha_algorithm(hash) == TC_HASH_UNKNOWN || aes_key_bytes || derivation_function))
    return TC_FFI_ARGUMENT;

  TC_DRBG_config config = {
      (TC_DRBG_mechanism)mechanism, ffi_sha_algorithm(hash), aes_key_bytes,  derivation_function,
      prediction_resistance,        entropy_bytes,           reseed_interval};
  TC_DRBG* drbg = state->data;
  TC_FFI_entropy source = *entropy;
  return finish(drbg,
                TC_DRBG_instantiate(drbg, &config, (TC_random_source){ffi_entropy_fill, &source},
                                    ffi_bytes(nonce), ffi_bytes(personalization)));
#else
  (void)state;
  (void)entropy;
  (void)mechanism;
  (void)hash;
  (void)aes_key_bytes;
  (void)derivation_function;
  (void)prediction_resistance;
  (void)entropy_bytes;
  (void)reseed_interval;
  (void)nonce;
  (void)personalization;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_drbg_reseed(const TC_FFI_workspace* state, const TC_FFI_entropy* entropy,
                                       TC_FFI_bytes additional)
{
#if TC_ENABLE_DRBG
  if (!valid(state, entropy) || !ffi_workspace_disjoint(state, additional.data, additional.length))
    return TC_FFI_ARGUMENT;
  TC_DRBG* drbg = state->data;
  TC_FFI_entropy source = *entropy;
  drbg->entropy = (TC_random_source){ffi_entropy_fill, &source};
  return finish(drbg, TC_DRBG_reseed(drbg, ffi_bytes(additional)));
#else
  (void)state;
  (void)entropy;
  (void)additional;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_DRBG
static int can_write(const TC_FFI_workspace* state, const TC_FFI_entropy* entropy,
                     TC_FFI_workspace output)
{
  return valid(state, entropy) && ffi_workspace_disjoint(state, output.data, output.capacity) &&
         tc_internal_ranges_disjoint(output.data, output.capacity, entropy, sizeof *entropy);
}
#endif

int32_t TC_FFI_CALL TC_FFI_drbg_generate(const TC_FFI_workspace* state,
                                         const TC_FFI_entropy* entropy, TC_FFI_workspace output,
                                         uint8_t prediction_resistance, TC_FFI_bytes additional)
{
#if TC_ENABLE_DRBG
  if (!can_write(state, entropy, output) || prediction_resistance > 1 ||
      !ffi_workspace_disjoint(state, additional.data, additional.length))
    return TC_FFI_ARGUMENT;
  TC_DRBG* drbg = state->data;
  TC_FFI_entropy source = *entropy;
  drbg->entropy = (TC_random_source){ffi_entropy_fill, &source};
  return finish(drbg, TC_DRBG_generate(drbg, ffi_buffer(output), prediction_resistance,
                                       ffi_bytes(additional)));
#else
  (void)state;
  (void)entropy;
  (void)output;
  (void)prediction_resistance;
  (void)additional;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_drbg_random(const TC_FFI_workspace* state, const TC_FFI_entropy* entropy,
                                       TC_FFI_workspace output)
{
#if TC_ENABLE_DRBG
  if (!can_write(state, entropy, output))
    return TC_FFI_ARGUMENT;
  TC_DRBG* drbg = state->data;
  TC_FFI_entropy source = *entropy;
  drbg->entropy = (TC_random_source){ffi_entropy_fill, &source};
  const TC_random_source random = TC_DRBG_random_source(drbg);
  TC_status result = random.fill(random.context, output.data, output.capacity);
  return finish(drbg, result == TC_OK ? TC_RESULT_OK : TC_RESULT_ERROR);
#else
  (void)state;
  (void)entropy;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_drbg_clear(const TC_FFI_workspace* state)
{
#if TC_ENABLE_DRBG
  TC_DRBG* drbg = generator(state);
  if (!drbg)
    return TC_FFI_ARGUMENT;
  TC_DRBG_uninstantiate(drbg);
  return TC_FFI_OK;
#else
  (void)state;
  return TC_FFI_UNSUPPORTED;
#endif
}
