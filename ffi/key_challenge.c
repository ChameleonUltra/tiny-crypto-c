/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "internal_ffi.h"
#include <tiny_crypto/key_challenge.h>
#include <tiny_crypto/x509_crypto.h>
#include <string.h>

#define HOST_CHALLENGE                                                                             \
  (TC_ENABLE_KEY_CHALLENGE && TC_X509_NATIVE_SELECTED(DIGEST) && TC_ENABLE_X509_PUBLIC_KEY &&      \
   TC_X509_PUBLIC_KEY_TYPES)
#if HOST_CHALLENGE
#include "signature_internal.h"
typedef struct {
  const void* address;
  size_t capacity;
  TC_X509_public_key key;
  TC_key_challenge_workspace proof;
} challenge_state;
typedef struct {
  char pad;
  challenge_state state;
} aligned_challenge;

static int valid_storage(const TC_FFI_workspace* job)
{
  return ffi_workspace_valid(job, offsetof(aligned_challenge, state)) &&
         job->capacity >= sizeof(challenge_state);
}
#endif

size_t TC_FFI_CALL TC_FFI_key_challenge_size(size_t spki_length)
{
#if HOST_CHALLENGE
  if (spki_length && spki_length <= SIZE_MAX - sizeof(challenge_state))
    return sizeof(challenge_state) + spki_length;
#else
  (void)spki_length;
#endif
  return 0;
}

size_t TC_FFI_CALL TC_FFI_key_challenge_alignment(void)
{
#if HOST_CHALLENGE
  return offsetof(aligned_challenge, state);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_key_challenge_clear(const TC_FFI_workspace* job)
{
#if HOST_CHALLENGE
  if (!valid_storage(job))
    return TC_FFI_ARGUMENT;
  challenge_state* state = job->data;
  TC_key_challenge_clear(&state->proof);
  TC_secure_zero(job->data, job->capacity);
  return TC_FFI_OK;
#else
  (void)job;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_key_challenge_prepare(const TC_FFI_workspace* job, TC_FFI_bytes spki,
                                                 uint32_t scheme, uint32_t hash, uint32_t mgf_hash,
                                                 uint32_t salt_length,
                                                 const TC_FFI_entropy* entropy, uint32_t* work,
                                                 TC_FFI_bytes* challenge)
{
#if HOST_CHALLENGE
  if (!valid_storage(job) || !entropy || !entropy->fill || !spki.length)
    return TC_FFI_ARGUMENT;
  if (spki.length > job->capacity - sizeof(challenge_state))
    return TC_FFI_LIMIT;
  const TC_bytes writes[] = {{job->data, job->capacity},
                             {(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)challenge, sizeof *challenge}};
  const TC_bytes reads[] = {{(const uint8_t*)job, sizeof *job},
                            ffi_bytes(spki),
                            {(const uint8_t*)entropy, sizeof *entropy},
                            {(const uint8_t*)entropy->context, entropy->context ? 1u : 0u}};
  if (!tc_internal_writes_disjoint(writes, 3, reads, 4))
    return TC_FFI_ARGUMENT;
  TC_secure_zero(job->data, job->capacity);
  if ((scheme != TC_SIGNATURE_ECDSA && scheme != TC_SIGNATURE_RSA_V15 &&
       scheme != TC_SIGNATURE_RSA_PSS) ||
      (mgf_hash && ffi_sha_algorithm(mgf_hash) == TC_HASH_UNKNOWN))
    return TC_FFI_UNSUPPORTED;
  if (spki.length > *work)
    return TC_FFI_LIMIT;
  *work -= (uint32_t)spki.length;
  challenge_state* state = job->data;
  uint8_t* retained = (uint8_t*)(state + 1);
  memcpy(retained, spki.data, spki.length);
  TC_result result = TC_X509_subject_public_key((TC_bytes){retained, spki.length}, &state->key);
  if (result != TC_RESULT_OK) {
    TC_secure_zero(job->data, job->capacity);
    return ffi_result(result);
  }
  const TC_key_challenge_options options = {{(TC_signature_scheme)scheme, ffi_sha_algorithm(hash),
                                             ffi_sha_algorithm(mgf_hash), salt_length}};
  TC_FFI_entropy source = *entropy;
  const TC_random_source random = {ffi_entropy_fill, &source};
  TC_work_budget budget = {*work};
  TC_bytes input;
  result = TC_key_challenge_prepare(&state->key, &options, random, &state->proof, &budget, &input);
  *work = budget.remaining;
  if (result != TC_RESULT_OK) {
    TC_secure_zero(job->data, job->capacity);
    return result == TC_RESULT_ERROR ? TC_FFI_ENTROPY : ffi_result(result);
  }
  state->address = state;
  state->capacity = job->capacity;
  *challenge = (TC_FFI_bytes){input.data, input.length};
  return TC_FFI_OK;
#else
  (void)job;
  (void)spki;
  (void)scheme;
  (void)hash;
  (void)mgf_hash;
  (void)salt_length;
  (void)entropy;
  (void)work;
  (void)challenge;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_key_challenge_verify(const TC_FFI_workspace* job, TC_FFI_bytes signature,
                                                uint32_t* work)
{
#if HOST_CHALLENGE
  if (!valid_storage(job))
    return TC_FFI_ARGUMENT;
  challenge_state* state = job->data;
  if (state->address != state || state->capacity != job->capacity)
    return TC_FFI_STATE;
  if (!work || !ffi_workspace_disjoint(job, work, sizeof *work) ||
      !ffi_workspace_disjoint(job, signature.data, signature.length) ||
      !tc_internal_ranges_disjoint(work, sizeof *work, signature.data, signature.length)) {
    TC_secure_zero(job->data, job->capacity);
    return TC_FFI_ARGUMENT;
  }
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  TC_work_budget budget = {*work};
  TC_result result =
      TC_key_challenge_verify(&state->key, ffi_bytes(signature), &provider, &state->proof, &budget);
  *work = budget.remaining;
  TC_secure_zero(job->data, job->capacity);
  return ffi_result(result);
#else
  (void)job;
  (void)signature;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}
