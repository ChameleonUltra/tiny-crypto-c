/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/rsa.h>
#include <string.h>
#include "internal_ffi.h"

#if TC_RSA_GENERATE_MASK
/* Persist only scalar state and scratch. No address supplied by a caller
 * survives a step. Managed runtimes may move the backing buffer. */
#define SCALARS offsetof(TC_RSA_keygen_state, marker)
#define HEADER (sizeof(TC_RSA_keygen_state) - SCALARS)
typedef struct {
  TC_RSA_keygen_state state;
  TC_RSA_word words[TC_RSA_KEYGEN_WORKSPACE_WORDS(TC_RSA_MAX_MODULUS_BITS)];
} generation;

static TC_RSA_keygen_output layout(uint8_t* data, size_t k)
{
  return (TC_RSA_keygen_output){{data, k},
                                {data + k, 3},
                                {data + k + 3, k},
                                {data + 2 * k + 3, k / 2},
                                {data + 2 * k + 3 + k / 2, k / 2}};
}

static int storage_ok(const TC_FFI_workspace* job)
{
  return ffi_workspace_valid(job, 1) && job->capacity >= HEADER;
}

static void save(const TC_FFI_workspace* job, const generation* g)
{
  memcpy(job->data, (const uint8_t*)&g->state + SCALARS, HEADER);
  memcpy((uint8_t*)job->data + HEADER, g->words, job->capacity - HEADER);
}

static int load(const TC_FFI_workspace* job, generation* g)
{
  memcpy((uint8_t*)&g->state + SCALARS, job->data, HEADER);
  if (!g->state.marker || TC_FFI_rsa_keygen_size(g->state.bits) != job->capacity)
    return 0;
  memcpy(g->words, (uint8_t*)job->data + HEADER, job->capacity - HEADER);
  g->state.workspace = (TC_RSA_workspace){g->words, (job->capacity - HEADER) / sizeof(TC_RSA_word)};
  return 1;
}
#endif

size_t TC_FFI_CALL TC_FFI_rsa_keygen_size(size_t bits)
{
#if TC_RSA_GENERATE_MASK
  if (TC_RSA_keygen_step_work(bits))
    return HEADER + TC_RSA_KEYGEN_WORKSPACE_WORDS(bits) * sizeof(TC_RSA_word);
#else
  (void)bits;
#endif
  return 0;
}

uint32_t TC_FFI_CALL TC_FFI_rsa_keygen_step_work(size_t bits)
{
#if TC_RSA_GENERATE_MASK
  return TC_RSA_keygen_step_work(bits);
#else
  (void)bits;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_keygen_init(const TC_FFI_workspace* job, size_t bits,
                                           uint32_t candidates, uint32_t requests)
{
#if TC_RSA_GENERATE_MASK
  size_t size = TC_FFI_rsa_keygen_size(bits);
  if (!size)
    return TC_FFI_UNSUPPORTED;
  if (!storage_ok(job) || job->capacity != size)
    return TC_FFI_ARGUMENT;
  uint32_t marker;
  memcpy(&marker, job->data, sizeof marker);
  if (marker)
    return TC_FFI_STATE;
  generation g = {0};
  uint8_t pending[3 * TC_RSA_MAX_MODULUS_BYTES + 3];
  const TC_RSA_keygen_output outputs = layout(pending, bits / 8);
  const TC_RSA_workspace workspace = {g.words, (size - HEADER) / sizeof(TC_RSA_word)};
  const TC_RSA_keygen_limits limits = {candidates, requests};
  TC_RSA_result result = TC_RSA_keygen_init(&g.state, bits, &outputs, limits, &workspace);
  if (result == TC_RSA_OK)
    save(job, &g);
  TC_secure_zero(&g, sizeof g);
  return ffi_result(result);
#else
  (void)job;
  (void)bits;
  (void)candidates;
  (void)requests;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_keygen_step(const TC_FFI_workspace* job,
                                           const TC_FFI_entropy* entropy, TC_FFI_workspace output,
                                           uint32_t* work)
{
#if TC_RSA_GENERATE_MASK
  if (!storage_ok(job) || !entropy || !entropy->fill)
    return TC_FFI_ARGUMENT;
  const TC_bytes writes[] = {{job->data, job->capacity},
                             {output.data, output.capacity},
                             {(const uint8_t*)work, sizeof *work}};
  const TC_bytes reads[] = {{(const uint8_t*)job, sizeof *job},
                            {(const uint8_t*)entropy, sizeof *entropy}};
  if (!tc_internal_writes_disjoint(writes, 3, reads, 2))
    return TC_FFI_ARGUMENT;
  generation g = {0};
  if (!load(job, &g))
    return TC_FFI_STATE;
  size_t k = g.state.bits / 8;
  if (output.capacity < 3 * k + 3) {
    TC_secure_zero(&g, sizeof g);
    return TC_FFI_LIMIT;
  }
  g.state.output = layout(output.data, k);
  TC_FFI_entropy source = *entropy;
  TC_work_budget budget = {*work};
  const TC_random_source random = {ffi_entropy_fill, &source};
  TC_RSA_result result = TC_RSA_keygen_step(&g.state, random, NULL, NULL, &budget);
  *work = budget.remaining;
  if (result == TC_RSA_IN_PROGRESS)
    save(job, &g);
  else
    TC_secure_zero(job->data, job->capacity);
  TC_secure_zero(&g, sizeof g);
  return ffi_result(result);
#else
  (void)job;
  (void)entropy;
  (void)output;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_keygen_clear(const TC_FFI_workspace* job)
{
#if TC_RSA_GENERATE_MASK
  if (!storage_ok(job))
    return TC_FFI_ARGUMENT;
  generation g = {0};
  if (load(job, &g))
    TC_RSA_keygen_clear(&g.state);
  TC_secure_zero(&g, sizeof g);
  TC_secure_zero(job->data, job->capacity);
  return TC_FFI_OK;
#else
  (void)job;
  return TC_FFI_UNSUPPORTED;
#endif
}
