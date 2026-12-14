/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/hash.h>
#include <tiny_crypto/md5.h>
#include "internal.h"
#include "internal_ffi.h"

typedef struct {
  uint32_t id;
  size_t size;
  TC_status (*digest)(TC_bytes input, uint8_t* output);
} hash_entry;

static const hash_entry hashes[] = {
#define DIGEST_ENABLED(name) TC_##name##_PUBLIC_ONESHOT
#define DIGEST_ENTRY(name) {TC_FFI_##name, TC_##name##_DIGESTLEN, TC_##name##_digest},
#include "digest_algorithms.inc"
#undef DIGEST_ENTRY
#undef DIGEST_ENABLED
    {0, 0, NULL},
};

static const hash_entry* hash_find(uint32_t algorithm)
{
  for (const hash_entry* entry = hashes; entry->digest; ++entry)
    if (entry->id == algorithm)
      return entry;
  return NULL;
}

size_t TC_FFI_CALL TC_FFI_digest_size(uint32_t algorithm)
{
  const hash_entry* entry = hash_find(algorithm);
  return entry ? entry->size : 0;
}

int32_t TC_FFI_CALL TC_FFI_digest(uint32_t algorithm, const uint8_t* input, size_t length,
                                  uint8_t* digest, size_t capacity)
{
  const hash_entry* entry = hash_find(algorithm);
  if (!entry)
    return TC_FFI_UNSUPPORTED;
  if (!tc_internal_span_valid(input, length) || !digest ||
      !tc_internal_span_valid(digest, capacity))
    return TC_FFI_ARGUMENT;
  if (capacity < entry->size)
    return TC_FFI_LIMIT;
  return ffi_result(entry->digest((TC_bytes){input, length}, digest));
}
