/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_INTERNAL_FFI_H_
#define TC_INTERNAL_FFI_H_
#include <tiny_crypto/common.h>
#include <tiny_crypto/ffi.h>

#include "internal.h"

static inline TC_status ffi_entropy_fill(void* context, uint8_t* output, size_t length)
{
  const TC_FFI_entropy* source = context;
  /* Host providers receive readable mutable slices. Native scratch, including
   * the PSS salt, may be uninitialized before the first fill. */
  if (length)
    TC_secure_zero(output, length);
  return source->fill(source->context, output, length) == TC_FFI_OK ? TC_OK : TC_ERROR;
}

static inline TC_bytes ffi_bytes(TC_FFI_bytes bytes)
{
  return (TC_bytes){bytes.data, bytes.length};
}

static inline TC_buffer ffi_buffer(TC_FFI_workspace workspace)
{
  return (TC_buffer){workspace.data, workspace.capacity};
}

/* The selector values are part of the installed ABI. */
typedef char ffi_digest_ids[(int)TC_HASH_SHA1 == (int)TC_FFI_SHA1 &&
                                    (int)TC_HASH_SHA224 == (int)TC_FFI_SHA224 &&
                                    (int)TC_HASH_SHA256 == (int)TC_FFI_SHA256 &&
                                    (int)TC_HASH_SHA384 == (int)TC_FFI_SHA384 &&
                                    (int)TC_HASH_SHA512 == (int)TC_FFI_SHA512
                                ? 1
                                : -1];

static inline TC_hash_algorithm ffi_sha_algorithm(uint32_t algorithm)
{
  return algorithm >= TC_FFI_SHA1 && algorithm <= TC_FFI_SHA512 ? (TC_hash_algorithm)algorithm
                                                                : TC_HASH_UNKNOWN;
}

/* Fixed header, slot descriptors and one payload partition per slot. */
static inline size_t ffi_store_size(size_t base, size_t slot_size, size_t slots,
                                    size_t bytes_per_slot)
{
  if (!slots || !bytes_per_slot || bytes_per_slot > SIZE_MAX - slot_size)
    return 0;
  const size_t stride = slot_size + bytes_per_slot;
  if (slots > (SIZE_MAX - base) / stride)
    return 0;
  return base + slots * stride;
}

static inline int ffi_workspace_valid(const TC_FFI_workspace* workspace, size_t alignment)
{
  return workspace && workspace->data && workspace->capacity &&
         (uintptr_t)workspace->data % alignment == 0 &&
         tc_internal_span_valid(workspace->data, workspace->capacity) &&
         tc_internal_ranges_disjoint(workspace->data, workspace->capacity, workspace,
                                     sizeof *workspace);
}

static inline int ffi_workspace_disjoint(const TC_FFI_workspace* workspace, const void* data,
                                         size_t size)
{
  return ffi_workspace_valid(workspace, 1) && tc_internal_span_valid(data, size) &&
         tc_internal_ranges_disjoint(data, size, workspace, sizeof *workspace) &&
         tc_internal_ranges_disjoint(data, size, workspace->data, workspace->capacity);
}

static inline int ffi_query_disjoint(const TC_FFI_workspace* workspace, TC_FFI_bytes query,
                                     const uint32_t* result)
{
  return ffi_workspace_disjoint(workspace, result, sizeof *result) &&
         ffi_workspace_disjoint(workspace, query.data, query.length) &&
         tc_internal_ranges_disjoint(result, sizeof *result, query.data, query.length);
}

static inline int32_t ffi_workspace_clear(const TC_FFI_workspace* workspace, size_t alignment)
{
  if (!ffi_workspace_valid(workspace, alignment))
    return TC_FFI_ARGUMENT;
  TC_secure_zero(workspace->data, workspace->capacity);
  return TC_FFI_OK;
}

static inline int32_t ffi_result(TC_result result)
{
  switch (result) {
  case TC_RESULT_OK:
    return TC_FFI_OK;
  case TC_RESULT_INVALID:
    return TC_FFI_INVALID;
  case TC_RESULT_ARGUMENT:
    return TC_FFI_ARGUMENT;
  case TC_RESULT_UNSUPPORTED:
    return TC_FFI_UNSUPPORTED;
  case TC_RESULT_LIMIT:
    return TC_FFI_LIMIT;
  case TC_RESULT_ERROR:
    return TC_FFI_ERROR;
  case TC_RESULT_STATE:
    return TC_FFI_STATE;
  case TC_RESULT_AUTH:
    return TC_FFI_AUTH;
  case TC_RESULT_IO:
    return TC_FFI_IO;
  case TC_RESULT_END:
    return TC_FFI_END;
  case TC_RESULT_MORE:
    return TC_FFI_MORE;
  case TC_RESULT_IN_PROGRESS:
    return TC_FFI_IN_PROGRESS;
  case TC_RESULT_CANCELLED:
    return TC_FFI_CANCELLED;
  case TC_RESULT_CARD_STATUS:
    return TC_FFI_CARD_STATUS;
  case TC_RESULT_REFUSED:
    return TC_FFI_REFUSED;
  case TC_RESULT_ENTROPY:
    return TC_FFI_ENTROPY;
  case TC_RESULT_REVOKED:
    return TC_FFI_REVOKED;
  case TC_RESULT_UNAVAILABLE:
    return TC_FFI_UNAVAILABLE;
  case TC_RESULT_STALE:
    return TC_FFI_STALE;
  case TC_RESULT_CHECKSUM_MISMATCH:
    return TC_FFI_CHECKSUM_MISMATCH;
  case TC_RESULT_SINK_ERROR:
    return TC_FFI_SINK_ERROR;
  case TC_RESULT_SOURCE_ERROR:
    return TC_FFI_SOURCE_ERROR;
  }
  return TC_FFI_ERROR;
}
#endif
