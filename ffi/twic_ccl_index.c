/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/twic_ccl.h>
#include "internal_ffi.h"
#include <string.h>

#if TC_CCL_HAS_INDEX
typedef struct {
  const void* address;
  TC_TWIC_CCL_index native;
  TC_bytes image;
  TC_FFI_twic_ccl_source source;
  void* context;
} ccl_index;

typedef struct {
  char pad;
  ccl_index value;
} aligned_index;

static int32_t reserve_index(const TC_FFI_workspace* workspace, size_t count, size_t max_records)
{
  if (!ffi_workspace_valid(workspace, offsetof(aligned_index, value)))
    return TC_FFI_ARGUMENT;
  if (!count)
    return TC_FFI_INVALID;
  const size_t required = TC_FFI_twic_ccl_index_size(count);
  if (!required || workspace->capacity < required || count > max_records)
    return TC_FFI_LIMIT;
  ccl_index* index = workspace->data;
  *index = (ccl_index){.image = {(uint8_t*)(index + 1), count * TC_TWIC_CCL_FASCN_BYTES}};
  return TC_FFI_OK;
}

static int32_t complete_index(const TC_FFI_workspace* workspace, TC_result result)
{
  ccl_index* index = workspace->data;
  if (result == TC_TWIC_CCL_OK)
    index->address = index;
  else
    TC_secure_zero(workspace->data, workspace->capacity);
  return ffi_result(result);
}
#endif

#if TC_CCL_SELECTED(INDEX_SOURCE)
/* Native preparation reads each key once in order. Keep the verified keys
 * in the arena so later lookups need no foreign callback or borrowed data. */
static TC_status indexed_key(void* context, size_t position, TC_bytes* out)
{
  ccl_index* index = context;
  if (position >= index->image.length / TC_TWIC_CCL_FASCN_BYTES)
    return TC_ERROR;
  uint8_t* key = (uint8_t*)(index + 1) + position * TC_TWIC_CCL_FASCN_BYTES;
  if (index->source && index->source(index->context, position, key) != TC_FFI_OK)
    return TC_ERROR;
  *out = (TC_bytes){key, TC_TWIC_CCL_FASCN_BYTES};
  return TC_OK;
}
#endif

size_t TC_FFI_CALL TC_FFI_twic_ccl_index_size(size_t count)
{
#if TC_CCL_HAS_INDEX
  if (!count || count > (SIZE_MAX - sizeof(ccl_index)) / TC_TWIC_CCL_FASCN_BYTES)
    return 0;
  return sizeof(ccl_index) + count * TC_TWIC_CCL_FASCN_BYTES;
#else
  (void)count;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_twic_ccl_index_alignment(void)
{
#if TC_CCL_HAS_INDEX
  return offsetof(aligned_index, value);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_index_prepare(const TC_FFI_workspace* workspace, size_t count,
                                                  size_t max_records, TC_FFI_twic_ccl_source source,
                                                  void* context)
{
#if TC_CCL_SELECTED(INDEX_SOURCE)
  if (!source)
    return TC_FFI_ARGUMENT;
  const int32_t status = reserve_index(workspace, count, max_records);
  if (status != TC_FFI_OK)
    return status;
  ccl_index* index = workspace->data;
  index->source = source;
  index->context = context;
  const TC_TWIC_CCL_source input = {index, count, indexed_key};
  const TC_result result = TC_TWIC_CCL_index_prepare(&input, max_records, &index->native);
  index->source = NULL;
  index->context = NULL;
  return complete_index(workspace, result);
#else
  (void)workspace;
  (void)count;
  (void)max_records;
  (void)source;
  (void)context;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_index_from_memory(const TC_FFI_workspace* workspace,
                                                      TC_FFI_bytes image, size_t max_records)
{
#if TC_CCL_SELECTED(INDEX_MEMORY)
  if (!ffi_workspace_disjoint(workspace, image.data, image.length))
    return TC_FFI_ARGUMENT;
  if (image.length % TC_TWIC_CCL_FASCN_BYTES)
    return TC_FFI_INVALID;
  const int32_t status =
      reserve_index(workspace, image.length / TC_TWIC_CCL_FASCN_BYTES, max_records);
  if (status != TC_FFI_OK)
    return status;
  ccl_index* index = workspace->data;
  memcpy((uint8_t*)(index + 1), image.data, image.length);
  return complete_index(workspace,
                        TC_TWIC_CCL_index_from_memory(&index->image, max_records, &index->native));
#else
  (void)workspace;
  (void)image;
  (void)max_records;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_index_contains(const TC_FFI_workspace* workspace,
                                                   TC_FFI_bytes fascn, size_t max_reads,
                                                   uint32_t* listed)
{
#if TC_CCL_HAS_INDEX
  if (!ffi_workspace_valid(workspace, offsetof(aligned_index, value)) ||
      workspace->capacity < sizeof(ccl_index) || !ffi_query_disjoint(workspace, fascn, listed))
    return TC_FFI_ARGUMENT;
  const ccl_index* index = workspace->data;
  if (index->address != index || index->image.length > workspace->capacity - sizeof *index)
    return TC_FFI_ARGUMENT;
  int found;
  const TC_result result =
      TC_TWIC_CCL_index_contains(&index->native, ffi_bytes(fascn), max_reads, &found);
  if (result == TC_TWIC_CCL_OK)
    *listed = (uint32_t)found;
  return ffi_result(result);
#else
  (void)workspace;
  (void)fascn;
  (void)max_reads;
  (void)listed;
  return TC_FFI_UNSUPPORTED;
#endif
}
