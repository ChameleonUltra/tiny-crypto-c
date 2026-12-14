/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "parse_internal.h"
#include "lds_internal.h"

#define LDS_PUBLIC(op) (TC_LDS_PUBLIC_ENABLED && (TC_LDS_OPERATIONS & TC_LDS_OP_##op))
#define LDS_CHECK (TC_LDS_PUBLIC_ENABLED && TC_LDS_HASH_CHECK_ALGORITHMS)

int32_t TC_FFI_CALL TC_FFI_lds_read(const uint8_t* input, size_t length, uint32_t content,
                                    TC_FFI_limits limits, size_t* work, uint8_t* joined,
                                    size_t capacity, size_t* layout, size_t entries)
{
#if LDS_PUBLIC(READ) || LDS_PUBLIC(CONTENT)
  if (content > 1)
    return TC_FFI_ARGUMENT;
  if ((content && !LDS_PUBLIC(CONTENT)) || (!content && !LDS_PUBLIC(READ)))
    return TC_FFI_UNSUPPORTED;
  if (entries < TC_FFI_LDS_LAYOUT)
    return TC_FFI_LIMIT;
  const TC_bytes data = {input, length};
  const TC_bytes outputs[] = {{(const uint8_t*)layout, TC_FFI_LDS_LAYOUT * sizeof *layout},
                              {(const uint8_t*)work, sizeof *work},
                              {joined, capacity}};
  if (!tc_internal_writes_disjoint(outputs, 3, &data, 1))
    return TC_FFI_ARGUMENT;
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_frames storage = {frames, TC_FFI_FRAME_COUNT};
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_LDS_security_object object = {0};
  TC_TLV_result result = TC_TLV_UNSUPPORTED;
#if LDS_PUBLIC(CONTENT)
  if (content)
    result =
        TC_LDS_read_content(data, &bounds, storage, work, (TC_buffer){joined, capacity}, &object);
#endif
#if LDS_PUBLIC(READ)
  if (!content)
    result = TC_LDS_read(data, &bounds, storage, work, &object);
#endif
  if (result != TC_TLV_OK)
    return ffi_result(result);
  const uint8_t* der = object.encoded.data;
  layout[0] = capacity && der == joined;
  layout[1] = layout[0] ? 0 : (size_t)(der - input);
  layout[2] = object.encoded.length;
  layout[3] = (size_t)(object.hashes.data - der);
  layout[4] = object.hashes.length;
  layout[5] = object.version ? (size_t)(object.lds_version.data - der) : 0;
  layout[6] = object.version ? (size_t)(object.unicode_version.data - der) : 0;
  layout[7] = object.hash;
  layout[8] = object.groups;
  layout[9] = object.version;
  return TC_FFI_OK;
#else
  (void)input;
  (void)length;
  (void)content;
  (void)limits;
  (void)work;
  (void)joined;
  (void)capacity;
  (void)layout;
  (void)entries;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_lds_hash_find(const uint8_t* der, size_t length, uint32_t group,
                                         TC_FFI_limits limits, size_t* work, size_t* range,
                                         size_t entries)
{
#if LDS_PUBLIC(HASH_FIND)
  const TC_bytes data = {der, length};
  const TC_bytes outputs[] = {{(const uint8_t*)range, 2 * sizeof *range},
                              {(const uint8_t*)work, sizeof *work}};
  if (entries < 2)
    return TC_FFI_LIMIT;
  if (!group || group > TC_LDS_MAX_GROUPS || !tc_internal_writes_disjoint(outputs, 2, &data, 1))
    return TC_FFI_ARGUMENT;
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_frames storage = {frames, TC_FFI_FRAME_COUNT};
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_LDS_security_object object = {0};
  TC_bytes digest;
  TC_TLV_result result = tc_lds_read(data, &bounds, storage, work, &object);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  result = TC_LDS_hash_find(&object, group, &bounds, storage, work, &digest);
  if (result == TC_TLV_OK) {
    range[0] = (size_t)(digest.data - der);
    range[1] = digest.length;
  }
  return ffi_result(result);
#else
  (void)der;
  (void)length;
  (void)group;
  (void)limits;
  (void)work;
  (void)range;
  (void)entries;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_lds_hash_check(const uint8_t* der, size_t length, uint32_t group,
                                          const TC_FFI_bytes* parts, size_t count,
                                          TC_FFI_limits limits, size_t* work, uint32_t* matched)
{
#if LDS_CHECK
  if (count > TC_FFI_LDS_MAX_PARTS || count > limits.max_elements)
    return TC_FFI_LIMIT;
  const TC_bytes inputs[] = {{der, length}, {(const uint8_t*)parts, count * sizeof *parts}};
  const TC_bytes outputs[] = {{(const uint8_t*)matched, sizeof *matched},
                              {(const uint8_t*)work, sizeof *work}};
  if (!group || group > TC_LDS_MAX_GROUPS || !tc_internal_writes_disjoint(outputs, 2, inputs, 2))
    return TC_FFI_ARGUMENT;
  /* Reading the DER consumes work before the native hash check sees parts. */
  TC_bytes native[TC_FFI_LDS_MAX_PARTS];
  for (size_t i = 0; i < count; ++i)
    native[i] = (TC_bytes){parts[i].data, parts[i].length};
  if (!tc_internal_writes_disjoint(outputs, 2, native, count))
    return TC_FFI_ARGUMENT;
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_frames storage = {frames, TC_FFI_FRAME_COUNT};
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_LDS_security_object object = {0};
  int equal;
  TC_TLV_result result = tc_lds_read(inputs[0], &bounds, storage, work, &object);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  result = TC_LDS_hash_check(&object, group, native, count, &bounds, storage, work, &equal);
  if (result == TC_TLV_OK)
    *matched = (uint32_t)equal;
  return ffi_result(result);
#else
  (void)der;
  (void)length;
  (void)group;
  (void)parts;
  (void)count;
  (void)limits;
  (void)work;
  (void)matched;
  return TC_FFI_UNSUPPORTED;
#endif
}
