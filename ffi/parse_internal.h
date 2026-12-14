/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_PARSE_INTERNAL_H_
#define TC_FFI_PARSE_INTERNAL_H_
#include "internal_ffi.h"
#include <tiny_crypto/tlv.h>

enum { TC_FFI_FRAME_COUNT = 32 };

static inline TC_TLV_limits ffi_limits(TC_FFI_limits limits)
{
  return (TC_TLV_limits){limits.max_input, limits.max_value, limits.max_elements, limits.max_depth};
}

static inline int32_t ffi_check_layout(TC_FFI_bytes input, size_t* layout, size_t capacity,
                                       size_t required)
{
  if (capacity < required)
    return TC_FFI_LIMIT;
  if (!layout || capacity > SIZE_MAX / sizeof *layout || (!input.data && input.length))
    return TC_FFI_ARGUMENT;
  const TC_bytes bytes = ffi_bytes(input);
  const TC_bytes output = {(const uint8_t*)layout, capacity * sizeof *layout};
  return tc_internal_writes_disjoint(&output, 1, &bytes, 1) ? TC_FFI_OK : TC_FFI_ARGUMENT;
}

/* EKU and policy lists each need one temporary span per OID. Check the
 * full scratch allocation against the input and the validated layout. */
static inline int32_t ffi_oid_storage(TC_FFI_bytes encoded, const TC_FFI_workspace* scratch,
                                      size_t* layout, size_t capacity, TC_bytes** oids,
                                      size_t* slots)
{
  typedef struct {
    char prefix;
    TC_bytes slot;
  } aligned_slot;
  if (!scratch)
    return TC_FFI_ARGUMENT;
  size_t available = *slots;
  if (scratch->capacity < sizeof(TC_bytes))
    available = 0;
  else {
    if (!ffi_workspace_valid(scratch, offsetof(aligned_slot, slot)) ||
        !ffi_workspace_disjoint(scratch, encoded.data, encoded.length) ||
        !ffi_workspace_disjoint(scratch, layout, capacity * sizeof *layout))
      return TC_FFI_ARGUMENT;
    size_t fit = scratch->capacity / sizeof(TC_bytes);
    if (fit < available)
      available = fit;
  }
  *oids = available ? scratch->data : NULL;
  *slots = available;
  return TC_FFI_OK;
}

/* Offsets survive managed buffer relocation. A present empty field retains
 * its offset. SIZE_MAX denotes an absent field. */
static inline void ffi_fields(const uint8_t* base, const TC_bytes* fields, size_t count,
                              size_t* layout)
{
  for (size_t i = 0; i < count; ++i) {
    layout[2 * i] = fields[i].data ? (size_t)(fields[i].data - base) : SIZE_MAX;
    layout[2 * i + 1] = fields[i].length;
  }
}
#endif
