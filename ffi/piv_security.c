/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/piv_security.h>
#include "internal_ffi.h"

#if TC_PIV_ENABLE_SECURITY
static int32_t read_security(TC_bytes input, uint32_t wrapped, TC_bytes output,
                             TC_PIV_security_object* object)
{
  if (wrapped > 1 || !tc_internal_writes_disjoint(&output, 1, &input, 1))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_PIV_security_read(
      input, wrapped ? TC_PIV_SECURITY_CONTAINER : TC_PIV_SECURITY_CONTENTS, object));
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_security_read(const uint8_t* input, size_t length, uint32_t wrapped,
                                             size_t* layout, size_t capacity)
{
#if TC_PIV_ENABLE_SECURITY
  TC_PIV_security_object object;
  if (capacity < 5)
    return TC_FFI_LIMIT;
  int32_t status = read_security((TC_bytes){input, length}, wrapped,
                                 (TC_bytes){(const uint8_t*)layout, 5 * sizeof *layout}, &object);
  if (status == TC_FFI_OK) {
    layout[0] = (size_t)(object.mapping.data - input);
    layout[1] = object.mapping.length;
    layout[2] = (size_t)(object.cms.data - input);
    layout[3] = object.cms.length;
    layout[4] = object.groups;
  }
  return status;
#else
  (void)input;
  (void)length;
  (void)wrapped;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_security_group_find(const uint8_t* input, size_t length,
                                                   uint32_t wrapped, uint32_t container,
                                                   uint32_t* group)
{
#if TC_ENABLE_PIV_OBJECTS && TC_PIV_ENABLE_SECURITY
  TC_PIV_security_object object;
  unsigned number;
  if (container > UINT16_MAX)
    return TC_FFI_ARGUMENT;
  int32_t status = read_security((TC_bytes){input, length}, wrapped,
                                 (TC_bytes){(const uint8_t*)group, sizeof *group}, &object);
  if (status != TC_FFI_OK)
    return status;
  status = ffi_result(TC_PIV_security_group_find(&object, (uint16_t)container, &number));
  if (status == TC_FFI_OK)
    *group = number;
  return status;
#else
  (void)input;
  (void)length;
  (void)wrapped;
  (void)container;
  (void)group;
  return TC_FFI_UNSUPPORTED;
#endif
}
