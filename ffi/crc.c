/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/crc.h>
#include "internal_ffi.h"

int32_t TC_FFI_CALL TC_FFI_crc16_update(uint16_t* crc, const uint8_t* data, size_t length)
{
#if TC_ENABLE_CRC && TC_CRC_ENABLE_16
  return ffi_result(TC_CRC16_update(crc, (TC_bytes){data, length}));
#else
  (void)crc;
  (void)data;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_crc32_update(uint32_t* crc, const uint8_t* data, size_t length)
{
#if TC_ENABLE_CRC && TC_CRC_ENABLE_32
  return ffi_result(TC_CRC32_update(crc, (TC_bytes){data, length}));
#else
  (void)crc;
  (void)data;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}
