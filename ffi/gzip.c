/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/gzip.h>
#include "internal_ffi.h"

typedef char
    ffi_gzip_constants[(int)TC_GZIP_CODE_BITS == (int)TC_FFI_GZIP_CODE_BITS &&
                               (int)TC_GZIP_LITERAL_CODES == (int)TC_FFI_GZIP_LITERAL_CODES &&
                               (int)TC_GZIP_DISTANCE_CODES == (int)TC_FFI_GZIP_DISTANCE_CODES
                           ? 1
                           : -1];

int32_t TC_FFI_CALL TC_FFI_gzip_decode(TC_FFI_bytes input, size_t* work, TC_FFI_workspace output,
                                       size_t* written)
{
#if TC_ENABLE_GZIP
  TC_GZIP_workspace scratch;
  return ffi_result(TC_GZIP_decode(ffi_bytes(input), &scratch, work, ffi_buffer(output), written));
#else
  (void)input;
  (void)work;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}
