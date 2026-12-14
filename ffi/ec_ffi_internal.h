/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_EC_FFI_INTERNAL_H_
#define TC_EC_FFI_INTERNAL_H_
#include <tiny_crypto/ec.h>
#include <tiny_crypto/ffi.h>

#define TC_FFI_EC_OPERATIONS                                                                       \
  (TC_EC_POINT_MASK | TC_EC_PUBLIC_MASK | TC_EC_VALIDATE_MASK | TC_EC_ECDH_MASK)

#if TC_FFI_EC_OPERATIONS || TC_SCP_ENABLE_11
typedef struct {
  char pad;
  TC_EC_workspace value;
} aligned_ec_workspace;
#endif

#if TC_EC_VERIFY_MASK || TC_FFI_EC_OPERATIONS || TC_SCP_ENABLE_11 || TC_EC_SIGN_MASK ||            \
    TC_EC_GENERATE_MASK
static inline TC_EC_curve ffi_ec_curve(uint32_t curve)
{
  switch (curve) {
  case TC_FFI_P192:
    return TC_EC_P192;
  case TC_FFI_P256:
    return TC_EC_P256;
  case TC_FFI_P384:
    return TC_EC_P384;
  case TC_FFI_P521:
    return TC_EC_P521;
  case TC_FFI_BRAINPOOL_P256:
    return TC_EC_BRAINPOOL_P256;
  case TC_FFI_BRAINPOOL_P384:
    return TC_EC_BRAINPOOL_P384;
  case TC_FFI_BRAINPOOL_P512:
    return TC_EC_BRAINPOOL_P512;
  default:
    return TC_EC_UNKNOWN;
  }
}
#endif

#endif
