/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_MAC_INTERNAL_H_
#define TC_FFI_MAC_INTERNAL_H_
#include <tiny_crypto/ffi.h>
#include "kmac_internal.h"

static inline int ffi_kmac_tag_valid(uint32_t policy, const uint8_t* tag, size_t length)
{
  return policy <= TC_FFI_MAC_SHORT && tc_kmac_span(tag, length) &&
         tc_kmac_tag_length_allowed(length, policy == TC_FFI_MAC_SHORT);
}
#endif
