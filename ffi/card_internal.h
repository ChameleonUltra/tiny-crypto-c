/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_CARD_INTERNAL_H_
#define TC_FFI_CARD_INTERNAL_H_
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/piv_card.h>

/* Callers check profile <= TC_FFI_CARD_CIV before indexing. */
static inline TC_PIV_card_profile ffi_card_profile(uint32_t profile)
{
  static const TC_PIV_card_profile profiles[] = {
      [TC_FFI_CARD_PIV] = TC_PIV_CARD,
      [TC_FFI_CARD_TWIC_LEGACY] = TC_TWIC_LEGACY_CARD,
      [TC_FFI_CARD_TWIC_NEXGEN] = TC_TWIC_NEXGEN_CARD,
      [TC_FFI_CARD_PIVI] = TC_PIVI_CARD,
      [TC_FFI_CARD_CIV] = TC_CIV_CARD,
  };
  return profiles[profile];
}
#endif
