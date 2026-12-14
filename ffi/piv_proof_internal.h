/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_PIV_PROOF_INTERNAL_H_
#define TC_FFI_PIV_PROOF_INTERNAL_H_
#include "x509_internal.h"
#include "card_internal.h"
#include <tiny_crypto/piv_key_proof.h>

static inline int ffi_piv_key_policy(const uint32_t* fields, TC_PIV_key_policy* out)
{
  if (!fields || fields[6] > TC_FFI_CARD_CIV || fields[7] > TC_PIV_RSA_PSS || fields[8] > 1 ||
      !ffi_decode_time(fields, &out->at))
    return 0;
  out->profile = ffi_card_profile(fields[6]);
  out->rsa_padding = (TC_PIV_rsa_padding)fields[7];
  out->allow_rsa1024 = (uint8_t)fields[8];
  return 1;
}
#endif
