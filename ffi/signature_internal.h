/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_SIGNATURE_INTERNAL_H_
#define TC_FFI_SIGNATURE_INTERNAL_H_
#include <tiny_crypto/x509_crypto.h>

typedef struct {
  TC_ECDSA_workspace ec;
  TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(TC_RSA_MAX_MODULUS_BITS)];
  TC_RSA_workspace rsa;
  TC_X509_native_workspace native;
} signature_scratch;

static inline TC_X509_signature_provider signature_provider(signature_scratch* scratch)
{
  scratch->rsa = (TC_RSA_workspace){scratch->words, sizeof scratch->words / sizeof *scratch->words};
  scratch->native = (TC_X509_native_workspace){&scratch->ec, &scratch->rsa,
                                               TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK};
  return TC_X509_native_provider(&scratch->native);
}
#endif
