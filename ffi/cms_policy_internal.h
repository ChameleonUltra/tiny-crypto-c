/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_CMS_POLICY_INTERNAL_H_
#define TC_FFI_CMS_POLICY_INTERNAL_H_
#include <tiny_crypto/cms.h>
#include <tiny_crypto/ffi.h>
static inline int ffi_cms_attributes(uint32_t encoding, uint32_t oids, uint32_t other,
                                     TC_CMS_verification_policy* policy)
{
  static const TC_CMS_attribute_encoding encodings[] = {
      [TC_FFI_CMS_ATTRIBUTES_DER] = TC_CMS_ATTRIBUTES_DER,
      [TC_FFI_CMS_ATTRIBUTES_BER_DEFINITE_ORDER] = TC_CMS_ATTRIBUTES_BER_DEFINITE_ORDER};
  static const TC_CMS_attribute_oids identifiers[] = {
      [TC_FFI_CMS_OIDS_CMS] = TC_CMS_ATTRIBUTE_OIDS_CMS,
      [TC_FFI_CMS_OIDS_PIV] = TC_CMS_ATTRIBUTE_OIDS_PIV,
      [TC_FFI_CMS_OIDS_PIV_TWIC] = TC_CMS_ATTRIBUTE_OIDS_PIV_TWIC};
  static const TC_CMS_other_attributes others[] = {
      [TC_FFI_CMS_OTHER_SKIP_LISTED] = TC_CMS_OTHER_ATTRIBUTES_SKIP_LISTED,
      [TC_FFI_CMS_OTHER_REJECT] = TC_CMS_OTHER_ATTRIBUTES_REJECT,
      [TC_FFI_CMS_OTHER_SKIP_ALL] = TC_CMS_OTHER_ATTRIBUTES_SKIP_ALL};
  if (encoding >= sizeof encodings / sizeof *encodings ||
      oids >= sizeof identifiers / sizeof *identifiers || other >= sizeof others / sizeof *others)
    return 0;
  policy->attributes = encodings[encoding];
  policy->attribute_oids = identifiers[oids];
  policy->other_attributes = others[other];
  return 1;
}
#endif
