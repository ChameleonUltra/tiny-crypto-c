/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "parse_internal.h"
#include <tiny_crypto/eac_cvc.h>

#if TC_ENABLE_EAC_CVC_READ || TC_ENABLE_EAC_CVC_PUBLIC_KEY
static void key_layout(const uint8_t* base, const TC_EAC_CVC_public_key* key, size_t* layout)
{
  const TC_bytes fields[] = {key->oid, key->modulus,   key->exponent, key->p,     key->a,
                             key->b,   key->generator, key->order,    key->point, key->cofactor};
  ffi_fields(base, fields, sizeof fields / sizeof fields[0], layout);
  layout[20] = key->algorithm;
  layout[21] = key->hash_bits;
  layout[22] = (size_t)key->has_domain;
}
#endif

int32_t TC_FFI_CALL TC_FFI_eac_cvc_public_key_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                   size_t* layout, size_t capacity)
{
#if TC_ENABLE_EAC_CVC_PUBLIC_KEY
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_EAC_CVC_KEY_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_EAC_CVC_public_key key = {0};
  status = ffi_result(TC_EAC_CVC_public_key_read(ffi_bytes(encoded), &bounds, &key));
  if (status == TC_FFI_OK)
    key_layout(encoded.data, &key, layout);
  return status;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_eac_cvc_read(TC_FFI_bytes encoded, TC_FFI_limits limits, size_t* layout,
                                        size_t capacity)
{
#if TC_ENABLE_EAC_CVC_READ
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_EAC_CVC_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_EAC_CVC_workspace workspace = {{frames, TC_FFI_FRAME_COUNT}};
  TC_EAC_CVC cert = {0};
  status = ffi_result(TC_EAC_CVC_read(ffi_bytes(encoded), &bounds, &workspace, &cert));
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes fields[] = {cert.signed_data,       cert.issuer,        cert.holder,
                             cert.authorization_oid, cert.authorization, cert.extensions,
                             cert.signature};
  ffi_fields(encoded.data, fields, sizeof fields / sizeof fields[0], layout);
  layout[14] = cert.effective.year;
  layout[15] = cert.effective.month;
  layout[16] = cert.effective.day;
  layout[17] = cert.expiration.year;
  layout[18] = cert.expiration.month;
  layout[19] = cert.expiration.day;
  layout[20] = cert.role;
  layout[21] = cert.terminal_type;
  key_layout(encoded.data, &cert.public_key, layout + 22);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_eac_cvc_extensions(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                              size_t* layout, size_t capacity, size_t* count)
{
#if TC_ENABLE_EAC_CVC_EXTENSIONS
  if (capacity > SIZE_MAX / sizeof *layout)
    return TC_FFI_ARGUMENT;
  /* The native iterator represents an absent tag 65 with a null span. */
  const TC_bytes input = encoded.length ? ffi_bytes(encoded) : (TC_bytes){NULL, 0};
  const TC_bytes outputs[] = {{(const uint8_t*)count, sizeof *count},
                              {(const uint8_t*)layout, capacity * sizeof *layout}};
  if (!tc_internal_writes_disjoint(outputs, 2, &input, 1))
    return TC_FFI_ARGUMENT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_reader reader;
  TC_TLV_result result = TC_EAC_CVC_extensions_init(&reader, input, &bounds);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  size_t total = 0;
  TC_EAC_CVC_extension extension = {0};
  while ((result = TC_EAC_CVC_extension_next(&reader, &extension)) == TC_TLV_OK) {
    if (layout) {
      if (total >= capacity / TC_FFI_EAC_CVC_EXTENSION_ENTRIES)
        return TC_FFI_LIMIT;
      const TC_bytes fields[] = {extension.oid, extension.fields};
      ffi_fields(input.data, fields, 2, layout + total * TC_FFI_EAC_CVC_EXTENSION_ENTRIES);
    }
    ++total;
  }
  if (result != TC_TLV_END)
    return ffi_result(result);
  *count = total;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  (void)count;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_eac_cvc_check_encoding(uint32_t subject_algorithm, TC_FFI_bytes point,
                                                  TC_FFI_bytes prime, TC_FFI_bytes signature,
                                                  uint32_t issuer_algorithm,
                                                  TC_FFI_bytes issuer_modulus,
                                                  TC_FFI_bytes issuer_order,
                                                  TC_FFI_bytes inherited_prime)
{
#if TC_ENABLE_EAC_CVC_CHECK_ENCODING
  const TC_bytes inputs[] = {ffi_bytes(point),        ffi_bytes(prime),
                             ffi_bytes(signature),    ffi_bytes(issuer_modulus),
                             ffi_bytes(issuer_order), ffi_bytes(inherited_prime)};
  if (subject_algorithm > TC_EAC_ECDH || issuer_algorithm > TC_EAC_ECDH ||
      !tc_internal_writes_disjoint(NULL, 0, inputs, sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;
  /* Only the point, domain widths and signature participate in this check. */
  TC_EAC_CVC subject = {0};
  subject.public_key.algorithm = (TC_EAC_algorithm)subject_algorithm;
  subject.public_key.point = ffi_bytes(point);
  subject.public_key.p = ffi_bytes(prime);
  subject.public_key.has_domain = prime.length != 0;
  subject.signature = ffi_bytes(signature);
  TC_EAC_CVC_public_key issuer = {0}, inherited = {0};
  issuer.algorithm = (TC_EAC_algorithm)issuer_algorithm;
  issuer.modulus = ffi_bytes(issuer_modulus);
  issuer.order = ffi_bytes(issuer_order);
  issuer.has_domain = issuer_order.length != 0;
  inherited.algorithm = TC_EAC_ECDSA;
  inherited.p = ffi_bytes(inherited_prime);
  inherited.has_domain = inherited_prime.length != 0;
  return ffi_result(
      TC_EAC_CVC_check_encoding(&subject, &issuer, inherited.has_domain ? &inherited : NULL));
#else
  (void)subject_algorithm;
  (void)point;
  (void)prime;
  (void)signature;
  (void)issuer_algorithm;
  (void)issuer_modulus;
  (void)issuer_order;
  (void)inherited_prime;
  return TC_FFI_UNSUPPORTED;
#endif
}
