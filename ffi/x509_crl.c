/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"
#include <tiny_crypto/x509_crl.h>

int32_t TC_FFI_CALL TC_FFI_x509_crl_read(TC_FFI_bytes encoded, TC_FFI_limits limits, size_t* work,
                                         size_t* layout, size_t capacity)
{
#if TC_ENABLE_X509_CRL_READ || TC_ENABLE_X509_REVOCATION
  int32_t status =
      ffi_x509_reader_storage(encoded, work, layout, capacity, TC_FFI_X509_CRL_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_X509_crl crl = {0};
  status = ffi_result(TC_X509_crl_read(ffi_bytes(encoded), &bounds,
                                       (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT}, work, &crl));
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes fields[] = {crl.tbs,
                             crl.issuer,
                             crl.signature,
                             crl.revoked,
                             crl.extensions,
                             crl.signature_algorithm.oid,
                             crl.signature_algorithm.parameters};
  ffi_fields(encoded.data, fields, 7, layout);
  ffi_write_time(layout + 14, &crl.this_update);
  ffi_write_time(layout + 20, &crl.next_update);
  layout[26] = crl.version;
  layout[27] = crl.has_next_update;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_crl_extensions_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                    size_t* work, size_t* layout, size_t capacity)
{
#if TC_ENABLE_X509_CRL_EXTENSIONS || TC_ENABLE_X509_REVOCATION
  int32_t status =
      ffi_x509_reader_storage(encoded, work, layout, capacity, TC_FFI_X509_CRL_EXTENSIONS_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_bytes oids[FFI_CERTIFICATE_MAX_OIDS];
  const TC_X509_workspace scratch = {{frames, TC_FFI_FRAME_COUNT}, oids, FFI_CERTIFICATE_MAX_OIDS};
  TC_X509_crl_extensions ext = {0};
  const TC_bytes input = encoded.length ? ffi_bytes(encoded) : (TC_bytes){NULL, 0};
  status = ffi_result(TC_X509_crl_extensions_read(input, &bounds, &scratch, work, &ext));
  if (status != TC_FFI_OK)
    return status;
  const TC_X509_crl_distribution* point = &ext.distribution;
  const TC_bytes fields[] = {ext.number,
                             ext.base_number,
                             ext.distribution_encoded,
                             ext.freshest,
                             ext.issuer_alt,
                             ext.unknown_critical_oid,
                             ext.authority.key_identifier,
                             ext.authority.issuer,
                             ext.authority.serial,
                             point->name.encoded,
                             point->name.contents};
  ffi_fields(encoded.data, fields, 11, layout);
  layout[22] = ext.present;
  layout[23] = ext.critical;
  layout[24] = ext.authority.has_key_identifier;
  layout[25] = ext.authority.serial_negative;
  layout[26] = point->name.relative;
  layout[27] = point->reasons;
  layout[28] = point->has_reasons;
  layout[29] = point->user_only;
  layout[30] = point->ca_only;
  layout[31] = point->indirect;
  layout[32] = point->attribute_only;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
