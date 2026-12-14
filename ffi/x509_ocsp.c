/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"
#include <tiny_crypto/x509_ocsp.h>

int32_t TC_FFI_CALL TC_FFI_x509_ocsp_request_write(uint32_t hash, TC_FFI_bytes issuer_name_hash,
                                                   TC_FFI_bytes issuer_key_hash,
                                                   TC_FFI_bytes serial, TC_FFI_bytes nonce,
                                                   TC_FFI_workspace encoded, size_t* length)
{
#if TC_ENABLE_X509_OCSP_REQUEST
  const TC_X509_ocsp_cert_id id = {ffi_sha_algorithm(hash), ffi_bytes(issuer_name_hash),
                                   ffi_bytes(issuer_key_hash), ffi_bytes(serial)};
  return ffi_result(TC_X509_ocsp_request_write(&id, ffi_bytes(nonce), ffi_buffer(encoded), length));
#else
  (void)hash;
  (void)issuer_name_hash;
  (void)issuer_key_hash;
  (void)serial;
  (void)nonce;
  (void)encoded;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_ocsp_response_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                   size_t max_responses, size_t* work,
                                                   size_t* layout, size_t capacity)
{
#if TC_ENABLE_X509_OCSP_READ
  int32_t status =
      ffi_x509_reader_storage(encoded, work, layout, capacity, TC_FFI_X509_OCSP_RESPONSE_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_X509_ocsp_response response = {0};
  status = ffi_result(TC_X509_ocsp_response_read(ffi_bytes(encoded), &bounds,
                                                 (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT},
                                                 max_responses, work, &response));
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes fields[] = {response.signed_bytes,
                             response.signature,
                             response.signature_algorithm.oid,
                             response.signature_algorithm.parameters,
                             response.responder,
                             response.responses,
                             response.certificates,
                             response.extensions};
  ffi_fields(encoded.data, fields, 8, layout);
  ffi_write_time(layout + 16, &response.produced_at);
  layout[22] = response.code;
  layout[23] = response.responder_by_key;
  layout[24] = response.response_count;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)max_responses;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
