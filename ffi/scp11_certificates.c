/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/scp.h>
#include "ec_ffi_internal.h"
#include "parse_internal.h"

int32_t TC_FFI_CALL TC_FFI_scp11_implementation_parse(TC_FFI_bytes option, size_t* layout,
                                                      size_t capacity)
{
#if TC_SCP_ENABLE_11
  const int32_t storage = ffi_check_layout(option, layout, capacity, 3);
  if (storage != TC_FFI_OK)
    return storage;
  TC_SCP11_implementation implementation;
  const TC_SCP_result result = TC_SCP11_implementation_parse(ffi_bytes(option), &implementation);
  if (result == TC_SCP_OK) {
    layout[0] = implementation.variants;
    layout[1] = implementation.capabilities;
    layout[2] = implementation.mode;
  }
  return ffi_result(result);
#else
  (void)option;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_certificate_store_parse(TC_FFI_bytes encoded,
                                                         size_t max_certificates, size_t* layout,
                                                         size_t capacity)
{
#if TC_SCP_ENABLE_11
  const int32_t storage = ffi_check_layout(encoded, layout, capacity, 6);
  if (storage != TC_FFI_OK)
    return storage;
  TC_SCP11_certificate_store store;
  const TC_SCP_result result =
      TC_SCP11_certificate_store_parse(ffi_bytes(encoded), max_certificates, &store);
  if (result == TC_SCP_OK) {
    const TC_bytes fields[] = {store.intermediates, store.leaf};
    ffi_fields(encoded.data, fields, 2, layout);
    layout[4] = store.format;
    layout[5] = store.count;
  }
  return ffi_result(result);
#else
  (void)encoded;
  (void)max_certificates;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_certificate_store_chain(TC_FFI_bytes encoded, size_t* layout,
                                                         size_t capacity)
{
#if TC_SCP_ENABLE_11
  const int32_t storage = ffi_check_layout(encoded, layout, capacity, 1);
  if (storage != TC_FFI_OK)
    return storage;
  TC_bytes chain[TC_FFI_VALIDATION_MAX_CANDIDATES];
  const size_t slots = (capacity - 1) / 2;
  const size_t limit =
      slots < TC_FFI_VALIDATION_MAX_CANDIDATES ? slots : TC_FFI_VALIDATION_MAX_CANDIDATES;
  size_t count;
  const TC_SCP_result result =
      TC_SCP11_certificate_store_chain(ffi_bytes(encoded), chain, limit, &count);
  if (result == TC_SCP_OK) {
    layout[0] = count;
    ffi_fields(encoded.data, chain, count, layout + 1);
  }
  return ffi_result(result);
#else
  (void)encoded;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_gp_certificate_parse(TC_FFI_bytes encoded, size_t* layout,
                                                      size_t capacity)
{
#if TC_SCP_ENABLE_11
  const int32_t storage = ffi_check_layout(encoded, layout, capacity, 21);
  if (storage != TC_FFI_OK)
    return storage;
  TC_SCP11_gp_certificate cert;
  const TC_SCP_result result = TC_SCP11_gp_certificate_parse(ffi_bytes(encoded), &cert);
  if (result == TC_SCP_OK) {
    const TC_bytes fields[] = {
        cert.serial,          cert.issuer,         cert.subject, cert.effective_date,
        cert.expiration_date, cert.authorizations, cert.point,   cert.key_parameter_reference,
        cert.signature,       cert.signed_data};
    ffi_fields(encoded.data, fields, 10, layout);
    layout[20] = cert.usage;
  }
  return ffi_result(result);
#else
  (void)encoded;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_x509_extension_parse(TC_FFI_bytes oid, uint8_t critical,
                                                      TC_FFI_bytes value, size_t* layout,
                                                      size_t capacity)
{
#if TC_SCP_ENABLE_11
  const int32_t storage = ffi_check_layout(value, layout, capacity, 7);
  if (storage != TC_FFI_OK)
    return storage;
  if (critical > 1 ||
      !tc_internal_ranges_disjoint(oid.data, oid.length, layout, capacity * sizeof *layout))
    return TC_FFI_ARGUMENT;
  TC_SCP11_x509_extension extension;
  const TC_SCP_result result =
      TC_SCP11_x509_extension_parse(ffi_bytes(oid), critical, ffi_bytes(value), &extension);
  if (result == TC_SCP_OK) {
    const TC_bytes fields[] = {extension.authorizations.registry, extension.authorizations.system,
                               extension.subject_id};
    ffi_fields(value.data, fields, 3, layout);
    layout[6] = extension.kind;
  }
  return ffi_result(result);
#else
  (void)oid;
  (void)critical;
  (void)value;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_gp_certificate_verify_signature(TC_FFI_bytes encoded,
                                                                 uint32_t curve, uint32_t hash,
                                                                 TC_FFI_bytes issuer,
                                                                 uint32_t* work)
{
#if TC_SCP_ENABLE_11 && TC_EC_VERIFY_MASK
  const TC_bytes inputs[] = {ffi_bytes(encoded), ffi_bytes(issuer)};
  const TC_bytes counter = {(const uint8_t*)work, sizeof *work};
  if (!work || !tc_internal_writes_disjoint(&counter, 1, inputs, 2))
    return TC_FFI_ARGUMENT;
  TC_ECDSA_workspace scratch;
  TC_work_budget budget = {*work};
  const TC_SCP_result result = TC_SCP11_gp_certificate_verify_signature(
      inputs[0], ffi_ec_curve(curve), ffi_sha_algorithm(hash), inputs[1], &scratch, &budget);
  *work = budget.remaining;
  return ffi_result(result);
#else
  (void)encoded;
  (void)curve;
  (void)hash;
  (void)issuer;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_gp_store_authorize(TC_FFI_bytes encoded, size_t max_certificates,
                                                    uint32_t curve, TC_FFI_bytes identifier,
                                                    TC_FFI_bytes issuer,
                                                    TC_FFI_bytes expected_subject, uint32_t today,
                                                    uint32_t* work, size_t* layout, size_t capacity)
{
#if TC_SCP_ENABLE_11 && TC_EC_VERIFY_MASK && TC_EC_VALIDATE_MASK
  const int32_t storage = ffi_check_layout(encoded, layout, capacity, 8);
  if (storage != TC_FFI_OK)
    return storage;
  const TC_bytes inputs[] = {ffi_bytes(encoded), ffi_bytes(identifier), ffi_bytes(issuer),
                             ffi_bytes(expected_subject)};
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)layout, capacity * sizeof *layout}};
  if (!work || !tc_internal_writes_disjoint(writes, 2, inputs, 4))
    return TC_FFI_ARGUMENT;
  const TC_SCP11_gp_anchor anchor = {inputs[1], inputs[2], ffi_ec_curve(curve)};
  TC_ECDSA_workspace scratch;
  TC_work_budget budget = {*work};
  TC_SCP11_gp_certificate leaf;
  const TC_SCP_result result = TC_SCP11_gp_store_authorize(
      inputs[0], max_certificates, &anchor, inputs[3], today, &scratch, &budget, &leaf);
  *work = budget.remaining;
  if (result == TC_SCP_OK) {
    const TC_bytes fields[] = {leaf.point, leaf.subject, leaf.serial, leaf.authorizations};
    ffi_fields(encoded.data, fields, 4, layout);
  }
  return ffi_result(result);
#else
  (void)encoded;
  (void)max_certificates;
  (void)curve;
  (void)identifier;
  (void)issuer;
  (void)expected_subject;
  (void)today;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
