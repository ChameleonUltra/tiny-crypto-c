/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "parse_internal.h"
#include <tiny_crypto/x509.h>

int32_t TC_FFI_CALL TC_FFI_x509_basic_constraints_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                       size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(BASIC_CONSTRAINTS)
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_X509_BASIC_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_basic_constraints value = {0};
  status = ffi_result(TC_X509_basic_constraints_read(ffi_bytes(encoded), &bounds, &value));
  if (status != TC_FFI_OK)
    return status;
  layout[0] = (size_t)value.ca;
  layout[1] = (size_t)value.has_path_length;
  layout[2] = value.path_length;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_key_usage_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                               size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(KEY_USAGE)
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_X509_USAGE_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  uint16_t value = {0};
  status = ffi_result(TC_X509_key_usage_read(ffi_bytes(encoded), &bounds, &value));
  if (status != TC_FFI_OK)
    return status;
  layout[0] = value;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_subject_key_identifier_read(TC_FFI_bytes encoded,
                                                            TC_FFI_limits limits, size_t* layout,
                                                            size_t capacity)
{
#if TC_X509_EXT_SELECTED(SUBJECT_KEY_ID)
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_X509_SKI_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_bytes value = {0};
  status = ffi_result(TC_X509_subject_key_identifier_read(ffi_bytes(encoded), &bounds, &value));
  if (status != TC_FFI_OK)
    return status;
  ffi_fields(encoded.data, &value, 1, layout);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_authority_key_identifier_read(TC_FFI_bytes encoded,
                                                              TC_FFI_limits limits, size_t* layout,
                                                              size_t capacity)
{
#if TC_X509_EXT_SELECTED(AUTHORITY_KEY_ID)
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_X509_AKI_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_authority_key_identifier value = {0};
  status = ffi_result(TC_X509_authority_key_identifier_read(ffi_bytes(encoded), &bounds, &value));
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes fields[] = {value.key_identifier, value.issuer, value.serial};
  ffi_fields(encoded.data, fields, 3, layout);
  layout[6] = (size_t)value.has_key_identifier;
  layout[7] = (size_t)value.serial_negative;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_policy_constraints_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                        size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(POLICY_CONSTRAINTS)
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_X509_POLICY_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_policy_constraints value = {0};
  status = ffi_result(TC_X509_policy_constraints_read(ffi_bytes(encoded), &bounds, &value));
  if (status != TC_FFI_OK)
    return status;
  layout[0] = (size_t)value.has_require_explicit_policy;
  layout[1] = value.require_explicit_policy;
  layout[2] = (size_t)value.has_inhibit_policy_mapping;
  layout[3] = value.inhibit_policy_mapping;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_name_constraints_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                      size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(NAME_CONSTRAINTS)
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_X509_NAMES_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_name_constraints value = {0};
  status = ffi_result(TC_X509_name_constraints_read(ffi_bytes(encoded), &bounds, &value));
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes fields[] = {value.permitted, value.excluded};
  ffi_fields(encoded.data, fields, 2, layout);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
