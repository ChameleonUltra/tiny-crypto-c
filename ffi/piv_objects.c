/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"
#include <tiny_crypto/piv_discovery.h>
#include <tiny_crypto/piv_printed.h>
#include "card_internal.h"
#include <tiny_crypto/piv_catalog.h>
#include <tiny_crypto/piv_oid.h>
#include <tiny_crypto/piv_certificate.h>
#include <tiny_crypto/piv_card_objects.h>
#include "piv_application_ffi.h"

int32_t TC_FFI_CALL TC_FFI_piv_status_classify(uint16_t sw, uint32_t command, uint32_t application,
                                               size_t* layout, size_t capacity)
{
#if TC_ENABLE_PIV_COMMAND &&                                                                       \
    (TC_PIV_COMMAND_SELECTED(PIV_STATUS) || TC_PIV_COMMAND_SELECTED(TWIC_STATUS))
  if (command > TC_PIV_COMMAND_GENERAL_AUTHENTICATE || application > TC_PIV_APPLICATION_TWIC)
    return TC_FFI_ARGUMENT;
  if ((application == TC_PIV_APPLICATION_TWIC &&
       (!TC_ENABLE_TWIC || !TC_PIV_COMMAND_SELECTED(TWIC_STATUS))) ||
      (application == TC_PIV_APPLICATION_PIV && !TC_PIV_COMMAND_SELECTED(PIV_STATUS)))
    return TC_FFI_UNSUPPORTED;
  const int32_t status =
      ffi_check_layout((TC_FFI_bytes){0}, layout, capacity, TC_FFI_PIV_STATUS_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  unsigned retries = 16;
  layout[0] = TC_PIV_status_classify(sw, (TC_PIV_command)command,
                                     (TC_PIV_application_id)application, &retries);
  layout[1] = retries == 16 ? SIZE_MAX : retries;
  return TC_FFI_OK;
#else
  (void)sw;
  (void)command;
  (void)application;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_application_read(TC_FFI_bytes encoded, uint32_t application,
                                                uint32_t allow_twic_subversion, size_t* layout,
                                                size_t capacity)
{
#if TC_ENABLE_PIV_COMMAND &&                                                                       \
    (TC_PIV_COMMAND_SELECTED(PIV_APPLICATION) || TC_PIV_COMMAND_SELECTED(TWIC_APPLICATION))
  if (application < TC_PIV_APPLICATION_PIV || application > TC_PIV_APPLICATION_TWIC ||
      allow_twic_subversion > 1 ||
      (allow_twic_subversion && application != TC_PIV_APPLICATION_TWIC))
    return TC_FFI_ARGUMENT;
  if (application == TC_PIV_APPLICATION_TWIC && !TC_ENABLE_TWIC)
    return TC_FFI_UNSUPPORTED;
  const int32_t status =
      ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_APPLICATION_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_application value = {0};
  const TC_result result = TC_PIV_application_read(
      ffi_bytes(encoded), (TC_PIV_application_id)application,
      allow_twic_subversion ? TC_PIV_SELECT_TWIC_SUBVERSION_COMPATIBLE : 0, &value);
  if (result == TC_TLV_OK) {
    ffi_piv_application_layout(encoded.data, &value, layout);
  }
  return ffi_result(result);
#else
  (void)encoded;
  (void)application;
  (void)allow_twic_subversion;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_pairing_code_read(TC_FFI_bytes encoded, uint32_t wrapped,
                                                 size_t* offset, size_t capacity)
{
#if TC_PIV_ENABLE_PAIRING_CODE
  if (wrapped > 1)
    return TC_FFI_ARGUMENT;
  const int32_t status = ffi_check_layout(encoded, offset, capacity, 1);
  if (status != TC_FFI_OK)
    return status;
  TC_bytes code;
  const TC_result result = TC_PIV_pairing_code_read(
      ffi_bytes(encoded), wrapped ? TC_PIV_CONTAINER : TC_PIV_CONTENTS, &code);
  if (result == TC_TLV_OK)
    *offset = (size_t)(code.data - encoded.data);
  return ffi_result(result);
#else
  (void)encoded;
  (void)wrapped;
  (void)offset;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_oid_identify(TC_FFI_bytes oid, uint32_t profile, size_t* role)
{
#if TC_ENABLE_PIV_OIDS
  if (profile > TC_PIV_OIDS_CIV)
    return TC_FFI_ARGUMENT;
  const int32_t status = ffi_check_layout(oid, role, 1, 1);
  if (status != TC_FFI_OK)
    return status;
#if !TC_PIV_HAS_TWIC_SIGNER_OIDS
  if (profile == TC_PIV_OIDS_TWIC_COMPATIBLE)
    return TC_FFI_UNSUPPORTED;
#endif
  *role = TC_PIV_oid_identify(ffi_bytes(oid), (TC_PIV_oid_profile)profile);
  return TC_FFI_OK;
#else
  (void)oid;
  (void)profile;
  (void)role;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_civ_content_signing_policy(uint8_t* output, size_t capacity)
{
#if TC_ENABLE_PIV_OIDS
  if (!output)
    return TC_FFI_ARGUMENT;
  const TC_bytes policy = TC_PIV_civ_content_signing_policy();
  if (policy.length != TC_FFI_PIV_CIV_POLICY_BYTES)
    return TC_FFI_ERROR;
  if (capacity < policy.length)
    return TC_FFI_LIMIT;
  memcpy(output, policy.data, policy.length);
  return TC_FFI_OK;
#else
  (void)output;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_PIV_ENABLE_CERTIFICATE_READ || TC_PIV_EXPOSE_CERTIFICATE_DECODE
static int32_t certificate_args(TC_FFI_bytes container, uint32_t profile, size_t* layout,
                                size_t capacity)
{
  if (profile > TC_PIV_CERTIFICATE_SM_SIGNER)
    return TC_FFI_ARGUMENT;
  return ffi_check_layout(container, layout, capacity, TC_FFI_PIV_CERTIFICATE_ENTRIES);
}

static void certificate_layout(TC_FFI_bytes container, const TC_PIV_certificate* value,
                               const uint8_t* certificate_base, size_t* layout)
{
  const TC_bytes metadata[] = {value->intermediate_cvc, value->mscuid};
  ffi_fields(certificate_base, &value->certificate, 1, layout);
  ffi_fields(container.data, metadata, 2, layout + 2);
  layout[6] = value->compression;
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_certificate_read(TC_FFI_bytes container, uint32_t profile,
                                                size_t max_certificate_bytes, size_t* layout,
                                                size_t capacity)
{
#if TC_PIV_ENABLE_CERTIFICATE_READ
  int32_t status = certificate_args(container, profile, layout, capacity);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_certificate value = {0};
  status = ffi_result(TC_PIV_certificate_read(
      ffi_bytes(container), (TC_PIV_certificate_profile)profile, max_certificate_bytes, &value));
  if (status == TC_FFI_OK)
    certificate_layout(container, &value, container.data, layout);
  return status;
#else
  (void)container;
  (void)profile;
  (void)max_certificate_bytes;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_certificate_decode(TC_FFI_bytes container, uint32_t profile,
                                                  size_t max_certificate_bytes, size_t* work,
                                                  TC_FFI_workspace der, size_t* layout,
                                                  size_t capacity)
{
#if TC_PIV_EXPOSE_CERTIFICATE_DECODE
  int32_t status = certificate_args(container, profile, layout, capacity);
  if (status != TC_FFI_OK)
    return status;
  /* The native decoder checks the remaining pairs before modifying any buffer. */
  const size_t layout_bytes = capacity * sizeof *layout;
  if (!work || !tc_internal_ranges_disjoint(layout, layout_bytes, work, sizeof *work) ||
      !tc_internal_ranges_disjoint(layout, layout_bytes, der.data, der.capacity))
    return TC_FFI_ARGUMENT;
  TC_GZIP_workspace gzip;
  TC_PIV_certificate value = {0};
  status = ffi_result(
      TC_PIV_certificate_decode(ffi_bytes(container), (TC_PIV_certificate_profile)profile,
                                max_certificate_bytes, &gzip, work, ffi_buffer(der), &value));
  if (status == TC_FFI_OK) {
    const uint8_t* base = value.compression == TC_PIV_CERTIFICATE_GZIP ? der.data : container.data;
    certificate_layout(container, &value, base, layout);
  }
  return status;
#else
  (void)container;
  (void)profile;
  (void)max_certificate_bytes;
  (void)work;
  (void)der;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_PIV_HAS_CATALOG
static int valid_catalog(uint32_t application, uint32_t profile)
{
  return application <= TC_PIV_APPLICATION_TWIC && profile <= TC_FFI_CARD_CIV;
}

static int32_t catalog_row(const TC_PIV_object_info* info, size_t* layout)
{
  if (!info)
    return TC_FFI_END;
  layout[0] = info->tag_length;
  for (size_t i = 0; i < 3; ++i)
    layout[i + 1] = info->tag[i];
  layout[4] = info->kind;
  layout[5] = info->contact;
  layout[6] = info->contactless;
  layout[7] = info->requirement;
  layout[8] = info->key_reference;
  layout[9] = info->flags;
  layout[10] = info->container;
  layout[11] = info->minimum_capacity;
  return TC_FFI_OK;
}
#endif

size_t TC_FFI_CALL TC_FFI_piv_catalog_count(uint32_t application, uint32_t profile)
{
#if TC_PIV_HAS_CATALOG
  if (!valid_catalog(application, profile))
    return 0;
  return TC_PIV_catalog_count((TC_PIV_application_id)application, ffi_card_profile(profile));
#else
  (void)application;
  (void)profile;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_catalog_at(uint32_t application, uint32_t profile, size_t index,
                                          size_t* layout, size_t capacity)
{
#if TC_PIV_HAS_CATALOG
  if (!valid_catalog(application, profile))
    return TC_FFI_ARGUMENT;
  int32_t status =
      ffi_check_layout((TC_FFI_bytes){NULL, 0}, layout, capacity, TC_FFI_PIV_CATALOG_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  return catalog_row(
      TC_PIV_catalog_at((TC_PIV_application_id)application, ffi_card_profile(profile), index),
      layout);
#else
  (void)application;
  (void)profile;
  (void)index;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_catalog_find(uint32_t application, uint32_t profile,
                                            TC_FFI_bytes tag, size_t* layout, size_t capacity)
{
#if TC_PIV_HAS_CATALOG
  if (!valid_catalog(application, profile))
    return TC_FFI_ARGUMENT;
  int32_t status = ffi_check_layout(tag, layout, capacity, TC_FFI_PIV_CATALOG_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  return catalog_row(TC_PIV_catalog_find((TC_PIV_application_id)application,
                                         ffi_card_profile(profile), ffi_bytes(tag)),
                     layout);
#else
  (void)application;
  (void)profile;
  (void)tag;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_ccc_read(TC_FFI_bytes encoded, uint32_t wrapped, size_t* layout,
                                        size_t capacity)
{
#if TC_PIV_ENABLE_CCC
  if (wrapped > 1)
    return TC_FFI_ARGUMENT;
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_CCC_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_CCC value = {0};
  status = ffi_result(
      TC_PIV_CCC_read(ffi_bytes(encoded), wrapped ? TC_PIV_CONTAINER : TC_PIV_CONTENTS, &value));
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes fields[] = {value.card_identifier, value.card_url, value.access_control_rules};
  ffi_fields(encoded.data, fields, 3, layout);
  layout[6] = (size_t)value.container_version;
  layout[7] = (size_t)value.grammar_version;
  layout[8] = (size_t)value.pkcs15;
  layout[9] = value.data_model;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)wrapped;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_key_history_read(TC_FFI_bytes encoded, uint32_t wrapped,
                                                size_t* layout, size_t capacity)
{
#if TC_PIV_ENABLE_KEY_HISTORY
  if (wrapped > 1)
    return TC_FFI_ARGUMENT;
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_KEY_HISTORY_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_key_history value = {0};
  status = ffi_result(TC_PIV_key_history_read(
      ffi_bytes(encoded), wrapped ? TC_PIV_CONTAINER : TC_PIV_CONTENTS, &value));
  if (status != TC_FFI_OK)
    return status;
  layout[0] = value.on_card;
  layout[1] = value.off_card;
  ffi_fields(encoded.data, &value.url, 1, layout + 2);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)wrapped;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_bit_group_read(TC_FFI_bytes encoded, size_t* layout, size_t capacity)
{
#if TC_PIV_ENABLE_BIT_GROUP
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_BIT_GROUP_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_bit_group value = {0};
  status = ffi_result(TC_PIV_bit_group_read(ffi_bytes(encoded), &value));
  if (status != TC_FFI_OK)
    return status;
  layout[0] = value.fingers;
  ffi_fields(encoded.data, value.templates, 2, layout + 1);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_discovery_read(TC_FFI_bytes encoded, uint32_t twic, size_t* layout,
                                              size_t capacity)
{
#if TC_PIV_EXPOSE_DISCOVERY
  if (twic > 1)
    return TC_FFI_ARGUMENT;
  if (twic ? !TC_PIV_NEEDS_DISCOVERY_TWIC : !TC_PIV_ENABLE_DISCOVERY)
    return TC_FFI_UNSUPPORTED;
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_DISCOVERY_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_discovery value = {0};
  status = ffi_result(TC_PIV_discovery_read(
      ffi_bytes(encoded), twic ? TC_PIV_DISCOVERY_TWIC : TC_PIV_DISCOVERY_PIV, &value));
  if (status != TC_FFI_OK)
    return status;
  ffi_fields(encoded.data, &value.aid, 1, layout);
  layout[2] = value.policy;
  layout[3] = value.preference;
#if TC_PIV_ENABLE_DISCOVERY_PIN_REFERENCE
  layout[4] = TC_PIV_discovery_pin_reference(&value);
#else
  layout[4] = SIZE_MAX;
#endif
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)twic;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_printed_read(TC_FFI_bytes encoded, uint32_t wrapped, uint32_t twic,
                                            size_t* layout, size_t capacity)
{
#if TC_PIV_EXPOSE_PRINTED
  if (twic > 1 || wrapped > 1)
    return TC_FFI_ARGUMENT;
  if (twic ? !TC_PIV_NEEDS_TWIC_PRINTED : !TC_PIV_ENABLE_PRINTED)
    return TC_FFI_UNSUPPORTED;
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_PRINTED_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_printed value = {0};
  status = ffi_result(TC_PIV_printed_read(
      ffi_bytes(encoded), wrapped ? TC_PIV_PRINTED_CONTAINER : TC_PIV_PRINTED_CONTENTS,
      twic ? TC_PIV_PRINTED_PROFILE_TWIC : TC_PIV_PRINTED_PROFILE_PIV, &value));
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes fields[] = {value.name,
                             value.employee_affiliation,
                             value.expiration_text,
                             value.card_serial_number,
                             value.issuer_identification,
                             value.organization_1,
                             value.organization_2};
  ffi_fields(encoded.data, fields, sizeof fields / sizeof fields[0], layout);
  layout[14] = value.expiration.year;
  layout[15] = value.expiration.month;
  layout[16] = value.expiration.day;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)wrapped;
  (void)twic;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_printed_expiration_check(uint32_t expiration,
                                                        TC_FFI_bytes chuid_expiration,
                                                        const uint32_t* at, size_t field_count,
                                                        int32_t* valid)
{
#if TC_PIV_HAS_PRINTED_EXPIRATION
  const TC_bytes inputs[] = {ffi_bytes(chuid_expiration), ffi_time_fields(at)};
  const TC_bytes output = {(const uint8_t*)valid, sizeof *valid};
  if (field_count != TC_FFI_X509_TIME_FIELDS || !tc_internal_writes_disjoint(&output, 1, inputs, 2))
    return TC_FFI_ARGUMENT;
  const uint32_t date[] = {expiration / 10000, expiration / 100 % 100, expiration % 100, 0, 0, 0};
  TC_PIV_printed printed = {0};
  TC_X509_time now;
  if (!ffi_decode_time(date, &printed.expiration) || !ffi_decode_time(at, &now))
    return TC_FFI_INVALID;
  int matches;
  TC_TLV_result result = TC_PIV_printed_expiration_check(&printed, inputs[0], &now, &matches);
  if (result == TC_TLV_OK)
    *valid = matches;
  return ffi_result(result);
#else
  (void)expiration;
  (void)chuid_expiration;
  (void)at;
  (void)field_count;
  (void)valid;
  return TC_FFI_UNSUPPORTED;
#endif
}
