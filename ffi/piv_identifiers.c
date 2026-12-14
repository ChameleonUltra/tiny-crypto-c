/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "card_internal.h"
#include "x509_internal.h"

#if TC_PIV_NEEDS_CARD_IDENTIFIERS
static void identity_fields(const uint8_t* base, const TC_PIV_card_identifiers* value,
                            size_t* layout)
{
  const TC_bytes fields[] = {value->fascn, value->fascn_oid, value->uuid_urn,
                             value->cardholder_uuid_urn};
  ffi_fields(base, fields, 4, layout);
}

static int32_t identity_storage(TC_FFI_bytes encoded, TC_FFI_bytes guid, size_t* work,
                                size_t* layout, size_t capacity, size_t required)
{
  if (capacity < required)
    return TC_FFI_LIMIT;
  if (capacity > SIZE_MAX / sizeof *layout)
    return TC_FFI_ARGUMENT;
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)layout, capacity * sizeof *layout}};
  const TC_bytes inputs[] = {ffi_bytes(encoded), ffi_bytes(guid)};
  return tc_internal_writes_disjoint(writes, 2, inputs, 2) ? TC_FFI_OK : TC_FFI_ARGUMENT;
}

static int32_t read_names(TC_FFI_bytes names, uint32_t profile, const TC_FFI_bytes* card_guid,
                          uint32_t twic_reader_policy, TC_FFI_limits limits, size_t* work,
                          size_t* layout, size_t capacity)
{
  if (profile > TC_FFI_CARD_CIV || twic_reader_policy > 1)
    return TC_FFI_ARGUMENT;
  const TC_FFI_bytes guid = card_guid ? *card_guid : (TC_FFI_bytes){0};
  const int32_t status =
      identity_storage(names, guid, work, layout, capacity, TC_FFI_PIV_IDENTIFIERS_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_TLV_frame storage[TC_FFI_FRAME_COUNT];
  const TC_TLV_frames frames = {storage, TC_FFI_FRAME_COUNT};
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_PIV_card_identifiers value = {0};
  TC_result result;
  if (twic_reader_policy) {
#if TC_PIV_NEEDS_TWIC_IDENTIFIERS
    result = card_guid ? TC_TWIC_authentication_identifiers_read(ffi_bytes(names), ffi_bytes(guid),
                                                                 &bounds, frames, work, &value)
                       : TC_TWIC_card_identifiers_read(ffi_bytes(names), ffi_card_profile(profile),
                                                       &bounds, frames, work, &value);
#else
    return TC_FFI_UNSUPPORTED;
#endif
  } else {
    result = card_guid ? TC_PIV_authentication_identifiers_read(ffi_bytes(names), ffi_bytes(guid),
                                                                &bounds, frames, work, &value)
                       : TC_PIV_card_identifiers_read(ffi_bytes(names), ffi_card_profile(profile),
                                                      &bounds, frames, work, &value);
  }
  if (result == TC_TLV_OK)
    identity_fields(names.data, &value, layout);
  return ffi_result(result);
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_card_identifiers_read(TC_FFI_bytes names, uint32_t profile,
                                                     uint32_t twic_reader_policy,
                                                     TC_FFI_limits limits, size_t* work,
                                                     size_t* layout, size_t capacity)
{
#if TC_PIV_NEEDS_CARD_IDENTIFIERS
  return read_names(names, profile, NULL, twic_reader_policy, limits, work, layout, capacity);
#else
  (void)names;
  (void)profile;
  (void)twic_reader_policy;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_authentication_identifiers_read(TC_FFI_bytes names,
                                                               TC_FFI_bytes card_guid,
                                                               uint32_t twic_reader_policy,
                                                               TC_FFI_limits limits, size_t* work,
                                                               size_t* layout, size_t capacity)
{
#if TC_PIV_NEEDS_CARD_IDENTIFIERS
  return read_names(names, TC_FFI_CARD_PIV, &card_guid, twic_reader_policy, limits, work, layout,
                    capacity);
#else
  (void)names;
  (void)card_guid;
  (void)twic_reader_policy;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_card_identifiers_match(TC_FFI_bytes certificate_fascn,
                                                      TC_FFI_bytes uuid_urn, TC_FFI_bytes fascn,
                                                      TC_FFI_bytes guid,
                                                      uint32_t twic_reader_policy, size_t* work,
                                                      uint32_t* matched)
{
#if TC_PIV_NEEDS_CARD_IDENTIFIERS
  const TC_bytes inputs[] = {ffi_bytes(certificate_fascn), ffi_bytes(uuid_urn), ffi_bytes(fascn),
                             ffi_bytes(guid)};
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)matched, sizeof *matched}};
  if (twic_reader_policy > 1 || !tc_internal_writes_disjoint(writes, 2, inputs, 4))
    return TC_FFI_ARGUMENT;
  TC_PIV_card_identifiers identifiers = {0};
  if (certificate_fascn.length)
    identifiers.fascn = inputs[0];
  if (uuid_urn.length)
    identifiers.uuid_urn = inputs[1];
  int equal;
  TC_result result;
  if (twic_reader_policy) {
#if TC_PIV_NEEDS_TWIC_IDENTIFIERS
    result = TC_TWIC_card_identifiers_match(&identifiers, inputs[2], inputs[3], work, &equal);
#else
    return TC_FFI_UNSUPPORTED;
#endif
  } else {
    result = TC_PIV_card_identifiers_match(&identifiers, inputs[2], inputs[3], work, &equal);
  }
  if (result == TC_TLV_OK)
    *matched = (uint32_t)equal;
  return ffi_result(result);
#else
  (void)certificate_fascn;
  (void)uuid_urn;
  (void)fascn;
  (void)guid;
  (void)twic_reader_policy;
  (void)work;
  (void)matched;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_certificate_identity_read(TC_FFI_bytes certificate, uint32_t profile,
                                                         uint32_t key_reference,
                                                         TC_FFI_bytes card_guid,
                                                         TC_FFI_limits limits, size_t* work,
                                                         size_t* layout, size_t capacity)
{
#if TC_ENABLE_PIV_CERTIFICATE_IDENTITY
  if (profile > TC_FFI_CARD_CIV || key_reference > UINT8_MAX)
    return TC_FFI_ARGUMENT;
  const int32_t status = identity_storage(certificate, card_guid, work, layout, capacity,
                                          TC_FFI_PIV_CERTIFICATE_IDENTITY_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  const TC_PIV_certificate_identity_request request = {ffi_bytes(certificate), ffi_bytes(card_guid),
                                                       ffi_card_profile(profile),
                                                       (uint8_t)key_reference};
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_bytes oids[FFI_CERTIFICATE_MAX_OIDS];
  const TC_X509_workspace parser = {{frames, TC_FFI_FRAME_COUNT}, oids, FFI_CERTIFICATE_MAX_OIDS};
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_PIV_certificate_identity value = {0};
  const TC_result result =
      TC_PIV_certificate_identity_read(&request, &bounds, &parser, work, &value);
  if (result == TC_TLV_OK) {
    identity_fields(certificate.data, &value.identifiers, layout);
    ffi_fields(certificate.data, &value.extended_key_usage, 1, layout + 8);
    ffi_write_time(layout + 10, &value.not_after);
    layout[16] = value.required_key_usage;
  }
  return ffi_result(result);
#else
  (void)certificate;
  (void)profile;
  (void)key_reference;
  (void)card_guid;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
