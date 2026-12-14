/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"
#include <tiny_crypto/x509_trust_anchor.h>

#if TC_ENABLE_TRUST_ANCHOR_FORMAT || (TC_ENABLE_X509_PUBLIC_KEY && TC_X509_PUBLIC_KEY_TYPES)
static void key_fields(const uint8_t* base, const TC_X509_public_key* key, size_t* fields,
                       size_t* metadata)
{
  const TC_bytes spans[] = {key->algorithm.oid, key->algorithm.parameters,
                            key->key,           key->modulus,
                            key->exponent,      key->curve_oid};
  ffi_fields(base, spans, 6, fields);
  metadata[0] = key->type;
  metadata[1] = key->curve;
  metadata[2] = key->bits;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_subject_public_key(TC_FFI_bytes encoded, size_t* layout,
                                                   size_t capacity)
{
#if TC_ENABLE_X509_PUBLIC_KEY && TC_X509_PUBLIC_KEY_TYPES
  int32_t status = ffi_check_layout(encoded, layout, capacity, 15);
  if (status != TC_FFI_OK)
    return status;
  TC_X509_public_key key;
  TC_result result = TC_X509_subject_public_key(ffi_bytes(encoded), &key);
  if (result == TC_RESULT_OK)
    key_fields(encoded.data, &key, layout, layout + 12);
  return ffi_result(result);
#else
  (void)encoded;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_TRUST_ANCHOR_FORMAT
static void anchor_fields(const uint8_t* base, const TC_X509_store_anchor* anchor, size_t* row)
{
  ffi_fields(base, &anchor->trust.name, 1, row);
  key_fields(base, &anchor->trust.public_key, row + 2, row + 30);
  const TC_bytes spans[] = {anchor->names.permitted, anchor->names.excluded,
                            anchor->key_id,          anchor->title,
                            anchor->title_language,  anchor->policy_set,
                            anchor->extensions,      anchor->certificate_extensions};
  ffi_fields(base, spans, 8, row + 14);
  row[33] = anchor->policy_flags;
  row[34] = anchor->usage;
  row[35] = anchor->replaced_controls;
  row[36] = anchor->path_len;
  row[37] = anchor->has_path_len;
  row[38] = anchor->x509_unusable;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_trust_anchors_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                   size_t* layout, size_t capacity, size_t* count)
{
#if TC_ENABLE_TRUST_ANCHOR_FORMAT
  const size_t width = TC_FFI_X509_TRUST_ANCHOR_ENTRIES;
  const int32_t storage = ffi_check_layout(encoded, layout, capacity, width);
  if (storage != TC_FFI_OK)
    return storage;
  if (!count || !tc_internal_ranges_disjoint(count, sizeof *count, encoded.data, encoded.length) ||
      !tc_internal_ranges_disjoint(count, sizeof *count, layout, capacity * sizeof *layout))
    return TC_FFI_ARGUMENT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_bytes oids[FFI_CERTIFICATE_MAX_OIDS];
  const TC_X509_workspace scratch = {{frames, TC_FFI_FRAME_COUNT}, oids, FFI_CERTIFICATE_MAX_OIDS};
  TC_X509_trust_anchor_reader reader;
  TC_TLV_result result =
      TC_X509_trust_anchor_list_init(&reader, ffi_bytes(encoded), &bounds, &scratch);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  size_t used = 0;
  TC_X509_store_anchor anchor;
  while ((result = TC_X509_trust_anchor_next(&reader, &anchor)) == TC_TLV_OK) {
    if (used == capacity / width)
      return TC_FFI_LIMIT;
    anchor_fields(encoded.data, &anchor, layout + used * width);
    ++used;
  }
  if (result != TC_TLV_END)
    return ffi_result(result);
  *count = used;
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
