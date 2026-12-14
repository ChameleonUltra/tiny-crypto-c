/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "parse_internal.h"
#include <tiny_crypto/x509.h>

#define LIST_READERS                                                                               \
  (TC_X509_NAME_SELECTED(DISTINGUISHED_READ) || TC_X509_NAME_SELECTED(GENERAL_READ) ||             \
   TC_X509_NAME_SELECTED(GENERAL_CONTENTS_READ) || TC_X509_NAME_SELECTED(SUBTREE_READ) ||          \
   TC_X509_EXT_SELECTED(ITERATE) || TC_X509_EXT_SELECTED(POLICIES) ||                              \
   TC_X509_EXT_SELECTED(POLICY_QUALIFIERS) || TC_X509_EXT_SELECTED(POLICY_MAPPINGS))

#if LIST_READERS
typedef union {
  TC_TLV_reader sequence;
  TC_X509_policy_reader policies;
  TC_X509_general_names_reader names;
  TC_X509_general_subtrees_reader subtrees;
} list_reader;

static TC_TLV_result list_init(list_reader* reader, uint32_t kind, TC_bytes input,
                               const TC_TLV_limits* limits, TC_TLV_frames frames, TC_bytes* seen,
                               size_t slots)
{
  (void)frames;
  (void)seen;
  (void)slots;
  switch (kind) {
#if TC_X509_NAME_SELECTED(DISTINGUISHED_READ)
  case TC_FFI_X509_LIST_RDNS:
    return TC_X509_name_init(&reader->sequence, input, limits);
  case TC_FFI_X509_LIST_ATTRIBUTES:
    return TC_X509_rdn_attributes_init(&reader->sequence, input, limits);
#endif
#if TC_X509_EXT_SELECTED(ITERATE)
  case TC_FFI_X509_LIST_EXTENSIONS:
    return TC_X509_extensions_init(&reader->sequence, input, limits);
#endif
#if TC_X509_EXT_SELECTED(POLICIES)
  case TC_FFI_X509_LIST_POLICIES:
    return TC_X509_policies_init(&reader->policies, input, limits, seen, slots);
#endif
#if TC_X509_EXT_SELECTED(POLICY_QUALIFIERS)
  case TC_FFI_X509_LIST_QUALIFIERS:
    return TC_X509_policy_qualifiers_init(&reader->sequence, input, limits);
#endif
#if TC_X509_EXT_SELECTED(POLICY_MAPPINGS)
  case TC_FFI_X509_LIST_MAPPINGS:
    return TC_X509_policy_mappings_init(&reader->sequence, input, limits);
#endif
#if TC_X509_NAME_SELECTED(GENERAL_READ)
  case TC_FFI_X509_LIST_GENERAL_NAMES:
    return TC_X509_general_names_init(&reader->names, input, limits, frames);
#endif
#if TC_X509_NAME_SELECTED(GENERAL_CONTENTS_READ)
  case TC_FFI_X509_LIST_GENERAL_NAMES_CONTENTS:
    return TC_X509_general_names_contents_init(&reader->names, input, limits, frames);
#endif
#if TC_X509_NAME_SELECTED(SUBTREE_READ)
  case TC_FFI_X509_LIST_SUBTREES:
    return TC_X509_general_subtrees_init(&reader->subtrees, input, limits, frames);
#endif

  default:
    return TC_TLV_UNSUPPORTED;
  }
}

static TC_TLV_result list_next(list_reader* reader, uint32_t kind, const uint8_t* base, size_t* row)
{
  switch (kind) {
#if TC_X509_NAME_SELECTED(DISTINGUISHED_READ)
  case TC_FFI_X509_LIST_RDNS: {
    TC_bytes value;
    TC_TLV_result result = TC_X509_rdn_next(&reader->sequence, &value);
    if (result == TC_TLV_OK) {
      ffi_fields(base, &value, 1, row);
    }
    return result;
  }
  case TC_FFI_X509_LIST_ATTRIBUTES: {
    TC_X509_name_attribute value;
    TC_TLV_result result = TC_X509_attribute_next(&reader->sequence, &value);
    if (result == TC_TLV_OK) {
      const TC_bytes fields[] = {value.encoded, value.oid, value.value};
      ffi_fields(base, fields, sizeof fields / sizeof fields[0], row);
    }
    return result;
  }
#endif
#if TC_X509_EXT_SELECTED(ITERATE)
  case TC_FFI_X509_LIST_EXTENSIONS: {
    TC_X509_extension value;
    TC_TLV_result result = TC_X509_extension_next(&reader->sequence, &value);
    if (result == TC_TLV_OK) {
      const TC_bytes fields[] = {value.oid, value.value};
      ffi_fields(base, fields, sizeof fields / sizeof fields[0], row);
      row[4] = (size_t)value.critical;
    }
    return result;
  }
#endif
#if TC_X509_EXT_SELECTED(POLICIES)
  case TC_FFI_X509_LIST_POLICIES: {
    TC_X509_policy value;
    TC_TLV_result result = TC_X509_policy_next(&reader->policies, &value);
    if (result == TC_TLV_OK) {
      const TC_bytes fields[] = {value.oid, value.qualifiers};
      ffi_fields(base, fields, sizeof fields / sizeof fields[0], row);
    }
    return result;
  }
#endif
#if TC_X509_EXT_SELECTED(POLICY_QUALIFIERS)
  case TC_FFI_X509_LIST_QUALIFIERS: {
    TC_X509_policy_qualifier value;
    TC_TLV_result result = TC_X509_policy_qualifier_next(&reader->sequence, &value);
    if (result == TC_TLV_OK) {
      const TC_bytes fields[] = {value.oid, value.value};
      ffi_fields(base, fields, sizeof fields / sizeof fields[0], row);
    }
    return result;
  }
#endif
#if TC_X509_EXT_SELECTED(POLICY_MAPPINGS)
  case TC_FFI_X509_LIST_MAPPINGS: {
    TC_X509_policy_mapping value;
    TC_TLV_result result = TC_X509_policy_mapping_next(&reader->sequence, &value);
    if (result == TC_TLV_OK) {
      const TC_bytes fields[] = {value.issuer_policy, value.subject_policy};
      ffi_fields(base, fields, sizeof fields / sizeof fields[0], row);
    }
    return result;
  }
#endif
#if TC_X509_NAME_SELECTED(GENERAL_READ) || TC_X509_NAME_SELECTED(GENERAL_CONTENTS_READ)
  case TC_FFI_X509_LIST_GENERAL_NAMES:
  case TC_FFI_X509_LIST_GENERAL_NAMES_CONTENTS: {
    TC_X509_general_name value;
    TC_TLV_result result = TC_X509_general_name_next(&reader->names, &value);
    if (result == TC_TLV_OK) {
      const TC_bytes fields[] = {value.encoded, value.value};
      ffi_fields(base, fields, sizeof fields / sizeof fields[0], row);
      row[4] = value.type;
    }
    return result;
  }
#endif
#if TC_X509_NAME_SELECTED(SUBTREE_READ)
  case TC_FFI_X509_LIST_SUBTREES: {
    TC_X509_general_subtree value;
    TC_TLV_result result = TC_X509_general_subtree_next(&reader->subtrees, &value);
    if (result == TC_TLV_OK) {
      const TC_bytes fields[] = {value.base.encoded, value.base.value};
      ffi_fields(base, fields, sizeof fields / sizeof fields[0], row);
      row[4] = value.base.type;
      row[5] = value.minimum;
      row[6] = (size_t)value.has_maximum;
      row[7] = value.maximum;
    }
    return result;
  }
#endif

  default:
    return TC_TLV_UNSUPPORTED;
  }
}

static int32_t read_rows(list_reader* reader, uint32_t kind, const uint8_t* base, size_t* layout,
                         size_t slots)
{
  size_t count = 0;
  for (;;) {
    size_t row[TC_FFI_X509_ROW_ENTRIES] = {0};
    TC_TLV_result result = list_next(reader, kind, base, row);
    if (result == TC_TLV_END) {
      layout[0] = count;
      return TC_FFI_OK;
    }
    if (result != TC_TLV_OK)
      return ffi_result(result);
    if (count == slots)
      return TC_FFI_LIMIT;
    for (size_t i = 0; i < TC_FFI_X509_ROW_ENTRIES; ++i)
      layout[1 + count * TC_FFI_X509_ROW_ENTRIES + i] = row[i];
    ++count;
  }
}
#endif

size_t TC_FFI_CALL TC_FFI_x509_list_capacity(uint32_t kind, size_t length, TC_FFI_limits limits)
{
  /* Conservative lower bounds include the tag and length of each item.
   * A policy needs a SEQUENCE and an OID. A mapping needs two OIDs. */
  static const uint8_t minimum[] = {
      [TC_FFI_X509_LIST_RDNS] = 2,          [TC_FFI_X509_LIST_ATTRIBUTES] = 7,
      [TC_FFI_X509_LIST_EXTENSIONS] = 7,    [TC_FFI_X509_LIST_POLICIES] = 5,
      [TC_FFI_X509_LIST_QUALIFIERS] = 7,    [TC_FFI_X509_LIST_MAPPINGS] = 8,
      [TC_FFI_X509_LIST_GENERAL_NAMES] = 2, [TC_FFI_X509_LIST_GENERAL_NAMES_CONTENTS] = 2,
      [TC_FFI_X509_LIST_SUBTREES] = 4,      [TC_FFI_X509_LIST_KEY_PURPOSES] = 3};
  if (length > limits.max_input || kind >= sizeof minimum || !minimum[kind])
    return 0;
  const size_t items = length / minimum[kind];
  return items < limits.max_elements ? items : limits.max_elements;
}

static int32_t read_purposes(TC_FFI_bytes encoded, TC_FFI_limits limits,
                             const TC_FFI_workspace* scratch, size_t* layout, size_t capacity)
{
#if TC_X509_EXT_SELECTED(EXTENDED_KEY_USAGE)
  int32_t status = ffi_check_layout(encoded, layout, capacity, 1);
  if (status != TC_FFI_OK)
    return status;
  const TC_TLV_limits bounds = ffi_limits(limits);
  size_t available = (capacity - 1) / 2;
  TC_bytes* oids;
  status = ffi_oid_storage(encoded, scratch, layout, capacity, &oids, &available);
  if (status != TC_FFI_OK)
    return status;
  size_t count = 0;
  status = ffi_result(
      TC_X509_extended_key_usage_read(ffi_bytes(encoded), &bounds, oids, available, &count));
  if (status != TC_FFI_OK)
    return status;
  layout[0] = count;
  ffi_fields(encoded.data, oids, count, layout + 1);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)limits;
  (void)scratch;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_list_read(uint32_t kind, TC_FFI_bytes encoded, TC_FFI_limits limits,
                                          const TC_FFI_workspace* scratch, size_t* layout,
                                          size_t capacity)
{
  if (kind == TC_FFI_X509_LIST_KEY_PURPOSES)
    return read_purposes(encoded, limits, scratch, layout, capacity);
  if (kind < TC_FFI_X509_LIST_RDNS || kind > TC_FFI_X509_LIST_SUBTREES)
    return TC_FFI_ARGUMENT;
#if LIST_READERS
  int32_t status = ffi_check_layout(encoded, layout, capacity, 1);
  if (status != TC_FFI_OK)
    return status;
  const size_t slots = (capacity - 1) / TC_FFI_X509_ROW_ENTRIES;
  size_t seen_capacity = slots;
  TC_bytes* seen = NULL;
#if TC_X509_EXT_SELECTED(POLICIES)
  if (kind == TC_FFI_X509_LIST_POLICIES) {
    status = ffi_oid_storage(encoded, scratch, layout, capacity, &seen, &seen_capacity);
    if (status != TC_FFI_OK)
      return status;
  }
#else
  (void)scratch;
#endif
  TC_TLV_frames frames = {NULL, 0};
#if TC_X509_NAME_SELECTED(GENERAL_READ) || TC_X509_NAME_SELECTED(GENERAL_CONTENTS_READ) ||         \
    TC_X509_NAME_SELECTED(SUBTREE_READ)
  TC_TLV_frame storage[TC_FFI_FRAME_COUNT];
  frames = (TC_TLV_frames){storage, TC_FFI_FRAME_COUNT};
#endif
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_bytes input = ffi_bytes(encoded);
  if (!input.length && (kind == TC_FFI_X509_LIST_EXTENSIONS || kind == TC_FFI_X509_LIST_QUALIFIERS))
    input.data = NULL;
  list_reader reader;
  status = ffi_result(list_init(&reader, kind, input, &bounds, frames, seen, seen_capacity));
  if (status != TC_FFI_OK)
    return status;
  return read_rows(&reader, kind, input.data, layout, slots);
#else
  (void)encoded;
  (void)limits;
  (void)scratch;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
