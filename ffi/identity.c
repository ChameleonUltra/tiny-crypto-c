/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aamva.h>
#include <tiny_crypto/fascn.h>
#include <tiny_crypto/piv_chuid.h>
#include <tiny_crypto/twic_tpk.h>
#include <tiny_crypto/twic_uuid.h>
#include <string.h>
#include "parse_internal.h"

#if TC_ENABLE_AAMVA && (TC_FORMAT_SELECTED(AAMVA_SUBFILE) || TC_FORMAT_SELECTED(AAMVA_FIELD))
typedef TC_TLV_result (*aamva_lookup)(TC_bytes, const char*, TC_bytes*);

static int32_t aamva_find(aamva_lookup lookup, size_t width, TC_FFI_bytes input, TC_FFI_bytes code,
                          size_t* offset, size_t* length)
{
  const TC_bytes sources[] = {ffi_bytes(input), ffi_bytes(code)};
  const TC_bytes outputs[] = {{(const uint8_t*)offset, sizeof *offset},
                              {(const uint8_t*)length, sizeof *length}};
  if (code.length != width || !tc_internal_writes_disjoint(outputs, 2, sources, 2))
    return TC_FFI_ARGUMENT;

  TC_bytes found;
  const TC_TLV_result status = lookup(sources[0], (const char*)code.data, &found);
  if (status == TC_TLV_OK) {
    /* Both addresses belong to the validated span. Its byte count fits
     * size_t even on hosts with a narrower signed pointer difference. */
    *offset = (size_t)((uintptr_t)found.data - (uintptr_t)input.data);
    *length = found.length;
  }
  return ffi_result(status);
}
#endif

int32_t TC_FFI_CALL TC_FFI_aamva_subfile_find(TC_FFI_bytes input, TC_FFI_bytes code, size_t* offset,
                                              size_t* length)
{
#if TC_ENABLE_AAMVA && TC_FORMAT_SELECTED(AAMVA_SUBFILE)
  return aamva_find(TC_AAMVA_subfile_find, 2, input, code, offset, length);
#else
  (void)input;
  (void)code;
  (void)offset;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_aamva_field_find(TC_FFI_bytes input, TC_FFI_bytes code, size_t* offset,
                                            size_t* length)
{
#if TC_ENABLE_AAMVA && TC_FORMAT_SELECTED(AAMVA_FIELD)
  return aamva_find(TC_AAMVA_field_find, 3, input, code, offset, length);
#else
  (void)input;
  (void)code;
  (void)offset;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_FASCN
typedef char fascn_bytes_match[(int)TC_FFI_FASCN_BYTES == (int)TC_FASCN_BYTES ? 1 : -1];
typedef char fascn_field_count_matches[TC_FFI_FASCN_FIELDS == 9 ? 1 : -1];
#endif

int32_t TC_FFI_CALL TC_FFI_fascn_read(const uint8_t* input, size_t length, uint64_t* fields,
                                      size_t field_capacity)
{
#if TC_ENABLE_FASCN && TC_FORMAT_SELECTED(FASCN_READ)
  if (field_capacity < TC_FFI_FASCN_FIELDS)
    return TC_FFI_LIMIT;
  const TC_bytes wire = {input, length};
  const TC_bytes output = {(const uint8_t*)fields, TC_FFI_FASCN_FIELDS * sizeof *fields};
  if (!tc_internal_writes_disjoint(&output, 1, &wire, 1))
    return TC_FFI_ARGUMENT;
  TC_FASCN parsed;
  TC_TLV_result status = TC_FASCN_read(wire, &parsed);
  if (status == TC_TLV_OK) {
    fields[0] = parsed.agency;
    fields[1] = parsed.system;
    fields[2] = parsed.credential;
    fields[3] = parsed.series;
    fields[4] = parsed.issue;
    fields[5] = parsed.person;
    fields[6] = parsed.category;
    fields[7] = parsed.organization;
    fields[8] = parsed.association;
  }
  return ffi_result(status);
#else
  (void)input;
  (void)length;
  (void)fields;
  (void)field_capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_fascn_write(const uint64_t* fields, size_t field_count, uint8_t* output,
                                       size_t capacity)
{
#if TC_ENABLE_FASCN && TC_FORMAT_SELECTED(FASCN_WRITE)
  const TC_bytes source = {(const uint8_t*)fields, TC_FFI_FASCN_FIELDS * sizeof *fields};
  const TC_bytes wire = {output, capacity};
  if (field_count != TC_FFI_FASCN_FIELDS || !tc_internal_writes_disjoint(&wire, 1, &source, 1))
    return TC_FFI_ARGUMENT;
  /* Reject narrowing here. The native writer enforces decimal widths. */
  if (fields[0] > UINT16_MAX || fields[1] > UINT16_MAX || fields[2] > UINT32_MAX ||
      fields[3] > UINT8_MAX || fields[4] > UINT8_MAX || fields[6] > UINT8_MAX ||
      fields[7] > UINT16_MAX || fields[8] > UINT8_MAX)
    return TC_FFI_ARGUMENT;
  const TC_FASCN value = {.agency = (uint16_t)fields[0],
                          .system = (uint16_t)fields[1],
                          .credential = (uint32_t)fields[2],
                          .series = (uint8_t)fields[3],
                          .issue = (uint8_t)fields[4],
                          .person = fields[5],
                          .category = (uint8_t)fields[6],
                          .organization = (uint16_t)fields[7],
                          .association = (uint8_t)fields[8]};
  return ffi_result(TC_FASCN_write(&value, (TC_buffer){output, capacity}));
#else
  (void)fields;
  (void)field_count;
  (void)output;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

typedef char twic_uuid_bytes_match[(int)TC_FFI_TWIC_UUID_BYTES == (int)TC_TWIC_UUID_BYTES ? 1 : -1];

int32_t TC_FFI_CALL TC_FFI_twic_uuid_read(TC_FFI_bytes encoded, uint64_t* number)
{
#if TC_ENABLE_TWIC_UUID && TC_FORMAT_SELECTED(TWIC_UUID_READ)
  return ffi_result(TC_TWIC_uuid_read(ffi_bytes(encoded), number));
#else
  (void)encoded;
  (void)number;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_uuid_write(uint64_t number, TC_FFI_workspace output)
{
#if TC_ENABLE_TWIC_UUID && TC_FORMAT_SELECTED(TWIC_UUID_WRITE)
  return ffi_result(TC_TWIC_uuid_write(number, ffi_buffer(output)));
#else
  (void)number;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_uuid_match(TC_FFI_bytes encoded, TC_FFI_bytes fascn,
                                           uint32_t* matched)
{
#if TC_ENABLE_TWIC_UUID && TC_FORMAT_SELECTED(TWIC_UUID_MATCH) && TC_ENABLE_FASCN &&               \
    TC_FORMAT_SELECTED(FASCN_READ)
  /* The native comparison sees a decoded FASC-N and a local int. Check the
   * caller's encoded buffers against its actual output before decoding. */
  const TC_bytes sources[] = {ffi_bytes(encoded), ffi_bytes(fascn)};
  const TC_bytes output = {(const uint8_t*)matched, sizeof *matched};
  if (!tc_internal_writes_disjoint(&output, 1, sources, 2))
    return TC_FFI_ARGUMENT;
  TC_FASCN fields;
  TC_TLV_result status = TC_FASCN_read(sources[1], &fields);
  if (status == TC_TLV_OK) {
    int equal;
    status = TC_TWIC_uuid_match(sources[0], &fields, &equal);
    if (status == TC_TLV_OK)
      *matched = (uint32_t)equal;
  }
  return ffi_result(status);
#else
  (void)encoded;
  (void)fascn;
  (void)matched;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_PIV_CHUID
typedef char chuid_layout_matches[TC_FFI_CHUID_LAYOUT_ENTRIES == 8 * 2 ? 1 : -1];

static const struct {
  TC_PIV_CHUID_profile profile;
  int enabled;
} profiles[] = {
    [TC_FFI_CHUID_PIV] = {TC_CHUID_PROFILE_PIV, TC_PIV_CHUID_ENABLE_PIV},
    [TC_FFI_CHUID_TWIC_SIGNED] = {TC_CHUID_PROFILE_TWIC_SIGNED, TC_PIV_CHUID_ENABLE_TWIC_SIGNED},
    [TC_FFI_CHUID_TWIC_UNSIGNED] = {TC_CHUID_PROFILE_TWIC_UNSIGNED,
                                    TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED},
    [TC_FFI_CHUID_PIV_SP800_73_4] = {TC_CHUID_PROFILE_PIV_SP800_73_4,
                                     TC_PIV_CHUID_ENABLE_PIV_LEGACY},
};
#endif

int32_t TC_FFI_CALL TC_FFI_piv_chuid_read(const uint8_t* input, size_t length, uint32_t wrapped,
                                          uint32_t profile, size_t* layout, size_t capacity)
{
#if TC_ENABLE_PIV_CHUID
  if (wrapped > 1 || profile >= sizeof profiles / sizeof profiles[0])
    return TC_FFI_ARGUMENT;
  if (!profiles[profile].enabled)
    return TC_FFI_UNSUPPORTED;
  if (capacity < TC_FFI_CHUID_LAYOUT_ENTRIES)
    return TC_FFI_LIMIT;
  const TC_bytes wire = {input, length};
  const TC_bytes output = {(const uint8_t*)layout, TC_FFI_CHUID_LAYOUT_ENTRIES * sizeof *layout};
  if (!tc_internal_writes_disjoint(&output, 1, &wire, 1))
    return TC_FFI_ARGUMENT;
  TC_PIV_CHUID parsed;
  TC_TLV_result status =
      TC_PIV_CHUID_read(wire, wrapped ? TC_PIV_CHUID_CONTAINER : TC_PIV_CHUID_CONTENTS,
                        profiles[profile].profile, &parsed);
  if (status != TC_TLV_OK)
    return ffi_result(status);
  const TC_bytes fields[] = {parsed.fascn,
                             parsed.card_uuid,
                             parsed.cardholder_uuid,
                             parsed.expiration,
                             parsed.signature,
                             parsed.authentication_key_map,
                             parsed.signed_content[0],
                             parsed.signed_content[1]};
  ffi_fields(input, fields, sizeof fields / sizeof fields[0], layout);
  return TC_FFI_OK;
#else
  (void)input;
  (void)length;
  (void)wrapped;
  (void)profile;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_tpk_read(TC_FFI_bytes input, uint32_t encoding,
                                         TC_FFI_workspace key)
{
#if TC_ENABLE_TWIC_TPK &&                                                                          \
    (TC_FORMAT_SELECTED(TWIC_TPK_CARD) || TC_FORMAT_SELECTED(TWIC_TPK_BARCODE) ||                  \
     TC_FORMAT_SELECTED(TWIC_TPK_CONTENTS))
  TC_TWIC_tpk decoded;
  if (key.capacity < sizeof decoded.key)
    return TC_FFI_LIMIT;
  if (!ffi_workspace_disjoint(&key, input.data, input.length))
    return TC_FFI_ARGUMENT;
  TC_TWIC_tpk_encoding format;
  switch (encoding) {
  case TC_FFI_TWIC_TPK_CARD:
    format = TC_TWIC_TPK_CARD;
    break;
  case TC_FFI_TWIC_TPK_BARCODE_HEX:
    format = TC_TWIC_TPK_BARCODE_HEX;
    break;
  case TC_FFI_TWIC_TPK_CONTENTS:
    format = TC_TWIC_TPK_CONTENTS;
    break;
  default:
    return TC_FFI_ARGUMENT;
  }
  TC_TLV_result result = TC_TWIC_tpk_read(ffi_bytes(input), format, &decoded);
  if (result == TC_TLV_OK)
    memcpy(key.data, decoded.key, sizeof decoded.key);
  TC_secure_zero(&decoded, sizeof decoded);
  return ffi_result(result);
#else
  (void)input;
  (void)encoding;
  (void)key;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_TWIC_OBJECT_ENCRYPT || TC_TWIC_OBJECT_DECRYPT
/* Copying into a typed key preserves the effective type. Check the caller's
 * original ranges before that copy hides any alias with the writable spans. */
static int twic_object_valid(TC_FFI_bytes key, TC_FFI_workspace object, size_t* written)
{
  const TC_bytes outputs[] = {{object.data, object.capacity},
                              {(const uint8_t*)written, sizeof *written}};
  const TC_bytes input = ffi_bytes(key);
  return key.length == TC_TWIC_TPK_BYTES && tc_internal_writes_disjoint(outputs, 2, &input, 1);
}
#endif

int32_t TC_FFI_CALL TC_FFI_twic_object_encrypt(TC_FFI_bytes key, TC_FFI_workspace buffer,
                                               size_t plaintext_length, size_t* written)
{
#if TC_TWIC_OBJECT_ENCRYPT
  if (plaintext_length > buffer.capacity ||
      buffer.capacity - plaintext_length < 16 - plaintext_length % 16 ||
      !twic_object_valid(key, buffer, written))
    return TC_FFI_ARGUMENT;
  TC_TWIC_tpk local;
  memcpy(local.key, key.data, sizeof local.key);
  TC_status status = TC_TWIC_object_encrypt(&local, ffi_buffer(buffer), plaintext_length, written);
  TC_secure_zero(&local, sizeof local);
  return ffi_result(status);
#else
  (void)key;
  (void)buffer;
  (void)plaintext_length;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_object_decrypt(TC_FFI_bytes key, TC_FFI_workspace ciphertext,
                                               size_t* written)
{
#if TC_TWIC_OBJECT_DECRYPT
  if (!ciphertext.capacity || ciphertext.capacity % 16 ||
      !twic_object_valid(key, ciphertext, written))
    return TC_FFI_ARGUMENT;
  TC_TWIC_tpk local;
  memcpy(local.key, key.data, sizeof local.key);
  TC_status status = TC_TWIC_object_decrypt(&local, ffi_buffer(ciphertext), written);
  TC_secure_zero(&local, sizeof local);
  return ffi_result(status);
#else
  (void)key;
  (void)ciphertext;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}
