/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/piv_cms.h>
#include "cms_policy_internal.h"
#include "x509_internal.h"
#include "hash_info_internal.h"

#if TC_CMS_EXPOSE_SIGNED_DATA || TC_CMS_EXPOSE_SIGNERS
static int cms_arguments(TC_bytes input, uint32_t profile, size_t* work, size_t* layout,
                         size_t capacity, size_t* count, TC_CMS_verification_policy* policy)
{
  if (capacity > SIZE_MAX / sizeof *layout)
    return 0;
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)layout, capacity * sizeof *layout},
                             {(const uint8_t*)count, sizeof *count}};
  if (!tc_internal_writes_disjoint(writes, count ? 3 : 2, &input, 1))
    return 0;
  if (profile != TC_FFI_TLV_DER && profile != TC_FFI_TLV_BER)
    return 0;
  policy->envelope = profile == TC_FFI_TLV_DER ? TC_CMS_ENVELOPE_DER : TC_CMS_ENVELOPE_BER;
  return 1;
}
#endif

#if TC_CMS_EXPOSE_SIGNED_DATA || TC_PIV_NEEDS_CMS
static void signed_data_layout(const uint8_t* input, const TC_CMS_signed_data* data, size_t* layout)
{
  layout[0] = data->version;
  layout[1] = (size_t)data->has_content;
  const TC_bytes fields[] = {data->digest_algorithms, data->content_type, data->content,
                             data->certificates,      data->revocations,  data->signers};
  ffi_fields(input, fields, sizeof fields / sizeof *fields, layout + 2);
}
#endif

int32_t TC_FFI_CALL TC_FFI_cms_signed_data_read(const uint8_t* input, size_t length,
                                                uint32_t profile, TC_FFI_limits limits,
                                                size_t* work, size_t* layout, size_t capacity)
{
#if TC_CMS_EXPOSE_SIGNED_DATA
  const TC_bytes encoded = {input, length};
  TC_CMS_verification_policy policy = {0};
  if (!cms_arguments(encoded, profile, work, layout, capacity, NULL, &policy))
    return TC_FFI_ARGUMENT;
  if (capacity < TC_FFI_CMS_SIGNED_DATA_ENTRIES)
    return TC_FFI_LIMIT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_CMS_signed_data data;
  TC_TLV_result status = TC_CMS_signed_data_read(
      encoded, &policy, &bounds, (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT}, work, &data);
  if (status != TC_TLV_OK)
    return ffi_result(status);
  signed_data_layout(input, &data, layout);
  return TC_FFI_OK;
#else
  (void)input;
  (void)length;
  (void)profile;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_CMS_EXPOSE_SIGNERS || TC_PIV_NEEDS_CMS
static void signer_layout(const uint8_t* base, const TC_CMS_signer_info* signer, size_t* layout)
{
  layout[0] = signer->version;
  layout[1] = (size_t)signer->serial_negative;
  const TC_bytes fields[] = {signer->encoded,
                             signer->issuer,
                             signer->serial,
                             signer->subject_key_id,
                             signer->digest_algorithm.oid,
                             signer->digest_algorithm.parameters,
                             signer->signature_algorithm.oid,
                             signer->signature_algorithm.parameters,
                             signer->signed_attributes,
                             signer->unsigned_attributes,
                             signer->signature};
  ffi_fields(base, fields, sizeof fields / sizeof *fields, layout + 2);
}
#endif

int32_t TC_FFI_CALL TC_FFI_cms_signer_info_read(const uint8_t* input, size_t length,
                                                uint32_t profile, TC_FFI_limits limits,
                                                size_t* work, size_t* layout, size_t capacity)
{
#if TC_CMS_EXPOSE_SIGNERS
  const TC_bytes encoded = {input, length};
  TC_CMS_verification_policy policy = {0};
  if (!cms_arguments(encoded, profile, work, layout, capacity, NULL, &policy))
    return TC_FFI_ARGUMENT;
  if (capacity < TC_FFI_CMS_SIGNER_ENTRIES)
    return TC_FFI_LIMIT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_CMS_signer_info signer;
  TC_TLV_result status = TC_CMS_signer_info_read(
      encoded, &policy, &bounds, (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT}, work, &signer);
  if (status != TC_TLV_OK)
    return ffi_result(status);
  signer_layout(input, &signer, layout);
  return TC_FFI_OK;
#else
  (void)input;
  (void)length;
  (void)profile;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_cms_signers_read(const uint8_t* input, size_t length, uint32_t profile,
                                            TC_FFI_limits limits, size_t* work, size_t* layout,
                                            size_t capacity, size_t* count)
{
#if TC_CMS_EXPOSE_SIGNERS
  const TC_bytes encoded = {input, length};
  TC_CMS_verification_policy policy = {0};
  if (!count || !cms_arguments(encoded, profile, work, layout, capacity, count, &policy))
    return TC_FFI_ARGUMENT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_frames scratch = {frames, TC_FFI_FRAME_COUNT};
  TC_TLV_reader reader;
  TC_TLV_result status = TC_CMS_signers_init(encoded, &policy, &bounds, scratch, work, &reader);
  if (status != TC_TLV_OK)
    return ffi_result(status);
  /* Keep the native cursor local. Each member is parsed exactly once. */
  size_t n = 0;
  for (;;) {
    TC_CMS_signer_info signer;
    status = TC_CMS_signer_next(&reader, scratch, work, &signer);
    if (status == TC_TLV_END) {
      *count = n;
      return TC_FFI_OK;
    }
    if (status != TC_TLV_OK)
      return ffi_result(status);
    if (n == capacity / TC_FFI_CMS_SIGNER_ENTRIES)
      return TC_FFI_LIMIT;
    signer_layout(input, &signer, layout + n * TC_FFI_CMS_SIGNER_ENTRIES);
    ++n;
  }
#else
  (void)input;
  (void)length;
  (void)profile;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  (void)count;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_CMS_EXPOSE_DIGEST_ALGORITHMS || TC_CMS_EXPOSE_ATTRIBUTES
static int cms_scalar_outputs(const TC_bytes* inputs, size_t count, size_t* work, uint32_t* out)
{
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)out, sizeof *out}};
  return tc_internal_writes_disjoint(writes, 2, inputs, count);
}
#endif

int32_t TC_FFI_CALL TC_FFI_cms_digest_algorithms_check(TC_FFI_bytes algorithms, TC_FFI_bytes oid,
                                                       TC_FFI_bytes parameters,
                                                       TC_FFI_limits limits, size_t* work,
                                                       uint32_t* algorithm)
{
#if TC_CMS_EXPOSE_DIGEST_ALGORITHMS
  const TC_bytes inputs[] = {ffi_bytes(algorithms), ffi_bytes(oid), ffi_bytes(parameters)};
  if (!cms_scalar_outputs(inputs, 3, work, algorithm))
    return TC_FFI_ARGUMENT;
  const TC_CMS_signed_data data = {.digest_algorithms = inputs[0]};
  const TC_DER_algorithm selected = {.oid = inputs[1], .parameters = inputs[2]};
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_hash_algorithm hash;
  const TC_TLV_result result = TC_CMS_digest_algorithms_check(
      &data, &selected, &bounds, (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT}, work, &hash);
  if (result == TC_TLV_OK)
    *algorithm = (uint32_t)hash;
  return ffi_result(result);
#else
  (void)algorithms;
  (void)oid;
  (void)parameters;
  (void)limits;
  (void)work;
  (void)algorithm;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_CMS_EXPOSE_ATTRIBUTES || TC_PIV_NEEDS_CMS
static void attributes_layout(const uint8_t* input, const TC_CMS_signed_attributes* attrs,
                              size_t* layout)
{
  const TC_X509_time time = attrs->has_signing_time ? attrs->signing_time : (TC_X509_time){0};
  layout[0] = (size_t)attrs->has_signing_time;
  ffi_write_time(layout + 1, &time);
  /* RFC 5652 section 5.4 supplies the SET tag separately from the borrowed bytes. */
  layout[7] = attrs->signature_input[0].data[0];
  const TC_bytes fields[] = {attrs->content_type,       attrs->message_digest,
                             attrs->signature_input[1], attrs->smime_capabilities,
                             attrs->signer_name,        attrs->fascn_oid,
                             attrs->fascn_octets,       attrs->entry_uuid_octets};
  ffi_fields(input, fields, sizeof fields / sizeof *fields, layout + 8);
}
#endif

int32_t TC_FFI_CALL TC_FFI_cms_signed_attributes_read(TC_FFI_bytes encoded, uint32_t encoding,
                                                      uint32_t oids, uint32_t other,
                                                      TC_FFI_limits limits, size_t* work,
                                                      size_t* layout, size_t capacity)
{
#if TC_CMS_EXPOSE_ATTRIBUTES
  TC_CMS_verification_policy policy = {0};
  if (capacity > SIZE_MAX / sizeof *layout || !ffi_cms_attributes(encoding, oids, other, &policy))
    return TC_FFI_ARGUMENT;
  const TC_bytes input = ffi_bytes(encoded);
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)layout, capacity * sizeof *layout}};
  if (!tc_internal_writes_disjoint(writes, 2, &input, 1))
    return TC_FFI_ARGUMENT;
  if (capacity < TC_FFI_CMS_ATTRIBUTE_ENTRIES)
    return TC_FFI_LIMIT;
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_CMS_signed_attributes attrs;
  const TC_TLV_result result = TC_CMS_signed_attributes_read(
      input, &policy, &bounds, (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT}, work, &attrs);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  attributes_layout(encoded.data, &attrs, layout);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)encoding;
  (void)oids;
  (void)other;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_cms_content_digest(TC_FFI_bytes encoded, uint32_t algorithm,
                                              TC_FFI_limits limits, size_t* work, uint8_t* digest,
                                              size_t capacity, size_t* written)
{
#if TC_CMS_NEEDS_VERIFY_CONTENT
  const TC_bytes input = ffi_bytes(encoded);
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {digest, capacity},
                             {(const uint8_t*)written, sizeof *written}};
  if (!tc_internal_writes_disjoint(writes, 3, &input, 1))
    return TC_FFI_ARGUMENT;
  const TC_hash_algorithm hash = ffi_sha_algorithm(algorithm);
  tc_hash_info info;
  if (!tc_hash_info_get(hash, &info))
    return TC_FFI_UNSUPPORTED;
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_limits bounds = ffi_limits(limits);
  const TC_TLV_result result =
      TC_CMS_content_digest(input, hash, &bounds, (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT}, work,
                            (TC_buffer){digest, capacity});
  if (result == TC_TLV_OK)
    *written = info.digest_length;
  return ffi_result(result);
#else
  (void)encoded;
  (void)algorithm;
  (void)limits;
  (void)work;
  (void)digest;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_cms_content_digest_check(TC_FFI_bytes signed_type,
                                                    TC_FFI_bytes signed_digest,
                                                    TC_FFI_bytes expected_type, uint32_t algorithm,
                                                    TC_FFI_bytes digest, size_t* work,
                                                    uint32_t* matched)
{
#if TC_CMS_EXPOSE_ATTRIBUTES
  const TC_bytes inputs[] = {ffi_bytes(signed_type), ffi_bytes(signed_digest),
                             ffi_bytes(expected_type), ffi_bytes(digest)};
  if (!cms_scalar_outputs(inputs, 4, work, matched))
    return TC_FFI_ARGUMENT;
  const TC_CMS_signed_attributes attrs = {.content_type = inputs[0], .message_digest = inputs[1]};
  int equal;
  const TC_TLV_result result = TC_CMS_content_digest_check(
      &attrs, inputs[2], ffi_sha_algorithm(algorithm), inputs[3], work, &equal);
  if (result == TC_TLV_OK)
    *matched = (uint32_t)equal;
  return ffi_result(result);
#else
  (void)signed_type;
  (void)signed_digest;
  (void)expected_type;
  (void)algorithm;
  (void)digest;
  (void)work;
  (void)matched;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_cms_read(TC_FFI_bytes encoded, uint32_t kind, uint32_t profile,
                                        uint32_t encoding, uint32_t oids, uint32_t other,
                                        TC_FFI_bytes fascn, TC_FFI_bytes guid, TC_FFI_limits limits,
                                        size_t* work, size_t* layout, size_t capacity)
{
#if TC_PIV_NEEDS_CMS
  TC_CMS_verification_policy policy = {0};
  if (kind > TC_PIV_CMS_SECURITY || (profile != TC_FFI_TLV_DER && profile != TC_FFI_TLV_BER) ||
      !ffi_cms_attributes(encoding, oids, other, &policy) || capacity > SIZE_MAX / sizeof *layout ||
      ((fascn.length || guid.length) && (fascn.length != 25 || guid.length != 16)))
    return TC_FFI_ARGUMENT;
  policy.envelope = profile == TC_FFI_TLV_DER ? TC_CMS_ENVELOPE_DER : TC_CMS_ENVELOPE_BER;
  const TC_bytes reads[] = {ffi_bytes(encoded), ffi_bytes(fascn), ffi_bytes(guid)};
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)layout, capacity * sizeof *layout}};
  if (!tc_internal_writes_disjoint(writes, 2, reads, 3))
    return TC_FFI_ARGUMENT;
  if (capacity < TC_FFI_PIV_CMS_ENTRIES)
    return TC_FFI_LIMIT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_frames scratch = {frames, TC_FFI_FRAME_COUNT};
  TC_PIV_CMS_object object;
  TC_TLV_result result =
      TC_PIV_CMS_read(reads[0], (TC_PIV_CMS_kind)kind, &policy, &bounds, scratch, work, &object);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  size_t match = SIZE_MAX;
  if (fascn.length) {
#if TC_ENABLE_PIV_OBJECTS || TC_PIV_ENABLE_CMS_CHUID || TC_PIV_ENABLE_CMS_BIOMETRIC
    int matched;
    result = TC_PIV_CMS_identifiers_match(&object, (TC_PIV_CMS_kind)kind, reads[1], reads[2],
                                          &bounds, scratch, work, &matched);
    if (result != TC_TLV_OK)
      return ffi_result(result);
    match = (size_t)matched;
#else
    return TC_FFI_UNSUPPORTED;
#endif
  }
  size_t* signer = layout + TC_FFI_CMS_SIGNED_DATA_ENTRIES;
  size_t* attributes = signer + TC_FFI_CMS_SIGNER_ENTRIES;
  size_t* certificate = attributes + TC_FFI_CMS_ATTRIBUTE_ENTRIES;
  signed_data_layout(encoded.data, &object.envelope, layout);
  signer_layout(encoded.data, &object.signer, signer);
  attributes_layout(object.signer.signed_attributes.data, &object.attributes, attributes);
  ffi_fields(encoded.data, &object.certificate, 1, certificate);
  certificate[2] = match;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)kind;
  (void)profile;
  (void)encoding;
  (void)oids;
  (void)other;
  (void)fascn;
  (void)guid;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
