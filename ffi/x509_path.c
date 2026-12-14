/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"
#include <tiny_crypto/x509_path.h>
#include <tiny_crypto/x509_crypto.h>
#include <tiny_crypto/x509_ocsp.h>

#define HOST_PATH                                                                                  \
  (TC_ENABLE_X509_PATH && TC_X509_NATIVE_SELECTED(MESSAGE) && TC_X509_EXPOSE_CERTIFICATE_READ &&   \
   TC_ENABLE_X509_PUBLIC_KEY && TC_X509_PUBLIC_KEY_TYPES)

#define HOST_OCSP_ENCODER                                                                          \
  (TC_X509_NEEDS_PATH_WORKSPACE && TC_X509_NEEDS_OCSP_REQUEST_ENCODE &&                            \
   TC_X509_EXPOSE_CERTIFICATE_READ)
#define HOST_OCSP_VERIFIER                                                                         \
  (TC_X509_NEEDS_PATH_WORKSPACE && TC_X509_NEEDS_OCSP_VERIFY &&                                    \
   TC_X509_NATIVE_SELECTED(MESSAGE) && TC_X509_EXPOSE_CERTIFICATE_READ &&                          \
   TC_X509_EXPOSE_ARRAY_SOURCE)
#if TC_X509_NEEDS_PATH_WORKSPACE
typedef struct {
  const void* address;
  size_t capacity;
  TC_X509_path_workspace validation;
  TC_X509_store_anchor anchors[TC_FFI_VALIDATION_MAX_ANCHORS];
  TC_bytes candidates[TC_FFI_VALIDATION_MAX_CANDIDATES + 1];
  TC_bytes path[TC_FFI_VALIDATION_MAX_CANDIDATES + 1];
  TC_X509_search_frame frames[TC_FFI_VALIDATION_MAX_CANDIDATES + 1];
  TC_bytes policies[TC_FFI_VALIDATION_MAX_PARTS];
  TC_X509_path_storage alignment;
} path_state;
typedef struct {
  char pad;
  path_state state;
} aligned_path;

static TC_X509_path_capacity path_capacity(const size_t* c)
{
  return (TC_X509_path_capacity){c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9]};
}
#endif

size_t TC_FFI_CALL TC_FFI_x509_path_workspace_alignment(void)
{
#if TC_X509_NEEDS_PATH_WORKSPACE
  const size_t alignment = TC_X509_path_workspace_alignment();
  return alignment > offsetof(aligned_path, state) ? alignment : offsetof(aligned_path, state);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_path_workspace_size(const size_t* counts, size_t count,
                                                    size_t* bytes)
{
#if TC_X509_NEEDS_PATH_WORKSPACE
  if (count != 10 || !counts || !bytes ||
      !tc_internal_ranges_disjoint(counts, count * sizeof *counts, bytes, sizeof *bytes))
    return TC_FFI_ARGUMENT;
  const TC_X509_path_capacity config = path_capacity(counts);
  size_t arena;
  TC_result result = TC_X509_path_workspace_size(&config, &arena);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  if (arena > SIZE_MAX - sizeof(path_state))
    return TC_FFI_LIMIT;
  *bytes = sizeof(path_state) + arena;
  return TC_FFI_OK;
#else
  (void)counts;
  (void)count;
  (void)bytes;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_path_workspace_init(const TC_FFI_workspace* job,
                                                    const size_t* counts, size_t count)
{
#if TC_X509_NEEDS_PATH_WORKSPACE
  if (count != 10 || !ffi_workspace_valid(job, TC_FFI_x509_path_workspace_alignment()) ||
      !ffi_workspace_disjoint(job, counts, count * sizeof *counts))
    return TC_FFI_ARGUMENT;
  size_t size;
  int32_t status = TC_FFI_x509_path_workspace_size(counts, count, &size);
  if (status != TC_FFI_OK)
    return status;
  if (job->capacity < size)
    return TC_FFI_LIMIT;
  path_state* state = job->data;
  const TC_X509_path_capacity config = path_capacity(counts);
  const TC_buffer arena = {(uint8_t*)(state + 1), job->capacity - sizeof *state};
  TC_result result = TC_X509_path_workspace_init(&config, arena, &state->validation);
  if (result == TC_RESULT_OK) {
    state->address = state;
    state->capacity = job->capacity;
  }
  return ffi_result(result);
#else
  (void)job;
  (void)counts;
  (void)count;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if HOST_PATH || HOST_OCSP_VERIFIER
#include "signature_internal.h"

static int path_inputs(const TC_bytes* writes, const TC_FFI_bytes* values, size_t count)
{
  const TC_bytes descriptors = {(const uint8_t*)values, count * sizeof *values};
  if (!tc_internal_writes_disjoint(writes, 3, &descriptors, 1))
    return 0;
  for (size_t i = 0; i < count; ++i) {
    const TC_bytes value = ffi_bytes(values[i]);
    if (!value.length || !tc_internal_writes_disjoint(writes, 3, &value, 1))
      return 0;
  }
  return 1;
}

#endif

#if HOST_PATH
static TC_result path_anchors(path_state* state, const TC_FFI_trust* trust,
                              const TC_TLV_limits* bounds, size_t* work)
{
  const TC_X509_workspace parser = {state->validation.frames, state->validation.oids,
                                    state->validation.oid_capacity};
  for (size_t i = 0; i < trust->anchor_count; ++i) {
    TC_X509_certificate view;
    const TC_bytes der = ffi_bytes(trust->anchors[i]);
    if (tc_pki_work_charge(work, der.length) != TC_TLV_OK)
      return TC_RESULT_LIMIT;
    TC_result status = TC_X509_read(der, bounds, &parser, &view);
    if (status != TC_RESULT_OK)
      return status;
    status = TC_X509_store_anchor_from_certificate(&view, bounds, &parser, &state->anchors[i]);
    if (status != TC_RESULT_OK)
      return status;
  }
  return TC_RESULT_OK;
}

static TC_result checked_path(path_state* state, const TC_FFI_trust* trust, TC_bytes target,
                              TC_bytes bare_spki, uint32_t build, TC_X509_path_options* options,
                              TC_X509_search_report* report)
{
  const size_t count = trust->candidate_count;
  for (size_t i = 0; i < count; ++i)
    state->candidates[i] = ffi_bytes(trust->candidates[i]);
  if (bare_spki.length) {
    if (tc_pki_work_charge(&options->max_work, bare_spki.length) != TC_TLV_OK)
      return TC_RESULT_LIMIT;
    TC_X509_trust_anchor bare = {.name = ffi_bytes(trust->anchors[0])};
    TC_result result = TC_X509_subject_public_key(bare_spki, &bare.public_key);
    if (result != TC_RESULT_OK)
      return result;
    state->candidates[count] = target;
    return TC_X509_path_validate(state->candidates, count + 1, &bare, options, &state->validation,
                                 &report->validation);
  }
  TC_result result = path_anchors(state, trust, &options->parsing, &options->max_work);
  if (result != TC_RESULT_OK)
    return result;
  if (!build) {
    state->candidates[count] = target;
    return TC_X509_path_validate_with_anchor(state->candidates, count + 1, state->anchors, options,
                                             &state->validation, &report->validation);
  }
  const TC_X509_store_array array = {state->candidates, count, state->anchors, trust->anchor_count};
  TC_X509_store_source source;
  result = TC_X509_store_array_source(&array, &source);
  if (result != TC_RESULT_OK)
    return result;
  const TC_X509_search_workspace search = {state->path, state->frames, count + 1};
  return TC_X509_path_build(target, &source, options, &state->validation, &search, report);
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_path_check(const TC_FFI_workspace* job, uint32_t build,
                                           TC_FFI_bytes target, const TC_FFI_trust* trust,
                                           TC_FFI_bytes bare_spki, const TC_FFI_bytes* initial,
                                           size_t initial_count, uint32_t flags, uint32_t skew,
                                           TC_FFI_limits limits, size_t work, size_t* row,
                                           size_t capacity, TC_FFI_bytes* accepted,
                                           size_t accepted_capacity)
{
#if HOST_PATH
  if (!ffi_workspace_valid(job, TC_FFI_x509_path_workspace_alignment()) || !trust ||
      !trust->anchor_count || build > 1 || (build && bare_spki.length) ||
      (!build && trust->anchor_count != 1) || trust->crl_count || trust->compatibility ||
      trust->revocation || trust->key_usage > TC_KEY_USAGE_ALL ||
      !ffi_time_fits(trust->year, trust->month, trust->day, trust->hour, trust->minute,
                     trust->second) ||
      capacity > SIZE_MAX / sizeof *row || accepted_capacity > SIZE_MAX / sizeof *accepted)
    return TC_FFI_ARGUMENT;
  if (job->capacity < sizeof(path_state) || trust->anchor_count > TC_FFI_VALIDATION_MAX_ANCHORS ||
      trust->candidate_count > TC_FFI_VALIDATION_MAX_CANDIDATES ||
      initial_count > TC_FFI_VALIDATION_MAX_PARTS || capacity < 4 + trust->candidate_count)
    return TC_FFI_LIMIT;
  const TC_bytes writes[] = {{job->data, job->capacity},
                             {(const uint8_t*)row, capacity * sizeof *row},
                             {(const uint8_t*)accepted, accepted_capacity * sizeof *accepted}};
  const TC_bytes reads[] = {{(const uint8_t*)job, sizeof *job},
                            {(const uint8_t*)trust, sizeof *trust},
                            ffi_bytes(target),
                            ffi_bytes(bare_spki),
                            ffi_bytes(trust->purpose)};
  if (!tc_internal_writes_disjoint(writes, 3, reads, 5) ||
      !path_inputs(writes, trust->anchors, trust->anchor_count) ||
      !path_inputs(writes, trust->candidates, trust->candidate_count) ||
      !path_inputs(writes, initial, initial_count))
    return TC_FFI_ARGUMENT;
  path_state* state = job->data;
  if (state->address != state || state->capacity != job->capacity)
    return TC_FFI_STATE;
  for (size_t i = 0; i < initial_count; ++i)
    state->policies[i] = ffi_bytes(initial[i]);
  signature_scratch scratch;
  TC_X509_path_options options = {0};
  options.at = (TC_X509_time){trust->year,          (uint8_t)trust->month,  (uint8_t)trust->day,
                              (uint8_t)trust->hour, (uint8_t)trust->minute, (uint8_t)trust->second};
  options.clock_skew_seconds = skew;
  options.parsing = ffi_limits(limits);
  options.max_certificates = state->validation.certificate_capacity;
  options.max_input = limits.max_input;
  options.max_work = work;
  options.signatures = signature_provider(&scratch);
  options.initial_policies = state->policies;
  options.initial_policy_count = initial_count;
  options.purpose = ffi_bytes(trust->purpose);
  options.key_usage = (uint16_t)trust->key_usage;
  options.flags = flags;
  if (options.purpose.length)
    options.flags |= TC_X509_PATH_REQUIRE_EXTENDED_KEY_USAGE;
  if (options.key_usage)
    options.flags |= TC_X509_PATH_REQUIRE_KEY_USAGE;
  TC_X509_search_report report = {0};
  TC_result status =
      checked_path(state, trust, ffi_bytes(target), ffi_bytes(bare_spki), build, &options, &report);
  if (status != TC_RESULT_OK)
    return ffi_result(status);
  if (report.validation.policy_count > accepted_capacity)
    return TC_FFI_LIMIT;
  size_t indices[TC_FFI_VALIDATION_MAX_CANDIDATES];
  const size_t count = build ? report.count - 1 : trust->candidate_count;
  if (count > trust->candidate_count)
    return TC_FFI_ERROR;
  for (size_t i = 0; i < count; ++i) {
    size_t index = i;
    if (build) {
      for (index = 0; index < trust->candidate_count; ++index)
        if (report.path[i].data == state->candidates[index].data &&
            report.path[i].length == state->candidates[index].length)
          break;
      if (index == trust->candidate_count)
        return TC_FFI_ERROR;
    }
    indices[i] = index;
  }
  row[0] = work - options.max_work + report.validation.work_used;
  row[1] = report.anchor_index;
  row[2] = report.validation.policy_count;
  row[3] = count;
  for (size_t i = 0; i < count; ++i)
    row[4 + i] = indices[i];
  for (size_t i = 0; i < report.validation.policy_count; ++i)
    accepted[i] =
        (TC_FFI_bytes){report.validation.policies[i].data, report.validation.policies[i].length};
  return TC_FFI_OK;
#else
  (void)job;
  (void)build;
  (void)target;
  (void)trust;
  (void)bare_spki;
  (void)initial;
  (void)initial_count;
  (void)flags;
  (void)skew;
  (void)limits;
  (void)work;
  (void)row;
  (void)capacity;
  (void)accepted;
  (void)accepted_capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if HOST_OCSP_ENCODER || HOST_OCSP_VERIFIER
static int32_t ocsp_issuer(const TC_FFI_workspace* job, TC_bytes der, const TC_TLV_limits* limits,
                           size_t* work, TC_X509_trust_anchor* anchor)
{
  if (job->capacity < sizeof(path_state))
    return TC_FFI_LIMIT;
  const path_state* state = job->data;
  if (state->address != state || state->capacity != job->capacity)
    return TC_FFI_STATE;
  if (tc_pki_work_charge(work, der.length) != TC_TLV_OK)
    return TC_FFI_LIMIT;
  const TC_X509_workspace parser = {state->validation.frames, state->validation.oids,
                                    state->validation.oid_capacity};
  TC_X509_certificate view;
  TC_result result = TC_X509_read(der, limits, &parser, &view);
  if (result == TC_RESULT_OK)
    *anchor = (TC_X509_trust_anchor){view.subject, view.public_key};
  return ffi_result(result);
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_ocsp_request_encode(const TC_FFI_workspace* job, uint32_t hash,
                                                    TC_FFI_bytes certificate, TC_FFI_bytes issuer,
                                                    TC_FFI_bytes nonce, TC_FFI_limits limits,
                                                    size_t work, TC_FFI_workspace encoded,
                                                    size_t* length)
{
#if HOST_OCSP_ENCODER
  if (!ffi_workspace_valid(job, TC_FFI_x509_path_workspace_alignment()))
    return TC_FFI_ARGUMENT;
  const TC_bytes writes[] = {{job->data, job->capacity},
                             {encoded.data, encoded.capacity},
                             {(const uint8_t*)length, sizeof *length}};
  const TC_bytes reads[] = {{(const uint8_t*)job, sizeof *job},
                            ffi_bytes(certificate),
                            ffi_bytes(issuer),
                            ffi_bytes(nonce)};
  if (!tc_internal_writes_disjoint(writes, 3, reads, 4))
    return TC_FFI_ARGUMENT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_trust_anchor anchor;
  int32_t status = ocsp_issuer(job, reads[2], &bounds, &work, &anchor);
  if (status != TC_FFI_OK) {
    if (status != TC_FFI_ARGUMENT)
      *length = 0;
    return status;
  }
  const path_state* state = job->data;
  const TC_X509_ocsp_encode_request request = {reads[1], &anchor, ffi_sha_algorithm(hash), reads[3],
                                               &bounds};
  return ffi_result(TC_X509_ocsp_request_encode(&request, &state->validation, &work,
                                                ffi_buffer(encoded), length));
#else
  (void)job;
  (void)hash;
  (void)certificate;
  (void)issuer;
  (void)nonce;
  (void)limits;
  (void)work;
  (void)encoded;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_ocsp_response_verify(
    const TC_FFI_workspace* job, TC_FFI_bytes response, TC_FFI_bytes certificate,
    const TC_FFI_trust* issuer, TC_FFI_bytes nonce, uint32_t skew, uint32_t max_age,
    size_t max_responses, size_t max_certificates, TC_FFI_limits limits, size_t work, size_t* row,
    size_t capacity, TC_FFI_bytes* responder)
{
#if HOST_OCSP_VERIFIER
  if (!ffi_workspace_valid(job, TC_FFI_x509_path_workspace_alignment()) || !issuer ||
      issuer->anchor_count != 1 || issuer->crl_count || issuer->purpose.length ||
      issuer->key_usage || issuer->revocation || issuer->compatibility ||
      capacity > SIZE_MAX / sizeof *row ||
      !ffi_time_fits(issuer->year, issuer->month, issuer->day, issuer->hour, issuer->minute,
                     issuer->second))
    return TC_FFI_ARGUMENT;
  if (capacity < 30 || issuer->candidate_count > TC_FFI_VALIDATION_MAX_CANDIDATES)
    return TC_FFI_LIMIT;
  const TC_bytes writes[] = {{job->data, job->capacity},
                             {(const uint8_t*)row, capacity * sizeof *row},
                             {(const uint8_t*)responder, sizeof *responder}};
  const TC_bytes reads[] = {{(const uint8_t*)job, sizeof *job},
                            {(const uint8_t*)issuer, sizeof *issuer},
                            ffi_bytes(response),
                            ffi_bytes(certificate),
                            ffi_bytes(nonce)};
  if (!tc_internal_writes_disjoint(writes, 3, reads, 5) ||
      !path_inputs(writes, issuer->anchors, 1) ||
      !path_inputs(writes, issuer->candidates, issuer->candidate_count))
    return TC_FFI_ARGUMENT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_trust_anchor anchor;
  int32_t status = ocsp_issuer(job, ffi_bytes(issuer->anchors[0]), &bounds, &work, &anchor);
  if (status != TC_FFI_OK)
    return status;
  path_state* state = job->data;
  for (size_t i = 0; i < issuer->candidate_count; ++i)
    state->candidates[i] = ffi_bytes(issuer->candidates[i]);
  const TC_X509_store_array array = {state->candidates, issuer->candidate_count, NULL, 0};
  TC_X509_store_source source;
  TC_result result = TC_X509_store_array_source(&array, &source);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  const TC_X509_time at = {issuer->year,          (uint8_t)issuer->month,  (uint8_t)issuer->day,
                           (uint8_t)issuer->hour, (uint8_t)issuer->minute, (uint8_t)issuer->second};
  const TC_X509_ocsp_verify_request request = {
      reads[2],      reads[3],         reads[4], &anchor,  &source, {at, skew, max_age},
      max_responses, max_certificates, &bounds,  &provider};
  TC_X509_ocsp_report report = {0};
  result = TC_X509_ocsp_response_verify(&request, &state->validation, &work, &report);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  row[0] = (size_t)report.status;
  ffi_write_time(row + 1, &report.produced_at);
  ffi_write_time(row + 7, &report.this_update);
  ffi_write_time(row + 13, &report.next_update);
  ffi_write_time(row + 19, &report.revocation_time);
  row[25] = (size_t)report.has_next_update;
  row[26] = report.reason;
  row[27] = (size_t)report.has_reason;
  row[28] = (size_t)report.responder_nocheck;
  row[29] = work;
  *responder =
      (TC_FFI_bytes){report.responder_certificate.data, report.responder_certificate.length};
  return TC_FFI_OK;
#else
  (void)job;
  (void)response;
  (void)certificate;
  (void)issuer;
  (void)nonce;
  (void)skew;
  (void)max_age;
  (void)max_responses;
  (void)max_certificates;
  (void)limits;
  (void)work;
  (void)row;
  (void)capacity;
  (void)responder;
  return TC_FFI_UNSUPPORTED;
#endif
}
