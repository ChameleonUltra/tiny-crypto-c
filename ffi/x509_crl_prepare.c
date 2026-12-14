/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"
#include <tiny_crypto/x509_crl_source.h>
#define HOST_PREPARED_VERIFY                                                                       \
  (TC_ENABLE_X509_CRL_VERIFY_PREPARED && TC_X509_NATIVE_SELECTED(DIGEST) &&                        \
   TC_ENABLE_X509_PUBLIC_KEY && TC_X509_PUBLIC_KEY_TYPES)
#if HOST_PREPARED_VERIFY
#include "signature_internal.h"
#endif

#if TC_X509_NEEDS_CRL_PREPARE
enum { CRL_SCANNING = 1, CRL_COMPLETE, CRL_READY, CRL_FAILED };
typedef struct {
  const void* address;
  size_t capacity;
  unsigned phase;
  TC_FFI_crl_read_at read_at;
  void* context;
  TC_X509_crl_record record;
  TC_X509_crl_target targets[TC_FFI_VALIDATION_MAX_PARTS];
  TC_X509_crl_match matches[TC_FFI_VALIDATION_MAX_PARTS];
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_bytes oids[FFI_CERTIFICATE_MAX_OIDS];
  uint32_t left[1024], right[1024];
  uint8_t attributes[128], window[4096];
  uint8_t target_bytes[65536], metadata[65536], entry[65536], issuer[65536];
  TC_X509_crl_storage alignment;
} crl_state;
typedef struct {
  char pad;
  crl_state state;
} aligned_crl;

static TC_X509_crl_job* native_job(crl_state* state)
{
  return (TC_X509_crl_job*)(state + 1);
}
static int valid_storage(const TC_FFI_workspace* job)
{
  return ffi_workspace_valid(job, TC_FFI_x509_crl_prepare_alignment()) &&
         job->capacity >= TC_FFI_x509_crl_prepare_size();
}
static crl_state* current(const TC_FFI_workspace* job, unsigned phase)
{
  if (!valid_storage(job))
    return NULL;
  crl_state* state = job->data;
  return state->address == state && state->capacity == job->capacity && state->phase == phase
             ? state
             : NULL;
}

static int32_t initialize(const TC_FFI_workspace* job, const TC_FFI_bytes* targets, size_t count,
                          TC_FFI_limits limits, TC_bytes input, size_t* work,
                          TC_X509_crl_prepare_workspace* scratch)
{
  if (!ffi_workspace_valid(job, TC_FFI_x509_crl_prepare_alignment()) || !work)
    return TC_FFI_ARGUMENT;
  if (count > TC_FFI_VALIDATION_MAX_PARTS || limits.max_depth > TC_FFI_FRAME_COUNT ||
      job->capacity < TC_FFI_x509_crl_prepare_size())
    return TC_FFI_LIMIT;
  const TC_bytes writes[] = {{job->data, job->capacity}, {(const uint8_t*)work, sizeof *work}};
  const TC_bytes reads[] = {{(const uint8_t*)job, sizeof *job},
                            {(const uint8_t*)targets, 2 * count * sizeof *targets},
                            input};
  if (!tc_internal_writes_disjoint(writes, 2, reads, 3))
    return TC_FFI_ARGUMENT;
  crl_state* state = job->data;
  size_t available = sizeof state->target_bytes;
  for (size_t i = 0; i < 2 * count; ++i) {
    const TC_bytes value = ffi_bytes(targets[i]);
    if (!value.length || !tc_internal_writes_disjoint(writes, 2, &value, 1))
      return TC_FFI_ARGUMENT;
    if (value.length > available)
      return TC_FFI_LIMIT;
    available -= value.length;
  }
  /* Copy the small target set so clients can release all pins between calls. */
  memset(state, 0, sizeof *state);
  state->address = state;
  state->capacity = job->capacity;
  uint8_t* cursor = state->target_bytes;
  for (size_t i = 0; i < count; ++i) {
    const TC_FFI_bytes serial = targets[2 * i], issuer = targets[2 * i + 1];
    memcpy(cursor, serial.data, serial.length);
    state->targets[i].serial = (TC_bytes){cursor, serial.length};
    cursor += serial.length;
    memcpy(cursor, issuer.data, issuer.length);
    state->targets[i].issuer = (TC_bytes){cursor, issuer.length};
    cursor += issuer.length;
  }
  *scratch = (TC_X509_crl_prepare_workspace){
      {(uint8_t*)native_job(state), TC_X509_crl_prepare_size()},
      {state->window, sizeof state->window},
      {state->metadata, sizeof state->metadata},
      {state->entry, sizeof state->entry},
      {state->issuer, sizeof state->issuer},
      {{state->frames, TC_FFI_FRAME_COUNT}, state->oids, FFI_CERTIFICATE_MAX_OIDS},
      {state->left, state->right, sizeof state->left / sizeof *state->left, state->attributes,
       sizeof state->attributes},
      state->matches,
      count};
  return TC_FFI_OK;
}
#endif

size_t TC_FFI_CALL TC_FFI_x509_crl_prepare_size(void)
{
#if TC_X509_NEEDS_CRL_PREPARE
  return sizeof(crl_state) + TC_X509_crl_prepare_size();
#else
  return 0;
#endif
}
size_t TC_FFI_CALL TC_FFI_x509_crl_prepare_alignment(void)
{
#if TC_X509_NEEDS_CRL_PREPARE
  const size_t alignment = TC_X509_crl_prepare_alignment();
  return alignment > offsetof(aligned_crl, state) ? alignment : offsetof(aligned_crl, state);
#else
  return 0;
#endif
}
int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_clear(const TC_FFI_workspace* job)
{
#if TC_X509_NEEDS_CRL_PREPARE
  if (!valid_storage(job))
    return TC_FFI_ARGUMENT;
  TC_X509_crl_prepare_clear(native_job(job->data));
  TC_secure_zero(job->data, job->capacity);
  return TC_FFI_OK;
#else
  (void)job;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_memory(const TC_FFI_workspace* job,
                                                   TC_FFI_bytes encoded,
                                                   const TC_FFI_bytes* targets, size_t count,
                                                   TC_FFI_limits limits, uint64_t max_read_bytes,
                                                   uint64_t max_reads, uint64_t max_entries,
                                                   size_t* work)
{
#if TC_ENABLE_X509_CRL_PREPARE_MEMORY
  TC_X509_crl_prepare_workspace scratch;
  int32_t status = initialize(job, targets, count, limits, ffi_bytes(encoded), work, &scratch);
  if (status != TC_FFI_OK)
    return status;
  crl_state* state = job->data;
  const TC_X509_crl_prepare_options options = {ffi_limits(limits), encoded.length, max_read_bytes,
                                               max_reads, max_entries};
  TC_result result = TC_X509_crl_prepare_memory(ffi_bytes(encoded), state->targets, count, &options,
                                                &scratch, work, &state->record);
  state->phase = result == TC_RESULT_OK ? CRL_READY : CRL_FAILED;
  return ffi_result(result);
#else
  (void)job;
  (void)encoded;
  (void)targets;
  (void)count;
  (void)limits;
  (void)max_read_bytes;
  (void)max_reads;
  (void)max_entries;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_X509_CRL_PREPARE_SOURCE
static TC_status fetch(void* context, uint64_t offset, uint8_t* destination, size_t length)
{
  crl_state* state = context;
  return state->read_at(state->context, offset, destination, length) == TC_FFI_OK ? TC_OK
                                                                                  : TC_ERROR;
}

static void release_reader(crl_state* state, unsigned next)
{
  state->read_at = NULL;
  state->context = NULL;
  state->phase = next;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_begin(const TC_FFI_workspace* job,
                                                  TC_FFI_crl_read_at read_at, void* context,
                                                  uint64_t length, const TC_FFI_bytes* targets,
                                                  size_t count, TC_FFI_limits limits,
                                                  uint64_t max_read_bytes, uint64_t max_reads,
                                                  uint64_t max_entries, size_t* work)
{
#if TC_ENABLE_X509_CRL_PREPARE_SOURCE
  if (!read_at)
    return TC_FFI_ARGUMENT;
  TC_X509_crl_prepare_workspace scratch;
  int32_t status = initialize(job, targets, count, limits, (TC_bytes){0}, work, &scratch);
  if (status != TC_FFI_OK)
    return status;
  crl_state* state = job->data;
  const TC_source source = {fetch, state, length};
  const TC_X509_crl_prepare_options options = {ffi_limits(limits), length, max_read_bytes,
                                               max_reads, max_entries};
  state->read_at = read_at;
  state->context = context;
  TC_X509_crl_job* started = NULL;
  TC_result result =
      TC_X509_crl_prepare_begin(&source, state->targets, count, &options, &scratch, work, &started);
  release_reader(state, result == TC_RESULT_OK ? CRL_SCANNING : CRL_FAILED);
  return ffi_result(result);
#else
  (void)job;
  (void)read_at;
  (void)context;
  (void)length;
  (void)targets;
  (void)count;
  (void)limits;
  (void)max_read_bytes;
  (void)max_reads;
  (void)max_entries;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_step(const TC_FFI_workspace* job,
                                                 TC_FFI_crl_read_at read_at, void* context,
                                                 size_t entries, size_t bytes, size_t* work,
                                                 uint32_t* complete)
{
#if TC_ENABLE_X509_CRL_PREPARE_SOURCE
  crl_state* state = current(job, CRL_SCANNING);
  if (!state)
    return TC_FFI_STATE;
  if (!read_at || !entries || !bytes || !work || !complete ||
      !ffi_workspace_disjoint(job, work, sizeof *work) ||
      !ffi_workspace_disjoint(job, complete, sizeof *complete) ||
      !tc_internal_ranges_disjoint(work, sizeof *work, complete, sizeof *complete))
    return TC_FFI_ARGUMENT;
  state->phase = 0;
  state->read_at = read_at;
  state->context = context;
  int done = 0;
  TC_result result = TC_X509_crl_prepare_step(native_job(state), entries, bytes, work, &done);
  release_reader(state, result == TC_RESULT_OK ? (done ? CRL_COMPLETE : CRL_SCANNING) : CRL_FAILED);
  if (result == TC_RESULT_OK)
    *complete = (uint32_t)done;
  return ffi_result(result);
#else
  (void)job;
  (void)read_at;
  (void)context;
  (void)entries;
  (void)bytes;
  (void)work;
  (void)complete;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_finish(const TC_FFI_workspace* job)
{
#if TC_ENABLE_X509_CRL_PREPARE_SOURCE
  crl_state* state = current(job, CRL_COMPLETE);
  if (!state)
    return TC_FFI_STATE;
  TC_result result = TC_X509_crl_prepare_finish(native_job(state), &state->record);
  if (result == TC_RESULT_OK)
    state->phase = CRL_READY;
  return ffi_result(result);
#else
  (void)job;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_X509_NEEDS_CRL_PREPARE
static int32_t output_row(const TC_FFI_workspace* job, size_t* row, size_t capacity, size_t width)
{
  if (capacity < width)
    return TC_FFI_LIMIT;
  return row && capacity <= SIZE_MAX / sizeof *row &&
                 ffi_workspace_disjoint(job, row, capacity * sizeof *row)
             ? TC_FFI_OK
             : TC_FFI_ARGUMENT;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_crl_prepared_info(const TC_FFI_workspace* job, size_t* row,
                                                  size_t capacity)
{
#if TC_X509_NEEDS_CRL_PREPARE
  const crl_state* state = current(job, CRL_READY);
  if (!state)
    return TC_FFI_STATE;
  int32_t status = output_row(job, row, capacity, 27);
  if (status != TC_FFI_OK)
    return status;
  const TC_X509_crl* crl = &state->record.crl;
  const TC_bytes fields[] = {crl->issuer,
                             crl->signature,
                             crl->signature_algorithm.oid,
                             crl->signature_algorithm.parameters,
                             crl->prepared->digest,
                             crl->extensions};
  ffi_fields(job->data, fields, 6, row);
  ffi_write_time(row + 12, &crl->this_update);
  ffi_write_time(row + 18, &crl->next_update);
  row[24] = (size_t)crl->has_next_update;
  row[25] = (size_t)crl->prepared->hash;
  row[26] = (size_t)ffi_result(state->record.policy);
  return TC_FFI_OK;
#else
  (void)job;
  (void)row;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_crl_prepared_match(const TC_FFI_workspace* job, size_t index,
                                                   size_t* row, size_t capacity)
{
#if TC_X509_NEEDS_CRL_PREPARE
  const crl_state* state = current(job, CRL_READY);
  if (!state)
    return TC_FFI_STATE;
  int32_t status = output_row(job, row, capacity, 15);
  if (status != TC_FFI_OK)
    return status;
  if (state->record.policy != TC_RESULT_OK)
    return ffi_result(state->record.policy);
  if (index >= state->record.crl.prepared->count)
    return TC_FFI_UNSUPPORTED;
  const TC_X509_crl_match* match = &state->matches[index];
  row[0] = (size_t)match->found;
  row[1] = match->reason;
  row[2] = (size_t)match->has_invalidity_date;
  ffi_write_time(row + 3, &match->revoked_at);
  ffi_write_time(row + 9, &match->invalidity_date);
  return TC_FFI_OK;
#else
  (void)job;
  (void)index;
  (void)row;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_crl_verify_prepared(const TC_FFI_workspace* job, TC_FFI_bytes spki,
                                                    size_t* work)
{
#if HOST_PREPARED_VERIFY
  const crl_state* state = current(job, CRL_READY);
  if (!state)
    return TC_FFI_STATE;
  if (!work || !ffi_workspace_disjoint(job, work, sizeof *work) ||
      !ffi_workspace_disjoint(job, spki.data, spki.length) ||
      !tc_internal_ranges_disjoint(work, sizeof *work, spki.data, spki.length))
    return TC_FFI_ARGUMENT;
  if (tc_pki_work_charge(work, spki.length) != TC_TLV_OK)
    return TC_FFI_LIMIT;
  TC_X509_public_key key;
  TC_result result = TC_X509_subject_public_key(ffi_bytes(spki), &key);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  return ffi_result(TC_X509_crl_verify_prepared(&state->record, &key, &provider, work));
#else
  (void)job;
  (void)spki;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}
