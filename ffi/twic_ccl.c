/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/twic_ccl.h>
#include "internal_ffi.h"
#include <string.h>

int32_t TC_FFI_CALL TC_FFI_twic_ccl_contains(const uint8_t* csv, size_t csv_length,
                                             const uint8_t* fascn, size_t fascn_length,
                                             size_t max_records, uint32_t* listed)
{
#if TC_CCL_SELECTED(CSV_LOOKUP)
  const TC_bytes inputs[] = {{csv, csv_length}, {fascn, fascn_length}};
  const TC_bytes output = {(const uint8_t*)listed, sizeof *listed};
  int found;
  if (!tc_internal_writes_disjoint(&output, 1, inputs, 2))
    return TC_FFI_ARGUMENT;
  TC_TWIC_CCL_result result = TC_TWIC_CCL_contains(inputs[0], inputs[1], max_records, &found);
  if (result == TC_TWIC_CCL_OK)
    *listed = (uint32_t)found;
  return ffi_result(result);
#else
  (void)csv;
  (void)csv_length;
  (void)fascn;
  (void)fascn_length;
  (void)max_records;
  (void)listed;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_check_freshness(uint64_t published_at, uint64_t received_at,
                                                    uint64_t now, uint64_t max_age,
                                                    uint64_t minimum_publication)
{
#if TC_CCL_SELECTED(FRESHNESS)
  const TC_TWIC_CCL_metadata metadata = {published_at, received_at};
  const TC_TWIC_CCL_freshness_policy policy = {now, max_age, minimum_publication};
  return ffi_result(TC_TWIC_CCL_check_freshness(&metadata, &policy));
#else
  (void)published_at;
  (void)received_at;
  (void)now;
  (void)max_age;
  (void)minimum_publication;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_CCL_SELECTED(ROW) || TC_CCL_SELECTED(STREAM)
static void pack_record(uint8_t* bytes, const TC_TWIC_CCL_record* record)
{
  memcpy(bytes, record->fascn, TC_TWIC_CCL_FASCN_BYTES);
  uint8_t* date = bytes + TC_TWIC_CCL_FASCN_BYTES;
  date[0] = (uint8_t)(record->year >> 8);
  date[1] = (uint8_t)record->year;
  date[2] = record->month;
  date[3] = record->day;
}
#endif

#if TC_CCL_SELECTED(STREAM)
typedef struct {
  TC_TWIC_CCL_stream native;
  TC_FFI_twic_ccl_visit visit;
  void* context;
} ccl_import;
typedef struct {
  char pad;
  ccl_import value;
} aligned_import;

static TC_status visit_record(void* context, const TC_TWIC_CCL_record* record)
{
  ccl_import* stream = context;
  uint8_t bytes[TC_FFI_TWIC_CCL_RECORD_BYTES];
  pack_record(bytes, record);
  return stream->visit(stream->context, bytes) == TC_FFI_OK ? TC_OK : TC_ERROR;
}

static ccl_import* import_of(const TC_FFI_workspace* workspace)
{
  if (!ffi_workspace_valid(workspace, offsetof(aligned_import, value)) ||
      workspace->capacity < sizeof(ccl_import))
    return NULL;
  ccl_import* stream = workspace->data;
  if (stream->native.context != stream || stream->native.visit != visit_record || stream->visit)
    return NULL;
  return stream;
}
#endif

int32_t TC_FFI_CALL TC_FFI_twic_ccl_read(TC_FFI_bytes line, TC_FFI_workspace record)
{
#if TC_CCL_SELECTED(ROW)
  const TC_bytes input = ffi_bytes(line), output = {record.data, record.capacity};
  if (record.capacity < TC_FFI_TWIC_CCL_RECORD_BYTES)
    return TC_FFI_LIMIT;
  if (!tc_internal_writes_disjoint(&output, 1, &input, 1))
    return TC_FFI_ARGUMENT;
  TC_TWIC_CCL_record parsed;
  TC_result result = TC_TWIC_CCL_read(input, &parsed);
  if (result == TC_TWIC_CCL_OK)
    pack_record(record.data, &parsed);
  return ffi_result(result);
#else
  (void)line;
  (void)record;
  return TC_FFI_UNSUPPORTED;
#endif
}

size_t TC_FFI_CALL TC_FFI_twic_ccl_stream_size(void)
{
#if TC_CCL_SELECTED(STREAM)
  return sizeof(ccl_import);
#else
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_twic_ccl_stream_alignment(void)
{
#if TC_CCL_SELECTED(STREAM)
  return offsetof(aligned_import, value);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_stream_init(const TC_FFI_workspace* workspace, size_t max_bytes,
                                                size_t max_records)
{
#if TC_CCL_SELECTED(STREAM)
  if (!ffi_workspace_valid(workspace, offsetof(aligned_import, value)))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < sizeof(ccl_import))
    return TC_FFI_LIMIT;
  ccl_import* stream = workspace->data;
  *stream = (ccl_import){0};
  return ffi_result(
      TC_TWIC_CCL_stream_init(&stream->native, max_bytes, max_records, visit_record, stream));
#else
  (void)workspace;
  (void)max_bytes;
  (void)max_records;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_stream_update(const TC_FFI_workspace* workspace,
                                                  TC_FFI_bytes chunk, TC_FFI_twic_ccl_visit visit,
                                                  void* context)
{
#if TC_CCL_SELECTED(STREAM)
  ccl_import* stream = import_of(workspace);
  if (!stream)
    return TC_FFI_ARGUMENT;
  if (stream->native.error != TC_TWIC_CCL_OK)
    return ffi_result(stream->native.error);
  if (!visit || !ffi_workspace_disjoint(workspace, chunk.data, chunk.length)) {
    /* A rejected chunk invalidates the entire staged import. */
    stream->native.error = TC_TWIC_CCL_ARGUMENT;
    return TC_FFI_ARGUMENT;
  }
  /* Managed callback storage is live for this call only. */
  stream->visit = visit;
  stream->context = context;
  TC_result result = TC_TWIC_CCL_stream_update(&stream->native, ffi_bytes(chunk));
  stream->visit = NULL;
  stream->context = NULL;
  return ffi_result(result);
#else
  (void)workspace;
  (void)chunk;
  (void)visit;
  (void)context;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_stream_finish(const TC_FFI_workspace* workspace)
{
#if TC_CCL_SELECTED(STREAM)
  ccl_import* stream = import_of(workspace);
  if (!stream)
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_TWIC_CCL_stream_finish(&stream->native));
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_clear(const TC_FFI_workspace* workspace)
{
#if TC_ENABLE_TWIC_CCL
  return ffi_workspace_clear(workspace, 1);
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}
