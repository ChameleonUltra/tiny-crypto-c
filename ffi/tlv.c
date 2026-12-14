/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "parse_internal.h"
#include <string.h>

#define TLV_STREAM (TC_TLV_ENABLE_STREAM && TC_TLV_STREAM_PROFILES)
#define TLV_EVENTS (TC_TLV_WALK_PROFILES || TLV_STREAM)

#define TLV_READERS (TC_TLV_HEADER_PROFILES || TC_TLV_READ_PROFILES || TC_TLV_TREE_PROFILES)
#if TC_ENABLE_TLV && (TC_TLV_ENCODE_PROFILES || TLV_READERS || TC_TLV_CURSOR_PROFILES || TLV_EVENTS)
/* Keep the ABI selectors independent of the native enum representation. */
static const TC_TLV_profile profiles[] = {
    [TC_FFI_TLV_DER] = TC_TLV_DER,
    [TC_FFI_TLV_ISO7816] = TC_TLV_ISO7816,
    [TC_FFI_TLV_BER] = TC_TLV_BER,
    [TC_FFI_TLV_ISO7816_PAD_ZERO] = TC_TLV_ISO7816_PAD_ZERO,
    [TC_FFI_TLV_ISO7816_PAD_ZERO_FF] = TC_TLV_ISO7816_PAD_ZERO_FF,
};
#endif

int32_t TC_FFI_CALL TC_FFI_tlv_encoded_size(uint32_t profile, const uint8_t* tag, size_t tag_length,
                                            size_t value_length, size_t* size)
{
#if TC_ENABLE_TLV && TC_TLV_ENCODE_PROFILES
  if (profile >= sizeof profiles / sizeof profiles[0])
    return TC_FFI_ARGUMENT;
  return ffi_result(
      TC_TLV_encoded_size((TC_bytes){tag, tag_length}, value_length, profiles[profile], size));
#else
  (void)profile;
  (void)tag;
  (void)tag_length;
  (void)value_length;
  (void)size;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_tlv_encode(uint32_t profile, const uint8_t* tag, size_t tag_length,
                                      const uint8_t* value, size_t value_length, uint8_t* output,
                                      size_t capacity, size_t* written)
{
#if TC_ENABLE_TLV && TC_TLV_ENCODE_PROFILES
  if (profile >= sizeof profiles / sizeof profiles[0])
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_TLV_encode((TC_bytes){tag, tag_length}, (TC_bytes){value, value_length},
                                  profiles[profile], (TC_buffer){output, capacity}, written));
#else
  (void)profile;
  (void)tag;
  (void)tag_length;
  (void)value;
  (void)value_length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_TLV && (TLV_READERS || TC_TLV_CURSOR_PROFILES || TLV_EVENTS)
static void write_layout(size_t* layout, const TC_TLV_header* header, size_t value_length,
                         size_t encoded_length)
{
  layout[0] = header->tag_length;
  layout[1] = header->header_length;
  layout[2] = header->number;
  layout[3] = header->tag_class;
  layout[4] = header->constructed;
  layout[5] = header->indefinite;
  layout[6] = value_length;
  layout[7] = encoded_length;
}
#endif

enum read_kind { HEADER, ELEMENT, TREE };

#if TC_ENABLE_TLV && TC_TLV_TREE_PROFILES
static TC_TLV_result read_tree(TC_bytes input, TC_TLV_profile profile, const TC_TLV_limits* limits,
                               TC_TLV_element* element)
{
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_TLV_frames storage = {frames, TC_FFI_FRAME_COUNT};
  return TC_TLV_read_tree(input, profile, limits, storage, element);
}
#endif

static int32_t read_layout(enum read_kind kind, uint32_t profile, TC_FFI_bytes input,
                           TC_FFI_limits limits, size_t* layout, size_t capacity)
{
#if TC_ENABLE_TLV && TLV_READERS
  if (capacity < TC_FFI_TLV_LAYOUT_ENTRIES)
    return TC_FFI_LIMIT;
  if (profile >= sizeof profiles / sizeof profiles[0] || capacity > SIZE_MAX / sizeof *layout)
    return TC_FFI_ARGUMENT;
  const TC_bytes bytes = ffi_bytes(input);
  const TC_bytes output = {(const uint8_t*)layout, capacity * sizeof *layout};
  if (!tc_internal_writes_disjoint(&output, 1, &bytes, 1))
    return TC_FFI_ARGUMENT;

  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_element element = {0};
  TC_TLV_result result;
  switch (kind) {
#if TC_TLV_HEADER_PROFILES
  case HEADER:
    result = TC_TLV_header_read(bytes, profiles[profile], &bounds, &element.header);
    break;
#endif
#if TC_TLV_READ_PROFILES
  case ELEMENT:
    result = TC_TLV_read(bytes, profiles[profile], &bounds, &element);
    break;
#endif
#if TC_TLV_TREE_PROFILES
  case TREE:
    result = read_tree(bytes, profiles[profile], &bounds, &element);
    break;
#endif
  default:
    return TC_FFI_UNSUPPORTED;
  }
  if (result != TC_TLV_OK)
    return ffi_result(result);
  write_layout(layout, &element.header,
               kind == HEADER ? element.header.length : element.value.length,
               element.encoded.length);
  return TC_FFI_OK;
#else
  (void)kind;
  (void)profile;
  (void)input;
  (void)limits;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_tlv_header_read(uint32_t profile, TC_FFI_bytes input,
                                           TC_FFI_limits limits, size_t* layout, size_t capacity)
{
  return read_layout(HEADER, profile, input, limits, layout, capacity);
}

int32_t TC_FFI_CALL TC_FFI_tlv_read(uint32_t profile, TC_FFI_bytes input, TC_FFI_limits limits,
                                    size_t* layout, size_t capacity)
{
  return read_layout(ELEMENT, profile, input, limits, layout, capacity);
}

int32_t TC_FFI_CALL TC_FFI_tlv_read_tree(uint32_t profile, TC_FFI_bytes input, TC_FFI_limits limits,
                                         size_t* layout, size_t capacity)
{
  return read_layout(TREE, profile, input, limits, layout, capacity);
}

#if TC_ENABLE_TLV && TC_TLV_CURSOR_PROFILES
/* Rebind to the current input address on every call. A child receives the
 * complete parent encoding, so only the parent header needs rereading. */
static TC_TLV_result open_cursor(TC_TLV_reader* reader, TC_bytes bytes, TC_TLV_profile profile,
                                 TC_TLV_limits limits, uint32_t child, size_t* base)
{
  TC_TLV_result result = TC_TLV_reader_init(reader, bytes, profile, &limits);
  if (result != TC_TLV_OK || !child)
    return result;
  TC_TLV_element parent;
  result = TC_TLV_next(reader, &parent);
  if (result != TC_TLV_OK)
    return result == TC_TLV_END ? TC_TLV_ARGUMENT : result;
  if (parent.encoded.length != bytes.length)
    return TC_TLV_ARGUMENT;
  *base = parent.header.header_length;
  return TC_TLV_reader_child(reader, reader, &parent);
}
#endif

int32_t TC_FFI_CALL TC_FFI_tlv_next(uint32_t profile, TC_FFI_bytes input, TC_FFI_limits limits,
                                    uint32_t child, size_t* cursor, size_t capacity)
{
#if TC_ENABLE_TLV && TC_TLV_CURSOR_PROFILES
  if (capacity < TC_FFI_TLV_CURSOR_ENTRIES)
    return TC_FFI_LIMIT;
  if (capacity > SIZE_MAX / sizeof *cursor || child > 1 ||
      profile >= sizeof profiles / sizeof profiles[0])
    return TC_FFI_ARGUMENT;
  const TC_bytes bytes = ffi_bytes(input);
  const TC_bytes storage = {(const uint8_t*)cursor, capacity * sizeof *cursor};
  if (!tc_internal_writes_disjoint(&storage, 1, &bytes, 1))
    return TC_FFI_ARGUMENT;
  TC_TLV_reader reader;
  size_t base = 0;
  TC_TLV_result result =
      open_cursor(&reader, bytes, profiles[profile], ffi_limits(limits), child, &base);
  if (result != TC_TLV_OK)
    return ffi_result(result);
  if (cursor[0] > input.length || (cursor[0] && cursor[0] < base))
    return TC_FFI_ARGUMENT;
  reader.offset = cursor[0] ? cursor[0] - base : 0;
  reader.elements = cursor[1];
  TC_TLV_element element;
  result = TC_TLV_next(&reader, &element);
  if (result == TC_TLV_OK || result == TC_TLV_END) {
    cursor[0] = base + reader.offset;
    cursor[1] = reader.elements;
    if (result == TC_TLV_OK)
      write_layout(cursor + 2, &element.header, element.value.length, element.encoded.length);
  }
  return ffi_result(result);
#else
  (void)profile;
  (void)input;
  (void)limits;
  (void)child;
  (void)cursor;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_TLV && TLV_EVENTS
typedef struct {
  TC_FFI_tlv_visit visit;
  void* context;
  int failed;
} event_sink;

static void emit_event(void* user, const TC_TLV_event* event)
{
  event_sink* sink = user;
  if (sink->failed)
    return;
  static const uint32_t kinds[] = {[TC_TLV_BEGIN] = TC_FFI_TLV_BEGIN,
                                   [TC_TLV_VALUE] = TC_FFI_TLV_VALUE,
                                   [TC_TLV_CLOSE] = TC_FFI_TLV_CLOSE};
  size_t layout[TC_FFI_TLV_LAYOUT_ENTRIES];
  const int begin = event->kind == TC_TLV_BEGIN;
  if (begin)
    write_layout(layout, &event->header, event->header.length, 0);
  sink->failed = sink->visit(sink->context, kinds[event->kind], event->offset, event->depth,
                             event->bytes.data, event->bytes.length, begin ? layout : NULL) != 0;
}
#endif

int32_t TC_FFI_CALL TC_FFI_tlv_walk(uint32_t profile, TC_FFI_bytes input, TC_FFI_limits limits,
                                    TC_FFI_tlv_visit visit, void* context)
{
#if TC_ENABLE_TLV && TC_TLV_WALK_PROFILES
  if (profile >= sizeof profiles / sizeof profiles[0] ||
      !tc_internal_span_valid(input.data, input.length))
    return TC_FFI_ARGUMENT;
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  event_sink sink = {visit, context, 0};
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_result result =
      TC_TLV_walk(ffi_bytes(input), profiles[profile], &bounds,
                  (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT}, visit ? emit_event : NULL, &sink);
  return sink.failed ? TC_FFI_SINK_ERROR : ffi_result(result);
#else
  (void)profile;
  (void)input;
  (void)limits;
  (void)visit;
  (void)context;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_TLV && TLV_STREAM
/* Host storage can be unaligned and move between calls. Rebind frames
 * locally, retain only active frames and never store callback pointers. */
typedef struct {
  uint32_t marker;
  TC_TLV_stream parser;
} stream_state;

#define STREAM_READY UINT32_C(0x544c5601)
#define STREAM_BUSY UINT32_C(0x544c5602)

static int32_t stream_storage(const TC_FFI_workspace* workspace)
{
  if (!ffi_workspace_valid(workspace, 1))
    return TC_FFI_ARGUMENT;
  return workspace->capacity < TC_FFI_tlv_stream_size() ? TC_FFI_LIMIT : TC_FFI_OK;
}

static int32_t load_stream(const TC_FFI_workspace* workspace, stream_state* state)
{
  int32_t status = stream_storage(workspace);
  if (status != TC_FFI_OK)
    return status;
  memcpy(state, workspace->data, sizeof *state);
  if (state->marker != STREAM_READY || state->parser.depth > TC_FFI_FRAME_COUNT ||
      state->parser.used > sizeof state->parser.header)
    return TC_FFI_STATE;
  return ffi_result(state->parser.error);
}

static void store_stream(const TC_FFI_workspace* workspace, stream_state* state)
{
  if (state->parser.depth)
    memcpy((uint8_t*)workspace->data + sizeof *state, state->parser.frames,
           state->parser.depth * sizeof(TC_TLV_frame));
  state->parser.frames = NULL;
  memcpy(workspace->data, state, sizeof *state);
}
#endif

size_t TC_FFI_CALL TC_FFI_tlv_stream_size(void)
{
#if TC_ENABLE_TLV && TLV_STREAM
  return sizeof(stream_state) + TC_FFI_FRAME_COUNT * sizeof(TC_TLV_frame);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_tlv_stream_init(const TC_FFI_workspace* workspace, uint32_t profile,
                                           TC_FFI_limits limits)
{
#if TC_ENABLE_TLV && TLV_STREAM
  int32_t status = stream_storage(workspace);
  if (status != TC_FFI_OK)
    return status;
  if (profile >= sizeof profiles / sizeof profiles[0])
    return TC_FFI_ARGUMENT;
  stream_state state;
  memset(&state, 0, sizeof state);
  state.marker = STREAM_READY;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_TLV_result result = TC_TLV_stream_init(&state.parser, profiles[profile], &bounds,
                                            (TC_TLV_frames){frames, TC_FFI_FRAME_COUNT});
  if (result == TC_TLV_OK)
    store_stream(workspace, &state);
  return ffi_result(result);
#else
  (void)workspace;
  (void)profile;
  (void)limits;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_tlv_stream_feed(const TC_FFI_workspace* workspace, TC_FFI_bytes chunk,
                                           TC_FFI_tlv_visit visit, void* context)
{
#if TC_ENABLE_TLV && TLV_STREAM
  stream_state state;
  int32_t status = load_stream(workspace, &state);
  if (status != TC_FFI_OK)
    return status;
  if (!ffi_workspace_disjoint(workspace, chunk.data, chunk.length))
    return TC_FFI_ARGUMENT;
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  state.parser.capacity = TC_FFI_FRAME_COUNT;
  state.parser.frames = frames;
  if (state.parser.depth)
    memcpy(frames, (const uint8_t*)workspace->data + sizeof state,
           state.parser.depth * sizeof *frames);
  const uint32_t busy = STREAM_BUSY;
  memcpy(workspace->data, &busy, sizeof busy);
  event_sink sink = {visit, context, 0};
  TC_TLV_result result =
      TC_TLV_stream_feed(&state.parser, ffi_bytes(chunk), visit ? emit_event : NULL, &sink);
  if (sink.failed)
    result = state.parser.error = TC_RESULT_SINK_ERROR;
  store_stream(workspace, &state);
  TC_secure_zero(&state, sizeof state);
  return ffi_result(result);
#else
  (void)workspace;
  (void)chunk;
  (void)visit;
  (void)context;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_tlv_stream_finish(const TC_FFI_workspace* workspace)
{
#if TC_ENABLE_TLV && TLV_STREAM
  stream_state state;
  int32_t status = load_stream(workspace, &state);
  if (status != TC_FFI_OK)
    return status;
  TC_TLV_result result = TC_TLV_stream_finish(&state.parser);
  memcpy(workspace->data, &state, sizeof state);
  return ffi_result(result);
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}
