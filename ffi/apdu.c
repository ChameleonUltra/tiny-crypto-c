/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "apdu_internal.h"
#include "internal_ffi.h"

#if TC_APDU_ENABLE_COMMAND
/* Check the full ABI selectors before narrowing to a possibly short enum. */
static int command_valid(uint32_t format, uint32_t kind, TC_bytes data, size_t* size)
{
  return (format == TC_FFI_APDU_SHORT || format == TC_FFI_APDU_EXTENDED) &&
         (kind == TC_FFI_APDU_STANDARD || kind == TC_FFI_APDU_PROPRIETARY) &&
         tc_internal_writes_disjoint(&(TC_bytes){(const uint8_t*)size, sizeof *size}, 1, &data, 1);
}

static TC_APDU_length_format command_format(uint32_t format)
{
  return format == TC_FFI_APDU_SHORT ? TC_APDU_SHORT : TC_APDU_EXTENDED;
}
#endif

int32_t TC_FFI_CALL TC_FFI_apdu_command_size(uint8_t cla, TC_FFI_bytes data, uint32_t ne,
                                             uint32_t format, uint32_t kind, size_t* size)
{
#if TC_APDU_ENABLE_COMMAND
  const TC_APDU_command command = {ffi_bytes(data), ne, cla, 0, 0, 0};
  if (!command_valid(format, kind, command.data, size))
    return TC_FFI_ARGUMENT;
  if (kind == TC_FFI_APDU_STANDARD)
    return ffi_result(TC_APDU_command_size(&command, command_format(format), size));
  tc_apdu_form form = {0, 0};
  TC_APDU_result result = tc_apdu_command_check(&command, command_format(format), &form, 1);
  if (result == TC_APDU_OK)
    *size = form.size;
  return ffi_result(result);
#else
  (void)cla;
  (void)data;
  (void)ne;
  (void)format;
  (void)kind;
  (void)size;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_command_encode(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                                               TC_FFI_bytes data, uint32_t ne, uint32_t format,
                                               uint32_t kind, TC_FFI_workspace output,
                                               size_t* written)
{
#if TC_APDU_ENABLE_COMMAND
  const TC_APDU_command command = {ffi_bytes(data), ne, cla, ins, p1, p2};
  if (!command_valid(format, kind, command.data, written))
    return TC_FFI_ARGUMENT;
  const TC_APDU_length_format length = command_format(format);
  if (kind == TC_FFI_APDU_PROPRIETARY)
    return ffi_result(
        TC_APDU_proprietary_command_encode(&command, length, ffi_buffer(output), written));
  return ffi_result(TC_APDU_command_encode(&command, length, ffi_buffer(output), written));
#else
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)data;
  (void)ne;
  (void)format;
  (void)kind;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_response_read(TC_FFI_bytes encoded, uint16_t* sw)
{
#if TC_APDU_ENABLE_RESPONSE
  const TC_bytes data = ffi_bytes(encoded);
  const TC_bytes output = {(const uint8_t*)sw, sizeof *sw};
  if (!tc_internal_writes_disjoint(&output, 1, &data, 1))
    return TC_FFI_ARGUMENT;
  TC_APDU_response response;
  TC_APDU_result result = TC_APDU_response_read(data, &response);
  if (result == TC_APDU_OK)
    *sw = response.sw;
  return ffi_result(result);
#else
  (void)encoded;
  (void)sw;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_status_classify(uint16_t sw, uint32_t* status_class)
{
#if TC_APDU_ENABLE_STATUS
  if (!status_class)
    return TC_FFI_ARGUMENT;
  /* ISO/IEC 7816-4 Table 6 classes have stable ABI values regardless of enum width. */
  static const uint32_t classes[] = {
      [TC_APDU_SW_SUCCESS] = TC_FFI_APDU_SW_SUCCESS,
      [TC_APDU_SW_MORE_DATA] = TC_FFI_APDU_SW_MORE_DATA,
      [TC_APDU_SW_WARNING] = TC_FFI_APDU_SW_WARNING,
      [TC_APDU_SW_EXECUTION] = TC_FFI_APDU_SW_EXECUTION,
      [TC_APDU_SW_WRONG_LE] = TC_FFI_APDU_SW_WRONG_LE,
      [TC_APDU_SW_CHECKING] = TC_FFI_APDU_SW_CHECKING,
      [TC_APDU_SW_PROPRIETARY] = TC_FFI_APDU_SW_PROPRIETARY,
      [TC_APDU_SW_INVALID] = TC_FFI_APDU_SW_INVALID,
  };
  *status_class = classes[TC_APDU_status_classify(sw)];
  return TC_FFI_OK;
#else
  (void)sw;
  (void)status_class;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_APDU_ENABLE_CHANNEL
#include <string.h>

/* The native driver borrows these regions across calls. Keep all of them in
 * the channel allocation so a managed transport can move its own buffers. */
typedef struct {
  TC_APDU_channel native;
  TC_APDU_exchange exchange;
  TC_buffer pending;
  void* address;
  size_t capacity, max_data, response_bytes, scratch_bytes;
} apdu_storage;

typedef struct {
  char pad;
  apdu_storage storage;
} aligned_apdu;

static apdu_storage* apdu_state(const TC_FFI_workspace* channel)
{
  if (!ffi_workspace_valid(channel, offsetof(aligned_apdu, storage)) ||
      channel->capacity < sizeof(apdu_storage))
    return NULL;
  apdu_storage* state = channel->data;
  return state->address == channel->data && state->capacity == channel->capacity ? state : NULL;
}

static uint8_t* command_data(apdu_storage* state)
{
  return (uint8_t*)(state + 1) + state->scratch_bytes;
}

static int exchange_buffers(const TC_FFI_workspace* channel, TC_FFI_bytes input,
                            TC_FFI_bytes* frame, size_t* offered, uint16_t* sw)
{
  const TC_bytes reads[] = {{(const uint8_t*)channel, sizeof *channel}, ffi_bytes(input)};
  const TC_bytes writes[] = {{channel->data, channel->capacity},
                             {(const uint8_t*)frame, sizeof *frame},
                             {(const uint8_t*)offered, sizeof *offered},
                             {(const uint8_t*)sw, sw ? sizeof *sw : 0}};
  return tc_internal_writes_disjoint(writes, 4, reads, 2);
}

static void publish_command(apdu_storage* state, TC_APDU_transmission next, TC_FFI_bytes* frame,
                            size_t* offered)
{
  state->pending = next.response;
  *frame = (TC_FFI_bytes){next.command.data, next.command.length};
  *offered = next.response.capacity;
}

static size_t scratch_size(uint32_t format, size_t max_data)
{
  return format == TC_FFI_APDU_SHORT ? TC_APDU_SHORT_COMMAND_MAX_BYTES
                                     : TC_APDU_EXTENDED_COMMAND_BYTES(max_data);
}
#endif

size_t TC_FFI_CALL TC_FFI_apdu_channel_alignment(void)
{
#if TC_APDU_ENABLE_CHANNEL
  return offsetof(aligned_apdu, storage);
#else
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_apdu_channel_size(uint32_t format, size_t max_data, size_t response_bytes)
{
#if TC_APDU_ENABLE_CHANNEL
  if ((format != TC_FFI_APDU_SHORT && format != TC_FFI_APDU_EXTENDED) ||
      max_data > TC_APDU_MAX_NC || response_bytes < TC_APDU_STATUS_BYTES)
    return 0;
  const size_t fixed = sizeof(apdu_storage) + scratch_size(format, max_data) + max_data;
  return response_bytes <= SIZE_MAX - fixed ? fixed + response_bytes : 0;
#else
  (void)format;
  (void)max_data;
  (void)response_bytes;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_channel_init(const TC_FFI_workspace* channel, uint32_t format,
                                             size_t exchanges, size_t max_data,
                                             size_t response_bytes)
{
#if TC_APDU_ENABLE_CHANNEL
  const size_t required = TC_FFI_apdu_channel_size(format, max_data, response_bytes);
  if (!required || !exchanges || !ffi_workspace_valid(channel, offsetof(aligned_apdu, storage)))
    return TC_FFI_ARGUMENT;
  if (required > channel->capacity)
    return TC_FFI_LIMIT;
  apdu_storage* state = channel->data;
  const TC_APDU_channel_options options = {
      format == TC_FFI_APDU_SHORT ? TC_APDU_SHORT : TC_APDU_EXTENDED, 0, exchanges, 0, 0};
  const TC_buffer scratch = {(uint8_t*)(state + 1), scratch_size(format, max_data)};
  TC_secure_zero(channel->data, channel->capacity);
  const TC_result result = TC_APDU_channel_init_manual(&state->native, &options, scratch);
  if (result == TC_APDU_OK) {
    state->address = channel->data;
    state->capacity = channel->capacity;
    state->max_data = max_data;
    state->response_bytes = response_bytes;
    state->scratch_bytes = scratch.capacity;
  }
  return ffi_result(result);
#else
  (void)channel;
  (void)format;
  (void)exchanges;
  (void)max_data;
  (void)response_bytes;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_channel_restrict(const TC_FFI_workspace* channel,
                                                 size_t max_command, size_t max_response,
                                                 uint32_t plain_cla)
{
#if TC_APDU_ENABLE_CHANNEL
  apdu_storage* state = apdu_state(channel);
  if (!state || plain_cla > 1)
    return TC_FFI_ARGUMENT;
  if (state->pending.data)
    return TC_FFI_STATE;
  return ffi_result(TC_APDU_channel_restrict(&state->native, max_command, max_response,
                                             plain_cla ? TC_APDU_GET_RESPONSE_PLAIN_CLA : 0));
#else
  (void)channel;
  (void)max_command;
  (void)max_response;
  (void)plain_cla;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_channel_exchanges_left(const TC_FFI_workspace* channel,
                                                       size_t* left)
{
#if TC_APDU_ENABLE_CHANNEL
  apdu_storage* state = apdu_state(channel);
  if (!state || !ffi_workspace_disjoint(channel, left, sizeof *left))
    return TC_FFI_ARGUMENT;
  *left = TC_APDU_channel_exchanges_left(&state->native);
  return TC_FFI_OK;
#else
  (void)channel;
  (void)left;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_exchange_begin(const TC_FFI_workspace* channel, uint8_t cla,
                                               uint8_t ins, uint8_t p1, uint8_t p2,
                                               TC_FFI_bytes data, uint32_t ne, uint32_t kind,
                                               TC_FFI_bytes* frame, size_t* offered)
{
#if TC_APDU_ENABLE_CHANNEL
  apdu_storage* state = apdu_state(channel);
  if (!state || (kind != TC_FFI_APDU_STANDARD && kind != TC_FFI_APDU_PROPRIETARY) ||
      !exchange_buffers(channel, data, frame, offered, NULL))
    return TC_FFI_ARGUMENT;
  if (state->pending.data)
    return TC_FFI_STATE;
  if (data.length > state->max_data)
    return TC_FFI_LIMIT;
  uint8_t* saved = command_data(state);
  if (data.length)
    memcpy(saved, data.data, data.length);
  const TC_APDU_command command = {{saved, data.length}, ne, cla, ins, p1, p2};
  const TC_buffer response = {saved + state->max_data, state->response_bytes};
  TC_APDU_transmission next;
  const TC_result result = TC_APDU_exchange_begin(&state->native, &state->exchange, &command,
                                                  response, kind == TC_FFI_APDU_PROPRIETARY, &next);
  if (result == TC_APDU_OK)
    publish_command(state, next, frame, offered);
  else
    TC_secure_zero(saved, data.length);
  return ffi_result(result);
#else
  (void)channel;
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)data;
  (void)ne;
  (void)kind;
  (void)frame;
  (void)offered;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_exchange_resume(const TC_FFI_workspace* channel,
                                                TC_FFI_bytes answer, TC_FFI_bytes* frame,
                                                size_t* offered, uint16_t* sw)
{
#if TC_APDU_ENABLE_CHANNEL
  apdu_storage* state = apdu_state(channel);
  if (!state || !sw || !exchange_buffers(channel, answer, frame, offered, sw))
    return TC_FFI_ARGUMENT;
  if (!state->pending.data)
    return TC_FFI_STATE;
  /* An impossible length must reach the native transport check, which stops the channel. */
  if (answer.length && answer.length <= state->pending.capacity)
    memcpy(state->pending.data, answer.data, answer.length);
  TC_APDU_transmission next = {0};
  TC_APDU_response response;
  const TC_result result =
      TC_APDU_exchange_resume(&state->exchange, answer.length, &next, &response);
  if (result == TC_APDU_OK && next.command.length) {
    publish_command(state, next, frame, offered);
    return TC_FFI_OK;
  }
  state->pending = (TC_buffer){0};
  TC_secure_zero(command_data(state), state->max_data);
  if (result == TC_APDU_OK) {
    *frame = (TC_FFI_bytes){response.data.data, response.data.length};
    *offered = 0;
    *sw = response.sw;
  }
  return ffi_result(result);
#else
  (void)channel;
  (void)answer;
  (void)frame;
  (void)offered;
  (void)sw;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_exchange_abort(const TC_FFI_workspace* channel)
{
#if TC_APDU_ENABLE_CHANNEL
  apdu_storage* state = apdu_state(channel);
  if (!state)
    return TC_FFI_ARGUMENT;
  TC_APDU_exchange_abort(&state->exchange);
  TC_secure_zero(command_data(state), state->max_data);
  state->pending = (TC_buffer){0};
  return TC_FFI_OK;
#else
  (void)channel;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_apdu_channel_clear(const TC_FFI_workspace* channel)
{
#if TC_APDU_ENABLE_CHANNEL
  apdu_storage* state = apdu_state(channel);
  if (!state)
    return TC_FFI_ARGUMENT;
  TC_APDU_exchange_abort(&state->exchange);
  TC_APDU_channel_clear(&state->native);
  return ffi_workspace_clear(channel, offsetof(aligned_apdu, storage));
#else
  (void)channel;
  return TC_FFI_UNSUPPORTED;
#endif
}
