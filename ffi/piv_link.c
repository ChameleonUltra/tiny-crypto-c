/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "piv_link_ffi.h"
#include "piv_application_ffi.h"

#if TC_PIV_COMMAND_NEEDS_LINK
typedef struct {
  TC_PIV_link native;
  TC_FFI_piv_transmit transmit;
  void* context;
  uint8_t command[TC_PIV_EXTENDED_SCRATCH_BYTES > TC_APDU_SHORT_COMMAND_MAX_BYTES
                      ? TC_PIV_EXTENDED_SCRATCH_BYTES
                      : TC_APDU_SHORT_COMMAND_MAX_BYTES];
#if TC_ENABLE_PIV_SM_APDU
  TC_PIV_SM session;
  TC_PIV_SM_workspace workspace;
  TC_PIV_SM_peer peer;
  uint8_t response[TC_PIV_SM_KEY_RESPONSE_BYTES];
  uint8_t secure[TC_PIV_SM_COMMAND_DATA_BYTES(TC_PIV_COMMAND_MAX_NC)];
#endif
#if TC_ENABLE_PIV_VCI
  TC_PIV_discovery discovery;
  uint8_t object[512];
#endif
} link_storage;

typedef struct {
  char pad;
  link_storage state;
} aligned_link;

static TC_status exchange(void* context, TC_bytes command, TC_buffer response, size_t* length)
{
  link_storage* state = context;
  /* Managed transports receive readable slices, including unused capacity. */
  if (response.capacity)
    TC_secure_zero(response.data, response.capacity);
  size_t written = 0;
  if (state->transmit(state->context, command.data, command.length, response.data,
                      response.capacity, &written) != TC_FFI_OK ||
      written > response.capacity)
    return TC_ERROR;
  *length = written;
  return TC_OK;
}

static link_storage* open_link(const TC_FFI_workspace* job)
{
  if (!ffi_workspace_valid(job, offsetof(aligned_link, state)) ||
      job->capacity < sizeof(link_storage))
    return NULL;
  link_storage* state = job->data;
  if (state->native.channel.transport.context != state ||
      state->native.channel.transport.transmit != exchange)
    return NULL;
  return state;
}

TC_PIV_link* ffi_piv_link(const TC_FFI_workspace* job)
{
  link_storage* state = open_link(job);
  return state ? &state->native : NULL;
}

#if TC_ENABLE_PIV_SM_APDU
TC_PIV_SM* ffi_piv_link_sm(const TC_FFI_workspace* job)
{
  link_storage* state = open_link(job);
  return state ? &state->session : NULL;
}
TC_PIV_SM_workspace* ffi_piv_link_sm_workspace(const TC_FFI_workspace* job)
{
  link_storage* state = open_link(job);
  return state ? &state->workspace : NULL;
}
TC_PIV_SM_peer* ffi_piv_link_peer(const TC_FFI_workspace* job)
{
  link_storage* state = open_link(job);
  return state ? &state->peer : NULL;
}
TC_buffer ffi_piv_link_peer_buffer(const TC_FFI_workspace* job)
{
  link_storage* state = open_link(job);
  return state ? (TC_buffer){state->response, sizeof state->response} : (TC_buffer){0};
}
TC_buffer ffi_piv_link_sm_scratch(const TC_FFI_workspace* job)
{
  link_storage* state = open_link(job);
  return state ? (TC_buffer){state->secure, sizeof state->secure} : (TC_buffer){0};
}
#endif

#if TC_ENABLE_PIV_VCI
TC_PIV_discovery* ffi_piv_link_discovery(const TC_FFI_workspace* job)
{
  link_storage* state = open_link(job);
  return state ? &state->discovery : NULL;
}
TC_buffer ffi_piv_link_discovery_buffer(const TC_FFI_workspace* job)
{
  link_storage* state = open_link(job);
  return state ? (TC_buffer){state->object, sizeof state->object} : (TC_buffer){0};
}
#endif

static int disjoint(const TC_FFI_workspace* job, TC_FFI_workspace response, TC_FFI_bytes input,
                    size_t* row, size_t count)
{
  if (count > SIZE_MAX / sizeof *row)
    return 0;
  const TC_bytes writes[] = {{job->data, job->capacity},
                             {response.data, response.capacity},
                             {(const uint8_t*)row, count * sizeof *row}};
  const TC_bytes reads[] = {{(const uint8_t*)job, sizeof *job}, ffi_bytes(input)};
  return tc_internal_writes_disjoint(writes, 3, reads, 2);
}
#endif

size_t TC_FFI_CALL TC_FFI_piv_link_size(void)
{
#if TC_PIV_COMMAND_NEEDS_LINK
  return sizeof(link_storage);
#else
  return 0;
#endif
}
size_t TC_FFI_CALL TC_FFI_piv_link_alignment(void)
{
#if TC_PIV_COMMAND_NEEDS_LINK
  return offsetof(aligned_link, state);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_link_init(const TC_FFI_workspace* job, TC_FFI_piv_transmit transmit,
                                         void* context, uint32_t format, uint32_t contactless,
                                         uint32_t plain_cla, size_t exchanges, size_t command_max,
                                         size_t response_max, uint32_t ne)
{
#if TC_PIV_COMMAND_NEEDS_LINK
  if (!transmit || format > TC_FFI_APDU_EXTENDED || contactless > 1 || plain_cla > 1 ||
      !ffi_workspace_valid(job, offsetof(aligned_link, state)))
    return TC_FFI_ARGUMENT;
  if (job->capacity < sizeof(link_storage))
    return TC_FFI_LIMIT;
  link_storage* state = job->data;
  const TC_PIV_link_options options = {{(TC_APDU_length_format)format,
                                        plain_cla ? TC_APDU_GET_RESPONSE_PLAIN_CLA : 0, exchanges,
                                        command_max, response_max},
                                       contactless ? TC_PIV_CONTACTLESS : TC_PIV_CONTACT,
                                       ne};
  TC_secure_zero(state, sizeof *state);
  const TC_APDU_transport transport = {exchange, state};
  const TC_buffer scratch = {state->command, sizeof state->command};
  const TC_PIV_result result = TC_PIV_link_init(&state->native, transport, &options, scratch);
  if (result == TC_PIV_OK) {
    state->context = context;
    state->transmit = transmit;
  }
  return ffi_result(result);
#else
  (void)job;
  (void)transmit;
  (void)context;
  (void)format;
  (void)contactless;
  (void)plain_cla;
  (void)exchanges;
  (void)command_max;
  (void)response_max;
  (void)ne;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_link_clear(const TC_FFI_workspace* job)
{
#if TC_PIV_COMMAND_NEEDS_LINK
  if (!ffi_workspace_valid(job, offsetof(aligned_link, state)) ||
      job->capacity < sizeof(link_storage))
    return TC_FFI_ARGUMENT;
  TC_PIV_link* link = ffi_piv_link(job);
  if (link)
    TC_PIV_link_clear(link);
  TC_secure_zero(job->data, job->capacity);
  return TC_FFI_OK;
#else
  (void)job;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_link_info(const TC_FFI_workspace* job, size_t* row, size_t count)
{
#if TC_PIV_COMMAND_NEEDS_LINK && TC_PIV_COMMAND_SELECTED(LINK_STATE)
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || !disjoint(job, (TC_FFI_workspace){0}, (TC_FFI_bytes){0}, row, count))
    return TC_FFI_ARGUMENT;
  if (count < 9)
    return TC_FFI_LIMIT;
  TC_PIV_link_info info = {0};
  TC_PIV_link_info_get(link, &info);
  row[0] = info.interface;
  row[1] = info.application;
  row[2] = info.profile;
  row[3] = info.secured;
  row[4] = info.sm_lost;
  row[5] = info.vci;
  row[6] = info.pin_verified;
  row[7] = info.sm_suite;
  row[8] = TC_PIV_link_status(link);
  return TC_FFI_OK;
#else
  (void)job;
  (void)row;
  (void)count;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_select(const TC_FFI_workspace* job, uint32_t application,
                                      uint32_t compatible, TC_FFI_workspace response, size_t* row,
                                      size_t count)
{
#if TC_PIV_COMMAND_NEEDS_LINK &&                                                                   \
    (TC_PIV_COMMAND_SELECTED(PIV_SELECT) || TC_PIV_COMMAND_SELECTED(TWIC_SELECT))
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || application < TC_PIV_APPLICATION_PIV || application > TC_PIV_APPLICATION_TWIC ||
      compatible > 1 || (compatible && application != TC_PIV_APPLICATION_TWIC) ||
      !disjoint(job, response, (TC_FFI_bytes){0}, row, count))
    return TC_FFI_ARGUMENT;
  if (count < TC_FFI_PIV_APPLICATION_ENTRIES)
    return TC_FFI_LIMIT;
  TC_PIV_application selected;
  TC_PIV_result result = TC_PIV_select(link, (TC_PIV_application_id)application,
                                       compatible ? TC_PIV_SELECT_TWIC_SUBVERSION_COMPATIBLE : 0,
                                       ffi_buffer(response), &selected);
  if (result == TC_PIV_OK)
    ffi_piv_application_layout(response.data, &selected, row);
  return ffi_result(result);
#else
  (void)job;
  (void)application;
  (void)compatible;
  (void)response;
  (void)row;
  (void)count;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_get_data(const TC_FFI_workspace* job, TC_FFI_bytes tag,
                                        TC_FFI_workspace response, size_t* written)
{
#if TC_PIV_COMMAND_NEEDS_LINK &&                                                                   \
    (TC_PIV_COMMAND_SELECTED(PIV_GET_DATA) || TC_PIV_COMMAND_SELECTED(TWIC_GET_DATA))
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || !disjoint(job, response, tag, written, 1))
    return TC_FFI_ARGUMENT;
  TC_PIV_data_object object;
  TC_PIV_result result = TC_PIV_get_data(link, ffi_bytes(tag), ffi_buffer(response), &object);
  if (result == TC_PIV_OK)
    *written = object.encoded.length;
  return ffi_result(result);
#else
  (void)job;
  (void)tag;
  (void)response;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_reference(const TC_FFI_workspace* job, uint32_t reference,
                                         uint32_t submit, TC_FFI_bytes pin,
                                         uint32_t minimum_retries, size_t* row, size_t count)
{
#if TC_PIV_COMMAND_NEEDS_LINK &&                                                                   \
    (TC_PIV_COMMAND_SELECTED(VERIFY_STATUS) || TC_PIV_COMMAND_SELECTED(PIN_VERIFY))
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || reference > UINT8_MAX || submit > 1 ||
      (!submit && (pin.length || minimum_retries)) ||
      !disjoint(job, (TC_FFI_workspace){0}, pin, row, count))
    return TC_FFI_ARGUMENT;
  if (count < 4)
    return TC_FFI_LIMIT;
  TC_PIV_reference_status status = {0};
  TC_PIV_result result = TC_PIV_UNSUPPORTED;
#if TC_PIV_COMMAND_SELECTED(VERIFY_STATUS)
  if (!submit)
    result = TC_PIV_verify_status(link, (uint8_t)reference, &status);
#endif
#if TC_PIV_COMMAND_SELECTED(PIN_VERIFY)
  if (submit)
    result = TC_PIV_pin_verify(link, (uint8_t)reference, ffi_bytes(pin), minimum_retries, &status);
#endif
  if (result == TC_PIV_OK) {
    row[0] = status.verified;
    row[1] = status.submitted;
    row[2] = status.retries_known;
    row[3] = status.retries;
  }
  return ffi_result(result);
#else
  (void)job;
  (void)reference;
  (void)submit;
  (void)pin;
  (void)minimum_retries;
  (void)row;
  (void)count;
  return TC_FFI_UNSUPPORTED;
#endif
}
