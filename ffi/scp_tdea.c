/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/scp.h>
#include "internal_ffi.h"

#if TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02
/* A standalone key set cannot be used as an authenticated session. */
enum { KEYS_01 = 0x101, KEYS_02 = 0x102 };
typedef struct {
  uint32_t protocol;
  TC_SCP_TDEA_workspace scratch;
  union {
#if TC_SCP_ENABLE_01
    TC_SCP01_session scp01;
    TC_SCP01_session_keys keys01;
#endif
#if TC_SCP_ENABLE_02
    TC_SCP02_session scp02;
    TC_SCP02_session_keys keys02;
#endif
  } session;
} tdea_storage;

typedef struct {
  char pad;
  tdea_storage storage;
} aligned_tdea_storage;

static TC_bytes region(const void* address, size_t length)
{
  return (TC_bytes){(const uint8_t*)address, length};
}

static tdea_storage* storage_from(const TC_FFI_workspace* workspace)
{
  return workspace && workspace->data && workspace->capacity == sizeof(tdea_storage) &&
                 (uintptr_t)workspace->data % offsetof(aligned_tdea_storage, storage) == 0 &&
                 tc_internal_span_valid(workspace->data, workspace->capacity) &&
                 tc_internal_ranges_disjoint(workspace, sizeof *workspace, workspace->data,
                                             workspace->capacity)
             ? (tdea_storage*)workspace->data
             : NULL;
}

static int buffers_valid(const TC_FFI_workspace* workspace, TC_bytes first, TC_bytes second,
                         TC_bytes third, const TC_bytes* inputs, size_t count)
{
  const TC_bytes writes[] = {region(workspace->data, workspace->capacity), first, second, third};
  const TC_bytes descriptor = region(workspace, sizeof *workspace);
  return tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs, count) &&
         tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], &descriptor, 1);
}

#define NONE ((TC_bytes){NULL, 0})

#if TC_SCP01_ENABLE_HOST || TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_HOST || TC_SCP02_ENABLE_CARD
static TC_SCP_command native_command(const TC_FFI_scp_tdea_command* command)
{
  return (TC_SCP_command){command->cla, command->ins, command->p1, command->p2,
                          ffi_bytes(command->data)};
}

static void export_command(TC_FFI_scp_tdea_command* output, TC_SCP_command native)
{
  *output = (TC_FFI_scp_tdea_command){
      native.cla, native.ins, native.p1, native.p2, {native.data.data, native.data.length}};
}
#endif

#if TC_SCP01_ENABLE_HOST
#define SCP01_HOST(storage, operation, ...)                                                        \
  case TC_FFI_SCP01:                                                                               \
    outcome = TC_SCP01_##operation(&(storage)->session.scp01, __VA_ARGS__);                        \
    break;
#else
#define SCP01_HOST(storage, operation, ...)
#endif
#if TC_SCP02_ENABLE_HOST
#define SCP02_HOST(storage, operation, ...)                                                        \
  case TC_FFI_SCP02:                                                                               \
    outcome = TC_SCP02_##operation(&(storage)->session.scp02, __VA_ARGS__);                        \
    break;
#else
#define SCP02_HOST(storage, operation, ...)
#endif
#if TC_SCP01_ENABLE_CARD
#define SCP01_CARD(storage, operation, ...)                                                        \
  case TC_FFI_SCP01:                                                                               \
    outcome = TC_SCP01_##operation(&(storage)->session.scp01, __VA_ARGS__);                        \
    break;
#else
#define SCP01_CARD(storage, operation, ...)
#endif
#if TC_SCP02_ENABLE_CARD
#define SCP02_CARD(storage, operation, ...)                                                        \
  case TC_FFI_SCP02:                                                                               \
    outcome = TC_SCP02_##operation(&(storage)->session.scp02, __VA_ARGS__);                        \
    break;
#else
#define SCP02_CARD(storage, operation, ...)
#endif
#endif

int32_t TC_FFI_CALL TC_FFI_scp_tdea_implementation_check(uint32_t protocol, uint8_t implementation)
{
  switch (protocol) {
#if TC_SCP_ENABLE_01
  case TC_FFI_SCP01:
    return ffi_result(TC_SCP01_implementation_check(implementation));
#endif
#if TC_SCP_ENABLE_02
  case TC_FFI_SCP02:
    return ffi_result(TC_SCP02_implementation_check(implementation));
#endif
  default:
    (void)implementation;
    return TC_FFI_UNSUPPORTED;
  }
}

size_t TC_FFI_CALL TC_FFI_scp_tdea_session_size(uint32_t protocol)
{
  switch (protocol) {
#if TC_SCP_ENABLE_01
  case TC_FFI_SCP01:
    return sizeof(tdea_storage);
#endif
#if TC_SCP_ENABLE_02
  case TC_FFI_SCP02:
    return sizeof(tdea_storage);
#endif
  default:
    return 0;
  }
}

size_t TC_FFI_CALL TC_FFI_scp_tdea_session_alignment(uint32_t protocol)
{
#if TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02
  return TC_FFI_scp_tdea_session_size(protocol) ? offsetof(aligned_tdea_storage, storage) : 0;
#else
  (void)protocol;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_session_clear(const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02
  tdea_storage* storage = storage_from(workspace);
  if (!storage)
    return TC_FFI_ARGUMENT;
#if TC_SCP_ENABLE_01
  if (storage->protocol == KEYS_01)
    TC_SCP01_session_keys_clear(&storage->session.keys01);
#endif
#if TC_SCP_ENABLE_02
  if (storage->protocol == KEYS_02)
    TC_SCP02_session_keys_clear(&storage->session.keys02);
#endif
  TC_secure_zero(storage, sizeof *storage);
  return TC_FFI_OK;
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_session_abort(const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02
  tdea_storage* storage = storage_from(workspace);
  if (!storage)
    return TC_FFI_ARGUMENT;
  switch (storage->protocol) {
#if TC_SCP_ENABLE_01
  case TC_FFI_SCP01:
    if (storage->session.scp01.workspace != &storage->scratch)
      return TC_FFI_ARGUMENT;
    TC_SCP01_session_abort(&storage->session.scp01);
    return TC_FFI_OK;
#endif
#if TC_SCP_ENABLE_02
  case TC_FFI_SCP02:
    if (storage->session.scp02.workspace != &storage->scratch)
      return TC_FFI_ARGUMENT;
    TC_SCP02_session_abort(&storage->session.scp02);
    return TC_FFI_OK;
#endif
  default:
    return TC_FFI_INVALID;
  }
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp02_derive_card_challenge(const TC_FFI_workspace* workspace,
                                                       TC_FFI_bytes command_mac_key,
                                                       TC_FFI_bytes application_aid,
                                                       TC_FFI_workspace output)
{
#if TC_SCP02_ENABLE_CARD
  tdea_storage* storage = storage_from(workspace);
  if (!storage)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {ffi_bytes(command_mac_key), ffi_bytes(application_aid)};
  if (!buffers_valid(workspace, region(output.data, output.capacity), NONE, NONE, reads,
                     sizeof reads / sizeof reads[0]))
    return TC_FFI_ARGUMENT;
  return ffi_result(
      TC_SCP02_pseudorandom_challenge(&storage->scratch, reads[0], reads[1], ffi_buffer(output)));
#else
  (void)workspace;
  (void)command_mac_key;
  (void)application_aid;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

static int32_t initialize_tdea(int keys_only, const TC_FFI_workspace* workspace,
                               const TC_FFI_scp_tdea_configuration* configuration,
                               const TC_FFI_scp_tdea_challenges* challenges)
{
#if TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !configuration || !challenges ||
      (!keys_only && configuration->role != TC_FFI_SCP_HOST &&
       configuration->role != TC_FFI_SCP_CARD))
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {region(configuration, sizeof *configuration),
                            region(challenges, sizeof *challenges),
                            ffi_bytes(configuration->encryption_key),
                            ffi_bytes(configuration->mac_key),
                            ffi_bytes(configuration->data_encryption_key),
                            ffi_bytes(challenges->host),
                            ffi_bytes(challenges->card),
                            ffi_bytes(challenges->sequence_counter),
                            ffi_bytes(challenges->application_aid)};
  if (!buffers_valid(workspace, NONE, NONE, NONE, reads, sizeof reads / sizeof reads[0]) ||
      (storage->protocol && storage->protocol != configuration->protocol))
    return TC_FFI_ARGUMENT;
  TC_SCP_result outcome;
  if (keys_only) {
    if (storage->protocol || reads[8].length)
      return TC_FFI_ARGUMENT;
    switch (configuration->protocol) {
#if TC_SCP_ENABLE_01
    case TC_FFI_SCP01:
      if (reads[4].length || reads[7].length)
        return TC_FFI_ARGUMENT;
      outcome = TC_SCP01_session_keys_derive(&storage->scratch, reads[2], reads[3], reads[5],
                                             reads[6], &storage->session.keys01);
      if (outcome == TC_SCP_OK)
        storage->protocol = KEYS_01;
      break;
#endif
#if TC_SCP_ENABLE_02
    case TC_FFI_SCP02:
      outcome = TC_SCP02_session_keys_derive(&storage->scratch, reads[2], reads[3], reads[4],
                                             reads[7], &storage->session.keys02);
      if (outcome == TC_SCP_OK)
        storage->protocol = KEYS_02;
      break;
#endif
    default:
      return TC_FFI_UNSUPPORTED;
    }
    return ffi_result(outcome);
  }
  const TC_SCP_role role = (TC_SCP_role)configuration->role;
  switch (configuration->protocol) {
#if TC_SCP_ENABLE_01
  case TC_FFI_SCP01: {
    const TC_SCP01_session_request request = {
        role, configuration->implementation, reads[2], reads[3], reads[5], reads[6]};
    if (reads[4].length || reads[7].length || reads[8].length)
      return TC_FFI_ARGUMENT;
    outcome = TC_SCP01_session_init(&storage->session.scp01, &request, &storage->scratch);
    break;
  }
#endif
#if TC_SCP_ENABLE_02
  case TC_FFI_SCP02: {
    const TC_SCP02_session_request request = {role,     configuration->implementation,
                                              reads[2], reads[3],
                                              reads[4], reads[7],
                                              reads[8], reads[5],
                                              reads[6]};
    outcome = TC_SCP02_session_init(&storage->session.scp02, &request, &storage->scratch);
    break;
  }
#endif
  default:
    return TC_FFI_UNSUPPORTED;
  }
  if (outcome == TC_SCP_OK)
    storage->protocol = configuration->protocol;
  return ffi_result(outcome);
#else
  (void)keys_only;
  (void)workspace;
  (void)configuration;
  (void)challenges;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_session_init(const TC_FFI_workspace* workspace,
                                                 const TC_FFI_scp_tdea_configuration* configuration,
                                                 const TC_FFI_scp_tdea_challenges* challenges)
{
  return initialize_tdea(0, workspace, configuration, challenges);
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_derive_keys(const TC_FFI_workspace* workspace,
                                                const TC_FFI_scp_tdea_configuration* configuration,
                                                const TC_FFI_scp_tdea_challenges* challenges)
{
  return initialize_tdea(1, workspace, configuration, challenges);
}

static int32_t tdea_proof(const TC_FFI_workspace* workspace, uint32_t sender,
                          const TC_FFI_scp_tdea_challenges* challenges, TC_FFI_workspace output,
                          const TC_FFI_bytes* proof)
{
#if TC_SCP01_ENABLE_HOST || TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_HOST || TC_SCP02_ENABLE_CARD
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !challenges || challenges->application_aid.length ||
      (sender != TC_FFI_SCP_HOST && sender != TC_FFI_SCP_CARD))
    return TC_FFI_ARGUMENT;
  const TC_bytes host = ffi_bytes(challenges->host);
  const TC_bytes card = ffi_bytes(challenges->card);
  const TC_bytes counter = ffi_bytes(challenges->sequence_counter);
  const TC_bytes reads[] = {region(challenges, sizeof *challenges), host, card, counter,
                            proof ? ffi_bytes(*proof) : NONE};
  if (!buffers_valid(workspace, region(output.data, output.capacity), NONE, NONE, reads, 5))
    return TC_FFI_ARGUMENT;
  switch (storage->protocol) {
#if TC_SCP01_ENABLE_HOST || TC_SCP01_ENABLE_CARD
  case KEYS_01: {
    const TC_bytes key = region(storage->session.keys01.encryption, TC_SCP_TDEA_KEY_BYTES);
    if (counter.length)
      return TC_FFI_ARGUMENT;
#if TC_SCP01_ENABLE_HOST
    if (!proof && sender == TC_FFI_SCP_HOST)
      return ffi_result(
          TC_SCP01_host_cryptogram(&storage->scratch, key, host, card, ffi_buffer(output)));
    if (proof && sender == TC_FFI_SCP_CARD)
      return ffi_result(
          TC_SCP01_card_cryptogram_verify(&storage->scratch, key, host, card, ffi_bytes(*proof)));
#endif
#if TC_SCP01_ENABLE_CARD
    if (!proof && sender == TC_FFI_SCP_CARD)
      return ffi_result(
          TC_SCP01_card_cryptogram(&storage->scratch, key, host, card, ffi_buffer(output)));
    if (proof && sender == TC_FFI_SCP_HOST)
      return ffi_result(
          TC_SCP01_host_cryptogram_verify(&storage->scratch, key, host, card, ffi_bytes(*proof)));
#endif
    break;
  }
#endif
#if TC_SCP02_ENABLE_HOST || TC_SCP02_ENABLE_CARD
  case KEYS_02: {
    const TC_bytes key = region(storage->session.keys02.encryption, TC_SCP_TDEA_KEY_BYTES);
#if TC_SCP02_ENABLE_HOST
    if (!proof && sender == TC_FFI_SCP_HOST)
      return ffi_result(TC_SCP02_host_cryptogram(&storage->scratch, key, host, counter, card,
                                                 ffi_buffer(output)));
    if (proof && sender == TC_FFI_SCP_CARD)
      return ffi_result(TC_SCP02_card_cryptogram_verify(&storage->scratch, key, host, counter, card,
                                                        ffi_bytes(*proof)));
#endif
#if TC_SCP02_ENABLE_CARD
    if (!proof && sender == TC_FFI_SCP_CARD)
      return ffi_result(TC_SCP02_card_cryptogram(&storage->scratch, key, host, counter, card,
                                                 ffi_buffer(output)));
    if (proof && sender == TC_FFI_SCP_HOST)
      return ffi_result(TC_SCP02_host_cryptogram_verify(&storage->scratch, key, host, counter, card,
                                                        ffi_bytes(*proof)));
#endif
    break;
  }
#endif
  default:
    return TC_FFI_INVALID;
  }
#else
  (void)workspace;
  (void)sender;
  (void)challenges;
  (void)output;
  (void)proof;
#endif
  return TC_FFI_UNSUPPORTED;
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_cryptogram(const TC_FFI_workspace* workspace, uint32_t sender,
                                               const TC_FFI_scp_tdea_challenges* challenges,
                                               TC_FFI_workspace output)
{
  return tdea_proof(workspace, sender, challenges, output, NULL);
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_verify_cryptogram(const TC_FFI_workspace* workspace,
                                                      uint32_t sender,
                                                      const TC_FFI_scp_tdea_challenges* challenges,
                                                      TC_FFI_bytes proof)
{
  return tdea_proof(workspace, sender, challenges, (TC_FFI_workspace){NULL, 0}, &proof);
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_card_cryptogram(const TC_FFI_workspace* workspace,
                                                    TC_FFI_workspace output)
{
#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
  tdea_storage* storage = storage_from(workspace);
  if (!storage ||
      !buffers_valid(workspace, region(output.data, output.capacity), NONE, NONE, NULL, 0))
    return TC_FFI_ARGUMENT;
  TC_SCP_result outcome;
  switch (storage->protocol) {
    SCP01_CARD(storage, card_session_cryptogram, ffi_buffer(output))
    SCP02_CARD(storage, card_session_cryptogram, ffi_buffer(output))
  default:
    outcome = TC_SCP_UNSUPPORTED;
    break;
  }
  return ffi_result(outcome);
#else
  (void)workspace;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_host_verify(const TC_FFI_workspace* workspace,
                                                TC_FFI_bytes cryptogram)
{
#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
  tdea_storage* storage = storage_from(workspace);
  const TC_bytes input = ffi_bytes(cryptogram);
  if (!storage || !buffers_valid(workspace, NONE, NONE, NONE, &input, 1))
    return TC_FFI_ARGUMENT;
  TC_SCP_result outcome;
  switch (storage->protocol) {
    SCP01_HOST(storage, session_authenticate_peer, input)
    SCP02_HOST(storage, session_authenticate_peer, input)
  default:
    outcome = TC_SCP_UNSUPPORTED;
    break;
  }
  return ffi_result(outcome);
#else
  (void)workspace;
  (void)cryptogram;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_host_external_command(const TC_FFI_workspace* workspace,
                                                          uint8_t cla, uint8_t security_level,
                                                          TC_FFI_workspace output,
                                                          TC_FFI_scp_tdea_command* command)
{
#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !command ||
      !buffers_valid(workspace, region(output.data, output.capacity),
                     region(command, sizeof *command), NONE, NULL, 0))
    return TC_FFI_ARGUMENT;
  TC_SCP_command native = {0};
  TC_SCP_result outcome;
  switch (storage->protocol) {
    SCP01_HOST(storage, host_external_command, cla, security_level, ffi_buffer(output), &native)
    SCP02_HOST(storage, host_external_command, cla, security_level, ffi_buffer(output), &native)
  default:
    outcome = TC_SCP_UNSUPPORTED;
    break;
  }
  if (outcome == TC_SCP_OK)
    export_command(command, native);
  return ffi_result(outcome);
#else
  (void)workspace;
  (void)cla;
  (void)security_level;
  (void)output;
  (void)command;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_host_external_finish(const TC_FFI_workspace* workspace,
                                                         uint16_t status_word)
{
#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
  tdea_storage* storage = storage_from(workspace);
  if (!storage)
    return TC_FFI_ARGUMENT;
  TC_SCP_result outcome;
  switch (storage->protocol) {
    SCP01_HOST(storage, host_external_finish, status_word)
    SCP02_HOST(storage, host_external_finish, status_word)
  default:
    outcome = TC_SCP_UNSUPPORTED;
    break;
  }
  return ffi_result(outcome);
#else
  (void)workspace;
  (void)status_word;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_card_external_accept(const TC_FFI_workspace* workspace,
                                                         const TC_FFI_scp_tdea_command* command)
{
#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !command)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {region(command, sizeof *command), ffi_bytes(command->data)};
  if (!buffers_valid(workspace, NONE, NONE, NONE, reads, sizeof reads / sizeof reads[0]))
    return TC_FFI_ARGUMENT;
  TC_SCP_result outcome;
  switch (storage->protocol) {
    SCP01_CARD(storage, card_external_accept, native_command(command))
    SCP02_CARD(storage, card_external_accept, native_command(command))
  default:
    outcome = TC_SCP_UNSUPPORTED;
    break;
  }
  return ffi_result(outcome);
#else
  (void)workspace;
  (void)command;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_command_protect(const TC_FFI_workspace* workspace,
                                                    const TC_FFI_scp_tdea_command* command,
                                                    TC_FFI_workspace output, size_t* written)
{
#if TC_SCP01_ENABLE_HOST || TC_SCP02_ENABLE_HOST
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !command || !written)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {region(command, sizeof *command), ffi_bytes(command->data)};
  if (!buffers_valid(workspace, region(output.data, output.capacity),
                     region(written, sizeof *written), NONE, reads, sizeof reads / sizeof reads[0]))
    return TC_FFI_ARGUMENT;
  TC_SCP_result outcome;
  switch (storage->protocol) {
    SCP01_HOST(storage, command_protect, native_command(command), ffi_buffer(output), written)
    SCP02_HOST(storage, command_protect, native_command(command), ffi_buffer(output), written)
  default:
    outcome = TC_SCP_UNSUPPORTED;
    break;
  }
  return ffi_result(outcome);
#else
  (void)workspace;
  (void)command;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp_tdea_command_unprotect(const TC_FFI_workspace* workspace,
                                                      TC_FFI_bytes apdu, TC_FFI_workspace plaintext,
                                                      TC_FFI_scp_tdea_command* command)
{
#if TC_SCP01_ENABLE_CARD || TC_SCP02_ENABLE_CARD
  tdea_storage* storage = storage_from(workspace);
  const TC_bytes input = ffi_bytes(apdu);
  if (!storage || !command ||
      !buffers_valid(workspace, region(plaintext.data, plaintext.capacity),
                     region(command, sizeof *command), NONE, &input, 1))
    return TC_FFI_ARGUMENT;
  TC_SCP_command native = {0};
  TC_SCP_result outcome;
  switch (storage->protocol) {
    SCP01_CARD(storage, command_unprotect, input, ffi_buffer(plaintext), &native)
    SCP02_CARD(storage, command_unprotect, input, ffi_buffer(plaintext), &native)
  default:
    outcome = TC_SCP_UNSUPPORTED;
    break;
  }
  if (outcome == TC_SCP_OK)
    export_command(command, native);
  return ffi_result(outcome);
#else
  (void)workspace;
  (void)apdu;
  (void)plaintext;
  (void)command;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp02_response_protect(const TC_FFI_workspace* workspace,
                                                  const TC_FFI_scp_tdea_command* command,
                                                  TC_FFI_bytes data, uint16_t status_word,
                                                  TC_FFI_workspace output, size_t* written)
{
#if TC_SCP02_ENABLE_CARD
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !command || !written)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {region(command, sizeof *command), ffi_bytes(command->data),
                            ffi_bytes(data)};
  if (!buffers_valid(workspace, region(output.data, output.capacity),
                     region(written, sizeof *written), NONE, reads, sizeof reads / sizeof reads[0]))
    return TC_FFI_ARGUMENT;
  return storage->protocol == TC_FFI_SCP02
             ? ffi_result(TC_SCP02_response_protect(&storage->session.scp02,
                                                    native_command(command), ffi_bytes(data),
                                                    status_word, ffi_buffer(output), written))
             : TC_FFI_UNSUPPORTED;
#else
  (void)workspace;
  (void)command;
  (void)data;
  (void)status_word;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp02_response_unprotect(const TC_FFI_workspace* workspace,
                                                    const TC_FFI_scp_tdea_command* command,
                                                    TC_FFI_bytes response,
                                                    TC_FFI_workspace plaintext, size_t* written,
                                                    uint16_t* status_word)
{
#if TC_SCP02_ENABLE_HOST
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !command || !written || !status_word)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {region(command, sizeof *command), ffi_bytes(command->data),
                            ffi_bytes(response)};
  if (!buffers_valid(workspace, region(plaintext.data, plaintext.capacity),
                     region(written, sizeof *written), region(status_word, sizeof *status_word),
                     reads, sizeof reads / sizeof reads[0]))
    return TC_FFI_ARGUMENT;
  return storage->protocol == TC_FFI_SCP02
             ? ffi_result(TC_SCP02_response_unprotect(&storage->session.scp02,
                                                      native_command(command), ffi_bytes(response),
                                                      ffi_buffer(plaintext), written, status_word))
             : TC_FFI_UNSUPPORTED;
#else
  (void)workspace;
  (void)command;
  (void)response;
  (void)plaintext;
  (void)written;
  (void)status_word;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp02_begin_rmac(const TC_FFI_workspace* workspace,
                                            const TC_FFI_scp_tdea_command* command)
{
#if TC_SCP_ENABLE_02
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !command)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {region(command, sizeof *command), ffi_bytes(command->data)};
  if (!buffers_valid(workspace, NONE, NONE, NONE, reads, sizeof reads / sizeof reads[0]))
    return TC_FFI_ARGUMENT;
  return storage->protocol == TC_FFI_SCP02
             ? ffi_result(TC_SCP02_begin_rmac(&storage->session.scp02, native_command(command)))
             : TC_FFI_UNSUPPORTED;
#else
  (void)workspace;
  (void)command;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp02_card_end_rmac(const TC_FFI_workspace* workspace,
                                               const TC_FFI_scp_tdea_command* command,
                                               TC_FFI_workspace current_rmac)
{
#if TC_SCP02_ENABLE_CARD
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !command)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {region(command, sizeof *command), ffi_bytes(command->data)};
  if (!buffers_valid(workspace, region(current_rmac.data, current_rmac.capacity), NONE, NONE, reads,
                     sizeof reads / sizeof reads[0]))
    return TC_FFI_ARGUMENT;
  return storage->protocol == TC_FFI_SCP02
             ? ffi_result(TC_SCP02_card_end_rmac(&storage->session.scp02, native_command(command),
                                                 ffi_buffer(current_rmac)))
             : TC_FFI_UNSUPPORTED;
#else
  (void)workspace;
  (void)command;
  (void)current_rmac;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp02_host_end_rmac(const TC_FFI_workspace* workspace,
                                               const TC_FFI_scp_tdea_command* command,
                                               uint16_t status_word, TC_FFI_bytes received_rmac)
{
#if TC_SCP02_ENABLE_HOST
  tdea_storage* storage = storage_from(workspace);
  if (!storage || !command)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {region(command, sizeof *command), ffi_bytes(command->data),
                            ffi_bytes(received_rmac)};
  if (!buffers_valid(workspace, NONE, NONE, NONE, reads, sizeof reads / sizeof reads[0]))
    return TC_FFI_ARGUMENT;
  return storage->protocol == TC_FFI_SCP02
             ? ffi_result(TC_SCP02_host_end_rmac(&storage->session.scp02, native_command(command),
                                                 status_word, ffi_bytes(received_rmac)))
             : TC_FFI_UNSUPPORTED;
#else
  (void)workspace;
  (void)command;
  (void)status_word;
  (void)received_rmac;
  return TC_FFI_UNSUPPORTED;
#endif
}
