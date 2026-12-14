/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/scp.h>
#include "internal_ffi.h"
#include "scp_aes_message_internal.h"

/* Missing role callbacks keep the ABI callable in a restricted build. Check
 * availability before reading any caller-owned descriptor. */
typedef TC_SCP_result (*ffi_scp_response_fn)(TC_buffer, TC_bytes, uint16_t, TC_buffer, size_t*);
typedef struct {
  size_t (*size)(size_t);
  size_t (*alignment)(void);
  void (*abort_session)(TC_buffer);
  TC_SCP_result (*response_ne)(TC_buffer, uint32_t, uint32_t*);
#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
  uint32_t protocol;
  TC_SCP_result (*capacity)(TC_buffer, TC_SCP_message_operation, uint16_t, size_t, size_t*);
#endif
  TC_SCP_result (*protect)(TC_buffer, TC_SCP_command, TC_buffer, TC_SCP_command*, size_t*);
  TC_SCP_result (*unprotect)(TC_buffer, TC_SCP_command, TC_buffer, TC_SCP_command*);
  ffi_scp_response_fn protect_response;
  ffi_scp_response_fn unprotect_response;
} ffi_scp_operations;

static const ffi_scp_operations scp03 = {
#if TC_SCP_ENABLE_03
    .size = TC_SCP03_session_size,
    .alignment = TC_SCP03_session_alignment,
    .abort_session = TC_SCP03_session_abort,
    .protocol = TC_SCP03_SESSION_MAGIC,
    .capacity = TC_SCP03_message_capacity,
#if TC_SCP03_ENABLE_HOST
    .response_ne = TC_SCP03_session_response_ne,
    .protect = TC_SCP03_session_command_protect,
    .unprotect_response = TC_SCP03_session_response_unprotect,
#endif
#if TC_SCP03_ENABLE_CARD
    .unprotect = TC_SCP03_session_command_unprotect,
    .protect_response = TC_SCP03_session_response_protect,
#endif
#else
    0
#endif
};

static const ffi_scp_operations scp11 = {
#if TC_SCP_ENABLE_11
    .size = TC_SCP11_session_size,
    .alignment = TC_SCP11_session_alignment,
    .abort_session = TC_SCP11_session_abort,
    .protocol = TC_SCP11_SESSION_MAGIC,
    .capacity = TC_SCP11_message_capacity,
#if TC_SCP11_ENABLE_HOST
    .response_ne = TC_SCP11_session_response_ne,
    .protect = TC_SCP11_session_command_protect,
    .unprotect_response = TC_SCP11_session_response_unprotect,
#endif
#if TC_SCP11_ENABLE_CARD
    .unprotect = TC_SCP11_session_command_unprotect,
    .protect_response = TC_SCP11_session_response_protect,
#endif
#else
    0
#endif
};

static size_t session_size(const ffi_scp_operations* ops, size_t key_length)
{
  return ops->size ? ops->size(key_length) : 0;
}

static size_t session_alignment(const ffi_scp_operations* ops, size_t key_length)
{
  return session_size(ops, key_length) ? ops->alignment() : 0;
}

static int32_t session_clear(const ffi_scp_operations* ops, const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
  if (!ops->alignment)
    return TC_FFI_UNSUPPORTED;
  if (!ffi_workspace_valid(workspace, ops->alignment()))
    return TC_FFI_ARGUMENT;
  return ffi_result(tc_scp_aes_session_clear(ops->protocol, ffi_buffer(*workspace)));
#else
  (void)ops;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

static int32_t session_abort(const ffi_scp_operations* ops, const TC_FFI_workspace* workspace)
{
  if (!ops->abort_session)
    return TC_FFI_UNSUPPORTED;
  if (!ffi_workspace_valid(workspace, ops->alignment()))
    return TC_FFI_ARGUMENT;
  ops->abort_session(ffi_buffer(*workspace));
  return TC_FFI_OK;
}

static int32_t response_ne(const ffi_scp_operations* ops, const TC_FFI_workspace* workspace,
                           uint32_t clear_ne, uint32_t* protected_ne)
{
  if (!ops->response_ne)
    return TC_FFI_UNSUPPORTED;
  if (!protected_ne || !ffi_workspace_disjoint(workspace, protected_ne, sizeof *protected_ne))
    return TC_FFI_ARGUMENT;
  return ffi_result(ops->response_ne(ffi_buffer(*workspace), clear_ne, protected_ne));
}

static int32_t message_capacity(const ffi_scp_operations* ops, const TC_FFI_workspace* workspace,
                                uint32_t operation, uint16_t status_word, size_t input_length,
                                size_t* required)
{
#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
  if (!ops->capacity)
    return TC_FFI_UNSUPPORTED;
  if (!workspace || !required || operation < TC_FFI_SCP_COMMAND_PROTECT ||
      operation > TC_FFI_SCP_RESPONSE_UNPROTECT ||
      !tc_internal_ranges_disjoint(workspace, sizeof *workspace, required, sizeof *required))
    return TC_FFI_ARGUMENT;
  return ffi_result(ops->capacity(ffi_buffer(*workspace), (TC_SCP_message_operation)operation,
                                  status_word, input_length, required));
#else
  (void)ops;
  (void)workspace;
  (void)operation;
  (void)status_word;
  (void)input_length;
  (void)required;
  return TC_FFI_UNSUPPORTED;
#endif
}

/* Omit message processing when both protocol tables are empty. Some
 * compilers retain indirect calls even with all callbacks set to null. */
#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
static int ffi_scp_message_buffers(const TC_FFI_workspace* workspace, size_t alignment,
                                   TC_bytes input, TC_buffer output, const uint8_t* cla,
                                   size_t* written)
{
  if (!written || !ffi_workspace_valid(workspace, alignment))
    return 0;
  const TC_bytes inputs[] = {input, {(const uint8_t*)workspace, sizeof *workspace}};
  const TC_bytes writes[] = {{workspace->data, workspace->capacity},
                             {output.data, output.capacity},
                             {cla, cla ? 1u : 0u},
                             {(const uint8_t*)written, sizeof *written}};
  return tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                     sizeof inputs / sizeof inputs[0]);
}
#endif

static int32_t command(const ffi_scp_operations* ops, uint32_t operation,
                       const TC_FFI_workspace* workspace, uint8_t* cla, uint8_t ins, uint8_t p1,
                       uint8_t p2, const uint8_t* input, size_t length, uint8_t* output,
                       size_t capacity, size_t* written)
{
#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
  const int protect = operation == TC_FFI_SCP_COMMAND_PROTECT;
  if (protect ? !ops->protect : !ops->unprotect)
    return TC_FFI_UNSUPPORTED;
  const TC_bytes source = {input, length};
  const TC_buffer target = {output, capacity};
  if (!cla || !ffi_scp_message_buffers(workspace, ops->alignment(), source, target, cla, written))
    return TC_FFI_ARGUMENT;
  const TC_SCP_command request = {*cla, ins, p1, p2, source};
  TC_SCP_command result_command;
  const TC_buffer session = ffi_buffer(*workspace);
  const TC_SCP_result result =
      protect ? ops->protect(session, request, target, &result_command, written)
              : ops->unprotect(session, request, target, &result_command);
  if (result == TC_SCP_OK) {
    *cla = result_command.cla;
    *written = result_command.data.length;
  }
  return ffi_result(result);
#else
  (void)ops;
  (void)operation;
  (void)workspace;
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

static int32_t response(const ffi_scp_operations* ops, uint32_t operation,
                        const TC_FFI_workspace* workspace, uint16_t status_word,
                        const uint8_t* input, size_t length, uint8_t* output, size_t capacity,
                        size_t* written)
{
#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
  const ffi_scp_response_fn process =
      operation == TC_FFI_SCP_RESPONSE_PROTECT ? ops->protect_response : ops->unprotect_response;
  if (!process)
    return TC_FFI_UNSUPPORTED;
  const TC_bytes source = {input, length};
  const TC_buffer target = {output, capacity};
  if (!ffi_scp_message_buffers(workspace, ops->alignment(), source, target, NULL, written))
    return TC_FFI_ARGUMENT;
  return ffi_result(process(ffi_buffer(*workspace), source, status_word, target, written));
#else
  (void)ops;
  (void)operation;
  (void)workspace;
  (void)status_word;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

size_t TC_FFI_CALL TC_FFI_scp03_session_size(size_t key_length)
{
  return session_size(&scp03, key_length);
}

size_t TC_FFI_CALL TC_FFI_scp03_session_alignment(size_t key_length)
{
  return session_alignment(&scp03, key_length);
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_clear(const TC_FFI_workspace* workspace)
{
  return session_clear(&scp03, workspace);
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_response_ne(const TC_FFI_workspace* workspace,
                                                     uint32_t clear_ne, uint32_t* protected_ne)
{
  return response_ne(&scp03, workspace, clear_ne, protected_ne);
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_abort(const TC_FFI_workspace* workspace)
{
  return session_abort(&scp03, workspace);
}

int32_t TC_FFI_CALL TC_FFI_scp03_message_capacity(const TC_FFI_workspace* workspace,
                                                  uint32_t operation, uint16_t status_word,
                                                  size_t input_length, size_t* required)
{
  return message_capacity(&scp03, workspace, operation, status_word, input_length, required);
}

int32_t TC_FFI_CALL TC_FFI_scp03_command_protect(const TC_FFI_workspace* workspace, uint8_t* cla,
                                                 uint8_t ins, uint8_t p1, uint8_t p2,
                                                 const uint8_t* input, size_t length,
                                                 uint8_t* output, size_t capacity, size_t* written)
{
  return command(&scp03, TC_FFI_SCP_COMMAND_PROTECT, workspace, cla, ins, p1, p2, input, length,
                 output, capacity, written);
}

int32_t TC_FFI_CALL TC_FFI_scp03_command_unprotect(const TC_FFI_workspace* workspace, uint8_t* cla,
                                                   uint8_t ins, uint8_t p1, uint8_t p2,
                                                   const uint8_t* input, size_t length,
                                                   uint8_t* output, size_t capacity,
                                                   size_t* written)
{
  return command(&scp03, TC_FFI_SCP_COMMAND_UNPROTECT, workspace, cla, ins, p1, p2, input, length,
                 output, capacity, written);
}

int32_t TC_FFI_CALL TC_FFI_scp03_response_protect(const TC_FFI_workspace* workspace,
                                                  uint16_t status_word, const uint8_t* input,
                                                  size_t length, uint8_t* output, size_t capacity,
                                                  size_t* written)
{
  return response(&scp03, TC_FFI_SCP_RESPONSE_PROTECT, workspace, status_word, input, length,
                  output, capacity, written);
}

int32_t TC_FFI_CALL TC_FFI_scp03_response_unprotect(const TC_FFI_workspace* workspace,
                                                    uint16_t status_word, const uint8_t* input,
                                                    size_t length, uint8_t* output, size_t capacity,
                                                    size_t* written)
{
  return response(&scp03, TC_FFI_SCP_RESPONSE_UNPROTECT, workspace, status_word, input, length,
                  output, capacity, written);
}

size_t TC_FFI_CALL TC_FFI_scp11_session_size(size_t key_length)
{
  return session_size(&scp11, key_length);
}

size_t TC_FFI_CALL TC_FFI_scp11_session_alignment(size_t key_length)
{
  return session_alignment(&scp11, key_length);
}

int32_t TC_FFI_CALL TC_FFI_scp11_session_clear(const TC_FFI_workspace* workspace)
{
  return session_clear(&scp11, workspace);
}

int32_t TC_FFI_CALL TC_FFI_scp11_session_response_ne(const TC_FFI_workspace* workspace,
                                                     uint32_t clear_ne, uint32_t* protected_ne)
{
  return response_ne(&scp11, workspace, clear_ne, protected_ne);
}

int32_t TC_FFI_CALL TC_FFI_scp11_session_abort(const TC_FFI_workspace* workspace)
{
  return session_abort(&scp11, workspace);
}

int32_t TC_FFI_CALL TC_FFI_scp11_message_capacity(const TC_FFI_workspace* workspace,
                                                  uint32_t operation, uint16_t status_word,
                                                  size_t input_length, size_t* required)
{
  return message_capacity(&scp11, workspace, operation, status_word, input_length, required);
}

int32_t TC_FFI_CALL TC_FFI_scp11_command_protect(const TC_FFI_workspace* workspace, uint8_t* cla,
                                                 uint8_t ins, uint8_t p1, uint8_t p2,
                                                 const uint8_t* input, size_t length,
                                                 uint8_t* output, size_t capacity, size_t* written)
{
  return command(&scp11, TC_FFI_SCP_COMMAND_PROTECT, workspace, cla, ins, p1, p2, input, length,
                 output, capacity, written);
}

int32_t TC_FFI_CALL TC_FFI_scp11_command_unprotect(const TC_FFI_workspace* workspace, uint8_t* cla,
                                                   uint8_t ins, uint8_t p1, uint8_t p2,
                                                   const uint8_t* input, size_t length,
                                                   uint8_t* output, size_t capacity,
                                                   size_t* written)
{
  return command(&scp11, TC_FFI_SCP_COMMAND_UNPROTECT, workspace, cla, ins, p1, p2, input, length,
                 output, capacity, written);
}

int32_t TC_FFI_CALL TC_FFI_scp11_response_protect(const TC_FFI_workspace* workspace,
                                                  uint16_t status_word, const uint8_t* input,
                                                  size_t length, uint8_t* output, size_t capacity,
                                                  size_t* written)
{
  return response(&scp11, TC_FFI_SCP_RESPONSE_PROTECT, workspace, status_word, input, length,
                  output, capacity, written);
}

int32_t TC_FFI_CALL TC_FFI_scp11_response_unprotect(const TC_FFI_workspace* workspace,
                                                    uint16_t status_word, const uint8_t* input,
                                                    size_t length, uint8_t* output, size_t capacity,
                                                    size_t* written)
{
  return response(&scp11, TC_FFI_SCP_RESPONSE_UNPROTECT, workspace, status_word, input, length,
                  output, capacity, written);
}
