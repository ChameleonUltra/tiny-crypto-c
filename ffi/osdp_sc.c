/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/osdp_sc.h>
#include "internal_ffi.h"

#if TC_ENABLE_OSDP_SC
typedef struct {
  char pad;
  TC_OSDP_SC_session storage;
} aligned_session;

#define NONE ((TC_buffer){NULL, 0})

static TC_OSDP_SC_session* checked_session(const TC_FFI_workspace* workspace, TC_buffer output,
                                           TC_buffer tag, size_t* written)
{
  if (!workspace || workspace->capacity != sizeof(TC_OSDP_SC_session) ||
      (uintptr_t)workspace->data % offsetof(aligned_session, storage) != 0)
    return NULL;
  const TC_bytes descriptor = {(const uint8_t*)workspace, sizeof *workspace};
  const TC_bytes writes[] = {{workspace->data, workspace->capacity},
                             {output.data, output.capacity},
                             {tag.data, tag.capacity},
                             {(const uint8_t*)written, written ? sizeof *written : 0}};
  return tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], &descriptor, 1)
             ? workspace->data
             : NULL;
}

static int key_source_valid(uint32_t source)
{
  return source == TC_FFI_OSDP_SC_PROVISIONED || source == TC_FFI_OSDP_SC_INSTALLATION;
}
#endif

size_t TC_FFI_CALL TC_FFI_osdp_sc_session_size(void)
{
#if TC_ENABLE_OSDP_SC
  return sizeof(TC_OSDP_SC_session);
#else
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_osdp_sc_session_alignment(void)
{
#if TC_ENABLE_OSDP_SC
  return offsetof(aligned_session, storage);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_ciphertext_size(size_t plaintext, size_t* ciphertext)
{
#if TC_ENABLE_OSDP_SC
  return ffi_result(TC_OSDP_SC_ciphertext_size(plaintext, ciphertext));
#else
  (void)plaintext;
  (void)ciphertext;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_clear(const TC_FFI_workspace* workspace)
{
#if TC_ENABLE_OSDP_SC
  TC_OSDP_SC_session* session = checked_session(workspace, NONE, NONE, NULL);
  if (!session)
    return TC_FFI_ARGUMENT;
  TC_OSDP_SC_clear(session);
  return TC_FFI_OK;
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_uses_installation_key(const TC_FFI_workspace* workspace,
                                                         uint8_t* active)
{
#if TC_ENABLE_OSDP_SC
  TC_OSDP_SC_session* session =
      checked_session(workspace, (TC_buffer){active, sizeof *active}, NONE, NULL);
  if (!session)
    return TC_FFI_ARGUMENT;
  *active = (uint8_t)TC_OSDP_SC_uses_installation_key(session);
  return TC_FFI_OK;
#else
  (void)workspace;
  (void)active;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_start(const TC_FFI_workspace* workspace, uint32_t source,
                                             TC_FFI_bytes scbk, TC_FFI_bytes acu_random)
{
#if TC_ENABLE_OSDP_SC
  TC_OSDP_SC_session* session = checked_session(workspace, NONE, NONE, NULL);
  if (!session || !key_source_valid(source))
    return TC_FFI_ARGUMENT;
  const TC_OSDP_SC_key key = {(TC_OSDP_SC_key_source)source, ffi_bytes(scbk)};
  return ffi_result(TC_OSDP_SC_acu_start(session, &key, ffi_bytes(acu_random)));
#else
  (void)workspace;
  (void)source;
  (void)scbk;
  (void)acu_random;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_pd_start(const TC_FFI_workspace* workspace, uint32_t source,
                                            TC_FFI_bytes scbk, TC_FFI_bytes acu_random,
                                            TC_FFI_bytes pd_random, TC_FFI_workspace pd_proof)
{
#if TC_ENABLE_OSDP_SC
  const TC_buffer proof = ffi_buffer(pd_proof);
  TC_OSDP_SC_session* session = checked_session(workspace, proof, NONE, NULL);
  if (!session || !key_source_valid(source))
    return TC_FFI_ARGUMENT;
  const TC_OSDP_SC_key key = {(TC_OSDP_SC_key_source)source, ffi_bytes(scbk)};
  return ffi_result(
      TC_OSDP_SC_pd_start(session, &key, ffi_bytes(acu_random), ffi_bytes(pd_random), proof));
#else
  (void)workspace;
  (void)source;
  (void)scbk;
  (void)acu_random;
  (void)pd_random;
  (void)pd_proof;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_verify(const TC_FFI_workspace* workspace,
                                              TC_FFI_bytes pd_random, TC_FFI_bytes pd_proof,
                                              TC_FFI_workspace acu_proof)
{
#if TC_ENABLE_OSDP_SC
  const TC_buffer proof = ffi_buffer(acu_proof);
  TC_OSDP_SC_session* session = checked_session(workspace, proof, NONE, NULL);
  return session ? ffi_result(TC_OSDP_SC_acu_verify(session, ffi_bytes(pd_random),
                                                    ffi_bytes(pd_proof), proof))
                 : TC_FFI_ARGUMENT;
#else
  (void)workspace;
  (void)pd_random;
  (void)pd_proof;
  (void)acu_proof;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_pd_complete(const TC_FFI_workspace* workspace,
                                               TC_FFI_bytes acu_proof,
                                               TC_FFI_workspace initial_rmac)
{
#if TC_ENABLE_OSDP_SC
  const TC_buffer rmac = ffi_buffer(initial_rmac);
  TC_OSDP_SC_session* session = checked_session(workspace, rmac, NONE, NULL);
  return session ? ffi_result(TC_OSDP_SC_pd_complete(session, ffi_bytes(acu_proof), rmac))
                 : TC_FFI_ARGUMENT;
#else
  (void)workspace;
  (void)acu_proof;
  (void)initial_rmac;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_complete(const TC_FFI_workspace* workspace,
                                                TC_FFI_bytes initial_rmac)
{
#if TC_ENABLE_OSDP_SC
  TC_OSDP_SC_session* session = checked_session(workspace, NONE, NONE, NULL);
  return session ? ffi_result(TC_OSDP_SC_acu_complete(session, ffi_bytes(initial_rmac)))
                 : TC_FFI_ARGUMENT;
#else
  (void)workspace;
  (void)initial_rmac;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_seal(const TC_FFI_workspace* workspace, TC_FFI_bytes prefix,
                                        TC_FFI_bytes plaintext, TC_FFI_workspace ciphertext,
                                        TC_FFI_workspace tag)
{
#if TC_ENABLE_OSDP_SC
  const TC_buffer output = ffi_buffer(ciphertext), mac = ffi_buffer(tag);
  TC_OSDP_SC_session* session = checked_session(workspace, output, mac, NULL);
  return session ? ffi_result(TC_OSDP_SC_seal(session, ffi_bytes(prefix), ffi_bytes(plaintext),
                                              output, mac))
                 : TC_FFI_ARGUMENT;
#else
  (void)workspace;
  (void)prefix;
  (void)plaintext;
  (void)ciphertext;
  (void)tag;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_osdp_sc_open(const TC_FFI_workspace* workspace, TC_FFI_bytes prefix,
                                        TC_FFI_bytes ciphertext, TC_FFI_bytes tag,
                                        TC_FFI_workspace plaintext, size_t* written)
{
#if TC_ENABLE_OSDP_SC
  const TC_buffer output = ffi_buffer(plaintext);
  TC_OSDP_SC_session* session = checked_session(workspace, output, NONE, written);
  return session ? ffi_result(TC_OSDP_SC_open(session, ffi_bytes(prefix), ffi_bytes(ciphertext),
                                              ffi_bytes(tag), output, written))
                 : TC_FFI_ARGUMENT;
#else
  (void)workspace;
  (void)prefix;
  (void)ciphertext;
  (void)tag;
  (void)plaintext;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}
