/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/piv_sm.h>
#include "internal_ffi.h"
#include <string.h>

#if TC_PIV_SM_CORE
typedef struct {
  TC_PIV_SM channel;
  TC_PIV_SM_workspace scratch;
} sm_storage;

typedef struct {
  char pad;
  sm_storage value;
} aligned_sm;

static sm_storage* storage(const TC_FFI_workspace* session)
{
  if (!ffi_workspace_valid(session, offsetof(aligned_sm, value)) ||
      session->capacity < sizeof(sm_storage))
    return NULL;
  return (sm_storage*)(void*)session->data;
}

static TC_bytes span(TC_FFI_workspace buffer)
{
  return (TC_bytes){buffer.data, buffer.capacity};
}

static int32_t confirmation_status(TC_status status)
{
  if (status == TC_MISMATCH)
    return TC_FFI_AUTH;
  return status == TC_OK ? TC_FFI_OK : TC_FFI_INVALID;
}
#endif

size_t TC_FFI_CALL TC_FFI_piv_sm_workspace_size(void)
{
#if TC_PIV_SM_CORE
  return sizeof(sm_storage);
#else
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_piv_sm_workspace_alignment(void)
{
#if TC_PIV_SM_CORE
  return offsetof(aligned_sm, value);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_get_state(const TC_FFI_workspace* session, uint32_t* state)
{
#if TC_PIV_SM_CORE
  sm_storage* s = storage(session);
  if (!s || !ffi_workspace_disjoint(session, state, sizeof *state))
    return TC_FFI_ARGUMENT;
  *state = (uint32_t)TC_PIV_SM_get_state(&s->channel);
  return TC_FFI_OK;
#else
  (void)session;
  (void)state;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_clear(const TC_FFI_workspace* session)
{
#if TC_PIV_SM_CORE
  sm_storage* s = storage(session);
  if (!s)
    return TC_FFI_ARGUMENT;
  TC_PIV_SM_clear(&s->channel);
  TC_secure_zero(&s->scratch, sizeof s->scratch);
  return TC_FFI_OK;
#else
  (void)session;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_begin(const TC_FFI_workspace* session, uint32_t suite,
                                        TC_FFI_bytes host_id, const TC_FFI_entropy* entropy,
                                        TC_FFI_workspace public_key)
{
#if TC_PIV_SM_CORE
  sm_storage* s = storage(session);
  if (!s || !entropy || !entropy->fill || host_id.length != 8 ||
      (suite != TC_FFI_PIV_SM_CS2 && suite != TC_FFI_PIV_SM_CS7))
    return TC_FFI_ARGUMENT;
  if ((suite == TC_FFI_PIV_SM_CS2 && !TC_PIV_SM_HAS_CS2) ||
      (suite == TC_FFI_PIV_SM_CS7 && !TC_PIV_SM_HAS_CS7))
    return TC_FFI_UNSUPPORTED;
  if (public_key.capacity < (suite == TC_FFI_PIV_SM_CS2 ? 65u : 97u))
    return TC_FFI_LIMIT;
  const TC_bytes outputs[] = {span(*session), span(public_key)};
  const TC_bytes inputs[] = {ffi_bytes(host_id),
                             {(const uint8_t*)entropy, sizeof *entropy},
                             {(const uint8_t*)session, sizeof *session}};
  if (!tc_internal_writes_disjoint(outputs, 2, inputs, 3))
    return TC_FFI_ARGUMENT;
  TC_PIV_SM_handshake handshake;
  TC_FFI_entropy source = *entropy;
  const TC_random_source random = {ffi_entropy_fill, &source};
  if (TC_PIV_SM_begin(&s->channel, (TC_PIV_SM_suite)suite, host_id.data, random, &handshake,
                      &s->scratch) != TC_OK)
    return TC_FFI_ENTROPY;
  memcpy(public_key.data, handshake.public_key.data, handshake.public_key.length);
  return TC_FFI_OK;
#else
  (void)session;
  (void)suite;
  (void)host_id;
  (void)entropy;
  (void)public_key;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_finish(const TC_FFI_workspace* session, TC_FFI_bytes certificate,
                                         TC_FFI_bytes nonce, TC_FFI_bytes cryptogram,
                                         uint32_t card_control, TC_FFI_bytes authenticated_key)
{
#if TC_PIV_SM_CORE
  sm_storage* s = storage(session);
  if (!s || card_control > UINT8_MAX)
    return TC_FFI_ARGUMENT;
  if (TC_PIV_SM_get_state(&s->channel) != TC_PIV_SM_ESTABLISHING)
    return TC_FFI_STATE;
  const TC_bytes inputs[] = {ffi_bytes(certificate), ffi_bytes(nonce), ffi_bytes(cryptogram),
                             ffi_bytes(authenticated_key)};
  const TC_bytes output = span(*session);
  if (!tc_internal_writes_disjoint(&output, 1, inputs, 4))
    return TC_FFI_ARGUMENT;
  const TC_PIV_SM_peer peer = {inputs[0], inputs[1], inputs[2], (uint8_t)card_control};
  return confirmation_status(TC_PIV_SM_finish(&s->channel, &peer, inputs[3], &s->scratch));
#else
  (void)session;
  (void)certificate;
  (void)nonce;
  (void)cryptogram;
  (void)card_control;
  (void)authenticated_key;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_peer_matches(const TC_FFI_workspace* session,
                                               TC_FFI_bytes certificate)
{
#if TC_PIV_SM_CORE
  sm_storage* s = storage(session);
  if (!s || !ffi_workspace_disjoint(session, certificate.data, certificate.length))
    return TC_FFI_ARGUMENT;
  return TC_PIV_SM_peer_matches(&s->channel, ffi_bytes(certificate)) ? TC_FFI_OK : TC_FFI_INVALID;
#else
  (void)session;
  (void)certificate;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_ciphertext_size(size_t length, size_t* size)
{
#if TC_PIV_SM_CORE
  if (!size)
    return TC_FFI_ARGUMENT;
  return TC_PIV_SM_ciphertext_size(length, size) == TC_OK ? TC_FFI_OK : TC_FFI_LIMIT;
#else
  (void)length;
  (void)size;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_protect(const TC_FFI_workspace* session, TC_FFI_bytes plaintext,
                                          TC_FFI_bytes prefix, TC_FFI_bytes suffix,
                                          TC_FFI_workspace ciphertext, TC_FFI_workspace tag)
{
#if TC_PIV_SM_CORE
  sm_storage* s = storage(session);
  if (!s)
    return TC_FFI_ARGUMENT;
  if (TC_PIV_SM_get_state(&s->channel) != TC_PIV_SM_READY)
    return TC_FFI_STATE;
  size_t needed, written;
  if (TC_PIV_SM_ciphertext_size(plaintext.length, &needed) != TC_OK ||
      ciphertext.capacity < needed || tag.capacity < 8)
    return TC_FFI_LIMIT;
  const TC_bytes outputs[] = {span(*session), span(ciphertext), span(tag)};
  const TC_bytes inputs[] = {ffi_bytes(prefix),
                             ffi_bytes(suffix),
                             ffi_bytes(plaintext),
                             {(const uint8_t*)session, sizeof *session}};
  if (!tc_internal_writes_disjoint(outputs, 3, inputs, 4))
    return TC_FFI_ARGUMENT;
  const TC_bytes authenticated[] = {inputs[0], {ciphertext.data, needed}, inputs[1]};
  const TC_PIV_SM_protect_request request = {inputs[2], ffi_buffer(ciphertext), authenticated, 3};
  return ffi_result(
      TC_PIV_SM_protect(&s->channel, &request, &written, ffi_buffer(tag), &s->scratch));
#else
  (void)session;
  (void)plaintext;
  (void)prefix;
  (void)suffix;
  (void)ciphertext;
  (void)tag;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_unprotect(const TC_FFI_workspace* session,
                                            TC_FFI_bytes ciphertext, TC_FFI_bytes prefix,
                                            TC_FFI_bytes suffix, TC_FFI_bytes tag,
                                            TC_FFI_workspace plaintext, size_t* written)
{
#if TC_PIV_SM_CORE
  sm_storage* s = storage(session);
  if (!s || tag.length != 8 || ciphertext.length % 16)
    return TC_FFI_ARGUMENT;
  if (TC_PIV_SM_get_state(&s->channel) != TC_PIV_SM_PENDING)
    return TC_FFI_STATE;
  if (plaintext.capacity < ciphertext.length)
    return TC_FFI_LIMIT;
  const TC_bytes outputs[] = {
      span(*session), span(plaintext), {(const uint8_t*)written, sizeof *written}};
  const TC_bytes inputs[] = {ffi_bytes(prefix),
                             ffi_bytes(ciphertext),
                             ffi_bytes(suffix),
                             ffi_bytes(tag),
                             {(const uint8_t*)session, sizeof *session}};
  if (!tc_internal_writes_disjoint(outputs, 3, inputs, 5))
    return TC_FFI_ARGUMENT;
  const TC_PIV_SM_unprotect_request request = {inputs[1], inputs[3], inputs, 3};
  return confirmation_status(
      TC_PIV_SM_unprotect(&s->channel, &request, ffi_buffer(plaintext), written, &s->scratch));
#else
  (void)session;
  (void)ciphertext;
  (void)prefix;
  (void)suffix;
  (void)tag;
  (void)plaintext;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}
