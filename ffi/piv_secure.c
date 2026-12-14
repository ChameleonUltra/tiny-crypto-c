/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "piv_link_ffi.h"
#include "x509_internal.h"
#include <tiny_crypto/piv_sm_authenticate.h>
#include <tiny_crypto/piv_vci.h>
#include <tiny_crypto/x509_crypto.h>
#include <string.h>

#define HOST_LINK_AUTHENTICATE                                                                     \
  (TC_ENABLE_PIV_SM_APDU && TC_PIV_SM_NEEDS_AUTHENTICATE && TC_X509_EXPOSE_CERTIFICATE_READ &&     \
   TC_X509_NATIVE_SELECTED(MESSAGE))
#if HOST_LINK_AUTHENTICATE
#include "signature_internal.h"
#endif

int32_t TC_FFI_CALL TC_FFI_piv_sm_key_request(const TC_FFI_workspace* job, uint32_t suite,
                                              TC_FFI_bytes host_id, const TC_FFI_entropy* entropy,
                                              TC_FFI_workspace peer, size_t* written)
{
#if TC_ENABLE_PIV_SM_APDU
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || !entropy || !entropy->fill || host_id.length != 8 ||
      (suite != TC_FFI_PIV_SM_CS2 && suite != TC_FFI_PIV_SM_CS7))
    return TC_FFI_ARGUMENT;
  if (peer.capacity < TC_FFI_PIV_PEER_BYTES)
    return TC_FFI_LIMIT;
  const TC_bytes writes[] = {{job->data, job->capacity},
                             {peer.data, peer.capacity},
                             {(const uint8_t*)written, sizeof *written}};
  const TC_bytes reads[] = {ffi_bytes(host_id),
                            {(const uint8_t*)entropy, sizeof *entropy},
                            {(const uint8_t*)job, sizeof *job}};
  if (!tc_internal_writes_disjoint(writes, 3, reads, 3))
    return TC_FFI_ARGUMENT;
  TC_FFI_entropy source = *entropy;
  TC_PIV_SM_peer* response = ffi_piv_link_peer(job);
  TC_result result = TC_PIV_SM_key_request(
      link, ffi_piv_link_sm(job), (TC_PIV_SM_suite)suite, host_id.data,
      (TC_random_source){ffi_entropy_fill, &source}, ffi_piv_link_peer_buffer(job), response,
      ffi_piv_link_sm_workspace(job));
  if (result != TC_PIV_OK)
    return ffi_result(result);
  const size_t prefix = 1 + response->nonce.length + response->cryptogram.length;
  if (prefix + response->certificate.length > peer.capacity) {
    TC_PIV_link_unsecure(link);
    return TC_FFI_LIMIT;
  }
  uint8_t* bytes = peer.data;
  bytes[0] = response->card_control;
  memcpy(bytes + 1, response->nonce.data, response->nonce.length);
  memcpy(bytes + 1 + response->nonce.length, response->cryptogram.data,
         response->cryptogram.length);
  memcpy(bytes + prefix, response->certificate.data, response->certificate.length);
  *written = prefix + response->certificate.length;
  return TC_FFI_OK;
#else
  (void)job;
  (void)suite;
  (void)host_id;
  (void)entropy;
  (void)peer;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_sm_authenticate_response(const TC_FFI_workspace* job,
                                                        TC_FFI_bytes signer,
                                                        TC_FFI_bytes intermediate,
                                                        TC_FFI_bytes expected_uuid,
                                                        TC_FFI_limits limits, size_t* work)
{
#if HOST_LINK_AUTHENTICATE
  if (!ffi_piv_link(job) || !ffi_workspace_disjoint(job, work, sizeof *work) ||
      (expected_uuid.length && expected_uuid.length != 16))
    return TC_FFI_ARGUMENT;
  const TC_bytes inputs[] = {ffi_bytes(signer), ffi_bytes(intermediate), ffi_bytes(expected_uuid)};
  const TC_bytes outputs[] = {{job->data, job->capacity}, {(const uint8_t*)work, sizeof *work}};
  if (!tc_internal_writes_disjoint(outputs, 2, inputs, 3))
    return TC_FFI_ARGUMENT;
  TC_PIV_SM* session = ffi_piv_link_sm(job);
  if (TC_PIV_SM_get_state(session) != TC_PIV_SM_ESTABLISHING)
    return TC_FFI_STATE;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_certificate cert;
  TC_result result = ffi_read_certificate(inputs[0], &bounds, work, &cert);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  const TC_PIV_SM_authentication request = {
      *ffi_piv_link_peer(job), inputs[1], inputs[2], &cert, &bounds, &provider};
  TC_PIV_SM_authentication_workspace workspace;
  return ffi_result(TC_PIV_SM_authenticate_response(session, &request, work, &workspace));
#else
  (void)job;
  (void)signer;
  (void)intermediate;
  (void)expected_uuid;
  (void)limits;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_link_secure(const TC_FFI_workspace* job)
{
#if TC_ENABLE_PIV_SM_APDU
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link)
    return TC_FFI_ARGUMENT;
  TC_result result =
      TC_PIV_link_secure(link, ffi_piv_link_sm_workspace(job), ffi_piv_link_sm_scratch(job));
#if TC_ENABLE_PIV_VCI
  /* A policy authenticated in an earlier session cannot establish this VCI. */
  if (result == TC_PIV_OK)
    *ffi_piv_link_discovery(job) = (TC_PIV_discovery){0};
#endif
  return ffi_result(result);
#else
  (void)job;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_link_unsecure(const TC_FFI_workspace* job)
{
#if TC_ENABLE_PIV_SM_APDU
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link)
    return TC_FFI_ARGUMENT;
  TC_PIV_link_unsecure(link);
  return TC_FFI_OK;
#else
  (void)job;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_link_sm_peer_matches(const TC_FFI_workspace* job,
                                                    TC_FFI_bytes certificate)
{
#if TC_ENABLE_PIV_SM_APDU
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || !ffi_workspace_disjoint(job, certificate.data, certificate.length))
    return TC_FFI_ARGUMENT;
  return TC_PIV_link_sm_peer_matches(link, ffi_bytes(certificate)) ? TC_FFI_OK : TC_FFI_INVALID;
#else
  (void)job;
  (void)certificate;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_discovery_get(const TC_FFI_workspace* job, uint32_t profile,
                                             TC_FFI_workspace policy)
{
#if TC_ENABLE_PIV_VCI
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || profile > TC_PIV_DISCOVERY_TWIC ||
      !ffi_workspace_disjoint(job, policy.data, policy.capacity))
    return TC_FFI_ARGUMENT;
  if (policy.capacity < TC_FFI_PIV_POLICY_BYTES)
    return TC_FFI_LIMIT;
  TC_PIV_discovery* discovery = ffi_piv_link_discovery(job);
  *discovery = (TC_PIV_discovery){0};
  TC_result result = TC_PIV_discovery_get(link, (TC_PIV_discovery_profile)profile,
                                          ffi_piv_link_discovery_buffer(job), discovery);
  if (result != TC_PIV_OK)
    return ffi_result(result);
  uint8_t* bytes = policy.data;
  memcpy(bytes, discovery->aid.data, 11);
  bytes[11] = discovery->policy;
  bytes[12] = discovery->preference;
  bytes[13] = discovery->secured;
  return TC_FFI_OK;
#else
  (void)job;
  (void)profile;
  (void)policy;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_vci_establish(const TC_FFI_workspace* job, TC_FFI_bytes pairing_code,
                                             uint32_t* mode)
{
#if TC_ENABLE_PIV_VCI
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || !ffi_workspace_disjoint(job, mode, sizeof *mode) ||
      !ffi_workspace_disjoint(job, pairing_code.data, pairing_code.length) ||
      !tc_internal_ranges_disjoint(mode, sizeof *mode, pairing_code.data, pairing_code.length))
    return TC_FFI_ARGUMENT;
  const TC_PIV_discovery* discovery = ffi_piv_link_discovery(job);
  if (!discovery->secured)
    return TC_FFI_STATE;
  TC_PIV_vci_mode selected;
  TC_result result = TC_PIV_vci_establish(link, discovery, ffi_bytes(pairing_code), &selected);
  if (result == TC_PIV_OK)
    *mode = (uint32_t)selected;
  return ffi_result(result);
#else
  (void)job;
  (void)pairing_code;
  (void)mode;
  return TC_FFI_UNSUPPORTED;
#endif
}
