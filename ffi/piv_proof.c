/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "piv_proof_internal.h"
#include "piv_link_ffi.h"
#include <tiny_crypto/x509_crypto.h>

#define HOST_PIV_PARAMS (TC_ENABLE_PIV_KEY_PROOF && TC_X509_EXPOSE_CERTIFICATE_READ)
#define HOST_PIV_TRANSPORT                                                                         \
  (TC_ENABLE_PIV_COMMAND && TC_PIV_COMMAND_NEEDS_LINK && TC_X509_NATIVE_SELECTED(DIGEST) &&        \
   TC_X509_EXPOSE_CERTIFICATE_READ)
#define HOST_PIV_PROOF (HOST_PIV_TRANSPORT && TC_ENABLE_PIV_KEY_PROOF)
#define HOST_TWIC_PROOF (HOST_PIV_TRANSPORT && TC_ENABLE_TWIC_NEXGEN_KEY_PROOF)

int32_t TC_FFI_CALL TC_FFI_piv_key_parameters_select(TC_FFI_bytes certificate,
                                                     const uint32_t* policy, TC_FFI_limits limits,
                                                     size_t* work, uint32_t* fields, size_t count)
{
#if HOST_PIV_PARAMS
  if (count < 5 || limits.max_depth > TC_FFI_FRAME_COUNT)
    return TC_FFI_LIMIT;
  if (count > SIZE_MAX / sizeof *fields)
    return TC_FFI_ARGUMENT;
  const TC_bytes writes[] = {{(const uint8_t*)fields, count * sizeof *fields},
                             {(const uint8_t*)work, sizeof *work}};
  const TC_bytes inputs[] = {ffi_bytes(certificate), {(const uint8_t*)policy, 9 * sizeof *policy}};
  TC_PIV_key_policy selected;
  if (!tc_internal_writes_disjoint(writes, 2, inputs, 2) || !ffi_piv_key_policy(policy, &selected))
    return TC_FFI_ARGUMENT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_certificate view;
  TC_result status = ffi_read_certificate(inputs[0], &bounds, work, &view);
  if (status != TC_RESULT_OK)
    return ffi_result(status);
  TC_PIV_key_parameters params;
  status = TC_PIV_key_parameters_select(&view, &selected, &params);
  if (status == TC_RESULT_OK) {
    fields[0] = params.algorithm;
    fields[1] = (uint32_t)params.challenge.signature.scheme;
    fields[2] = (uint32_t)params.challenge.signature.hash;
    fields[3] = (uint32_t)params.challenge.signature.mgf_hash;
    fields[4] = params.challenge.signature.salt_length;
  }
  return ffi_result(status);
#else
  (void)certificate;
  (void)policy;
  (void)limits;
  (void)work;
  (void)fields;
  (void)count;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if HOST_PIV_PROOF || HOST_TWIC_PROOF
#include "signature_internal.h"

static int32_t prove(const TC_FFI_workspace* job, TC_FFI_bytes certificate, const uint32_t* policy,
                     uint32_t selector, uint32_t algorithm, TC_FFI_limits limits,
                     const TC_FFI_entropy* entropy, uint32_t* work)
{
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || !entropy || !entropy->fill)
    return TC_FFI_ARGUMENT;
  if (limits.max_depth > TC_FFI_FRAME_COUNT)
    return TC_FFI_LIMIT;
  const TC_bytes writes[] = {{job->data, job->capacity}, {(const uint8_t*)work, sizeof *work}};
  const TC_bytes inputs[] = {ffi_bytes(certificate),
                             {(const uint8_t*)policy, policy ? 9 * sizeof *policy : 0},
                             {(const uint8_t*)job, sizeof *job},
                             {(const uint8_t*)entropy, sizeof *entropy},
                             {(const uint8_t*)entropy->context, entropy->context ? 1u : 0u}};
  if (!tc_internal_writes_disjoint(writes, 2, inputs, 5))
    return TC_FFI_ARGUMENT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  size_t left = *work;
  TC_X509_certificate view;
  TC_result status = ffi_read_certificate(inputs[0], &bounds, &left, &view);
  *work = (uint32_t)left;
  if (status != TC_RESULT_OK)
    return ffi_result(status);
  signature_scratch signatures;
  const TC_X509_signature_provider provider = signature_provider(&signatures);
  TC_PIV_key_proof_workspace scratch;
  TC_FFI_entropy source = *entropy;
  const TC_random_source random = {ffi_entropy_fill, &source};
  TC_work_budget budget = {*work};
  if (policy) {
#if HOST_PIV_PROOF
    TC_PIV_key_proof_request request = {.certificate = &view, .key_reference = (uint8_t)selector};
    if (selector > UINT8_MAX || !ffi_piv_key_policy(policy, &request.policy))
      return TC_FFI_ARGUMENT;
    status = TC_PIV_key_prove(link, &request, random, &provider, &scratch, &budget);
#else
    return TC_FFI_UNSUPPORTED;
#endif
  } else {
#if HOST_TWIC_PROOF
    if (selector > TC_TWIC_NEXGEN_PROOF_PIV_ALTERNATE ||
        algorithm > TC_TWIC_NEXGEN_PROOF_RSA_2048_PSS)
      return TC_FFI_ARGUMENT;
    const TC_TWIC_nexgen_proof_request request = {&view, (TC_TWIC_nexgen_proof_route)selector,
                                                  (TC_TWIC_nexgen_proof_algorithm)algorithm};
    status = TC_TWIC_nexgen_key_prove(link, &request, random, &provider, &scratch, &budget);
#else
    (void)algorithm;
    return TC_FFI_UNSUPPORTED;
#endif
  }
  *work = budget.remaining;
  return ffi_result(status);
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_key_prove(const TC_FFI_workspace* job, TC_FFI_bytes certificate,
                                         const uint32_t* policy, uint32_t key_reference,
                                         TC_FFI_limits limits, const TC_FFI_entropy* entropy,
                                         uint32_t* work)
{
#if HOST_PIV_PROOF
  if (!policy)
    return TC_FFI_ARGUMENT;
  return prove(job, certificate, policy, key_reference, 0, limits, entropy, work);
#else
  (void)job;
  (void)certificate;
  (void)policy;
  (void)key_reference;
  (void)limits;
  (void)entropy;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_nexgen_key_prove(const TC_FFI_workspace* job,
                                                 TC_FFI_bytes certificate, uint32_t route,
                                                 uint32_t algorithm, TC_FFI_limits limits,
                                                 const TC_FFI_entropy* entropy, uint32_t* work)
{
#if HOST_TWIC_PROOF
  return prove(job, certificate, NULL, route, algorithm, limits, entropy, work);
#else
  (void)job;
  (void)certificate;
  (void)route;
  (void)algorithm;
  (void)limits;
  (void)entropy;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}
