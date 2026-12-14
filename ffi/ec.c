/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include "ec_ffi_internal.h"
#include "internal_ffi.h"

#if TC_EC_VERIFY_MASK
typedef struct {
  char pad;
  TC_ECDSA_workspace value;
} aligned_ecdsa_workspace;
#endif

uint32_t TC_FFI_CALL TC_FFI_ec_point_work(uint32_t curve, uint32_t operation)
{
#if TC_FFI_EC_OPERATIONS
  switch (operation) {
  case TC_FFI_EC_POINT_ADD:
    return TC_EC_operation_work(ffi_ec_curve(curve), TC_EC_OPERATION_POINT_ADD);
  case TC_FFI_EC_POINT_MULTIPLY:
    return TC_EC_operation_work(ffi_ec_curve(curve), TC_EC_OPERATION_POINT_MULTIPLY);
  case TC_FFI_EC_PUBLIC_KEY:
    return TC_EC_operation_work(ffi_ec_curve(curve), TC_EC_OPERATION_PUBLIC_KEY);
  case TC_FFI_EC_VALIDATE:
    return TC_EC_operation_work(ffi_ec_curve(curve), TC_EC_OPERATION_VALIDATE);
  case TC_FFI_EC_ECDH:
    return TC_EC_operation_work(ffi_ec_curve(curve), TC_EC_OPERATION_ECDH);
  }
#else
  (void)curve;
  (void)operation;
#endif
  return 0;
}

size_t TC_FFI_CALL TC_FFI_ec_point_size(uint32_t curve)
{
#if TC_FFI_EC_OPERATIONS
  if (TC_FFI_ec_point_work(curve, TC_FFI_EC_POINT_ADD) ||
      TC_FFI_ec_point_work(curve, TC_FFI_EC_PUBLIC_KEY) ||
      TC_FFI_ec_point_work(curve, TC_FFI_EC_VALIDATE) ||
      TC_FFI_ec_point_work(curve, TC_FFI_EC_ECDH))
    return 1 + 2 * TC_EC_coordinate_bytes(ffi_ec_curve(curve));
#else
  (void)curve;
#endif
  return 0;
}

size_t TC_FFI_CALL TC_FFI_ec_point_workspace_size(uint32_t curve)
{
#if TC_FFI_EC_OPERATIONS
  return TC_FFI_ec_point_size(curve) ? sizeof(TC_EC_workspace) : 0;
#else
  (void)curve;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_ec_point_workspace_alignment(uint32_t curve)
{
#if TC_FFI_EC_OPERATIONS
  return TC_FFI_ec_point_size(curve) ? offsetof(aligned_ec_workspace, value) : 0;
#else
  (void)curve;
  return 0;
#endif
}

#if TC_FFI_EC_OPERATIONS
static TC_EC_result run_ec_operation(TC_EC_curve curve, uint32_t operation,
                                     const TC_bytes inputs[2], TC_buffer result,
                                     TC_EC_workspace* scratch, TC_work_budget* work)
{
  (void)result;
  switch (operation) {
#if TC_EC_POINT_MASK
  case TC_FFI_EC_POINT_ADD:
    return TC_EC_point_add(curve, inputs[0], inputs[1], result, scratch, work);
  case TC_FFI_EC_POINT_MULTIPLY:
    return TC_EC_point_multiply(curve, inputs[0], inputs[1], result, scratch, work);
#endif
#if TC_EC_PUBLIC_MASK
  case TC_FFI_EC_PUBLIC_KEY:
    return TC_EC_public_key(curve, inputs[0], result, scratch, work);
#endif
#if TC_EC_VALIDATE_MASK
  case TC_FFI_EC_VALIDATE:
    return TC_EC_validate_public_key(curve, inputs[0], scratch, work);
#endif
#if TC_EC_ECDH_MASK
  case TC_FFI_EC_ECDH:
    return TC_ECDH(curve, inputs[0], inputs[1], result, scratch, work);
#endif
  default:
    return TC_EC_UNSUPPORTED;
  }
}
#endif

int32_t TC_FFI_CALL TC_FFI_ec_point(uint32_t curve, uint32_t operation, TC_FFI_bytes first,
                                    TC_FFI_bytes second, TC_FFI_workspace output,
                                    const TC_FFI_workspace* workspace, uint32_t* remaining)
{
#if TC_FFI_EC_OPERATIONS
  if (!TC_FFI_ec_point_work(curve, operation))
    return TC_FFI_UNSUPPORTED;
  const int unary = operation == TC_FFI_EC_PUBLIC_KEY || operation == TC_FFI_EC_VALIDATE;
  if (!ffi_workspace_valid(workspace, offsetof(aligned_ec_workspace, value)) || !first.data ||
      !remaining || (unary ? second.length != 0 : !second.data) ||
      (operation == TC_FFI_EC_VALIDATE ? output.capacity != 0 : !output.data))
    return TC_FFI_ARGUMENT;
  /* The native operation sees the aligned scratch and a local budget. Also
   * protect the caller's descriptor, counter and full storage capacities. */
  const TC_bytes inputs[] = {
      ffi_bytes(first), ffi_bytes(second), {(const uint8_t*)workspace, sizeof *workspace}};
  const TC_bytes writes[] = {{workspace->data, workspace->capacity},
                             {output.data, output.capacity},
                             {(const uint8_t*)remaining, sizeof *remaining}};
  if (!tc_internal_writes_disjoint(writes, 3, inputs, 3))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < sizeof(TC_EC_workspace))
    return TC_FFI_LIMIT;
  TC_work_budget work;
  memcpy(&work.remaining, remaining, sizeof work.remaining);
  const TC_buffer result = {output.data, output.capacity};
  const TC_EC_result status =
      run_ec_operation(ffi_ec_curve(curve), operation, inputs, result, workspace->data, &work);
  memcpy(remaining, &work.remaining, sizeof work.remaining);
  return ffi_result(status);
#else
  (void)curve;
  (void)operation;
  (void)first;
  (void)second;
  (void)output;
  (void)workspace;
  (void)remaining;
  return TC_FFI_UNSUPPORTED;
#endif
}

size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_size(uint32_t curve)
{
#if TC_EC_VERIFY_MASK
  return TC_EC_operation_work(ffi_ec_curve(curve), TC_EC_OPERATION_VERIFY)
             ? sizeof(TC_ECDSA_workspace)
             : 0;
#else
  (void)curve;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_alignment(uint32_t curve)
{
#if TC_EC_VERIFY_MASK
  return TC_EC_operation_work(ffi_ec_curve(curve), TC_EC_OPERATION_VERIFY)
             ? offsetof(aligned_ecdsa_workspace, value)
             : 0;
#else
  (void)curve;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_ecdsa_verify(uint32_t curve, const uint8_t* public_key,
                                        size_t public_key_length, const uint8_t* digest,
                                        size_t digest_length, const uint8_t* signature,
                                        size_t signature_length, const TC_FFI_workspace* workspace)
{
#if TC_EC_VERIFY_MASK
  const TC_EC_curve selected = ffi_ec_curve(curve);
  const size_t alignment = offsetof(aligned_ecdsa_workspace, value);
  TC_work_budget work = {TC_EC_operation_work(selected, TC_EC_OPERATION_VERIFY)};
  if (!work.remaining)
    return TC_FFI_UNSUPPORTED;
  if (!workspace || !workspace->data || (uintptr_t)workspace->data % alignment || !public_key ||
      !digest || !digest_length || !signature ||
      !tc_internal_span_valid(workspace->data, workspace->capacity))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < sizeof(TC_ECDSA_workspace))
    return TC_FFI_LIMIT;
  const TC_bytes inputs[] = {{public_key, public_key_length},
                             {digest, digest_length},
                             {signature, signature_length},
                             {(const uint8_t*)workspace, sizeof *workspace}};
  const TC_bytes scratch = {workspace->data, sizeof(TC_ECDSA_workspace)};
  if (!tc_internal_writes_disjoint(&scratch, 1, inputs, sizeof inputs / sizeof *inputs))
    return TC_FFI_ARGUMENT;
  const TC_EC_result status =
      TC_ECDSA_verify_digest(selected, inputs[0], inputs[1], inputs[2], workspace->data, &work);
  return ffi_result(status);
#else
  (void)curve;
  (void)public_key;
  (void)public_key_length;
  (void)digest;
  (void)digest_length;
  (void)signature;
  (void)signature_length;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_ec_generate_key_pair(uint32_t curve, TC_FFI_workspace private_key,
                                                TC_FFI_workspace public_key,
                                                const TC_FFI_entropy* entropy, size_t attempts,
                                                uint32_t* work)
{
#if TC_EC_GENERATE_MASK
  if (!entropy || !entropy->fill || !work)
    return TC_FFI_ARGUMENT;
  const TC_bytes source = {(const uint8_t*)entropy, sizeof *entropy};
  const TC_bytes outputs[] = {{private_key.data, private_key.capacity},
                              {public_key.data, public_key.capacity},
                              {(const uint8_t*)work, sizeof *work}};
  if (!tc_internal_writes_disjoint(outputs, 3, &source, 1))
    return TC_FFI_ARGUMENT;
  TC_FFI_entropy random = *entropy;
  TC_EC_execution execution = {{ffi_entropy_fill, &random}, attempts, {*work}};
  TC_EC_workspace scratch;
  const TC_EC_result result = TC_EC_generate_key_pair(ffi_ec_curve(curve), ffi_buffer(private_key),
                                                      ffi_buffer(public_key), &scratch, &execution);
  *work = execution.work.remaining;
  TC_secure_zero(&scratch, sizeof scratch);
  return ffi_result(result);
#else
  (void)curve;
  (void)private_key;
  (void)public_key;
  (void)entropy;
  (void)attempts;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_EC_SIGN_MASK
static int signing_buffers_valid(TC_FFI_bytes private_key, TC_FFI_bytes public_key,
                                 TC_FFI_bytes digest, TC_FFI_workspace signature,
                                 const TC_FFI_entropy* entropy, uint32_t* work)
{
  const TC_bytes inputs[] = {ffi_bytes(private_key),
                             ffi_bytes(public_key),
                             ffi_bytes(digest),
                             {(const uint8_t*)entropy, entropy ? sizeof *entropy : 0}};
  const TC_bytes outputs[] = {{signature.data, signature.capacity},
                              {(const uint8_t*)work, sizeof *work}};
  return work && tc_internal_writes_disjoint(outputs, 2, inputs, 4);
}
#endif

int32_t TC_FFI_CALL TC_FFI_ecdsa_sign_digest(uint32_t curve, uint32_t hash,
                                             TC_FFI_bytes private_key, TC_FFI_bytes public_key,
                                             TC_FFI_bytes digest, TC_FFI_workspace signature,
                                             size_t attempts, uint32_t* work)
{
#if TC_EC_SIGN_RFC6979_MASK
  if (!signing_buffers_valid(private_key, public_key, digest, signature, NULL, work))
    return TC_FFI_ARGUMENT;
  TC_ECDSA_workspace scratch;
  TC_work_budget budget = {*work};
  const TC_ECDSA_sign_options options = {ffi_sha_algorithm(hash), attempts};
  const TC_EC_result result = TC_ECDSA_sign_digest(
      ffi_ec_curve(curve), &options, ffi_bytes(private_key), ffi_bytes(public_key),
      ffi_bytes(digest), ffi_buffer(signature), &scratch, &budget);
  *work = budget.remaining;
  TC_secure_zero(&scratch, sizeof scratch);
  return ffi_result(result);
#else
  (void)curve;
  (void)hash;
  (void)private_key;
  (void)public_key;
  (void)digest;
  (void)signature;
  (void)attempts;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_ecdsa_sign_digest_external_random(
    uint32_t curve, TC_FFI_bytes private_key, TC_FFI_bytes public_key, TC_FFI_bytes digest,
    TC_FFI_workspace signature, const TC_FFI_entropy* entropy, size_t attempts, uint32_t* work)
{
#if TC_EC_SIGN_RANDOM_MASK
  if (!entropy || !entropy->fill ||
      !signing_buffers_valid(private_key, public_key, digest, signature, entropy, work))
    return TC_FFI_ARGUMENT;
  TC_FFI_entropy random = *entropy;
  TC_EC_execution execution = {{ffi_entropy_fill, &random}, attempts, {*work}};
  TC_ECDSA_workspace scratch;
  const TC_EC_result result = TC_ECDSA_sign_digest_external_random(
      ffi_ec_curve(curve), ffi_bytes(private_key), ffi_bytes(public_key), ffi_bytes(digest),
      ffi_buffer(signature), &scratch, &execution);
  *work = execution.work.remaining;
  TC_secure_zero(&scratch, sizeof scratch);
  return ffi_result(result);
#else
  (void)curve;
  (void)private_key;
  (void)public_key;
  (void)digest;
  (void)signature;
  (void)entropy;
  (void)attempts;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}
