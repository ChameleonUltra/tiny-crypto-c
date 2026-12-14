/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* EC wrappers for ec.h.
 * Contracts, statuses and lifetimes follow the C header. Conventions:
 * docs/cpp.md. Library-wide contracts: docs/api.md. */
#ifndef TINY_CRYPTO_EC_HPP_
#define TINY_CRYPTO_EC_HPP_

#ifndef __cplusplus
#error Do not include ec.hpp in a C project, include ec.h instead
#endif

#include <tiny_crypto/common.hpp>
#include <tiny_crypto/ec.h>
#if TC_ENABLE_EC

namespace tiny_crypto {
typedef ::TC_EC_curve ec_curve;
typedef ::TC_EC_result ec_result;
typedef ::TC_EC_execution ec_execution;
typedef ::TC_ECDSA_sign_options ecdsa_sign_options;
typedef ::TC_EC_workspace ec_workspace;
typedef ::TC_ECDSA_workspace ecdsa_workspace;

/* Thin wrappers over the C API. Contracts, statuses and work rules match
 * <tiny_crypto/ec.h>. Output arrays select their capacity from N. */
#if TC_EC_PUBLIC_OPERATIONS
TC_CPP_NODISCARD inline size_t ec_coordinate_bytes(ec_curve curve) noexcept
{
  return ::TC_EC_coordinate_bytes(curve);
}
TC_CPP_NODISCARD inline uint32_t ec_operation_work(ec_curve curve,
                                                   TC_EC_operation operation) noexcept
{
  return ::TC_EC_operation_work(curve, operation);
}
#endif
#if TC_EC_POINT_MASK
TC_CPP_NODISCARD inline ec_result ec_point_add(ec_curve curve, bytes left, bytes right,
                                               buffer output, ec_workspace& workspace,
                                               TC_work_budget& work) noexcept
{
  return ::TC_EC_point_add(curve, left, right, output, &workspace, &work);
}
template <size_t N>
TC_CPP_NODISCARD inline ec_result ec_point_add(ec_curve curve, bytes left, bytes right,
                                               uint8_t (&output)[N], ec_workspace& workspace,
                                               TC_work_budget& work) noexcept
{
  return ec_point_add(curve, left, right, buffer{output, N}, workspace, work);
}
TC_CPP_NODISCARD inline ec_result ec_point_multiply(ec_curve curve, bytes scalar, bytes base,
                                                    buffer output, ec_workspace& workspace,
                                                    TC_work_budget& work) noexcept
{
  return ::TC_EC_point_multiply(curve, scalar, base, output, &workspace, &work);
}
template <size_t N>
TC_CPP_NODISCARD inline ec_result ec_point_multiply(ec_curve curve, bytes scalar, bytes base,
                                                    uint8_t (&output)[N], ec_workspace& workspace,
                                                    TC_work_budget& work) noexcept
{
  return ec_point_multiply(curve, scalar, base, buffer{output, N}, workspace, work);
}
#endif
#if TC_EC_PUBLIC_MASK
TC_CPP_NODISCARD inline ec_result ec_public_key(ec_curve curve, bytes private_key,
                                                buffer public_key, ec_workspace& workspace,
                                                TC_work_budget& work) noexcept
{
  return ::TC_EC_public_key(curve, private_key, public_key, &workspace, &work);
}
template <size_t N>
TC_CPP_NODISCARD inline ec_result ec_public_key(ec_curve curve, bytes private_key,
                                                uint8_t (&public_key)[N], ec_workspace& workspace,
                                                TC_work_budget& work) noexcept
{
  return ec_public_key(curve, private_key, buffer{public_key, N}, workspace, work);
}
#endif
#if TC_EC_GENERATE_MASK
TC_CPP_NODISCARD inline ec_result ec_generate_key_pair(ec_curve curve, buffer private_key,
                                                       buffer public_key, ec_workspace& workspace,
                                                       ec_execution& execution) noexcept
{
  return ::TC_EC_generate_key_pair(curve, private_key, public_key, &workspace, &execution);
}
template <size_t P, size_t Q>
TC_CPP_NODISCARD inline ec_result
ec_generate_key_pair(ec_curve curve, uint8_t (&private_key)[P], uint8_t (&public_key)[Q],
                     ec_workspace& workspace, ec_execution& execution) noexcept
{
  return ec_generate_key_pair(curve, buffer{private_key, P}, buffer{public_key, Q}, workspace,
                              execution);
}
#endif
#if TC_EC_VALIDATE_MASK
TC_CPP_NODISCARD inline ec_result ec_validate_public_key(ec_curve curve, bytes public_key,
                                                         ec_workspace& workspace,
                                                         TC_work_budget& work) noexcept
{
  return ::TC_EC_validate_public_key(curve, public_key, &workspace, &work);
}
#endif
#if TC_EC_ECDH_MASK
TC_CPP_NODISCARD inline ec_result ecdh(ec_curve curve, bytes private_key, bytes peer_public_key,
                                       buffer shared_secret, ec_workspace& workspace,
                                       TC_work_budget& work) noexcept
{
  return ::TC_ECDH(curve, private_key, peer_public_key, shared_secret, &workspace, &work);
}
template <size_t N>
TC_CPP_NODISCARD inline ec_result ecdh(ec_curve curve, bytes private_key, bytes peer_public_key,
                                       uint8_t (&shared_secret)[N], ec_workspace& workspace,
                                       TC_work_budget& work) noexcept
{
  return ecdh(curve, private_key, peer_public_key, buffer{shared_secret, N}, workspace, work);
}
#endif
#if TC_EC_VERIFY_MASK
TC_CPP_NODISCARD inline ec_result ecdsa_verify_digest(ec_curve curve, bytes public_key,
                                                      bytes digest, bytes signature,
                                                      ecdsa_workspace& workspace,
                                                      TC_work_budget& work) noexcept
{
  return ::TC_ECDSA_verify_digest(curve, public_key, digest, signature, &workspace, &work);
}
#endif
#if TC_EC_SIGN_RFC6979_MASK
TC_CPP_NODISCARD inline ec_result ecdsa_sign_digest(ec_curve curve, bytes private_key,
                                                    bytes public_key, bytes digest,
                                                    buffer signature, ecdsa_workspace& workspace,
                                                    const ecdsa_sign_options& options,
                                                    TC_work_budget& work) noexcept
{
  return ::TC_ECDSA_sign_digest(curve, &options, private_key, public_key, digest, signature,
                                &workspace, &work);
}
template <size_t N>
TC_CPP_NODISCARD inline ec_result
ecdsa_sign_digest(ec_curve curve, bytes private_key, bytes public_key, bytes digest,
                  uint8_t (&signature)[N], ecdsa_workspace& workspace,
                  const ecdsa_sign_options& options, TC_work_budget& work) noexcept
{
  return ecdsa_sign_digest(curve, private_key, public_key, digest, buffer{signature, N}, workspace,
                           options, work);
}
#endif
#if TC_EC_SIGN_RANDOM_MASK
TC_CPP_NODISCARD inline ec_result
ecdsa_sign_digest_external_random(ec_curve curve, bytes private_key, bytes public_key, bytes digest,
                                  buffer signature, ecdsa_workspace& workspace,
                                  ec_execution& execution) noexcept
{
  return ::TC_ECDSA_sign_digest_external_random(curve, private_key, public_key, digest, signature,
                                                &workspace, &execution);
}
template <size_t N>
TC_CPP_NODISCARD inline ec_result
ecdsa_sign_digest_external_random(ec_curve curve, bytes private_key, bytes public_key, bytes digest,
                                  uint8_t (&signature)[N], ecdsa_workspace& workspace,
                                  ec_execution& execution) noexcept
{
  return ecdsa_sign_digest_external_random(curve, private_key, public_key, digest,
                                           buffer{signature, N}, workspace, execution);
}
#endif
} // namespace tiny_crypto
#endif
#endif
