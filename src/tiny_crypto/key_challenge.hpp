/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* C++ interface to key_challenge.h. See docs/api.md for shared storage contracts. */
#ifndef TINY_CRYPTO_KEY_CHALLENGE_HPP_
#define TINY_CRYPTO_KEY_CHALLENGE_HPP_
#ifndef __cplusplus
#error Do not include key_challenge.hpp in a C project, include key_challenge.h instead
#endif

#include <tiny_crypto/common.hpp>
#include <tiny_crypto/key_challenge.h>
#if TC_ENABLE_KEY_CHALLENGE
namespace tiny_crypto {
/* Own one challenge. Keep the validated key and provider inputs stable.
 * The challenge view expires at verify, clear, another prepare or destruction. */
class KeyChallenge {
  TC_key_challenge_workspace workspace_{};

public:
  KeyChallenge() noexcept = default;
  KeyChallenge(const KeyChallenge&) = delete;
  KeyChallenge& operator=(const KeyChallenge&) = delete;
  ~KeyChallenge() noexcept
  {
    clear();
  }
  TC_CPP_NODISCARD result prepare(const TC_X509_public_key& key,
                                  const TC_key_challenge_options& options, TC_random_source random,
                                  TC_work_budget& work, bytes& out) noexcept
  {
    return ::TC_key_challenge_prepare(&key, &options, random, &workspace_, &work, &out);
  }
  TC_CPP_NODISCARD result verify(const TC_X509_public_key& key, bytes signature,
                                 const TC_X509_signature_provider& provider,
                                 TC_work_budget& work) noexcept
  {
    return ::TC_key_challenge_verify(&key, signature, &provider, &workspace_, &work);
  }
  void clear() noexcept
  {
    ::TC_key_challenge_clear(&workspace_);
  }
};
} // namespace tiny_crypto
#endif
#endif
