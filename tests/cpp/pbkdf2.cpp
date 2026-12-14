/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <cstring>
#include <tiny_crypto/pbkdf2.hpp>
#include "doctest.h"

TEST_CASE("PBKDF2 C++ wrappers preserve byte spans and status")
{
  using derive_fn = TC_status (*)(TC_bytes, TC_bytes, uint32_t, uint32_t, TC_buffer);
  const struct {
    derive_fn c, cpp;
  } pairs[] = {
#if TC_ENABLE_SHA1
      {TC_PBKDF2_HMAC_SHA1_derive_bounded, tiny_crypto::pbkdf2_hmac_sha1_derive_bounded},
#endif
#if TC_ENABLE_SHA224
      {TC_PBKDF2_HMAC_SHA224_derive_bounded, tiny_crypto::pbkdf2_hmac_sha224_derive_bounded},
#endif
#if TC_ENABLE_SHA256
      {TC_PBKDF2_HMAC_SHA256_derive_bounded, tiny_crypto::pbkdf2_hmac_sha256_derive_bounded},
#endif
#if TC_ENABLE_SHA384
      {TC_PBKDF2_HMAC_SHA384_derive_bounded, tiny_crypto::pbkdf2_hmac_sha384_derive_bounded},
#endif
#if TC_ENABLE_SHA512
      {TC_PBKDF2_HMAC_SHA512_derive_bounded, tiny_crypto::pbkdf2_hmac_sha512_derive_bounded},
#endif
  };
  const uint8_t password[] = {1, 0, 2}, salt[] = {3, 4};
  const tiny_crypto::bytes p = {password, sizeof password}, s = {salt, sizeof salt};
  for (const auto& pair : pairs) {
    uint8_t expected[65], actual[65];
    REQUIRE(pair.c(p, s, 2, 8, {expected, sizeof expected}) == TC_OK);
    REQUIRE(pair.cpp(p, s, 2, 8, {actual, sizeof actual}) == TC_OK);
    CHECK(pair.cpp(p, s, 0, 8, {actual, sizeof actual}) == TC_ERROR);
    CHECK(pair.cpp(p, s, 2, 1, {actual, sizeof actual}) == TC_RESULT_LIMIT);
    CHECK(std::memcmp(expected, actual, sizeof actual) == 0);
  }
}
