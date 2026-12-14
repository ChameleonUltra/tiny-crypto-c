// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#include <tiny_crypto/tiny_crypto.hpp>
#include <doctest.h>
#include <cstring>
#include <type_traits>

TEST_CASE("LDS security object borrows both SHA-256 digests")
{
  using namespace tiny_crypto;
  uint8_t encoded[100] = {4,    98,   0x30, 96, 2,    1, 0, 0x30, 11, 6,    9,
                          0x60, 0x86, 0x48, 1,  0x65, 3, 4, 2,    1,  0x30, 78};
  for (uint8_t i = 0; i < 2; ++i) {
    const uint8_t group[] = {0x30, 37, 2, 1, static_cast<uint8_t>(i + 1), 4, 32};
    std::memcpy(encoded + 22 + i * 39, group, sizeof group);
  }
  TC_TLV_frame scratch[8];
  const TC_TLV_frames frames{scratch, 8};
  const TC_TLV_limits limits{256, 256, 32, 8};
  size_t work = 100000;
  TC_LDS_security_object object{};
  REQUIRE(lds::read({encoded + 2, sizeof encoded - 2}, limits, frames, work, object) == TC_TLV_OK);
  REQUIRE(lds::read_content({encoded, sizeof encoded}, limits, frames, work, {nullptr, 0},
                            object) == TC_TLV_OK);
  bytes expected{};
  REQUIRE(lds::find_hash(object, 2, limits, frames, work, expected) == TC_TLV_OK);
  CHECK(expected.data == encoded + sizeof encoded - 32);
  int matched = 1;
  const bytes parts[] = {{encoded, 1}};
  REQUIRE(lds::check_hash(object, 2, parts, limits, frames, work, matched) == TC_TLV_OK);
  CHECK(matched == 0);
  work = 0;
  CHECK(lds::find_hash(object, 2, limits, frames, work, expected) == TC_TLV_LIMIT);
}

TEST_CASE("A key challenge owns and clears the pending digest")
{
  using namespace tiny_crypto;
  static_assert(!std::is_copy_constructible<KeyChallenge>::value, "single owner");
  KeyChallenge proof;
  uint8_t oid = 1, point = 4;
  TC_X509_public_key key{};
  key.type = TC_KEY_EC;
  key.curve = TC_EC_P256;
  key.bits = 256;
  key.algorithm.oid = {&oid, 1};
  key.key = {&point, 1};
  const TC_key_challenge_options options = {
      {TC_SIGNATURE_ECDSA, TC_HASH_SHA256, TC_HASH_UNKNOWN, 0}};
  const TC_random_source source{[](void*, uint8_t* out, size_t length) -> TC_status {
                                  std::memset(out, 0x5a, length);
                                  return TC_OK;
                                },
                                nullptr};
  TC_work_budget work{31};
  bytes challenge{};
  CHECK(proof.prepare(key, options, source, work, challenge) == TC_KEY_CHALLENGE_LIMIT);
  work.remaining = 100;
  REQUIRE(proof.prepare(key, options, source, work, challenge) == TC_KEY_CHALLENGE_OK);
  CHECK(challenge.length == 32);
  proof.clear();
  const TC_X509_signature_provider provider{};
  CHECK(proof.verify(key, {&point, 1}, provider, work) == TC_KEY_CHALLENGE_ARGUMENT);
}
