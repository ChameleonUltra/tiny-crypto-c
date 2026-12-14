/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/blake2.hpp>
#include <doctest.h>
#include <cstring>
#include <type_traits>

template <class Hash> static void check_stream(const uint8_t (&expected)[8], uint8_t short_digest)
{
  static_assert(!std::is_copy_constructible<Hash>::value, "keyed state is private");
  static_assert(!std::is_copy_assignable<Hash>::value, "keyed state is private");
  Hash hash;
  const uint8_t key[] = {'k', 'e', 'y'}, message[] = {'a', 'b', 'c'};
  uint8_t output[8] = {};
  CHECK(hash.update({message, 3}) == TC_ERROR);
  REQUIRE(hash.init(8, {key, 3}) == TC_OK);
  REQUIRE(hash.update({message, 3}) == TC_OK);
  CHECK(hash.finish({output, 7}) == TC_ERROR);
  REQUIRE(hash.finish({output, 8}) == TC_OK);
  CHECK(std::memcmp(output, expected, 8) == 0);
  CHECK(hash.finish({output, 8}) == TC_ERROR);
  REQUIRE(hash.init(1) == TC_OK);
  REQUIRE(hash.update({message, 3}) == TC_OK);
  REQUIRE(hash.finish({output, 1}) == TC_OK);
  CHECK(output[0] == short_digest);
  REQUIRE(hash.init(8, {key, 3}) == TC_OK);
  hash.clear();
  CHECK(hash.update({message, 3}) == TC_ERROR);
}

TEST_CASE("BLAKE2 streaming with and without a key")
{
  /* hashlib.blake2b and hashlib.blake2s, digest_size 8 and 1. */
  const uint8_t b[] = {0x61, 0x6a, 0xa0, 0x94, 0xad, 0x54, 0x52, 0x9b};
  const uint8_t s[] = {0x94, 0xc6, 0x89, 0x9c, 0x65, 0x7c, 0xf0, 0x87};
  check_stream<tiny_crypto::BLAKE2b>(b, 0x6b);
  check_stream<tiny_crypto::BLAKE2s>(s, 0x0d);
}
