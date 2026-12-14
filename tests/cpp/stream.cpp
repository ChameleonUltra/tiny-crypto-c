/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/stream.hpp>
#include <doctest.h>
#include <cstring>
#include <type_traits>

namespace {
template <typename Cipher, size_t NonceBytes, typename Counter> void check_stream(Counter last)
{
  static_assert(!std::is_copy_constructible<Cipher>::value, "A stream owns its position");
  static_assert(!std::is_copy_assignable<Cipher>::value, "A stream owns its position");
  Cipher stream;
  uint8_t key[32] = {}, nonce[NonceBytes] = {}, message[129];
  std::memset(message, 0x55, sizeof message);
  const tiny_crypto::bytes k = {key, sizeof key}, n = {nonce, sizeof nonce};
  const tiny_crypto::buffer data = {message, sizeof message};
  CHECK(stream.xcrypt(data) == TC_ERROR);
  REQUIRE(stream.init(k, n, 0) == TC_OK);
  REQUIRE(stream.xcrypt(data) == TC_OK);
  CHECK(message[0] != 0x55);
  REQUIRE(stream.init(k, n, 0) == TC_OK);
  for (auto& byte : message)
    REQUIRE(stream.xcrypt({&byte, 1}) == TC_OK);
  for (auto byte : message)
    CHECK(byte == 0x55);
  REQUIRE(stream.init(k, n, last) == TC_OK);
  CHECK(stream.xcrypt(data) == TC_RESULT_LIMIT);
  REQUIRE(stream.xcrypt({message, 64}) == TC_OK);
  CHECK(stream.xcrypt({message, 1}) == TC_RESULT_LIMIT);
  stream.clear();
  CHECK(stream.xcrypt(data) == TC_ERROR);
}
} // namespace

#if TC_ENABLE_CHACHA20
TEST_CASE("ChaCha20 resumes across byte boundaries")
{
  check_stream<tiny_crypto::ChaCha20, 12>(UINT32_MAX);
}
#endif
#if TC_ENABLE_SALSA20
TEST_CASE("Salsa20 resumes across byte boundaries")
{
  check_stream<tiny_crypto::Salsa20, 8>(UINT64_MAX);
}
#endif
