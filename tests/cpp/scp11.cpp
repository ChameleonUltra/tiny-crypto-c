/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/tiny_crypto.hpp>
#include <doctest.h>
#include <cstddef>
#include <type_traits>

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST && TC_SCP11_ENABLE_CARD
TEST_CASE("SCP11 C++ sessions exchange messages and wipe their storage")
{
  using tiny_crypto::SCP11CardSession;
  using tiny_crypto::SCP11HostSession;
  static_assert(!std::is_copy_constructible<SCP11HostSession>::value, "Host must own its session");
  static_assert(!std::is_move_constructible<SCP11CardSession>::value,
                "Card storage stays borrowed");

  uint8_t key_bytes[5][16] = {};
  tiny_crypto::SCP11SessionKeys owner;
  REQUIRE(owner.init({key_bytes[0], 16}, {key_bytes[1], 16}, {key_bytes[2], 16}, {key_bytes[3], 16},
                     {key_bytes[4], 16}) == TC_SCP_OK);
  const auto& keys = owner.get();
  const TC_SCP11_auth_parameters parameters = {TC_SCP11_A, 0x3c, 16, 0x11, {}, {}};
  const uint8_t receipt[16] = {};
  const uint8_t payload[] = {1, 2, 3};
  const tiny_crypto::scp_command clear = {0x80, 0xca, 0, 0, {payload, sizeof payload}};
  alignas(std::max_align_t) uint8_t host_storage[256] = {}, card_storage[256] = {},
                                    rejected[256] = {};
  const size_t size = SCP11HostSession::storage_size(16);
  REQUIRE(size > 0);
  REQUIRE(size <= sizeof host_storage);
  const size_t alignment = SCP11CardSession::storage_alignment();
  REQUIRE(alignment > 0);
  REQUIRE(reinterpret_cast<uintptr_t>(card_storage) % alignment == 0);
  {
    SCP11HostSession host;
    SCP11CardSession card;
    tiny_crypto::scp_command protected_command{}, decoded{};
    uint8_t wire[40], output[40];
    size_t written = 0;
    REQUIRE(host.init({host_storage, size}, TC_SCP03_S8, parameters, keys, {receipt, 16}) ==
            TC_SCP_OK);
    CHECK(host.init({rejected, size}, TC_SCP03_S8, parameters, keys, {receipt, 16}) ==
          TC_SCP_INVALID);
    REQUIRE(card.init({card_storage, size}, TC_SCP03_S8, parameters, keys, {receipt, 16}) ==
            TC_SCP_OK);
    size_t required = 0;
    REQUIRE(host.message_capacity(TC_SCP_COMMAND_PROTECT, 0, sizeof payload, required) ==
            TC_SCP_OK);
    CHECK(required <= sizeof wire);
    uint32_t response_ne = 0;
    REQUIRE(host.protected_response_ne(sizeof payload, response_ne) == TC_SCP_OK);
    REQUIRE(host.protect(clear, {wire, sizeof wire}, protected_command, written) == TC_SCP_OK);
    REQUIRE(card.unprotect(protected_command, {output, sizeof output}, decoded) == TC_SCP_OK);
    CHECK(TC_ct_equal(clear.data, decoded.data) == TC_OK);
    REQUIRE(card.protect_response(clear.data, 0x9000, {wire, sizeof wire}, written) == TC_SCP_OK);
    CHECK(response_ne == written);
    REQUIRE(host.unprotect_response({wire, written}, 0x9000, {output, sizeof output}, written) ==
            TC_SCP_OK);
    CHECK(TC_ct_equal(clear.data, {output, written}) == TC_OK);
    host.abort();
    CHECK(host.protect(clear, {wire, sizeof wire}, protected_command, written) == TC_SCP_INVALID);
  }
  for (size_t i = 0; i < size; ++i) {
    CHECK(host_storage[i] == 0);
    CHECK(card_storage[i] == 0);
    CHECK(rejected[i] == 0);
  }
  owner.clear();
  for (const auto& key : key_bytes) {
    for (auto byte : key)
      CHECK(byte == 0);
  }
}
#endif

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_A
TEST_CASE("SCP11 wire views and receipt checks use the exact CRT")
{
  using namespace tiny_crypto;
  using namespace tiny_crypto::scp11;
  static_assert(!std::is_copy_constructible<SCP11SessionKeys>::value, "key buffers have one owner");
  const TC_SCP11_auth_parameters parameters = {TC_SCP11_A, 0x3c, 16, 0x11, {}, {}};
  uint8_t point[65] = {4}, command[128], response[128], mac[16], key[16]{}, info[16], secret[64]{},
          derived[80];
  const bytes public_bytes{point, sizeof point};
  size_t written = 0, crt = 0, required = 0;
  REQUIRE(handshake_scratch_size(TC_EC_P256, TC_SCP11_A, 0, 0, 0, required) == TC_SCP_OK);
  CHECK(required >= 64);
  REQUIRE(encode_shared_info(parameters, {}, {}, {info, sizeof info}, written) == TC_SCP_OK);
  REQUIRE(written == 3);
  CHECK(info[2] == 16);
  REQUIRE(x963_sha256({secret, sizeof secret}, {info, written}, {derived, sizeof derived}) ==
          TC_SCP_OK);
  REQUIRE(encode_command(TC_EC_P256, parameters, public_bytes, {command, sizeof command}, written,
                         crt) == TC_SCP_OK);
  TC_SCP11_auth_command decoded{};
  REQUIRE(parse_command(TC_EC_P256, 0x11, {command, written}, decoded) == TC_SCP_OK);
  CHECK(decoded.crt.data == command);
  CHECK(decoded.crt.length == crt);
  REQUIRE(receipt({key, sizeof key}, decoded.crt, public_bytes, public_bytes, {mac, sizeof mac}) ==
          TC_SCP_OK);
  REQUIRE(verify_receipt({key, sizeof key}, decoded.crt, public_bytes, public_bytes,
                         {mac, sizeof mac}) == TC_SCP_OK);
  REQUIRE(encode_response(TC_EC_P256, public_bytes, {mac, sizeof mac}, {response, sizeof response},
                          written) == TC_SCP_OK);
  CHECK(written == response_size(TC_EC_P256));
  TC_SCP11_auth_response reply{};
  REQUIRE(parse_response(TC_EC_P256, {response, written}, reply) == TC_SCP_OK);
  REQUIRE(verify_receipt({key, sizeof key}, decoded.crt, public_bytes, public_bytes,
                         reply.receipt) == TC_SCP_OK);
  response[written - 1] ^= 1;
  REQUIRE(parse_response(TC_EC_P256, {response, written}, reply) == TC_SCP_OK);
  CHECK(verify_receipt({key, sizeof key}, decoded.crt, public_bytes, public_bytes, reply.receipt) !=
        TC_SCP_OK);
  CHECK(parse_response(TC_EC_P256, {response, written - 1}, reply) != TC_SCP_OK);
}
#endif

#if TC_SCP_ENABLE_11
TEST_CASE("SCP11 rejects incomplete agreement and authorization requests")
{
  using namespace tiny_crypto;
  uint8_t storage[5][16] = {};
  SCP11SessionKeys keys;
  REQUIRE(keys.init({storage[0], 16}, {storage[1], 16}, {storage[2], 16}, {storage[3], 16},
                    {storage[4], 16}) == TC_SCP_OK);
  CHECK(keys.init({}, {}, {}, {}, {}) == TC_SCP_INVALID);
  TC_EC_workspace workspace{};
  TC_work_budget work{1000};
  CHECK(keys.derive({}, workspace, work, {}) != TC_SCP_OK);
#if TC_SCP11_ENABLE_HOST
  bytes confirmed{};
  CHECK(keys.confirm({}, {}, workspace, work, {}, confirmed) != TC_SCP_OK);
  CHECK(confirmed.length == 0);
#endif
#if TC_SCP11_ENABLE_CARD
  TC_SCP11_card_response response{};
  CHECK(keys.reply({}, {}, workspace, work, {}, response) != TC_SCP_OK);
#endif
#if TC_EC_VERIFY_MASK
  TC_ECDSA_workspace signature{};
  CHECK(scp11::verify_signature({}, TC_EC_P256, TC_HASH_SHA256, {}, signature, work) != TC_SCP_OK);
#if TC_EC_VALIDATE_MASK
  TC_SCP11_gp_certificate leaf{};
  CHECK(scp11::authorize_store({}, 1, {}, {}, 20261208, signature, work, leaf) != TC_SCP_OK);
#endif
#endif
}
#endif
