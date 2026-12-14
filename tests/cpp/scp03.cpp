/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/tiny_crypto.hpp>
#include <doctest.h>
#include <cstddef>
#include <cstring>
#include <type_traits>

#if TC_SCP_ENABLE_03
namespace {

/* Same published Gp4Net AES-128/S8 fixture as tests/scp/test.c. */
const uint8_t encryption_key[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                  0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

TEST_CASE("SCP03 challenge width follows the selected mode")
{
  using namespace tiny_crypto;
  const uint8_t sequence[] = {0, 8, 0x2a};
  const uint8_t aid[] = {0xa0, 0, 0, 0, 3, 0, 0, 0};
  const bytes key{encryption_key, sizeof encryption_key};
  const bytes counter{sequence, sizeof sequence};
  const bytes application{aid, sizeof aid};
  uint8_t challenge[16] = {};
  CHECK(scp03::check_implementation(0x40) == TC_SCP_INVALID);
  CHECK(scp03::check_implementation(0x70) == (TC_SCP03_ENABLE_S8 ? TC_SCP_OK : TC_SCP_UNSUPPORTED));
  CHECK(scp03::check_implementation(0x71) ==
        (TC_SCP03_ENABLE_S16 ? TC_SCP_OK : TC_SCP_UNSUPPORTED));
  // Independent AES-CMAC calculation per Amendment D v1.2 section 6.2.2.1.
#if TC_SCP03_ENABLE_S8
  const uint8_t s8[] = {0x30, 0x9d, 0xc6, 0xd2, 0x10, 0x7a, 0x00, 0x6c};
  REQUIRE(scp03::pseudorandom_card_challenge(key, TC_SCP03_S8, counter, application,
                                             {challenge, sizeof s8}) == TC_SCP_OK);
  CHECK(std::memcmp(challenge, s8, sizeof s8) == 0);
#endif
#if TC_SCP03_ENABLE_S16
  const uint8_t s16[] = {0xc3, 0xe3, 0xd8, 0xeb, 0xe3, 0xd3, 0xc0, 0x69,
                         0x61, 0x92, 0x6e, 0x97, 0xa8, 0xc1, 0xf9, 0xb8};
  CHECK(scp03::pseudorandom_card_challenge(key, TC_SCP03_S16, counter, application,
                                           {challenge, 8}) == TC_SCP_LIMIT);
  REQUIRE(scp03::pseudorandom_card_challenge(key, TC_SCP03_S16, counter, application,
                                             {challenge, sizeof s16}) == TC_SCP_OK);
  CHECK(std::memcmp(challenge, s16, sizeof s16) == 0);
#endif
}

const uint8_t mac_key[] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                           0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

template <size_t N>
void check_authentication(TC_SCP03_mode mode, TC_SCP03_challenges challenges,
                          const uint8_t (&expected_card)[N], const uint8_t (&expected_host)[N])
{
  using namespace tiny_crypto;
  static_assert(!std::is_copy_constructible<SCP03SessionKeys>::value, "Exclusive key storage");
  static_assert(!std::is_move_constructible<SCP03SessionKeys>::value, "Exclusive key storage");
  uint8_t storage[3][16];
  const uint8_t zero[3][16] = {};
  std::memset(storage, 0xa5, sizeof storage);
  const buffer enc{storage[0], 16}, mac{storage[1], 16}, rmac{storage[2], 16};
  {
    SCP03SessionKeys keys;
    CHECK(keys.init(enc, mac, mac) == TC_SCP_ARGUMENT);
    CHECK(storage[0][0] == 0xa5);
    REQUIRE(keys.init(enc, mac, rmac) == TC_SCP_OK);
    CHECK(std::memcmp(storage, zero, sizeof storage) == 0);
    REQUIRE(keys.derive({encryption_key, sizeof encryption_key}, {mac_key, sizeof mac_key}, mode,
                        challenges) == TC_SCP_OK);
    CHECK(keys.init(rmac, mac, enc) == TC_SCP_INVALID);
    const bytes session_mac{storage[1], 16};
    uint8_t tag[N] = {};
    const buffer output{tag, sizeof tag};
#if TC_SCP03_ENABLE_HOST
    REQUIRE(scp03::host_cryptogram(session_mac, mode, challenges, output) == TC_SCP_OK);
    CHECK(std::memcmp(tag, expected_host, sizeof tag) == 0);
    CHECK(scp03::verify_card_cryptogram(session_mac, mode, challenges,
                                        {expected_card, sizeof expected_card}) == TC_SCP_OK);
    CHECK(scp03::verify_card_cryptogram(session_mac, mode, challenges, {tag, sizeof tag}) ==
          TC_SCP_INVALID);
#endif
#if TC_SCP03_ENABLE_CARD
    REQUIRE(scp03::card_cryptogram(session_mac, mode, challenges, output) == TC_SCP_OK);
    CHECK(std::memcmp(tag, expected_card, sizeof tag) == 0);
    CHECK(scp03::verify_host_cryptogram(session_mac, mode, challenges,
                                        {expected_host, sizeof expected_host}) == TC_SCP_OK);
    CHECK(scp03::verify_host_cryptogram(session_mac, mode, challenges, {tag, sizeof tag}) ==
          TC_SCP_INVALID);
#endif
    keys.clear();
    CHECK(std::memcmp(storage, zero, sizeof storage) == 0);
    REQUIRE(keys.init(enc, mac, rmac) == TC_SCP_OK);
    REQUIRE(keys.derive({encryption_key, sizeof encryption_key}, {mac_key, sizeof mac_key}, mode,
                        challenges) == TC_SCP_OK);
  }
  CHECK(std::memcmp(storage, zero, sizeof storage) == 0);
}

#if TC_SCP03_ENABLE_S16
TEST_CASE("SCP03 S16 verifies the opposite peer and wipes scoped keys")
{
  // Independent AES-CMAC calculation using consecutive challenge bytes 00 through 1f.
  uint8_t nonce[32];
  for (uint8_t i = 0; i < sizeof nonce; ++i)
    nonce[i] = i;
  const uint8_t card[] = {0x65, 0x6a, 0xb0, 0x46, 0x34, 0xd1, 0xda, 0x9c,
                          0x5c, 0x70, 0x66, 0x52, 0x59, 0x34, 0x08, 0x52};
  const uint8_t host[] = {0xe1, 0x0f, 0x25, 0xd4, 0x8d, 0xce, 0x68, 0x4a,
                          0x5b, 0x56, 0xeb, 0x04, 0xae, 0xf8, 0x77, 0xb0};
  check_authentication(TC_SCP03_S16, {{nonce, 16}, {nonce + 16, 16}}, card, host);
}
#endif
} // namespace
#endif

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_S8
namespace {
const uint8_t host_challenge[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
const uint8_t card_challenge[] = {0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
const TC_SCP03_configuration configuration = {
    0x60, {encryption_key, sizeof encryption_key}, {mac_key, sizeof mac_key}};
const TC_SCP03_challenges challenges = {{host_challenge, sizeof host_challenge},
                                        {card_challenge, sizeof card_challenge}};
const uint8_t expected_card[] = {0x6e, 0x3e, 0x56, 0x09, 0x16, 0x76, 0x3f, 0xaa};
const uint8_t expected_host[] = {0xc4, 0x4d, 0x56, 0xde, 0xd3, 0x51, 0xf5, 0xa4};

TEST_CASE("SCP03 S8 verifies the opposite peer and wipes scoped keys")
{
  check_authentication(TC_SCP03_S8, challenges, expected_card, expected_host);
}

TEST_CASE("SCP03 primitive encryption and MAC directions have distinct known answers")
{
  using namespace tiny_crypto;
  // Independent Python cryptography AES and CMAC results, counter one and a zero input chain.
  const uint8_t expected_command[] = {0xf7, 0x0e, 0x53, 0xd9, 0x7f, 0x7f, 0xd9, 0xf8,
                                      0xc5, 0x1e, 0xbf, 0x79, 0x4a, 0xc3, 0x99, 0x43};
  const uint8_t expected_response[] = {0x90, 0x1d, 0x67, 0xe7, 0xc4, 0x5e, 0x76, 0x00,
                                       0xa1, 0x90, 0xb2, 0xfb, 0xa4, 0x41, 0x2e, 0x7e};
  const uint8_t expected_chain[] = {0xac, 0x2e, 0xfe, 0x93, 0x59, 0x96, 0x06, 0xc3,
                                    0x3c, 0x4c, 0x39, 0x77, 0x98, 0x2b, 0x07, 0x90};
  const uint8_t expected_rmac[] = {0xd0, 0x63, 0xe0, 0x71, 0x46, 0xb2, 0x7e, 0x8f};
  uint8_t storage[3][16];
  SCP03SessionKeys keys;
  REQUIRE(keys.init({storage[0], 16}, {storage[1], 16}, {storage[2], 16}) == TC_SCP_OK);
  REQUIRE(keys.derive(configuration.static_encryption, configuration.static_mac, TC_SCP03_S8,
                      challenges) == TC_SCP_OK);
  const bytes enc{storage[0], 16}, mac{storage[1], 16}, rmac{storage[2], 16};
  const uint8_t payload[] = {1, 2, 3}, previous[16] = {};
  const bytes clear{payload, sizeof payload};
  uint8_t data[16], chain[16], tag[8];
  const buffer wire{data, sizeof data}, output{tag, sizeof tag};
  size_t written = 0;
  CHECK(scp03::encrypt_command(enc, 0, clear, wire, written) == TC_SCP_ARGUMENT);
  REQUIRE(scp03::encrypt_command(enc, 1, clear, wire, written) == TC_SCP_OK);
  REQUIRE(written == sizeof data);
  CHECK(std::memcmp(data, expected_command, written) == 0);
  const scp_command command{0x80, 0xca, 0, 0, {data, written}};
  REQUIRE(scp03::command_mac(mac, TC_SCP03_S8, {previous, sizeof previous}, command, output,
                             {chain, sizeof chain}) == TC_SCP_OK);
  CHECK(std::memcmp(chain, expected_chain, sizeof chain) == 0);
  CHECK(std::memcmp(tag, expected_chain, sizeof tag) == 0);
  REQUIRE(scp03::decrypt_command(enc, 1, wire, written) == TC_SCP_OK);
  CHECK(TC_ct_equal(clear, {data, written}) == TC_OK);
  REQUIRE(scp03::encrypt_response(enc, 1, clear, wire, written) == TC_SCP_OK);
  REQUIRE(written == sizeof data);
  CHECK(std::memcmp(data, expected_response, written) == 0);
  CHECK(scp03::response_mac(rmac, TC_SCP03_S8, {chain, sizeof chain}, {data, written}, 0x6982,
                            output) == TC_SCP_UNSUPPORTED);
  REQUIRE(scp03::response_mac(rmac, TC_SCP03_S8, {chain, sizeof chain}, {data, written}, 0x9000,
                              output) == TC_SCP_OK);
  CHECK(std::memcmp(tag, expected_rmac, sizeof tag) == 0);
  REQUIRE(scp03::decrypt_response(enc, 1, wire, written) == TC_SCP_OK);
  CHECK(TC_ct_equal(clear, {data, written}) == TC_OK);
}

#if TC_SCP03_ENABLE_HOST
TC_SCP_result start_handshake(tiny_crypto::SCP03HostSession& session, tiny_crypto::buffer storage)
{
  return session.begin(storage, configuration, challenges, {expected_card, sizeof expected_card});
}
#endif

#if TC_SCP03_ENABLE_CARD
TC_SCP_result start_handshake(tiny_crypto::SCP03CardSession& session, tiny_crypto::buffer storage)
{
  uint8_t output[8];
  tiny_crypto::bytes cryptogram;
  return session.begin(storage, configuration, challenges, {output, sizeof output}, cryptogram);
}
#endif

template <typename Session> void check_storage_borrow()
{
  alignas(std::max_align_t) uint8_t original[256] = {}, rejected[256], saved[256];
  const size_t size = Session::storage_size(sizeof encryption_key);
  REQUIRE(size > 0);
  REQUIRE(size <= sizeof original);
  std::memset(rejected, 0xa5, sizeof rejected);
  {
    Session session;
    REQUIRE(start_handshake(session, {original, size}) == TC_SCP_OK);
    std::memcpy(saved, original, size);
    CHECK(start_handshake(session, {rejected, size}) == TC_SCP_INVALID);
    CHECK(std::memcmp(original, saved, size) == 0);
    for (size_t i = 0; i < size; ++i)
      CHECK(rejected[i] == 0xa5);
    session.clear();
    for (size_t i = 0; i < size; ++i)
      CHECK(original[i] == 0);
    REQUIRE(start_handshake(session, {rejected, size}) == TC_SCP_OK);
  }
  for (size_t i = 0; i < size; ++i)
    CHECK(rejected[i] == 0);
}

} // namespace

#if TC_SCP03_ENABLE_HOST
TEST_CASE("SCP03 host retains its original storage until clear")
{
  check_storage_borrow<tiny_crypto::SCP03HostSession>();
}
#endif

#if TC_SCP03_ENABLE_CARD
TEST_CASE("SCP03 card retains its original storage until clear")
{
  check_storage_borrow<tiny_crypto::SCP03CardSession>();
}
#endif

#if TC_SCP03_ENABLE_HOST && TC_SCP03_ENABLE_CARD
TEST_CASE("SCP03 C++ completes checked external authentication before exchanging messages")
{
  using tiny_crypto::SCP03CardSession;
  using tiny_crypto::SCP03HostSession;
  using tiny_crypto::scp_command;
  alignas(std::max_align_t) uint8_t host_storage[256] = {}, card_storage[256] = {};
  SCP03HostSession host;
  SCP03CardSession card;
  uint8_t card_cryptogram[8], auth_data[16], protected_data[40], clear_data[40];
  const uint8_t payload[] = {1, 2, 3};
  const scp_command clear = {0x80, 0xca, 0, 0, {payload, sizeof payload}};
  scp_command auth{}, protected_command{}, decoded{};
  size_t written = 0;
  tiny_crypto::bytes peer;
  REQUIRE(card.begin({card_storage, sizeof card_storage}, configuration, challenges,
                     {card_cryptogram, sizeof card_cryptogram}, peer) == TC_SCP_OK);
  REQUIRE(host.begin({host_storage, sizeof host_storage}, configuration, challenges, peer) ==
          TC_SCP_OK);
  CHECK(host.finish_external_authentication(0x9000) == TC_SCP_INVALID);
  REQUIRE(host.external_authenticate(0x84, 0x33, {auth_data, sizeof auth_data}, auth) == TC_SCP_OK);
  CHECK(auth.data.data == auth_data);
  REQUIRE(auth.data.length == sizeof auth_data);
  CHECK(host.protect(clear, {protected_data, sizeof protected_data}, protected_command, written) ==
        TC_SCP_INVALID);
  SUBCASE("A valid command and successful status activate both peers")
  {
    REQUIRE(card.accept_external_authentication(auth) == TC_SCP_OK);
    REQUIRE(host.finish_external_authentication(0x9000) == TC_SCP_OK);
    uint32_t response_ne = 0;
    REQUIRE(host.protected_response_ne(sizeof payload, response_ne) == TC_SCP_OK);
    CHECK(response_ne == 24);
    size_t capacity = 0;
    REQUIRE(tiny_crypto::scp03::message_capacity({host_storage, sizeof host_storage},
                                                 TC_SCP_COMMAND_PROTECT, 0, clear.data.length,
                                                 capacity) == TC_SCP_OK);
    CHECK(capacity == 24);
    REQUIRE(host.protect(clear, {protected_data, sizeof protected_data}, protected_command,
                         written) == TC_SCP_OK);
    CHECK(written == capacity);
    REQUIRE(card.unprotect(protected_command, {clear_data, sizeof clear_data}, decoded) ==
            TC_SCP_OK);
    CHECK(TC_ct_equal(clear.data, decoded.data) == TC_OK);
    REQUIRE(card.protect_response(clear.data, 0x9000, {protected_data, sizeof protected_data},
                                  written) == TC_SCP_OK);
    REQUIRE(host.unprotect_response({protected_data, written}, 0x9000,
                                    {clear_data, sizeof clear_data}, written) == TC_SCP_OK);
    CHECK(TC_ct_equal(clear.data, {clear_data, written}) == TC_SCP_OK);
  }
  SUBCASE("A rejected exchange aborts both peers")
  {
    auth_data[15] ^= 1;
    CHECK(card.accept_external_authentication(auth) == TC_SCP_INVALID);
    auth_data[15] ^= 1;
    CHECK(card.accept_external_authentication(auth) == TC_SCP_INVALID);
    CHECK(host.finish_external_authentication(0x6982) == TC_SCP_INVALID);
    CHECK(host.finish_external_authentication(0x9000) == TC_SCP_INVALID);
  }
}
#endif
#endif
