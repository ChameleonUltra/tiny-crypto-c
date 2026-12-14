/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/scp_tdea.hpp>
#include <doctest.h>
#include <cstring>
#include <type_traits>

#if TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02
namespace {
using namespace tiny_crypto;

/* Gp4Net challenge inputs and independent OpenSSL answers from
 * tests/scp/tdea_test.c. Each role can run without building its peer. */
const uint8_t static_key[] = {0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
                              0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f};
const uint8_t challenge[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
const uint8_t peer[] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33};
const bytes bundle = {static_key, sizeof static_key};

template <class Keys> void check_key_lifetime(Keys& keys)
{
  static_assert(!std::is_copy_constructible<Keys>::value, "keys have a single owner");
  static_assert(!std::is_move_constructible<Keys>::value, "borrowed keys stay at one address");
  const bytes encryption = keys.encryption(), command_mac = keys.command_mac();
  const uint8_t zero[TC_SCP_TDEA_KEY_BYTES]{};
  keys.clear();
  CHECK(keys.encryption().data == nullptr);
  CHECK(keys.command_mac().data == nullptr);
  CHECK(ct_equal(encryption, {zero, sizeof zero}) == TC_OK);
  CHECK(ct_equal(command_mac, {zero, sizeof zero}) == TC_OK);
}

template <class Challenges>
void check_raw_host(const Challenges& inputs, bytes encryption, bytes card, bytes host)
{
  scp_tdea_workspace scratch{}, empty{};
  uint8_t output[TC_SCP_TDEA_CRYPTOGRAM_BYTES]{};
  CHECK(inputs.host_cryptogram(scratch, encryption, {output, sizeof output - 1}) == TC_SCP_LIMIT);
  CHECK(output[0] == 0);
  REQUIRE(inputs.verify_card_cryptogram(scratch, encryption, card) == TC_SCP_OK);
  REQUIRE(inputs.host_cryptogram(scratch, encryption, {output, sizeof output}) == TC_SCP_OK);
  CHECK(ct_equal({output, sizeof output}, host) == TC_OK);
  CHECK(inputs.verify_card_cryptogram(scratch, encryption, host) == TC_SCP_INVALID);
  CHECK(inputs.verify_card_cryptogram(scratch, encryption, {}) == TC_SCP_ARGUMENT);
  CHECK(std::memcmp(&scratch, &empty, sizeof scratch) == 0);
}

template <class Challenges>
void check_raw_card(const Challenges& inputs, bytes encryption, bytes card, bytes host)
{
  scp_tdea_workspace scratch{}, empty{};
  uint8_t output[TC_SCP_TDEA_CRYPTOGRAM_BYTES]{};
  CHECK(inputs.card_cryptogram(scratch, encryption, {output, sizeof output - 1}) == TC_SCP_LIMIT);
  CHECK(output[0] == 0);
  REQUIRE(inputs.card_cryptogram(scratch, encryption, {output, sizeof output}) == TC_SCP_OK);
  CHECK(ct_equal({output, sizeof output}, card) == TC_OK);
  REQUIRE(inputs.verify_host_cryptogram(scratch, encryption, host) == TC_SCP_OK);
  CHECK(inputs.verify_host_cryptogram(scratch, encryption, card) == TC_SCP_INVALID);
  CHECK(inputs.verify_host_cryptogram(scratch, encryption, {}) == TC_SCP_ARGUMENT);
  CHECK(std::memcmp(&scratch, &empty, sizeof scratch) == 0);
}

template <class Session, class Request> void check_lifetime(Request request)
{
  static_assert(!std::is_copy_constructible<Session>::value, "sessions own unique state");
  static_assert(!std::is_move_constructible<Session>::value, "sessions stay at one address");
  static_assert(!std::is_copy_assignable<Session>::value, "a borrow cannot be replaced");
  CHECK(Session::check_implementation(request.implementation) == TC_SCP_OK);
  CHECK(Session::check_implementation(0xff) == TC_SCP_UNSUPPORTED);
  scp_tdea_workspace first{}, second{}, empty{};
  {
    Session session{};
    const auto role = request.role;
    request.role = role == TC_SCP_ROLE_HOST ? TC_SCP_ROLE_CARD : TC_SCP_ROLE_HOST;
    CHECK(session.begin(first, request) == TC_SCP_ARGUMENT);
    request.role = role;
    REQUIRE(session.begin(first, request) == TC_SCP_OK);
    CHECK(session.begin(second, request) == TC_SCP_INVALID);
    session.abort();
    CHECK(session.begin(second, request) == TC_SCP_INVALID);
    first.scratch[0] = 0xa5;
    session.clear();
    CHECK(std::memcmp(&first, &empty, sizeof first) == 0);
    REQUIRE(session.begin(second, request) == TC_SCP_OK);
    second.scratch[0] = 0xa5;
  }
  CHECK(std::memcmp(&second, &empty, sizeof second) == 0);
}

template <class Host, class Request>
void check_host(Request request, bytes peer_cryptogram, bytes expected)
{
  check_lifetime<Host>(request);
  scp_tdea_workspace scratch{};
  Host host;
  REQUIRE(host.begin(scratch, request) == TC_SCP_OK);
  uint8_t data[16];
  scp_command command{};
  CHECK(host.external_authenticate(0x84, 3, {data, sizeof data}, command) == TC_SCP_INVALID);
  REQUIRE(host.authenticate_peer(peer_cryptogram) == TC_SCP_OK);
  CHECK(host.external_authenticate(0x84, 3, {data, 15}, command) == TC_SCP_LIMIT);
  REQUIRE(host.external_authenticate(0x84, 3, {data, sizeof data}, command) == TC_SCP_OK);
  CHECK(command.data.data == data);
  CHECK(ct_equal(command.data, expected) == TC_OK);
  CHECK(host.finish_external_authentication(0x6985) == TC_SCP_INVALID);
  CHECK(host.finish_external_authentication(0x9000) == TC_SCP_INVALID);
}

template <class Card, class Request> void check_card(Request request, bytes expected, bytes auth)
{
  request.role = TC_SCP_ROLE_CARD;
  check_lifetime<Card>(request);
  scp_tdea_workspace scratch{};
  Card card;
  REQUIRE(card.begin(scratch, request) == TC_SCP_OK);
  uint8_t data[8];
  REQUIRE(card.card_cryptogram({data, sizeof data}) == TC_SCP_OK);
  CHECK(ct_equal({data, sizeof data}, expected) == TC_OK);
  const scp_command command = {0x84, 0x82, 3, 0, auth};
  REQUIRE(card.accept_external_authentication(command) == TC_SCP_OK);
  CHECK(card.accept_external_authentication(command) == TC_SCP_INVALID);
}

#if TC_SCP_ENABLE_01
TEST_CASE("SCP01 standalone key derivation owns both keys and wipes them on clear")
{
  scp_tdea_workspace scratch{};
  const scp01_challenges inputs{{challenge, sizeof challenge}, {peer, sizeof peer}};
  SCP01SessionKeys keys{};
  CHECK(keys.derive(scratch, bundle, bundle, {}) == TC_SCP_ARGUMENT);
  CHECK(keys.encryption().data == nullptr);
  REQUIRE(keys.derive(scratch, bundle, bundle, inputs) == TC_SCP_OK);
  CHECK(keys.derive(scratch, bundle, bundle, inputs) == TC_SCP_INVALID);
  const uint8_t expected[] = {0x26, 0x0c, 0x30, 0x98, 0xa9, 0xde, 0xce, 0x2a,
                              0xab, 0x17, 0x6c, 0xf0, 0xa4, 0xd1, 0xaf, 0xe0};
  CHECK(ct_equal(keys.encryption(), {expected, sizeof expected}) == TC_OK);
  CHECK(ct_equal(keys.command_mac(), {expected, sizeof expected}) == TC_OK);
  check_key_lifetime(keys);
  CHECK(keys.derive(scratch, bundle, bundle, inputs) == TC_SCP_OK);
}

TEST_CASE("SCP01 explicit initiation and command protection")
{
  const scp01_request request = {
      TC_SCP_ROLE_HOST, 0x15, bundle, bundle, {challenge, sizeof challenge}, {peer, sizeof peer}};
  const uint8_t cryptogram[] = {0xd9, 0x06, 0x0a, 0x3c, 0x0d, 0x22, 0x9b, 0x55};
  const uint8_t auth[] = {0x05, 0x96, 0x49, 0xb4, 0x9d, 0xdc, 0xea, 0x97,
                          0x28, 0xa6, 0x82, 0x0f, 0xf9, 0xc4, 0x47, 0xe4};
  const bytes proof = {cryptogram, sizeof cryptogram}, external = {auth, sizeof auth};
  const bytes host_proof{auth, TC_SCP_TDEA_CRYPTOGRAM_BYTES};
  const scp01_challenges inputs{request.host_challenge, request.card_challenge};
  scp_tdea_workspace raw_scratch{};
  SCP01SessionKeys keys{};
  REQUIRE(keys.derive(raw_scratch, request.static_encryption, request.static_mac, inputs) ==
          TC_SCP_OK);
#if TC_SCP01_ENABLE_HOST
  check_raw_host(inputs, keys.encryption(), proof, host_proof);
  check_host<SCP01HostSession>(request, proof, external);
#endif
#if TC_SCP01_ENABLE_CARD
  check_raw_card(inputs, keys.encryption(), proof, host_proof);
  check_card<SCP01CardSession>(request, proof, external);
#endif
#if TC_SCP01_ENABLE_HOST && TC_SCP01_ENABLE_CARD
  scp_tdea_workspace workspace{};
  SCP01HostSession host;
  SCP01CardSession card;
  auto card_request = request;
  card_request.role = TC_SCP_ROLE_CARD;
  REQUIRE(host.begin(workspace, request) == TC_SCP_OK);
  REQUIRE(card.begin(workspace, card_request) == TC_SCP_OK);
  REQUIRE(host.authenticate_peer(proof) == TC_SCP_OK);
  uint8_t data[32], clear[16];
  scp_command command{};
  REQUIRE(host.external_authenticate(0x84, 3, {data, sizeof data}, command) == TC_SCP_OK);
  REQUIRE(card.accept_external_authentication(command) == TC_SCP_OK);
  REQUIRE(host.finish_external_authentication(0x9000) == TC_SCP_OK);
  const uint8_t payload[] = {1, 2, 3, 4, 5};
  const scp_command plain = {0x80, 0xe2, 0, 0, {payload, sizeof payload}};
  size_t written;
  REQUIRE(host.protect(plain, {data, sizeof data}, written) == TC_SCP_OK);
  REQUIRE(card.unprotect({data, written}, {clear, sizeof clear}, command) == TC_SCP_OK);
  CHECK(ct_equal(command.data, plain.data) == TC_OK);
#endif
}
#endif

#if TC_SCP_ENABLE_02
const uint8_t sequence[] = {0, 1};
const uint8_t aid[] = {0xa0, 0, 0, 0, 3, 0, 0, 0};

TEST_CASE("SCP02 standalone derivation preserves each key purpose with distinct inputs")
{
  scp_tdea_workspace scratch{};
  const uint8_t mac[] = {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
                         0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f};
  const uint8_t dek[] = {0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
                         0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f};
  const bytes counter{sequence, sizeof sequence}, mac_key{mac, sizeof mac},
      dek_key{dek, sizeof dek};
  SCP02SessionKeys keys{};
  CHECK(keys.derive(scratch, bundle, mac_key, dek_key, {}) == TC_SCP_ARGUMENT);
  CHECK(keys.response_mac().data == nullptr);
  REQUIRE(keys.derive(scratch, bundle, mac_key, dek_key, counter) == TC_SCP_OK);
  CHECK(keys.derive(scratch, bundle, mac_key, dek_key, counter) == TC_SCP_INVALID);
  TC_SCP02_session_keys native{};
  REQUIRE(TC_SCP02_session_keys_derive(&scratch, bundle, mac_key, dek_key, counter, &native) ==
          TC_SCP_OK);
  const auto response = keys.response_mac(), data = keys.data_encryption();
  CHECK(ct_equal(keys.encryption(), {native.encryption, sizeof native.encryption}) == TC_OK);
  CHECK(ct_equal(keys.command_mac(), {native.command_mac, sizeof native.command_mac}) == TC_OK);
  CHECK(ct_equal(response, {native.response_mac, sizeof native.response_mac}) == TC_OK);
  CHECK(ct_equal(data, {native.data_encryption, sizeof native.data_encryption}) == TC_OK);
  TC_SCP02_session_keys_clear(&native);
  check_key_lifetime(keys);
  CHECK(keys.response_mac().data == nullptr);
  CHECK(keys.data_encryption().data == nullptr);
  const uint8_t zero[TC_SCP_TDEA_KEY_BYTES]{};
  CHECK(ct_equal(response, {zero, sizeof zero}) == TC_OK);
  CHECK(ct_equal(data, {zero, sizeof zero}) == TC_OK);
}

TEST_CASE("SCP02 explicit initiation")
{
  const scp02_request request = {TC_SCP_ROLE_HOST,
                                 0x35,
                                 bundle,
                                 bundle,
                                 bundle,
                                 {sequence, sizeof sequence},
                                 {aid, sizeof aid},
                                 {challenge, sizeof challenge},
                                 {peer, 6}};
  const uint8_t cryptogram[] = {0x9f, 0xb4, 0xa9, 0x22, 0x70, 0x81, 0xe1, 0xd0};
  const uint8_t auth[] = {0x77, 0x40, 0x51, 0xb3, 0x2e, 0x61, 0xe0, 0x46,
                          0x22, 0xbf, 0x4e, 0x93, 0xd8, 0xc1, 0x83, 0x34};
  const bytes proof = {cryptogram, sizeof cryptogram}, external = {auth, sizeof auth};
  const bytes host_proof{auth, TC_SCP_TDEA_CRYPTOGRAM_BYTES};
  const scp02_challenges inputs{request.host_challenge, request.sequence_counter,
                                request.card_challenge};
  scp_tdea_workspace raw_scratch{};
  SCP02SessionKeys keys{};
  REQUIRE(keys.derive(raw_scratch, request.static_encryption, request.static_mac,
                      request.static_data_encryption, request.sequence_counter) == TC_SCP_OK);
#if TC_SCP02_ENABLE_HOST
  check_raw_host(inputs, keys.encryption(), proof, host_proof);
  check_host<SCP02HostSession>(request, proof, external);
#endif
#if TC_SCP02_ENABLE_CARD
  check_raw_card(inputs, keys.encryption(), proof, host_proof);
  check_card<SCP02CardSession>(request, proof, external);
  scp_tdea_workspace scratch{};
  uint8_t output[6];
  const uint8_t expected[] = {0xb6, 0xad, 0x9a, 0x63, 0x97, 0x2f};
  REQUIRE(SCP02CardSession::pseudorandom_challenge(scratch, bundle, request.application_aid,
                                                   {output, sizeof output}) == TC_SCP_OK);
  CHECK(ct_equal({output, sizeof output}, {expected, sizeof expected}) == TC_OK);
#endif
}

#if TC_SCP02_ENABLE_HOST && TC_SCP02_ENABLE_CARD
TEST_CASE("SCP02 implicit initiation authenticates the response and closing R-MAC")
{
  scp_tdea_workspace workspace{};
  SCP02HostSession host;
  SCP02CardSession card;
  scp02_request request = {
      TC_SCP_ROLE_HOST,  0x3a, bundle, bundle, bundle, {sequence, sizeof sequence},
      {aid, sizeof aid}, {},   {}};
  REQUIRE(host.begin(workspace, request) == TC_SCP_OK);
  request.role = TC_SCP_ROLE_CARD;
  REQUIRE(card.begin(workspace, request) == TC_SCP_OK);
  const uint8_t payload[] = {0xde, 0xad, 0xbe, 0xef};
  const uint8_t begin[] = {0};
  const scp_command commands[] = {{0x80, 0xca, 0, 0x42, {payload, sizeof payload}},
                                  {0x80, 0x7a, 0x10, 1, {begin, sizeof begin}},
                                  {0x80, 0x78, 0, 3, {}}};
  const uint8_t response[] = {1, 2, 3, 0x65, 0xe8, 0xf3, 0x60, 0x2c, 0xf2, 0x6b, 0xb3, 0x90, 0};
  uint8_t wire[32], clear[8], reply[8];
  size_t written;
  scp_command decoded{};
  for (const auto& command : commands) {
    REQUIRE(host.protect(command, {wire, sizeof wire}, written) == TC_SCP_OK);
    REQUIRE(card.unprotect({wire, written}, {clear, sizeof clear}, decoded) == TC_SCP_OK);
    if (command.ins != 0x7a)
      continue;
    REQUIRE(host.begin_rmac(command) == TC_SCP_OK);
    REQUIRE(card.begin_rmac(decoded) == TC_SCP_OK);
    REQUIRE(card.protect_response(decoded, {response, 3}, 0x9000, {wire, sizeof wire}, written) ==
            TC_SCP_OK);
    CHECK(ct_equal({wire, written}, {response, sizeof response}) == TC_OK);
    uint16_t status;
    REQUIRE(host.unprotect_response(command, {wire, written}, {reply, sizeof reply}, written,
                                    status) == TC_SCP_OK);
    CHECK(status == 0x9000);
    CHECK(ct_equal({reply, written}, {response, 3}) == TC_OK);
  }
  REQUIRE(card.end_rmac(decoded, {wire, sizeof wire}) == TC_SCP_OK);
  CHECK(host.end_rmac(commands[2], 0x9000, {wire, 8}) == TC_SCP_OK);
}
#endif
#endif
} // namespace
#endif
