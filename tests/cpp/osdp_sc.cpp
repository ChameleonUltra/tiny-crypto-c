/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/tiny_crypto.hpp>
#include <doctest.h>
#include <cstring>
#include <type_traits>

#if TC_ENABLE_OSDP_SC
static_assert(std::is_same<TC_OSDP_SC_result, TC_result>::value,
              "OSDP uses the shared result type");
static_assert(TC_OSDP_SC_ARGUMENT == TC_RESULT_ARGUMENT && TC_OSDP_SC_LIMIT == TC_RESULT_LIMIT &&
                  TC_OSDP_SC_STATE == TC_RESULT_STATE && TC_OSDP_SC_AUTH == TC_RESULT_AUTH,
              "OSDP failures must be distinguishable from progress");

TEST_CASE("OSDP sizing accounts for the padding block and overflow")
{
  size_t n = 0;
  CHECK(tiny_crypto::osdp_ciphertext_size(16, n) == TC_OSDP_SC_OK);
  CHECK(n == 32);
  CHECK(tiny_crypto::osdp_ciphertext_size(SIZE_MAX, n) == TC_OSDP_SC_ARGUMENT);
  CHECK(n == 32);
}

TEST_CASE("OSDP C++ sessions authenticate before exchanging detached data")
{
  using tiny_crypto::bytes;
  using tiny_crypto::OSDPACUSession;
  using tiny_crypto::OSDPPDSession;
  static_assert(!std::is_copy_constructible<OSDPACUSession>::value &&
                    !std::is_move_constructible<OSDPACUSession>::value &&
                    !std::is_copy_constructible<OSDPPDSession>::value &&
                    !std::is_move_constructible<OSDPPDSession>::value,
                "Live OSDP sessions have one owner");
  const TC_OSDP_SC_key key{TC_OSDP_SC_INSTALLATION, {nullptr, 0}};
  const uint8_t acu_random[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  const uint8_t pd_random[8] = {9, 10, 11, 12, 13, 14, 15, 16};
  uint8_t pd_proof[16], acu_proof[16], rmac[16], ciphertext[16], plaintext[16], tag[4];
  const uint8_t prefix[] = {0x53, 1, 0x1d, 0, 9, 2, 0x17, 0x69};
  const uint8_t payload[] = {1, 2, 3};
  OSDPACUSession acu;
  OSDPPDSession pd;
  REQUIRE(acu.start(key, {acu_random, sizeof acu_random}) == TC_OSDP_SC_OK);
  REQUIRE(pd.start(key, {acu_random, sizeof acu_random}, {pd_random, sizeof pd_random},
                   {pd_proof, sizeof pd_proof}) == TC_OSDP_SC_OK);
  REQUIRE(acu.verify({pd_random, sizeof pd_random}, {pd_proof, sizeof pd_proof},
                     {acu_proof, sizeof acu_proof}) == TC_OSDP_SC_OK);
  REQUIRE(pd.complete({acu_proof, sizeof acu_proof}, {rmac, sizeof rmac}) == TC_OSDP_SC_OK);
  REQUIRE(acu.complete({rmac, sizeof rmac}) == TC_OSDP_SC_OK);
  CHECK(acu.uses_installation_key());
  CHECK(pd.uses_installation_key());
  CHECK(pd.seal({prefix, sizeof prefix}, {payload, sizeof payload}, {ciphertext, sizeof ciphertext},
                {tag, sizeof tag}) == TC_OSDP_SC_STATE);
  REQUIRE(acu.seal({prefix, sizeof prefix}, {payload, sizeof payload},
                   {ciphertext, sizeof ciphertext}, {tag, sizeof tag}) == TC_OSDP_SC_OK);
  size_t written = 0;
  REQUIRE(pd.open({prefix, sizeof prefix}, {ciphertext, sizeof ciphertext}, {tag, sizeof tag},
                  {plaintext, sizeof plaintext}, written) == TC_OSDP_SC_OK);
  CHECK(written == sizeof payload);
  CHECK(TC_ct_equal({plaintext, written}, {payload, sizeof payload}) == TC_OK);

  const uint8_t reply[] = {0x53, 0x81, 0x1d, 0, 9, 2, 0x18, 0x40};
  REQUIRE(pd.seal({reply, sizeof reply}, {payload, sizeof payload}, {ciphertext, sizeof ciphertext},
                  {tag, sizeof tag}) == TC_OSDP_SC_OK);
  tag[0] ^= 1;
  std::memset(plaintext, 0xa5, sizeof plaintext);
  written = sizeof plaintext;
  CHECK(acu.open({reply, sizeof reply}, {ciphertext, sizeof ciphertext}, {tag, sizeof tag},
                 {plaintext, sizeof plaintext}, written) == TC_OSDP_SC_AUTH);
  CHECK(written == sizeof plaintext);
  for (uint8_t byte : plaintext)
    CHECK(byte == 0xa5);
  CHECK_FALSE(acu.uses_installation_key());
  tag[0] ^= 1;
  CHECK(acu.open({reply, sizeof reply}, {ciphertext, sizeof ciphertext}, {tag, sizeof tag},
                 {plaintext, sizeof plaintext}, written) == TC_OSDP_SC_STATE);
}
#endif
