/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/tiny_crypto.hpp>
#include "fascn_fixture.h"
#include <doctest.h>
#include <cstring>

using namespace tiny_crypto;

TEST_CASE("AAMVA lookup borrows only the selected bytes")
{
  const uint8_t barcode[] = "@\n\036\rANSI 999999100001ID00310009IDDAQ123\r";
  const bytes input{barcode, sizeof barcode - 1};
  bytes subfile{}, field{};
  REQUIRE(aamva::find_subfile(input, "ID", subfile) == TC_TLV_OK);
  CHECK(subfile.data == barcode + 31);
  const char identifier[] = {'D', 'A', 'Q'};
  REQUIRE(aamva::find_field(subfile, identifier, field) == TC_TLV_OK);
  CHECK(field.data == barcode + 36);
  CHECK(field.length == 3);
  CHECK(aamva::find_field(subfile, "DCS", field) == TC_TLV_END);
  const char extra[] = {'I', 'D', 'X'};
  CHECK(aamva::find_subfile(input, extra, subfile) == TC_TLV_ARGUMENT);
  CHECK(field.data == barcode + 36);
  CHECK(subfile.data == barcode + 31);
}

TEST_CASE("FASC-N fields round trip the TWIC fixture")
{
  fascn::fields value{};
  REQUIRE(fascn::read({test_card_fascn, sizeof test_card_fascn}, value) == TC_TLV_OK);
  CHECK(value.agency == 7099);
  CHECK(value.credential == 48796);
  CHECK(fascn::read({test_card_fascn, sizeof test_card_fascn - 1}, value) == TC_TLV_INVALID);
  uint8_t encoded[TC_FASCN_BYTES]{};
  CHECK(fascn::write(value, {encoded, sizeof encoded - 1}) == TC_TLV_LIMIT);
  CHECK(encoded[0] == 0);
  REQUIRE(fascn::write(value, encoded) == TC_TLV_OK);
  CHECK(std::memcmp(encoded, test_card_fascn, sizeof encoded) == 0);
}

TEST_CASE("CRC updates continue a borrowed register without final complement")
{
  const uint8_t input[] = "123456789";
  uint16_t short_crc = TC_CRC16_ISO14443A_INIT;
  uint32_t long_crc = TC_CRC32_INIT;
  const bytes parts[] = {{input, 4}, {input + 4, 5}};
  for (bytes part : parts) {
    REQUIRE(crc16_update(short_crc, part) == TC_OK);
    REQUIRE(crc32_update(long_crc, part) == TC_OK);
  }
  CHECK(crc16_update(short_crc, {nullptr, 1}) == TC_ERROR);
  CHECK(crc32_update(long_crc, {nullptr, 1}) == TC_ERROR);
  CHECK(short_crc == UINT16_C(0xbf05));
  CHECK(long_crc == UINT32_C(0x340bc6d9));
}

TEST_CASE("AN10922 preserves the output on rejected diversification")
{
  const uint8_t master[TC_AN10922_AES128_KEYLEN]{};
  const uint8_t uid[] = {1, 2, 3, 4};
  const bytes key{master, sizeof master};
  const bytes input{uid, sizeof uid};
  uint8_t derived[sizeof master]{}, expected[sizeof master]{};
  REQUIRE(TC_AN10922_diversify(TC_AN10922_AES128, key, input, {expected, sizeof expected}) ==
          TC_OK);
  REQUIRE(an10922_diversify(TC_AN10922_AES128, key, input, derived) == TC_OK);
  CHECK(an10922_diversify(TC_AN10922_AES128, key, input, {derived, sizeof derived - 1}) ==
        TC_ERROR);
  CHECK(std::memcmp(derived, expected, sizeof derived) == 0);
}

TEST_CASE("TWIC UUID checks the credential number")
{
  uint8_t uuid[TC_TWIC_UUID_BYTES];
  fascn::fields fields{};
  fields.credential = 42;
  REQUIRE(twic::uuid_write(42, {uuid, sizeof uuid}) == TC_TLV_OK);
  const bytes encoded{uuid, sizeof uuid};
  uint64_t number = 0;
  REQUIRE(twic::uuid_read(encoded, number) == TC_TLV_OK);
  CHECK(number == 42);
  bool matched = false;
  REQUIRE(twic::uuid_match(encoded, fields, matched) == TC_TLV_OK);
  CHECK(matched);
  CHECK(twic::uuid_match({uuid, 1}, fields, matched) == TC_TLV_INVALID);
  CHECK(matched);
  ++fields.credential;
  REQUIRE(twic::uuid_match(encoded, fields, matched) == TC_TLV_OK);
  CHECK_FALSE(matched);
}

TEST_CASE("TWIC privacy key reads a container and processes only the padded object")
{
  const uint8_t card[] = {0xdf, 0xc1, 1,  24, 0xc0, 16, 0,  1,  2,    3, 4, 5,    6, 7,
                          8,    9,    10, 11, 12,   13, 14, 15, 0xc1, 1, 8, 0xc2, 1, 0};
  twic::privacy_key key{};
  REQUIRE(twic::read_key({card, sizeof card}, TC_TWIC_TPK_CARD, key) == TC_TLV_OK);
  CHECK(twic::read_key({card, 2}, TC_TWIC_TPK_CARD, key) == TC_TLV_INVALID);
  CHECK(key.key[15] == 15);
  uint8_t data[32] = {1, 2, 3};
  size_t encrypted = 0, recovered = 0;
  CHECK(twic::encrypt(key, {data, 15}, 3, encrypted) == TC_ERROR);
  REQUIRE(twic::encrypt(key, {data, sizeof data}, 3, encrypted) == TC_OK);
  REQUIRE(encrypted == 16);
  REQUIRE(twic::decrypt(key, {data, encrypted}, recovered) == TC_OK);
  CHECK(recovered == 3);
  CHECK(std::memcmp(data, "\1\2\3", 3) == 0);
  TC_secure_zero(&key, sizeof key);
}
