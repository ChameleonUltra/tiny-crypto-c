/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/der.hpp>
#include "doctest.h"
#include <cstring>

namespace der = tiny_crypto::der;
using tiny_crypto::bytes;

TEST_CASE("DER integers retain the signed encoding and expose an unsigned magnitude")
{
  const uint8_t input[] = {2, 2, 0, 0x80};
  const bytes encoded{input, sizeof input};
  bytes contents{}, magnitude{};
  int negative = 1;
  REQUIRE(der::read_integer(encoded, contents, negative) == TC_TLV_OK);
  CHECK(negative == 0);
  CHECK(contents.data == input + 2);
  REQUIRE(der::check_integer_contents(contents) == TC_TLV_OK);
  REQUIRE(der::read_positive_integer(encoded, magnitude) == TC_TLV_OK);
  CHECK(magnitude.data == input + 3);
  uint32_t number = 0;
  REQUIRE(der::read_uint32(encoded, number) == TC_TLV_OK);
  CHECK(number == 128);
  const uint8_t large[] = {1, 0, 0, 0, 0};
  CHECK(der::read_uint32_contents({large, sizeof large}, number) == TC_TLV_LIMIT);
  CHECK(number == 128);
  CHECK(der::read_uint32_contents(magnitude, number) == TC_TLV_INVALID);
  CHECK(number == 128);
}

TEST_CASE("DER readers preserve borrowed payloads and reject incomplete values")
{
  const uint8_t sequence[] = {0x30, 7, 0x31, 5, 1, 1, 0xff, 5, 0};
  bytes members{}, elements{};
  REQUIRE(der::read_sequence({sequence, sizeof sequence}, members) == TC_TLV_OK);
  REQUIRE(der::read_set(members, elements) == TC_TLV_OK);
  REQUIRE(elements.data == sequence + 4);
  int flag = 0;
  REQUIRE(der::read_boolean({elements.data, 3}, flag) == TC_TLV_OK);
  CHECK(flag == 1);
  CHECK(der::check_null({elements.data + 3, 2}) == TC_TLV_OK);
  CHECK(der::check_null({elements.data + 3, 1}) == TC_TLV_INVALID);

  const uint8_t bit_string[] = {3, 2, 4, 0xf0};
  bytes bits{};
  unsigned unused = 0;
  REQUIRE(der::read_bit_string({bit_string, sizeof bit_string}, bits, unused) == TC_TLV_OK);
  CHECK(bits.data == bit_string + 3);
  CHECK(unused == 4);
  CHECK(der::read_bit_string({bit_string, 3}, bits, unused) == TC_TLV_INVALID);
  CHECK(bits.data == bit_string + 3);
  CHECK(unused == 4);
}

TEST_CASE("DER algorithm parameters and signature components borrow the input")
{
  const uint8_t spki[] = {0x30, 18, 0x30, 5, 6, 1, 42, 5, 0, 3, 9, 0, 0x30, 6, 2, 1, 15, 2, 1, 3};
  der::public_key key{};
  REQUIRE(der::read_subject_public_key({spki, sizeof spki}, key) == TC_TLV_OK);
  der::algorithm algorithm{};
  REQUIRE(der::read_algorithm_identifier({spki + 2, 7}, algorithm) == TC_TLV_OK);
  CHECK(algorithm.parameters.data == key.algorithm.parameters.data);
  bytes oid{};
  REQUIRE(der::read_oid({spki + 4, 3}, oid) == TC_TLV_OK);
  CHECK(oid.data == key.algorithm.oid.data);
  CHECK(der::check_oid_contents(oid) == TC_TLV_OK);
  der::rsa_public_key rsa{};
  REQUIRE(der::read_rsa_public(key.key, rsa) == TC_TLV_OK);
  CHECK(rsa.modulus.data == spki + 16);
  CHECK(rsa.exponent.data == spki + 19);

  const uint8_t signature[] = {0x30, 7, 2, 2, 0, 0x80, 2, 1, 3};
  der::signature_pair pair{};
  REQUIRE(der::read_ecdsa_signature({signature, sizeof signature}, pair) == TC_TLV_OK);
  CHECK(pair.r.data == signature + 5);
  CHECK(pair.s.data == signature + 8);
}

TEST_CASE("DER PKCS #8 reads a two-prime RSA key and checks the signature scheme separately")
{
  const uint8_t encoded[] = {0x30, 49,   2, 1,  0, 0x30, 13, 6, 9,  0x2a, 0x86, 0x48, 0x86,
                             0xf7, 0x0d, 1, 1,  1, 5,    0,  4, 29, 0x30, 27,   2,    1,
                             0,    2,    1, 15, 2, 1,    3,  2, 1,  3,    2,    1,    3,
                             2,    1,    5, 2,  1, 1,    2,  1, 3,  2,    1,    2};
  const bytes input{encoded, sizeof encoded};
  der::private_key container{};
  REQUIRE(der::read_private_key_info(input, container) == TC_TLV_OK);
  der::rsa_private_key components{};
  REQUIRE(der::read_rsa_private(container.key, components) == TC_TLV_OK);
  der::rsa_private_key_info key{};
  REQUIRE(der::read_rsa_private_key_info(input, key) == TC_TLV_OK);
  CHECK(key.components.modulus.data == components.modulus.data);
  TC_signature_algorithm scheme{};
  scheme.scheme = TC_SIGNATURE_RSA_V15;
  CHECK(der::check_rsa_signature(key, scheme) == TC_TLV_OK);
  scheme.scheme = TC_SIGNATURE_ECDSA;
  CHECK(der::check_rsa_signature(key, scheme) == TC_TLV_INVALID);
  uint8_t multi_prime[29];
  REQUIRE(container.key.length == sizeof multi_prime);
  std::memcpy(multi_prime, container.key.data, sizeof multi_prime);
  multi_prime[4] = 1; // PKCS #1 version field
  CHECK(der::read_rsa_private({multi_prime, sizeof multi_prime}, components) == TC_TLV_UNSUPPORTED);
  CHECK(components.modulus.data == key.components.modulus.data);
}
