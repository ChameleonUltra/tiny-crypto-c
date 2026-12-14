/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/crc.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

/* The nine-byte check message of the CRC catalogue. */
static const uint8_t check_message[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

static uint32_t crc32_of(const uint8_t* data, size_t length)
{
  uint32_t crc = TC_CRC32_INIT;
  munit_assert_int(TC_CRC32_update(&crc, (TC_bytes){data, length}), ==, TC_OK);
  return crc;
}

static uint16_t crc16_of(uint16_t init, const uint8_t* data, size_t length)
{
  uint16_t crc = init;
  munit_assert_int(TC_CRC16_update(&crc, (TC_bytes){data, length}), ==, TC_OK);
  return crc;
}

/* CRC-32 check value 0xCBF43926 after the final complement. */
TC_TEST(crc32_check)
{
  munit_assert_uint32(crc32_of(check_message, sizeof check_message), ==, UINT32_C(0x340bc6d9));
  munit_assert_uint32(~crc32_of(check_message, sizeof check_message), ==, UINT32_C(0xcbf43926));
  return MUNIT_OK;
}

/* CRC-16/ISO-IEC-14443-3-A check value, and the clause B.1 examples. */
TC_TEST(crc_a)
{
  static const uint8_t two_zeros[2] = {0x00, 0x00};
  static const uint8_t two_bytes[2] = {0x12, 0x34};
  munit_assert_uint16(crc16_of(TC_CRC16_ISO14443A_INIT, check_message, sizeof check_message), ==,
                      0xbf05);
  munit_assert_uint16(crc16_of(TC_CRC16_ISO14443A_INIT, two_zeros, sizeof two_zeros), ==, 0x1ea0);
  munit_assert_uint16(crc16_of(TC_CRC16_ISO14443A_INIT, two_bytes, sizeof two_bytes), ==, 0xcf26);
  return MUNIT_OK;
}

/* CRC-16/ISO-IEC-14443-3-B check value after the final complement, and the
 * clause B.2 examples. */
TC_TEST(crc_b)
{
  static const uint8_t three_zeros[3] = {0x00, 0x00, 0x00};
  static const uint8_t three_bytes[3] = {0x0f, 0xaa, 0xff};
  static const uint8_t four_bytes[4] = {0x0a, 0x12, 0x34, 0x56};
  munit_assert_uint16(crc16_of(TC_CRC16_ISO14443B_INIT, check_message, sizeof check_message), ==,
                      0x6f91);
  munit_assert_uint16(
      (uint16_t)~crc16_of(TC_CRC16_ISO14443B_INIT, check_message, sizeof check_message), ==,
      0x906e);
  munit_assert_uint16((uint16_t)~crc16_of(TC_CRC16_ISO14443B_INIT, three_zeros, sizeof three_zeros),
                      ==, 0xc6cc);
  munit_assert_uint16((uint16_t)~crc16_of(TC_CRC16_ISO14443B_INIT, three_bytes, sizeof three_bytes),
                      ==, 0xd1fc);
  munit_assert_uint16((uint16_t)~crc16_of(TC_CRC16_ISO14443B_INIT, four_bytes, sizeof four_bytes),
                      ==, 0xf62c);
  return MUNIT_OK;
}

/* Splitting the input at any point continues the same checksum. */
TC_TEST(incremental)
{
  const uint32_t whole32 = crc32_of(check_message, sizeof check_message);
  const uint16_t whole16 = crc16_of(TC_CRC16_ISO14443A_INIT, check_message, sizeof check_message);
  for (size_t split = 0; split <= sizeof check_message; ++split) {
    uint32_t crc32 = TC_CRC32_INIT;
    uint16_t crc16 = TC_CRC16_ISO14443A_INIT;
    munit_assert_int(TC_CRC32_update(&crc32, (TC_bytes){check_message, split}), ==, TC_OK);
    munit_assert_int(
        TC_CRC32_update(&crc32, (TC_bytes){check_message + split, sizeof check_message - split}),
        ==, TC_OK);
    munit_assert_int(TC_CRC16_update(&crc16, (TC_bytes){check_message, split}), ==, TC_OK);
    munit_assert_int(
        TC_CRC16_update(&crc16, (TC_bytes){check_message + split, sizeof check_message - split}),
        ==, TC_OK);
    munit_assert_uint32(crc32, ==, whole32);
    munit_assert_uint16(crc16, ==, whole16);
  }
  return MUNIT_OK;
}

/* Exercise the public registers against independently generated wire checksums
 * on binary input, both in one call and across an uneven last chunk. */
TC_TEST(binary_corpus)
{
  static const struct {
    size_t length;
    uint32_t ieee;
    uint16_t a;
    uint16_t b;
  } answers[] = {
#include "binary.inc"
  };
  uint8_t data[4097];
  for (size_t i = 0; i < sizeof data; ++i)
    data[i] = (uint8_t)i;
  munit_assert_size(sizeof answers / sizeof answers[0], ==, 34);
  for (size_t i = 0; i < sizeof answers / sizeof answers[0]; ++i) {
    const size_t length = answers[i].length;
    munit_assert_size(length, <=, sizeof data);
    munit_assert_uint32(~crc32_of(data, length), ==, answers[i].ieee);
    munit_assert_uint16(crc16_of(TC_CRC16_ISO14443A_INIT, data, length), ==, answers[i].a);
    munit_assert_uint16((uint16_t)~crc16_of(TC_CRC16_ISO14443B_INIT, data, length), ==,
                        answers[i].b);
    uint32_t ieee = TC_CRC32_INIT;
    uint16_t a = TC_CRC16_ISO14443A_INIT, b = TC_CRC16_ISO14443B_INIT;
    for (size_t offset = 0; offset < length; offset += 31) {
      const size_t remaining = length - offset;
      const TC_bytes chunk = {data + offset, remaining < 31 ? remaining : 31};
      munit_assert_int(TC_CRC32_update(&ieee, chunk), ==, TC_OK);
      munit_assert_int(TC_CRC16_update(&a, chunk), ==, TC_OK);
      munit_assert_int(TC_CRC16_update(&b, chunk), ==, TC_OK);
    }
    munit_assert_uint32(~ieee, ==, answers[i].ieee);
    munit_assert_uint16(a, ==, answers[i].a);
    munit_assert_uint16((uint16_t)~b, ==, answers[i].b);
  }
  return MUNIT_OK;
}

/* An empty span, with or without a pointer, leaves the register alone. */
TC_TEST(empty_input)
{
  uint32_t crc32 = UINT32_C(0x12345678);
  uint16_t crc16 = 0x9abc;
  munit_assert_int(TC_CRC32_update(&crc32, (TC_bytes){NULL, 0}), ==, TC_OK);
  munit_assert_int(TC_CRC32_update(&crc32, (TC_bytes){check_message, 0}), ==, TC_OK);
  munit_assert_int(TC_CRC16_update(&crc16, (TC_bytes){NULL, 0}), ==, TC_OK);
  munit_assert_int(TC_CRC16_update(&crc16, (TC_bytes){check_message, 0}), ==, TC_OK);
  munit_assert_uint32(crc32, ==, UINT32_C(0x12345678));
  munit_assert_uint16(crc16, ==, 0x9abc);
  return MUNIT_OK;
}

/* Argument errors return TC_ERROR and leave the register unchanged. */
TC_TEST(arguments)
{
  uint32_t crc32 = UINT32_C(0x12345678);
  uint16_t crc16 = 0x9abc;
  munit_assert_int(TC_CRC32_update(NULL, (TC_bytes){check_message, 1}), ==, TC_ERROR);
  munit_assert_int(TC_CRC16_update(NULL, (TC_bytes){check_message, 1}), ==, TC_ERROR);
  munit_assert_int(TC_CRC32_update(&crc32, (TC_bytes){NULL, 1}), ==, TC_ERROR);
  munit_assert_int(TC_CRC16_update(&crc16, (TC_bytes){NULL, 1}), ==, TC_ERROR);
  munit_assert_int(TC_CRC32_update(&crc32, (TC_bytes){(const uint8_t*)&crc32, sizeof crc32}), ==,
                   TC_ERROR);
  munit_assert_int(TC_CRC16_update(&crc16, (TC_bytes){(const uint8_t*)&crc16, 1}), ==, TC_ERROR);
  munit_assert_uint32(crc32, ==, UINT32_C(0x12345678));
  munit_assert_uint16(crc16, ==, 0x9abc);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  static MunitTest tests[] = {
      {"/crc32_check", crc32_check, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/crc_a", crc_a, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/crc_b", crc_b, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/incremental", incremental, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/binary-corpus", binary_corpus, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/empty_input", empty_input, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/arguments", arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/crc", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
