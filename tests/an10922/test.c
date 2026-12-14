/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* AN10922 key diversification: the application note's worked examples, the
 * plain CMAC identity where the padding rules agree, parity handling and the
 * argument contract. */
#include <tiny_crypto/aes.h>
#include <tiny_crypto/an10922.h>
#include <tiny_crypto/des.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

/* Master key and diversification inputs of the AN10922 examples. */
static const uint8_t master16[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                     0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
static const uint8_t master24[24] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                     0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
                                     0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
static const uint8_t input_aes[17] = {0x04, 0x78, 0x2E, 0x21, 0x80, 0x1D, 0x80, 0x30, 0x42,
                                      0xF5, 0x4E, 0x58, 0x50, 0x20, 0x41, 0x62, 0x75};
static const uint8_t input_2k[15] = {0x04, 0x78, 0x2E, 0x21, 0x80, 0x1D, 0x80, 0x30,
                                     0x42, 0xF5, 0x4E, 0x58, 0x50, 0x20, 0x41};
static const uint8_t input_3k[13] = {0x04, 0x78, 0x2E, 0x21, 0x80, 0x1D, 0x80,
                                     0x30, 0x42, 0xF5, 0x4E, 0x58, 0x50};
#if TC_AN10922_HAVE_AES
static const uint8_t expected_aes[16] = {0xA8, 0xDD, 0x63, 0xA3, 0xB8, 0x9D, 0x54, 0xB3,
                                         0x7C, 0xA8, 0x02, 0x47, 0x3F, 0xDA, 0x91, 0x75};
#endif
#if TC_AN10922_HAVE_TDEA2
static const uint8_t expected_2k[16] = {0x16, 0xF9, 0x58, 0x7D, 0x9E, 0x89, 0x10, 0xC9,
                                        0x6B, 0x96, 0x48, 0xD0, 0x06, 0x10, 0x7D, 0xD7};
#endif
#if TC_AN10922_HAVE_TDEA3
static const uint8_t expected_3k[24] = {0x2E, 0x0D, 0xD0, 0x37, 0x74, 0xD3, 0xFA, 0x9B,
                                        0x57, 0x05, 0xAB, 0x0B, 0xDA, 0x91, 0xCA, 0x0B,
                                        0x55, 0xB8, 0xE0, 0x7F, 0xCD, 0xBF, 0x10, 0xEC};
#endif

#if TC_AN10922_HAVE_AES
TC_TEST(aes128_example)
{
  uint8_t key[TC_AN10922_AES128_KEYLEN];
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, (TC_bytes){master16, sizeof master16},
                                        (TC_bytes){input_aes, sizeof input_aes},
                                        (TC_buffer){key, sizeof key}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof key, key, expected_aes);
  return MUNIT_OK;
}

#endif

#if TC_AN10922_HAVE_AES && (TC_AES_CMAC_GENERATE_ONESHOT_MASK & 1)
/* With 16 to 31 input bytes the AN10922 padding equals SP 800-38B padding,
 * so the derived key is CMAC over 0x01 || input. */
TC_TEST(aes128_cmac_identity)
{
  uint8_t input[TC_AN10922_AES128_INPUT_MAX];
  uint8_t message[1 + TC_AN10922_AES128_INPUT_MAX];
  uint8_t key[TC_AN10922_AES128_KEYLEN];
  uint8_t tag[TC_AES_CMAC_TAG_MAX];
  size_t length, checked = 0;
  tc_test_fill_incrementing(input, sizeof input);
  message[0] = 0x01;
  memcpy(message + 1, input, sizeof input);
  for (length = 16; length <= TC_AN10922_AES128_INPUT_MAX; ++length) {
    munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, (TC_bytes){master16, sizeof master16},
                                          (TC_bytes){input, length}, (TC_buffer){key, sizeof key}),
                     ==, TC_OK);
    munit_assert_int(TC_AES_CMAC((TC_bytes){master16, sizeof master16},
                                 (TC_bytes){message, 1 + length}, (TC_buffer){tag, sizeof tag}),
                     ==, TC_OK);
    munit_assert_memory_equal(sizeof key, key, tag);
    ++checked;
  }
  munit_assert_size(checked, ==, 16);
  return MUNIT_OK;
}
#endif

#if TC_AN10922_HAVE_TDEA
TC_TEST(tdea_examples)
{
  uint8_t key[TC_AN10922_TDEA_3KEY_KEYLEN];
#if TC_AN10922_HAVE_TDEA2
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_2KEY, (TC_bytes){master16, sizeof master16},
                                        (TC_bytes){input_2k, sizeof input_2k},
                                        (TC_buffer){key, TC_AN10922_TDEA_2KEY_KEYLEN}),
                   ==, TC_OK);
  munit_assert_memory_equal(TC_AN10922_TDEA_2KEY_KEYLEN, key, expected_2k);
#endif
#if TC_AN10922_HAVE_TDEA3
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_3KEY, (TC_bytes){master24, sizeof master24},
                                        (TC_bytes){input_3k, sizeof input_3k},
                                        (TC_buffer){key, TC_AN10922_TDEA_3KEY_KEYLEN}),
                   ==, TC_OK);
  munit_assert_memory_equal(TC_AN10922_TDEA_3KEY_KEYLEN, key, expected_3k);
#endif
  return MUNIT_OK;
}

#endif

#if TC_AN10922_HAVE_TDEA && TC_DES_ENABLE_CMAC
/* With 8 to 15 input bytes each part is CMAC over its constant || input,
 * apart from the parity bits of the first part. */
TC_TEST(tdea_cmac_identity)
{
  static const uint8_t constants[2][3] = {{0x21, 0x22, 0x00}, {0x31, 0x32, 0x33}};
  uint8_t input[TC_AN10922_TDEA_INPUT_MAX];
  uint8_t message[1 + TC_AN10922_TDEA_INPUT_MAX];
  uint8_t key[TC_AN10922_TDEA_3KEY_KEYLEN];
  uint8_t tag[TC_DES_CMAC_TAG_MAX];
  size_t length, part, i;
  size_t checked[2] = {0};
  tc_test_fill_incrementing(input, sizeof input);
  memcpy(message + 1, input, sizeof input);
  for (length = 8; length <= TC_AN10922_TDEA_INPUT_MAX; ++length) {
    for (part = 0; part < 2; ++part) {
      if ((part == 0 && !TC_AN10922_HAVE_TDEA2) || (part == 1 && !TC_AN10922_HAVE_TDEA3))
        continue;
      const size_t parts = part + 2;
      const uint8_t* master = parts == 2 ? master16 : master24;
      munit_assert_int(
          TC_AN10922_diversify(parts == 2 ? TC_AN10922_TDEA_2KEY : TC_AN10922_TDEA_3KEY,
                               (TC_bytes){master, parts * 8}, (TC_bytes){input, length},
                               (TC_buffer){key, sizeof key}),
          ==, TC_OK);
      for (i = 0; i < parts; ++i) {
        message[0] = constants[part][i];
        munit_assert_int(TC_DES_CMAC((TC_bytes){master, parts * 8}, (TC_bytes){message, 1 + length},
                                     (TC_buffer){tag, sizeof tag}),
                         ==, TC_OK);
        if (i == 0) {
          size_t j;
          for (j = 0; j < TC_DES_BLOCKLEN; ++j) {
            munit_assert_uint8(key[j] & 0xfe, ==, tag[j] & 0xfe);
            munit_assert_uint8(key[j] & 0x01, ==, master[j] & 0x01);
          }
        } else {
          munit_assert_memory_equal(TC_DES_BLOCKLEN, key + i * TC_DES_BLOCKLEN, tag);
        }
      }
      ++checked[part];
    }
  }
  munit_assert_size(checked[0], ==, TC_AN10922_HAVE_TDEA2 ? 8 : 0);
  munit_assert_size(checked[1], ==, TC_AN10922_HAVE_TDEA3 ? 8 : 0);
  return MUNIT_OK;
}

#endif

#if TC_AN10922_HAVE_TDEA2
/* Flipping master key parity bits leaves the cipher alone and moves only the
 * parity bits of the first derived block. */
TC_TEST(tdea_parity)
{
  uint8_t master[TC_AN10922_TDEA_2KEY_KEYLEN];
  uint8_t key[TC_AN10922_TDEA_2KEY_KEYLEN];
  uint8_t flipped[TC_AN10922_TDEA_2KEY_KEYLEN];
  size_t i;
  memcpy(master, master16, sizeof master);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_2KEY, (TC_bytes){master, sizeof master},
                                        (TC_bytes){input_2k, sizeof input_2k},
                                        (TC_buffer){key, sizeof key}),
                   ==, TC_OK);
  for (i = 0; i < sizeof master; ++i)
    master[i] ^= 0x01;
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_2KEY, (TC_bytes){master, sizeof master},
                                        (TC_bytes){input_2k, sizeof input_2k},
                                        (TC_buffer){flipped, sizeof flipped}),
                   ==, TC_OK);
  for (i = 0; i < TC_DES_BLOCKLEN; ++i) {
    munit_assert_uint8(flipped[i] ^ key[i], ==, 0x01);
    munit_assert_uint8(flipped[i] & 0x01, ==, master[i] & 0x01);
  }
  munit_assert_memory_equal(TC_DES_BLOCKLEN, flipped + TC_DES_BLOCKLEN, key + TC_DES_BLOCKLEN);
  return MUNIT_OK;
}
#endif

/* Argument errors return TC_ERROR and leave the output alone, and a larger
 * output buffer receives exactly the key length. */
TC_TEST(arguments)
{
  uint8_t sentinel[32];
  uint8_t key[32];
  uint8_t inside[48];
  const TC_bytes master = {master16, sizeof master16};
  const TC_bytes input = {input_2k, sizeof input_2k};
  const TC_buffer out = {key, sizeof key};
  memset(sentinel, 0x5a, sizeof sentinel);
  memcpy(key, sentinel, sizeof key);

  munit_assert_int(TC_AN10922_diversify((TC_AN10922_algorithm)0, master, input, out), ==, TC_ERROR);
  munit_assert_int(TC_AN10922_diversify((TC_AN10922_algorithm)4, master, input, out), ==, TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, (TC_bytes){NULL, 16}, input, out), ==,
                   TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, (TC_bytes){master16, 15}, input, out),
                   ==, TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_3KEY, master, input, out), ==, TC_ERROR);
  munit_assert_int(
      TC_AN10922_diversify(TC_AN10922_TDEA_2KEY, (TC_bytes){master24, sizeof master24}, input, out),
      ==, TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, master, (TC_bytes){input_2k, 0}, out),
                   ==, TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, master, (TC_bytes){NULL, 0}, out), ==,
                   TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, master, (TC_bytes){NULL, 1}, out), ==,
                   TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, master, (TC_bytes){inside, 32}, out), ==,
                   TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_2KEY, master, (TC_bytes){inside, 16}, out),
                   ==, TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, master, input, (TC_buffer){NULL, 16}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, master, input, (TC_buffer){key, 15}), ==,
                   TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_3KEY, (TC_bytes){master24, sizeof master24},
                                        input, (TC_buffer){key, 23}),
                   ==, TC_ERROR);
  munit_assert_memory_equal(sizeof key, key, sentinel);

  /* The output must be disjoint from the master key and the input. */
  memcpy(inside, master16, 16);
  memcpy(inside + 16, input_2k, 15);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, (TC_bytes){inside, 16},
                                        (TC_bytes){inside + 16, 15}, (TC_buffer){inside + 8, 16}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_AES128, (TC_bytes){inside, 16},
                                        (TC_bytes){inside + 16, 15}, (TC_buffer){inside + 30, 16}),
                   ==, TC_ERROR);
  munit_assert_memory_equal(16, inside, master16);
  munit_assert_memory_equal(15, inside + 16, input_2k);

#if TC_AN10922_HAVE_AES
  munit_assert_int(
      TC_AN10922_diversify(TC_AN10922_AES128, master, (TC_bytes){input_aes, sizeof input_aes}, out),
      ==, TC_OK);
  munit_assert_memory_equal(16, key, expected_aes);
  munit_assert_memory_equal(16, key + 16, sentinel + 16);
  memcpy(key, sentinel, sizeof key);
#else
  munit_assert_int(
      TC_AN10922_diversify(TC_AN10922_AES128, master, (TC_bytes){input_aes, sizeof input_aes}, out),
      ==, TC_ERROR);
  munit_assert_memory_equal(sizeof key, key, sentinel);
#endif
#if TC_AN10922_HAVE_TDEA3
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_3KEY, (TC_bytes){master24, sizeof master24},
                                        (TC_bytes){input_3k, sizeof input_3k}, out),
                   ==, TC_OK);
  munit_assert_memory_equal(24, key, expected_3k);
  munit_assert_memory_equal(8, key + 24, sentinel + 24);
  memcpy(key, sentinel, sizeof key);
#else
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_3KEY, (TC_bytes){master24, sizeof master24},
                                        (TC_bytes){input_3k, sizeof input_3k}, out),
                   ==, TC_ERROR);
  munit_assert_memory_equal(sizeof key, key, sentinel);
#endif
#if TC_AN10922_HAVE_TDEA2
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_2KEY, master, input, out), ==, TC_OK);
  munit_assert_memory_equal(16, key, expected_2k);
  munit_assert_memory_equal(16, key + 16, sentinel + 16);
#else
  munit_assert_int(TC_AN10922_diversify(TC_AN10922_TDEA_2KEY, master, input, out), ==, TC_ERROR);
  munit_assert_memory_equal(sizeof key, key, sentinel);
#endif
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  static MunitTest tests[] = {
#if TC_AN10922_HAVE_AES
      {"/aes128_example", aes128_example, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_AN10922_HAVE_AES && (TC_AES_CMAC_GENERATE_ONESHOT_MASK & 1)
      {"/aes128_cmac_identity", aes128_cmac_identity, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_AN10922_HAVE_TDEA
      {"/tdea_examples", tdea_examples, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_AN10922_HAVE_TDEA && TC_DES_ENABLE_CMAC
      {"/tdea_cmac_identity", tdea_cmac_identity, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_AN10922_HAVE_TDEA2
      {"/tdea_parity", tdea_parity, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
      {"/arguments", arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/an10922", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
