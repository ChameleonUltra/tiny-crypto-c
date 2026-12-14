/*
 * SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "munit.h"
#include "test_util.h"

#include <string.h>

#include <tiny_crypto/aes.h>

TC_TEST(test_profile)
{
  static const uint8_t empty_tag[16] = {0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61,
                                        0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7, 0x45, 0x5a};
  static const uint8_t expected_ciphertext[16] = {0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92,
                                                  0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78};
  static const uint8_t expected_tag[16] = {0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd,
                                           0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf};
  uint8_t key[TC_AES_KEYLEN] = {0};
  uint8_t iv[12] = {0};
  uint8_t plaintext[16] = {0};
  uint8_t ciphertext[16];
  uint8_t recovered[16];
  uint8_t tag[16];

  const TC_bytes aes_key = {key, sizeof key}, nonce = {iv, sizeof iv}, empty = {NULL, 0};
  const TC_buffer output = {ciphertext, sizeof ciphertext}, mac = {tag, sizeof tag};
  const TC_bytes auth = {tag, sizeof tag}, message = {plaintext, sizeof plaintext};
  const TC_bytes encrypted = {ciphertext, sizeof ciphertext};
  const TC_buffer absent = {NULL, sizeof ciphertext};
  memset(ciphertext, 0xa5, sizeof ciphertext);
  munit_assert_int(TC_AES_GCM_encrypt(aes_key, nonce, empty, empty, output, mac), ==, TC_OK);
  munit_assert_memory_equal(sizeof tag, tag, empty_tag);
  munit_assert_int(TC_AES_GCM_decrypt(aes_key, nonce, empty, empty, auth, output), ==, TC_OK);
  for (size_t i = 0; i < sizeof ciphertext; ++i)
    munit_assert_uint8(ciphertext[i], ==, 0xa5);

  /* Only the text length determines whether output storage is needed. */
  memset(tag, 0, sizeof tag);
  munit_assert_int(TC_AES_GCM_encrypt(aes_key, nonce, empty, empty, absent, mac), ==, TC_OK);
  munit_assert_memory_equal(sizeof tag, tag, empty_tag);
  munit_assert_int(TC_AES_GCM_decrypt(aes_key, nonce, empty, empty, auth, absent), ==, TC_OK);
  tag[0] ^= 1;
  munit_assert_int(TC_AES_GCM_decrypt(aes_key, nonce, empty, empty, auth, absent), ==, TC_MISMATCH);
  tag[0] ^= 1;
  munit_assert_int(TC_AES_GCM_encrypt(aes_key, nonce, empty, message, absent, mac), ==, TC_ERROR);
  munit_assert_memory_equal(sizeof tag, tag, empty_tag);

  munit_assert_int(TC_AES_GCM_encrypt(aes_key, nonce, empty, message, output, mac), ==, TC_OK);
  munit_assert_memory_equal(sizeof ciphertext, ciphertext, expected_ciphertext);
  munit_assert_memory_equal(sizeof tag, tag, expected_tag);
  munit_assert_int(TC_AES_GCM_decrypt(aes_key, nonce, empty, encrypted, auth, absent), ==,
                   TC_ERROR);
  munit_assert_int(TC_AES_GCM_decrypt(aes_key, nonce, empty, encrypted, auth,
                                      (TC_buffer){recovered, sizeof recovered}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof recovered, recovered, plaintext);
  return MUNIT_OK;
}

static MunitTest tests[] = {{"/profile", test_profile, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/gcm-profile", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
