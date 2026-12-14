/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include "test_util.h"

/* RFC 5869 Appendix A.2 uses distinct bytes across the entire secret. Reordering
 * spans changes the result, unlike the repeated bytes in Appendix A.1. */
TC_TEST(ordered_parts)
{
  const uint8_t expected_prk[32] = {0x06, 0xa6, 0xb8, 0x8c, 0x58, 0x53, 0x36, 0x1a,
                                    0x06, 0x10, 0x4c, 0x9c, 0xeb, 0x35, 0xb4, 0x5c,
                                    0xef, 0x76, 0x00, 0x14, 0x90, 0x46, 0x71, 0x01,
                                    0x4a, 0x19, 0x3f, 0x40, 0xc1, 0x5f, 0xc2, 0x44};
  const uint8_t expected_okm[82] = {
      0xb1, 0x1e, 0x39, 0x8d, 0xc8, 0x03, 0x27, 0xa1, 0xc8, 0xe7, 0xf7, 0x8c, 0x59, 0x6a,
      0x49, 0x34, 0x4f, 0x01, 0x2e, 0xda, 0x2d, 0x4e, 0xfa, 0xd8, 0xa0, 0x50, 0xcc, 0x4c,
      0x19, 0xaf, 0xa9, 0x7c, 0x59, 0x04, 0x5a, 0x99, 0xca, 0xc7, 0x82, 0x72, 0x71, 0xcb,
      0x41, 0xc6, 0x5e, 0x59, 0x0e, 0x09, 0xda, 0x32, 0x75, 0x60, 0x0c, 0x2f, 0x09, 0xb8,
      0x36, 0x77, 0x93, 0xa9, 0xac, 0xa3, 0xdb, 0x71, 0xcc, 0x30, 0xc5, 0x81, 0x79, 0xec,
      0x3e, 0x87, 0xc1, 0x4c, 0x01, 0xd5, 0xc1, 0xf3, 0x43, 0x4f, 0x1d, 0x87};
  uint8_t secret[80], salt[80], info[80], prk[33], okm[82];
  tc_test_fill_incrementing(secret, sizeof secret);
  tc_test_fill_bytes(salt, sizeof salt, 0x60, 1);
  tc_test_fill_bytes(info, sizeof info, 0xb0, 1);
  const TC_FFI_bytes parts[] = {{secret, 7}, {NULL, 0}, {secret + 7, 57}, {secret + 64, 16}};
  prk[32] = 0xa5;
  munit_assert_int(
      TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, salt, sizeof salt, parts, 4, prk, sizeof prk), ==,
      TC_FFI_OK);
  munit_assert_memory_equal(sizeof expected_prk, prk, expected_prk);
  munit_assert_uint8(prk[32], ==, 0xa5);
  munit_assert_int(TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, salt, sizeof salt, parts, 4, info,
                                            sizeof info, okm, sizeof okm),
                   ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof okm, okm, expected_okm);
  return MUNIT_OK;
}

TC_TEST(part_count)
{
  uint8_t secret[TC_FFI_KDF_MAX_PARTS], expected[32], output[32];
  TC_FFI_bytes parts[TC_FFI_KDF_MAX_PARTS + 1] = {0};
  tc_test_fill_incrementing(secret, sizeof secret);
  for (size_t i = 0; i < sizeof secret; ++i)
    parts[i] = (TC_FFI_bytes){secret + i, 1};
  for (size_t count = 0; count <= sizeof secret; count += sizeof secret) {
    const TC_FFI_bytes* input = count ? parts : NULL;
    munit_assert_int(
        TC_FFI_hkdf_extract(TC_FFI_SHA256, NULL, 0, secret, count, expected, sizeof expected), ==,
        TC_FFI_OK);
    munit_assert_int(
        TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, NULL, 0, input, count, output, sizeof output), ==,
        TC_FFI_OK);
    munit_assert_memory_equal(sizeof output, output, expected);
    munit_assert_int(TC_FFI_hkdf_derive(TC_FFI_SHA256, NULL, 0, secret, count, NULL, 0, expected,
                                        sizeof expected),
                     ==, TC_FFI_OK);
    munit_assert_int(TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, NULL, 0, input, count, NULL, 0, output,
                                              sizeof output),
                     ==, TC_FFI_OK);
    munit_assert_memory_equal(sizeof output, output, expected);
  }
  tc_test_fill_bytes(output, sizeof output, 0xa5, 0);
  munit_assert_int(TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, NULL, 0, parts, sizeof secret + 1,
                                             output, sizeof output),
                   ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, NULL, 0, parts, sizeof secret + 1, NULL,
                                            0, output, sizeof output),
                   ==, TC_FFI_LIMIT);
  munit_assert_true(tc_test_all_value(output, sizeof output, 0xa5));
  return MUNIT_OK;
}

TC_TEST(invalid_parts)
{
  uint8_t output[32], secret = 1;
  TC_FFI_bytes parts[4] = {{&secret, 1}, {NULL, 1}};
  tc_test_fill_bytes(output, sizeof output, 0xa5, 0);
  munit_assert_int(TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, NULL, 0, NULL, 1, output, 32), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, NULL, 0, NULL, 1, NULL, 0, output, 32),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, NULL, 0, parts, 2, output, 32), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, NULL, 0, parts, 2, NULL, 0, output, 32),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, NULL, 0, parts, 1, output, 31), ==,
                   TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, NULL, 0, parts, 1, NULL, 0, output, 0),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, output, 1, parts, 1, output, 32), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, output, 1, parts, 1, NULL, 0, output, 32), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, NULL, 0, parts, 1, output, 1, output, 32), ==,
      TC_FFI_ARGUMENT);
  parts[1] = (TC_FFI_bytes){output + 31, 1};
  munit_assert_int(TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, NULL, 0, parts, 2, output, 32), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, NULL, 0, parts, 2, NULL, 0, output, 32),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_true(tc_test_all_value(output, sizeof output, 0xa5));
  /* Even when all input bytes live elsewhere, output cannot cover the descriptors. */
  munit_assert_int(TC_FFI_hkdf_extract_parts(TC_FFI_SHA256, NULL, 0, parts, 2, (uint8_t*)parts, 32),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_hkdf_derive_parts(TC_FFI_SHA256, NULL, 0, parts, 2, NULL, 0, (uint8_t*)parts, 32), ==,
      TC_FFI_ARGUMENT);
  return MUNIT_OK;
}

TC_TEST(sskdf_parts)
{
  const uint8_t info[] = {'v', '1'};
  uint8_t secret[] = {1, 2, 3}, output[65], expected[65];
  TC_FFI_bytes parts[TC_FFI_KDF_MAX_PARTS] = {{info, 1}, {NULL, 0}, {info + 1, 1}};
  munit_assert_int(TC_FFI_sskdf_derive(TC_FFI_SHA256, secret, sizeof secret, info, sizeof info,
                                       expected, sizeof expected),
                   ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, secret, sizeof secret, parts,
                                             TC_FFI_KDF_MAX_PARTS, output, sizeof output),
                   ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof output, output, expected);
  munit_assert_int(
      TC_FFI_sskdf_derive(TC_FFI_SHA256, secret, sizeof secret, NULL, 0, expected, sizeof expected),
      ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, secret, sizeof secret, NULL, 0, output,
                                             sizeof output),
                   ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof output, output, expected);
  tc_test_fill_bytes(output, sizeof output, 0xa5, 0);
  munit_assert_int(
      TC_FFI_sskdf_derive_parts(0, secret, sizeof secret, parts, 3, output, sizeof output), ==,
      TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, secret, sizeof secret, parts,
                                             TC_FFI_KDF_MAX_PARTS + 1, output, sizeof output),
                   ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, secret, sizeof secret, NULL, 1, output,
                                             sizeof output),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, secret, 0, parts, 3, output, sizeof output), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, secret, sizeof secret, parts, 3,
                                             (uint8_t*)parts, sizeof output),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, output, 1, parts, 3, output, sizeof output), ==,
      TC_FFI_ARGUMENT);
  parts[2] = (TC_FFI_bytes){&output[64], 1};
  munit_assert_int(TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, secret, sizeof secret, parts, 3, output,
                                             sizeof output),
                   ==, TC_FFI_ARGUMENT);
  parts[2] = (TC_FFI_bytes){NULL, 1};
  munit_assert_int(TC_FFI_sskdf_derive_parts(TC_FFI_SHA256, secret, sizeof secret, parts, 3, output,
                                             sizeof output),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_true(tc_test_all_value(output, sizeof output, 0xa5));
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/sskdf-parts", sskdf_parts, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/ordered-parts", ordered_parts, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/part-count", part_count, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/invalid-parts", invalid_parts, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/hkdf", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
